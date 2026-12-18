//! Flow logs, from bytes to firewall rules. The first byte picks the log
//! format; the rest is the log.
#![no_main]

use libfuzzer_sys::fuzz_target;
use petrify::events::Notes;
use petrify::network::{self, Collector};
use petrify::sources::{aws_flow, azure_flow, gcp_flow, netflow};

fuzz_target!(|data: &[u8]| {
    let Some((&format, mut log)) = data.split_first() else {
        return;
    };
    let mut collector = Collector::default();
    let mut notes = Notes::default();
    let mut add = |flow| collector.add(flow);
    let read = match format % 4 {
        0 => aws_flow::parse(&mut log, &[], &mut notes, &mut add),
        1 => gcp_flow::parse(&mut log, &mut notes, &mut add),
        2 => azure_flow::parse(&mut log, &mut notes, &mut add),
        _ => netflow::parse(&mut log, &mut notes, &mut add),
    };
    if read.is_err() {
        return;
    }
    let subjects: Vec<String> = collector.subjects().keys().cloned().collect();
    for chosen in subjects
        .iter()
        .map(std::slice::from_ref)
        .chain([&subjects[..]])
    {
        let Ok(behavior) = collector.behavior(chosen, &[]) else {
            continue;
        };
        network::describe(&behavior);
        for max_peers in [1, 50] {
            network::rules(&behavior, max_peers);
            network::aws::policy(&behavior, max_peers);
            network::gcp::policy(&behavior, max_peers);
            let _ = network::azure::policy(&behavior, max_peers);
        }
    }
});
