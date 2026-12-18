//! Kubernetes audit logs of admitted workloads, from bytes to an admission
//! policy.
#![no_main]

use libfuzzer_sys::fuzz_target;
use petrify::events::Notes;
use petrify::sources::k8s_audit;
use petrify::workloads::{self, Collector, admission};

fuzz_target!(|data: &[u8]| {
    let mut log = data;
    let mut collector = Collector::default();
    let mut notes = Notes::default();
    if k8s_audit::parse(&mut log, &mut notes, &mut |workload| {
        collector.add(workload)
    })
    .is_err()
    {
        return;
    }
    let subjects: Vec<String> = collector.subjects().keys().cloned().collect();
    for chosen in subjects
        .iter()
        .map(std::slice::from_ref)
        .chain([&subjects[..]])
    {
        let behavior = collector.behavior(chosen);
        workloads::describe(&behavior);
        for max_images in [1, 50] {
            let _ = admission::policy(&behavior, &[admission::Action::Deny], max_images);
        }
    }
});
