//! Audit logs of cloud API calls, from bytes to a policy. The first byte
//! picks the log format; the rest is the log.
#![no_main]

use libfuzzer_sys::fuzz_target;
use petrify::cloud::{self, Collector};
use petrify::events::{Notes, Provider};
use petrify::sources::{azure_activity, cloudtrail, gcp_audit, k8s_audit};

fuzz_target!(|data: &[u8]| {
    let Some((&format, mut log)) = data.split_first() else {
        return;
    };
    let provider = match format % 4 {
        0 => Provider::Aws,
        1 => Provider::Gcp,
        2 => Provider::Azure,
        _ => Provider::Kubernetes,
    };
    let mut collector = Collector::new(provider);
    let mut notes = Notes::default();
    let mut add = |call| collector.add(call);
    let read = match provider {
        Provider::Aws => cloudtrail::parse(&mut log, &mut notes, &mut add),
        Provider::Gcp => gcp_audit::parse(&mut log, &mut notes, &mut add),
        Provider::Azure => azure_activity::parse(&mut log, &mut notes, &mut add),
        Provider::Kubernetes => k8s_audit::parse_requests(&mut log, &mut notes, &mut add),
    };
    if read.is_err() {
        return;
    }
    let subjects: Vec<String> = collector.subjects().keys().cloned().collect();
    // Every subject on its own, then all of them together.
    for chosen in subjects
        .iter()
        .map(std::slice::from_ref)
        .chain([&subjects[..]])
    {
        let behavior = collector.behavior(chosen);
        cloud::describe(&behavior);
        for include_denied in [false, true] {
            match provider {
                Provider::Aws => drop(cloud::aws::policy(&behavior, include_denied, 3)),
                Provider::Gcp => drop(cloud::gcp::policy(&behavior, include_denied)),
                Provider::Azure => drop(cloud::azure::policy(&behavior, 3)),
                Provider::Kubernetes => {
                    drop(cloud::kubernetes::policy(&behavior, include_denied, 3))
                }
            }
        }
    }
});
