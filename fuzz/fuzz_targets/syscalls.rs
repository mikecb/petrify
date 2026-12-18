//! Syscall traces, from bytes to a seccomp profile. The first byte picks
//! strace or auditd; the rest is the log.
#![no_main]

use libfuzzer_sys::fuzz_target;
use petrify::events::Notes;
use petrify::sources::{auditd, strace};
use petrify::syscalls::{self, Collector, DefaultAction};

fuzz_target!(|data: &[u8]| {
    let Some((&format, mut log)) = data.split_first() else {
        return;
    };
    let mut collector = Collector::default();
    let mut notes = Notes::default();
    let mut add = |call| collector.add(call);
    let read = if format % 2 == 0 {
        strace::parse(&mut log, &mut notes, &mut add)
    } else {
        auditd::parse(&mut log, &mut notes, &mut add)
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
        let behavior = collector.behavior(chosen);
        syscalls::describe(&behavior);
        let _ = syscalls::policy(&behavior, DefaultAction::ScmpActErrno, None, &[]);
    }
});
