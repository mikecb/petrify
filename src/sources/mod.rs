//! Log sources. Each module turns one log format into normalised events.
//!
//! A source module provides `sniff(head) -> bool` (does this text look like
//! my format?) and `parse(reader, notes, emit)`, which calls `emit` for each
//! event and reports lines it had to skip through `notes`.
//!
//! Adding a format means adding a module, a [`Format`] variant, and an arm
//! in `Collector::feed` (see `cli.rs`).

pub mod auditd;
pub mod aws_flow;
pub(crate) mod aws_reference;
mod aws_scope;
pub mod azure_activity;
pub mod azure_flow;
pub mod cloudtrail;
pub mod gcp_audit;
pub mod gcp_flow;
pub mod k8s_audit;
pub mod netflow;
pub mod strace;

use std::io::{self, BufRead};

use serde_json::Value;

use crate::events::{Limit, Notes, Provider};
use crate::inputs::for_each_line;

/// The behaviour model a format's events feed, and so the policies it can
/// lead to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// API calls, in one cloud's permission vocabulary.
    Api(Provider),
    Network,
    Syscall,
    /// What was deployed to a Kubernetes namespace.
    Workload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, clap::ValueEnum)]
pub enum Format {
    Cloudtrail,
    #[value(alias = "vpcflow")]
    AwsFlow,
    GcpAudit,
    GcpFlow,
    AzureActivity,
    AzureFlow,
    Netflow,
    K8sAudit,
    Strace,
    Auditd,
}

impl Format {
    /// Sniffed in this order, most distinctive format first.
    const ALL: [Format; 10] = [
        Format::K8sAudit,
        Format::Cloudtrail,
        Format::GcpAudit,
        Format::GcpFlow,
        Format::AzureFlow,
        Format::AzureActivity,
        Format::Auditd,
        Format::AwsFlow,
        Format::Netflow,
        Format::Strace,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Format::Cloudtrail => "cloudtrail",
            Format::AwsFlow => "aws-flow",
            Format::GcpAudit => "gcp-audit",
            Format::GcpFlow => "gcp-flow",
            Format::AzureActivity => "azure-activity",
            Format::AzureFlow => "azure-flow",
            Format::Netflow => "netflow",
            Format::K8sAudit => "k8s-audit",
            Format::Strace => "strace",
            Format::Auditd => "auditd",
        }
    }

    pub fn kind(self) -> Kind {
        match self {
            Format::Cloudtrail => Kind::Api(Provider::Aws),
            Format::GcpAudit => Kind::Api(Provider::Gcp),
            Format::AzureActivity => Kind::Api(Provider::Azure),
            Format::AwsFlow | Format::GcpFlow | Format::AzureFlow | Format::Netflow => {
                Kind::Network
            }
            Format::Auditd | Format::Strace => Kind::Syscall,
            Format::K8sAudit => Kind::Workload,
        }
    }

    /// Whether this format can also be read as `kind` of behaviour. A
    /// Kubernetes audit log says what was deployed and, read differently,
    /// who called which API.
    pub fn offers(self, kind: Kind) -> bool {
        kind == self.kind() || (self == Format::K8sAudit && kind == Kind::Api(Provider::Kubernetes))
    }

    /// What this format never records when read as `kind` of behaviour.
    /// Only API logs list theirs so far.
    pub fn limits(self, kind: Kind) -> &'static [Limit] {
        match (self, kind) {
            (Format::Cloudtrail, _) => cloudtrail::LIMITS,
            (Format::GcpAudit, _) => gcp_audit::LIMITS,
            (Format::AzureActivity, _) => azure_activity::LIMITS,
            (Format::K8sAudit, Kind::Api(_)) => k8s_audit::REQUEST_LIMITS,
            _ => &[],
        }
    }

    fn sniff(self, head: &str) -> bool {
        match self {
            Format::Cloudtrail => cloudtrail::sniff(head),
            Format::AwsFlow => aws_flow::sniff(head),
            Format::GcpAudit => gcp_audit::sniff(head),
            Format::GcpFlow => gcp_flow::sniff(head),
            Format::AzureActivity => azure_activity::sniff(head),
            Format::AzureFlow => azure_flow::sniff(head),
            Format::Netflow => netflow::sniff(head),
            Format::K8sAudit => k8s_audit::sniff(head),
            Format::Strace => strace::sniff(head),
            Format::Auditd => auditd::sniff(head),
        }
    }

    /// The first format whose sniffer accepts this text.
    pub fn detect(head: &str) -> Option<Format> {
        Format::ALL.into_iter().find(|format| format.sniff(head))
    }
}

/// Calls `each` on the JSON documents in a log: the whole text if it is one
/// document, else one per line (JSON Lines, as log sinks and exports to
/// storage write).
///
/// JSON Lines are read one line at a time, so a log of any length is never
/// held in memory whole. A document spread over several lines (pretty-printed,
/// or an S3 delivery file) has to be read whole to be parsed.
pub(crate) fn json_documents(
    reader: &mut dyn BufRead,
    notes: &mut Notes,
    each: &mut dyn FnMut(&Value, &mut Notes),
) -> io::Result<()> {
    let mut first = Vec::new();
    loop {
        first.clear();
        if reader.read_until(b'\n', &mut first)? == 0 {
            return Ok(());
        }
        if !first.trim_ascii().is_empty() {
            break;
        }
    }
    // A first line that is a whole document starts JSON Lines.
    if let Ok(document) = serde_json::from_str::<Value>(&String::from_utf8_lossy(&first)) {
        each(&document, notes);
        return for_each_line(reader, |line| json_line(line, notes, each));
    }
    let mut bytes = first;
    reader.read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    match serde_json::from_str::<Value>(&text) {
        Ok(document) => each(&document, notes),
        Err(_) => text.lines().for_each(|line| json_line(line, notes, each)),
    }
    Ok(())
}

fn json_line(line: &str, notes: &mut Notes, each: &mut dyn FnMut(&Value, &mut Notes)) {
    if line.trim().is_empty() {
        return;
    }
    match serde_json::from_str::<Value>(line) {
        Ok(document) => each(&document, notes),
        Err(_) => notes.add("skipped a line that is not valid JSON"),
    }
}

/// A non-empty string field of a JSON object.
pub(crate) fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// Seconds since the epoch, from a number or `YYYY-MM-DD HH:MM:SS[.fff]`
/// (with a space or `T`), in UTC unless it ends in an offset (`+02:00`,
/// `-0500`). A trailing `Z` or ` UTC` is UTC. Never `NaN` or infinite, which
/// Rust's float parsing would accept as `"NaN"` or `"inf"`.
pub(crate) fn timestamp(text: &str) -> Option<f64> {
    calendar_or_number(text).filter(|seconds| seconds.is_finite())
}

fn calendar_or_number(text: &str) -> Option<f64> {
    if let Ok(number) = text.parse::<f64>() {
        return Some(number);
    }
    let (date, time) = text.trim().split_once([' ', 'T'])?;
    let mut date = date.split('-').map(|part| part.parse::<i64>().ok());
    let (year, month, day) = (date.next()??, date.next()??, date.next()??);
    let time = time.trim_end_matches(" UTC").trim_end_matches('Z');
    // An offset follows the seconds: the last `+` or `-` in the time.
    let (time, offset) = match time.rfind(['+', '-']) {
        Some(at) => {
            let sign = if time[at..].starts_with('-') {
                -1.0
            } else {
                1.0
            };
            let digits: String = time[at + 1..]
                .chars()
                .filter(char::is_ascii_digit)
                .collect();
            let (hours, minutes) = match digits.len() {
                2 => (digits.parse::<f64>().ok()?, 0.0),
                4 => (
                    digits[..2].parse::<f64>().ok()?,
                    digits[2..].parse::<f64>().ok()?,
                ),
                _ => return None,
            };
            (&time[..at], sign * (hours * 3600.0 + minutes * 60.0))
        }
        None => (time, 0.0),
    };
    let mut time = time.split(':').map(|part| part.parse::<f64>().ok());
    let (hour, minute, second) = (
        time.next()??,
        time.next()??,
        time.next().flatten().unwrap_or(0.0),
    );
    Some(
        days_from_civil(year, month, day) as f64 * 86_400.0
            + hour * 3600.0
            + minute * 60.0
            + second
            - offset,
    )
}

/// Days since 1970-01-01 (Howard Hinnant's `days_from_civil`).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year.rem_euclid(400);
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// `YYYY-MM-DDTHH:MM:SSZ`, to the second, for seconds since the epoch
/// (Howard Hinnant's `civil_from_days`).
pub(crate) fn rfc3339(seconds: f64) -> String {
    let whole = seconds.floor() as i64;
    let (days, of_day) = (whole.div_euclid(86_400), whole.rem_euclid(86_400));
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path).unwrap()
    }

    #[test]
    fn each_fixture_is_detected_as_its_own_format() {
        for (name, format) in [
            ("cloudtrail.json", Format::Cloudtrail),
            ("aws-flow.log", Format::AwsFlow),
            ("gcp-audit.json", Format::GcpAudit),
            ("gcp-flow.jsonl", Format::GcpFlow),
            ("azure-activity.json", Format::AzureActivity),
            ("azure-flow.json", Format::AzureFlow),
            ("azure-nsg-flow.json", Format::AzureFlow),
            ("netflow.csv", Format::Netflow),
            ("k8s-audit.log", Format::K8sAudit),
            ("strace.log", Format::Strace),
            ("audit.log", Format::Auditd),
        ] {
            assert_eq!(Format::detect(&fixture(name)), Some(format), "{name}");
        }
        assert_eq!(Format::detect("hello world\n"), None);
        assert_eq!(Format::detect("a,b,c\n1,2,3\n"), None);
        assert_eq!(Format::detect("{\"some\": \"json\"}\n"), None);
    }

    #[test]
    fn an_azure_event_source_is_not_mistaken_for_cloudtrail() {
        // The Activity Log as the API returns it has "eventSource" and
        // "eventName" objects of its own.
        let azure = r#"[{"authorization": {"action": "Microsoft.Compute/disks/write"},
            "caller": "a@contoso.com",
            "eventName": {"value": "EndRequest"}, "eventSource": {"value": "Administrative"},
            "operationName": {"value": "Microsoft.Compute/disks/write"}}]"#;
        assert_eq!(Format::detect(azure), Some(Format::AzureActivity));
        let aws = r#"{"Records": [{"eventSource": "s3.amazonaws.com", "eventName": "GetObject",
            "awsRegion": "us-east-1"}]}"#;
        assert_eq!(Format::detect(aws), Some(Format::Cloudtrail));
        let lookup = r#"{"Events": [{"EventName": "GetObject", "CloudTrailEvent": "{}"}]}"#;
        assert_eq!(Format::detect(lookup), Some(Format::Cloudtrail));
    }

    fn read(text: &str) -> (usize, usize) {
        let (mut documents, mut notes) = (0, Notes::default());
        json_documents(&mut text.as_bytes(), &mut notes, &mut |_, _| documents += 1).unwrap();
        (documents, notes.len())
    }

    #[test]
    fn json_documents_reads_one_document_or_one_per_line() {
        assert_eq!(read("[{\"a\": 1},\n {\"a\": 2}]"), (1, 0));
        assert_eq!(read("{\"a\": 1}\n{\"a\": 2}\n\nnot json\n"), (2, 1));
        assert_eq!(
            read("\n\n{\n  \"Records\": [\n    {\"a\": 1}\n  ]\n}\n"),
            (1, 0)
        );
        assert_eq!(read("not json\n{\"a\": 1}\r\n{\"a\": 2}\r\n"), (2, 1));
        assert_eq!(read("  \n"), (0, 0));
        assert_eq!(read(""), (0, 0));
    }

    #[test]
    fn json_lines_are_handed_over_before_the_log_is_read_to_the_end() {
        // A log that fails partway: what came before it was already seen.
        struct Broken(&'static [u8]);
        impl io::Read for Broken {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() {
                    return Err(io::Error::other("disk on fire"));
                }
                let n = self.0.len().min(out.len());
                out[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let mut reader = io::BufReader::new(Broken(b"{\"a\": 1}\n{\"a\": 2}\n"));
        let (mut seen, mut notes) = (0, Notes::default());
        let result = json_documents(&mut reader, &mut notes, &mut |_, _| seen += 1);
        assert!(result.is_err());
        assert_eq!(seen, 2);
    }

    #[test]
    fn timestamps_order_correctly() {
        assert_eq!(timestamp("1970-01-01 00:00:00"), Some(0.0));
        assert_eq!(timestamp("2026-11-01T12:00:00Z"), Some(1_793_534_400.0));
        assert_eq!(timestamp("2026-11-01 12:00:00.250"), Some(1_793_534_400.25));
        assert!(timestamp("2019-06-14T03:45:37.186193305Z") < timestamp("2019-06-14T03:45:37.3Z"));
        assert!(timestamp("2024-02-29 00:00:00") < timestamp("2024-03-01 00:00:00"));
        assert_eq!(timestamp("yesterday"), None);
    }

    #[test]
    fn timestamps_are_never_nan_or_infinite() {
        for text in [
            "NaN",
            "nan",
            "inf",
            "-infinity",
            "1e999",
            "2026-11-01T12:00:NaN",
        ] {
            assert_eq!(timestamp(text), None, "{text}");
        }
        assert_eq!(timestamp("1793534400.5"), Some(1_793_534_400.5));
    }

    #[test]
    fn timestamps_with_offsets_are_read_as_utc() {
        let noon = Some(1_793_534_400.0);
        assert_eq!(timestamp("2026-11-01T14:00:00+02:00"), noon);
        assert_eq!(timestamp("2026-11-01T07:00:00-0500"), noon);
        assert_eq!(timestamp("2026-11-01 12:00:00 UTC"), noon);
        assert_eq!(timestamp("2026-11-01T12:00:00.000000Z"), noon);
        assert_eq!(timestamp("2026-11-01T12:00:00+2"), None);
    }

    #[test]
    fn rfc3339_inverts_timestamp() {
        for text in [
            "1970-01-01T00:00:00Z",
            "2024-02-29T23:59:59Z",
            "2026-11-01T12:00:00Z",
            "2000-03-01T00:00:00Z",
            "1969-12-31T23:59:59Z",
        ] {
            assert_eq!(rfc3339(timestamp(text).unwrap()), text);
        }
        assert_eq!(rfc3339(1_793_534_400.75), "2026-11-01T12:00:00Z");
    }
}
