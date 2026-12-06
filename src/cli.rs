//! Command line: read logs, pick a subject, then describe or constrain it.

use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::Value;

use crate::cloud::saved;
use crate::events::{Arch, Error, Limit, Notes, Provider, Result};
use crate::inputs::expand;
use crate::sources::{
    Format, Kind, auditd, aws_flow, azure_activity, azure_flow, cloudtrail, gcp_audit, gcp_flow,
    k8s_audit, netflow, strace,
};
use crate::syscalls::DefaultAction;
use crate::text::{commas, plural};
use crate::workloads::admission::Action;
use crate::{cloud, network, syscalls, workloads};

#[derive(Parser)]
#[command(
    name = "petrify",
    version,
    about = "Turn what an application was observed doing into a policy that lets it do nothing else.",
    after_help = "Cloud audit logs (CloudTrail, GCP audit logs, the Azure Activity Log) become \
                  an IAM policy or role; flow logs become firewall rules; a Kubernetes audit log \
                  becomes an admission policy; strace or audit logs become a seccomp profile. \
                  The format is detected."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Summarise the observed behaviour
    Show(Show),
    /// Write a policy allowing only the observed behaviour
    Generate(Generate),
}

#[derive(Args)]
struct Common {
    /// Log file or directory (gzip is fine); - for stdin
    #[arg(required = true, value_name = "LOG")]
    logs: Vec<String>,

    /// Log format, when detection gets it wrong
    #[arg(short, long, value_enum)]
    format: Option<Format>,

    /// Whose behaviour to use: a principal, an interface or VM, a namespace,
    /// or an executable (substring, or a glob such as '*'; repeatable)
    #[arg(short, long, value_name = "PATTERN")]
    subject: Vec<String>,

    /// Flow logs: address range of the application itself, when it cannot be
    /// inferred (repeatable)
    #[arg(long, value_name = "CIDR")]
    local: Vec<String>,

    /// AWS flow logs: the fields of a custom format that has no header line,
    /// in order, as in the flow log's own format string
    #[arg(long, value_name = "NAMES")]
    fields: Vec<String>,

    /// Policy to write, or whose view of the log to show, when it should not
    /// follow from the log: a flow log can become another cloud's firewall
    /// rules, and a Kubernetes audit log can become RBAC roles
    #[arg(short, long, value_enum)]
    policy: Option<Policy>,
}

#[derive(Args)]
struct Show {
    #[command(flatten)]
    common: Common,

    /// Write the behaviour as JSON instead: every subject (or those --subject
    /// picks), each kept separate, with what the log cannot show. Cloud and
    /// Kubernetes API logs only
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct Generate {
    #[command(flatten)]
    common: Common,

    /// Write here instead of stdout
    #[arg(short, long, value_name = "FILE")]
    output: Option<PathBuf>,

    /// Also grant calls that were denied while the log was recorded
    #[arg(long, help_heading = "IAM policies and roles (audit logs)")]
    include_denied: bool,

    /// Summarise beyond N: resources by path prefix (AWS), resource groups
    /// by subscription (Azure), named objects by their kind (Kubernetes)
    #[arg(long, value_name = "N", default_value_t = 10, value_parser = at_least_one,
          help_heading = "IAM policies and roles (audit logs)")]
    max_resources: usize,

    /// Widen peer addresses into at most N CIDR ranges per rule
    #[arg(long, value_name = "N", default_value_t = 8, value_parser = at_least_one,
          help_heading = "Firewall rules (flow logs)")]
    max_peers: usize,

    /// What a request that fails the policy meets; warn and audit give a
    /// dry run [default: deny]
    #[arg(
        long,
        value_enum,
        value_name = "ACTION[,...]",
        value_delimiter = ',',
        help_heading = "Admission policy (Kubernetes audit logs)"
    )]
    validation_action: Vec<Action>,

    /// Summarise image repositories by registry path beyond N
    #[arg(long, value_name = "N", default_value_t = 20, value_parser = at_least_one,
          help_heading = "Admission policy (Kubernetes audit logs)")]
    max_images: usize,

    /// What happens to unlisted syscalls; SCMP_ACT_LOG gives a dry run
    #[arg(
        long,
        value_enum,
        default_value = "SCMP_ACT_ERRNO",
        help_heading = "Seccomp profile (strace, audit)"
    )]
    default_action: DefaultAction,

    /// Architecture of the traced program
    #[arg(long, value_enum, help_heading = "Seccomp profile (strace, audit)")]
    arch: Option<Arch>,

    /// Extra syscalls to allow, such as those the container runtime needs
    #[arg(
        long,
        value_name = "SYSCALL[,...]",
        value_delimiter = ',',
        help_heading = "Seccomp profile (strace, audit)"
    )]
    allow: Vec<String>,
}

/// The documents petrify can write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Policy {
    AwsIam,
    GcpRole,
    AzureRole,
    AwsSecurityGroup,
    GcpFirewall,
    AzureNsg,
    K8sAdmission,
    K8sRbac,
    Seccomp,
}

impl Policy {
    /// The policy a log leads to when none is asked for.
    fn default_for(format: Format) -> Policy {
        match format {
            Format::Cloudtrail => Policy::AwsIam,
            Format::GcpAudit => Policy::GcpRole,
            Format::AzureActivity => Policy::AzureRole,
            // A flow CSV has no cloud of its own; AWS was here first.
            Format::AwsFlow | Format::Netflow => Policy::AwsSecurityGroup,
            Format::GcpFlow => Policy::GcpFirewall,
            Format::AzureFlow => Policy::AzureNsg,
            Format::K8sAudit => Policy::K8sAdmission,
            Format::Strace | Format::Auditd => Policy::Seccomp,
        }
    }

    /// The kind of behaviour this policy is written from.
    fn kind(self) -> Kind {
        match self {
            Policy::AwsIam => Kind::Api(Provider::Aws),
            Policy::GcpRole => Kind::Api(Provider::Gcp),
            Policy::AzureRole => Kind::Api(Provider::Azure),
            Policy::AwsSecurityGroup | Policy::GcpFirewall | Policy::AzureNsg => Kind::Network,
            Policy::K8sAdmission => Kind::Workload,
            Policy::K8sRbac => Kind::Api(Provider::Kubernetes),
            Policy::Seccomp => Kind::Syscall,
        }
    }

    /// What to call the document in messages.
    fn label(self) -> &'static str {
        match self {
            Policy::AwsIam => cloud::aws::POLICY_NAME,
            Policy::GcpRole => cloud::gcp::POLICY_NAME,
            Policy::AzureRole => cloud::azure::POLICY_NAME,
            Policy::AwsSecurityGroup => network::aws::POLICY_NAME,
            Policy::GcpFirewall => network::gcp::POLICY_NAME,
            Policy::AzureNsg => network::azure::POLICY_NAME,
            Policy::K8sAdmission => workloads::admission::POLICY_NAME,
            Policy::K8sRbac => cloud::kubernetes::POLICY_NAME,
            Policy::Seccomp => syscalls::POLICY_NAME,
        }
    }

    /// The name used on the command line.
    fn name(self) -> String {
        let value = self.to_possible_value().expect("no skipped variants");
        value.get_name().to_string()
    }
}

fn at_least_one(text: &str) -> std::result::Result<usize, String> {
    match text.parse() {
        Ok(number) if number >= 1 => Ok(number),
        _ => Err("must be a whole number, at least 1".to_string()),
    }
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut notes = Notes::default();
    let result = run(&cli.command, &mut notes);

    let mut stderr = io::stderr().lock();
    let code = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(stderr, "petrify: {error}");
            ExitCode::FAILURE
        }
    };
    for (note, count) in notes.iter() {
        let times = if count > 1 {
            format!(" (x{})", commas(count))
        } else {
            String::new()
        };
        let _ = writeln!(stderr, "petrify: note: {note}{times}");
    }
    code
}

fn run(command: &Command, notes: &mut Notes) -> Result<()> {
    let common = match command {
        Command::Show(show) => &show.common,
        Command::Generate(generate) => &generate.common,
    };
    let (collector, first, formats) = collect(common, notes)?;
    let limits: Vec<(&str, &Limit)> = formats
        .iter()
        .flat_map(|format| {
            format
                .limits(collector.kind())
                .iter()
                .map(move |limit| (format.name(), limit))
        })
        .collect();
    if let Some(policy) = common
        .policy
        .filter(|policy| policy.kind() != collector.kind())
    {
        let fitting: Vec<String> = Policy::value_variants()
            .iter()
            .filter(|candidate| formats.iter().any(|format| format.offers(candidate.kind())))
            .map(|candidate| candidate.name())
            .collect();
        return Err(Error(format!(
            "--policy {} cannot be written from this log, which leads to: {}",
            policy.name(),
            fitting.join(", ")
        )));
    }
    let subjects = collector.subjects();
    if subjects.is_empty() {
        return Err(Error(
            "the log contains no events petrify can use".to_string(),
        ));
    }
    let noun = collector.subject_noun();

    if let Command::Show(Show { json: true, .. }) = command {
        let Collector::Api(api) = &collector else {
            return Err(Error(
                "--json is available for cloud and Kubernetes API logs only, for now".to_string(),
            ));
        };
        // A program reading the output wants everyone unless told otherwise.
        let chosen = match common.subject.is_empty() {
            true => subjects.keys().cloned().collect(),
            false => choose(subjects, &common.subject)?.unwrap_or_default(),
        };
        let names: Vec<&str> = formats.iter().map(|format| format.name()).collect();
        let notes: Vec<(&str, u64)> = notes.iter().collect();
        let document = cloud::document(api, &chosen, &names, &limits, &notes);
        return print(&(serde_json::to_string_pretty(&document).expect("JSON value") + "\n"));
    }

    let Some(chosen) = choose(subjects, &common.subject)? else {
        let listing = subject_table(subjects, noun);
        if matches!(command, Command::Generate(_)) {
            return Err(Error(format!(
                "a policy constrains one {noun}, and the log has several. \
                 Pick one with --subject (substring or glob; '*' for all):\n{listing}"
            )));
        }
        let count = plural(subjects.len() as u64, noun);
        return print(&format!(
            "The log covers {count}. Pick one with --subject:\n{listing}\n"
        ));
    };

    let events = plural(
        chosen
            .iter()
            .filter_map(|subject| subjects.get(subject))
            .sum(),
        "event",
    );
    let who = match chosen.as_slice() {
        [only] => only.clone(),
        many => plural(many.len() as u64, noun),
    };
    match command {
        Command::Show(_) => {
            let formats: Vec<&str> = formats.iter().map(|format| format.name()).collect();
            let description = collector.describe(&chosen, common)?;
            let mut unseen = String::new();
            if !limits.is_empty() {
                unseen.push_str("\nWhat this log cannot show:\n");
                for (_, limit) in &limits {
                    unseen.push_str(&format!("  - {}\n", limit.text));
                }
            }
            print(&format!(
                "{who}  ({events}, {})\n\n{description}\n{unseen}",
                formats.join("/")
            ))
        }
        Command::Generate(options) => {
            // Saved Kubernetes API behaviour can only become RBAC, whatever
            // the audit log's usual policy.
            let policy = common.policy.unwrap_or(match collector.kind() {
                Kind::Api(Provider::Kubernetes) => Policy::K8sRbac,
                _ => Policy::default_for(first),
            });
            let (document, warnings) = collector.policy(policy, &chosen, options)?;
            warnings.iter().for_each(|warning| notes.add(warning));
            let text = serde_json::to_string_pretty(&document).expect("JSON value") + "\n";
            let policy = policy.label();
            match &options.output {
                Some(path) => {
                    std::fs::write(path, text)
                        .map_err(|error| Error(format!("{}: {error}", path.display())))?;
                    eprintln!(
                        "petrify: wrote {policy} to {} for {who} from {events}",
                        path.display()
                    );
                }
                None => {
                    print(&text)?;
                    eprintln!("petrify: wrote {policy} for {who} from {events}");
                }
            }
            Ok(())
        }
    }
}

/// Write to stdout; a reader that stops early (`| head`) is not an error.
fn print(text: &str) -> Result<()> {
    match io::stdout().lock().write_all(text.as_bytes()) {
        Err(error) if error.kind() != io::ErrorKind::BrokenPipe => Err(error.into()),
        _ => Ok(()),
    }
}

/// The behaviour model for one kind of log, holding everything seen so far.
enum Collector {
    Api(cloud::Collector),
    Network(network::Collector),
    Syscall(syscalls::Collector),
    Workload(workloads::Collector),
}

impl Collector {
    fn new(kind: Kind) -> Collector {
        match kind {
            Kind::Api(provider) => Collector::Api(cloud::Collector::new(provider)),
            Kind::Network => Collector::Network(Default::default()),
            Kind::Syscall => Collector::Syscall(Default::default()),
            Kind::Workload => Collector::Workload(Default::default()),
        }
    }

    fn kind(&self) -> Kind {
        match self {
            Collector::Api(c) => Kind::Api(c.provider()),
            Collector::Network(_) => Kind::Network,
            Collector::Syscall(_) => Kind::Syscall,
            Collector::Workload(_) => Kind::Workload,
        }
    }

    /// Parse one input into this collector. The caller has checked that
    /// `format` produces this collector's kind of event.
    fn feed(
        &mut self,
        format: Format,
        reader: &mut dyn BufRead,
        fields: &[String],
        notes: &mut Notes,
    ) -> io::Result<()> {
        match (self, format) {
            (Collector::Api(c), Format::Cloudtrail) => {
                cloudtrail::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Api(c), Format::GcpAudit) => {
                gcp_audit::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Api(c), Format::K8sAudit) => {
                k8s_audit::parse_requests(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Api(c), Format::AzureActivity) => {
                azure_activity::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Network(c), Format::AwsFlow) => {
                aws_flow::parse(reader, fields, notes, &mut |event| c.add(event))
            }
            (Collector::Network(c), Format::GcpFlow) => {
                gcp_flow::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Network(c), Format::AzureFlow) => {
                azure_flow::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Network(c), Format::Netflow) => {
                netflow::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Workload(c), Format::K8sAudit) => {
                k8s_audit::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Syscall(c), Format::Strace) => {
                strace::parse(reader, notes, &mut |event| c.add(event))
            }
            (Collector::Syscall(c), Format::Auditd) => {
                auditd::parse(reader, notes, &mut |event| c.add(event))
            }
            _ => unreachable!("format and collector kinds are matched before parsing"),
        }
    }

    fn subjects(&self) -> &BTreeMap<String, u64> {
        match self {
            Collector::Api(c) => c.subjects(),
            Collector::Network(c) => c.subjects(),
            Collector::Syscall(c) => c.subjects(),
            Collector::Workload(c) => c.subjects(),
        }
    }

    /// What a subject is called for this kind of log.
    fn subject_noun(&self) -> &'static str {
        match self {
            Collector::Api(_) => cloud::SUBJECT,
            Collector::Network(_) => network::SUBJECT,
            Collector::Syscall(_) => syscalls::SUBJECT,
            Collector::Workload(_) => workloads::SUBJECT,
        }
    }

    fn describe(&self, subjects: &[String], options: &Common) -> Result<String> {
        Ok(match self {
            Collector::Api(c) => cloud::describe(&c.behavior(subjects)),
            Collector::Network(c) => network::describe(&c.behavior(subjects, &options.local)?),
            Collector::Syscall(c) => syscalls::describe(&c.behavior(subjects)),
            Collector::Workload(c) => workloads::describe(&c.behavior(subjects)),
        })
    }

    fn policy(
        &self,
        policy: Policy,
        subjects: &[String],
        options: &Generate,
    ) -> Result<(Value, Vec<String>)> {
        match self {
            Collector::Api(c) => {
                let behavior = c.behavior(subjects);
                if behavior.granted(options.include_denied).is_empty() {
                    return Err(Error(
                        "every call in the log was refused, so there is nothing to grant; \
                         --include-denied grants what was refused"
                            .to_string(),
                    ));
                }
                Ok(match policy {
                    Policy::GcpRole => cloud::gcp::policy(&behavior, options.include_denied),
                    Policy::AzureRole => cloud::azure::policy(&behavior, options.max_resources),
                    Policy::K8sRbac => cloud::kubernetes::policy(
                        &behavior,
                        options.include_denied,
                        options.max_resources,
                    ),
                    _ => {
                        cloud::aws::policy(&behavior, options.include_denied, options.max_resources)
                    }
                })
            }
            Collector::Network(c) => {
                let behavior = c.behavior(subjects, &options.common.local)?;
                Ok(match policy {
                    Policy::GcpFirewall => network::gcp::policy(&behavior, options.max_peers),
                    Policy::AzureNsg => network::azure::policy(&behavior, options.max_peers)?,
                    _ => network::aws::policy(&behavior, options.max_peers),
                })
            }
            Collector::Syscall(c) => syscalls::policy(
                &c.behavior(subjects),
                options.default_action,
                options.arch,
                &options.allow,
            ),
            Collector::Workload(c) => workloads::admission::policy(
                &c.behavior(subjects),
                &options.validation_action,
                options.max_images,
            ),
        }
    }
}

/// Parse every input into one collector. Inputs may mix formats (an strace
/// capture plus an audit log) but not kinds of behaviour. Also returns the
/// first format read, which decides the default policy, and all of them.
fn collect(options: &Common, notes: &mut Notes) -> Result<(Collector, Format, BTreeSet<Format>)> {
    let wanted = options.policy.map(Policy::kind);
    let fields = if options.fields.is_empty() {
        Vec::new()
    } else {
        aws_flow::field_names(&options.fields).map_err(Error)?
    };
    let mut collector: Option<(Format, String, Collector)> = None;
    let mut formats = BTreeSet::new();
    for input in expand(&options.logs)? {
        let named = |error: io::Error| Error(format!("{}: {error}", input.name));
        let head = match options.format {
            Some(_) => None,
            None => Some(input.head().map_err(named)?),
        };
        if head.as_deref().is_some_and(saved::sniff) {
            let refused = |error: String| Error(format!("{}: {error}", input.name));
            let saved = saved::read(&mut *input.open().map_err(named)?).map_err(refused)?;
            let what = format!("saved {} behaviour", saved.provider.name());
            let kind = Kind::Api(saved.provider);
            let into = admit(&mut collector, &input.name, saved.formats[0], kind, what)?;
            let Collector::Api(into) = into else {
                unreachable!("admitted as API behaviour")
            };
            saved.feed(into, notes).map_err(refused)?;
            formats.extend(saved.formats);
            continue;
        }
        let detected = options
            .format
            .or_else(|| head.as_deref().and_then(Format::detect));
        // Fields are only named for a log that has lost its header, which
        // is also what makes it undetectable.
        let assumed = (!fields.is_empty()).then_some(Format::AwsFlow);
        let Some(format) = detected.or(assumed) else {
            notes.add(format!(
                "{}: unrecognised format, skipped (see --format)",
                input.name
            ));
            continue;
        };
        // A log that can be read more than one way is read the way the
        // requested policy needs.
        let kind = wanted
            .filter(|kind| format.offers(*kind))
            .unwrap_or(format.kind());
        let what = format!("{} log", format.name());
        let into = admit(&mut collector, &input.name, format, kind, what)?;
        formats.insert(format);
        into.feed(format, &mut *input.open().map_err(named)?, &fields, notes)
            .map_err(named)?;
    }
    match collector {
        Some((first, _, collector)) => Ok((collector, first, formats)),
        None => Err(Error("no readable logs given".to_string())),
    }
}

/// The collector for a `kind` of behaviour, made by the first input and
/// refusing any later one of another kind. `what` names the input's
/// contents for that refusal: `cloudtrail log`, `saved aws behaviour`.
fn admit<'a>(
    slot: &'a mut Option<(Format, String, Collector)>,
    name: &str,
    format: Format,
    kind: Kind,
    what: String,
) -> Result<&'a mut Collector> {
    let (_, first, collector) =
        slot.get_or_insert_with(|| (format, what.clone(), Collector::new(kind)));
    if collector.kind() != kind {
        let article = if what.ends_with(" log") { "a " } else { "" };
        return Err(Error(format!(
            "{name} is {article}{what}, which cannot be combined with the {first} before it; \
             run petrify once per kind of log"
        )));
    }
    Ok(collector)
}

/// The subjects the patterns select; `None` when the user has to decide.
fn choose(subjects: &BTreeMap<String, u64>, patterns: &[String]) -> Result<Option<Vec<String>>> {
    if patterns.is_empty() {
        let only = (subjects.len() == 1).then(|| subjects.keys().cloned().collect());
        return Ok(only);
    }
    let mut chosen = BTreeSet::new();
    for pattern in patterns {
        let matched: Vec<&String> = subjects
            .keys()
            .filter(|subject| matches(pattern, subject))
            .collect();
        if matched.is_empty() {
            return Err(Error(format!(
                "--subject {pattern:?} matches nothing. Seen:\n{}",
                subject_table(subjects, "subject")
            )));
        }
        chosen.extend(matched.into_iter().cloned());
    }
    Ok(Some(chosen.into_iter().collect()))
}

/// A pattern with `*` or `?` is a glob over the whole subject; anything else
/// matches as a substring, so `-s orders-api` finds the role's full ARN.
fn matches(pattern: &str, subject: &str) -> bool {
    if !pattern.contains(['*', '?']) {
        return subject.contains(pattern);
    }
    fn glob(pattern: &[char], text: &[char]) -> bool {
        match (pattern.split_first(), text.split_first()) {
            (None, None) => true,
            (Some((&'*', rest)), _) => {
                glob(rest, text) || (!text.is_empty() && glob(pattern, &text[1..]))
            }
            (Some((&'?', rest)), Some((_, tail))) => glob(rest, tail),
            (Some((p, rest)), Some((t, tail))) => p == t && glob(rest, tail),
            _ => false,
        }
    }
    let (pattern, subject): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), subject.chars().collect());
    glob(&pattern, &subject)
}

/// Subjects with their event counts, busiest first.
fn subject_table(subjects: &BTreeMap<String, u64>, noun: &str) -> String {
    let mut rows: Vec<(&String, &u64)> = subjects.iter().collect();
    rows.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
    let mut lines = vec![format!("  {:>9}  {noun}", "events")];
    lines.extend(
        rows.iter()
            .map(|(subject, count)| format!("  {:>9}  {subject}", commas(**count))),
    );
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn subject_patterns_are_substrings_unless_they_glob() {
        let role = "arn:aws:iam::111122223333:role/orders-api";
        assert!(matches("orders-api", role));
        assert!(matches("*", role));
        assert!(matches("arn:*:role/orders-*", role));
        assert!(matches("*role/orders-ap?", role));
        assert!(!matches("orders-*", role)); // a glob covers the whole subject
        assert!(!matches("billing", role));
        assert!(matches("*", ""));
    }

    #[test]
    fn choosing_needs_a_pattern_only_when_there_are_several() {
        let one = BTreeMap::from([("a".to_string(), 1)]);
        let two = BTreeMap::from([("app".to_string(), 1), ("runc".to_string(), 2)]);
        let pick = |patterns: &[&str]| {
            let patterns: Vec<String> = patterns.iter().map(|p| p.to_string()).collect();
            choose(&two, &patterns)
        };
        assert_eq!(choose(&one, &[]).unwrap(), Some(vec!["a".to_string()]));
        assert_eq!(pick(&[]).unwrap(), None);
        assert_eq!(pick(&["run"]).unwrap(), Some(vec!["runc".to_string()]));
        assert_eq!(pick(&["app", "runc", "app"]).unwrap().unwrap().len(), 2);
        assert_eq!(pick(&["*"]).unwrap().unwrap().len(), 2);
        assert!(
            pick(&["app", "nobody"])
                .unwrap_err()
                .0
                .contains("\"nobody\" matches nothing")
        );
    }
}
