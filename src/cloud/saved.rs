//! Behaviour saved by `show --json`, read back.
//!
//! A saved file is read wherever a log is: alone, beside other saved files,
//! or beside raw logs of the same platform. So last month's behaviour plus
//! this week's logs is one `show` or `generate`, and `show --json` over them
//! writes the two combined. Counts add up and first and last seen widen;
//! nothing else is inferred.

use std::io::BufRead;

use clap::ValueEnum;
use serde_json::Value;

use super::{Collector, Seen};
use crate::events::{Notes, Provider};
use crate::sources::{Format, Kind, timestamp};

/// The version of the saved shape this petrify writes and reads. Fields may
/// be added within a version; a file of a later version is refused.
pub const VERSION: u64 = 1;

/// Whether the start of a file is saved behaviour.
pub fn sniff(head: &str) -> bool {
    head.split("\"petrify\"").skip(1).any(|rest| {
        rest.trim_start()
            .strip_prefix(':')
            .is_some_and(|value| value.trim_start().starts_with("\"behavior\""))
    })
}

/// A saved file, checked but not yet added to a collector.
#[derive(Debug)]
pub struct Saved {
    pub provider: Provider,
    /// The logs the behaviour was read from, which decide what it cannot
    /// show. Never empty.
    pub formats: Vec<Format>,
    document: Value,
}

pub fn read(reader: &mut dyn BufRead) -> Result<Saved, String> {
    let document: Value =
        serde_json::from_reader(reader).map_err(|error| format!("saved behaviour: {error}"))?;
    if document["petrify"] != "behavior" {
        return Err("not saved behaviour (no \"petrify\": \"behavior\")".to_string());
    }
    match document["version"].as_u64() {
        Some(version) if version <= VERSION => {}
        Some(version) => {
            return Err(format!(
                "saved behaviour of version {version}, written by a later petrify; \
                 this one reads version {VERSION}"
            ));
        }
        None => return Err("saved behaviour without a version".to_string()),
    }
    let provider = match document["provider"].as_str() {
        Some(name) => Provider::from_name(name)
            .ok_or_else(|| format!("saved behaviour of an unknown platform: {name}"))?,
        None => return Err("saved behaviour without a provider".to_string()),
    };
    let mut formats = Vec::new();
    for name in document["formats"].as_array().into_iter().flatten() {
        let format = name
            .as_str()
            .and_then(|name| Format::from_str(name, false).ok())
            .filter(|format| format.offers(Kind::Api(provider)))
            .ok_or_else(|| format!("saved behaviour names an unknown log format: {name}"))?;
        formats.push(format);
    }
    if formats.is_empty() {
        return Err("saved behaviour that names no log format".to_string());
    }
    Ok(Saved {
        provider,
        formats,
        document,
    })
}

impl Saved {
    /// Add the saved behaviour to `collector`, and its notes to `notes`: what
    /// was true of the logs it came from is still true of it.
    pub fn feed(&self, collector: &mut Collector, notes: &mut Notes) -> Result<(), String> {
        if collector.provider != self.provider {
            return Err(format!(
                "saved {} behaviour cannot be read as {}",
                self.provider.name(),
                collector.provider.name()
            ));
        }
        for (index, entry) in list(&self.document, "subjects")?.iter().enumerate() {
            let at = format!("subjects[{index}]");
            let subject = string(entry, "subject", &at)?;
            *collector.events.entry(subject.to_string()).or_default() +=
                entry["events"].as_u64().unwrap_or(0);
            let (allowed, denied, calls) = collector.seen.entry(subject.to_string()).or_default();
            for (field, refused, uses) in [("allowed", false, allowed), ("denied", true, denied)] {
                for (index, used) in list(entry, field)?.iter().enumerate() {
                    let at = format!("{at}.{field}[{index}]");
                    let permission = string(used, "permission", &at)?;
                    let target = uses.entry(permission.to_string()).or_default();
                    let mut most = 0;
                    for (index, resource) in list(used, "resources")?.iter().enumerate() {
                        let at = format!("{at}.resources[{index}]");
                        let seen = Seen {
                            count: resource["count"].as_u64().unwrap_or(0),
                            first: time(resource, "first", &at)?,
                            last: time(resource, "last", &at)?,
                        };
                        most = most.max(seen.count);
                        let name = string(resource, "resource", &at)?;
                        target.entry(name.to_string()).or_default().add(seen);
                    }
                    // Without the number of calls, the busiest resource's
                    // count is the most that can be said.
                    *calls.entry((permission.to_string(), refused)).or_default() +=
                        used["calls"].as_u64().unwrap_or(most);
                }
            }
        }
        for note in self.document["notes"].as_array().into_iter().flatten() {
            if let Some(text) = note["note"].as_str() {
                notes.add_times(text, note["count"].as_u64().unwrap_or(1).max(1));
            }
        }
        Ok(())
    }
}

fn list<'a>(value: &'a Value, field: &str) -> Result<&'a Vec<Value>, String> {
    match &value[field] {
        Value::Array(items) => Ok(items),
        Value::Null => Ok(const { &Vec::new() }),
        _ => Err(format!("saved behaviour: {field} is not a list")),
    }
}

fn string<'a>(value: &'a Value, field: &str, at: &str) -> Result<&'a str, String> {
    value[field]
        .as_str()
        .ok_or_else(|| format!("saved behaviour: {at} has no {field}"))
}

fn time(value: &Value, field: &str, at: &str) -> Result<Option<f64>, String> {
    match &value[field] {
        Value::Null => Ok(None),
        Value::String(text) => timestamp(text)
            .map(Some)
            .ok_or_else(|| format!("saved behaviour: {at}.{field} is not a time: {text}")),
        other => Err(format!(
            "saved behaviour: {at}.{field} is not a time: {other}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::testing::call;
    use crate::events::ApiCall;

    fn saved(text: &str) -> Result<Saved, String> {
        read(&mut text.as_bytes())
    }

    #[test]
    fn recognised_by_its_marker() {
        assert!(sniff("{\n  \"petrify\": \"behavior\",\n  \"version\": 1"));
        assert!(sniff("{\"version\":1,\"petrify\":\"behavior\"}"));
        assert!(!sniff("{\"Records\": [{\"eventSource\": \"petrify\"}]}"));
    }

    #[test]
    fn what_is_refused() {
        let later =
            r#"{"petrify":"behavior","version":2,"provider":"aws","formats":["cloudtrail"]}"#;
        assert!(saved(later).unwrap_err().contains("later petrify"));
        let unknown =
            r#"{"petrify":"behavior","version":1,"provider":"aws","formats":["gcp-audit"]}"#;
        assert!(saved(unknown).unwrap_err().contains("unknown log format"));
        let none = r#"{"petrify":"behavior","version":1,"provider":"aws","formats":[]}"#;
        assert!(saved(none).unwrap_err().contains("names no log format"));
        let bad_time = r#"{"petrify":"behavior","version":1,"provider":"aws","formats":["cloudtrail"],
            "subjects":[{"subject":"app","allowed":[{"permission":"s3:GetObject",
            "resources":[{"resource":"*","count":1,"first":"yesterday"}]}]}]}"#;
        let error = saved(bad_time)
            .unwrap()
            .feed(&mut Collector::new(Provider::Aws), &mut Notes::default())
            .unwrap_err();
        assert!(
            error.contains("subjects[0].allowed[0].resources[0].first"),
            "{error}"
        );
        let gcp =
            saved(r#"{"petrify":"behavior","version":1,"provider":"gcp","formats":["gcp-audit"]}"#);
        assert!(
            gcp.unwrap()
                .feed(&mut Collector::new(Provider::Aws), &mut Notes::default())
                .is_err()
        );
    }

    #[test]
    fn saved_behaviour_adds_to_what_is_collected() {
        let mut collector = Collector::new(Provider::Aws);
        collector.add(ApiCall {
            time: Some(100.0),
            ..call("s3:GetObject", "arn:aws:s3:::b/k", false)
        });
        let text = r#"{"petrify":"behavior","version":1,"provider":"aws","formats":["cloudtrail"],
            "subjects":[{"subject":"app","events":4,"allowed":[
                {"permission":"s3:GetObject","resources":[
                    {"resource":"arn:aws:s3:::b/k","count":2,"first":"1970-01-01T00:00:50Z","last":null},
                    {"resource":"arn:aws:s3:::b/j","count":3,"first":null,"last":null}]}]}],
            "notes":[{"note":"skipped a line","count":2}]}"#;
        let mut notes = Notes::default();
        saved(text)
            .unwrap()
            .feed(&mut collector, &mut notes)
            .unwrap();

        assert_eq!(collector.subjects()["app"], 5);
        let behavior = collector.behavior(&["app".to_string()]);
        let seen = behavior.allowed["s3:GetObject"]["arn:aws:s3:::b/k"];
        assert_eq!(
            (seen.count, seen.first, seen.last),
            (3, Some(50.0), Some(100.0))
        );
        // No "calls": the busiest resource's count stands in for it.
        assert_eq!(behavior.calls[&("s3:GetObject".to_string(), false)], 1 + 3);
        assert_eq!(notes.iter().collect::<Vec<_>>(), [("skipped a line", 2)]);
    }
}
