//! `[resume_guard]`: recognise that Klaxond itself was frozen, suspended or
//! offline (a wall-clock gap between its own heartbeats) and protect the
//! operator from the replay burst that follows. A missing section means
//! "enabled with the defaults below".
//!
//! `never_suppress` is also the exemption list of every `match_all`
//! inhibition (for example `cluster-wide-restart`): power, Blackstart and
//! storage alerts must reach the operator whatever else is muted.

use super::maintenance::AlwaysDeliverMatcher;
use crate::util::toml_get;
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct ResumeConfig {
    pub enabled: bool,
    /// Minimum heartbeat gap, in seconds, that counts as a freeze/outage.
    pub gap_seconds: u64,
    /// How long flapping notifications are held after the resume.
    pub hold_seconds: u64,
    /// How long a recovery held during the window keeps its identity: a
    /// non-critical re-fire inside this period is a continuation, not news.
    pub continuation_seconds: u64,
    pub hold_sources: Vec<String>,
    /// Sources whose criticals are still held (deadman/probe DOWNs flap after
    /// a freeze); still firing at the end of the hold, they are re-delivered
    /// as normal criticals. Every other critical passes immediately.
    pub hold_critical_sources: Vec<String>,
    pub never_suppress: Vec<AlwaysDeliverMatcher>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawResume {
    enabled: bool,
    gap_seconds: u64,
    hold_seconds: u64,
    continuation_seconds: u64,
    hold_sources: Vec<String>,
    hold_critical_sources: Vec<String>,
    never_suppress: Vec<RawMatcher>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatcher {
    label: String,
    regex: String,
}

fn matcher(label: &str, regex: &str) -> RawMatcher {
    RawMatcher {
        label: label.into(),
        regex: regex.into(),
    }
}

impl Default for RawResume {
    fn default() -> Self {
        Self {
            enabled: true,
            gap_seconds: 300,
            hold_seconds: 600,
            continuation_seconds: 7_200,
            hold_sources: ["grafana", "healthchecks", "uptime-kuma"]
                .map(String::from)
                .to_vec(),
            hold_critical_sources: ["healthchecks", "uptime-kuma"].map(String::from).to_vec(),
            never_suppress: vec![
                matcher(
                    "component",
                    "^(ups|nut|power|blackstart|zfs|smartctl|hardware|storage|storage-integrity|disk|encryption|security|security-monitoring)$",
                ),
                matcher("maintenance_bypass", "(?i)^true$"),
                matcher("never_suppress", "(?i)^true$"),
                matcher(
                    "alertname",
                    r"(?i)(\bups\b|\bnut\b|blackstart|\bzfs\b|smartctl|\bdisk\b|homelab silent)",
                ),
            ],
        }
    }
}

impl Default for ResumeConfig {
    fn default() -> Self {
        compile(RawResume::default()).expect("default resume regexes are valid")
    }
}

impl ResumeConfig {
    pub fn is_hold_source(&self, source: &str) -> bool {
        self.hold_sources.iter().any(|s| s == source)
    }

    /// True when a critical from `source` is held (and replayed at the end).
    pub fn holds_critical_from(&self, source: &str) -> bool {
        self.hold_critical_sources.iter().any(|s| s == source)
    }

    /// True when the labels name a power, Blackstart, storage or explicitly
    /// protected alert that no hold or broad inhibition may swallow.
    pub fn never_suppress_matches(&self, labels: &HashMap<String, String>) -> bool {
        self.never_suppress.iter().any(|m| {
            labels
                .get(&m.label)
                .is_some_and(|value| m.regex.is_match(value))
        })
    }
}

/// Reads `[resume_guard]`; an invalid section fails the load like the other
/// policy sections.
pub(crate) fn read_resume(toml: &toml::Value) -> Result<ResumeConfig> {
    let raw = match toml_get(toml, &["resume_guard"]) {
        Some(value) => value
            .clone()
            .try_into::<RawResume>()
            .context("invalid [resume_guard] section")?,
        None => RawResume::default(),
    };
    compile(raw)
}

fn compile(raw: RawResume) -> Result<ResumeConfig> {
    anyhow::ensure!(
        raw.gap_seconds >= 60,
        "resume_guard.gap_seconds must be >= 60"
    );
    anyhow::ensure!(
        raw.hold_seconds > 0,
        "resume_guard.hold_seconds must be > 0"
    );
    let never_suppress = raw
        .never_suppress
        .into_iter()
        .map(|m| {
            anyhow::ensure!(
                !m.label.trim().is_empty(),
                "resume_guard.never_suppress label must not be empty"
            );
            let regex = Regex::new(&m.regex)
                .with_context(|| format!("resume_guard.never_suppress regex for {}", m.label))?;
            Ok(AlwaysDeliverMatcher {
                label: m.label,
                regex,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ResumeConfig {
        enabled: raw.enabled,
        gap_seconds: raw.gap_seconds,
        hold_seconds: raw.hold_seconds,
        continuation_seconds: raw.continuation_seconds,
        hold_sources: raw.hold_sources,
        hold_critical_sources: raw.hold_critical_sources,
        never_suppress,
    })
}

#[cfg(test)]
mod tests {
    use super::read_resume;
    use std::collections::HashMap;

    fn parse(text: &str) -> anyhow::Result<super::ResumeConfig> {
        read_resume(&toml::from_str::<toml::Value>(text).unwrap())
    }

    fn labels(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn missing_section_uses_contract_defaults() {
        let cfg = parse("[server]\nport = 8181\n").unwrap();
        assert!(cfg.enabled);
        assert_eq!((cfg.gap_seconds, cfg.hold_seconds), (300, 600));
        assert_eq!(cfg.continuation_seconds, 7_200);
        assert_eq!(
            cfg.hold_sources,
            vec!["grafana", "healthchecks", "uptime-kuma"]
        );
    }

    #[test]
    fn never_suppress_covers_power_blackstart_and_storage() {
        let cfg = parse("").unwrap();
        for protected in [
            labels(&[("component", "blackstart"), ("alertname", "x")]),
            labels(&[("component", "zfs")]),
            labels(&[("component", "smartctl")]),
            labels(&[("component", "ups")]),
            labels(&[("maintenance_bypass", "true")]),
            labels(&[("never_suppress", "TRUE")]),
            labels(&[("alertname", "NUT no comm")]),
            labels(&[("alertname", "Host disk usage critical")]),
        ] {
            assert!(cfg.never_suppress_matches(&protected), "{protected:?}");
        }
        for ordinary in [
            labels(&[
                ("component", "dev-tools"),
                ("alertname", "Developer tool update available"),
            ]),
            labels(&[
                ("component", "host"),
                ("alertname", "systemd unit entered failed state"),
            ]),
            labels(&[("alertname", "semaphore-alert-grafana-down")]),
            labels(&[("alertname", "Renovate security fix pending")]),
        ] {
            assert!(!cfg.never_suppress_matches(&ordinary), "{ordinary:?}");
        }
    }

    #[test]
    fn invalid_values_fail_the_load() {
        assert!(parse("[resume_guard]\ngap_seconds = 10\n").is_err());
        assert!(parse("[resume_guard]\nhold_seconds = 0\n").is_err());
        assert!(parse("[resume_guard]\nunknown = 1\n").is_err());
        let bad = "[[resume_guard.never_suppress]]\nlabel = \"component\"\nregex = \"(\"\n";
        assert!(parse(bad).is_err());
    }
}
