//! `[maintenance]`: planned maintenance windows controlled by a trusted
//! producer (Blackstart) through labels on ordinary ingest events. A missing
//! section means "enabled with the defaults below"; it holds nothing until a
//! control source opens a window.

use crate::util::toml_get;
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;

/// Matches the label `label` against `regex`; a match is always delivered.
#[derive(Clone, Debug)]
pub struct AlwaysDeliverMatcher {
    pub label: String,
    pub regex: Regex,
}

#[derive(Clone, Debug)]
pub struct MaintenanceConfig {
    pub enabled: bool,
    pub control_sources: Vec<String>,
    pub hold_sources: Vec<String>,
    pub max_seconds: u64,
    pub expiry_grace_seconds: u64,
    pub always_deliver: Vec<AlwaysDeliverMatcher>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawMaintenance {
    enabled: bool,
    control_sources: Vec<String>,
    hold_sources: Vec<String>,
    max_seconds: u64,
    expiry_grace_seconds: u64,
    always_deliver: Vec<RawMatcher>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMatcher {
    label: String,
    regex: String,
}

impl Default for RawMaintenance {
    fn default() -> Self {
        Self {
            enabled: true,
            control_sources: vec!["blackstart".into()],
            hold_sources: ["grafana", "uptime-kuma", "healthchecks", "blackstart"]
                .map(String::from)
                .to_vec(),
            max_seconds: 21_600,
            expiry_grace_seconds: 300,
            always_deliver: vec![RawMatcher {
                label: "component".into(),
                regex: "^(security|security-monitoring)$".into(),
            }],
        }
    }
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        compile(RawMaintenance::default()).expect("default maintenance regexes are valid")
    }
}

impl MaintenanceConfig {
    /// Upper bound of an accepted window, counted from the open control.
    pub fn max_window_seconds(&self) -> u64 {
        self.max_seconds.saturating_add(self.expiry_grace_seconds)
    }

    pub fn is_control_source(&self, source: &str) -> bool {
        self.control_sources.iter().any(|s| s == source)
    }

    pub fn is_hold_source(&self, source: &str) -> bool {
        self.hold_sources.iter().any(|s| s == source)
    }
}

/// Reads `[maintenance]`; an invalid section (bad type, unknown key, bad
/// regex) fails the load, exactly like other invalid policy sections.
pub(crate) fn read_maintenance(toml: &toml::Value) -> Result<MaintenanceConfig> {
    let raw = match toml_get(toml, &["maintenance"]) {
        Some(value) => value
            .clone()
            .try_into::<RawMaintenance>()
            .context("invalid [maintenance] section")?,
        None => RawMaintenance::default(),
    };
    compile(raw)
}

fn compile(raw: RawMaintenance) -> Result<MaintenanceConfig> {
    anyhow::ensure!(raw.max_seconds > 0, "maintenance.max_seconds must be > 0");
    let always_deliver = raw
        .always_deliver
        .into_iter()
        .map(|m| {
            anyhow::ensure!(
                !m.label.trim().is_empty(),
                "maintenance.always_deliver label must not be empty"
            );
            let regex = Regex::new(&m.regex)
                .with_context(|| format!("maintenance.always_deliver regex for {}", m.label))?;
            Ok(AlwaysDeliverMatcher {
                label: m.label,
                regex,
            })
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(MaintenanceConfig {
        enabled: raw.enabled,
        control_sources: raw.control_sources,
        hold_sources: raw.hold_sources,
        max_seconds: raw.max_seconds,
        expiry_grace_seconds: raw.expiry_grace_seconds,
        always_deliver,
    })
}

#[cfg(test)]
mod tests {
    use super::read_maintenance;

    fn parse(text: &str) -> anyhow::Result<super::MaintenanceConfig> {
        read_maintenance(&toml::from_str::<toml::Value>(text).unwrap())
    }

    #[test]
    fn missing_section_uses_contract_defaults() {
        let cfg = parse("[server]\nport = 8181\n").unwrap();
        assert!(cfg.enabled);
        assert_eq!(cfg.control_sources, vec!["blackstart"]);
        assert_eq!(
            cfg.hold_sources,
            vec!["grafana", "uptime-kuma", "healthchecks", "blackstart"]
        );
        assert_eq!(cfg.max_seconds, 21_600);
        assert_eq!(cfg.expiry_grace_seconds, 300);
        assert_eq!(cfg.always_deliver.len(), 1);
        assert_eq!(cfg.always_deliver[0].label, "component");
        assert!(cfg.always_deliver[0].regex.is_match("security-monitoring"));
        assert!(!cfg.always_deliver[0].regex.is_match("securityx"));
    }

    #[test]
    fn partial_section_keeps_other_defaults() {
        let cfg = parse("[maintenance]\nhold_sources = [\"grafana\"]\n").unwrap();
        assert_eq!(cfg.hold_sources, vec!["grafana"]);
        assert_eq!(cfg.control_sources, vec!["blackstart"]);
        assert_eq!(cfg.always_deliver.len(), 1);
    }

    #[test]
    fn invalid_regex_and_unknown_keys_fail_the_load() {
        let bad_regex = "[[maintenance.always_deliver]]\nlabel = \"component\"\nregex = \"(\"\n";
        assert!(parse(bad_regex).is_err());
        assert!(parse("[maintenance]\nhold_source = [\"grafana\"]\n").is_err());
        assert!(parse("[maintenance]\nmax_seconds = 0\n").is_err());
    }
}
