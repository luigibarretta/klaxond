//! Parsing of the maintenance control labels carried by an ingest event.

use super::{LABEL_EXPIRES_AT, LABEL_ID, LABEL_SILENT, LABEL_VERB};
use crate::config::MaintenanceConfig;
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq)]
pub enum ControlVerb {
    Open { expires_at: f64 },
    Close,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Control {
    pub id: String,
    pub verb: ControlVerb,
    pub silent: bool,
}

#[derive(Debug, PartialEq)]
pub enum ControlParse {
    NotControl,
    Invalid(String),
    Valid(Control),
}

pub(super) fn label_is_true(labels: &HashMap<String, String>, key: &str) -> bool {
    labels
        .get(key)
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
}

pub(super) fn control_verb_label<'a>(
    cfg: &MaintenanceConfig,
    source: &str,
    labels: &'a HashMap<String, String>,
) -> Option<&'a str> {
    if !cfg.enabled || !cfg.is_control_source(source) {
        return None;
    }
    labels
        .get(LABEL_VERB)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

fn valid_window_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':'))
}

/// Parses the control labels of an event from `source`. Labels from a source
/// outside `control_sources` are not a control at all.
pub fn parse_control(
    cfg: &MaintenanceConfig,
    source: &str,
    labels: &HashMap<String, String>,
    now: f64,
) -> ControlParse {
    let Some(verb) = control_verb_label(cfg, source, labels) else {
        return ControlParse::NotControl;
    };
    let id = labels.get(LABEL_ID).map(|v| v.trim()).unwrap_or("");
    if !valid_window_id(id) {
        return ControlParse::Invalid("missing or malformed maintenance_id".into());
    }
    let verb = match verb.to_ascii_lowercase().as_str() {
        "open" => match open_expiry(cfg, labels, now) {
            Ok(expires_at) => ControlVerb::Open { expires_at },
            Err(reason) => return ControlParse::Invalid(reason),
        },
        "close" => ControlVerb::Close,
        _ => return ControlParse::Invalid("unknown klaxond_maintenance verb".into()),
    };
    ControlParse::Valid(Control {
        id: id.to_string(),
        verb,
        silent: label_is_true(labels, LABEL_SILENT),
    })
}

fn open_expiry(
    cfg: &MaintenanceConfig,
    labels: &HashMap<String, String>,
    now: f64,
) -> Result<f64, String> {
    let requested = labels
        .get(LABEL_EXPIRES_AT)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .ok_or_else(|| "missing or non-integer maintenance_expires_at".to_string())?;
    let requested = requested as f64;
    if requested <= now {
        return Err("maintenance_expires_at is not in the future".into());
    }
    Ok(requested.min(now + cfg.max_window_seconds() as f64))
}
