//! Planned maintenance windows (e.g. a deliberate power cut).
//!
//! A control source (Blackstart) opens and closes one in-memory window with
//! labels on ordinary ingest events. While the window is active, events from
//! the hold sources are recorded as suppressed (`maintenance-<id>`) instead of
//! being delivered, so they never create emergencies, repeats or dedup
//! batches. The close event carries a digest of what was held. Every invalid
//! control is ignored and the event is treated normally (fail-open).

use crate::config::MaintenanceConfig;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

mod control;
mod runtime;

pub use self::control::{Control, ControlParse, ControlVerb, parse_control};
use self::control::{control_verb_label, label_is_true};

pub use self::runtime::{
    ACTIVE_GAUGE, ControlOutcome, HELD_COUNTER, HeldEvent, METRIC_HELP, expiry_tick,
    handle_control, hold_match, maintenance_status, record_held, refresh_gauge,
};

pub const LABEL_VERB: &str = "klaxond_maintenance";
pub const LABEL_ID: &str = "maintenance_id";
pub const LABEL_EXPIRES_AT: &str = "maintenance_expires_at";
pub const LABEL_SILENT: &str = "klaxond_maintenance_silent";
pub const LABEL_BYPASS: &str = "maintenance_bypass";
/// `suppressed_by` of a silent control event in the delivery ledger.
pub const CONTROL_SUPPRESSOR: &str = "maintenance-control";
/// Titles listed in the "Still firing" part of a digest.
const DIGEST_MAX_TITLES: usize = 20;
/// Distinct firing identities tracked per window (bounds memory).
const MAX_TRACKED_FIRING: usize = 2_000;

#[derive(Debug, PartialEq)]
pub enum ControlEffect {
    Opened,
    Refreshed,
    Replaced { previous: String },
    Closed { digest: String },
    CloseIgnored,
}

#[derive(Clone, Debug)]
pub struct MaintenanceWindow {
    pub id: String,
    pub opened_at: f64,
    pub expires_at: f64,
    held_total: u64,
    held_by_source: BTreeMap<String, u64>,
    /// (incident identity, title) of held items whose latest status is firing,
    /// in first-held order.
    firing: Vec<(String, String)>,
    untracked_firing: u64,
}

impl MaintenanceWindow {
    pub fn new(id: &str, opened_at: f64, expires_at: f64) -> Self {
        Self {
            id: id.to_string(),
            opened_at,
            expires_at,
            held_total: 0,
            held_by_source: BTreeMap::new(),
            firing: Vec::new(),
            untracked_firing: 0,
        }
    }

    pub fn is_active(&self, now: f64) -> bool {
        now < self.expires_at
    }

    pub fn suppressor(&self) -> String {
        format!("maintenance-{}", self.id)
    }

    /// Records one held event. `identity` is the emergency incident
    /// fingerprint, so a held resolved clears the matching held firing item.
    pub fn record_held(&mut self, source: &str, identity: &str, title: &str, resolved: bool) {
        self.held_total += 1;
        *self.held_by_source.entry(source.to_string()).or_insert(0) += 1;
        let known = self.firing.iter().position(|(id, _)| id == identity);
        match (resolved, known) {
            (true, Some(idx)) => {
                self.firing.remove(idx);
            }
            (false, Some(idx)) => self.firing[idx].1 = title.to_string(),
            (false, None) if self.firing.len() < MAX_TRACKED_FIRING => {
                self.firing.push((identity.to_string(), title.to_string()));
            }
            (false, None) => self.untracked_firing += 1,
            (true, None) => {}
        }
    }

    pub fn held_total(&self) -> u64 {
        self.held_total
    }

    fn still_firing_count(&self) -> u64 {
        self.firing.len() as u64 + self.untracked_firing
    }

    /// `Held during maintenance: N notification(s) (grafana 41, ...).`
    /// followed by `Still firing: <titles> (+K more).` or `Still firing: none.`
    pub fn digest(&self) -> String {
        let mut sources = self.held_by_source.iter().collect::<Vec<_>>();
        sources.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let breakdown = sources
            .iter()
            .map(|(source, count)| format!("{source} {count}"))
            .collect::<Vec<_>>()
            .join(", ");
        let mut text = format!(
            "Held during maintenance: {} notification(s)",
            self.held_total
        );
        if !breakdown.is_empty() {
            text.push_str(&format!(" ({breakdown})"));
        }
        text.push_str(".\nStill firing: ");
        if self.still_firing_count() == 0 {
            text.push_str("none.");
            return text;
        }
        let shown = self
            .firing
            .iter()
            .take(DIGEST_MAX_TITLES)
            .map(|(_, title)| title.as_str())
            .collect::<Vec<_>>();
        text.push_str(&shown.join("; "));
        let more = self.still_firing_count() - shown.len() as u64;
        if more > 0 {
            text.push_str(&format!(" (+{more} more)"));
        }
        text.push('.');
        text
    }

    pub fn status_json(&self, now: f64) -> Value {
        json!({
            "id": self.id,
            "active": self.is_active(now),
            "opened_at": self.opened_at,
            "expires_at": self.expires_at,
            "expires_in_seconds": (self.expires_at - now).max(0.0) as i64,
            "held_total": self.held_total,
            "held_by_source": self.held_by_source,
            "still_firing": self.still_firing_count(),
        })
    }
}

/// Applies a valid control to the single window slot.
pub fn apply_control(
    window: &mut Option<MaintenanceWindow>,
    control: &Control,
    now: f64,
) -> ControlEffect {
    match &control.verb {
        ControlVerb::Open { expires_at } => match window {
            Some(current) if current.id == control.id => {
                current.expires_at = *expires_at;
                ControlEffect::Refreshed
            }
            Some(current) => {
                let previous = current.id.clone();
                *current = MaintenanceWindow::new(&control.id, now, *expires_at);
                ControlEffect::Replaced { previous }
            }
            None => {
                *window = Some(MaintenanceWindow::new(&control.id, now, *expires_at));
                ControlEffect::Opened
            }
        },
        ControlVerb::Close => match window.take_if(|w| w.id == control.id) {
            Some(closed) => ControlEffect::Closed {
                digest: closed.digest(),
            },
            None => ControlEffect::CloseIgnored,
        },
    }
}

/// Returns the `suppressed_by` value when the event must be held.
pub fn hold_decision(
    cfg: &MaintenanceConfig,
    window: Option<&MaintenanceWindow>,
    source: &str,
    labels: &HashMap<String, String>,
    now: f64,
) -> Option<String> {
    let window = window.filter(|w| cfg.enabled && w.is_active(now))?;
    if !cfg.is_hold_source(source)
        || label_is_true(labels, LABEL_BYPASS)
        || control_verb_label(cfg, source, labels).is_some()
    {
        return None;
    }
    let always = cfg.always_deliver.iter().any(|m| {
        labels
            .get(&m.label)
            .is_some_and(|value| m.regex.is_match(value))
    });
    (!always).then(|| window.suppressor())
}

/// Removes and returns a window whose expiry has passed.
pub fn take_expired(window: &mut Option<MaintenanceWindow>, now: f64) -> Option<MaintenanceWindow> {
    window.take_if(|w| !w.is_active(now))
}

#[cfg(test)]
mod tests;
