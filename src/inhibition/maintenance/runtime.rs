//! AppState glue for maintenance windows: control handling, the hold check,
//! digest bookkeeping, metrics and the expiry-without-close warning.

use super::{
    ControlEffect, ControlParse, ControlVerb, MaintenanceWindow, apply_control, hold_decision,
    parse_control, take_expired,
};
use crate::parsers::Parts;
use crate::state::{AppState, lock_mutex};
use crate::util::now_epoch;
use serde_json::{Value, json};
use std::collections::HashMap;

pub const ACTIVE_GAUGE: &str = "klaxond_maintenance_window_active";
pub const HELD_COUNTER: &str = "klaxond_maintenance_held_total";
pub const METRIC_HELP: [(&str, &str); 2] = [
    (
        ACTIVE_GAUGE,
        "1 while a maintenance window is open and not expired.",
    ),
    (
        HELD_COUNTER,
        "Events held (ledgered as suppressed) by a maintenance window, per source.",
    ),
];

/// What the ingest pipeline must do with an event after control handling.
#[derive(Debug, PartialEq)]
pub enum ControlOutcome {
    /// No control labels (or not from a control source): continue as usual.
    NotControl,
    /// A valid silent `open`: ledger as suppressed, do not deliver.
    Silent,
    /// Deliver normally; for a `close`, `digest` is appended to the body.
    /// Invalid controls also land here (fail-open).
    Deliver { digest: Option<String> },
}

/// Parses and (unless `dry_run`) applies the maintenance control carried by
/// an event. Invalid controls are logged and the event is treated normally.
pub fn handle_control(
    state: &AppState,
    source: &str,
    labels: &HashMap<String, String>,
    dry_run: bool,
) -> ControlOutcome {
    let now = now_epoch();
    let control = match state.with_cfg(|cfg| parse_control(&cfg.maintenance, source, labels, now)) {
        ControlParse::NotControl => return ControlOutcome::NotControl,
        ControlParse::Invalid(reason) => {
            tracing::warn!(source = %source, reason = %reason, "ignoring invalid maintenance control; delivering the event normally");
            return ControlOutcome::Deliver { digest: None };
        }
        ControlParse::Valid(control) => control,
    };
    let is_open = matches!(control.verb, ControlVerb::Open { .. });
    let silent = is_open && control.silent;
    if dry_run {
        return if silent {
            ControlOutcome::Silent
        } else {
            ControlOutcome::Deliver { digest: None }
        };
    }
    let effect = apply_control(
        &mut lock_mutex(&state.maintenance, "maintenance"),
        &control,
        now,
    );
    refresh_gauge(state);
    log_effect(&control.id, &effect);
    match effect {
        ControlEffect::Closed { digest } => ControlOutcome::Deliver {
            digest: Some(digest),
        },
        _ if silent => ControlOutcome::Silent,
        _ => ControlOutcome::Deliver { digest: None },
    }
}

fn log_effect(id: &str, effect: &ControlEffect) {
    match effect {
        ControlEffect::Opened => tracing::info!(id, "maintenance window opened"),
        ControlEffect::Refreshed => tracing::debug!(id, "maintenance window refreshed"),
        ControlEffect::Replaced { previous } => {
            tracing::info!(id, previous = %previous, "maintenance window replaced")
        }
        ControlEffect::Closed { .. } => tracing::info!(id, "maintenance window closed"),
        ControlEffect::CloseIgnored => {
            tracing::info!(
                id,
                "maintenance close for a window that is not open; delivering"
            )
        }
    }
}

/// `suppressed_by` (`maintenance-<id>`) when the event must be held.
pub fn hold_match(
    state: &AppState,
    source: &str,
    labels: &HashMap<String, String>,
) -> Option<String> {
    let now = now_epoch();
    let window = lock_mutex(&state.maintenance, "maintenance");
    state.with_cfg(|cfg| hold_decision(&cfg.maintenance, window.as_ref(), source, labels, now))
}

/// A held event, as tracked for the window digest.
pub struct HeldEvent<'a> {
    pub suppressor: &'a str,
    pub source: &'a str,
    pub identity: &'a str,
    pub title: &'a str,
    pub resolved: bool,
}

pub fn record_held(state: &AppState, held: HeldEvent<'_>) {
    if let Some(window) = lock_mutex(&state.maintenance, "maintenance")
        .as_mut()
        .filter(|w| w.suppressor() == held.suppressor)
    {
        window.record_held(held.source, held.identity, held.title, held.resolved);
    }
    state.metric_inc(HELD_COUNTER, &[("source", held.source)], 1);
}

pub fn refresh_gauge(state: &AppState) {
    let now = now_epoch();
    let active = lock_mutex(&state.maintenance, "maintenance")
        .as_ref()
        .is_some_and(|w| w.is_active(now));
    state.metric_set(ACTIVE_GAUGE, &[], if active { 1.0 } else { 0.0 });
}

pub fn maintenance_status(state: &AppState) -> Value {
    let now = now_epoch();
    let window = lock_mutex(&state.maintenance, "maintenance")
        .as_ref()
        .map(|w| w.status_json(now));
    state.with_cfg(|cfg| {
        let m = &cfg.maintenance;
        json!({
            "enabled": m.enabled,
            "control_sources": m.control_sources,
            "hold_sources": m.hold_sources,
            "max_seconds": m.max_seconds,
            "expiry_grace_seconds": m.expiry_grace_seconds,
            "always_deliver": m.always_deliver.iter().map(|a| json!({"label": a.label, "regex": a.regex.as_str()})).collect::<Vec<_>>(),
            "window": window,
        })
    })
}

/// Periodic tick: a window past its expiry without a close is dropped and
/// ONE warning carrying the digest is delivered.
pub async fn expiry_tick(state: &AppState) {
    let expired = take_expired(
        &mut lock_mutex(&state.maintenance, "maintenance"),
        now_epoch(),
    );
    refresh_gauge(state);
    let Some(window) = expired else {
        return;
    };
    tracing::warn!(id = %window.id, "maintenance window expired without a close");
    let (severity, parts, labels) = state.with_cfg(|cfg| expiry_message(cfg, &window));
    let (ok, channel) =
        crate::delivery::deliver(state, &severity, parts, false, labels, "klaxond").await;
    if !ok {
        tracing::error!(id = %window.id, channel = %channel, "maintenance expiry warning was not delivered");
    }
}

fn expiry_message(
    cfg: &crate::config::RuntimeConfig,
    window: &MaintenanceWindow,
) -> (String, Parts, HashMap<String, String>) {
    // Never escalate: a critical here could open an emergency receipt.
    let severity = "warning";
    let parts = Parts {
        title: format!("Maintenance window {} expired without a close", window.id),
        body: format!(
            "Maintenance window {} expired without a close; normal notifications resumed.\n\n{}",
            window.id,
            window.digest()
        ),
        tags: vec![severity.to_string(), "maintenance".into()],
        actions: vec![],
        priority: cfg.priority(severity),
        alertname: "MaintenanceWindowExpired".into(),
        skip_snooze: false,
        render_slug: None,
        render_panel: None,
        render_instance: String::new(),
        attach_url: None,
        ntfy_sequence_id: None,
        emergency_ack_url: None,
        emergency_ack_token: None,
    };
    let labels = HashMap::from([
        ("alertname".to_string(), parts.alertname.clone()),
        ("component".to_string(), "klaxond".to_string()),
        ("maintenance_id".to_string(), window.id.clone()),
    ]);
    (severity.to_string(), parts, labels)
}
