//! AppState glue of the resume guard: heartbeat, persisted heartbeat across
//! restarts, the hold check, the summary/digest deliveries and metrics.

use super::digest::{closing, labels, summary};
use super::{HeldItem, HoldInput, Opened};
use crate::state::{AppState, lock_mutex};
use crate::util::{atomic_write, now_epoch};
use std::collections::HashMap;
use std::path::PathBuf;

pub const ACTIVE_GAUGE: &str = "klaxond_resume_hold_active";
pub const GAPS_COUNTER: &str = "klaxond_resume_gaps_total";
pub const HELD_COUNTER: &str = "klaxond_resume_held_total";
const LAST_GAP_GAUGE: &str = "klaxond_resume_last_gap_seconds";
pub const METRIC_HELP: [(&str, &str); 4] = [
    (
        ACTIVE_GAUGE,
        "1 while the resume guard holds flapping notifications after a detected gap.",
    ),
    (
        GAPS_COUNTER,
        "Heartbeat gaps (freeze, suspend or outage of Klaxond) detected since start.",
    ),
    (
        HELD_COUNTER,
        "Events held by the resume guard or suppressed as continuations, per source and kind.",
    ),
    (
        LAST_GAP_GAUGE,
        "Length in seconds of the last detected heartbeat gap.",
    ),
];
/// The heartbeat file is rewritten at most this often.
const PERSIST_EVERY_SECONDS: f64 = 60.0;

fn heartbeat_path(state: &AppState) -> PathBuf {
    state.paths.dedup_config.with_file_name("resume-heartbeat")
}

/// Loads the heartbeat persisted by the previous process, so that a restart
/// after a long outage is recognised as a gap on the first beat.
pub fn restore_heartbeat(state: &AppState) {
    let persisted = std::fs::read_to_string(heartbeat_path(state))
        .ok()
        .and_then(|text| text.trim().parse::<f64>().ok())
        .filter(|beat| beat.is_finite() && *beat > 0.0);
    if let Some(beat) = persisted {
        lock_mutex(&state.resume, "resume").last_beat = beat;
    }
}

/// Records a heartbeat and returns the gap when one is detected. Cheap and
/// synchronous: the ingest path calls it before deciding anything.
pub fn observe(state: &AppState) -> Option<Opened> {
    let now = now_epoch();
    let cfg = state.with_cfg(|cfg| cfg.resume.clone());
    let opened = lock_mutex(&state.resume, "resume").observe(&cfg, now);
    if let Some(opened) = &opened {
        tracing::warn!(
            gap_start = opened.gap_start,
            gap_end = opened.gap_end,
            "heartbeat gap detected; resume hold opened"
        );
        state.metric_inc(GAPS_COUNTER, &[], 1);
        state.metric_set(LAST_GAP_GAUGE, &[], opened.gap_end - opened.gap_start);
        state.metric_set(ACTIVE_GAUGE, &[], 1.0);
    }
    opened
}

/// Delivers the gap summary in the background (the caller may be an ingest
/// request that must not wait for the channel cascade).
pub fn announce_if_opened(state: &AppState, opened: Option<Opened>) {
    let Some(opened) = opened else { return };
    let (severity, parts) =
        state.with_cfg(|cfg| summary(&opened, &cfg.resume.hold_sources, |sev| cfg.priority(sev)));
    let labels = labels("Homelab silent", &opened.id);
    let state = state.clone();
    tokio::spawn(async move {
        let (ok, channel) =
            crate::delivery::deliver(&state, &severity, parts, true, labels, "klaxond").await;
        if !ok {
            tracing::error!(channel = %channel, "resume gap summary was not delivered");
        }
    });
}

/// Periodic beat: detect a gap, close an ended window with its digest and
/// persist the heartbeat.
pub async fn tick(state: &AppState) {
    announce_if_opened(state, observe(state));
    let now = now_epoch();
    let cfg = state.with_cfg(|cfg| cfg.resume.clone());
    let (expired, persist) = {
        let mut guard = lock_mutex(&state.resume, "resume");
        let expired = guard.take_expired(&cfg, now);
        let persist = now - guard.last_persist >= PERSIST_EVERY_SECONDS;
        if persist {
            guard.last_persist = now;
        }
        (expired, persist)
    };
    let continuation_seconds = cfg.continuation_seconds;
    if persist
        && let Err(err) = atomic_write(&heartbeat_path(state), format!("{now:.0}\n").as_bytes())
    {
        tracing::warn!("cannot persist the resume heartbeat: {err:#}");
    }
    let Some(window) = expired else { return };
    state.metric_set(ACTIVE_GAUGE, &[], 0.0);
    let (severity, parts) =
        state.with_cfg(|cfg| closing(&window, continuation_seconds, |sev| cfg.priority(sev)));
    let labels = labels("Homelab resume digest", &window.opened.id);
    let (ok, channel) =
        crate::delivery::deliver(state, &severity, parts, true, labels, "klaxond").await;
    if !ok {
        tracing::error!(channel = %channel, "resume hold digest was not delivered");
    }
    replay_still_firing(state, &window).await;
}

/// Held criticals still firing when the hold ends (a Healthchecks check
/// still DOWN) are delivered as normal alerts, with their emergency receipt.
async fn replay_still_firing(state: &AppState, window: &super::ResumeWindow) {
    for replay in window.firing.iter().filter_map(|item| item.replay.clone()) {
        let source = replay.source.clone();
        let (ok, channel) = crate::delivery::deliver(
            state,
            "critical",
            replay.parts,
            replay.with_cascade,
            replay.labels,
            &source,
        )
        .await;
        if !ok {
            tracing::error!(source = %source, channel = %channel, "held critical replay failed");
        }
    }
}

/// Outcome of the resume rule for one event.
#[derive(Debug, PartialEq)]
pub enum ResumeDecision {
    Deliver,
    /// Held by the active window (`resume-<id>`).
    Held(String),
    /// A non-critical re-fire of an identity that was reported recovered
    /// while held: the operator never saw the recovery, so stay quiet.
    Continuation(String),
}

pub fn hold_decision_for(
    state: &AppState,
    source: &str,
    severity: &str,
    identity: &str,
    labels: &HashMap<String, String>,
) -> ResumeDecision {
    let input = HoldInput {
        source,
        severity,
        identity,
        labels,
    };
    let now = now_epoch();
    let cfg = state.with_cfg(|cfg| cfg.resume.clone());
    let suppressor = lock_mutex(&state.resume, "resume").hold_suppressor(&cfg, &input, now);
    match suppressor {
        None => ResumeDecision::Deliver,
        Some(s) if s == super::CONTINUATION_SUPPRESSOR => ResumeDecision::Continuation(s),
        Some(s) => ResumeDecision::Held(s),
    }
}

pub fn record_held(state: &AppState, source: &str, item: HeldItem, resolved: bool) {
    if let Some(window) = lock_mutex(&state.resume, "resume").window.as_mut() {
        window.record(source, item, resolved);
    }
    state.metric_inc(HELD_COUNTER, &[("source", source), ("kind", "held")], 1);
}
