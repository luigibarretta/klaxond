//! Messages of the resume guard: the summary sent when a gap is detected and
//! the digest sent when the hold window ends. Both carry `emergency=false`:
//! they summarise, they must never start a retry loop of their own.

use super::{HeldItem, Opened, ResumeWindow};
use crate::parsers::Parts;
use std::collections::HashMap;

/// Titles listed per section of the digest.
const MAX_LISTED: usize = 20;
/// A gap at least this long is announced as critical, shorter ones as warning.
const CRITICAL_GAP_SECONDS: f64 = 1_800.0;

pub(super) fn local_time(epoch: f64) -> String {
    chrono::DateTime::from_timestamp(epoch as i64, 0)
        .map(|utc| {
            utc.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M:%S %Z")
                .to_string()
        })
        .unwrap_or_else(|| format!("{epoch:.0}"))
}

pub(super) fn duration(seconds: f64) -> String {
    let total = seconds.max(0.0) as u64;
    let (h, m, s) = (total / 3_600, (total % 3_600) / 60, total % 60);
    match (h, m) {
        (0, 0) => format!("{s}s"),
        (0, _) => format!("{m}m {s}s"),
        _ => format!("{h}h {m}m"),
    }
}

fn parts(title: String, body: String, severity: &str, priority: String) -> Parts {
    Parts {
        title,
        body,
        tags: vec![severity.to_string(), "resume-guard".into()],
        actions: vec![],
        priority,
        alertname: "Homelab silent".into(),
        skip_snooze: true,
        render_slug: None,
        render_panel: None,
        render_instance: String::new(),
        attach_url: None,
        ntfy_sequence_id: None,
        emergency_ack_url: None,
        emergency_ack_token: None,
    }
}

pub(super) fn labels(alertname: &str, window_id: &str) -> HashMap<String, String> {
    HashMap::from([
        ("alertname".to_string(), alertname.to_string()),
        ("component".to_string(), "klaxond".to_string()),
        ("resume_window".to_string(), window_id.to_string()),
        ("emergency".to_string(), "false".to_string()),
        ("never_suppress".to_string(), "true".to_string()),
    ])
}

/// The single message sent as soon as a gap is detected.
pub(super) fn summary(
    opened: &Opened,
    hold_sources: &[String],
    priority: impl Fn(&str) -> String,
) -> (String, Parts) {
    let gap = opened.gap_end - opened.gap_start;
    let severity = if gap >= CRITICAL_GAP_SECONDS {
        "critical"
    } else {
        "warning"
    };
    let title = format!("Homelab silent for {}", duration(gap));
    let body = format!(
        "Klaxond saw no time pass from {} to {}: its host was frozen, suspended or offline, \
         so nothing could be notified in that interval.\n\
         Warning/info notifications from {} are held until {} and then summarised in one digest; \
         criticals are delivered immediately, except Healthchecks/Uptime Kuma DOWNs, which are \
         re-sent as normal alerts if still down when the hold ends. Power/UPS/NUT, Blackstart, \
         storage/ZFS/disk and security alerts are never held.",
        local_time(opened.gap_start),
        local_time(opened.gap_end),
        hold_sources.join(", "),
        local_time(opened.hold_until),
    );
    (
        severity.to_string(),
        parts(title, body, severity, priority(severity)),
    )
}

fn listed(items: &[HeldItem]) -> String {
    let mut lines = items
        .iter()
        .take(MAX_LISTED)
        .map(|i| format!("• {}", i.title))
        .collect::<Vec<_>>();
    if items.len() > MAX_LISTED {
        lines.push(format!("… +{} more", items.len() - MAX_LISTED));
    }
    lines.join("\n")
}

fn held_line(window: &ResumeWindow) -> String {
    let mut sources = window.held_by_source.iter().collect::<Vec<_>>();
    sources.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
    let breakdown = sources
        .iter()
        .map(|(source, count)| format!("{source} {count}"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Held after the {} gap ({} → {}): {} notification(s){}.",
        duration(window.opened.gap_end - window.opened.gap_start),
        local_time(window.opened.gap_start),
        local_time(window.opened.gap_end),
        window.held_total,
        if breakdown.is_empty() {
            String::new()
        } else {
            format!(" ({breakdown})")
        }
    )
}

/// The single message closing a window.
pub(super) fn closing(
    window: &ResumeWindow,
    continuation_seconds: u64,
    priority: impl Fn(&str) -> String,
) -> (String, Parts) {
    // Held criticals still firing are re-sent on their own right after this
    // digest, with their normal ACK: the digest itself never escalates.
    let severity = if window.firing.is_empty() {
        "info"
    } else {
        "warning"
    };
    let mut sections = vec![held_line(window)];
    if window.firing.is_empty() {
        sections.push("Still firing: none.".into());
    } else {
        sections.push(format!(
            "Still firing ({}):\n{}",
            window.firing.len(),
            listed(&window.firing)
        ));
        let replayed = window.firing.iter().filter(|i| i.replay.is_some()).count();
        if replayed > 0 {
            sections.push(format!(
                "{replayed} held critical(s) still down are re-sent now as normal alerts."
            ));
        }
    }
    if !window.recovered.is_empty() {
        sections.push(format!(
            "Reported recovered after the gap, unconfirmed ({}); a warning/info re-fire within {} \
             is a continuation and stays quiet:\n{}",
            window.recovered.len(),
            duration(continuation_seconds as f64),
            listed(&window.recovered)
        ));
    }
    if window.untracked > 0 {
        sections.push(format!("Not itemised: {}.", window.untracked));
    }
    let title = format!(
        "Resume hold ended: {} held, {} still firing",
        window.held_total,
        window.firing.len()
    );
    let body = sections.join("\n\n");
    (
        severity.to_string(),
        parts(title, body, severity, priority(severity)),
    )
}
