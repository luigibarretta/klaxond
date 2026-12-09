//! `burst` grouping strategy: leading edge immediate, the rest batched.
//!
//! The first event from a source after a quiet period is delivered at once
//! through the normal path (criticals keep their emergency receipt). Every
//! further event of that source inside `window_s` is queued and delivered as
//! ONE follow-up message listing them all. The follow-up carries
//! `emergency=false`: it summarises a burst (typically many Healthchecks
//! deadmen missing their pings because of one common cause) and must not
//! start a retry loop that the individual recoveries could never close.
//! Queued recoveries still reconcile emergency receipts immediately.

use super::SubmitInput;
use super::persistence::{clear_persisted, persist_item};
use super::render::highest_severity;
use crate::config::{DedupSetting, RuntimeConfig};
use crate::delivery::{deliver, grouping_bypass_rule};
use crate::parsers::Parts;
use crate::state::{AppState, DedupItem};
use crate::util::now_epoch;
use std::collections::HashMap;
use std::time::Duration;

pub const STRATEGY: &str = "burst";
/// Lines listed in one follow-up message.
const MAX_LINES: usize = 25;

/// Returns true when the event was queued (the caller must not deliver it).
pub(super) async fn submit(state: &AppState, setting: &DedupSetting, input: SubmitInput) -> bool {
    if input.severity == "critical" && !setting.override_critical {
        return false;
    }
    if grouping_bypass_rule(setting, &input.parts, &input.common_labels).is_some() {
        return false;
    }
    let source = input.source.clone();
    {
        let mut d = state.dedup.lock().await;
        if !d.timer_active.get(&source).copied().unwrap_or(false) {
            d.timer_active.insert(source.clone(), true);
            spawn_flush(state, &source, setting.window_s);
            // Leading edge: delivered now by the caller.
            return false;
        }
    }
    let resolved = input.severity.eq_ignore_ascii_case("resolved");
    if resolved {
        // A recovery is a control signal: close the matching receipt now even
        // though its display waits for the follow-up message.
        crate::emergency::prepare(
            state,
            "resolved",
            &input.parts,
            &input.common_labels,
            &source,
        )
        .await;
    }
    let item = DedupItem {
        ts: now_epoch(),
        source: source.clone(),
        severity: input.severity,
        payload: input.payload,
        parts: input.parts,
        common_labels: input.common_labels,
        with_cascade: input.with_cascade,
        dedup_key: String::new(),
    };
    let mut d = state.dedup.lock().await;
    d.queues
        .entry(source.clone())
        .or_default()
        .push(item.clone());
    persist_item(state, &source, &item);
    true
}

fn spawn_flush(state: &AppState, source: &str, window_s: u64) {
    let state = state.clone();
    let source = source.to_string();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(window_s.max(1))).await;
        flush(&state, &source).await;
    });
}

/// Ends the burst of `source`, delivering the follow-up when anything queued.
pub async fn flush(state: &AppState, source: &str) {
    let items = {
        let mut d = state.dedup.lock().await;
        d.timer_active.insert(source.to_string(), false);
        let items = d
            .queues
            .entry(source.to_string())
            .or_default()
            .drain(..)
            .collect::<Vec<_>>();
        clear_persisted(state, source);
        items
    };
    if items.is_empty() {
        return;
    }
    let (severity, parts, window_s) = state.with_cfg(|cfg| {
        let window_s = cfg.dedup.get(source).map(|s| s.window_s).unwrap_or(0);
        let severity = highest_severity(&items);
        (
            severity.clone(),
            render(cfg, source, &severity, &items, window_s),
            window_s,
        )
    });
    let labels = HashMap::from([
        ("alertname".to_string(), format!("{source} burst")),
        ("component".to_string(), source.to_string()),
        ("emergency".to_string(), "false".to_string()),
    ]);
    let (ok, channel) = deliver(state, &severity, parts, true, labels, source).await;
    tracing::info!(
        source,
        events = items.len(),
        window_s,
        ok,
        channel = %channel,
        "burst follow-up delivered"
    );
}

fn render(
    cfg: &RuntimeConfig,
    source: &str,
    severity: &str,
    items: &[DedupItem],
    window_s: u64,
) -> Parts {
    let mut lines: Vec<(String, usize)> = Vec::new();
    for item in items {
        match lines
            .iter_mut()
            .find(|(title, _)| *title == item.parts.title)
        {
            Some((_, count)) => *count += 1,
            None => lines.push((item.parts.title.clone(), 1)),
        }
    }
    let mut body = lines
        .iter()
        .take(MAX_LINES)
        .map(|(title, count)| match count {
            1 => format!("• {title}"),
            n => format!("• {title} (×{n})"),
        })
        .collect::<Vec<_>>();
    if lines.len() > MAX_LINES {
        body.push(format!("… +{} more", lines.len() - MAX_LINES));
    }
    let source_label = super::render::source_label(source);
    Parts {
        title: format!(
            "{} {source_label}: {} more event{} within {window_s}s",
            cfg.icon(severity),
            items.len(),
            if items.len() == 1 { "" } else { "s" }
        ),
        body: body.join("\n"),
        tags: vec![cfg.tag_prefix(severity), source.into(), "grouped".into()],
        actions: vec![],
        priority: if severity == "resolved" {
            "low".into()
        } else {
            cfg.priority(severity)
        },
        alertname: format!("{source} burst"),
        skip_snooze: false,
        render_slug: None,
        render_panel: None,
        render_instance: String::new(),
        attach_url: None,
        ntfy_sequence_id: None,
        emergency_ack_url: None,
        emergency_ack_token: None,
    }
}
