use super::super::{json_response, parse_query, text};
use crate::config::RuntimeConfig;
use crate::dedup;
use crate::parsers::{Parts, parse_source};
use crate::state::AppState;
use axum::body::{Body, Bytes};
use axum::http::{Response, StatusCode};
use axum::response::IntoResponse;
use serde_json::{Value, json};
use std::collections::HashMap;

mod labels;

use self::labels::common_labels;

pub(super) struct IngestRoute {
    pub(super) source: String,
    pub(super) severity: String,
    pub(super) qs: HashMap<String, String>,
}

pub(super) enum IngestRouteError {
    NotFound,
    UnknownSeverity(String),
}

pub(super) struct DeliveryCandidate {
    pub(super) severity: String,
    pub(super) parts: Parts,
    pub(super) with_cascade: bool,
    pub(super) common_labels: HashMap<String, String>,
}

pub(super) fn ingest_route(
    path: &str,
    full_path: &str,
    cfg: &RuntimeConfig,
) -> Result<IngestRoute, IngestRouteError> {
    let Some(source) = ingest_source(path, cfg) else {
        return Err(IngestRouteError::NotFound);
    };
    let severity = path.rsplit('/').next().unwrap_or("").to_ascii_lowercase();
    Ok(IngestRoute {
        source,
        severity,
        qs: parse_query(full_path),
    })
}

pub(super) fn ingest_route_error_response(err: IngestRouteError) -> Response<Body> {
    match err {
        IngestRouteError::NotFound => StatusCode::NOT_FOUND.into_response(),
        IngestRouteError::UnknownSeverity(severity) => text(
            StatusCode::BAD_REQUEST,
            &format!("unknown severity {severity} (no topic handles it)"),
        ),
    }
}

fn ingest_source(path: &str, cfg: &RuntimeConfig) -> Option<String> {
    if let Some(source) = [
        ("/webhook/", "grafana"),
        ("/beszel/", "beszel"),
        ("/healthchecks/", "healthchecks"),
        ("/uptime-kuma/", "uptime-kuma"),
        ("/wud/", "wud"),
        ("/authentik/", "authentik"),
        ("/shelfmark/", "shelfmark"),
        ("/prowlarr/", "prowlarr"),
        ("/decypharr/", "decypharr"),
        ("/pve/", "pve"),
        ("/blackstart/", "blackstart"),
        ("/github/", "github"),
        ("/revaulter/", "revaulter"),
    ]
    .iter()
    .find_map(|(prefix, source)| path.starts_with(prefix).then_some(*source))
    {
        return Some(source.to_string());
    }
    let mut segments = path.strip_prefix("/ingest/")?.split('/');
    let source = segments.next()?;
    let severity = segments.next()?;
    if source.is_empty()
        || severity.is_empty()
        || segments.next().is_some()
        || cfg.custom_ingest_source(source).is_none()
    {
        return None;
    }
    Some(source.to_string())
}

pub(super) fn parse_ingest_payload(body: &Bytes) -> serde_json::Result<Value> {
    if body.is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_slice(body)
}

pub(super) fn dry_run_requested(qs: &HashMap<String, String>, payload: &Value) -> bool {
    qs.get("dry_run")
        .map(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false)
        || payload
            .get("_klaxond_dry_run")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

pub(super) fn suppressed_ingest_response(
    state: &AppState,
    source: &str,
    severity: &str,
    labels: &HashMap<String, String>,
    reason: String,
    dry_run: bool,
) -> Response<Body> {
    let title = labels
        .get("alertname")
        .or_else(|| labels.get("host"))
        .cloned()
        .unwrap_or_else(|| "alert".into());
    let (suppressed_by, channel) = suppression_detail(&reason, dry_run);
    state.log_delivery(source, severity, &title, channel, &suppressed_by);
    if dry_run {
        return json_response(json!({
            "dry_run": true,
            "would_send": false,
            "reason": reason,
            "suppressed_by": suppressed_by,
            "title": title,
        }));
    }
    text(StatusCode::OK, &format!("suppressed by {reason}"))
}

fn suppression_detail(reason: &str, dry_run: bool) -> (String, &'static str) {
    if let Some(rest) = reason.strip_prefix("ack-snoozed-") {
        return (
            rest.to_string(),
            if dry_run {
                "dry-run-ack-snoozed"
            } else {
                "ack-snoozed"
            },
        );
    }
    if let Some(rest) = reason.strip_prefix("scheduled-mute-") {
        return (
            rest.to_string(),
            if dry_run {
                "dry-run-scheduled-mute"
            } else {
                "scheduled-mute"
            },
        );
    }
    if let Some(rest) = reason.strip_prefix("inhibited-by-") {
        return (
            rest.to_string(),
            if dry_run {
                "dry-run-suppressed"
            } else {
                "suppressed"
            },
        );
    }
    (
        reason.to_string(),
        if dry_run {
            "dry-run-suppressed"
        } else {
            "suppressed"
        },
    )
}

pub(super) fn delivery_candidate(
    state: &AppState,
    source: &str,
    severity: &str,
    payload: &Value,
    normalized_labels: &HashMap<String, String>,
) -> DeliveryCandidate {
    let (severity, parts, with_cascade) = state.with_cfg(|cfg| {
        let (severity, parts) = parse_source(source, payload, severity, cfg);
        let with_cascade = if source == "grafana" {
            cfg.cascade_default
        } else {
            true
        };
        (severity, parts, with_cascade)
    });
    let mut common_labels = common_labels(source, payload);
    for (key, value) in normalized_labels {
        common_labels
            .entry(key.clone())
            .or_insert_with(|| value.clone());
    }
    DeliveryCandidate {
        severity,
        parts,
        with_cascade,
        common_labels,
    }
}

pub(super) fn dry_run_delivery_response(
    state: &AppState,
    source: &str,
    delivery: DeliveryCandidate,
    reason: String,
) -> Response<Body> {
    state.log_delivery(
        source,
        &delivery.severity,
        &delivery.parts.title,
        "dry-run",
        "",
    );
    json_response(json!({
        "dry_run": true,
        "would_send": true,
        "reason": reason,
        "source": source,
        "severity": delivery.severity,
        "with_cascade": delivery.with_cascade,
        "parsed": delivery.parts.public_json(),
    }))
}

pub(super) async fn maybe_buffer_dedup(
    state: &AppState,
    source: &str,
    payload: &Value,
    delivery: &DeliveryCandidate,
) -> bool {
    source != "pve"
        && dedup::submit(
            state,
            dedup::SubmitInput {
                source: source.to_string(),
                severity: delivery.severity.clone(),
                payload: payload.clone(),
                parts: delivery.parts.clone(),
                common_labels: delivery.common_labels.clone(),
                with_cascade: delivery.with_cascade,
            },
        )
        .await
}

pub(super) async fn reconcile_inhibited_emergencies(state: &AppState, dry_run: bool, reason: &str) {
    // A newly firing inhibition source may arrive after dependent emergencies
    // have already been delivered. Reconcile them immediately: Alertmanager
    // suppresses future target webhooks but does not send a synthetic resolved
    // callback for the receipts Klaxond already owns.
    if !dry_run && reason == "source" {
        let closed = crate::emergency::reconcile_inhibited(state).await;
        if closed > 0 {
            tracing::info!(
                closed,
                "terminalized emergencies covered by inhibition source"
            );
        }
    }
}

#[cfg(test)]
#[path = "pipeline_tests.rs"]
mod tests;
