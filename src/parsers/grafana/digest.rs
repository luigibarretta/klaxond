//! Morning digest: Alertmanager delivers every alert labelled
//! `delivery=morning-digest` as ONE group once a day. Render it as a list of
//! non-urgent items instead of a single alert with an anonymous title.

use super::{Parts, alert_host, alert_matches_status, object_scalar_cow};
use crate::config::RuntimeConfig;
use serde_json::Value;

pub(super) const MORNING_DIGEST: &str = "morning-digest";
/// Items listed in one digest.
const MAX_ITEMS: usize = 30;

fn item_line(alert: &Value) -> Option<String> {
    let labels = alert.get("labels").and_then(Value::as_object);
    let annotations = alert.get("annotations").and_then(Value::as_object);
    let alertname = object_scalar_cow(labels, "alertname");
    if alertname.is_empty() {
        return None;
    }
    let mut line = format!("• {alertname}");
    if let Some(host) = alert_host(alert) {
        line.push_str(&format!(" — {host}"));
    }
    let summary = object_scalar_cow(annotations, "summary");
    if !summary.is_empty() {
        line.push_str(&format!(": {summary}"));
    }
    Some(line)
}

pub(super) fn morning_digest(payload: &Value, status: &str, cfg: &RuntimeConfig) -> Parts {
    let mut lines = Vec::new();
    if let Some(alerts) = payload.get("alerts").and_then(Value::as_array) {
        for alert in alerts.iter().filter(|a| alert_matches_status(a, status)) {
            if let Some(line) = item_line(alert)
                && !lines.contains(&line)
            {
                lines.push(line);
            }
        }
    }
    let total = lines.len();
    lines.sort();
    let mut body = lines.into_iter().take(MAX_ITEMS).collect::<Vec<_>>();
    if total > MAX_ITEMS {
        body.push(format!("… +{} more", total - MAX_ITEMS));
    }
    if body.is_empty() {
        body.push("No pending items.".into());
    }
    Parts {
        title: format!(
            "🗞️ Morning digest: {total} non-urgent item{}",
            if total == 1 { "" } else { "s" }
        ),
        body: body.join("\n"),
        tags: vec!["newspaper".into(), "digest".into()],
        actions: vec![],
        priority: cfg.priority("info"),
        alertname: "Morning digest".into(),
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

#[cfg(test)]
mod tests {
    use serde_json::json;

    fn cfg() -> crate::config::RuntimeConfig {
        let temp = tempfile::TempDir::new().unwrap();
        crate::config::load_runtime_config(&crate::config::Paths::for_root(temp.path())).unwrap()
    }

    #[test]
    fn lists_every_item_once_with_host_and_summary() {
        let payload = json!({
            "status": "firing",
            "commonLabels": {"delivery": "morning-digest", "severity": "info"},
            "commonAnnotations": {},
            "alerts": [
                {"status": "firing", "labels": {"alertname": "Developer tool update available", "host": "it1-prd-dev-01"},
                 "annotations": {"summary": "codex 1.2 -> 1.3"}},
                {"status": "firing", "labels": {"alertname": "Developer tool update available", "host": "it1-prd-dev-01"},
                 "annotations": {"summary": "codex 1.2 -> 1.3"}},
                {"status": "firing", "labels": {"alertname": "High-risk credential rotation due"},
                 "annotations": {"summary": "vault token"}},
                {"status": "resolved", "labels": {"alertname": "Gone"}, "annotations": {}}
            ]
        });
        let parts = super::super::parse_grafana_payload(&payload, "info", &cfg());
        assert_eq!(parts.title, "🗞️ Morning digest: 2 non-urgent items");
        assert_eq!(parts.alertname, "Morning digest");
        assert!(
            parts
                .body
                .contains("• Developer tool update available — it1-prd-dev-01: codex 1.2 -> 1.3")
        );
        assert!(
            parts
                .body
                .contains("• High-risk credential rotation due: vault token")
        );
        assert!(!parts.body.contains("Gone"));
    }
}
