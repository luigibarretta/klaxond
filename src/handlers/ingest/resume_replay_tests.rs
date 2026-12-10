//! Replay of the 2026-12-09 burst through the real ingest pipeline.
//!
//! The PVE hypervisor was suspended 04:44:47-08:15:56: every guest (Klaxond,
//! Grafana, Alertmanager, Healthchecks) froze and resumed at the same instant.
//! Between 08:15:56 and 08:32 the ledger recorded 66 pushes and 22 events
//! suppressed by a false `cluster-wide-restart`. The fixture is that ledger
//! after the Alertmanager/Grafana changes of the same fix (no false
//! cluster-wide restart, morning-digest items held by Alertmanager, warnings
//! grouped per alertname) plus the real Blackstart critical that the false
//! inhibition had hidden. Here it runs through the resume guard, as it would
//! have with a gap detected at 08:15:56.

use super::super::ingest;
use super::resume_replay_fixture::BURST;
use super::test_support::setup;
use crate::state::lock_mutex;
use crate::util::now_epoch;
use axum::body::Bytes;
use axum::http::HeaderMap;
use serde_json::{Value, json};

const GAP_SECONDS: f64 = 12_669.0;
const HOLD_SECONDS: u32 = 600;
/// 66 pushes in the ledger; the expected bound after the fix.
const EXPECTED_MAX_PUSHES: usize = 30;

fn grafana_payload(
    status: &str,
    severity: &str,
    name: &str,
    hosts: &str,
    component: &str,
) -> Value {
    let alerts = hosts
        .split(',')
        .map(|host| {
            let mut labels = json!({"alertname": name, "severity": severity});
            if !host.is_empty() {
                labels["host"] = json!(host);
            }
            if !component.is_empty() {
                labels["component"] = json!(component);
            }
            json!({"status": status, "labels": labels, "annotations": {"summary": name}})
        })
        .collect::<Vec<_>>();
    let mut common = alerts[0]["labels"].clone();
    if hosts.contains(',') {
        common.as_object_mut().unwrap().remove("host");
    }
    json!({"status": status, "commonLabels": common,
           "commonAnnotations": {"summary": name}, "alerts": alerts})
}

fn request(
    source: &str,
    severity: &str,
    status: &str,
    name: &str,
    hosts: &str,
    component: &str,
) -> (String, Value) {
    match source {
        "healthchecks" => {
            let path = if status == "resolved" {
                "resolved"
            } else {
                severity
            };
            let hc = if status == "resolved" { "up" } else { "down" };
            (
                format!("/healthchecks/{path}"),
                json!({"check": name, "status": hc}),
            )
        }
        "uptime-kuma" => {
            let up = i64::from(status == "resolved");
            (
                format!("/uptime-kuma/{severity}"),
                json!({"heartbeat": {"status": up, "msg": name}, "monitor": {"name": name}, "msg": name}),
            )
        }
        _ => (
            format!("/webhook/{severity}"),
            grafana_payload(status, severity, name, hosts, component),
        ),
    }
}

async fn post(state: &crate::state::AppState, path: &str, payload: &Value) {
    let mut headers = HeaderMap::new();
    headers.insert(
        "Authorization",
        "Bearer test-ingest-secret".parse().unwrap(),
    );
    let body = Bytes::from(serde_json::to_vec(payload).unwrap());
    let response = ingest(
        state,
        path,
        path,
        &headers,
        body,
        "127.0.0.1:40000".parse().unwrap(),
    )
    .await;
    assert!(
        response.status().is_success(),
        "{path}: {}",
        response.status()
    );
}

fn delivered(state: &crate::state::AppState) -> Vec<(String, String)> {
    lock_mutex(&state.delivery_log, "delivery log")
        .iter()
        .filter(|row| row.channel != "suppressed")
        .map(|row| (row.severity.clone(), row.title.clone()))
        .collect()
}

/// The gap summary is delivered in the background: wait for it before the
/// burst (the in-memory ledger is a bounded ring).
async fn wait_for_summary(state: &crate::state::AppState) {
    let mut summary = None;
    for _ in 0..100 {
        summary = delivered(state)
            .into_iter()
            .find(|(_, t)| t.contains("Homelab silent"));
        if summary.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let (severity, title) = summary.expect("gap summary delivered");
    assert_eq!(severity, "critical");
    assert_eq!(title, "Homelab silent for 3h 31m");
    println!("  [critical] {title}");
}

#[tokio::test]
async fn the_2026_12_09_burst_holds_flaps_and_passes_criticals() {
    let (_tmp, state, _ntfy) = setup().await;
    let now = now_epoch();
    let opened = {
        let cfg = state.with_cfg(|cfg| cfg.resume.clone());
        let mut resume = lock_mutex(&state.resume, "resume");
        resume.observe(&cfg, now - GAP_SECONDS);
        resume.observe(&cfg, now)
    };
    assert!(opened.is_some(), "the 3.5 h gap opens the hold");
    crate::inhibition::resume::announce_if_opened(&state, opened);
    wait_for_summary(&state).await;
    let mut expired = false;
    for (offset, source, severity, status, name, hosts, component) in BURST {
        if *offset >= HOLD_SECONDS && !expired {
            // The window ends: the periodic tick delivers the digest.
            if let Some(window) = lock_mutex(&state.resume, "resume").window.as_mut() {
                window.opened.hold_until = now_epoch() - 1.0;
            }
            crate::inhibition::resume::tick(&state).await;
            expired = true;
        }
        let (path, payload) = request(source, severity, status, name, hosts, component);
        post(&state, &path, &payload).await;
    }
    let pushes: Vec<_> = delivered(&state)
        .into_iter()
        .filter(|(_, t)| !t.contains("Homelab silent"))
        .collect();
    println!(
        "AFTER: {} pushes (+1 summary above) for {} events",
        pushes.len(),
        BURST.len()
    );
    for (severity, title) in &pushes {
        println!("  [{severity}] {title}");
    }
    let titles = pushes.iter().map(|(_, t)| t.as_str()).collect::<Vec<_>>();
    let digest = titles
        .iter()
        .position(|t| t.starts_with("Resume hold ended"))
        .expect("one closing digest");
    let before = &titles[..digest];
    // Grafana criticals are immediate; no deadman DOWN reaches the phone
    // during the hold.
    assert!(
        before
            .iter()
            .any(|t| t.contains("Blackstart local UPS evidence"))
    );
    assert!(!before.iter().any(|t| t.contains("HC DOWN")), "{titles:?}");
    // Checks still DOWN when the hold ends are re-sent as normal criticals.
    let replayed = pushes[digest + 1..]
        .iter()
        .filter(|(sev, t)| sev == "critical" && t.contains("HC DOWN"))
        .count();
    assert!(replayed > 0, "{titles:?}");
    assert!(pushes.len() <= EXPECTED_MAX_PUSHES, "{titles:?}");
}

#[tokio::test]
async fn healthchecks_burst_delivers_the_first_and_one_follow_up() {
    let (_tmp, state, _ntfy) = setup().await;
    let mut cfg = state.cfg();
    let hc = cfg
        .dedup
        .get_mut("healthchecks")
        .expect("healthchecks dedup setting");
    hc.enabled = true;
    hc.strategy = "burst".into();
    hc.window_s = 1;
    hc.override_critical = true;
    state.replace_config(cfg);
    for name in ["semaphore-a", "semaphore-b", "semaphore-c"] {
        let (path, payload) = request("healthchecks", "critical", "firing", name, "", "");
        post(&state, &path, &payload).await;
    }
    let (path, payload) = request(
        "healthchecks",
        "critical",
        "resolved",
        "semaphore-b",
        "",
        "",
    );
    post(&state, &path, &payload).await;
    tokio::time::sleep(std::time::Duration::from_millis(1_800)).await;
    let titles = delivered(&state)
        .into_iter()
        .map(|(_, t)| t)
        .collect::<Vec<_>>();
    assert_eq!(titles.len(), 2, "{titles:?}");
    assert!(titles[0].contains("HC DOWN: semaphore-a"), "{titles:?}");
    assert!(
        titles[1].contains("Healthchecks: 3 more events"),
        "{titles:?}"
    );
    let receipts = state
        .history_store()
        .emergencies(Some("active"), 100)
        .unwrap();
    assert_eq!(receipts.len(), 1, "only the leading edge opens a receipt");
}
