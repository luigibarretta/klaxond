//! Helpers for the maintenance ingest tests: an authenticated state with a
//! fake ntfy server, SDK-built events and ledger accessors.

use super::super::ingest;
use crate::config::{NtfyTopic, Paths};
use crate::state::{AppState, lock_mutex};
use axum::body::Bytes;
use axum::http::{HeaderMap, StatusCode};
use klaxond_protocol::{Event, Severity, Status};
use std::collections::BTreeMap;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

const TOKEN: &str = "test-ingest-secret";

pub(super) async fn setup() -> (TempDir, AppState, mpsc::UnboundedReceiver<String>) {
    let tmp = TempDir::new().unwrap();
    let mut paths = Paths::for_root(tmp.path());
    // The shipped defaults, as in production (delivery tiers, topics, dedup).
    paths.default_config =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("klaxond.default.toml");
    let state = AppState::new(paths).unwrap();
    let (base, requests) = fake_ntfy().await;
    let mut cfg = state.cfg();
    let secrets = ["blackstart", "grafana", "uptime-kuma", "healthchecks"]
        .map(|s| (s.to_string(), toml::Value::String(TOKEN.into())));
    let mut ingest_table = toml::map::Map::new();
    ingest_table.insert(
        "secrets".into(),
        toml::Value::Table(secrets.into_iter().collect()),
    );
    cfg.toml
        .as_table_mut()
        .unwrap()
        .insert("ingest".into(), toml::Value::Table(ingest_table));
    cfg.ntfy_url = base;
    cfg.ntfy_topics = ["critical", "warning", "info"]
        .map(|sev| NtfyTopic {
            name: format!("{sev}-topic"),
            token: "ntfy-test-token".into(),
            handles: vec![sev.into()],
        })
        .to_vec();
    cfg.outbound_allowed_cidrs = "127.0.0.0/8, ::1/128".into();
    cfg.emergency.enabled = true;
    state.replace_config(cfg);
    (tmp, state, requests)
}

/// Accepts any number of HTTP requests and forwards each raw request.
async fn fake_ntfy() -> (String, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut buf = Vec::new();
            let mut chunk = [0_u8; 4096];
            while let Ok(n) = stream.read(&mut chunk).await {
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
                if request_complete(&buf) {
                    break;
                }
            }
            let _ = tx.send(String::from_utf8_lossy(&buf).to_string());
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = stream.write_all(reply).await;
        }
    });
    (format!("http://{addr}"), rx)
}

fn request_complete(buf: &[u8]) -> bool {
    let text = String::from_utf8_lossy(buf);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head
        .lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .strip_prefix("content-length:")
                .map(|v| v.trim().parse::<usize>().unwrap_or(0))
        })
        .unwrap_or(0);
    body.len() >= length
}

pub(super) fn event(
    title: &str,
    severity: Severity,
    status: Status,
    labels: &[(&str, &str)],
) -> Event {
    Event {
        kind: "test".into(),
        severity,
        status,
        title: title.into(),
        body: format!("{title} body"),
        occurred_at: "2026-11-29T13:10:00Z".into(),
        dedup_key: None,
        runbook_url: None,
        labels: labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect::<BTreeMap<_, _>>(),
    }
}

pub(super) async fn post(
    state: &AppState,
    route: &str,
    source: &str,
    ev: &Event,
) -> (StatusCode, String) {
    let path = format!("/{route}/{}", ev.severity.as_str());
    let mut headers = HeaderMap::new();
    headers.insert("Authorization", format!("Bearer {TOKEN}").parse().unwrap());
    let body = Bytes::from(serde_json::to_vec(&ev.alertmanager_payload(source)).unwrap());
    let peer = "127.0.0.1:40000".parse().unwrap();
    let response = ingest(state, &path, &path, &headers, body, peer).await;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (status, String::from_utf8_lossy(&bytes).to_string())
}

pub(super) fn last_ledger(state: &AppState) -> crate::history::DeliveryEntry {
    lock_mutex(&state.delivery_log, "delivery log")
        .back()
        .cloned()
        .unwrap()
}

pub(super) fn active_emergencies(state: &AppState) -> usize {
    state
        .history_store()
        .emergencies(Some("active"), 100)
        .unwrap()
        .len()
}

pub(super) fn window_open(state: &AppState) -> bool {
    lock_mutex(&state.maintenance, "maintenance").is_some()
}

/// The next request the fake ntfy received; fails instead of hanging.
pub(super) async fn next_push(ntfy: &mut mpsc::UnboundedReceiver<String>) -> String {
    tokio::time::timeout(std::time::Duration::from_secs(10), ntfy.recv())
        .await
        .expect("no ntfy push within 10 s")
        .expect("fake ntfy stopped")
}
