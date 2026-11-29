//! End-to-end ingest tests for maintenance windows: real payloads built with
//! the application-event SDK go through `ingest`, the ledger and delivery.

use super::test_support::{
    active_emergencies, event, last_ledger, next_push, post, setup, window_open,
};
use crate::state::lock_mutex;
use axum::http::StatusCode;
use klaxond_protocol::{Event, Severity, Status};

fn open_event(id: &str, silent: bool) -> Event {
    let expires = (crate::util::now_epoch() as i64 + 3_600).to_string();
    let silent = if silent { "true" } else { "false" };
    event(
        "maintenance hold",
        Severity::Info,
        Status::Firing,
        &[
            ("klaxond_maintenance", "open"),
            ("maintenance_id", id),
            ("maintenance_expires_at", &expires),
            ("klaxond_maintenance_silent", silent),
        ],
    )
}

fn close_event(id: &str) -> Event {
    event(
        "Power maintenance ended",
        Severity::Info,
        Status::Firing,
        &[
            ("klaxond_maintenance", "close"),
            ("maintenance_id", id),
            ("maintenance_bypass", "true"),
        ],
    )
}

fn grafana(title: &str, status: Status) -> Event {
    event(title, Severity::Critical, status, &[("host", "nas-01")])
}

#[tokio::test]
async fn silent_open_is_ledgered_as_control_and_not_delivered() {
    let (_tmp, state, mut ntfy) = setup().await;
    let (status, text) = post(
        &state,
        "blackstart",
        "blackstart",
        &open_event("pm-1", true),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{text}");
    let row = last_ledger(&state);
    assert_eq!(
        (row.channel.as_str(), row.suppressed_by.as_str()),
        ("suppressed", "maintenance-control")
    );
    assert!(window_open(&state));
    assert!(
        ntfy.try_recv().is_err(),
        "a silent control must not be pushed"
    );
}

#[tokio::test]
async fn held_critical_is_suppressed_and_never_creates_an_emergency() {
    let (_tmp, state, _ntfy) = setup().await;
    post(
        &state,
        "blackstart",
        "blackstart",
        &open_event("pm-1", true),
    )
    .await;
    let (status, _) = post(
        &state,
        "webhook",
        "grafana",
        &grafana("Jellyfin down", Status::Firing),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let row = last_ledger(&state);
    assert_eq!(
        (row.channel.as_str(), row.suppressed_by.as_str()),
        ("suppressed", "maintenance-pm-1")
    );
    assert_eq!(active_emergencies(&state), 0);
    // Control: once the window is closed the same alert opens an emergency.
    post(&state, "blackstart", "blackstart", &close_event("pm-1")).await;
    post(
        &state,
        "webhook",
        "grafana",
        &grafana("Jellyfin down", Status::Firing),
    )
    .await;
    assert_eq!(active_emergencies(&state), 1);
}

#[tokio::test]
async fn close_is_delivered_with_the_digest_appended() {
    let (_tmp, state, mut ntfy) = setup().await;
    post(
        &state,
        "blackstart",
        "blackstart",
        &open_event("pm-1", true),
    )
    .await;
    post(
        &state,
        "webhook",
        "grafana",
        &grafana("Jellyfin down", Status::Firing),
    )
    .await;
    post(
        &state,
        "webhook",
        "grafana",
        &grafana("Immich down", Status::Firing),
    )
    .await;
    post(
        &state,
        "webhook",
        "grafana",
        &grafana("Immich down", Status::Resolved),
    )
    .await;
    let blackstart = event(
        "phase partially completed",
        Severity::Warning,
        Status::Firing,
        &[],
    );
    post(&state, "blackstart", "blackstart", &blackstart).await;
    let (status, text) = post(&state, "blackstart", "blackstart", &close_event("pm-1")).await;
    assert_eq!(status, StatusCode::OK, "{text}");
    assert!(!window_open(&state));
    let pushed = next_push(&mut ntfy).await;
    assert!(pushed.contains("Power maintenance ended body"), "{pushed}");
    assert!(
        pushed.contains("Held during maintenance: 4 notification(s) (grafana 3, blackstart 1)."),
        "{pushed}"
    );
    assert!(pushed.contains("Jellyfin down"), "{pushed}");
    assert!(pushed.contains("phase partially completed"), "{pushed}");
    let still_firing = pushed.split("Still firing:").nth(1).unwrap_or_default();
    assert!(!still_firing.contains("Immich down"), "{pushed}");
    assert!(ntfy.try_recv().is_err(), "only the close was pushed");
}

#[tokio::test]
async fn invalid_control_and_foreign_control_are_treated_normally() {
    let (_tmp, state, _ntfy) = setup().await;
    let mut invalid = open_event("pm-1", true);
    invalid
        .labels
        .insert("maintenance_expires_at".into(), "1".into());
    post(&state, "blackstart", "blackstart", &invalid).await;
    assert!(!window_open(&state));
    assert_ne!(last_ledger(&state).channel, "suppressed");
    post(&state, "webhook", "grafana", &open_event("pm-2", true)).await;
    assert!(!window_open(&state), "grafana is not a control source");
}

#[tokio::test]
async fn expiry_without_close_emits_exactly_one_warning() {
    let (_tmp, state, mut ntfy) = setup().await;
    post(
        &state,
        "blackstart",
        "blackstart",
        &open_event("pm-1", true),
    )
    .await;
    post(
        &state,
        "webhook",
        "grafana",
        &grafana("Jellyfin down", Status::Firing),
    )
    .await;
    if let Some(window) = lock_mutex(&state.maintenance, "maintenance").as_mut() {
        window.expires_at = crate::util::now_epoch() - 1.0;
    }
    crate::inhibition::maintenance::expiry_tick(&state).await;
    crate::inhibition::maintenance::expiry_tick(&state).await;
    let pushed = next_push(&mut ntfy).await;
    assert!(pushed.starts_with("POST /warning-topic"), "{pushed}");
    assert!(
        pushed.contains("expired without a close; normal notifications resumed."),
        "{pushed}"
    );
    assert!(
        pushed.contains("Held during maintenance: 1 notification(s) (grafana 1)."),
        "{pushed}"
    );
    assert!(!window_open(&state));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(ntfy.try_recv().is_err(), "exactly one expiry warning");
    // After expiry nothing is held any more.
    post(
        &state,
        "webhook",
        "grafana",
        &grafana("After expiry", Status::Firing),
    )
    .await;
    assert_ne!(last_ledger(&state).suppressed_by, "maintenance-pm-1");
}
