//! Ingest-side maintenance window handling: silent controls, the hold rule and
//! the digest appended to the closing event.

use super::pipeline::{DeliveryCandidate, suppressed_ingest_response};
use crate::inhibition::maintenance::{
    CONTROL_SUPPRESSOR, ControlOutcome, HeldEvent, handle_control, hold_match, record_held,
};
use crate::state::AppState;
use axum::body::Body;
use axum::http::Response;
use std::collections::HashMap;

/// Event metadata shared by the maintenance steps of one ingest request.
pub(super) struct IngestEvent<'a> {
    pub(super) source: &'a str,
    pub(super) severity: &'a str,
    pub(super) labels: &'a HashMap<String, String>,
    pub(super) dry_run: bool,
}

impl<'a> IngestEvent<'a> {
    pub(super) fn new(
        source: &'a str,
        severity: &'a str,
        labels: &'a HashMap<String, String>,
        dry_run: bool,
    ) -> Self {
        Self {
            source,
            severity,
            labels,
            dry_run,
        }
    }
}

/// Applies a maintenance control. `Err` carries the response of a silent
/// control (ledgered as suppressed by `maintenance-control`, not delivered);
/// `Ok` carries the digest to append when the event closes a window.
pub(super) fn control(
    state: &AppState,
    event: &IngestEvent<'_>,
) -> Result<Option<String>, Box<Response<Body>>> {
    match handle_control(state, event.source, event.labels, event.dry_run) {
        ControlOutcome::NotControl => Ok(None),
        ControlOutcome::Deliver { digest } => Ok(digest),
        ControlOutcome::Silent => Err(Box::new(suppressed_ingest_response(
            state,
            event.source,
            event.severity,
            event.labels,
            format!("inhibited-by-{CONTROL_SUPPRESSOR}"),
            event.dry_run,
        ))),
    }
}

/// Holds the event when an active window covers it: it is ledgered as
/// suppressed by `maintenance-<id>` and never reaches dedup, deferral, repeat
/// suppression or emergency creation. A held recovery still terminalizes a
/// matching emergency opened before the window, as it would have when delivered.
pub(super) async fn hold(
    state: &AppState,
    event: &IngestEvent<'_>,
    delivery: &DeliveryCandidate,
) -> Option<Response<Body>> {
    let suppressor = hold_match(state, event.source, event.labels)?;
    if !event.dry_run {
        let identity = crate::emergency::incident_fingerprint(
            event.source,
            &delivery.parts,
            &delivery.common_labels,
        );
        let resolved = delivery.severity == "resolved";
        record_held(
            state,
            HeldEvent {
                suppressor: &suppressor,
                source: event.source,
                identity: &identity,
                title: &delivery.parts.title,
                resolved,
            },
        );
        if resolved {
            // Severity "resolved" only reconciles existing receipts; it can
            // never create one.
            crate::emergency::prepare(
                state,
                "resolved",
                &delivery.parts,
                &delivery.common_labels,
                event.source,
            )
            .await;
        }
    }
    Some(suppressed_ingest_response(
        state,
        event.source,
        event.severity,
        event.labels,
        format!("inhibited-by-{suppressor}"),
        event.dry_run,
    ))
}

/// Appends the window digest to the body of the closing event.
pub(super) fn append_digest(delivery: &mut DeliveryCandidate, digest: Option<String>) {
    if let Some(digest) = digest {
        let body = &mut delivery.parts.body;
        if !body.trim().is_empty() {
            body.push_str("\n\n");
        }
        body.push_str(&digest);
    }
}

#[cfg(test)]
#[path = "maintenance_test_support.rs"]
mod test_support;
#[cfg(test)]
#[path = "maintenance_tests.rs"]
mod tests;
