//! Live (non dry-run) dispatch of an accepted ingest event.

use super::super::text;
use super::deferral;
use super::pipeline::{DeliveryCandidate, maybe_buffer_dedup};
use crate::delivery::deliver;
use crate::state::AppState;
use axum::body::Body;
use axum::http::{Response, StatusCode};

/// Live (non dry-run) dispatch: a cancellable deferral, the dedup buffer, or
/// immediate delivery.
pub(super) async fn defer_buffer_or_deliver(
    state: &AppState,
    source: &str,
    payload: &serde_json::Value,
    delivery: DeliveryCandidate,
) -> Response<Body> {
    if let Some(request) = deferral::defer_request(payload) {
        tracing::info!(source = %source, key = %request.key, seconds = request.seconds, "deferring notification");
        deferral::schedule(state, source.to_string(), delivery, request);
        return text(StatusCode::ACCEPTED, "deferred (cancellable)");
    }
    if maybe_buffer_dedup(state, source, payload, &delivery).await {
        return text(StatusCode::ACCEPTED, "buffered (dedup window)");
    }
    deliver_candidate(state, source, delivery).await
}

pub(super) async fn deliver_candidate(
    state: &AppState,
    source: &str,
    delivery: DeliveryCandidate,
) -> Response<Body> {
    let (ok, channel) = deliver(
        state,
        &delivery.severity,
        delivery.parts,
        delivery.with_cascade,
        delivery.common_labels,
        source,
    )
    .await;
    if channel == "repeat-suppressed" {
        text(StatusCode::OK, "suppressed duplicate (repeat cooldown)")
    } else if channel == "emergency-coalesced" {
        text(StatusCode::OK, "coalesced into active emergency receipt")
    } else if ok {
        text(StatusCode::OK, &format!("delivered via {channel}"))
    } else {
        text(
            StatusCode::BAD_GATEWAY,
            &format!("all channels failed ({channel})"),
        )
    }
}
