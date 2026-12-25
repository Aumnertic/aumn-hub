//! Trilogy Calendar & Agent Federation Bridge (`src/trilogy_bridge/`).
//!
//! Unites `aumn-hub` with `aumn-cal` and `aumn-agent`:
//! - **RFC 5545 `.ics` / iTIP Parser (`ics_parser.rs`)**: Pure-Rust `VEVENT` & `VTODO` extractor
//!   with IANA & Windows `TZID` resolution.
//! - **Bilingual Temporal Extractor (`temporal_extractor.rs`)**: Resolves Chinese & English meeting
//!   spans, relative dates, and deadlines into `aumn-cal` tentative proposals.
//! - **Obligations & Thread Revision Coalescer (`action_commitments.rs`)**: Tracks promises/asks
//!   and supersedes rescheduled proposals in the same thread.
//! - **Transactional `aumn-cal` Outbox & Wire Feed (`cal_outbox_sync.rs`)**: HMAC-SHA256
//!   `x-aumn-signature-256` outbox dispatcher + `GET /v1/trilogy/cal-feed`.
//! - **Bidirectional Feedback & Snooze Engine (`feedback_loop.rs`)**: Clears SLA breach timers on
//!   `aumn-agent` reply/resolve or `aumn-cal` confirmation, plus wake-on-reply snoozing.
//! - **Context Dossier Synthesizer (`dossier.rs`)**: Cross-channel pre-meeting & escalation briefings.
//! - **Trilogy Federation MCP Server (`mcp_tools.rs`)**: `POST /v1/trilogy/mcp` (search/ack/snooze/extract).

pub mod action_commitments;
pub mod cal_outbox_sync;
pub mod dossier;
pub mod feedback_loop;
pub mod ics_parser;
pub mod mcp_tools;
pub mod temporal_extractor;

use axum::{
    Json, Router,
    extract::State,
    routing::{any, delete, get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState, RestJson, RestPath, RestQuery,
    auth::Reader,
    error::{Error, Result},
    json_body, path, query,
};

use cal_outbox_sync::{
    ExtractBatchReport, ExtractBatchRequest, FlushCalOutboxReport, FlushCalOutboxRequest,
    HubCalWirePage,
};
use dossier::ContextDossier;
use feedback_loop::{
    AwakenSnoozesReport, FeedbackReceipt, RecordFeedbackRequest, SnoozeEventRequest, SnoozeRecord,
};

/// Mounts `/v1/trilogy/*` REST and Federation MCP endpoints.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/trilogy/extract", post(extract_endpoint))
        .route("/v1/trilogy/proposals", get(list_proposals))
        .route("/v1/trilogy/outbox/flush", post(flush_outbox))
        .route("/v1/trilogy/cal-feed", get(cal_wire_feed))
        .route("/v1/trilogy/feedback", get(list_feedback).post(record_feedback))
        .route("/v1/trilogy/snooze", get(list_snoozes).post(snooze_event))
        .route("/v1/trilogy/snooze/awaken", post(awaken_snoozes))
        .route("/v1/trilogy/snooze/{event_id}", delete(cancel_snooze))
        .route("/v1/trilogy/dossier/thread/{cluster_id}", get(thread_dossier))
        .route("/v1/trilogy/dossier/sender/{sender}", get(sender_dossier))
        .route("/v1/trilogy/mcp", any(mcp_tools::handle_trilogy_mcp))
}

fn require_write_permission(reader: &Reader, app: &AppState) -> Result<()> {
    if !reader.local && !app.allow_tcp_cursor_writes {
        return Err(Error::forbidden());
    }
    Ok(())
}

async fn extract_endpoint(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<ExtractBatchRequest>,
) -> Result<Json<ExtractBatchReport>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(app.db.trilogy_extract_batch(json_body(input)?).await?))
}

#[derive(Default, Deserialize)]
struct ProposalsQuery {
    status: Option<String>,
    limit: Option<u32>,
}

async fn list_proposals(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<ProposalsQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let proposals = app.db.list_trilogy_proposals(q.status, q.limit).await?;
    Ok(Json(json!({ "proposals": proposals })))
}

async fn flush_outbox(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<FlushCalOutboxRequest>,
) -> Result<Json<FlushCalOutboxReport>> {
    let req = json_body(input)?;
    if req.cal_base_url.is_some() {
        require_write_permission(&reader, &app)?;
    }
    Ok(Json(app.db.flush_trilogy_cal_outbox(req).await?))
}

#[derive(Default, Deserialize)]
struct CalFeedQuery {
    after_id: Option<i64>,
    limit: Option<u32>,
}

async fn cal_wire_feed(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<CalFeedQuery>,
) -> Result<Json<HubCalWirePage>> {
    let q = query(input)?;
    Ok(Json(
        app.db
            .trilogy_cal_wire_feed(q.after_id.unwrap_or(0), q.limit)
            .await?,
    ))
}

#[derive(Default, Deserialize)]
struct FeedbackListQuery {
    event_id: Option<i64>,
    limit: Option<u32>,
}

async fn list_feedback(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<FeedbackListQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let items = app.db.list_trilogy_feedback(q.event_id, q.limit).await?;
    Ok(Json(json!({ "feedback": items })))
}

async fn record_feedback(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<RecordFeedbackRequest>,
) -> Result<Json<FeedbackReceipt>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db.record_trilogy_feedback(json_body(input)?).await?,
    ))
}

#[derive(Default, Deserialize)]
struct SnoozeListQuery {
    state: Option<String>,
    limit: Option<u32>,
}

async fn list_snoozes(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<SnoozeListQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let items: Vec<SnoozeRecord> = app.db.list_snoozes(q.state, q.limit).await?;
    Ok(Json(json!({ "snoozes": items })))
}

async fn snooze_event(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<SnoozeEventRequest>,
) -> Result<Json<SnoozeRecord>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(app.db.snooze_inbox_event(json_body(input)?).await?))
}

#[derive(Default, Deserialize)]
struct AwakenQuery {
    as_of_ms: Option<i64>,
}

async fn awaken_snoozes(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<AwakenQuery>,
) -> Result<Json<AwakenSnoozesReport>> {
    require_write_permission(&reader, &app)?;
    let req = json_body(input)?;
    Ok(Json(app.db.awaken_due_snoozes(req.as_of_ms).await?))
}

async fn cancel_snooze(
    reader: Reader,
    State(app): State<AppState>,
    event_id: RestPath<i64>,
) -> Result<Json<Value>> {
    require_write_permission(&reader, &app)?;
    let cancelled = app.db.cancel_snooze(path(event_id)?).await?;
    Ok(Json(json!({ "ok": true, "cancelled": cancelled })))
}

async fn thread_dossier(
    _: Reader,
    State(app): State<AppState>,
    cluster_id: RestPath<String>,
) -> Result<Json<ContextDossier>> {
    Ok(Json(app.db.compile_thread_dossier(path(cluster_id)?).await?))
}

async fn sender_dossier(
    _: Reader,
    State(app): State<AppState>,
    sender: RestPath<String>,
) -> Result<Json<ContextDossier>> {
    Ok(Json(
        app.db.compile_participant_dossier(path(sender)?).await?,
    ))
}
