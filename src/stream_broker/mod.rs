//! Real-Time Event Streaming & Consumer Cursor Broker (`src/stream_broker/`).
//!
//! Eliminates `aumn-agent` and `aumn-cal` patrol lag and coordinates reliable competing consumers:
//! - **Monotonic Sequence Ring (`sequence_ring.rs`)**: Hot in-memory ring + `watch`/`broadcast`
//!   instant wakeup notifications fired the microsecond a WAL write commits.
//! - **W3C SSE Change-Feed (`sse_feed.rs`)**: `GET /v1/stream/sse` with `Last-Event-ID` resumption,
//!   server-side filtering, keepalives, and automatic lag `resync_hint` WAL catch-up.
//! - **Zero-Lag Long-Poll (`long_poll.rs`)**: `GET /v1/stream/poll` with race-free watermark sleep.
//! - **Consumer-Group Leases (`consumer_group.rs`)**: Conversation-affinity ordering, visibility
//!   timeout orphan reclamation, and monotonic committed floor advancement.
//! - **Ack / Exponential-Backoff Nack / DLQ (`dlq.rs`)**: Poison-pill quarantine & redrive.
//! - **Backpressure & Priority Shedding (`backpressure.rs`)**: Admission permits & lag directives.
//! - **Shadow Replay Engine (`replay.rs`)**: Isolated point-in-time & range replay sessions.

pub mod backpressure;
pub mod consumer_group;
pub mod dlq;
pub mod long_poll;
pub mod replay;
pub mod sequence_ring;
pub mod sse_feed;

use axum::{
    Json, Router,
    extract::State,
    http::HeaderMap,
    response::Response,
    routing::{get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState, RestJson, RestPath, RestQuery,
    auth::Reader,
    error::{Error, Result},
    inbox::now_ms,
    json_body, path, query,
};

use backpressure::evaluate_consumer_backpressure;
use consumer_group::{
    ClaimBatchRequest, ClaimBatchResponse, ConsumerGroupInfo, ConsumerGroupSpec,
    LeaseHeartbeatRequest, LeaseHeartbeatResponse,
};
use dlq::{
    DlqRedriveRequest, DlqRedriveResponse, GroupAckRequest, GroupAckResponse, GroupNackRequest,
    GroupNackResponse,
};
use long_poll::{LongPollQuery, LongPollResponse, execute_long_poll};
use replay::{
    CreateReplayRequest, ReplaySessionInfo, ReplayStepRequest, ReplayStepResponse,
};
use sse_feed::{SseFeedQuery, open_sse_response};

/// Mounts `/v1/stream/*` real-time push, consumer-group, DLQ, and replay endpoints.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/stream/sse", get(sse_endpoint))
        .route("/v1/stream/poll", get(long_poll_endpoint))
        .route("/v1/stream/status", get(broker_status))
        .route("/v1/stream/backpressure/{consumer}", get(consumer_directive))
        .route("/v1/stream/groups", get(list_groups).post(upsert_group))
        .route("/v1/stream/groups/{group}", get(get_group))
        .route("/v1/stream/groups/{group}/claim", post(claim_batch))
        .route("/v1/stream/groups/{group}/ack", post(ack_batch))
        .route("/v1/stream/groups/{group}/nack", post(nack_item))
        .route("/v1/stream/groups/{group}/heartbeat", post(heartbeat_leases))
        .route(
            "/v1/stream/groups/{group}/dlq",
            get(list_dlq).delete(purge_dlq),
        )
        .route("/v1/stream/groups/{group}/dlq/redrive", post(redrive_dlq))
        .route("/v1/stream/replay", get(list_replays).post(create_replay))
        .route("/v1/stream/replay/{session_id}", get(get_replay))
        .route("/v1/stream/replay/{session_id}/next", post(step_replay))
        .route("/v1/stream/replay/{session_id}/abort", post(abort_replay))
}

fn require_write_permission(reader: &Reader, app: &AppState) -> Result<()> {
    if !reader.local && !app.allow_tcp_cursor_writes {
        return Err(Error::forbidden());
    }
    Ok(())
}

async fn sse_endpoint(
    _: Reader,
    State(app): State<AppState>,
    headers: HeaderMap,
    input: RestQuery<SseFeedQuery>,
) -> Result<Response> {
    open_sse_response(app.db, &headers, query(input)?).await
}

async fn long_poll_endpoint(
    reader: Reader,
    State(app): State<AppState>,
    input: RestQuery<LongPollQuery>,
) -> Result<Json<LongPollResponse>> {
    let can_write = reader.local || app.allow_tcp_cursor_writes;
    Ok(Json(
        execute_long_poll(&app.db, query(input)?, can_write).await?,
    ))
}

async fn broker_status(_: Reader, State(app): State<AppState>) -> Result<Json<Value>> {
    let ring = app.db.sequence_broker().stats();
    let bp = app.db.stream_backpressure().snapshot();
    Ok(Json(json!({
        "ok": true,
        "sequence_ring": ring,
        "backpressure": bp,
    })))
}

async fn consumer_directive(
    _: Reader,
    State(app): State<AppState>,
    consumer: RestPath<String>,
) -> Result<Json<Value>> {
    let backlog = app.db.backlog(path(consumer)?).await?;
    let directive = evaluate_consumer_backpressure(&backlog, now_ms());
    Ok(Json(json!({
        "backlog": backlog,
        "directive": directive,
    })))
}

async fn list_groups(_: Reader, State(app): State<AppState>) -> Result<Json<Value>> {
    let groups = app.db.list_consumer_groups().await?;
    Ok(Json(json!({ "groups": groups })))
}

async fn upsert_group(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<ConsumerGroupSpec>,
) -> Result<Json<ConsumerGroupInfo>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(app.db.upsert_consumer_group(json_body(input)?).await?))
}

async fn get_group(
    _: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
) -> Result<Json<ConsumerGroupInfo>> {
    Ok(Json(app.db.get_consumer_group(path(group)?).await?))
}

async fn claim_batch(
    reader: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
    input: RestJson<ClaimBatchRequest>,
) -> Result<Json<ClaimBatchResponse>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db
            .claim_group_batch(path(group)?, json_body(input)?)
            .await?,
    ))
}

async fn ack_batch(
    reader: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
    input: RestJson<GroupAckRequest>,
) -> Result<Json<GroupAckResponse>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db
            .ack_group_leases(path(group)?, json_body(input)?)
            .await?,
    ))
}

async fn nack_item(
    reader: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
    input: RestJson<GroupNackRequest>,
) -> Result<Json<GroupNackResponse>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db
            .nack_group_lease(path(group)?, json_body(input)?)
            .await?,
    ))
}

async fn heartbeat_leases(
    reader: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
    input: RestJson<LeaseHeartbeatRequest>,
) -> Result<Json<LeaseHeartbeatResponse>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db
            .heartbeat_group_leases(path(group)?, json_body(input)?)
            .await?,
    ))
}

#[derive(Default, Deserialize)]
struct DlqListQuery {
    include_events: Option<bool>,
    limit: Option<u32>,
}

async fn list_dlq(
    _: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
    input: RestQuery<DlqListQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let items = app
        .db
        .list_group_dlq(path(group)?, q.include_events.unwrap_or(false), q.limit)
        .await?;
    Ok(Json(json!({ "dlq_entries": items })))
}

async fn redrive_dlq(
    reader: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
    input: RestJson<DlqRedriveRequest>,
) -> Result<Json<DlqRedriveResponse>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db
            .redrive_group_dlq(path(group)?, json_body(input)?)
            .await?,
    ))
}

async fn purge_dlq(
    reader: Reader,
    State(app): State<AppState>,
    group: RestPath<String>,
) -> Result<Json<Value>> {
    require_write_permission(&reader, &app)?;
    let purged = app.db.purge_group_dlq(path(group)?).await?;
    Ok(Json(json!({ "ok": true, "purged": purged })))
}

#[derive(Default, Deserialize)]
struct ReplayListQuery {
    consumer: Option<String>,
    limit: Option<u32>,
}

async fn list_replays(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<ReplayListQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let sessions = app.db.list_replay_sessions(q.consumer, q.limit).await?;
    Ok(Json(json!({ "sessions": sessions })))
}

async fn create_replay(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<CreateReplayRequest>,
) -> Result<Json<ReplaySessionInfo>> {
    let req = json_body(input)?;
    if !req.dry_run {
        require_write_permission(&reader, &app)?;
    }
    Ok(Json(app.db.create_replay_session(req).await?))
}

async fn get_replay(
    _: Reader,
    State(app): State<AppState>,
    session_id: RestPath<String>,
) -> Result<Json<ReplaySessionInfo>> {
    Ok(Json(app.db.get_replay_session(path(session_id)?).await?))
}

async fn step_replay(
    reader: Reader,
    State(app): State<AppState>,
    session_id: RestPath<String>,
    input: RestJson<ReplayStepRequest>,
) -> Result<Json<ReplayStepResponse>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db
            .step_replay_session(path(session_id)?, json_body(input)?)
            .await?,
    ))
}

async fn abort_replay(
    reader: Reader,
    State(app): State<AppState>,
    session_id: RestPath<String>,
) -> Result<Json<ReplaySessionInfo>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(
        app.db.abort_replay_session(path(session_id)?).await?,
    ))
}
