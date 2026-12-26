#![forbid(unsafe_code)]

pub mod auth;
pub mod config;
pub mod connectors_ext;
pub mod db;
pub mod edge_observability;
pub mod error;
pub mod idempotency;
pub mod inbox;
pub mod stream_broker;
pub mod triage_engine;
pub mod trilogy_bridge;
pub mod types;
pub mod utf8_safe;

mod connectors;
mod mcp;

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::{Body, Bytes},
    extract::{
        Path, Query, State,
        rejection::{JsonRejection, PathRejection, QueryRejection},
    },
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::map_response,
    response::Response,
    routing::{any, get, patch, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use auth::{Auth, LocalSocket, Reader};
use config::Config;
use db::Db;
use error::{Error, Result};
use idempotency::IdempotencyKey;
use types::{
    ConsumerBacklog, ConsumerCursor, ContextQuery, Conversation, ConversationPatch,
    ConversationsQuery, CursorUpdate, EventContext, EventPage, InboxEvent, InboxQuery,
};

#[derive(Clone)]
pub struct AppState {
    pub db: Db,
    pub auth: Auth,
    pub allow_tcp_cursor_writes: bool,
    pub mcp_allowed_origins: Arc<[String]>,
}

impl AppState {
    pub fn from_config(config: &Config) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            auth: Auth::from_config(config)?,
            db: Db::open(&config.db_path)?,
            allow_tcp_cursor_writes: config.allow_tcp_cursor_writes,
            mcp_allowed_origins: config.mcp_allowed_origins.clone().into(),
        })
    }
}

pub fn router(state: AppState, unix_socket: bool) -> Router {
    let mut app = Router::new()
        .route("/healthz", get(health))
        .route("/webhooks/{source}", post(connectors::webhook))
        .route("/v1/inbox", get(inbox))
        .route("/v1/inbox/{id}", get(detail))
        .route("/v1/inbox/context", get(context))
        .route("/v1/conversations", get(conversations))
        .route(
            "/v1/conversations/{source}/{cid}",
            patch(patch_conversation),
        )
        .route("/v1/consumers/{id}", get(consumer))
        .route("/v1/consumers/{id}/backlog", get(backlog))
        .route("/v1/consumers/{id}/ack", post(ack))
        .route("/v1/consumers/{id}/cursor", put(set_cursor))
        .route("/mcp", any(mcp::handle))
        .merge(connectors_ext::routes())
        .merge(triage_engine::routes())
        .merge(stream_broker::routes())
        .merge(trilogy_bridge::routes())
        .merge(edge_observability::routes())
        .method_not_allowed_fallback(|| async {
            Error::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Method not allowed",
            )
        })
        .fallback(|| async { Error::not_found("Route not found") });
    if unix_socket {
        app = app.layer(Extension(LocalSocket));
    }
    app.layer(axum::middleware::from_fn_with_state(
        state.clone(),
        edge_observability::telemetry_middleware,
    ))
    .layer(map_response(|mut response: Response| async {
        if !response.headers().contains_key(header::CACHE_CONTROL) {
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        response
    }))
    .with_state(state)
}

pub(crate) async fn read_body(body: Body, limit: usize) -> Result<Bytes> {
    axum::body::to_bytes(body, limit).await.map_err(|err| {
        if std::error::Error::source(&err)
            .is_some_and(|cause| cause.is::<http_body_util::LengthLimitError>())
        {
            Error::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "payload_too_large",
                format!("Body exceeds {limit} bytes"),
            )
        } else {
            Error::bad_request("Could not read request body")
        }
    })
}

async fn health(State(app): State<AppState>) -> Result<Json<Value>> {
    Ok(Json(
        json!({"ok": true, "service": "aumn-hub", "latest_event_id": app.db.latest_event_id().await?}),
    ))
}

pub(crate) type RestQuery<T> = std::result::Result<Query<T>, QueryRejection>;
pub(crate) type RestPath<T> = std::result::Result<Path<T>, PathRejection>;
pub(crate) type RestJson<T> = std::result::Result<Json<T>, JsonRejection>;

pub(crate) fn query<T>(input: RestQuery<T>) -> Result<T> {
    input
        .map(|Query(value)| value)
        .map_err(|err| Error::bad_request(err.body_text()))
}

pub(crate) fn path<T>(input: RestPath<T>) -> Result<T> {
    input
        .map(|Path(value)| value)
        .map_err(|err| Error::bad_request(err.body_text()))
}

pub(crate) fn json_body<T>(input: RestJson<T>) -> Result<T> {
    input.map(|Json(value)| value).map_err(|err| {
        let code = match err.status() {
            StatusCode::UNSUPPORTED_MEDIA_TYPE => "unsupported_media_type",
            StatusCode::PAYLOAD_TOO_LARGE => "payload_too_large",
            StatusCode::UNPROCESSABLE_ENTITY => "invalid_payload",
            _ => "bad_request",
        };
        Error::new(err.status(), code, err.body_text())
    })
}

async fn inbox(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<InboxQuery>,
) -> Result<Json<EventPage>> {
    Ok(Json(app.db.inbox(query(input)?).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DetailQuery {
    include_raw: Option<String>,
}

async fn detail(
    _: Reader,
    State(app): State<AppState>,
    id: RestPath<i64>,
    input: RestQuery<DetailQuery>,
) -> Result<Json<InboxEvent>> {
    let include_raw = match query(input)?.include_raw.as_deref() {
        None | Some("0" | "false") => false,
        Some("1" | "true") => true,
        _ => {
            return Err(Error::bad_request(
                "include_raw must be 0, 1, false or true",
            ));
        }
    };
    Ok(Json(app.db.event(path(id)?, include_raw).await?))
}

async fn context(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<ContextQuery>,
) -> Result<Json<EventContext>> {
    Ok(Json(app.db.context(query(input)?).await?))
}

#[derive(Serialize)]
struct ConversationList {
    conversations: Vec<Conversation>,
}

async fn conversations(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<ConversationsQuery>,
) -> Result<Json<ConversationList>> {
    Ok(Json(ConversationList {
        conversations: app.db.conversations(query(input)?).await?,
    }))
}

async fn patch_conversation(
    _: Reader,
    State(app): State<AppState>,
    headers: HeaderMap,
    keys: RestPath<(String, String)>,
    input: RestJson<ConversationPatch>,
) -> Result<Json<Conversation>> {
    let idem_key = IdempotencyKey::from_headers(&headers)?;
    let (source, cid) = path(keys)?;
    Ok(Json(
        app.db
            .patch_conversation_with_key(source, cid, json_body(input)?, idem_key)
            .await?,
    ))
}

async fn consumer(
    _: Reader,
    State(app): State<AppState>,
    id: RestPath<String>,
) -> Result<Json<ConsumerCursor>> {
    Ok(Json(app.db.consumer(path(id)?).await?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BacklogQuery {}

async fn backlog(
    _: Reader,
    State(app): State<AppState>,
    id: RestPath<String>,
    input: RestQuery<BacklogQuery>,
) -> Result<Json<ConsumerBacklog>> {
    query(input)?;
    Ok(Json(app.db.backlog(path(id)?).await?))
}

async fn ack(
    reader: Reader,
    State(app): State<AppState>,
    headers: HeaderMap,
    id: RestPath<String>,
    input: RestJson<CursorUpdate>,
) -> Result<Json<ConsumerCursor>> {
    update_cursor(reader, app, headers, id, input, true).await
}

async fn set_cursor(
    reader: Reader,
    State(app): State<AppState>,
    headers: HeaderMap,
    id: RestPath<String>,
    input: RestJson<CursorUpdate>,
) -> Result<Json<ConsumerCursor>> {
    update_cursor(reader, app, headers, id, input, false).await
}

async fn update_cursor(
    reader: Reader,
    app: AppState,
    headers: HeaderMap,
    id: RestPath<String>,
    input: RestJson<CursorUpdate>,
    is_ack: bool,
) -> Result<Json<ConsumerCursor>> {
    if !reader.local && !app.allow_tcp_cursor_writes {
        return Err(Error::forbidden());
    }
    let idem_key = IdempotencyKey::from_headers(&headers)?;
    Ok(Json(
        app.db
            .update_cursor_with_key(path(id)?, json_body(input)?, is_ack, idem_key)
            .await?,
    ))
}
