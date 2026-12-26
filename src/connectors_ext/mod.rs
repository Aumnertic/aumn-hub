//! Multi-Source Inbound Connectors Expansion (`src/connectors_ext/`).

pub mod email_rfc5322;
pub mod github;
pub mod linear_jira;
pub mod rss_atom;
pub mod slack_events;
pub mod telegram_matrix;

use axum::{
    Json, Router,
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, header as http_header},
    routing::{get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState, RestJson, RestPath,
    auth::{Auth, LocalSocket, Reader, header},
    connectors::MAX_WEBHOOK_BODY,
    error::{Error, Result},
    json_body, path, read_body,
    types::{NewEvent, WriteReceipt},
};

use rss_atom::{
    FeedWatermark, FeedWatermarkUpdate, PollCycleReport, PollFeedRequest, poll_feed_once,
};

pub enum ExtendedInbound {
    Single(Box<NewEvent>),
    Batch(Vec<NewEvent>),
    Challenge(String),
    Pong(String),
    Ignore,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConnectorDescriptor {
    pub source: &'static str,
    pub display_name: &'static str,
    pub auth_modes: &'static [&'static str],
    pub supports_batch: bool,
    pub native_secret_configured: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtendedIngestResponse {
    pub ok: bool,
    pub source: String,
    pub accepted: usize,
    pub duplicates: usize,
    pub ignored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub challenge: Option<String>,
    pub receipts: Vec<WriteReceipt>,
}

pub(crate) fn has_native_auth_configured(source: &str, auth: &Auth) -> bool {
    match source {
        "github" => auth.native_ext.github_secret.is_some(),
        "linear" => auth.native_ext.linear_secret.is_some(),
        "jira" => auth.native_ext.jira_secret.is_some(),
        "telegram" => auth.native_ext.telegram_secret.is_some(),
        "matrix" => auth.native_ext.matrix_secret.is_some(),
        _ => false,
    }
}

pub fn normalize_extended(
    source: &str,
    auth: &Auth,
    headers: &HeaderMap,
    raw: &str,
) -> Result<ExtendedInbound> {
    match source {
        "github" => github::normalize(auth, headers, raw),
        "linear" => linear_jira::normalize_linear(auth, headers, raw),
        "jira" => linear_jira::normalize_jira(auth, headers, raw),
        "rss" => Ok(ExtendedInbound::Batch(rss_atom::parse_feed_to_events(
            raw,
            header(headers, "x-feed-id"),
        )?)),
        "imap" => Ok(ExtendedInbound::Batch(
            email_rfc5322::parse_rfc5322_or_digest(raw, headers)?,
        )),
        "telegram" => telegram_matrix::normalize_telegram(auth, headers, raw),
        "matrix" => telegram_matrix::normalize_matrix(auth, headers, raw),
        _ => Err(Error::not_found("Unknown extended connector source")),
    }
}

pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/connectors/catalog", get(catalog))
        .route("/v1/connectors/{source}/ingest", post(ingest_endpoint))
        .route("/v1/connectors/feeds/watermarks", get(list_watermarks))
        .route(
            "/v1/connectors/feeds/watermarks/{feed_id}",
            get(get_watermark).put(put_watermark),
        )
        .route("/v1/connectors/feeds/{feed_id}/poll", post(poll_feed))
}

async fn catalog(_: Reader, State(app): State<AppState>) -> Result<Json<Value>> {
    let ext = &app.auth.native_ext;
    let desc = |source, display_name, auth_modes, supports_batch, native_secret_configured| {
        ConnectorDescriptor {
            source,
            display_name,
            auth_modes,
            supports_batch,
            native_secret_configured,
        }
    };
    let connectors = vec![
        desc("dingtalk", "DingTalk Edge & Group Webhook", &["bearer:webhook:dingtalk"], false, false),
        desc("feishu", "Feishu Encrypted Event v2", &["x-lark-signature+aes256-cbc"], false, app.auth.feishu.is_some()),
        desc("slack", "Slack Events API v2 & Block Kit", &["x-slack-signature:v0"], false, app.auth.slack_secret.is_some()),
        desc("email", "Structured Email & RFC 5322 Relay", &["bearer:webhook:email"], true, false),
        desc("github", "GitHub Repository & Org Webhooks", &["x-hub-signature-256", "bearer:webhook:github"], false, ext.github_secret.is_some()),
        desc("linear", "Linear Issues & Comments", &["linear-signature", "bearer:webhook:linear"], false, ext.linear_secret.is_some()),
        desc("jira", "Jira Issues & ADF Comments", &["x-hub-signature", "bearer:webhook:jira"], false, ext.jira_secret.is_some()),
        desc("rss", "RSS 2.0 / Atom 1.0 / JSON Feed Poller", &["bearer:webhook:rss", "local_uds"], true, false),
        desc("imap", "RFC 5322 MIME & IMAP Digest Ingestor", &["bearer:webhook:imap", "local_uds"], true, false),
        desc("telegram", "Telegram Bot & Forum Topic Forwarder", &["x-telegram-bot-api-secret-token", "bearer:webhook:telegram"], false, ext.telegram_secret.is_some()),
        desc("matrix", "Matrix AppService & Room Bridge", &["matrix-hs-bearer", "bearer:webhook:matrix"], true, ext.matrix_secret.is_some()),
    ];
    let watermarks = app.db.list_feed_watermarks().await?;
    Ok(Json(json!({ "connectors": connectors, "feed_watermarks_count": watermarks.len() })))
}

async fn ingest_endpoint(
    State(state): State<AppState>,
    source: RestPath<String>,
    request: Request,
) -> Result<Json<ExtendedIngestResponse>> {
    let source = path(source)?;
    let (mut parts, body) = request.into_parts();
    state
        .db
        .edge_observability()
        .check_webhook_rate_limit(&source, &parts.headers)?;
    if !has_native_auth_configured(&source, &state.auth) {
        let local_uds = parts.extensions.get::<LocalSocket>().is_some()
            && !parts.headers.contains_key(http_header::AUTHORIZATION);
        if !local_uds && state.auth.webhook(&source, &parts.headers).is_err() {
            let reader = Reader::from_request_parts(&mut parts, &state).await?;
            if !reader.local && !state.allow_tcp_cursor_writes {
                return Err(Error::forbidden());
            }
        }
    }
    let body_bytes = read_body(body, MAX_WEBHOOK_BODY * 2).await?;
    let raw = std::str::from_utf8(&body_bytes)
        .map_err(|_| Error::bad_request("Connector payload must be valid UTF-8"))?;

    let normalized = normalize_extended(&source, &state.auth, &parts.headers, raw)?;
    state
        .db
        .edge_observability()
        .verify_authenticated_webhook_nonce(&source, &parts.headers, &body_bytes)?;
    match normalized {
        ExtendedInbound::Single(ev) => {
            let receipt = state.db.ingest(source.clone(), *ev, raw.to_owned()).await?;
            let dup = usize::from(receipt.duplicate);
            Ok(Json(ExtendedIngestResponse {
                ok: true, source, accepted: 1 - dup, duplicates: dup,
                ignored: false, challenge: None, receipts: vec![receipt],
            }))
        }
        ExtendedInbound::Batch(events) if events.is_empty() => Ok(Json(ExtendedIngestResponse {
            ok: true, source, accepted: 0, duplicates: 0,
            ignored: true, challenge: None, receipts: Vec::new(),
        })),
        ExtendedInbound::Batch(events) => {
            let pairs = events.into_iter().map(|ev| (ev, raw.to_owned())).collect();
            let receipts = state.db.ingest_batch(source.clone(), pairs).await?;
            let duplicates = receipts.iter().filter(|r| r.duplicate).count();
            Ok(Json(ExtendedIngestResponse {
                ok: true, source, accepted: receipts.len().saturating_sub(duplicates),
                duplicates, ignored: false, challenge: None, receipts,
            }))
        }
        ExtendedInbound::Challenge(ch) | ExtendedInbound::Pong(ch) => Ok(Json(ExtendedIngestResponse {
            ok: true, source, accepted: 0, duplicates: 0,
            ignored: false, challenge: Some(ch), receipts: Vec::new(),
        })),
        ExtendedInbound::Ignore => Ok(Json(ExtendedIngestResponse {
            ok: true, source, accepted: 0, duplicates: 0,
            ignored: true, challenge: None, receipts: Vec::new(),
        })),
    }
}

async fn list_watermarks(_: Reader, State(app): State<AppState>) -> Result<Json<Value>> {
    Ok(Json(json!({ "watermarks": app.db.list_feed_watermarks().await? })))
}

async fn get_watermark(_: Reader, State(app): State<AppState>, feed_id: RestPath<String>) -> Result<Json<FeedWatermark>> {
    app.db.get_feed_watermark(path(feed_id)?).await?.map(Json).ok_or_else(|| Error::not_found("Feed watermark not found"))
}

async fn put_watermark(
    reader: Reader,
    State(app): State<AppState>,
    feed_id: RestPath<String>,
    body: RestJson<FeedWatermarkUpdate>,
) -> Result<Json<FeedWatermark>> {
    if !reader.local && !app.allow_tcp_cursor_writes {
        return Err(Error::forbidden());
    }
    Ok(Json(app.db.upsert_feed_watermark(path(feed_id)?, json_body(body)?).await?))
}

async fn poll_feed(
    reader: Reader,
    State(app): State<AppState>,
    feed_id: RestPath<String>,
    body: RestJson<PollFeedRequest>,
) -> Result<Json<PollCycleReport>> {
    if !reader.local && !app.allow_tcp_cursor_writes {
        return Err(Error::forbidden());
    }
    Ok(Json(poll_feed_once(&app.db, path(feed_id)?, json_body(body)?).await?))
}
