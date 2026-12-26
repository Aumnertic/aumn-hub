mod dingtalk;
mod feishu;
pub(crate) mod generic;
pub(crate) mod slack;

use axum::{
    Json,
    extract::{Request, State},
    http::HeaderMap,
};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::{Auth, header},
    connectors_ext::{self, ExtendedInbound},
    error::{Error, Result},
    types::{NewEvent, SOURCES},
};

pub(crate) const MAX_WEBHOOK_BODY: usize = 1024 * 1024;

pub(crate) enum Inbound {
    Event(Box<NewEvent>),
    Batch(Vec<NewEvent>),
    Challenge(String),
    Ignore,
}

impl From<NewEvent> for Inbound {
    fn from(event: NewEvent) -> Self {
        Self::Event(Box::new(event))
    }
}

pub(crate) async fn webhook(
    State(state): State<AppState>,
    source: crate::RestPath<String>,
    request: Request,
) -> Result<Json<Value>> {
    let source = crate::path(source)?;
    if !SOURCES.contains(&source.as_str()) {
        return Err(Error::not_found("Unknown webhook source"));
    }
    let (parts, body) = request.into_parts();
    state
        .db
        .edge_observability()
        .check_webhook_rate_limit(&source, &parts.headers)?;
    let native_only = matches!(source.as_str(), "slack" | "feishu");
    let extended_native = connectors_ext::has_native_auth_configured(&source, &state.auth);
    if !native_only && !extended_native {
        state.auth.webhook(&source, &parts.headers)?;
    }
    let body = crate::read_body(body, MAX_WEBHOOK_BODY).await?;
    let raw =
        std::str::from_utf8(&body).map_err(|_| Error::bad_request("Body must be UTF-8"))?;
    let inbound = normalize(&source, &state.auth, &parts.headers, raw)?;
    state
        .db
        .edge_observability()
        .verify_authenticated_webhook_nonce(&source, &parts.headers, &body)?;
    match inbound {
        Inbound::Event(event) => {
            let receipt = state.db.ingest(source, *event, raw.to_owned()).await?;
            Ok(Json(
                serde_json::to_value(receipt).map_err(Error::internal)?,
            ))
        }
        Inbound::Batch(events) => {
            if events.is_empty() {
                return Ok(Json(json!({"ok": true, "ignored": true, "count": 0})));
            }
            if events.len() == 1 {
                let single = events.into_iter().next().unwrap();
                let receipt = state.db.ingest(source, single, raw.to_owned()).await?;
                return Ok(Json(
                    serde_json::to_value(receipt).map_err(Error::internal)?,
                ));
            }
            let items = events
                .into_iter()
                .map(|ev| (ev, raw.to_owned()))
                .collect::<Vec<_>>();
            let receipts = state.db.ingest_batch(source, items).await?;
            let first_id = receipts.first().map_or(0, |r| r.id);
            let all_dup = receipts.iter().all(|r| r.duplicate);
            Ok(Json(json!({
                "ok": true,
                "id": first_id,
                "duplicate": all_dup,
                "count": receipts.len(),
                "receipts": receipts,
            })))
        }
        Inbound::Challenge(challenge) => Ok(Json(json!({"challenge": challenge}))),
        Inbound::Ignore => Ok(Json(json!({"ok": true, "ignored": true}))),
    }
}

fn normalize(source: &str, auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<Inbound> {
    match source {
        "dingtalk" => Ok(dingtalk::normalize(parse_object(raw)?, headers, raw)?.into()),
        "custom" => Ok(generic::custom(parse_object(raw)?, headers)?.into()),
        "email" => generic::email_or_mime(headers, raw),
        "slack" => slack::normalize(auth, headers, raw),
        "feishu" => feishu::normalize(auth, headers, raw),
        "github" | "linear" | "jira" | "rss" | "imap" | "telegram" | "matrix" => {
            match connectors_ext::normalize_extended(source, auth, headers, raw)? {
                ExtendedInbound::Single(ev) => Ok(Inbound::Event(ev)),
                ExtendedInbound::Batch(evs) => Ok(Inbound::Batch(evs)),
                ExtendedInbound::Challenge(ch) => Ok(Inbound::Challenge(ch)),
                ExtendedInbound::Pong(msg) => Ok(Inbound::Challenge(msg)),
                ExtendedInbound::Ignore => Ok(Inbound::Ignore),
            }
        }
        _ => Err(Error::not_found("Unknown webhook source")),
    }
}

pub(crate) fn parse_object(raw: &str) -> Result<Value> {
    let value: Value =
        serde_json::from_str(raw).map_err(|_| Error::bad_request("Body must be valid JSON"))?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(Error::bad_request("Body must be a JSON object"))
    }
}

pub(crate) fn string(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.trim().is_empty())
}

pub(crate) fn id(value: &Value) -> Option<String> {
    string(value)
        .map(str::to_owned)
        .or_else(|| value.as_i64().map(|id| id.to_string()))
        .or_else(|| value.as_u64().map(|id| id.to_string()))
}

pub(crate) fn timestamp(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| parse_timestamp(value.as_str()?))
}

pub(crate) fn parse_timestamp(text: &str) -> Option<i64> {
    text.trim().parse().ok().or_else(|| {
        text.trim()
            .parse::<jiff::Timestamp>()
            .ok()
            .map(|ts| ts.as_millisecond())
    })
}
