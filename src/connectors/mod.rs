mod dingtalk;
mod feishu;
mod generic;
mod slack;

use axum::{
    Json,
    extract::{Request, State},
    http::HeaderMap,
};
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::{Auth, LocalSocket, header},
    error::{Error, Result},
    types::{NewEvent, SOURCES},
};

pub(crate) const MAX_WEBHOOK_BODY: usize = 1024 * 1024;

enum Inbound {
    Event(Box<NewEvent>),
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
    let local = parts.extensions.get::<LocalSocket>().is_some();
    let native = matches!(source.as_str(), "slack" | "feishu");
    if !native {
        state.auth.webhook(&source, &parts.headers, local)?;
    }
    let body = crate::read_body(body, MAX_WEBHOOK_BODY).await?;
    let raw =
        std::str::from_utf8(&body).map_err(|_| Error::bad_request("Body must be UTF-8 JSON"))?;
    let inbound = normalize(&source, &state.auth, &parts.headers, raw)?;
    match inbound {
        Inbound::Event(event) => {
            let receipt = state.db.ingest(source, *event, raw.to_owned()).await?;
            Ok(Json(
                serde_json::to_value(receipt).map_err(Error::internal)?,
            ))
        }
        Inbound::Challenge(challenge) => Ok(Json(json!({"challenge": challenge}))),
        Inbound::Ignore => Ok(Json(json!({"ok": true, "ignored": true}))),
    }
}

fn normalize(source: &str, auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<Inbound> {
    match source {
        "dingtalk" => Ok(dingtalk::normalize(parse_object(raw)?, raw)?.into()),
        "custom" => Ok(generic::custom(parse_object(raw)?, headers)?.into()),
        "email" => Ok(generic::email(parse_object(raw)?, headers)?.into()),
        "slack" => slack::normalize(auth, headers, raw),
        "feishu" => feishu::normalize(auth, headers, raw),
        _ => Err(Error::not_found("Unknown webhook source")),
    }
}

fn parse_object(raw: &str) -> Result<Value> {
    let value: Value =
        serde_json::from_str(raw).map_err(|_| Error::bad_request("Body must be valid JSON"))?;
    if value.is_object() {
        Ok(value)
    } else {
        Err(Error::bad_request("Body must be a JSON object"))
    }
}

fn string(value: &Value) -> Option<&str> {
    value.as_str().filter(|text| !text.trim().is_empty())
}

fn id(value: &Value) -> Option<String> {
    string(value)
        .map(str::to_owned)
        .or_else(|| value.as_i64().map(|id| id.to_string()))
}

fn timestamp(value: &Value) -> Option<i64> {
    value.as_i64().or_else(|| parse_timestamp(value.as_str()?))
}

fn parse_timestamp(text: &str) -> Option<i64> {
    text.parse().ok().or_else(|| {
        text.parse::<jiff::Timestamp>()
            .ok()
            .map(|ts| ts.as_millisecond())
    })
}
