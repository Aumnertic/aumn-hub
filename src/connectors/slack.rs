use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use serde_json::{Map, Value};
use sha2::Sha256;

use crate::{
    auth::Auth,
    error::{Error, Result},
    inbox::now_ms,
    types::NewEvent,
};

use super::{Inbound, header, id, parse_object, string};

pub(super) fn normalize(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<Inbound> {
    verify(auth, headers, raw)?;
    let data = parse_object(raw)?;
    match data["type"].as_str() {
        Some("url_verification") => string(&data["challenge"])
            .map(|challenge| Inbound::Challenge(challenge.into()))
            .ok_or_else(|| Error::invalid("Missing Slack challenge")),
        Some("event_callback") => event(&data),
        _ => Ok(Inbound::Ignore),
    }
}

fn verify(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<()> {
    let secret = auth.slack_secret.as_ref().ok_or_else(Error::unauthorized)?;
    let timestamp = header(headers, "x-slack-request-timestamp").ok_or_else(Error::unauthorized)?;
    let time: i64 = timestamp.parse().map_err(|_| Error::unauthorized())?;
    if time.abs_diff(now_ms() / 1000) > 300 {
        return Err(Error::unauthorized());
    }
    let signature = header(headers, "x-slack-signature")
        .and_then(|header| header.strip_prefix("v0="))
        .ok_or_else(Error::unauthorized)?;
    let mut bytes = [0; 32];
    hex::decode_to_slice(signature, &mut bytes).map_err(|_| Error::unauthorized())?;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).map_err(Error::internal)?;
    mac.update(b"v0:");
    mac.update(timestamp.as_bytes());
    mac.update(b":");
    mac.update(raw.as_bytes());
    mac.verify_slice(&bytes).map_err(|_| Error::unauthorized())
}

fn event(data: &Value) -> Result<Inbound> {
    let outer = &data["event"];
    if !matches!(outer["type"].as_str(), Some("message" | "app_mention"))
        || outer["subtype"].as_str() == Some("message_deleted")
    {
        return Ok(Inbound::Ignore);
    }
    let contents = if outer["subtype"].as_str() == Some("message_changed") {
        &outer["message"]
    } else {
        outer
    };
    let channel = id(&outer["channel"]).ok_or_else(|| Error::invalid("Missing Slack channel"))?;
    let event_id = id(&data["event_id"]).ok_or_else(|| Error::invalid("Missing Slack event_id"))?;
    let chat_type = match outer["channel_type"].as_str() {
        Some("im") => "single",
        Some("mpim") => "group",
        Some("channel" | "group") => "channel",
        _ if channel.starts_with('D') => "single",
        _ => "channel",
    };
    let mut meta = Map::new();
    for key in ["team_id", "enterprise_id", "api_app_id"] {
        if let Some(value) = data.get(key) {
            meta.insert(key.into(), value.clone());
        }
    }
    for key in ["type", "subtype", "event_ts"] {
        if let Some(value) = outer.get(key) {
            meta.insert(key.into(), value.clone());
        }
    }
    if let Some(value) = contents.get("thread_ts") {
        meta.insert("thread_ts".into(), value.clone());
    }
    let body = contents["text"].as_str().unwrap_or_default().to_owned();
    let occurred_at_ms = string(&outer["event_ts"])
        .or_else(|| string(&contents["ts"]))
        .and_then(slack_time)
        .or_else(|| data["event_time"].as_i64()?.checked_mul(1000));
    Ok(NewEvent {
        external_id: Some(event_id),
        conversation_id: Some(channel),
        chat_type: chat_type.into(),
        conversation_title: string(&outer["channel_name"]).map(str::to_owned),
        sender_id: id(&contents["user"]).or_else(|| id(&contents["bot_id"])),
        sender_name: string(&contents["username"])
            .or_else(|| string(&contents["bot_profile"]["name"]))
            .map(str::to_owned),
        body,
        occurred_at_ms,
        meta,
        ..NewEvent::default()
    }
    .into())
}

fn slack_time(text: &str) -> Option<i64> {
    let (seconds, fraction) = text.split_once('.').unwrap_or((text, ""));
    let seconds = seconds.parse::<i64>().ok()?;
    let mut ms = 0;
    for (byte, factor) in fraction.bytes().take(3).zip([100, 10, 1]) {
        if !byte.is_ascii_digit() {
            return None;
        }
        ms += i64::from(byte - b'0') * factor;
    }
    seconds.checked_mul(1000)?.checked_add(ms)
}
