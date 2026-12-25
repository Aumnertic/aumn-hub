use axum::http::HeaderMap;
use serde_json::{Map, Value};

use crate::{
    auth::{Auth, DEFAULT_WEBHOOK_SKEW_SECS, verify_hmac_sha256_hex, verify_timestamp_window},
    connectors_ext::slack_events,
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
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
        Some("event_callback") => event(&data, headers),
        Some("block_actions" | "shortcut" | "message_action") => {
            slack_events::normalize_interactive(&data, headers)
        }
        _ => Ok(Inbound::Ignore),
    }
}

fn verify(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<()> {
    let secret = auth.slack_secret.as_ref().ok_or_else(Error::unauthorized)?;
    let timestamp = header(headers, "x-slack-request-timestamp").ok_or_else(Error::unauthorized)?;
    let signature = header(headers, "x-slack-signature").ok_or_else(Error::unauthorized)?;

    // Evaluate constant-time HMAC-SHA256 before checking timestamp skew so signature length
    // or prefix mismatches do not short-circuit before MAC computation.
    let mac_valid = verify_hmac_sha256_hex(
        secret.as_bytes(),
        &[b"v0:", timestamp.as_bytes(), b":", raw.as_bytes()],
        signature,
        Some("v0="),
    );
    let ts_valid = verify_timestamp_window(timestamp, now_ms(), DEFAULT_WEBHOOK_SKEW_SECS);
    if !(mac_valid && ts_valid) {
        return Err(Error::unauthorized());
    }
    Ok(())
}

fn event(data: &Value, headers: &HeaderMap) -> Result<Inbound> {
    let outer = &data["event"];
    let event_kind = outer["type"].as_str().unwrap_or_default();
    if matches!(event_kind, "reaction_added" | "file_shared") {
        return slack_events::normalize_auxiliary_event(data, headers);
    }
    if !matches!(event_kind, "message" | "app_mention")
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
    let event_id = id(&data["event_id"])
        .or_else(|| extract_header_delivery_key(headers))
        .ok_or_else(|| Error::invalid("Missing Slack event_id"))?;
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
    let raw_text = contents["text"].as_str().unwrap_or_default();
    let body = if !raw_text.trim().is_empty() {
        raw_text.to_owned()
    } else {
        slack_events::extract_blocks_and_attachments_text(contents)
    };
    let mentions = slack_events::extract_slack_mentions(&body);
    if !mentions.users.is_empty() {
        meta.insert("mentioned_users".into(), Value::from(mentions.users));
    }
    if mentions.broadcast {
        meta.insert("urgent_broadcast".into(), Value::Bool(true));
    }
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

pub(crate) fn slack_time(text: &str) -> Option<i64> {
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
