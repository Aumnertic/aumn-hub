use axum::http::HeaderMap;
use serde_json::Value;

use crate::{
    connectors_ext::email_rfc5322,
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    types::{Metadata, NewEvent},
    utf8_safe::{MAX_TITLE_BYTES, sanitize_single_line},
};

use super::{Inbound, id, parse_object, string, timestamp};

pub(crate) fn metadata(payload: &Value) -> Result<Metadata> {
    match payload.get("meta").or_else(|| payload.get("meta_json")) {
        None | Some(Value::Null) => Ok(Metadata::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        _ => Err(Error::invalid("meta must be a JSON object")),
    }
}

pub(crate) fn delivery_id(payload: &Value, headers: &HeaderMap) -> Option<String> {
    id(&payload["delivery_id"])
        .map(|id| format!("delivery:{id}"))
        .or_else(|| {
            super::header(headers, "idempotency-key")
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
        })
        .or_else(|| extract_header_delivery_key(headers))
}

pub(super) fn custom(payload: Value, headers: &HeaderMap) -> Result<NewEvent> {
    let fallback_id = delivery_id(&payload, headers);
    let mut event: NewEvent = serde_json::from_value(payload).map_err(|_| {
        Error::invalid("Custom webhook requires a string body and valid event fields")
    })?;
    event.external_id = event.external_id.or(fallback_id);
    Ok(event)
}

/// Accepts either structured JSON email webhooks OR raw RFC 5322 / MIME / IMAP digest payloads
/// (when `raw_mime` field is present or body is `message/rfc822` text).
pub(super) fn email_or_mime(headers: &HeaderMap, raw: &str) -> Result<Inbound> {
    let trimmed = raw.trim_start();
    if !trimmed.starts_with('{') {
        let events = email_rfc5322::parse_rfc5322_or_digest(raw, headers)?;
        return Ok(Inbound::Batch(events));
    }
    let payload = parse_object(raw)?;
    if let Some(raw_mime) = string(&payload["raw_mime"]).or_else(|| string(&payload["rfc822"])) {
        let events = email_rfc5322::parse_rfc5322_or_digest(raw_mime, headers)?;
        return Ok(Inbound::Batch(events));
    }
    Ok(email(payload, headers)?.into())
}

pub(super) fn email(payload: Value, headers: &HeaderMap) -> Result<NewEvent> {
    let body = ["body", "text", "text_body", "html"]
        .iter()
        .find_map(|key| payload[*key].as_str())
        .ok_or_else(|| Error::invalid("Email webhook requires body, text, text_body or html"))?;
    let message_id = id(&payload["message_id"]).map(|m| sanitize_single_line(&m, MAX_TITLE_BYTES));
    let reference = match &payload["references"] {
        Value::Array(list) => list.iter().find_map(string).map(str::to_owned),
        Value::String(line) => line.split_whitespace().next().map(str::to_owned),
        _ => None,
    };
    let conversation_id = id(&payload["conversation_id"])
        .or_else(|| id(&payload["thread_id"]))
        .or(reference)
        .or_else(|| id(&payload["in_reply_to"]))
        .or_else(|| message_id.clone());
    let (address, name) = email_sender(&payload["from"]);
    let subject = string(&payload["subject"])
        .or_else(|| string(&payload["title"]))
        .map(|s| email_rfc5322::decode_rfc2047_words(&sanitize_single_line(s, MAX_TITLE_BYTES)));
    let mut meta = metadata(&payload)?;
    for key in ["to", "cc", "message_id", "references", "in_reply_to"] {
        if let Some(value) = payload.get(key) {
            meta.insert(key.into(), value.clone());
        }
    }
    let occurred_at_ms = timestamp(&payload["occurred_at_ms"])
        .or_else(|| timestamp(&payload["date"]))
        .or_else(|| {
            let date_str = sanitize_single_line(string(&payload["date"])?, 128);
            jiff::fmt::rfc2822::parse(&date_str)
                .ok()
                .map(|date| date.timestamp().as_millisecond())
        });
    Ok(NewEvent {
        external_id: id(&payload["external_id"])
            .or(message_id)
            .or_else(|| delivery_id(&payload, headers)),
        conversation_id,
        chat_type: "channel".into(),
        conversation_title: string(&payload["conversation_title"])
            .map(|s| sanitize_single_line(s, MAX_TITLE_BYTES))
            .or_else(|| subject.clone()),
        sender_id: id(&payload["sender_id"]).or(address),
        sender_name: string(&payload["sender_name"])
            .map(|s| email_rfc5322::decode_rfc2047_words(&sanitize_single_line(s, MAX_TITLE_BYTES)))
            .or(name),
        title: subject,
        body: body.into(),
        occurred_at_ms,
        meta,
    })
}

pub(crate) fn email_sender(value: &Value) -> (Option<String>, Option<String>) {
    if let Some(text) = string(value) {
        let unfolded = sanitize_single_line(text, MAX_TITLE_BYTES);
        if let Some((name, address)) = unfolded.rsplit_once('<')
            && let Some(address) = address.trim_end().strip_suffix('>')
        {
            let decoded_name = email_rfc5322::decode_rfc2047_words(name.trim().trim_matches('"'));
            let clean_name = decoded_name.trim();
            return (
                Some(address.trim().into()),
                (!clean_name.is_empty()).then(|| clean_name.into()),
            );
        }
        return (Some(unfolded.trim().into()), None);
    }
    (
        id(&value["email"]).or_else(|| id(&value["address"])),
        string(&value["name"])
            .map(|n| email_rfc5322::decode_rfc2047_words(&sanitize_single_line(n, MAX_TITLE_BYTES))),
    )
}
