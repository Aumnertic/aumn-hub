use axum::http::HeaderMap;
use serde_json::Value;

use crate::{
    error::{Error, Result},
    types::{Metadata, NewEvent},
};

use super::{header, id, string, timestamp};

pub(super) fn metadata(payload: &Value) -> Result<Metadata> {
    match payload.get("meta").or_else(|| payload.get("meta_json")) {
        None | Some(Value::Null) => Ok(Metadata::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        _ => Err(Error::invalid("meta must be a JSON object")),
    }
}

fn delivery_id(payload: &Value, headers: &HeaderMap) -> Option<String> {
    id(&payload["delivery_id"])
        .map(|id| format!("delivery:{id}"))
        .or_else(|| header(headers, "idempotency-key").map(str::to_owned))
}

pub(super) fn custom(payload: Value, headers: &HeaderMap) -> Result<NewEvent> {
    let fallback_id = delivery_id(&payload, headers);
    let mut event: NewEvent = serde_json::from_value(payload).map_err(|_| {
        Error::invalid("Custom webhook requires a string body and valid event fields")
    })?;
    event.external_id = event.external_id.or(fallback_id);
    Ok(event)
}

pub(super) fn email(payload: Value, headers: &HeaderMap) -> Result<NewEvent> {
    let body = ["body", "text", "text_body", "html"]
        .iter()
        .find_map(|key| payload[*key].as_str())
        .ok_or_else(|| Error::invalid("Email webhook requires body, text, text_body or html"))?;
    let message_id = id(&payload["message_id"]);
    let reference = match &payload["references"] {
        Value::Array(list) => list.iter().find_map(string),
        Value::String(line) => line.split_whitespace().next(),
        _ => None,
    };
    let conversation_id = id(&payload["conversation_id"])
        .or_else(|| id(&payload["thread_id"]))
        .or_else(|| reference.map(str::to_owned))
        .or_else(|| id(&payload["in_reply_to"]))
        .or_else(|| message_id.clone());
    let (address, name) = email_sender(&payload["from"]);
    let subject = string(&payload["subject"])
        .or_else(|| string(&payload["title"]))
        .map(str::to_owned);
    let mut meta = metadata(&payload)?;
    for key in ["to", "cc", "message_id", "references", "in_reply_to"] {
        if let Some(value) = payload.get(key) {
            meta.insert(key.into(), value.clone());
        }
    }
    let occurred_at_ms = timestamp(&payload["occurred_at_ms"])
        .or_else(|| timestamp(&payload["date"]))
        .or_else(|| {
            jiff::fmt::rfc2822::parse(string(&payload["date"])?)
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
            .map(str::to_owned)
            .or_else(|| subject.clone()),
        sender_id: id(&payload["sender_id"]).or(address),
        sender_name: string(&payload["sender_name"]).map(str::to_owned).or(name),
        title: subject,
        body: body.into(),
        occurred_at_ms,
        meta,
    })
}

fn email_sender(value: &Value) -> (Option<String>, Option<String>) {
    if let Some(text) = string(value) {
        if let Some((name, address)) = text.rsplit_once('<')
            && let Some(address) = address.trim_end().strip_suffix('>')
        {
            let name = name.trim().trim_matches('"');
            return (
                Some(address.trim().into()),
                (!name.is_empty()).then(|| name.into()),
            );
        }
        return (Some(text.trim().into()), None);
    }
    (
        id(&value["email"]).or_else(|| id(&value["address"])),
        string(&value["name"]).map(str::to_owned),
    )
}
