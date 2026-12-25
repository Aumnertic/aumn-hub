use axum::http::HeaderMap;
use serde_json::Value;

use crate::{
    auth::hash,
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    types::{CHAT_TYPES, NewEvent},
};

use super::{id, parse_timestamp, string, timestamp};

pub(super) fn normalize(payload: Value, headers: &HeaderMap, raw: &str) -> Result<NewEvent> {
    let action = payload["actions"].as_array().and_then(|actions| {
        actions
            .iter()
            .filter_map(Value::as_str)
            .find_map(parse_action)
    });
    let cid = action
        .map(|item| item.0.to_owned())
        .or_else(|| id(&payload["cid"]));
    let mid = action
        .map(|item| item.1.to_owned())
        .or_else(|| id(&payload["mid"]));
    let external_id = match (
        &cid,
        &mid,
        id(&payload["delivery_id"]),
        extract_header_delivery_key(headers),
    ) {
        (Some(cid), Some(mid), _, _) => format!("{cid}:{mid}"),
        (_, _, Some(delivery), _) => format!("delivery:{delivery}"),
        (_, _, None, Some(hdr_key)) => hdr_key,
        _ => format!("legacy:{}", hex::encode(hash(raw.as_bytes()))),
    };
    let title = string(&payload["title"]).map(str::to_owned);
    let mut body = ["content", "text", "body"]
        .iter()
        .find_map(|key| payload[*key].as_str())
        .or(title.as_deref())
        .ok_or_else(|| Error::invalid("DingTalk payload requires content, text or title"))?;
    let mut sender_name = string(&payload["sender_name"]).map(str::to_owned);
    let group_sender = split_sender(body);
    let chat_type = string(&payload["chat_type"])
        .filter(|kind| CHAT_TYPES.contains(kind))
        .or_else(|| match id(&payload["conversation_type"]).as_deref() {
            Some("1" | "single") => Some("single"),
            Some("2" | "group") => Some("group"),
            _ => None,
        })
        .unwrap_or_else(|| match cid.as_deref() {
            Some(cid)
                if cid.split_once(':').is_some_and(|(left, right)| {
                    [left, right].into_iter().all(|part| {
                        !part.is_empty()
                            && part
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                    })
                }) =>
            {
                "single"
            }
            Some(cid)
                if cid.bytes().all(|byte| byte.is_ascii_digit()) || group_sender.is_some() =>
            {
                "group"
            }
            _ => "unknown",
        });
    match chat_type {
        "group" => {
            if let Some((sender, text)) = group_sender
                .filter(|(sender, _)| sender_name.as_deref().is_none_or(|known| known == *sender))
            {
                sender_name.get_or_insert_with(|| sender.to_owned());
                body = text;
            }
        }
        "single" => {
            sender_name = sender_name.or_else(|| title.clone());
        }
        _ => {}
    }
    let occurred_at_ms = action
        .and_then(|item| parse_timestamp(item.2))
        .or_else(|| timestamp(&payload["created_at"]))
        .or_else(|| timestamp(&payload["timestamp_ms"]))
        .or_else(|| timestamp(&payload["timestamp"]));
    let mut meta = super::generic::metadata(&payload)?;
    for key in [
        "app",
        "hints",
        "notification_id",
        "replaces_id",
        "delivery_id",
    ] {
        if let Some(value) = payload.get(key) {
            meta.insert(key.into(), value.clone());
        }
    }
    let conversation_title = string(&payload["conversation_title"])
        .map(str::to_owned)
        .or_else(|| cid.as_ref().and(title.clone()));
    Ok(NewEvent {
        external_id: Some(external_id),
        conversation_id: cid,
        chat_type: chat_type.into(),
        conversation_title,
        sender_id: id(&payload["sender_id"]),
        sender_name,
        body: body.to_owned(),
        title,
        occurred_at_ms,
        meta,
    })
}

fn parse_action(action: &str) -> Option<(&str, &str, &str)> {
    let mut parts = action
        .strip_prefix("dingtalk_new_message$$")?
        .rsplitn(3, "$$");
    let time = parts.next()?;
    let mid = parts.next().filter(|value| !value.is_empty())?;
    let cid = parts.next().filter(|value| !value.is_empty())?;
    Some((cid, mid, time))
}

fn split_sender(body: &str) -> Option<(&str, &str)> {
    let first = body.find([':', '：'])?;
    let (sender, rest) = body.split_at(first);
    let separator = rest.chars().next()?;
    let text = &rest[separator.len_utf8()..];
    if separator == ':' && !text.starts_with(char::is_whitespace) && !text.is_empty() {
        return None;
    }
    let sender = sender.trim();
    (!sender.is_empty() && sender.chars().count() <= 64 && !sender.contains(['\n', '\r']))
        .then_some((sender, text.trim_start()))
}
