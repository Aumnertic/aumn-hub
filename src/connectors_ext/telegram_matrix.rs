//! Telegram Bot Webhook & Matrix AppService / Homeserver Forwarder Bridge Connectors.
//!
//! - **Telegram**: Constant-time `X-Telegram-Bot-Api-Secret-Token` verification; normalizes
//!   messages, edits, channel posts, forum topics, callbacks, and UTF-16 `MessageEntity` slices.
//! - **Matrix**: Constant-time `Authorization: Bearer <hs_token>` check; normalizes single events
//!   and `/_matrix/app/v1/transactions/{txnId}` batches, stripping rich-reply fallbacks.

use axum::http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::{
    auth::{Auth, constant_time_str_eq, hash, header},
    connectors::{id, parse_object, string, timestamp},
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    types::NewEvent,
    utf8_safe::{MAX_TITLE_BYTES, sanitize_multiline_body, sanitize_single_line},
};

use super::ExtendedInbound;

pub fn normalize_telegram(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<ExtendedInbound> {
    if let Some(secret) = auth.native_ext.telegram_secret.as_deref() {
        let provided = header(headers, "x-telegram-bot-api-secret-token").ok_or_else(Error::unauthorized)?;
        if !constant_time_str_eq(provided.trim(), secret) {
            return Err(Error::unauthorized());
        }
    }
    let payload = parse_object(raw)?;
    let update_id = id(&payload["update_id"]);
    if payload.get("callback_query").is_some_and(Value::is_object) {
        return normalize_telegram_callback(&payload["callback_query"], update_id, headers);
    }

    let Some((kind, msg)) = [
        ("message", &payload["message"]),
        ("edited_message", &payload["edited_message"]),
        ("channel_post", &payload["channel_post"]),
        ("edited_channel_post", &payload["edited_channel_post"]),
    ]
    .into_iter()
    .find(|(_, v)| v.is_object()) else {
        return Ok(ExtendedInbound::Ignore);
    };

    let chat = &msg["chat"];
    let chat_id = id(&chat["id"]).ok_or_else(|| Error::invalid("Telegram message missing chat.id"))?;
    let msg_id = id(&msg["message_id"]).ok_or_else(|| Error::invalid("Telegram message missing message_id"))?;
    let thread_id = id(&msg["message_thread_id"]);
    let chat_type = match string(&chat["type"]) {
        Some("private") => "single",
        Some("group" | "supergroup") => "group",
        Some("channel") => "channel",
        _ => "unknown",
    };
    let conversation_id = match &thread_id {
        Some(tid) => format!("tg:{chat_id}:topic:{tid}"),
        None => format!("tg:{chat_id}"),
    };
    let conversation_title = string(&chat["title"])
        .map(|t| sanitize_single_line(t, MAX_TITLE_BYTES))
        .or_else(|| tg_display_name(chat));

    let sender = if msg.get("from").is_some_and(Value::is_object) { &msg["from"] } else { &msg["sender_chat"] };
    let (raw_text, ents_val) = if let Some(t) = msg["text"].as_str() {
        (t, &msg["entities"])
    } else if let Some(c) = msg["caption"].as_str() {
        (c, &msg["caption_entities"])
    } else {
        ("", &Value::Null)
    };
    let media = detect_tg_media(msg);
    if raw_text.trim().is_empty() && media.is_none() {
        return Ok(ExtendedInbound::Ignore);
    }
    let body = match (raw_text.trim().is_empty(), media) {
        (false, Some(m)) => format!("[{m}] {}", sanitize_multiline_body(raw_text, 64 * 1024)),
        (false, None) => sanitize_multiline_body(raw_text, 64 * 1024),
        (true, Some(m)) => format!("[Telegram {m}]"),
        (true, None) => String::new(),
    };
    let ents = extract_telegram_utf16_entities(raw_text, ents_val);

    let mut meta = Map::new();
    meta.insert("telegram_kind".into(), json!(kind));
    meta.insert("chat_id".into(), json!(chat_id));
    meta.insert("message_id".into(), json!(msg_id));
    if let Some(u) = &update_id {
        meta.insert("update_id".into(), json!(u));
    }
    if let Some(tid) = &thread_id {
        meta.insert("message_thread_id".into(), json!(tid));
    }
    if let Some(rid) = id(&msg["reply_to_message"]["message_id"]) {
        meta.insert("reply_to_message_id".into(), json!(rid));
    }
    if let Some(fwd) = string(&msg["forward_origin"]["chat"]["title"]).or_else(|| string(&msg["forward_from_chat"]["title"])) {
        meta.insert("forwarded_from".into(), json!(fwd));
    }
    if let Some(m) = media {
        meta.insert("media_kind".into(), json!(m));
    }
    if !ents.mentions.is_empty() {
        meta.insert("mentions".into(), json!(ents.mentions));
    }
    if !ents.commands.is_empty() {
        meta.insert("bot_commands".into(), json!(ents.commands));
    }
    if !ents.urls.is_empty() {
        meta.insert("urls".into(), json!(ents.urls));
    }

    let edit_ts = msg["edit_date"].as_i64();
    let external_id = if kind.starts_with("edited_") {
        format!("tg:edit:{chat_id}:{msg_id}:{}", edit_ts.unwrap_or_default())
    } else {
        update_id.map(|u| format!("tg:upd:{u}")).unwrap_or_else(|| format!("tg:msg:{chat_id}:{msg_id}"))
    };

    Ok(ExtendedInbound::Single(Box::new(NewEvent {
        external_id: Some(external_id),
        conversation_id: Some(conversation_id),
        chat_type: chat_type.into(),
        conversation_title,
        sender_id: id(&sender["id"]),
        sender_name: tg_display_name(sender),
        title: None,
        body,
        occurred_at_ms: edit_ts.or_else(|| msg["date"].as_i64()).and_then(|s| s.checked_mul(1_000)),
        meta,
    })))
}

fn normalize_telegram_callback(cb: &Value, update_id: Option<String>, headers: &HeaderMap) -> Result<ExtendedInbound> {
    let cb_id = id(&cb["id"])
        .or(update_id)
        .or_else(|| extract_header_delivery_key(headers))
        .ok_or_else(|| Error::invalid("Telegram callback_query missing id"))?;
    let data = string(&cb["data"]).unwrap_or("");
    let chat = &cb["message"]["chat"];
    let chat_id = id(&chat["id"]).unwrap_or_else(|| "direct".into());
    let mut meta = Map::new();
    meta.insert("telegram_kind".into(), json!("callback_query"));
    meta.insert("callback_data".into(), json!(data));
    if let Some(mid) = id(&cb["message"]["message_id"]) {
        meta.insert("message_id".into(), json!(mid));
    }
    Ok(ExtendedInbound::Single(Box::new(NewEvent {
        external_id: Some(format!("tg:cb:{cb_id}")),
        conversation_id: Some(format!("tg:{chat_id}")),
        chat_type: "single".into(),
        conversation_title: string(&chat["title"]).map(str::to_owned),
        sender_id: id(&cb["from"]["id"]),
        sender_name: tg_display_name(&cb["from"]),
        title: Some("Telegram Button Callback".into()),
        body: format!("Selected callback action: {data}"),
        occurred_at_ms: cb["message"]["date"].as_i64().and_then(|s| s.checked_mul(1_000)),
        meta,
    })))
}

fn tg_display_name(e: &Value) -> Option<String> {
    let full = format!("{} {}", string(&e["first_name"]).unwrap_or(""), string(&e["last_name"]).unwrap_or(""))
        .trim()
        .to_owned();
    if !full.is_empty() {
        return Some(sanitize_single_line(&full, MAX_TITLE_BYTES));
    }
    string(&e["username"]).or_else(|| string(&e["title"])).map(|s| sanitize_single_line(s, MAX_TITLE_BYTES))
}

fn detect_tg_media(msg: &Value) -> Option<&'static str> {
    ["document", "photo", "voice", "audio", "video", "location", "poll"]
        .into_iter()
        .find(|f| msg.get(*f).is_some_and(|v| !v.is_null()))
}

#[derive(Default)]
pub struct TelegramParsedEntities {
    pub mentions: Vec<String>,
    pub commands: Vec<String>,
    pub urls: Vec<String>,
}

/// Maps Telegram UTF-16 code-unit `(offset, length)` entity ranges onto exact UTF-8 slices.
pub fn extract_telegram_utf16_entities(text: &str, entities: &Value) -> TelegramParsedEntities {
    let mut out = TelegramParsedEntities::default();
    let Some(list) = entities.as_array().filter(|l| !l.is_empty()) else { return out };
    let mut u16_to_byte = Vec::with_capacity(text.len() + 1);
    for (b_idx, ch) in text.char_indices() {
        u16_to_byte.push(b_idx);
        if ch.len_utf16() == 2 {
            u16_to_byte.push(b_idx);
        }
    }
    let total_u16 = u16_to_byte.len();
    u16_to_byte.push(text.len());

    for ent in list {
        let (Some(kind), Some(off), Some(len)) = (
            string(&ent["type"]),
            ent["offset"].as_u64().map(|v| v as usize),
            ent["length"].as_u64().map(|v| v as usize),
        ) else {
            continue;
        };
        let end = off.saturating_add(len);
        if off > total_u16 || end > total_u16 {
            continue;
        }
        let (bs, be) = (u16_to_byte[off], u16_to_byte[end]);
        if bs > be || !text.is_char_boundary(bs) || !text.is_char_boundary(be) {
            continue;
        }
        let slice = &text[bs..be];
        match kind {
            "mention" => {
                let h = slice.trim_start_matches('@').trim();
                if !h.is_empty() {
                    out.mentions.push(h.to_owned());
                }
            }
            "text_mention" => {
                if let Some(uid) = id(&ent["user"]["id"]) {
                    out.mentions.push(uid);
                }
            }
            "bot_command" if !slice.is_empty() => out.commands.push(slice.to_owned()),
            "url" if !slice.is_empty() => out.urls.push(slice.to_owned()),
            "text_link" => {
                if let Some(u) = string(&ent["url"]) {
                    out.urls.push(u.to_owned());
                }
            }
            _ => {}
        }
    }
    out
}

pub fn normalize_matrix(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<ExtendedInbound> {
    if let Some(secret) = auth.native_ext.matrix_secret.as_deref() {
        let provided = header(headers, "authorization")
            .and_then(|v| v.split_once(' '))
            .filter(|(s, _)| s.eq_ignore_ascii_case("bearer"))
            .map(|(_, tok)| tok.trim())
            .or_else(|| header(headers, "x-matrix-hs-token"))
            .ok_or_else(Error::unauthorized)?;
        if !constant_time_str_eq(provided, secret) {
            return Err(Error::unauthorized());
        }
    }
    let payload = parse_object(raw)?;
    let txn_id = string(&payload["txn_id"]).map(str::to_owned).or_else(|| extract_header_delivery_key(headers));
    if let Some(batch) = payload["events"].as_array() {
        let mut out = Vec::with_capacity(batch.len());
        for (idx, item) in batch.iter().enumerate() {
            if let Some(ev) = parse_matrix_event(item, txn_id.as_ref().map(|t| format!("matrix:txn:{t}:{idx}")), raw)? {
                out.push(ev);
            }
        }
        return Ok(ExtendedInbound::Batch(out));
    }
    Ok(match parse_matrix_event(&payload, txn_id, raw)? {
        Some(ev) => ExtendedInbound::Single(Box::new(ev)),
        None => ExtendedInbound::Ignore,
    })
}

fn parse_matrix_event(ev: &Value, fallback_id: Option<String>, raw: &str) -> Result<Option<NewEvent>> {
    let ev_type = string(&ev["type"]).unwrap_or("m.room.message");
    if !matches!(ev_type, "m.room.message" | "m.room.encrypted") {
        return Ok(None);
    }
    let room_id = string(&ev["room_id"]).ok_or_else(|| Error::invalid("Matrix event missing room_id"))?;
    let event_id = string(&ev["event_id"])
        .map(str::to_owned)
        .or(fallback_id)
        .unwrap_or_else(|| format!("matrix:sha256:{}", hex::encode(hash(raw.as_bytes()))));
    let sender = string(&ev["sender"]).map(str::to_owned);
    let sender_display = string(&ev["sender_display_name"])
        .map(|s| sanitize_single_line(s, MAX_TITLE_BYTES))
        .or_else(|| sender.as_deref().and_then(|m| m.strip_prefix('@')?.split(':').next()).map(str::to_owned));

    let content = &ev["content"];
    if ev_type == "m.room.message" && content.as_object().is_none_or(Map::is_empty) {
        return Ok(None);
    }
    let raw_body = if ev_type == "m.room.encrypted" {
        "[Encrypted Matrix Event — Megolm ciphertext]".to_owned()
    } else if let Some(edited) = string(&content["m.new_content"]["body"]) {
        strip_matrix_reply_fallback(edited)
    } else {
        strip_matrix_reply_fallback(string(&content["body"]).unwrap_or(""))
    };

    let relates = &content["m.relates_to"];
    let thread_root = (relates["rel_type"].as_str() == Some("m.thread")).then(|| string(&relates["event_id"])).flatten();
    let conversation_id = match thread_root {
        Some(root) => format!("matrix:{room_id}:thread:{root}"),
        None => format!("matrix:{room_id}"),
    };

    let mut meta = Map::new();
    meta.insert("room_id".into(), json!(room_id));
    meta.insert("matrix_type".into(), json!(ev_type));
    meta.insert("msgtype".into(), json!(string(&content["msgtype"]).unwrap_or("m.text")));
    if let Some(root) = thread_root {
        meta.insert("thread_root_id".into(), json!(root));
    }
    if let Some(rep) = string(&relates["m.in_reply_to"]["event_id"]) {
        meta.insert("in_reply_to".into(), json!(rep));
    }
    if let Some(alias) = string(&ev["room_alias"]) {
        meta.insert("room_alias".into(), json!(alias));
    }

    Ok(Some(NewEvent {
        external_id: Some(event_id),
        conversation_id: Some(conversation_id),
        chat_type: if ev["is_direct"].as_bool() == Some(true) { "single".into() } else { "group".into() },
        conversation_title: string(&ev["room_name"]).or_else(|| string(&ev["room_alias"])).map(|s| sanitize_single_line(s, MAX_TITLE_BYTES)),
        sender_id: sender,
        sender_name: sender_display,
        title: None,
        body: sanitize_multiline_body(&raw_body, 64 * 1024),
        occurred_at_ms: timestamp(&ev["origin_server_ts"]),
        meta,
    }))
}

pub fn strip_matrix_reply_fallback(body: &str) -> String {
    if !body.starts_with("> <@") {
        return body.to_owned();
    }
    let mut lines = body.lines().peekable();
    while lines.peek().is_some_and(|l| l.starts_with('>')) {
        lines.next();
    }
    if lines.peek().is_some_and(|l| l.trim().is_empty()) {
        lines.next();
    }
    let rest: Vec<&str> = lines.collect();
    if rest.is_empty() { body.to_owned() } else { rest.join("\n") }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NativeConnectorSecrets;

    #[test]
    fn telegram_utf16_entities_and_matrix_threads_normalize_accurately() {
        let auth = Auth::new([]).unwrap().with_native_secrets(NativeConnectorSecrets {
            telegram_secret: Some("tg-sec-99".into()),
            ..Default::default()
        });
        let update = json!({
            "update_id": 50001,
            "message": {
                "message_id": 88, "message_thread_id": 12, "date": 1796000100,
                "chat": {"id": -100998877, "type": "supergroup", "title": "Core Eng"},
                "from": {"id": 4242, "first_name": "Ada", "last_name": "Lovelace"},
                "text": "🚀🔥 @aumn_bot /deploy now",
                "entities": [
                    {"type": "mention", "offset": 5, "length": 9},
                    {"type": "bot_command", "offset": 15, "length": 7}
                ]
            }
        }).to_string();
        let mut headers = HeaderMap::new();
        headers.insert("x-telegram-bot-api-secret-token", "tg-sec-99".parse().unwrap());
        let ExtendedInbound::Single(ev) = normalize_telegram(&auth, &headers, &update).unwrap() else {
            panic!("expected single telegram event");
        };
        assert_eq!(ev.conversation_id.as_deref(), Some("tg:-100998877:topic:12"));
        assert_eq!(ev.meta["mentions"], json!(["aumn_bot"]));
        assert_eq!(ev.meta["bot_commands"], json!(["/deploy"]));

        let txn = json!({
            "txn_id": "txn-42",
            "events": [{
                "type": "m.room.message", "room_id": "!ops:aumnertic.top", "event_id": "$ev1",
                "sender": "@sre:aumnertic.top", "origin_server_ts": 1796000200000_i64,
                "content": {
                    "msgtype": "m.text",
                    "body": "> <@lead:aumnertic.top> Quoted?\n\nTLS cert renewed cleanly.",
                    "m.relates_to": {"rel_type": "m.thread", "event_id": "$root0"}
                }
            }]
        }).to_string();
        let ExtendedInbound::Batch(evs) = normalize_matrix(&Auth::new([]).unwrap(), &HeaderMap::new(), &txn).unwrap() else {
            panic!("expected matrix batch");
        };
        assert_eq!(evs[0].conversation_id.as_deref(), Some("matrix:!ops:aumnertic.top:thread:$root0"));
        assert_eq!(evs[0].body, "TLS cert renewed cleanly.");
    }
}
