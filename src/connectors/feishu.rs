use aes::Aes256;
use aes::cipher::{BlockDecryptMut, KeyIvInit, block_padding::Pkcs7};
use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Map, Value};

use crate::{
    auth::{
        Auth, DEFAULT_WEBHOOK_SKEW_SECS, FeishuAuth, constant_time_str_eq, hash,
        verify_sha256_hex, verify_timestamp_window,
    },
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    inbox::now_ms,
    types::NewEvent,
};

use super::{Inbound, header, id, parse_object, string, timestamp};

pub(super) fn normalize(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<Inbound> {
    let auth = auth.feishu.as_ref().ok_or_else(Error::unauthorized)?;
    // The endpoint verification request can arrive without signature headers.
    // The separate verification token authorizes only the challenge echo.
    let signed = headers.contains_key("x-lark-signature");
    if signed {
        verify(auth, headers, raw)?;
    }
    let envelope = parse_object(raw)?;
    let encrypted = string(&envelope["encrypt"]);
    let has_encryption = encrypted.is_some();
    let data = if let Some(encrypted) = encrypted {
        let clear = decrypt(encrypted, &auth.encrypt_key)?;
        parse_object(&clear).map_err(|_| Error::unauthorized())?
    } else {
        envelope
    };
    if data["type"].as_str() == Some("url_verification") {
        let token = string(&data["token"]).ok_or_else(Error::unauthorized)?;
        if !constant_time_str_eq(token, &auth.token) {
            return Err(Error::unauthorized());
        }
        return string(&data["challenge"])
            .map(|challenge| Inbound::Challenge(challenge.into()))
            .ok_or_else(|| Error::invalid("Missing Feishu challenge"));
    }
    if !signed || !has_encryption {
        return Err(Error::unauthorized());
    }
    if let Some(hdr_token) = string(&data["header"]["token"]) {
        if !constant_time_str_eq(hdr_token, &auth.token) {
            return Err(Error::unauthorized());
        }
    }
    if data["header"]["event_type"].as_str() != Some("im.message.receive_v1") {
        return Ok(Inbound::Ignore);
    }
    event(&data, headers)
}

fn verify(auth: &FeishuAuth, headers: &HeaderMap, raw: &str) -> Result<()> {
    let time = header(headers, "x-lark-request-timestamp").ok_or_else(Error::unauthorized)?;
    let nonce = header(headers, "x-lark-request-nonce").ok_or_else(Error::unauthorized)?;
    let signature = header(headers, "x-lark-signature").ok_or_else(Error::unauthorized)?;
    // Always evaluate both constant-time SHA-256 verification and replay timestamp window
    // before branching so signature timing cannot leak clock-window vs digest failures.
    let sig_valid = verify_sha256_hex(
        &[
            time.as_bytes(),
            nonce.as_bytes(),
            auth.encrypt_key.as_bytes(),
            raw.as_bytes(),
        ],
        signature,
    );
    let ts_valid = verify_timestamp_window(time, now_ms(), DEFAULT_WEBHOOK_SKEW_SECS);
    if !(sig_valid && ts_valid) {
        return Err(Error::unauthorized());
    }
    Ok(())
}

fn decrypt(encoded: &str, secret: &str) -> Result<String> {
    let mut bytes = STANDARD
        .decode(encoded)
        .map_err(|_| Error::unauthorized())?;
    if bytes.len() < 32 || bytes.len() % 16 != 0 {
        return Err(Error::unauthorized());
    }
    let (iv, ciphertext) = bytes.split_at_mut(16);
    let data = cbc::Decryptor::<Aes256>::new_from_slices(&hash(secret.as_bytes()), iv)
        .map_err(|_| Error::unauthorized())?
        .decrypt_padded_mut::<Pkcs7>(ciphertext)
        .map_err(|_| Error::unauthorized())?;
    String::from_utf8(data.to_vec()).map_err(|_| Error::unauthorized())
}

fn event(data: &Value, headers: &HeaderMap) -> Result<Inbound> {
    let message = &data["event"]["message"];
    let sender = &data["event"]["sender"];
    let message_id = id(&message["message_id"])
        .or_else(|| id(&data["header"]["event_id"]))
        .or_else(|| extract_header_delivery_key(headers))
        .ok_or_else(|| Error::invalid("Missing Feishu message_id"))?;
    let conversation =
        id(&message["chat_id"]).ok_or_else(|| Error::invalid("Missing Feishu chat_id"))?;
    let mut meta = Map::new();
    for key in ["event_id", "tenant_key", "app_id"] {
        if let Some(value) = data["header"].get(key) {
            meta.insert(key.into(), value.clone());
        }
    }
    for key in [
        "message_type",
        "mentions",
        "thread_id",
        "parent_id",
        "root_id",
    ] {
        if let Some(value) = message.get(key) {
            meta.insert(key.into(), value.clone());
        }
    }
    let chat_type = match message["chat_type"].as_str() {
        Some("p2p") => "single",
        Some("group") => "group",
        _ => "unknown",
    };
    let content = message["content"].as_str().unwrap_or_default();
    let parsed =
        serde_json::from_str::<Value>(content).unwrap_or_else(|_| Value::String(content.into()));
    let body = parsed["text"]
        .as_str()
        .or_else(|| parsed.as_str())
        .map(str::to_owned)
        .unwrap_or_else(|| parsed.to_string());
    Ok(NewEvent {
        external_id: Some(message_id),
        conversation_id: Some(conversation),
        chat_type: chat_type.into(),
        conversation_title: string(&message["chat_name"]).map(str::to_owned),
        sender_id: ["open_id", "user_id", "union_id"]
            .iter()
            .find_map(|key| id(&sender["sender_id"][*key])),
        sender_name: string(&sender["name"]).map(str::to_owned),
        title: string(&parsed["title"]).map(str::to_owned),
        body,
        occurred_at_ms: timestamp(&message["create_time"])
            .or_else(|| timestamp(&data["header"]["create_time"])),
        meta,
    }
    .into())
}
