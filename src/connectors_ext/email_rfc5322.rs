//! Pure-Rust RFC 5322 / MIME Multipart & IMAP Digest Ingestor.
//!
//! Unfolds RFC 5322 headers, decodes RFC 2047 (`=?UTF-8?B/Q?...?=`), decodes `quoted-printable`
//! and `base64`, recursively walks `multipart/{mixed,alternative,related,digest}`, extracts
//! `text/calendar` `.ics` invites into `meta["ics_attachments"]`, and records attachment manifests.

use std::collections::BTreeMap;

use axum::http::HeaderMap;
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    auth::hash,
    connectors::{generic::email_sender, id, parse_timestamp, string, timestamp},
    connectors_ext::rss_atom::strip_html_to_text,
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    types::NewEvent,
    utf8_safe::{MAX_TITLE_BYTES, sanitize_multiline_body, sanitize_single_line},
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MimeAttachmentSummary {
    pub filename: String,
    pub content_type: String,
    pub size_bytes: usize,
    pub sha256: String,
}

pub fn parse_rfc5322_or_digest(raw: &str, headers: &HeaderMap) -> Result<Vec<NewEvent>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::bad_request("Email/IMAP payload cannot be empty"));
    }
    if trimmed.starts_with('{') {
        let doc: Value = serde_json::from_str(trimmed)
            .map_err(|_| Error::bad_request("Invalid IMAP JSON digest"))?;
        return parse_imap_json_digest(&doc, headers);
    }
    let events = parse_raw_mime_message(raw, headers, None)?;
    if events.is_empty() {
        return Err(Error::invalid("RFC 5322 message contained no readable parts"));
    }
    Ok(events)
}

fn parse_imap_json_digest(doc: &Value, headers: &HeaderMap) -> Result<Vec<NewEvent>> {
    let mailbox = string(&doc["mailbox"]).or_else(|| string(&doc["folder"]));
    if let Some(messages) = doc["messages"].as_array() {
        let mut all = Vec::with_capacity(messages.len());
        for item in messages {
            if let Some(mime) = string(&item["raw_mime"]).or_else(|| string(&item["rfc822"])) {
                let uid_p = id(&item["uid"]).map(|u| format!("imap:{}:{u}", mailbox.unwrap_or("INBOX")));
                let mut parsed = parse_raw_mime_message(mime, headers, uid_p.as_deref())?;
                if let Some(flags) = item.get("flags") {
                    for ev in &mut parsed {
                        ev.meta.insert("imap_flags".into(), flags.clone());
                    }
                }
                all.extend(parsed);
            } else if item.is_object() {
                all.push(parse_structured_imap_item(item, mailbox, headers)?);
            }
        }
        return Ok(all);
    }
    if let Some(mime) = string(&doc["raw_mime"]).or_else(|| string(&doc["rfc822"])) {
        let uid_p = id(&doc["uid"]).map(|u| format!("imap:{}:{u}", mailbox.unwrap_or("INBOX")));
        return parse_raw_mime_message(mime, headers, uid_p.as_deref());
    }
    Ok(vec![parse_structured_imap_item(doc, mailbox, headers)?])
}

fn parse_structured_imap_item(item: &Value, mailbox: Option<&str>, headers: &HeaderMap) -> Result<NewEvent> {
    let subject = string(&item["subject"]).map(|s| decode_rfc2047_words(&sanitize_single_line(s, MAX_TITLE_BYTES)));
    let body = if let Some(p) = string(&item["text"]).or_else(|| string(&item["body"])) {
        sanitize_multiline_body(p, 64 * 1024)
    } else if let Some(h) = string(&item["html"]) {
        strip_html_to_text(h)
    } else {
        subject.clone().ok_or_else(|| Error::invalid("IMAP item requires subject, text, body, or html"))?
    };
    let (sender_id, sender_name) = email_sender(&item["from"]);
    let msg_id = string(&item["message_id"]).map(|m| sanitize_single_line(m, MAX_TITLE_BYTES));
    let uid_ext = id(&item["uid"]).map(|u| format!("imap:{}:{u}", mailbox.unwrap_or("INBOX")));
    let root_ref = first_msg_id(&item["references"])
        .or_else(|| string(&item["in_reply_to"]).map(|r| sanitize_single_line(r, MAX_TITLE_BYTES)))
        .or_else(|| msg_id.clone());

    let mut meta = Map::new();
    if let Some(mb) = mailbox {
        meta.insert("mailbox".into(), json!(mb));
    }
    for key in ["to", "cc", "flags", "uid", "message_id", "in_reply_to", "references", "ics_attachments"] {
        if let Some(v) = item.get(key) {
            meta.insert(key.into(), v.clone());
        }
    }
    let occurred_at_ms = timestamp(&item["occurred_at_ms"])
        .or_else(|| timestamp(&item["internal_date"]))
        .or_else(|| string(&item["date"]).and_then(parse_rfc2822_or_iso));

    Ok(NewEvent {
        external_id: msg_id.or(uid_ext).or_else(|| extract_header_delivery_key(headers)),
        conversation_id: root_ref,
        chat_type: "channel".into(),
        conversation_title: subject.clone(),
        sender_id,
        sender_name,
        title: subject,
        body,
        occurred_at_ms,
        meta,
    })
}

fn first_msg_id(val: &Value) -> Option<String> {
    match val {
        Value::Array(arr) => arr.iter().filter_map(Value::as_str).next().map(|s| sanitize_single_line(s, MAX_TITLE_BYTES)),
        Value::String(s) => s.split_whitespace().next().map(|t| sanitize_single_line(t, MAX_TITLE_BYTES)),
        _ => None,
    }
}

pub fn parse_raw_mime_message(
    raw: &str,
    http_headers: &HeaderMap,
    override_ext_id: Option<&str>,
) -> Result<Vec<NewEvent>> {
    let (hdr_block, body_block) = split_headers_and_body(raw);
    let headers = parse_unfolded_headers(hdr_block);
    let (media_type, params) = parse_mime_content_type(find_header(&headers, "content-type").unwrap_or("text/plain"));

    if media_type == "multipart/digest"
        && let Some(boundary) = params.get("boundary")
    {
        let mut out = Vec::new();
        for (idx, part) in split_multipart_sections(body_block, boundary).into_iter().enumerate() {
            let (ph_str, p_body) = split_headers_and_body(part);
            let p_hdrs = parse_unfolded_headers(ph_str);
            let sub_ct = find_header(&p_hdrs, "content-type").unwrap_or("message/rfc822");
            let inner = if sub_ct.to_ascii_lowercase().starts_with("message/rfc822") { p_body } else { part };
            let sub_id = override_ext_id.map(|b| format!("{b}:part-{idx}"));
            if let Ok(sub) = parse_raw_mime_message(inner, http_headers, sub_id.as_deref()) {
                out.extend(sub);
            }
        }
        if !out.is_empty() {
            return Ok(out);
        }
    }

    let mut acc = MimeAccumulator::default();
    walk_mime_entity(&headers, body_block, &mut acc, 0);

    let subject = find_header(&headers, "subject")
        .map(|s| decode_rfc2047_words(&sanitize_single_line(s, MAX_TITLE_BYTES)))
        .filter(|s| !s.is_empty());
    let decoded_from = decode_rfc2047_words(&sanitize_single_line(find_header(&headers, "from").unwrap_or(""), MAX_TITLE_BYTES));
    let (sender_id, sender_name) = email_sender(&Value::String(decoded_from));

    let message_id = find_header(&headers, "message-id").map(|m| sanitize_single_line(m, MAX_TITLE_BYTES)).filter(|m| !m.is_empty());
    let in_reply_to = find_header(&headers, "in-reply-to")
        .and_then(|r| r.split_whitespace().next())
        .map(|r| sanitize_single_line(r, MAX_TITLE_BYTES))
        .filter(|r| !r.is_empty());
    let refs: Vec<String> = find_header(&headers, "references")
        .map(|r| r.split_whitespace().map(|t| sanitize_single_line(t, MAX_TITLE_BYTES)).filter(|t| !t.is_empty()).collect())
        .unwrap_or_default();

    let conversation_id = refs
        .first()
        .cloned()
        .or_else(|| in_reply_to.clone())
        .or_else(|| message_id.clone())
        .or_else(|| subject.as_ref().map(|s| format!("email:subj:{}", strip_reply_prefixes(s))));

    let chosen_body = if !acc.plain_parts.is_empty() {
        sanitize_multiline_body(&acc.plain_parts.join("\n\n"), 64 * 1024)
    } else if !acc.html_parts.is_empty() {
        strip_html_to_text(&acc.html_parts.join("\n\n"))
    } else if !acc.calendar_parts.is_empty() {
        format!("Calendar invitation attached ({} ICS component(s))", acc.calendar_parts.len())
    } else {
        subject.clone().unwrap_or_default()
    };

    let mut meta = Map::new();
    for (hk, mk) in [
        ("to", "to"), ("cc", "cc"), ("reply-to", "reply_to"), ("message-id", "message_id"),
        ("in-reply-to", "in_reply_to"), ("list-id", "list_id"), ("list-unsubscribe", "list_unsubscribe"),
        ("auto-submitted", "auto_submitted"), ("precedence", "precedence"), ("x-priority", "x_priority"),
    ] {
        if let Some(val) = find_header(&headers, hk) {
            let clean = decode_rfc2047_words(&sanitize_single_line(val, MAX_TITLE_BYTES));
            if !clean.is_empty() {
                meta.insert(mk.into(), Value::String(clean));
            }
        }
    }
    if !refs.is_empty() {
        meta.insert("references".into(), json!(refs));
    }
    if !acc.calendar_parts.is_empty() {
        meta.insert("ics_attachments".into(), json!(acc.calendar_parts));
    }
    if !acc.attachments.is_empty() {
        meta.insert("attachments".into(), json!(acc.attachments));
    }

    let external_id = override_ext_id
        .map(str::to_owned)
        .or(message_id)
        .or_else(|| extract_header_delivery_key(http_headers))
        .unwrap_or_else(|| format!("rfc5322:sha256:{}", hex::encode(hash(raw.as_bytes()))));

    Ok(vec![NewEvent {
        external_id: Some(external_id),
        conversation_id,
        chat_type: "channel".into(),
        conversation_title: subject.as_ref().map(|s| strip_reply_prefixes(s)),
        sender_id,
        sender_name,
        title: subject,
        body: chosen_body,
        occurred_at_ms: find_header(&headers, "date").and_then(parse_rfc2822_or_iso),
        meta,
    }])
}

#[derive(Default)]
struct MimeAccumulator {
    plain_parts: Vec<String>,
    html_parts: Vec<String>,
    calendar_parts: Vec<String>,
    attachments: Vec<MimeAttachmentSummary>,
}

fn walk_mime_entity(headers: &[(String, String)], body: &str, acc: &mut MimeAccumulator, depth: usize) {
    if depth > 12 {
        return;
    }
    let (media_type, ct_params) = parse_mime_content_type(find_header(headers, "content-type").unwrap_or("text/plain"));
    let (disp_type, disp_params) = parse_mime_content_type(find_header(headers, "content-disposition").unwrap_or(""));
    let enc = find_header(headers, "content-transfer-encoding").unwrap_or("7bit");

    if media_type.starts_with("multipart/") {
        if let Some(boundary) = ct_params.get("boundary") {
            for section in split_multipart_sections(body, boundary) {
                let (ph, pb) = split_headers_and_body(section);
                walk_mime_entity(&parse_unfolded_headers(ph), pb, acc, depth + 1);
            }
        }
        return;
    }

    let bytes = decode_transfer_encoding(body, enc);
    let fname = disp_params
        .get("filename")
        .or_else(|| ct_params.get("name"))
        .map(|f| decode_rfc2047_words(&sanitize_single_line(f, 255)));

    let is_ics = matches!(media_type.as_str(), "text/calendar" | "application/ics")
        || fname.as_deref().is_some_and(|n| n.to_ascii_lowercase().ends_with(".ics"));
    if is_ics {
        let ics = String::from_utf8_lossy(&bytes).into_owned();
        if ics.contains("BEGIN:VCALENDAR") {
            acc.calendar_parts.push(ics);
        }
    }

    let is_att = disp_type == "attachment" && !is_ics;
    if !is_att && media_type == "text/plain" {
        acc.plain_parts.push(String::from_utf8_lossy(&bytes).into_owned());
    } else if !is_att && media_type == "text/html" {
        acc.html_parts.push(String::from_utf8_lossy(&bytes).into_owned());
    } else if let Some(name) = fname.or_else(|| is_att.then(|| "unnamed".into())) {
        acc.attachments.push(MimeAttachmentSummary {
            filename: name,
            content_type: media_type,
            size_bytes: bytes.len(),
            sha256: hex::encode(Sha256::digest(&bytes)),
        });
    }
}

fn split_headers_and_body(raw: &str) -> (&str, &str) {
    if let Some(pos) = raw.find("\r\n\r\n") {
        (&raw[..pos], &raw[pos + 4..])
    } else if let Some(pos) = raw.find("\n\n") {
        (&raw[..pos], &raw[pos + 2..])
    } else {
        (raw, "")
    }
}

fn parse_unfolded_headers(block: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for raw_line in block.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with([' ', '\t']) {
            if let Some((_, val)) = out.last_mut() {
                if !val.ends_with(' ') {
                    val.push(' ');
                }
                val.push_str(line.trim());
            }
        } else if let Some((name, val)) = line.split_once(':') {
            out.push((name.trim().to_ascii_lowercase(), val.trim().to_owned()));
        }
    }
    out
}

fn find_header<'a>(headers: &'a [(String, String)], lowercase_name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == lowercase_name).map(|(_, v)| v.as_str())
}

fn parse_mime_content_type(raw: &str) -> (String, BTreeMap<String, String>) {
    let mut segs = split_semicolon_quoted(raw);
    let primary = segs.first().map(|s| s.trim().to_ascii_lowercase()).unwrap_or_default();
    let mut params = BTreeMap::new();
    for seg in segs.drain(1.min(segs.len())..) {
        if let Some((k, v)) = seg.split_once('=') {
            params.insert(k.trim().to_ascii_lowercase(), v.trim().trim_matches(['"', '\'']).to_owned());
        }
    }
    (primary, params)
}

fn split_semicolon_quoted(input: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let (mut in_quotes, mut start, mut i) = (false, 0, 0);
    let b = input.as_bytes();
    while i < b.len() {
        match b[i] {
            b'"' => in_quotes = !in_quotes,
            b'\\' if in_quotes => i += 1,
            b';' if !in_quotes => {
                parts.push(&input[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&input[start..]);
    parts
}

fn split_multipart_sections<'a>(body: &'a str, boundary: &str) -> Vec<&'a str> {
    let delim = format!("--{boundary}");
    let end_delim = format!("--{boundary}--");
    let (mut sections, mut cur_start, mut offset) = (Vec::new(), None, 0);
    for raw_line in body.split_inclusive('\n') {
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        if trimmed == end_delim || trimmed.starts_with(&end_delim) {
            if let Some(s) = cur_start.take() {
                let slice = body[s..offset].trim_end_matches(['\r', '\n']);
                if !slice.is_empty() {
                    sections.push(slice);
                }
            }
            break;
        }
        if trimmed == delim {
            if let Some(s) = cur_start.take() {
                let slice = body[s..offset].trim_end_matches(['\r', '\n']);
                if !slice.is_empty() {
                    sections.push(slice);
                }
            }
            cur_start = Some(offset + raw_line.len());
        }
        offset += raw_line.len();
    }
    if let Some(s) = cur_start {
        let slice = body[s..].trim_end_matches(['\r', '\n']);
        if !slice.is_empty() {
            sections.push(slice);
        }
    }
    sections
}

fn decode_transfer_encoding(body: &str, enc: &str) -> Vec<u8> {
    match enc.trim().to_ascii_lowercase().as_str() {
        "base64" => {
            let compact: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            STANDARD.decode(&compact).unwrap_or_else(|_| body.as_bytes().to_vec())
        }
        "quoted-printable" => decode_qp(body, false),
        _ => body.as_bytes().to_vec(),
    }
}

fn decode_qp(input: &str, underscore_space: bool) -> Vec<u8> {
    let b = input.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'=' {
            if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') {
                i += 3;
                continue;
            }
            if b.get(i + 1) == Some(&b'\n') {
                i += 2;
                continue;
            }
            if let (Some(&hi), Some(&lo)) = (b.get(i + 1), b.get(i + 2))
                && let (Some(h), Some(l)) = (hex_val(hi), hex_val(lo))
            {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if underscore_space && b[i] == b'_' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn decode_rfc2047_words(input: &str) -> String {
    if !input.contains("=?") {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let (mut cursor, mut prev_encoded) = (0, false);
    while let Some(rel) = input[cursor..].find("=?") {
        let start = cursor + rel;
        let between = &input[cursor..start];
        if !(prev_encoded && between.chars().all(char::is_whitespace)) {
            out.push_str(between);
        }
        if let Some((decoded, consumed)) = decode_one_rfc2047(&input[start..]) {
            out.push_str(&decoded);
            cursor = start + consumed;
            prev_encoded = true;
        } else {
            out.push_str("=?");
            cursor = start + 2;
            prev_encoded = false;
        }
    }
    out.push_str(&input[cursor..]);
    out
}

fn decode_one_rfc2047(slice: &str) -> Option<(String, usize)> {
    let rest = slice.strip_prefix("=?")?;
    let q1 = rest.find('?')?;
    let after_cs = &rest[q1 + 1..];
    let q2 = after_cs.find('?')?;
    let enc = &after_cs[..q2];
    let after_enc = &after_cs[q2 + 1..];
    let end = after_enc.find("?=")?;
    let payload = &after_enc[..end];
    let bytes = if enc.eq_ignore_ascii_case("b") {
        STANDARD.decode(payload.trim()).ok()?
    } else if enc.eq_ignore_ascii_case("q") {
        decode_qp(payload, true)
    } else {
        return None;
    };
    Some((String::from_utf8_lossy(&bytes).into_owned(), 2 + q1 + 1 + q2 + 1 + end + 2))
}

pub fn strip_reply_prefixes(subject: &str) -> String {
    let mut cur = subject.trim();
    loop {
        let mut next = None;
        for p in ["re:", "fwd:", "fw:", "aw:", "回复:", "回复：", "转发:", "转发："] {
            if cur.len() >= p.len() && cur.is_char_boundary(p.len()) && cur[..p.len()].eq_ignore_ascii_case(p) {
                next = Some(cur[p.len()..].trim_start());
                break;
            }
        }
        match next {
            Some(n) if n.len() < cur.len() => cur = n,
            _ => break,
        }
    }
    if cur.is_empty() { subject.trim().to_owned() } else { cur.to_owned() }
}

fn parse_rfc2822_or_iso(date_str: &str) -> Option<i64> {
    let clean = sanitize_single_line(date_str, 128);
    let stripped = clean.rfind('(').filter(|&_i| clean.ends_with(')')).map_or(clean.as_str(), |i| clean[..i].trim_end());
    jiff::fmt::rfc2822::parse(stripped)
        .ok()
        .map(|z| z.timestamp().as_millisecond())
        .or_else(|| parse_timestamp(stripped))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc5322_multipart_email_with_rfc2047_qp_and_ics_invite() {
        let raw_mime = concat!(
            "From: =?UTF-8?B?57uE5aeU?= <committee@contest.example.org>\r\n",
            "To: team@aumnertic.top\r\n",
            "Subject: Re: =?UTF-8?B?5oql5ZCN56Gu6K6k?=\r\n \t=?UTF-8?Q?_&_Defense_Schedule?=\r\n",
            "Date: Fri, 25 Dec 2026 16:30:00 +0800 (CST)\r\n",
            "Message-ID: <msg-9001@contest.example.org>\r\n",
            "References: <thread-root-01@contest.example.org>\r\n",
            "Content-Type: multipart/mixed; boundary=\"BOUNDARY_42\"\r\n\r\n",
            "--BOUNDARY_42\r\n",
            "Content-Type: text/plain; charset=\"utf-8\"\r\n",
            "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
            "Please attend final defense on Dec 28=20=\r\nat Room 302.\r\n",
            "--BOUNDARY_42\r\n",
            "Content-Type: text/calendar; method=REQUEST; name=\"invite.ics\"\r\n\r\n",
            "BEGIN:VCALENDAR\r\nBEGIN:VEVENT\r\nUID:def-2026@contest.example.org\r\nSUMMARY:Final Defense\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
            "--BOUNDARY_42--\r\n"
        );
        let events = parse_rfc5322_or_digest(raw_mime, &HeaderMap::new()).unwrap();
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev.external_id.as_deref(), Some("<msg-9001@contest.example.org>"));
        assert_eq!(ev.conversation_id.as_deref(), Some("<thread-root-01@contest.example.org>"));
        assert_eq!(ev.sender_id.as_deref(), Some("committee@contest.example.org"));
        assert_eq!(ev.sender_name.as_deref(), Some("组委"));
        assert_eq!(ev.title.as_deref(), Some("Re: 报名确认 & Defense Schedule"));
        assert_eq!(ev.conversation_title.as_deref(), Some("报名确认 & Defense Schedule"));
        assert!(ev.body.contains("Please attend final defense on Dec 28 at Room 302."));
        assert_eq!(ev.meta["ics_attachments"].as_array().unwrap().len(), 1);
    }
}
