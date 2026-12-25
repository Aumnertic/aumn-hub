//! Linear & Jira Issue/Comment Lifecycle Webhooks Connector.
//!
//! - **Linear**: Constant-time `Linear-Signature` HMAC-SHA256 + `webhookTimestamp` replay window;
//!   normalizes `Issue`, `Comment`, and `ProjectUpdate` with `updatedFrom` state/priority diffs.
//! - **Jira**: Constant-time `X-Hub-Signature` (`sha256=<hex>`) + recursive Atlassian Document
//!   Format (ADF) renderer, `changelog.items` field diffing, and issue key (`PROJ-123`) threading.

use axum::http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::{
    auth::{
        Auth, DEFAULT_WEBHOOK_SKEW_SECS, hash, header, verify_hmac_sha256_hex,
        verify_timestamp_window,
    },
    connectors::{id, parse_object, string, timestamp},
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    inbox::now_ms,
    types::NewEvent,
    utf8_safe::{MAX_TITLE_BYTES, sanitize_multiline_body, sanitize_single_line},
};

use super::ExtendedInbound;

fn put_str(meta: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    if let Some(v) = val.filter(|s| !s.is_empty()) {
        meta.insert(key.into(), Value::String(v.to_owned()));
    }
}

pub fn normalize_linear(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<ExtendedInbound> {
    let payload = parse_object(raw)?;
    if let Some(secret) = auth.native_ext.linear_secret.as_deref() {
        let sig = header(headers, "linear-signature").ok_or_else(Error::unauthorized)?;
        let mac_ok = verify_hmac_sha256_hex(secret.as_bytes(), &[raw.as_bytes()], sig, None);
        let ts_ok = payload
            .get("webhookTimestamp")
            .and_then(Value::as_i64)
            .is_none_or(|ts| verify_timestamp_window(&ts.to_string(), now_ms(), DEFAULT_WEBHOOK_SKEW_SECS));
        if !(mac_ok && ts_ok) {
            return Err(Error::unauthorized());
        }
    }

    let action = string(&payload["action"]).unwrap_or("update");
    if action == "remove" {
        return Ok(ExtendedInbound::Ignore);
    }
    let entity_type = string(&payload["type"]).unwrap_or("Issue");
    let data = &payload["data"];
    let delivery = header(headers, "linear-delivery")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|d| format!("linear:delivery:{d}"))
        .or_else(|| id(&payload["webhookId"]).map(|w| format!("linear:wh:{w}")))
        .or_else(|| extract_header_delivery_key(headers));

    let actor_name = string(&payload["actor"]["name"])
        .or_else(|| string(&data["user"]["name"]))
        .or_else(|| string(&data["creator"]["name"]))
        .map(str::to_owned);
    let actor_id = id(&payload["actor"]["id"])
        .or_else(|| id(&data["user"]["id"]))
        .or_else(|| id(&data["creator"]["id"]));

    match entity_type {
        "Issue" => normalize_linear_issue(&payload, data, action, delivery, actor_id, actor_name, raw),
        "Comment" => normalize_linear_comment(&payload, data, action, delivery, actor_id, actor_name, raw),
        "ProjectUpdate" => normalize_linear_project_update(&payload, data, action, delivery, actor_id, actor_name, raw),
        _ => Ok(ExtendedInbound::Ignore),
    }
}

fn normalize_linear_issue(
    payload: &Value,
    data: &Value,
    action: &str,
    delivery: Option<String>,
    actor_id: Option<String>,
    actor_name: Option<String>,
    raw: &str,
) -> Result<ExtendedInbound> {
    let key = string(&data["identifier"])
        .map(str::to_owned)
        .or_else(|| Some(format!("{}-{}", string(&data["team"]["key"])?, data["number"].as_i64()?)))
        .ok_or_else(|| Error::invalid("Linear Issue missing identifier"))?;
    let title = sanitize_single_line(string(&data["title"]).unwrap_or("Untitled Linear Issue"), MAX_TITLE_BYTES);
    let state = string(&data["state"]["name"]).unwrap_or("Open");
    let prio = data["priority"].as_i64().unwrap_or(0);
    let prio_label = linear_priority_label(prio);
    let desc = sanitize_multiline_body(string(&data["description"]).unwrap_or(""), 64 * 1024);
    let diffs = summarize_linear_diffs(&payload["updatedFrom"], data);

    let mut parts = Vec::new();
    if !diffs.is_empty() {
        parts.push(format!("Changes: {}", diffs.join("; ")));
    }
    if !desc.is_empty() && (action == "create" || diffs.is_empty()) {
        parts.push(desc);
    }
    if parts.is_empty() {
        parts.push(format!("[{key}] ({action}) {title} — State: {state}, Priority: {prio_label}"));
    }

    let mut meta = Map::new();
    meta.insert("entity_type".into(), json!("Issue"));
    meta.insert("action".into(), json!(action));
    meta.insert("identifier".into(), json!(key));
    meta.insert("state".into(), json!(state));
    meta.insert("priority".into(), json!(prio));
    meta.insert("priority_label".into(), json!(prio_label));
    if prio == 1 {
        meta.insert("urgent".into(), json!(true));
    }
    put_str(&mut meta, "due_date", string(&data["dueDate"]));
    put_str(&mut meta, "sla_breaches_at", string(&data["slaBreachesAt"]));
    put_str(&mut meta, "assignee", string(&data["assignee"]["name"]).or_else(|| string(&data["assignee"]["email"])));
    put_str(&mut meta, "url", string(&payload["url"]).or_else(|| string(&data["url"])));
    if !diffs.is_empty() {
        meta.insert("transitions".into(), json!(diffs));
    }

    let ext_id = delivery.unwrap_or_else(|| match string(&data["updatedAt"]) {
        Some(u) => format!("linear:issue:{key}:{action}:{u}"),
        None => format!("linear:sha256:{}", hex::encode(hash(raw.as_bytes()))),
    });

    Ok(ExtendedInbound::Single(Box::new(NewEvent {
        external_id: Some(ext_id),
        conversation_id: Some(format!("linear:{key}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{key} {title}")),
        sender_id: actor_id,
        sender_name: actor_name,
        title: Some(format!("[{key}] ({prio_label}/{state}) {title}")),
        body: parts.join("\n\n"),
        occurred_at_ms: timestamp(&data["updatedAt"]).or_else(|| timestamp(&data["createdAt"])).or_else(|| timestamp(&payload["createdAt"])),
        meta,
    })))
}

fn normalize_linear_comment(
    payload: &Value,
    data: &Value,
    action: &str,
    delivery: Option<String>,
    actor_id: Option<String>,
    actor_name: Option<String>,
    raw: &str,
) -> Result<ExtendedInbound> {
    let cid = id(&data["id"]).unwrap_or_else(|| hex::encode(hash(raw.as_bytes())));
    let key = string(&data["issue"]["identifier"])
        .map(str::to_owned)
        .or_else(|| id(&data["issueId"]).map(|i| format!("issue-{i}")))
        .unwrap_or_else(|| "linear-thread".into());
    let title = sanitize_single_line(string(&data["issue"]["title"]).unwrap_or(&key), MAX_TITLE_BYTES);
    let mut meta = Map::new();
    meta.insert("entity_type".into(), json!("Comment"));
    meta.insert("action".into(), json!(action));
    meta.insert("comment_id".into(), json!(cid));
    meta.insert("identifier".into(), json!(key));
    put_str(&mut meta, "url", string(&payload["url"]).or_else(|| string(&data["url"])));

    Ok(ExtendedInbound::Single(Box::new(NewEvent {
        external_id: Some(delivery.unwrap_or_else(|| format!("linear:comment:{cid}:{action}"))),
        conversation_id: Some(format!("linear:{key}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{key} {title}")),
        sender_id: actor_id,
        sender_name: actor_name,
        title: Some(format!("Re: [{key}] {title}")),
        body: sanitize_multiline_body(string(&data["body"]).unwrap_or(""), 64 * 1024),
        occurred_at_ms: timestamp(&data["updatedAt"]).or_else(|| timestamp(&data["createdAt"])),
        meta,
    })))
}

fn normalize_linear_project_update(
    payload: &Value,
    data: &Value,
    action: &str,
    delivery: Option<String>,
    actor_id: Option<String>,
    actor_name: Option<String>,
    raw: &str,
) -> Result<ExtendedInbound> {
    let uid = id(&data["id"]).unwrap_or_else(|| hex::encode(hash(raw.as_bytes())));
    let proj = sanitize_single_line(string(&data["project"]["name"]).unwrap_or("Linear Project"), MAX_TITLE_BYTES);
    let health = string(&data["health"]).unwrap_or("onTrack");
    let mut meta = Map::new();
    meta.insert("entity_type".into(), json!("ProjectUpdate"));
    meta.insert("health".into(), json!(health));
    meta.insert("action".into(), json!(action));

    Ok(ExtendedInbound::Single(Box::new(NewEvent {
        external_id: Some(delivery.unwrap_or_else(|| format!("linear:proj_update:{uid}:{action}"))),
        conversation_id: Some(format!("linear:project:{proj}")),
        chat_type: "channel".into(),
        conversation_title: Some(proj.clone()),
        sender_id: actor_id,
        sender_name: actor_name,
        title: Some(format!("[Project:{health}] {proj}")),
        body: sanitize_multiline_body(string(&data["body"]).unwrap_or(""), 64 * 1024),
        occurred_at_ms: timestamp(&data["createdAt"]).or_else(|| timestamp(&payload["createdAt"])),
        meta,
    })))
}

fn linear_priority_label(p: i64) -> &'static str {
    match p {
        1 => "Urgent",
        2 => "High",
        3 => "Medium",
        4 => "Low",
        _ => "Unprioritized",
    }
}

fn summarize_linear_diffs(updated_from: &Value, cur: &Value) -> Vec<String> {
    let Some(prev) = updated_from.as_object() else { return Vec::new() };
    let mut out = Vec::new();
    if prev.contains_key("stateId") {
        out.push(format!("state -> {}", string(&cur["state"]["name"]).unwrap_or("updated")));
    }
    if let Some(old_p) = prev.get("priority").and_then(Value::as_i64) {
        let cur_p = cur["priority"].as_i64().unwrap_or(0);
        out.push(format!("priority {} -> {}", linear_priority_label(old_p), linear_priority_label(cur_p)));
    }
    if prev.contains_key("assigneeId") {
        out.push(format!("assignee -> {}", string(&cur["assignee"]["name"]).unwrap_or("unassigned")));
    }
    if prev.contains_key("dueDate") {
        out.push(format!("dueDate -> {}", string(&cur["dueDate"]).unwrap_or("cleared")));
    }
    out
}

pub fn normalize_jira(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<ExtendedInbound> {
    if let Some(secret) = auth.native_ext.jira_secret.as_deref() {
        let sig = header(headers, "x-hub-signature").ok_or_else(Error::unauthorized)?;
        if !verify_hmac_sha256_hex(secret.as_bytes(), &[raw.as_bytes()], sig, Some("sha256=")) {
            return Err(Error::unauthorized());
        }
    }
    let payload = parse_object(raw)?;
    let wh_event = string(&payload["webhookEvent"]).unwrap_or("jira:issue_updated");
    if matches!(wh_event, "jira:issue_deleted" | "comment_deleted" | "worklog_deleted") {
        return Ok(ExtendedInbound::Ignore);
    }

    let issue = &payload["issue"];
    let key = string(&issue["key"]).ok_or_else(|| Error::invalid("Jira webhook missing issue.key"))?;
    let fields = &issue["fields"];
    let summary = sanitize_single_line(string(&fields["summary"]).unwrap_or(key), MAX_TITLE_BYTES);
    let status = string(&fields["status"]["name"]).unwrap_or("Open");
    let prio = string(&fields["priority"]["name"]).unwrap_or("Medium");
    let itype = string(&fields["issuetype"]["name"]).unwrap_or("Task");

    let actor = if payload.get("comment").is_some() { &payload["comment"]["updateAuthor"] } else { &payload["user"] };
    let sender_name = string(&actor["displayName"])
        .or_else(|| string(&payload["comment"]["author"]["displayName"]))
        .or_else(|| string(&payload["user"]["displayName"]))
        .map(str::to_owned);
    let sender_id = id(&actor["accountId"])
        .or_else(|| id(&payload["comment"]["author"]["accountId"]))
        .or_else(|| id(&payload["user"]["accountId"]))
        .or_else(|| string(&payload["user"]["name"]).map(str::to_owned));

    let is_comment = wh_event.starts_with("comment_");
    let transitions = extract_jira_changelog(&payload["changelog"]);
    let body = if is_comment {
        extract_jira_text(&payload["comment"]["body"])
    } else {
        let desc = extract_jira_text(&fields["description"]);
        match (transitions.is_empty(), desc.is_empty()) {
            (false, false) => format!("Transitions: {}\n\n{desc}", transitions.join("; ")),
            (false, true) => format!("Transitions: {}", transitions.join("; ")),
            (true, false) => desc,
            (true, true) => format!("[{key}] ({wh_event}) {summary}"),
        }
    };

    let mut meta = Map::new();
    meta.insert("webhook_event".into(), json!(wh_event));
    meta.insert("issue_key".into(), json!(key));
    meta.insert("issue_type".into(), json!(itype));
    meta.insert("status".into(), json!(status));
    meta.insert("priority".into(), json!(prio));
    if matches!(prio.to_ascii_lowercase().as_str(), "highest" | "blocker" | "critical" | "p0") {
        meta.insert("urgent".into(), json!(true));
    }
    put_str(&mut meta, "due_date", string(&fields["duedate"]));
    put_str(&mut meta, "assignee", string(&fields["assignee"]["displayName"]));
    if !transitions.is_empty() {
        meta.insert("transitions".into(), json!(transitions));
    }

    let ext_id = extract_header_delivery_key(headers).unwrap_or_else(|| {
        if is_comment {
            format!("jira:comment:{key}:{}:{wh_event}", id(&payload["comment"]["id"]).unwrap_or_else(|| "0".into()))
        } else if let Some(ts) = payload["timestamp"].as_i64() {
            format!("jira:issue:{key}:{wh_event}:{ts}")
        } else {
            format!("jira:sha256:{}", hex::encode(hash(raw.as_bytes())))
        }
    });

    Ok(ExtendedInbound::Single(Box::new(NewEvent {
        external_id: Some(ext_id),
        conversation_id: Some(format!("jira:{key}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{key} {summary}")),
        sender_id,
        sender_name,
        title: Some(if is_comment { format!("Re: [{key}] {summary}") } else { format!("[{key}] ({prio}/{status}) {summary}") }),
        body,
        occurred_at_ms: timestamp(&payload["timestamp"]).or_else(|| timestamp(&payload["comment"]["updated"])).or_else(|| timestamp(&fields["updated"])),
        meta,
    })))
}

pub fn extract_jira_text(node: &Value) -> String {
    if let Some(s) = node.as_str() {
        return sanitize_multiline_body(s, 64 * 1024);
    }
    if !node.is_object() {
        return String::new();
    }
    let mut out = String::new();
    render_adf(node, &mut out, 0);
    sanitize_multiline_body(out.trim(), 64 * 1024)
}

fn render_adf(node: &Value, out: &mut String, depth: usize) {
    if depth > 24 {
        return;
    }
    let kind = node["type"].as_str().unwrap_or_default();
    let walk_children = |buf: &mut String| {
        if let Some(children) = node["content"].as_array() {
            for c in children {
                render_adf(c, buf, depth + 1);
            }
        }
    };
    match kind {
        "doc" => walk_children(out),
        "paragraph" | "heading" => {
            if kind == "heading" {
                let lvl = node["attrs"]["level"].as_u64().unwrap_or(2).clamp(1, 6) as usize;
                out.push_str(&"#".repeat(lvl));
                out.push(' ');
            }
            walk_children(out);
            out.push('\n');
        }
        "text" => {
            if let Some(t) = node["text"].as_str() {
                out.push_str(t);
            }
        }
        "hardBreak" => out.push('\n'),
        "mention" => {
            let t = string(&node["attrs"]["text"]).or_else(|| string(&node["attrs"]["id"])).unwrap_or("@user");
            if !t.starts_with('@') {
                out.push('@');
            }
            out.push_str(t);
        }
        "inlineCard" => {
            if let Some(u) = string(&node["attrs"]["url"]) {
                out.push_str(u);
            }
        }
        "status" => {
            if let Some(t) = string(&node["attrs"]["text"]) {
                out.push_str(&format!("[{t}]"));
            }
        }
        "codeBlock" => {
            out.push_str("```\n");
            walk_children(out);
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("```\n");
        }
        "blockquote" => {
            out.push_str("> ");
            walk_children(out);
        }
        "bulletList" | "orderedList" => {
            let ordered = kind == "orderedList";
            if let Some(items) = node["content"].as_array() {
                for (idx, item) in items.iter().enumerate() {
                    out.push_str(&if ordered { format!("{}. ", idx + 1) } else { "- ".into() });
                    let mut sub = String::new();
                    if let Some(children) = item["content"].as_array() {
                        for c in children {
                            render_adf(c, &mut sub, depth + 1);
                        }
                    }
                    out.push_str(sub.trim());
                    out.push('\n');
                }
            }
        }
        _ => walk_children(out),
    }
}

fn extract_jira_changelog(changelog: &Value) -> Vec<String> {
    changelog["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let f = string(&item["field"])?;
            Some(format!("{f}: {} -> {}", string(&item["fromString"]).unwrap_or("none"), string(&item["toString"]).unwrap_or("none")))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_linear_issue_transitions_and_jira_adf_documents() {
        let auth = Auth::new([]).unwrap();
        let headers = HeaderMap::new();
        let linear_raw = json!({
            "action": "update", "type": "Issue",
            "actor": {"id": "u-1", "name": "Linus"},
            "updatedFrom": {"priority": 3, "stateId": "old-state"},
            "data": {
                "identifier": "AUMN-108", "title": "Eliminate SQLite WAL write contention",
                "priority": 1, "dueDate": "2026-12-28",
                "state": {"name": "In Review"}, "updatedAt": "2026-12-25T08:30:00Z"
            }
        }).to_string();
        let ExtendedInbound::Single(lin_ev) = normalize_linear(&auth, &headers, &linear_raw).unwrap() else {
            panic!("expected single linear event");
        };
        assert_eq!(lin_ev.conversation_id.as_deref(), Some("linear:AUMN-108"));
        assert_eq!(lin_ev.meta["urgent"], json!(true));
        assert!(lin_ev.body.contains("priority Medium -> Urgent"));

        let jira_raw = json!({
            "webhookEvent": "jira:issue_updated", "timestamp": 1796000050000_i64,
            "user": {"accountId": "acc-9", "displayName": "Grace Hopper"},
            "issue": {
                "key": "HUB-77",
                "fields": {
                    "summary": "Support ADF comment trees",
                    "status": {"name": "In Progress"}, "priority": {"name": "Highest"}, "issuetype": {"name": "Bug"},
                    "description": {
                        "type": "doc", "version": 1,
                        "content": [{"type": "paragraph", "content": [
                            {"type": "text", "text": "Please loop in "},
                            {"type": "mention", "attrs": {"id": "u2", "text": "@oncall"}},
                            {"type": "text", "text": " before Friday."}
                        ]}]
                    }
                }
            },
            "changelog": {"items": [{"field": "status", "fromString": "To Do", "toString": "In Progress"}]}
        }).to_string();
        let ExtendedInbound::Single(jira_ev) = normalize_jira(&auth, &headers, &jira_raw).unwrap() else {
            panic!("expected single jira event");
        };
        assert_eq!(jira_ev.conversation_id.as_deref(), Some("jira:HUB-77"));
        assert_eq!(jira_ev.meta["urgent"], json!(true));
        assert!(jira_ev.body.contains("status: To Do -> In Progress"));
        assert!(jira_ev.body.contains("Please loop in @oncall before Friday."));
    }
}
