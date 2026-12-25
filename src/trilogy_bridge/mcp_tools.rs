//! Trilogy Federation MCP Server (`POST /v1/trilogy/mcp`).
//!
//! Exposes read + write federation tools over JSON-RPC 2.0 Model Context Protocol (`2025-11-25` &
//! `2026-07-28`) for `aumn-agent` and `aumn-cal` tool-calling loops while leaving the legacy
//! read-only `/mcp` surface strictly untouched:
//! 1. `hub_search_advanced` — search inbox with active snooze filtering & triage enrichment;
//! 2. `hub_ack_cursor` — advance consumer cursor (`POST /v1/consumers/{id}/ack` equivalent);
//! 3. `hub_snooze_event` — snooze an inbox item until timestamp/duration or thread reply;
//! 4. `hub_unsnooze_due` — awaken due or reply-triggered snoozed items;
//! 5. `hub_extract_commitments` — extract `.ics` invites, temporal deadlines, and obligations;
//! 6. `hub_list_proposals` — query tentative/confirmed `aumn-cal` event & todo proposals;
//! 7. `hub_record_feedback` — record `aumn-agent` / `aumn-cal` resolution feedback & clear SLAs;
//! 8. `hub_thread_dossier` — synthesize a cross-channel thread or participant Markdown dossier.

use axum::{
    Json,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::Serialize;
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::{Reader, header as single_header},
    error::{Error, Result},
    read_body,
    types::{CursorUpdate, InboxQuery, POLICIES, SOURCES},
};

use super::{
    cal_outbox_sync::ExtractBatchRequest,
    feedback_loop::{FeedbackOutcome, RecordFeedbackRequest, SnoozeEventRequest},
};

const SUPPORTED_MCP_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2026-07-28"];
const MAX_TRILOGY_MCP_BODY: usize = 128 * 1024;

pub(crate) async fn handle_trilogy_mcp(
    State(state): State<AppState>,
    reader: Reader,
    request: Request,
) -> Result<Response> {
    check_origin(&request, &state)?;
    match *request.method() {
        Method::POST => {}
        Method::GET | Method::DELETE => {
            return Err(Error::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Use POST JSON-RPC for Trilogy Federation MCP",
            ));
        }
        _ => {
            return Err(Error::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "Method not allowed",
            ));
        }
    }

    let is_json = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(Error::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Expected application/json",
        ));
    }

    if let Some(ver) = single_header(request.headers(), "mcp-protocol-version")
        && !SUPPORTED_MCP_VERSIONS.contains(&ver)
    {
        return Err(Error::bad_request("Unsupported MCP-Protocol-Version"));
    }

    let can_mutate = reader.local || state.allow_tcp_cursor_writes;
    let body = read_body(request.into_body(), MAX_TRILOGY_MCP_BODY).await?;
    let payload: Value = match serde_json::from_slice(&body) {
        Ok(v) => v,
        Err(_) => return Ok(rpc_err(Value::Null, -32700, "Parse error")),
    };

    if payload["jsonrpc"].as_str() != Some("2.0") || !payload.is_object() {
        return Ok(rpc_err(
            payload.get("id").cloned().unwrap_or(Value::Null),
            -32600,
            "Invalid JSON-RPC 2.0 request",
        ));
    }

    let id = match payload.get("id") {
        None => {
            return if payload["method"]
                .as_str()
                .is_some_and(|m| m.starts_with("notifications/"))
            {
                Ok(StatusCode::ACCEPTED.into_response())
            } else {
                Ok(rpc_err(Value::Null, -32600, "Missing request id"))
            };
        }
        Some(v) if v.is_string() || v.is_i64() || v.is_u64() => v.clone(),
        Some(_) => return Ok(rpc_err(Value::Null, -32600, "Invalid request id")),
    };

    let Some(method) = payload["method"].as_str() else {
        return Ok(rpc_err(id, -32600, "Missing method"));
    };
    let params = match payload.get("params") {
        None | Some(Value::Null) => json!({}),
        Some(v) if v.is_object() => v.clone(),
        Some(_) => return Ok(rpc_err(id, -32602, "params must be a JSON object")),
    };

    match dispatch_rpc(&state, can_mutate, method, params).await {
        Ok(result) => Ok(rpc_ok(id, result)),
        Err((code, msg)) => Ok(rpc_err(id, code, &msg)),
    }
}

async fn dispatch_rpc(
    state: &AppState,
    can_mutate: bool,
    method: &str,
    params: Value,
) -> std::result::Result<Value, (i32, String)> {
    match method {
        "initialize" => {
            let requested = params["protocolVersion"].as_str().unwrap_or("2025-11-25");
            let negotiated = if SUPPORTED_MCP_VERSIONS.contains(&requested) {
                requested
            } else {
                "2025-11-25"
            };
            Ok(json!({
                "protocolVersion": negotiated,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": {
                    "name": "aumn-hub-trilogy-bridge",
                    "version": env!("CARGO_PKG_VERSION"),
                }
            }))
        }
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": federation_tool_descriptors() })),
        "tools/call" => {
            let name = params["name"]
                .as_str()
                .ok_or_else(|| (-32602, "Missing tool name".to_owned()))?;
            let args = match params.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(v) if v.is_object() => v.clone(),
                Some(_) => return Err((-32602, "Tool arguments must be a JSON object".into())),
            };
            Ok(execute_federation_tool(state, can_mutate, name, args).await)
        }
        _ => Err((-32601, "Method not found".into())),
    }
}

async fn execute_federation_tool(
    state: &AppState,
    can_mutate: bool,
    name: &str,
    args: Value,
) -> Value {
    let require_write = || -> Result<()> {
        if can_mutate {
            Ok(())
        } else {
            Err(Error::forbidden())
        }
    };

    match name {
        "hub_search_advanced" => {
            let hide_snoozed = args["exclude_snoozed"].as_bool().unwrap_or(true);
            let include_triage = args["include_triage"].as_bool().unwrap_or(true);
            let q = InboxQuery {
                after_id: args["after_id"].as_i64(),
                to_id: args["to_id"].as_i64(),
                consumer: args["consumer"].as_str().map(str::to_owned),
                source: args["source"].as_str().map(str::to_owned),
                conversation_id: args["conversation_id"].as_str().map(str::to_owned),
                policy: args["policy"].as_str().map(str::to_owned),
                exclude_policy: args["exclude_policy"].as_str().map(str::to_owned),
                q: args["q"].as_str().map(str::to_owned),
                limit: args["limit"].as_u64().map(|n| n as u32),
            };
            let page = match state.db.inbox(q).await {
                Ok(p) => p,
                Err(e) => return tool_error(&e.message),
            };
            let snoozed_ids: std::collections::BTreeSet<i64> = if hide_snoozed {
                state
                    .db
                    .list_snoozes(Some("snoozed".into()), Some(200))
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.event_id)
                    .collect()
            } else {
                Default::default()
            };

            let mut enriched = Vec::new();
            for ev in page.events {
                if snoozed_ids.contains(&ev.id) {
                    continue;
                }
                let triage = if include_triage {
                    state.db.get_triage_verdict(ev.id).await.ok()
                } else {
                    None
                };
                enriched.push(json!({
                    "event": ev,
                    "triage": triage,
                }));
            }

            tool_success(json!({
                "items": enriched,
                "next_cursor": page.next_cursor,
                "latest_event_id": page.latest_event_id,
                "has_more": page.has_more,
            }))
        }
        "hub_ack_cursor" => {
            if let Err(e) = require_write() {
                return tool_error(&e.message);
            }
            let Some(consumer) = args["consumer"].as_str().map(str::to_owned) else {
                return tool_error("hub_ack_cursor requires string 'consumer'");
            };
            let Some(event_id) = args["event_id"].as_i64().or_else(|| args["id"].as_i64()) else {
                return tool_error("hub_ack_cursor requires integer 'event_id'");
            };
            let rewind = args["rewind"].as_bool().unwrap_or(false);
            let res = state
                .db
                .update_cursor(
                    consumer,
                    CursorUpdate {
                        id: event_id,
                        meta: None,
                        rewind,
                    },
                    !rewind,
                )
                .await;
            tool_result(res)
        }
        "hub_snooze_event" => {
            if let Err(e) = require_write() {
                return tool_error(&e.message);
            }
            let req: SnoozeEventRequest = match serde_json::from_value(args) {
                Ok(r) => r,
                Err(e) => return tool_error(&format!("Invalid snooze arguments: {e}")),
            };
            tool_result(state.db.snooze_inbox_event(req).await)
        }
        "hub_unsnooze_due" => {
            if let Err(e) = require_write() {
                return tool_error(&e.message);
            }
            let as_of_ms = args["as_of_ms"].as_i64();
            tool_result(state.db.awaken_due_snoozes(as_of_ms).await)
        }
        "hub_extract_commitments" => {
            if let Err(e) = require_write() {
                return tool_error(&e.message);
            }
            let req: ExtractBatchRequest = match serde_json::from_value(args) {
                Ok(r) => r,
                Err(e) => return tool_error(&format!("Invalid extract arguments: {e}")),
            };
            tool_result(state.db.trilogy_extract_batch(req).await)
        }
        "hub_list_proposals" => {
            let status = args["status"].as_str().map(str::to_owned);
            let limit = args["limit"].as_u64().map(|n| n as u32);
            match state.db.list_trilogy_proposals(status, limit).await {
                Ok(props) => tool_success(json!({ "proposals": props })),
                Err(e) => tool_error(&e.message),
            }
        }
        "hub_record_feedback" => {
            if let Err(e) = require_write() {
                return tool_error(&e.message);
            }
            let Some(event_id) = args["event_id"].as_i64() else {
                return tool_error("hub_record_feedback requires integer 'event_id'");
            };
            let outcome_str = args["outcome"].as_str().unwrap_or("agent_resolved");
            let outcome = match serde_json::from_value::<FeedbackOutcome>(Value::String(
                outcome_str.to_owned(),
            )) {
                Ok(o) => o,
                Err(_) => return tool_error(&format!("Unknown feedback outcome '{outcome_str}'")),
            };
            let req = RecordFeedbackRequest {
                event_id,
                actor_service: args["actor_service"]
                    .as_str()
                    .unwrap_or("aumn-agent")
                    .to_owned(),
                outcome,
                proposal_id: args["proposal_id"].as_str().map(str::to_owned),
                external_ref: args["external_ref"].as_str().map(str::to_owned),
                notes: args["notes"].as_str().unwrap_or("").to_owned(),
                resolve_entire_thread_sla: args["resolve_entire_thread_sla"]
                    .as_bool()
                    .unwrap_or(true),
                learn_sender_preference: args["learn_sender_preference"]
                    .as_bool()
                    .unwrap_or(false),
            };
            tool_result(state.db.record_trilogy_feedback(req).await)
        }
        "hub_thread_dossier" => {
            if let Some(cid) = args["cluster_id"]
                .as_str()
                .or_else(|| args["conversation_id"].as_str())
            {
                tool_result(state.db.compile_thread_dossier(cid.to_owned()).await)
            } else if let Some(sender) = args["sender"].as_str() {
                tool_result(state.db.compile_participant_dossier(sender.to_owned()).await)
            } else {
                tool_error("Provide 'cluster_id' (or 'conversation_id') or 'sender'")
            }
        }
        _ => tool_error(&format!("Unknown federation MCP tool '{name}'")),
    }
}

fn federation_tool_descriptors() -> Value {
    json!([
        {
            "name": "hub_search_advanced",
            "description": "Search inbox signals with active snooze suppression and triage SLA/VIP enrichment.",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "consumer": { "type": "string" },
                    "after_id": { "type": "integer", "minimum": 0 },
                    "to_id": { "type": "integer", "minimum": 0 },
                    "source": { "type": "string", "enum": SOURCES },
                    "conversation_id": { "type": "string" },
                    "policy": { "type": "string", "enum": POLICIES },
                    "exclude_policy": { "type": "string", "enum": POLICIES },
                    "q": { "type": "string" },
                    "exclude_snoozed": { "type": "boolean" },
                    "include_triage": { "type": "boolean" },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
            }
        },
        {
            "name": "hub_ack_cursor",
            "description": "Advance (or explicitly rewind) a consumer checkpoint cursor after processing events.",
            "annotations": { "readOnlyHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["consumer", "event_id"],
                "additionalProperties": false,
                "properties": {
                    "consumer": { "type": "string" },
                    "event_id": { "type": "integer", "minimum": 0 },
                    "rewind": { "type": "boolean" }
                }
            }
        },
        {
            "name": "hub_snooze_event",
            "description": "Snooze an inbox item until an explicit timestamp or duration, optionally waking early on reply.",
            "annotations": { "readOnlyHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "required": ["event_id"],
                "additionalProperties": false,
                "properties": {
                    "event_id": { "type": "integer", "minimum": 1 },
                    "consumer_id": { "type": "string" },
                    "snoozed_until_ms": { "type": "integer" },
                    "duration_ms": { "type": "integer", "minimum": 1000 },
                    "reason": { "type": "string" },
                    "wake_on_reply": { "type": "boolean" }
                }
            }
        },
        {
            "name": "hub_unsnooze_due",
            "description": "Awaken snoozed items whose timer elapsed or whose conversation received a fresh reply.",
            "annotations": { "readOnlyHint": false },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "as_of_ms": { "type": "integer" }
                }
            }
        },
        {
            "name": "hub_extract_commitments",
            "description": "Extract RFC 5545 .ics invites, bilingual meeting times, deadlines, and obligations into aumn-cal proposals.",
            "annotations": { "readOnlyHint": false, "idempotentHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "event_id": { "type": "integer", "minimum": 1 },
                    "after_id": { "type": "integer", "minimum": 0 },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 },
                    "timezone": { "type": "string" },
                    "enqueue_cal_outbox": { "type": "boolean" }
                }
            }
        },
        {
            "name": "hub_list_proposals",
            "description": "List tentative, pushed, confirmed, or superseded calendar and todo proposals extracted by aumn-hub.",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "status": {
                        "type": "string",
                        "enum": ["tentative", "pushed_to_cal", "confirmed", "superseded", "dismissed", "cancelled"]
                    },
                    "limit": { "type": "integer", "minimum": 1, "maximum": 200 }
                }
            }
        },
        {
            "name": "hub_record_feedback",
            "description": "Record bidirectional resolution or confirmation feedback from aumn-agent or aumn-cal.",
            "annotations": { "readOnlyHint": false },
            "inputSchema": {
                "type": "object",
                "required": ["event_id", "outcome"],
                "additionalProperties": false,
                "properties": {
                    "event_id": { "type": "integer", "minimum": 1 },
                    "actor_service": { "type": "string" },
                    "outcome": {
                        "type": "string",
                        "enum": [
                            "agent_replied", "agent_resolved", "agent_dismissed_noise",
                            "escalated_to_user", "cal_event_confirmed", "cal_event_cancelled", "cal_todo_completed"
                        ]
                    },
                    "proposal_id": { "type": "string" },
                    "external_ref": { "type": "string" },
                    "notes": { "type": "string" },
                    "resolve_entire_thread_sla": { "type": "boolean" },
                    "learn_sender_preference": { "type": "boolean" }
                }
            }
        },
        {
            "name": "hub_thread_dossier",
            "description": "Compile a cross-channel pre-meeting or escalation dossier with timeline excerpts, obligations, and proposals.",
            "annotations": { "readOnlyHint": true },
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "cluster_id": { "type": "string" },
                    "conversation_id": { "type": "string" },
                    "sender": { "type": "string" }
                }
            }
        }
    ])
}

fn check_origin(request: &Request, state: &AppState) -> Result<()> {
    let headers: &HeaderMap = request.headers();
    if !headers.contains_key(header::ORIGIN) {
        return Ok(());
    }
    let Some(origin) = single_header(headers, "origin") else {
        return Err(Error::forbidden());
    };
    if state.mcp_allowed_origins.iter().any(|allowed| allowed == origin) {
        Ok(())
    } else {
        Err(Error::forbidden())
    }
}

fn tool_result<T: Serialize>(res: Result<T>) -> Value {
    match res {
        Ok(val) => match serde_json::to_value(val) {
            Ok(v) => tool_success(v),
            Err(e) => tool_error(&e.to_string()),
        },
        Err(err) => tool_error(&err.message),
    }
}

fn tool_success(structured: Value) -> Value {
    let text = serde_json::to_string(&structured).unwrap_or_else(|_| "{}".into());
    json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": structured,
        "isError": false,
    })
}

fn tool_error(msg: &str) -> Value {
    json!({
        "content": [{ "type": "text", "text": msg }],
        "isError": true,
    })
}

fn rpc_ok(id: Value, result: Value) -> Response {
    let mut resp = Json(json!({ "jsonrpc": "2.0", "id": id, "result": result })).into_response();
    resp.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static("2025-11-25"),
    );
    resp
}

fn rpc_err(id: Value, code: i32, message: &str) -> Response {
    let mut resp = Json(json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message }
    }))
    .into_response();
    resp.headers_mut().insert(
        "mcp-protocol-version",
        HeaderValue::from_static("2025-11-25"),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        auth::Auth,
        db::Db,
        trilogy_bridge::cal_outbox_sync::FlushCalOutboxRequest,
        types::NewEvent,
    };
    use std::sync::Arc;

    #[tokio::test]
    async fn federation_mcp_tools_extract_snooze_dossier_and_sign_cal_outbox() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();
        db.ingest(
            "email".into(),
            NewEvent {
                conversation_id: Some("thread-cal-1".into()),
                sender_name: Some("Chair".into()),
                title: Some("12月28日 10:00 评审会议".into()),
                body: "请各位评委准时参加 12月28日 10:00-11:30 评审会议。请大家提交打分表。".into(),
                occurred_at_ms: Some(1_798_164_000_000),
                ..Default::default()
            },
            "{}".into(),
        )
        .await
        .unwrap();

        let state = AppState {
            db: db.clone(),
            auth: Auth::new([]).unwrap(),
            allow_tcp_cursor_writes: true,
            mcp_allowed_origins: Arc::from([]),
        };

        let listed = dispatch_rpc(&state, true, "tools/list", json!({})).await.unwrap();
        assert_eq!(listed["tools"].as_array().unwrap().len(), 8);

        let ext = execute_federation_tool(
            &state,
            true,
            "hub_extract_commitments",
            json!({ "event_id": 1 }),
        )
        .await;
        assert_eq!(ext["isError"], false);
        assert_eq!(
            ext["structuredContent"]["created_proposals"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        // Verify dry-run signed outbox matches x-aumn-signature-256 format
        let outbox = db
            .flush_trilogy_cal_outbox(FlushCalOutboxRequest {
                hmac_secret: Some("trilogy-shared-secret".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert!(outbox.dry_run);
        assert_eq!(outbox.attempted, 1);
        assert!(
            outbox.signed_previews[0]["headers"]["x-aumn-signature-256"]
                .as_str()
                .unwrap()
                .starts_with("sha256=")
        );

        // Verify `hub_thread_dossier` & `trilogy_cal_wire_feed`
        let dossier = execute_federation_tool(
            &state,
            true,
            "hub_thread_dossier",
            json!({ "conversation_id": "thread-cal-1" }),
        )
        .await;
        assert_eq!(dossier["isError"], false);
        assert!(
            dossier["structuredContent"]["markdown_briefing"]
                .as_str()
                .unwrap()
                .contains("Calendar & Deadline Proposals")
        );

        let feed = db.trilogy_cal_wire_feed(0, Some(10)).await.unwrap();
        assert_eq!(feed.events.len(), 1);
        assert_eq!(feed.next_after_id, 1);
    }
}
