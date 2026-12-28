use axum::{
    Json,
    extract::{FromRequestParts, Request, State},
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::{
    AppState,
    auth::{ClientAuth, header as single_header},
    db::Db,
    error::{Error, Result},
    read_body,
    types::{ContextQuery, ConversationsQuery, InboxQuery, MAX_LIMIT, POLICIES, SOURCES},
};

const MODERN: &str = "2026-07-28";
const LEGACY: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const PROTOCOL_HEADER: &str = "mcp-protocol-version";

pub(crate) async fn handle(State(app): State<AppState>, request: Request) -> Result<Response> {
    let (mut parts, body) = request.into_parts();
    let mut origins = parts.headers.get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next() {
        let allowed = origin
            .to_str()
            .is_ok_and(|origin| app.mcp_allowed_origins.iter().any(|item| item == origin));
        if !allowed || origins.next().is_some() {
            return Err(Error::forbidden());
        }
    }
    ClientAuth::from_request_parts(&mut parts, &app)
        .await?
        .require_mcp()?;
    if parts.method != Method::POST {
        return Ok((
            [(header::ALLOW, "POST")],
            Error::new(
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "MCP accepts POST",
            ),
        )
            .into_response());
    }
    if !parts
        .headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(Error::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "MCP requires application/json",
        ));
    }
    if parts.headers.contains_key(header::ACCEPT)
        && !parts
            .headers
            .get_all(header::ACCEPT)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(','))
            .any(accepts_json)
    {
        return Err(Error::new(
            StatusCode::NOT_ACCEPTABLE,
            "not_acceptable",
            "MCP replies use application/json",
        ));
    }

    let body = read_body(body, 64 * 1024).await?;
    let request = match serde_json::from_slice::<Value>(&body) {
        Ok(request) => request,
        Err(_) => {
            return Ok(rpc_error(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                -32700,
                "Parse error",
            ));
        }
    };
    let version = single_header(&parts.headers, PROTOCOL_HEADER);
    if version.is_none() && parts.headers.contains_key(PROTOCOL_HEADER) {
        let id = request
            .get("id")
            .filter(|id| id.is_string() || id.is_i64() || id.is_u64());
        return Ok(rpc_error(
            StatusCode::BAD_REQUEST,
            id.unwrap_or(&Value::Null),
            -32020,
            "Invalid MCP-Protocol-Version header",
        ));
    }
    // Revision 2025-03-26 allowed JSON-RPC batches.
    if let Some(batch) = request
        .as_array()
        .filter(|batch| !batch.is_empty() && matches!(version, None | Some("2025-03-26")))
    {
        let mut responses = Vec::with_capacity(batch.len());
        for message in batch {
            let (_, response) = dispatch(&app.db, &parts.headers, message).await;
            responses.extend(response);
        }
        return Ok(if responses.is_empty() {
            StatusCode::ACCEPTED.into_response()
        } else {
            Json(responses).into_response()
        });
    }
    let (status, response) = dispatch(&app.db, &parts.headers, &request).await;
    Ok(match response {
        Some(response) => (status, Json(response)).into_response(),
        None => status.into_response(),
    })
}

async fn dispatch(db: &Db, headers: &HeaderMap, request: &Value) -> (StatusCode, Option<Value>) {
    let id = request.get("id");
    let method = request["method"]
        .as_str()
        .filter(|method| !method.is_empty());
    if request["jsonrpc"] != "2.0"
        || method.is_none()
        || id.is_some_and(|id| !(id.is_string() || id.is_i64() || id.is_u64()))
    {
        return failure(
            StatusCode::BAD_REQUEST,
            &Value::Null,
            -32600,
            "Invalid JSON-RPC request",
        );
    }
    let method = method.unwrap();
    let id = match id {
        Some(id) => id,
        None if method.starts_with("notifications/") => return (StatusCode::ACCEPTED, None),
        None => {
            return failure(
                StatusCode::BAD_REQUEST,
                &Value::Null,
                -32600,
                "Request ID is required",
            );
        }
    };
    let params = &request["params"];
    if request
        .get("params")
        .is_some_and(|params| !params.is_object())
    {
        return failure(
            StatusCode::BAD_REQUEST,
            id,
            -32602,
            "params must be an object",
        );
    }
    let version = single_header(headers, PROTOCOL_HEADER);
    let body_version = params["_meta"][META_VERSION].as_str();
    let modern =
        version == Some(MODERN) || body_version == Some(MODERN) || method == "server/discover";
    if let Some(version) = version.filter(|version| *version != MODERN && !LEGACY.contains(version))
    {
        return (
            StatusCode::BAD_REQUEST,
            Some(json!({"jsonrpc":"2.0","id":id,"error":{
                "code":-32022,"message":"Unsupported protocol version",
                "data":{"requested":version,"supported":supported_versions()}
            }})),
        );
    }
    if modern && !modern_headers(headers, version, body_version, method, params) {
        return failure(
            StatusCode::BAD_REQUEST,
            id,
            -32020,
            "MCP request headers must match the body",
        );
    }

    let mut result = match method {
        "initialize" if !modern => {
            let Some(requested) = params["protocolVersion"].as_str() else {
                return failure(StatusCode::OK, id, -32602, "protocolVersion is required");
            };
            let negotiated = if LEGACY.contains(&requested) {
                requested
            } else {
                LEGACY[0]
            };
            json!({"protocolVersion": negotiated, "capabilities": {"tools": {}}, "serverInfo": server_info()})
        }
        "server/discover" => {
            json!({"supportedVersions": supported_versions(), "capabilities": {"tools": {}}})
        }
        "ping" if !modern => json!({}),
        "tools/list" => json!({"tools": tools()}),
        "tools/call" => {
            let Some(name) = params["name"]
                .as_str()
                .filter(|name| TOOL_NAMES.contains(name))
            else {
                return failure(StatusCode::OK, id, -32602, "Unknown tool");
            };
            let arguments = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            match call(db, name, arguments).await {
                Ok(result) => json!({
                    "content":[{"type":"text","text":result.to_string()}],
                    "structuredContent": result
                }),
                Err(err) => json!({
                    "content":[{"type":"text","text":err.message}],
                    "isError":true
                }),
            }
        }
        _ => {
            let status = if modern {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::OK
            };
            return failure(status, id, -32601, "Method not found");
        }
    };
    if modern {
        result["resultType"] = "complete".into();
        result["_meta"]["io.modelcontextprotocol/serverInfo"] = server_info();
    }
    (
        StatusCode::OK,
        Some(json!({"jsonrpc":"2.0","id":id,"result":result})),
    )
}

fn accepts_json(range: &str) -> bool {
    let mut parts = range.split(';').map(str::trim);
    matches!(
        parts.next(),
        Some("application/json" | "application/*" | "*/*")
    ) && !parts.any(|parameter| {
        parameter
            .strip_prefix("q=")
            .and_then(|q| q.parse::<f32>().ok())
            == Some(0.0)
    })
}

fn modern_headers(
    headers: &HeaderMap,
    version: Option<&str>,
    body_version: Option<&str>,
    method: &str,
    params: &Value,
) -> bool {
    if version != Some(MODERN)
        || body_version != version
        || single_header(headers, "mcp-method") != Some(method)
    {
        return false;
    }
    let field = match method {
        "tools/call" | "prompts/get" => "name",
        "resources/read" => "uri",
        _ => return true,
    };
    let name = single_header(headers, "mcp-name");
    let Some(name) = name else {
        return false;
    };
    if let Some(encoded) = name
        .strip_prefix("=?base64?")
        .and_then(|name| name.strip_suffix("?="))
    {
        return STANDARD.decode(encoded).ok().is_some_and(|bytes| {
            params[field]
                .as_str()
                .is_some_and(|value| bytes == value.as_bytes())
        });
    }
    params[field].as_str() == Some(name)
}

fn rpc_error(status: StatusCode, id: &Value, code: i32, message: &str) -> Response {
    (status, Json(rpc_error_body(id, code, message))).into_response()
}

fn failure(
    status: StatusCode,
    id: &Value,
    code: i32,
    message: &str,
) -> (StatusCode, Option<Value>) {
    (status, Some(rpc_error_body(id, code, message)))
}

fn rpc_error_body(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

fn supported_versions() -> Vec<&'static str> {
    std::iter::once(MODERN)
        .chain(LEGACY.iter().copied())
        .collect()
}

fn server_info() -> Value {
    json!({"name":"aumn-hub","version":env!("CARGO_PKG_VERSION")})
}

const TOOL_NAMES: [&str; 4] = [
    "inbox_unread",
    "inbox_search",
    "inbox_context",
    "conversations_list",
];

fn tools() -> Vec<Value> {
    let limit = json!({"type":"integer","minimum":1,"maximum":MAX_LIMIT});
    let source = json!({"type":"string","enum":SOURCES});
    let policy = json!({"type":"string","enum":POLICIES});
    let mut search = json!({
        "after_id":{"type":"integer","minimum":0},
        "to_id":{"type":"integer","minimum":0},
        "consumer":{"type":"string"},
        "source":source, "conversation_id":{"type":"string"},
        "policy":policy,"exclude_policy":policy,"limit":limit
    });
    let unread = search.clone();
    search["q"] = json!({"type":"string","minLength":1});
    vec![
        tool(
            TOOL_NAMES[0],
            "Read inbox events after a cursor without advancing it.",
            unread,
            &[],
        ),
        tool(
            TOOL_NAMES[1],
            "Find messages by keyword, including Chinese text and conversation aliases.",
            search,
            &["q"],
        ),
        tool(
            TOOL_NAMES[2],
            "Read messages around an event in the same conversation.",
            json!({"source":source,"conversation_id":{"type":"string"},"around_id":{"type":"integer","minimum":1},"limit":limit}),
            &["source", "conversation_id", "around_id"],
        ),
        tool(
            TOOL_NAMES[3],
            "List source conversations and their current aliases and policies.",
            json!({"source":source,"policy":policy,"limit":limit,"offset":{"type":"integer","minimum":0}}),
            &[],
        ),
    ]
}

fn tool(name: &str, description: &str, properties: Value, required: &[&str]) -> Value {
    json!({
        "name":name, "description":description,
        "annotations":{"readOnlyHint":true,"destructiveHint":false,"openWorldHint":false},
        "inputSchema":{"type":"object","properties":properties,"required":required,"additionalProperties":false}
    })
}

fn args<T: DeserializeOwned>(value: Value) -> Result<T> {
    serde_json::from_value(value).map_err(|err| Error::bad_request(err.to_string()))
}

async fn call(db: &Db, name: &str, arguments: Value) -> Result<Value> {
    match name {
        "inbox_unread" | "inbox_search" => {
            let mut query: InboxQuery = args(arguments)?;
            if name == "inbox_unread" {
                if query.q.is_some() {
                    return Err(Error::bad_request("Use inbox_search for keywords"));
                }
                if query.after_id.is_none() && query.consumer.is_none() {
                    query.after_id = Some(0);
                }
            } else if query.q.as_deref().is_none_or(|q| q.trim().is_empty()) {
                return Err(Error::bad_request("q must contain searchable text"));
            }
            serde_json::to_value(db.inbox(query).await?).map_err(Error::internal)
        }
        "inbox_context" => {
            let query: ContextQuery = args(arguments)?;
            serde_json::to_value(db.context(query).await?).map_err(Error::internal)
        }
        "conversations_list" => {
            let query: ConversationsQuery = args(arguments)?;
            Ok(json!({"conversations":db.conversations(query).await?}))
        }
        _ => Err(Error::bad_request("Unknown tool")),
    }
}
