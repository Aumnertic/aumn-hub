use aumn_hub::{
    AppState,
    auth::{Auth, Permissions, Scope, TokenGrant, Transports},
    db::Db,
    router,
};
use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

struct Fixture {
    _directory: TempDir,
    tcp: Router,
    uds: Router,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let app = AppState {
            db: Db::open(&directory.path().join("hub.db")).unwrap(),
            auth: Auth::new([
                (Scope::ReadWrite, "readwrite-fixture".into()),
                (Scope::Reader, "reader-fixture".into()),
                (Scope::Webhook("dingtalk"), "ding-fixture".into()),
                (Scope::Webhook("custom"), "custom-fixture".into()),
                (Scope::Webhook("email"), "email-fixture".into()),
            ])
            .unwrap(),
            mcp_allowed_origins: vec!["https://client.example".into()].into(),
        };
        Self {
            _directory: directory,
            tcp: router(app.clone(), false),
            uds: router(app, true),
        }
    }
}

async fn request(
    app: &Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: impl Into<Body>,
    headers: &[(&str, &str)],
) -> (StatusCode, Value) {
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json");
    if let Some(token) = bearer {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = app
        .clone()
        .oneshot(request.body(body.into()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (
        status,
        if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&body).unwrap()
        },
    )
}

async fn get(app: &Router, path: &str, bearer: Option<&str>) -> (StatusCode, Value) {
    request(app, "GET", path, bearer, Body::empty(), &[]).await
}

async fn write(
    app: &Router,
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: Value,
) -> (StatusCode, Value) {
    request(app, method, path, bearer, body.to_string(), &[]).await
}

fn url(path: &str, pairs: &[(&str, &str)]) -> String {
    let mut url = reqwest::Url::parse(&format!("http://localhost{path}")).unwrap();
    url.query_pairs_mut().extend_pairs(pairs.iter().copied());
    format!("{}?{}", url.path(), url.query().unwrap())
}

fn ids(response: &Value) -> Vec<u64> {
    response["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| event["id"].as_u64().unwrap())
        .collect()
}

#[tokio::test]
async fn dingtalk_idempotency_search_and_scope_boundaries() {
    let Fixture {
        _directory,
        tcp,
        uds,
    } = Fixture::new();
    let (status, health) = get(&tcp, "/healthz", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(health["latest_event_id"], 0);
    let raw = r#"{ "title": "竞赛通知群", "content": "小陈: 请提交报名表和身份证",
        "actions": ["open","dingtalk_new_message$$群:$$special/42$$msg-1$$1796000000000"],
        "delivery_id":"first","hints":{"urgency":1} }"#;

    let insert = || {
        request(
            &tcp,
            "POST",
            "/webhooks/dingtalk",
            Some("ding-fixture"),
            raw,
            &[],
        )
    };
    let ((s1, w1), (s2, w2)) = tokio::join!(insert(), insert());
    assert_eq!((s1, s2), (StatusCode::OK, StatusCode::OK));
    assert_eq!((&w1["id"], &w2["id"]), (&json!(1), &json!(1)));
    assert_ne!(w1["duplicate"], w2["duplicate"]);
    assert_eq!(get(&tcp, "/healthz", None).await.1["latest_event_id"], 1);

    let reader = Some("reader-fixture");
    let readwrite = Some("readwrite-fixture");
    for path in [
        "/v1/inbox",
        "/v1/inbox/1?include_raw=1",
        "/v1/conversations",
        "/v1/consumers/hook",
        "/mcp",
    ] {
        assert_eq!(
            get(&tcp, path, Some("ding-fixture")).await.0,
            StatusCode::FORBIDDEN
        );
        // Both TCP and UDS require Bearer credentials; no unauthenticated local bypass.
        assert_eq!(get(&tcp, path, None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(get(&uds, path, None).await.0, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(
        get(&uds, "/v1/inbox", Some("ding-fixture")).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&tcp, "POST", "/webhooks/dingtalk", reader, raw, &[])
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&tcp, "POST", "/webhooks/dingtalk", readwrite, raw, &[])
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &tcp,
            "POST",
            "/webhooks/email",
            Some("ding-fixture"),
            raw,
            &[]
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&uds, "POST", "/webhooks/dingtalk", None, raw, &[])
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    let (code, detail) = get(&tcp, "/v1/inbox/1?include_raw=1", reader).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(detail["raw_json"], raw);
    assert_eq!(detail["chat_type"], "group");
    assert_eq!(detail["conversation_id"], "群:$$special/42");
    assert_eq!(detail["external_id"], "群:$$special/42:msg-1");
    assert_eq!(detail["sender_name"], "小陈");
    assert_eq!(detail["body"], "请提交报名表和身份证");
    assert_eq!(detail["occurred_at_ms"], 1796000000000_i64);
    assert_eq!(detail["meta_json"]["hints"]["urgency"], 1);
    assert!(
        get(&tcp, "/v1/inbox/1", reader)
            .await
            .1
            .get("raw_json")
            .is_none()
    );
    for term in ["报名表", "身份证", "小陈", "竞赛通知群"] {
        let (code, page) = get(&tcp, &url("/v1/inbox", &[("q", term)]), reader).await;
        assert_eq!(code, StatusCode::OK, "{page}");
        assert_eq!(ids(&page), [1], "query {term}");
        assert!(page["events"][0].get("raw_json").is_none());
    }
    assert_eq!(
        get(&tcp, &url("/v1/inbox", &[("q", "\"*)")]), reader)
            .await
            .0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(&tcp, "/v1/inbox?limit=no", reader).await.1["error"]["code"],
        "bad_request"
    );
    assert_eq!(
        get(&tcp, "/v1/inbox/99", reader).await.0,
        StatusCode::NOT_FOUND
    );

    // Read-only key cannot patch conversations on either TCP or UDS.
    let conv_path = "/v1/conversations/dingtalk/%E7%BE%A4%3A%24%24special%2F42";
    assert_eq!(
        write(&tcp, "PATCH", conv_path, reader, json!({"alias":"x"}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        write(&uds, "PATCH", conv_path, reader, json!({"alias":"x"}))
            .await
            .0,
        StatusCode::FORBIDDEN
    );

    // Read-write key can patch conversations on TCP and UDS.
    let (status, _) = write(
        &tcp,
        "PATCH",
        conv_path,
        readwrite,
        json!({"alias":"比赛报名入口","policy":"mute"}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page = get(&tcp, &url("/v1/inbox", &[("q", "报名入口")]), reader)
        .await
        .1;
    assert_eq!(ids(&page), [1]);
    assert_eq!(page["events"][0]["display_title"], "比赛报名入口");
    assert!(ids(&get(&tcp, "/v1/inbox?policy!=mute", reader).await.1).is_empty());
    assert_eq!(
        ids(&get(&tcp, "/v1/inbox?policy=mute", reader).await.1),
        [1]
    );
    assert_eq!(
        get(&tcp, "/v1/conversations?policy=mute", reader).await.1["conversations"][0]["alias"],
        "比赛报名入口"
    );
    let (status, updated) = write(&uds, "PATCH", conv_path, readwrite, json!({"alias":null})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(updated["alias"], Value::Null);
    assert_eq!(updated["policy"], "mute");
}

#[tokio::test]
async fn forward_pagination_context_and_monotonic_independent_cursors() {
    let Fixture {
        _directory,
        tcp,
        uds,
    } = Fixture::new();
    let rw = Some("readwrite-fixture");
    let ro = Some("reader-fixture");
    for n in 1..=9 {
        let cid = if n == 4 { "other" } else { "主群" };
        let (status, receipt) = write(&tcp, "POST", "/webhooks/custom", Some("custom-fixture"), json!({
            "external_id":format!("row-{n}"), "conversation_id":cid, "body":format!("第 {n} 条"),
        })).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(receipt["id"], n);
    }
    let path = url(
        "/v1/inbox",
        &[("consumer", "hook-a"), ("limit", "3"), ("to_id", "7")],
    );
    let first = get(&uds, &path, rw).await.1;
    assert_eq!(ids(&first), [1, 2, 3]);
    assert_eq!(first["next_cursor"], 3);
    assert_eq!(first["has_more"], true);
    let cursor = "/v1/consumers/hook-a";
    assert_eq!(get(&uds, cursor, ro).await.1["last_event_id"], 0);
    let ack = format!("{cursor}/ack");
    let set = format!("{cursor}/cursor");

    // Read-only key cannot write cursors on TCP or UDS; unauthenticated UDS returns 401.
    assert_eq!(
        write(&tcp, "POST", &ack, ro, json!({"id":3})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        write(&uds, "POST", &ack, ro, json!({"id":3})).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        write(&uds, "POST", &ack, None, json!({"id":3})).await.0,
        StatusCode::UNAUTHORIZED
    );

    // Read-write key can write cursors on both TCP and UDS.
    let (status, a) = write(
        &tcp,
        "POST",
        &ack,
        rw,
        json!({"id":3,"meta":{"scope":"urgent"}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(a["last_event_id"], 3);
    assert_eq!(a["meta_json"]["scope"], "urgent");
    let (_, b) = write(
        &uds,
        "POST",
        &ack,
        rw,
        json!({"id":2,"meta":{"scope":"stale"}}),
    )
    .await;
    assert_eq!(a, b);
    assert_eq!(
        get(&uds, "/v1/consumers/hook-b", rw).await.1["last_event_id"],
        0
    );
    assert_eq!(ids(&get(&uds, &path, rw).await.1), [4, 5, 6]);
    let c = get(&uds, "/v1/inbox?consumer=hook-a&after_id=6&to_id=7", rw)
        .await
        .1;
    assert_eq!(ids(&c), [7]);
    assert_eq!(c["has_more"], false);
    assert_eq!(
        write(&uds, "PUT", &set, rw, json!({"id":1})).await.1["error"]["code"],
        "rewind_required"
    );
    assert_eq!(
        write(&uds, "POST", &ack, rw, json!({"id":99})).await.1["error"]["code"],
        "cursor_ahead"
    );
    assert_eq!(
        write(
            &uds,
            "PUT",
            &set,
            rw,
            json!({"last_event_id":1,"rewind":true})
        )
        .await
        .1["last_event_id"],
        1
    );
    let (left, right) = tokio::join!(
        write(&uds, "POST", &ack, rw, json!({"id":5})),
        write(&tcp, "POST", &ack, rw, json!({"id":7})),
    );
    assert_eq!((left.0, right.0), (StatusCode::OK, StatusCode::OK));
    assert_eq!(get(&uds, cursor, rw).await.1["last_event_id"], 7);

    let context = |anchor| {
        url(
            "/v1/inbox/context",
            &[
                ("source", "custom"),
                ("conversation_id", "主群"),
                ("limit", "5"),
                ("around_id", anchor),
            ],
        )
    };
    assert_eq!(ids(&get(&uds, &context("5"), rw).await.1), [2, 3, 5, 6, 7]);
    assert_eq!(ids(&get(&uds, &context("9"), rw).await.1), [5, 6, 7, 8, 9]);
    assert_eq!(get(&uds, &context("4"), rw).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn dingtalk_fallback_and_email_relay_preserve_identity() {
    let Fixture {
        _directory,
        tcp,
        uds,
    } = Fixture::new();
    let ding = Some("ding-fixture");
    let ro = Some("reader-fixture");
    let raw = json!({"app":"dingtalk", "title":"成员", "content":"你好", "actions": [],
        "cid":"u1:u2", "timestamp_ms":1796000000001_i64, "delivery_id":"07b28ef4-d019-4459-9f75-c76610056fd7"});
    let (_, receipt) = write(&tcp, "POST", "/webhooks/dingtalk", ding, raw.clone()).await;
    assert_eq!(receipt["id"], 1);
    assert_eq!(
        write(&tcp, "POST", "/webhooks/dingtalk", ding, raw).await.1["duplicate"],
        true
    );
    let row = get(&uds, "/v1/inbox/1", ro).await.1;
    assert_eq!(
        row["external_id"],
        "delivery:07b28ef4-d019-4459-9f75-c76610056fd7"
    );
    assert_eq!(row["chat_type"], "single");
    assert_eq!(row["sender_name"], "成员");
    assert_eq!(row["occurred_at_ms"], 1796000000001_i64);

    let legacy = json!({"title":"钉钉提示","content":"","actions":[],"timestamp_ms":42});
    assert_eq!(
        write(&tcp, "POST", "/webhooks/dingtalk", ding, legacy.clone())
            .await
            .1["id"],
        2
    );
    assert_eq!(
        write(&tcp, "POST", "/webhooks/dingtalk", ding, legacy)
            .await
            .1["duplicate"],
        true
    );

    let email = Some("email-fixture");
    let data = json!({"message_id":"<reply@example.test>","references":["<root@example.test>"],
        "from":"值班员 <staff@example.test>","subject":"报名提醒","text":"请现场签到","date":"Mon, 07 Dec 2026 08:30:00 +0800"});
    assert_eq!(
        write(&tcp, "POST", "/webhooks/email", email, data.clone())
            .await
            .1["id"],
        3
    );
    assert_eq!(
        write(&tcp, "POST", "/webhooks/email", email, data).await.1["duplicate"],
        true
    );
    let row = get(&uds, "/v1/inbox/3", ro).await.1;
    assert_eq!(row["conversation_id"], "<root@example.test>");
    assert_eq!(row["sender_id"], "staff@example.test");
    assert_eq!(row["sender_name"], "值班员");
    assert_eq!(row["title"], "报名提醒");
    assert_eq!(row["body"], "请现场签到");
    assert_eq!(
        row["occurred_at_ms"],
        "2026-12-07T00:30:00Z"
            .parse::<jiff::Timestamp>()
            .unwrap()
            .as_millisecond()
    );

    let big = vec![b'a'; 1024 * 1024 + 1];
    let (status, result) = request(&tcp, "POST", "/webhooks/dingtalk", ding, big, &[]).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(result["error"]["code"], "payload_too_large");
}

#[tokio::test]
async fn mcp_tools_are_stateless_and_accept_both_readwrite_and_reader_keys() {
    let Fixture {
        _directory,
        tcp,
        uds,
    } = Fixture::new();
    write(
        &tcp,
        "POST",
        "/webhooks/custom",
        Some("custom-fixture"),
        json!({
            "body":"立即提交报名表", "conversation_id":"c1"
        }),
    )
    .await;
    let init = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}});
    // Default readwrite key works for MCP/desktop out of the box, and reader key works too.
    for bearer in [Some("readwrite-fixture"), Some("reader-fixture")] {
        let (status, response) = write(&tcp, "POST", "/mcp", bearer, init.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(response["result"]["protocolVersion"], "2025-11-25");
    }

    let bearer = Some("readwrite-fixture");
    let (status, _) = request(
        &tcp,
        "POST",
        "/mcp",
        bearer,
        init.to_string(),
        &[("origin", "https://untrusted.example")],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let discovery = json!({"jsonrpc":"2.0","id":1,"method":"server/discover","params":{
        "_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}
    }});
    let (status, result) = request(
        &tcp,
        "POST",
        "/mcp",
        bearer,
        discovery.to_string(),
        &[
            ("origin", "https://client.example"),
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "server/discover"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["result"]["supportedVersions"][0], "2026-07-28");
    assert_eq!(result["result"]["resultType"], "complete");
    assert_eq!(
        result["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
        "aumn-hub"
    );

    let methods = json!({"jsonrpc":"2.0","id":"list","method":"tools/list"});
    let (_, listing) = write(&tcp, "POST", "/mcp", bearer, methods).await;
    let names: Vec<_> = listing["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| {
            assert_eq!(tool["annotations"]["readOnlyHint"], true);
            tool["name"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        names,
        [
            "inbox_unread",
            "inbox_search",
            "inbox_context",
            "conversations_list"
        ]
    );
    for (name, args) in [
        ("inbox_unread", json!({"consumer":"hook-mcp"})),
        ("inbox_search", json!({"q":"报名表"})),
        (
            "inbox_context",
            json!({"source":"custom","conversation_id":"c1","around_id":1}),
        ),
        ("conversations_list", json!({"source":"custom"})),
    ] {
        let payload = json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{
            "name":name, "arguments":args,"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}
        }});
        let headers = [
            ("mcp-protocol-version", "2026-07-28"),
            ("mcp-method", "tools/call"),
            ("mcp-name", name),
            ("accept", "application/json, text/event-stream"),
        ];
        let (status, result) =
            request(&tcp, "POST", "/mcp", bearer, payload.to_string(), &headers).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(result["result"]["resultType"], "complete");
        let content = &result["result"]["structuredContent"];
        if name == "conversations_list" {
            assert_eq!(content["conversations"][0]["conversation_id"], "c1");
        } else {
            assert_eq!(ids(content), [1]);
        }
        let (status, err) = request(
            &tcp,
            "POST",
            "/mcp",
            bearer,
            payload.to_string(),
            &headers[..2],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(err["error"]["code"], -32020);
    }
    assert_eq!(
        get(&uds, "/v1/consumers/hook-mcp", Some("reader-fixture"))
            .await
            .1["last_event_id"],
        0
    );
    assert_eq!(
        get(&tcp, "/mcp", bearer).await.0,
        StatusCode::METHOD_NOT_ALLOWED
    );
    let ack = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ack","arguments":{"id":1}}});
    assert_eq!(
        write(&tcp, "POST", "/mcp", bearer, ack).await.1["error"]["code"],
        -32602
    );
    let initialized = json!({"jsonrpc":"2.0","method":"notifications/initialized"});
    assert_eq!(
        write(&tcp, "POST", "/mcp", bearer, initialized).await.0,
        StatusCode::ACCEPTED
    );
}

#[tokio::test]
async fn custom_token_permissions_and_transport_restrictions() {
    let directory = tempfile::tempdir().unwrap();
    let app = AppState {
        db: Db::open(&directory.path().join("hub.db")).unwrap(),
        auth: Auth::from_grants([
            (TokenGrant::new(Scope::Webhook("custom")), "wh-token".into()),
            (
                TokenGrant::new(Scope::Custom(Permissions {
                    read: false,
                    mcp: true,
                    conversations_write: false,
                    cursors_write: false,
                })),
                "mcp-only".into(),
            ),
            (
                TokenGrant::new(Scope::Custom(Permissions {
                    read: true,
                    mcp: false,
                    conversations_write: true,
                    cursors_write: false,
                })),
                "triage-only".into(),
            ),
            (
                TokenGrant::with_transports(Scope::ReadWrite, Transports::UDS_ONLY),
                "uds-only-rw".into(),
            ),
            (
                TokenGrant::with_transports(Scope::Reader, Transports::TCP_ONLY),
                "tcp-only-ro".into(),
            ),
        ])
        .unwrap(),
        mcp_allowed_origins: vec![].into(),
    };
    let tcp = router(app.clone(), false);
    let uds = router(app, true);

    assert_eq!(
        write(
            &tcp,
            "POST",
            "/webhooks/custom",
            Some("wh-token"),
            json!({"conversation_id":"c1","body":"hello"}),
        )
        .await
        .0,
        StatusCode::OK
    );

    let mcp_req = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    // mcp-only: MCP succeeds, REST read & writes forbidden.
    assert_eq!(
        write(&tcp, "POST", "/mcp", Some("mcp-only"), mcp_req.clone())
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        get(&tcp, "/v1/inbox", Some("mcp-only")).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        write(
            &tcp,
            "PATCH",
            "/v1/conversations/custom/c1",
            Some("mcp-only"),
            json!({"alias":"x"}),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        write(
            &tcp,
            "POST",
            "/v1/consumers/c/ack",
            Some("mcp-only"),
            json!({"id":1}),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // triage-only: REST read + conversation patch succeed, MCP & cursor ack forbidden.
    assert_eq!(
        get(&tcp, "/v1/inbox", Some("triage-only")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        write(
            &tcp,
            "PATCH",
            "/v1/conversations/custom/c1",
            Some("triage-only"),
            json!({"alias":"重要"}),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        write(&tcp, "POST", "/mcp", Some("triage-only"), mcp_req.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        write(
            &tcp,
            "POST",
            "/v1/consumers/c/ack",
            Some("triage-only"),
            json!({"id":1}),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    // uds-only-rw: allowed on UDS, forbidden on TCP.
    assert_eq!(
        write(
            &uds,
            "POST",
            "/v1/consumers/c/ack",
            Some("uds-only-rw"),
            json!({"id":1}),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        get(&tcp, "/v1/inbox", Some("uds-only-rw")).await.0,
        StatusCode::FORBIDDEN
    );

    // tcp-only-ro: allowed on TCP, forbidden on UDS.
    assert_eq!(
        get(&tcp, "/v1/inbox", Some("tcp-only-ro")).await.0,
        StatusCode::OK
    );
    assert_eq!(
        get(&uds, "/v1/inbox", Some("tcp-only-ro")).await.0,
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn consumer_backlog_counts_unread_rows_without_checkpointing() {
    let Fixture {
        _directory: directory,
        tcp,
        uds,
    } = Fixture::new();
    let reader = Some("reader-fixture");
    let rw = Some("readwrite-fixture");
    let consumer = "/v1/consumers/hook%2Fdaily";
    let path = format!("{consumer}/backlog");
    assert_eq!(get(&tcp, &path, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(get(&uds, &path, None).await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(
        get(&tcp, &path, Some("custom-fixture")).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get(&uds, "/v1/consumers/%20/backlog", reader).await.0,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(&uds, &format!("{path}?source=email"), reader).await.0,
        StatusCode::BAD_REQUEST
    );

    let empty = json!({
        "consumer_id":"hook/daily", "last_event_id":0, "latest_event_id":0,
        "unread_count":0, "oldest_event_id":null, "oldest_received_at_ms":null, "by_source":[],
    });
    assert_eq!(
        get(&tcp, &path, reader).await,
        (StatusCode::OK, empty.clone())
    );

    // Sparse IDs and out-of-order receive times distinguish counts and oldest
    // events from arithmetic on high-water marks or MIN(received_at_ms).
    let db = rusqlite::Connection::open(directory.path().join("hub.db")).unwrap();
    db.execute_batch(
        "INSERT INTO inbox_events (id, source, body, received_at_ms, raw_json) VALUES
            (2, 'email', 'first', 300, '{}'),
            (5, 'custom', 'second', 200, '{}'),
            (7, 'email', 'third', 100, '{}');",
    )
    .unwrap();
    let full = json!({
        "consumer_id":"hook/daily", "last_event_id":0, "latest_event_id":7,
        "unread_count":3, "oldest_event_id":2, "oldest_received_at_ms":300,
        "by_source":[
            {"source":"custom", "unread_count":1, "oldest_event_id":5, "oldest_received_at_ms":200},
            {"source":"email", "unread_count":2, "oldest_event_id":2, "oldest_received_at_ms":300},
        ],
    });
    assert_eq!(get(&uds, &path, reader).await.1, full);
    let records: i64 = db
        .query_row("SELECT COUNT(*) FROM consumer_cursors", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(records, 0);

    let ack = format!("{consumer}/ack");
    let (_, saved) = write(
        &uds,
        "POST",
        &ack,
        rw,
        json!({"id":5,"meta":{"scope":"daily"}}),
    )
    .await;
    let pending = get(&tcp, &path, reader).await.1;
    assert_eq!(pending["last_event_id"], 5);
    assert_eq!(pending["unread_count"], 1);
    assert_eq!(pending["oldest_event_id"], 7);
    assert_eq!(pending["by_source"].as_array().unwrap().len(), 1);
    assert!(pending.get("meta_json").is_none());
    assert_eq!(get(&uds, consumer, reader).await.1, saved);

    write(&uds, "POST", &ack, rw, json!({"id":7})).await;
    let mut drained = empty;
    drained["last_event_id"] = json!(7);
    drained["latest_event_id"] = json!(7);
    assert_eq!(get(&uds, &path, reader).await.1, drained);
    write(
        &uds,
        "PUT",
        &format!("{consumer}/cursor"),
        rw,
        json!({"id":0,"rewind":true}),
    )
    .await;
    assert_eq!(get(&uds, &path, reader).await.1, full);
}
