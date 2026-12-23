use std::{net::SocketAddr, process::Command};

use aumn_hub::{
    AppState,
    auth::{Auth, Scope},
    db::Db,
    router,
    types::{ConversationPatch, EventPage, NewEvent},
};
use tokio::net::TcpListener;

const ROOM: &str = "项目组/a+b";

async fn insert(db: &Db, source: &str, room: &str) {
    db.ingest(
        source.into(),
        NewEvent {
            conversation_id: Some(room.into()),
            body: "test message".into(),
            ..Default::default()
        },
        "{}".into(),
    )
    .await
    .unwrap();
}

fn page(address: SocketAddr, command: &str, args: &[&str]) -> EventPage {
    let output = Command::new(env!("CARGO_BIN_EXE_aumn-hub"))
        .args([command, "--json", "--url", &format!("http://{address}")])
        .args(args)
        .env_remove("AUMN_HUB_PROFILE")
        .env_remove("AUMN_HUB_PROFILES_DIR")
        .env_remove("AUMN_HUB_CONFIG")
        .env_remove("AUMN_HUB_SOCKET")
        .env("AUMN_HUB_TOKEN", "reader-fixture")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn list(address: SocketAddr, args: &[&str]) -> EventPage {
    page(address, "list", args)
}

fn ids(page: &EventPage) -> Vec<i64> {
    page.events.iter().map(|event| event.id).collect()
}

#[test]
fn list_rejects_nonpositive_page_boundaries() {
    for arg in ["--before-id=0", "--before-id=-1"] {
        let output = Command::new(env!("CARGO_BIN_EXE_aumn-hub"))
            .args(["list", arg])
            .env_remove("AUMN_HUB_PROFILE")
            .env_remove("AUMN_HUB_CONFIG")
            .env_remove("AUMN_HUB_SOCKET")
            .env_remove("AUMN_HUB_URL")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&output.stderr).contains("--before-id"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn list_pages_filtered_history_while_new_events_arrive() {
    let dir = tempfile::tempdir().unwrap();
    let db = Db::open(&dir.path().join("hub.db")).unwrap();
    let state = AppState {
        db: db.clone(),
        auth: Auth::new([(Scope::Reader, "reader-fixture".into())]).unwrap(),
        mcp_allowed_origins: vec![].into(),
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server =
        tokio::spawn(async move { axum::serve(listener, router(state, false)).await.unwrap() });
    for (source, room) in [
        ("custom", ROOM),
        ("email", ROOM),
        ("custom", ROOM),
        ("custom", "other"),
        ("custom", ROOM),
        ("custom", ROOM),
        ("email", ROOM),
    ] {
        insert(&db, source, room).await;
    }
    db.patch_conversation(
        "custom".into(),
        ROOM.into(),
        ConversationPatch {
            alias: None,
            policy: Some("priority".into()),
        },
    )
    .await
    .unwrap();
    let first = list(
        address,
        &["--source", "custom", "--cid", ROOM, "--limit", "2"],
    );
    assert_eq!(ids(&first), [6, 5]);
    assert!(first.has_more);
    assert_eq!(first.next_cursor, 6);
    insert(&db, "custom", ROOM).await;
    let before = first.events.last().unwrap().id.to_string();
    let second = list(
        address,
        &[
            "--source",
            "custom",
            "--conversation-id",
            ROOM,
            "--before-id",
            &before,
            "--limit",
            "2",
        ],
    );
    assert_eq!(ids(&second), [3, 1]);
    assert!(!second.has_more);
    assert!(list(address, &["--before-id", "1"]).events.is_empty());
    assert_eq!(
        ids(&list(address, &["--policy", "priority"])),
        [8, 6, 5, 3, 1]
    );
    assert_eq!(
        ids(&list(address, &["--exclude-policy", "priority"])),
        [7, 4, 2]
    );
    assert_eq!(ids(&list(address, &[])), [8, 7, 6, 5, 4, 3, 2, 1]);
    // Shared selection flags must not change unread/search ordering.
    assert_eq!(
        ids(&page(address, "unread", &["--source", "email"])),
        [2, 7]
    );
    assert_eq!(
        ids(&page(address, "search", &["message", "--source", "email"])),
        [7, 2]
    );
    server.abort();
}
