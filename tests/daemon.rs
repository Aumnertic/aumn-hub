use std::{
    fs, io,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Stdio},
    time::Duration,
};

use aes::cipher::{BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_aumn-hub");
const SLACK_SECRET: &str = "slack-signing-fixture";
const FEISHU_SECRET: &str = "feishu-encrypt-fixture";
const FEISHU_TOKEN: &str = "feishu-verification-fixture";

struct Daemon(Child);

impl Daemon {
    fn start(config: &Path) -> Self {
        Self(
            Command::new(BIN)
                .arg("serve")
                .arg("--config")
                .arg(config)
                .env("DING_FIXTURE", "ding-fixture")
                .env("READER_FIXTURE", "reader-fixture")
                .env("SLACK_FIXTURE", SLACK_SECRET)
                .env("FEISHU_TOKEN_FIXTURE", FEISHU_TOKEN)
                .env("FEISHU_ENCRYPT_FIXTURE", FEISHU_SECRET)
                .env("RUST_LOG", "error")
                .stdin(Stdio::null())
                .spawn()
                .unwrap(),
        )
    }

    fn stop(&mut self) {
        assert!(
            Command::new("kill")
                .args(["-TERM", &self.0.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
        assert!(self.0.wait().unwrap().success());
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

async fn ready(client: &Client, base: &str) {
    for _ in 0..180 {
        if client
            .get(format!("{base}/healthz"))
            .send()
            .await
            .is_ok_and(|res| res.status().is_success())
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    panic!("Hub did not start");
}

fn cli(socket: &Path, args: &[&str]) -> Value {
    let output = Command::new(BIN)
        .args(args)
        .arg("--socket")
        .arg(socket)
        .env_remove("AUMN_HUB_URL")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

async fn slack(
    client: &Client,
    base: &str,
    time: i64,
    raw: &str,
    tamper: bool,
) -> reqwest::Response {
    let mut signer = Hmac::<Sha256>::new_from_slice(SLACK_SECRET.as_bytes()).unwrap();
    signer.update(format!("v0:{time}:{raw}").as_bytes());
    let signature = format!("v0={}", hex::encode(signer.finalize().into_bytes()));
    client
        .post(format!("{base}/webhooks/slack"))
        .header("x-slack-request-timestamp", time.to_string())
        .header("x-slack-signature", signature)
        .body(if tamper {
            format!("{raw} ")
        } else {
            raw.into()
        })
        .send()
        .await
        .unwrap()
}

fn feishu_envelope(payload: Value) -> String {
    let message = payload.to_string();
    let mut buffer = vec![0_u8; message.len() + 16];
    buffer[..message.len()].copy_from_slice(message.as_bytes());
    let iv = [7_u8; 16];
    let key = Sha256::digest(FEISHU_SECRET.as_bytes());
    let ciphertext = cbc::Encryptor::<aes::Aes256>::new_from_slices(&key, &iv)
        .unwrap()
        .encrypt_padded_mut::<Pkcs7>(&mut buffer, message.len())
        .unwrap();
    json!({"encrypt":STANDARD.encode([iv.as_slice(), ciphertext].concat())}).to_string()
}

async fn feishu(
    client: &Client,
    base: &str,
    raw: &str,
    signed: bool,
    tamper: bool,
) -> reqwest::Response {
    let mut request = client.post(format!("{base}/webhooks/feishu"));
    if signed {
        let timestamp = jiff::Timestamp::now().as_second().to_string();
        let nonce = "fixture-nonce";
        let signature = hex::encode(Sha256::digest(format!(
            "{timestamp}{nonce}{FEISHU_SECRET}{raw}"
        )));
        request = request
            .header("x-lark-request-timestamp", timestamp)
            .header("x-lark-request-nonce", nonce)
            .header("x-lark-signature", signature);
    }
    request
        .body(if tamper {
            format!("{raw} ")
        } else {
            raw.into()
        })
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn dual_listener_cli_native_connectors_and_restart() -> io::Result<()> {
    let directory = tempfile::tempdir_in("/tmp")?;
    let socket = directory.path().join("h.sock");
    let database = directory.path().join("hub.db");
    let config = directory.path().join("hub.toml");
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let address = tcp.local_addr()?;
    fs::write(
        &config,
        format!(
            r#"
listen = "{address}"
uds_path = "{}"
db_path = "{}"
allow_tcp_cursor_writes = true
[[tokens]]
scope = "webhook:dingtalk"
env = "DING_FIXTURE"
[[tokens]]
scope = "reader"
env = "READER_FIXTURE"
[slack]
signing_secret_env = "SLACK_FIXTURE"
[feishu]
verification_token_env = "FEISHU_TOKEN_FIXTURE"
encrypt_key_env = "FEISHU_ENCRYPT_FIXTURE"
"#,
            socket.display(),
            database.display()
        ),
    )?;
    drop(tcp);
    // A crash can leave the socket inode behind.
    drop(std::os::unix::net::UnixListener::bind(&socket)?);
    let mut daemon = Daemon::start(&config);
    let http = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(1))
        .build()
        .unwrap();
    let base = format!("http://{address}");
    ready(&http, &base).await;
    assert_eq!(fs::metadata(&socket)?.permissions().mode() & 0o777, 0o660);

    let time = jiff::Timestamp::now().as_second();
    let challenge = r#"{"type":"url_verification","challenge":"slack-test"}"#;
    assert_eq!(
        slack(&http, &base, time, challenge, false)
            .await
            .json::<Value>()
            .await
            .unwrap(),
        json!({"challenge":"slack-test"})
    );
    assert_eq!(
        slack(&http, &base, time - 301, challenge, false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        slack(&http, &base, time, challenge, true).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let event = r#"{"type":"event_callback","event_id":"Ev1","team_id":"T1","event":{
        "type":"message","channel":"CA1","channel_type":"channel","user":"U1","text":"请看比赛报名表","ts":"1796000001.123456"}}"#;
    for duplicate in [false, true] {
        let response = slack(&http, &base, time, event, false)
            .await
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(response["id"], 1);
        assert_eq!(response["duplicate"], duplicate);
    }
    let slack_row = &cli(&socket, &["unread", "--json"])["events"][0];
    assert_eq!(slack_row["sender_id"], "U1");
    assert_eq!(slack_row["occurred_at_ms"], 1796000001123_i64);

    let challenge =
        feishu_envelope(json!({"type":"url_verification","token":FEISHU_TOKEN,"challenge":"lark"}));
    assert_eq!(
        feishu(&http, &base, &challenge, false, false)
            .await
            .json::<Value>()
            .await
            .unwrap(),
        json!({"challenge":"lark"})
    );
    let invalid_challenge =
        feishu_envelope(json!({"type":"url_verification","token":"invalid","challenge":"lark"}));
    assert_eq!(
        feishu(&http, &base, &invalid_challenge, false, false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let lark = json!({
        "header":{"event_type":"im.message.receive_v1","event_id":"event-01","token":FEISHU_TOKEN},
        "event":{
            "message":{"message_id":"om_01","chat_id":"oc_01","chat_type":"p2p",
                "content":"{\"text\":\"比赛改期\"}","message_type":"text","create_time":"1796000001124"},
            "sender":{"sender_id":{"open_id":"ou_01"}}
        }
    });
    let encrypted = feishu_envelope(lark.clone());
    assert_eq!(
        feishu(&http, &base, &encrypted, false, false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        feishu(&http, &base, &encrypted, true, true).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        feishu(&http, &base, &lark.to_string(), true, false)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    for duplicate in [false, true] {
        let response = feishu(&http, &base, &encrypted, true, false)
            .await
            .json::<Value>()
            .await
            .unwrap();
        assert_eq!(response["id"], 2);
        assert_eq!(response["duplicate"], duplicate);
    }
    let raw = http
        .get(format!("{base}/v1/inbox/2?include_raw=1"))
        .bearer_auth("reader-fixture")
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(raw["raw_json"], encrypted);
    assert_eq!(raw["sender_id"], "ou_01");
    assert_eq!(raw["body"], "比赛改期");

    let newest = cli(&socket, &["list", "--json"]);
    let events = newest["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["id"], 2);
    assert_eq!(events[1]["id"], 1);
    let limited = cli(&socket, &["list", "--limit", "1", "--json"]);
    assert_eq!(limited["events"].as_array().unwrap().len(), 1);
    assert_eq!(limited["events"][0]["id"], 2);
    assert_eq!(limited["has_more"], true);

    let search = cli(
        &socket,
        &["search", "报名表", "--source", "slack", "--json"],
    );
    assert_eq!(search["events"][0]["id"], 1);
    let context = cli(
        &socket,
        &[
            "context",
            "--source",
            "feishu",
            "--cid",
            "oc_01",
            "--around-id",
            "2",
            "--json",
        ],
    );
    assert_eq!(context["events"][0]["id"], 2);
    let cursor = cli(
        &socket,
        &["ack", "--consumer", "hook/lark", "--id", "1", "--json"],
    );
    assert_eq!(cursor["consumer_id"], "hook/lark");
    assert_eq!(cursor["last_event_id"], 1);
    let tcp_cli = Command::new(BIN)
        .args([
            "unread",
            "--url",
            &base,
            "--consumer",
            "hook/lark",
            "--json",
        ])
        .env("AUMN_HUB_TOKEN", "reader-fixture")
        .env_remove("AUMN_HUB_SOCKET")
        .output()?;
    assert!(
        tcp_cli.status.success(),
        "{}",
        String::from_utf8_lossy(&tcp_cli.stderr)
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&tcp_cli.stdout).unwrap()["events"][0]["id"],
        2
    );

    daemon.stop();
    assert!(!socket.exists());
    let unavailable = Command::new(BIN)
        .args(["list", "--socket"])
        .arg(&socket)
        .env_remove("AUMN_HUB_URL")
        .output()?;
    assert!(!unavailable.status.success());
    let diagnostic = format!("cannot connect to Hub socket {}", socket.display());
    assert!(String::from_utf8_lossy(&unavailable.stderr).contains(&diagnostic));
    let mut restarted = Daemon::start(&config);
    ready(&http, &base).await;
    let page = cli(&socket, &["unread", "--consumer", "hook/lark", "--json"]);
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
    assert_eq!(page["events"][0]["id"], 2);
    assert_eq!(
        cli(&socket, &["search", "报名表", "--json"])["events"][0]["id"],
        1
    );
    restarted.stop();
    Ok(())
}
