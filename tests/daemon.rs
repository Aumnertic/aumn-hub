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
                .env("READWRITE_FIXTURE", "readwrite-fixture")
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
    panic!("Hub did not start at {base}");
}

fn free_loopback_addr() -> std::net::SocketAddr {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.local_addr().unwrap()
}

fn cli(socket: &Path, token: &str, args: &[&str]) -> Value {
    let output = Command::new(BIN)
        .args(args)
        .arg("--socket")
        .arg(socket)
        .env("AUMN_HUB_TOKEN", token)
        .env_remove("AUMN_HUB_PROFILE")
        .env_remove("AUMN_HUB_PROFILES_DIR")
        .env_remove("AUMN_HUB_CONFIG")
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
    let address = free_loopback_addr();
    fs::write(
        &config,
        format!(
            r#"
listen = "{address}"
uds_path = "{}"
db_path = "{}"
[[tokens]]
scope = "webhook:dingtalk"
env = "DING_FIXTURE"
[[tokens]]
scope = "readwrite"
env = "READWRITE_FIXTURE"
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
    let slack_row = &cli(&socket, "reader-fixture", &["unread", "--json"])["events"][0];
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

    let newest = cli(&socket, "reader-fixture", &["list", "--json"]);
    let events = newest["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["id"], 2);
    assert_eq!(events[1]["id"], 1);
    let limited = cli(
        &socket,
        "reader-fixture",
        &["list", "--limit", "1", "--json"],
    );
    assert_eq!(limited["events"].as_array().unwrap().len(), 1);
    assert_eq!(limited["events"][0]["id"], 2);
    assert_eq!(limited["has_more"], true);

    let search = cli(
        &socket,
        "reader-fixture",
        &["search", "报名表", "--source", "slack", "--json"],
    );
    assert_eq!(search["events"][0]["id"], 1);
    let context = cli(
        &socket,
        "reader-fixture",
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

    // Read-only key cannot ack even over UDS.
    let ro_ack = Command::new(BIN)
        .args(["ack", "--consumer", "hook/lark", "--id", "1", "--json"])
        .arg("--socket")
        .arg(&socket)
        .env("AUMN_HUB_TOKEN", "reader-fixture")
        .env_remove("AUMN_HUB_PROFILE")
        .env_remove("AUMN_HUB_CONFIG")
        .env_remove("AUMN_HUB_URL")
        .output()?;
    assert!(!ro_ack.status.success());
    assert!(String::from_utf8_lossy(&ro_ack.stderr).contains("403 Forbidden"));

    // Read-write key can ack over UDS and TCP.
    let cursor = cli(
        &socket,
        "readwrite-fixture",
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
        .env_remove("AUMN_HUB_PROFILE")
        .env_remove("AUMN_HUB_CONFIG")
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
        .env("AUMN_HUB_TOKEN", "reader-fixture")
        .env_remove("AUMN_HUB_PROFILE")
        .env_remove("AUMN_HUB_CONFIG")
        .env_remove("AUMN_HUB_URL")
        .output()?;
    assert!(!unavailable.status.success());
    let diagnostic = format!("cannot connect to Hub socket {}", socket.display());
    assert!(String::from_utf8_lossy(&unavailable.stderr).contains(&diagnostic));
    let mut restarted = Daemon::start(&config);
    ready(&http, &base).await;
    let page = cli(
        &socket,
        "reader-fixture",
        &["unread", "--consumer", "hook/lark", "--json"],
    );
    assert_eq!(page["events"].as_array().unwrap().len(), 1);
    assert_eq!(page["events"][0]["id"], 2);
    assert_eq!(
        cli(&socket, "reader-fixture", &["search", "报名表", "--json"])["events"][0]["id"],
        1
    );
    restarted.stop();
    Ok(())
}

#[tokio::test]
async fn multi_profile_isolation_custom_keys_and_explicit_targets() -> io::Result<()> {
    let temp = tempfile::tempdir_in("/tmp")?;
    let profiles_dir = temp.path().join("profiles");
    let unrelated_cwd = temp.path().join("unrelated-cwd");
    fs::create_dir_all(&unrelated_cwd)?;

    let clean_cmd = || {
        let mut cmd = Command::new(BIN);
        cmd.current_dir(&unrelated_cwd)
            .env_remove("AUMN_HUB_PROFILE")
            .env_remove("AUMN_HUB_PROFILES_DIR")
            .env_remove("AUMN_HUB_CONFIG")
            .env_remove("AUMN_HUB_SOCKET")
            .env_remove("AUMN_HUB_URL")
            .env_remove("AUMN_HUB_TOKEN")
            .env_remove("WEBHOOK_SECRET")
            .env_remove("HUB_READWRITE_TOKEN")
            .env_remove("HUB_READER_TOKEN");
        cmd
    };

    // 1. Implicit global calls without --profile / --config / --socket / --url must fail fast.
    for args in [
        &["serve"][..],
        &["init", "--listen", "127.0.0.1:0"][..],
        &["backup", "out.db"][..],
        &["list", "--json"][..],
        &["unread", "--json"][..],
        &["search", "hello", "--json"][..],
        &[
            "context",
            "--source",
            "custom",
            "--cid",
            "c1",
            "--around-id",
            "1",
        ][..],
        &["ack", "--consumer", "hook", "--id", "1"][..],
    ] {
        let out = clean_cmd().args(args).output()?;
        assert!(
            !out.status.success(),
            "command {args:?} unexpectedly succeeded without explicit target"
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("explicit target required"),
            "unexpected stderr for {args:?}: {stderr}"
        );
    }

    // 2. Invalid profile names are rejected.
    for bad in ["../escape", "a/b", "a.b", "-leading", "_leading"] {
        let out = clean_cmd()
            .args([
                "--profiles-dir",
                profiles_dir.to_str().unwrap(),
                "--profile",
                bad,
                "init",
                "--listen",
                "127.0.0.1:18080",
            ])
            .output()?;
        assert!(!out.status.success(), "bad profile {bad:?} should fail");
    }

    // 3. `serve` rejects a config without an explicit `listen` address (no implicit :18080).
    let no_listen_dir = temp.path().join("no-listen");
    fs::create_dir_all(&no_listen_dir)?;
    let no_listen_cfg = no_listen_dir.join("hub.toml");
    fs::write(&no_listen_cfg, "uds_path = \"hubd.sock\"\n")?;
    let out = clean_cmd()
        .arg("--config")
        .arg(&no_listen_cfg)
        .arg("serve")
        .output()?;
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("listen address must be explicitly set"),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // 4. Invalid custom token definitions fail fast during Config::load.
    for (idx, bad_toml) in [
        r#"[[tokens]]
env = "T1"
scope = "reader"
permissions = ["read"]
"#,
        r#"[[tokens]]
env = "T1"
"#,
        r#"[[tokens]]
env = "T1"
permissions = []
"#,
        r#"[[tokens]]
env = "T1"
permissions = ["write_everything"]
"#,
        r#"[[tokens]]
env = "T1"
scope = "readwrite"
transports = ["http3"]
"#,
    ]
    .into_iter()
    .enumerate()
    {
        let bad_cfg = temp.path().join(format!("bad-token-{idx}.toml"));
        fs::write(&bad_cfg, bad_toml)?;
        assert!(
            aumn_hub::config::Config::load(&bad_cfg).is_err(),
            "bad token config #{idx} unexpectedly loaded"
        );
    }

    // 5. Initialize two self-contained profiles ("personal" and "work") with distinct ports.
    let personal_addr = free_loopback_addr();
    let work_addr = free_loopback_addr();
    for (name, addr) in [("personal", personal_addr), ("work", work_addr)] {
        let init = clean_cmd()
            .args([
                "--profiles-dir",
                profiles_dir.to_str().unwrap(),
                "--profile",
                name,
                "init",
                "--listen",
                &addr.to_string(),
                "--json",
            ])
            .output()?;
        assert!(
            init.status.success(),
            "init {name}: {}",
            String::from_utf8_lossy(&init.stderr)
        );
        let meta: Value = serde_json::from_slice(&init.stdout).unwrap();
        assert_eq!(
            meta["profile_dir"].as_str().unwrap(),
            profiles_dir.join(name).to_str().unwrap()
        );
        let secrets_mode = fs::metadata(profiles_dir.join(name).join("secrets.env"))?
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(secrets_mode, 0o600);
    }

    // Re-running init on an existing profile refuses to clobber it.
    let clobber = clean_cmd()
        .args([
            "--profiles-dir",
            profiles_dir.to_str().unwrap(),
            "--profile",
            "personal",
            "init",
            "--listen",
            &personal_addr.to_string(),
        ])
        .output()?;
    assert!(!clobber.status.success());

    // Add a custom MCP-only token to "work" to verify user-customizable keys end-to-end.
    {
        let work_dir = profiles_dir.join("work");
        let mut toml = fs::read_to_string(work_dir.join("hub.toml"))?;
        toml.push_str(
            "\n[[tokens]]\nenv = \"WORK_MCP_ONLY\"\npermissions = [\"mcp\"]\ntransports = [\"tcp\"]\n",
        );
        fs::write(work_dir.join("hub.toml"), toml)?;
        let mut secrets = fs::read_to_string(work_dir.join("secrets.env"))?;
        secrets.push_str("WORK_MCP_ONLY=work-custom-mcp-only-secret\n");
        fs::write(work_dir.join("secrets.env"), secrets)?;
    }

    let profile_cmd = |name: &str| {
        let mut cmd = clean_cmd();
        cmd.arg("--profiles-dir")
            .arg(&profiles_dir)
            .arg("--profile")
            .arg(name);
        cmd
    };

    // 6. Start both self-contained daemons concurrently from an unrelated cwd.
    let mut personal_daemon = Daemon(
        profile_cmd("personal")
            .arg("serve")
            .env("RUST_LOG", "error")
            .stdin(Stdio::null())
            .spawn()?,
    );
    let mut work_daemon = Daemon(
        profile_cmd("work")
            .arg("serve")
            .env("RUST_LOG", "error")
            .stdin(Stdio::null())
            .spawn()?,
    );

    let http = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let personal_base = format!("http://{personal_addr}");
    let work_base = format!("http://{work_addr}");
    ready(&http, &personal_base).await;
    ready(&http, &work_base).await;

    // Relative paths resolved inside each profile dir, never in unrelated_cwd.
    assert!(!unrelated_cwd.join("hub.db").exists());
    assert!(!unrelated_cwd.join("hubd.sock").exists());
    assert!(profiles_dir.join("personal/hub.db").exists());
    assert!(profiles_dir.join("personal/hubd.sock").exists());
    assert!(profiles_dir.join("work/hub.db").exists());
    assert!(profiles_dir.join("work/hubd.sock").exists());

    // 7. Second daemon targeting the same database via a different socket/port is rejected by .daemon.lock.
    let dup_dir = temp.path().join("dup-db");
    fs::create_dir_all(&dup_dir)?;
    let dup_cfg = dup_dir.join("hub.toml");
    let dup_addr = free_loopback_addr();
    fs::write(
        &dup_cfg,
        format!(
            "listen = \"{dup_addr}\"\nuds_path = \"dup.sock\"\ndb_path = \"{}\"\n",
            profiles_dir.join("personal/hub.db").display()
        ),
    )?;
    let dup_out = clean_cmd()
        .arg("--config")
        .arg(&dup_cfg)
        .arg("serve")
        .output()?;
    assert!(!dup_out.status.success());
    assert!(
        String::from_utf8_lossy(&dup_out.stderr)
            .contains("another aumn-hub daemon uses this database"),
        "stderr: {}",
        String::from_utf8_lossy(&dup_out.stderr)
    );

    // 8. Ingest isolated messages into each profile using its own secrets.env.
    let personal_secrets =
        aumn_hub::config::read_secrets_env(&profiles_dir.join("personal/secrets.env")).unwrap();
    let work_secrets =
        aumn_hub::config::read_secrets_env(&profiles_dir.join("work/secrets.env")).unwrap();

    // Cross-profile webhook secret is rejected with 401.
    assert_eq!(
        http.post(format!("{work_base}/webhooks/dingtalk"))
            .bearer_auth(&personal_secrets["WEBHOOK_SECRET"])
            .json(&json!({"title":"群","content":"跨租户测试"}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        http.post(format!("{personal_base}/webhooks/dingtalk"))
            .bearer_auth(&personal_secrets["WEBHOOK_SECRET"])
            .json(&json!({"title":"家务群","content":"小明: 记得买牛奶","actions":["dingtalk_new_message$$c1$$m1$$1796000000000"]}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{work_base}/webhooks/dingtalk"))
            .bearer_auth(&work_secrets["WEBHOOK_SECRET"])
            .json(&json!({"title":"研发群","content":"小李: 季度评审材料","actions":["dingtalk_new_message$$c1$$m1$$1796000000000"]}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Each profile sees only its own data via `--profile <name>`.
    let p_list: Value = serde_json::from_slice(
        &profile_cmd("personal")
            .args(["list", "--json"])
            .output()?
            .stdout,
    )
    .unwrap();
    let w_list: Value = serde_json::from_slice(
        &profile_cmd("work")
            .args(["list", "--json"])
            .output()?
            .stdout,
    )
    .unwrap();
    assert_eq!(p_list["events"].as_array().unwrap().len(), 1);
    assert_eq!(p_list["events"][0]["body"], "记得买牛奶");
    assert_eq!(w_list["events"].as_array().unwrap().len(), 1);
    assert_eq!(w_list["events"][0]["body"], "季度评审材料");

    // `--profile` automatically selects readwrite key for ack.
    let p_ack = profile_cmd("personal")
        .args(["ack", "--consumer", "agent", "--id", "1", "--json"])
        .output()?;
    assert!(
        p_ack.status.success(),
        "{}",
        String::from_utf8_lossy(&p_ack.stderr)
    );
    let p_ack_json: Value = serde_json::from_slice(&p_ack.stdout).unwrap();
    assert_eq!(p_ack_json["last_event_id"], 1);

    // 9. Cross-profile UDS isolation and standalone --socket authentication.
    let work_sock = profiles_dir.join("work/hubd.sock");
    let personal_sock = profiles_dir.join("personal/hubd.sock");

    // Without AUMN_HUB_TOKEN, standalone --socket fails fast.
    let missing_tok = clean_cmd()
        .arg("--socket")
        .arg(&work_sock)
        .args(["list", "--json"])
        .output()?;
    assert!(!missing_tok.status.success());
    assert!(String::from_utf8_lossy(&missing_tok.stderr).contains("AUMN_HUB_TOKEN"));

    // Personal's readwrite token cannot access work's UDS (HTTP 401).
    let cross_uds = clean_cmd()
        .arg("--socket")
        .arg(&work_sock)
        .env("AUMN_HUB_TOKEN", &personal_secrets["HUB_READWRITE_TOKEN"])
        .args(["list", "--json"])
        .output()?;
    assert!(!cross_uds.status.success());
    assert!(String::from_utf8_lossy(&cross_uds.stderr).contains("401 Unauthorized"));

    // Work's read-only token reads work's UDS, but cannot ack.
    let work_ro_list = clean_cmd()
        .arg("--socket")
        .arg(&work_sock)
        .env("AUMN_HUB_TOKEN", &work_secrets["HUB_READER_TOKEN"])
        .args(["list", "--json"])
        .output()?;
    assert!(work_ro_list.status.success());
    let work_ro_ack = clean_cmd()
        .arg("--socket")
        .arg(&work_sock)
        .env("AUMN_HUB_TOKEN", &work_secrets["HUB_READER_TOKEN"])
        .args(["ack", "--consumer", "agent", "--id", "1", "--json"])
        .output()?;
    assert!(!work_ro_ack.status.success());
    assert!(String::from_utf8_lossy(&work_ro_ack.stderr).contains("403 Forbidden"));

    // Default readwrite token works over TCP for MCP and desktop/REST writes.
    let mcp_call = json!({"jsonrpc":"2.0","id":1,"method":"tools/list"});
    assert_eq!(
        http.post(format!("{work_base}/mcp"))
            .bearer_auth(&work_secrets["HUB_READWRITE_TOKEN"])
            .json(&mcp_call)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.post(format!("{work_base}/v1/consumers/desktop/ack"))
            .bearer_auth(&work_secrets["HUB_READWRITE_TOKEN"])
            .json(&json!({"id":1}))
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );

    // Custom MCP-only token on work allows MCP over TCP, forbids REST /v1/inbox.
    assert_eq!(
        http.post(format!("{work_base}/mcp"))
            .bearer_auth("work-custom-mcp-only-secret")
            .json(&mcp_call)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        http.get(format!("{work_base}/v1/inbox"))
            .bearer_auth("work-custom-mcp-only-secret")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );

    // Raw HTTP request over UDS without Authorization header must receive 401.
    let uds_http = Client::builder()
        .no_proxy()
        .tls_built_in_root_certs(false)
        .unix_socket(personal_sock)
        .build()
        .unwrap();
    assert_eq!(
        uds_http
            .get("http://localhost/v1/inbox")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    // 10. Built-in `backup` subcommand creates a verified snapshot of only the targeted profile.
    let snap = temp.path().join("personal-snapshot.db");
    let bak = profile_cmd("personal").arg("backup").arg(&snap).output()?;
    assert!(
        bak.status.success(),
        "{}",
        String::from_utf8_lossy(&bak.stderr)
    );
    let snap_conn = rusqlite::Connection::open(&snap).unwrap();
    let body: String = snap_conn
        .query_row("SELECT body FROM inbox_events WHERE id = 1", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(body, "记得买牛奶");

    // 11. Deploy scripts reject implicit global targets and operate on explicit profiles.
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let backup_py = manifest_dir.join("deploy/backup.py");
    let replay_py = manifest_dir.join("deploy/replay-dingtalk.py");

    let bak_implicit = Command::new("python3")
        .arg(&backup_py)
        .current_dir(&unrelated_cwd)
        .env_remove("AUMN_HUB_PROFILE")
        .env_remove("AUMN_HUB_PROFILES_DIR")
        .env_remove("AUMN_HUB_CONFIG")
        .env_remove("AUMN_HUB_DB")
        .env_remove("AUMN_HUB_BACKUP_DIR")
        .output()?;
    assert!(!bak_implicit.status.success());
    assert!(String::from_utf8_lossy(&bak_implicit.stderr).contains("Explicit target required"));

    if Command::new("zstd").arg("--version").output().is_ok() {
        let bak_explicit = Command::new("python3")
            .arg(&backup_py)
            .current_dir(&unrelated_cwd)
            .env("AUMN_HUB_PROFILES_DIR", &profiles_dir)
            .env("AUMN_HUB_PROFILE", "personal")
            .env_remove("AUMN_HUB_CONFIG")
            .env_remove("AUMN_HUB_DB")
            .env_remove("AUMN_HUB_BACKUP_DIR")
            .output()?;
        assert!(
            bak_explicit.status.success(),
            "{}",
            String::from_utf8_lossy(&bak_explicit.stderr)
        );
        let archives: Vec<_> = fs::read_dir(profiles_dir.join("personal/backups"))?
            .filter_map(|e| e.ok())
            .filter(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                name.starts_with("hub-personal-") && name.ends_with(".db.zst")
            })
            .collect();
        assert_eq!(archives.len(), 1);
    }

    let dummy_export = temp.path().join("empty.jsonl");
    fs::write(&dummy_export, "")?;
    let replay_implicit = Command::new("python3")
        .arg(&replay_py)
        .arg(&dummy_export)
        .env("WEBHOOK_SECRET", &personal_secrets["WEBHOOK_SECRET"])
        .output()?;
    assert!(!replay_implicit.status.success());
    assert!(String::from_utf8_lossy(&replay_implicit.stderr).contains("--url"));

    personal_daemon.stop();
    work_daemon.stop();
    Ok(())
}
