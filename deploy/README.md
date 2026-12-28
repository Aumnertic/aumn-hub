# 东京部署（自包含多 Profile）与钉钉割接

`aumn-hub` 采用**进程级多实例 + 自包含单目录 Profile** 部署模型（与 `aumn-cal` 一致），没有任何隐式全局配置或默认端口假设。每个 Profile 拥有独立的配置、密钥、SQLite 数据库、UDS 套接字、回环端口、Webhook 凭据与备份目录，可将不同 Profile 分别绑定到独立域名。

## 目录结构与服务模板

线上统一以 `/var/lib/aumn-hub/profiles/<profile>/` 作为自包含根目录（目录权限 `0710`，属主 `aumn-hub:aumn-hub`）：

```text
/var/lib/aumn-hub/profiles/
├── personal/
│   ├── hub.toml          # listen = "127.0.0.1:18080"、tokens、可选 slack/feishu 配置
│   ├── secrets.env       # 0600，本 Profile 专属的 WEBHOOK_SECRET / HUB_READWRITE_TOKEN / HUB_READER_TOKEN 等
│   ├── hub.db            # 0600，本 Profile 独立 SQLite WAL 数据库
│   ├── hubd.sock         # 0660，本 Profile 独立 Unix Domain Socket（同样强制 Bearer 鉴权）
│   └── backups/          # 0700，hub-personal-<UTC>.db.zst 快照
└── work/
    ├── hub.toml          # listen = "127.0.0.1:18081"
    ├── secrets.env
    ├── hub.db
    ├── hubd.sock
    └── backups/
```

systemd 使用模板单元按 Profile 实例隔离（通过 `ProtectSystem=strict` + `ReadWritePaths=/var/lib/aumn-hub/profiles/%i` 限制每个进程只能写自身 Profile 目录）：

- `aumn-hub@<profile>.service`
- `aumn-hub-backup@<profile>.service` 与 `aumn-hub-backup@<profile>.timer`

## 构建、初始化新 Profile 与安装

在 Linux x86_64 构建机安装 Rust、C 编译器和 musl 工具链，构建静态发布包（SQLite 已由 Rust 工程内嵌）。把二进制与 `deploy/`、`config/` 放入同一发布目录，用 `file` 确认产物为 Linux x86_64 静态 ELF：

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
file target/x86_64-unknown-linux-musl/release/aumn-hub
```

1. **初始化自包含 Profile 目录**（会自动创建 `hub.toml` 并生成随机 `WEBHOOK_SECRET`、`HUB_READWRITE_TOKEN`、`HUB_READER_TOKEN` 写入 `0600` 的 `secrets.env`，不会覆盖已有文件）：

   ```bash
   sudo getent group aumn-hub >/dev/null || sudo groupadd --system aumn-hub
   sudo id -u aumn-hub >/dev/null 2>&1 || sudo useradd --system --gid aumn-hub \
     --home-dir /var/lib/aumn-hub --shell /usr/sbin/nologin aumn-hub
   sudo install -d -m 0710 -o aumn-hub -g aumn-hub /var/lib/aumn-hub /var/lib/aumn-hub/profiles
   sudo -u aumn-hub /tmp/aumn-hub-release/aumn-hub \
     --profiles-dir /var/lib/aumn-hub/profiles \
     --profile personal \
     init --listen 127.0.0.1:18080
   ```

   按需编辑 `/var/lib/aumn-hub/profiles/<profile>/hub.toml` 与同目录 `secrets.env`（参见 [secrets.env.example](secrets.env.example)）：
   - 不同 Profile 必须使用**不同的回环端口**（例如 `personal` 用 `127.0.0.1:18080`，`work` 用 `127.0.0.1:18081`）；
   - 默认生成的 `HUB_READWRITE_TOKEN`（`scope = "readwrite"`）同时可用于 MCP、桌面端、CLI 和 Agent；若需要严格只读访问请使用 `HUB_READER_TOKEN`（`scope = "reader"`），或在 `[[tokens]]` 中通过 `permissions` / `transports` 自定义钥匙。

2. **安装二进制与模板单元**（显式列出要校验和部署的 Profile，升级前可记录 `readlink /usr/local/bin/aumn-hub` 以便回滚）：

   ```bash
   sudo /tmp/aumn-hub-release/deploy/install.sh /tmp/aumn-hub-release/aumn-hub personal
   # 或同时部署多个 Profile：
   sudo /tmp/aumn-hub-release/deploy/install.sh /tmp/aumn-hub-release/aumn-hub personal work
   ```

3. **启动并验证 Profile**：

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now aumn-hub@personal.service aumn-hub-backup@personal.timer
   curl -fsS --unix-socket /var/lib/aumn-hub/profiles/personal/hubd.sock http://localhost/healthz
   curl -fsS http://127.0.0.1:18080/healthz
   # 确认未带凭据连 UDS 返回 401
   curl -sS -o /dev/null -w '%{http_code}\n' \
     --unix-socket /var/lib/aumn-hub/profiles/personal/hubd.sock http://localhost/v1/inbox
   stat -c '%a %U:%G %n' /var/lib/aumn-hub/profiles/personal/hubd.sock
   ```

## Agent 接入（多实例隔离）

每个用户/Profile 的 `aumn-agent` 实例应显式指向自己对应 Profile 的套接字和 Bearer Token（通常为 `HUB_READWRITE_TOKEN`）。将 [aumn-agent-aumn-hub@.conf](aumn-agent-aumn-hub@.conf) 放入对应 Agent 服务的 drop-in 目录（将 `%i` 替换为具体 Profile 名），在 Agent 配置中设置：

```toml
[hub]
enabled = true
uds_path = "/var/lib/aumn-hub/profiles/personal/hubd.sock"
http_base_url = "http://127.0.0.1:18080"
```

并在该 Agent 自己的私有 `secrets.env` 中设置 `AUMN_HUB_TOKEN=<该 Profile 的 HUB_READWRITE_TOKEN>`。因为 `/var/lib/aumn-hub/profiles/<profile>` 权限为 `0710`（同组不可列目录、不可读 `0600` 的 `secrets.env`），且 UDS 强制校验 Bearer Token，不同用户的 `aumn-agent` 无法跨 Profile 读取或写入其他用户的收件箱。

## DNS 与 HTTPS（多域名反代）

在 Cloudflare 为每个 Profile 域名配置 **DNS only** 的 A 记录指向服务器，将 [hub.Caddyfile](hub.Caddyfile) 中对应的站点块加入 Caddy 配置，并保留默认 HTTP 兜底块：

```caddyfile
:80 {
	abort
}
```

确认防火墙放行 `443/tcp` 和 `443/udp`，校验并重载 Caddy：

```bash
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo systemctl reload caddy
curl -fsS https://hub.aumnertic.top/healthz
curl --http3-only -fsS https://hub.aumnertic.top/healthz
```

## 备份

安装 `zstd` 和 `rclone`。在对应 Profile 的 `secrets.env` 中配置该 Profile 专属的 `RCLONE_CONFIG` 与 `AUMN_HUB_BACKUP_REMOTES`（务必指向带 Profile 子路径的远端，如 `r2:aumn-hub-backups/sqlite/personal`）：

```bash
sudo systemctl start aumn-hub-backup@personal.service
sudo journalctl -u aumn-hub-backup@personal.service -n 30
sudo systemctl enable --now aumn-hub-backup@personal.timer
systemctl list-timers 'aumn-hub-backup@*'
```

每六小时在线执行 `VACUUM INTO`、校验 `PRAGMA quick_check` 并原子生成 `hub-<profile>-<UTC>.db.zst`。本地保留 14 天，远端通过 `rclone copy --immutable` 仅上传当前 Profile 前缀的快照。恢复时先解压到新目录，校验 `PRAGMA quick_check`，用临时配置验证检索与游标，停止对应 `aumn-hub@<profile>.service` 后再替换 `hub.db`（保留原库及其 WAL 文件以备回滚）。

## momora 升级与历史回灌

1. 备份 `/opt/dingtalk/config` 中的原脚本、配置和旧队列。
2. 将 `edge/momora-forwarder/notify_forwarder.py` 和 `spool.py` 放入 `/opt/dingtalk/config`，将 `config.json` 的 `webhook_url` 与 `secret` 指向目标 Profile 的公网入口（例如 `https://hub.aumnertic.top/webhooks/dingtalk`）与该 Profile 的 `WEBHOOK_SECRET`。
3. 如需合并旧 D1 导出数据，必须显式传入 `--url` 与对应 Profile 的 `WEBHOOK_SECRET`：

```bash
WEBHOOK_SECRET=<profile_webhook_secret> \
  python3 deploy/replay-dingtalk.py d1-export.jsonl \
  --url http://127.0.0.1:18080/webhooks/dingtalk --after-id 0
```

边缘队列参数从 `FORWARDER_CONFIG`、`FORWARDER_SPOOL`、`FORWARDER_CACHE` 获取，容器内默认为 `/config/{config.json,spool.db,unsent_cache.jsonl}`。收到 200 后删除，400/413/422 转入死信，401/403 固定等待 60 秒，其余状态和网络问题使用带抖动的指数退避。

```bash
sqlite3 -readonly /opt/dingtalk/config/spool.db \
  'SELECT count(*) AS pending FROM outbox; SELECT status, count(*) FROM dead_letter GROUP BY status;'
```
