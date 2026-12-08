# 东京部署与钉钉割接

2026-12-07，东京 Hub 和 `hub.aumnertic.top` 已上线。`momora` 已切换至新入口，旧 D1 的 37 条记录已回灌到 Hub。原 Cloudflare Worker、D1 和公网域名已删除。私有 R2 异地备份已通过上传和恢复校验。生产 Hub 重启补发仍待验收。

## Hub 安装

在 Linux x86_64 构建机安装 Rust、C 编译器和 musl 工具链，然后构建静态发布包。SQLite 已由 Rust 工程内嵌。把二进制与 `deploy/`、`config/` 放入同一发布目录。运行 `file` 确认产物为 Linux x86_64 静态 ELF。

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
file target/x86_64-unknown-linux-musl/release/aumn-hub
```

从运维机经 Rex 把发布包传到东京的新目录，在 `tokyo` 会话内安装。安装脚本用二进制 SHA-256 创建版本目录并切换软链，已有 `hub.toml` 会保留。升级前记录 `readlink /usr/local/bin/aumn-hub` 的结果以便回滚。

```bash
rex -S gcp run -s tokyo --wait -- mkdir -m 0700 /tmp/aumn-hub-release
rex cp -r ./deploy ./config ./target/x86_64-unknown-linux-musl/release/aumn-hub gcp:/tmp/aumn-hub-release/
rex -S gcp run -s tokyo --wait -- sudo /tmp/aumn-hub-release/deploy/install.sh /tmp/aumn-hub-release/aumn-hub
```

用 `sudoedit` 写入 `/etc/aumn-hub/secrets.env` 并将权限设为 root 专用的 `0600`。按配置分别提供 `WEBHOOK_SECRET` 和 `HUB_READER_TOKEN`。钉钉的凭据与 momora 一致，reader 使用独立凭据。其他来源配置后再配入相应凭据。凭据查阅 1Password 的 Infra 条目。

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now aumn-hub.service
curl --unix-socket /run/aumn-hub/hubd.sock http://localhost/healthz
curl http://127.0.0.1:18080/healthz
stat -c '%a %U:%G %n' /run/aumn-hub/hubd.sock
```

给需要访问 UDS 的 `aumn-agent` 服务添加 `SupplementaryGroups=aumn-hub` 后重启其进程。socket 所在目录权限为 `0750`，socket 权限为 `0660`。通过读接口确认所用的 Agent 版本已使用本项目的 `/v1/inbox/context` 和 `/v1/consumers/{id}/ack` 契约。

东京运维账号通过 `aumn-hub` 组访问 socket，可直接运行 `aumn-hub list --limit 20`。首次加入该组后，已有终端先运行 `newgrp aumn-hub`，或者重新登录。

## DNS 与 HTTPS

在 Cloudflare 配置 A 记录 `hub.aumnertic.top → 35.213.32.212`，选择 **DNS only**。将 `hub.Caddyfile` 的站点块加入东京 Caddy 配置。主配置保留一个默认 HTTP 兜底块。

```caddyfile
:80 {
	abort
}
```

确认 Caddy 允许 HTTP/3，防火墙提供 `443/tcp` 和 `443/udp`。在 Rex 会话里验证后 reload，随后从境外和国内网络访问公网健康检查。

```bash
sudo caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile
sudo systemctl reload caddy
curl -fsS https://hub.aumnertic.top/healthz
curl --http3-only -fsS https://hub.aumnertic.top/healthz
```

## 备份

生产快照每六小时同步到私有 R2 桶 `aumn-hub-backups/sqlite/`。东京使用仅限该桶对象读写的账户令牌，配置位于 `/var/lib/aumn-hub/rclone.conf` 和 `/etc/aumn-hub/backup.env`，权限均为 `0600`。上线时已从 R2 下载快照并比对 SHA-256，解压后通过 SQLite `PRAGMA quick_check`。

安装 `zstd` 和 `rclone`。用 `aumn-hub` 用户可读写的私有 rclone 配置设置 Google Drive 或 Cloudflare R2，按需同时设置两者。把 `backup.example.env` 的实际远端写入 `/etc/aumn-hub/backup.env`。验证首次快照与远端对象后启用定时器。

```bash
sudo systemctl start aumn-hub-backup.service
sudo journalctl -u aumn-hub-backup.service -n 30
sudo systemctl enable --now aumn-hub-backup.timer
systemctl list-timers aumn-hub-backup.timer
```

每六小时在线执行 `VACUUM INTO`，校验 SQLite 快照后原子发布 `hub-*.db.zst`。本地保留 14 天，远端通过 `rclone copy --immutable` 上传。定时器会在下次执行时重试同步保留期内的快照。恢复时先解压到新目录，运行 SQLite `PRAGMA quick_check`，用临时配置启动 Hub 校验检索与游标，再安排生产数据目录切换。保留恢复前的数据库及其 WAL 文件，停止守护进程后再替换数据库文件。

## momora 升级与切流

1. 备份 `/opt/dingtalk/config` 中的原脚本、配置和旧队列，保留原 Worker 与 D1。按 D1 `messages.id` 记录当前高水位。选择受控窗口更新转发进程，确保该窗口在钉钉侧可对账。
2. 将 `edge/momora-forwarder/notify_forwarder.py` 和 `spool.py` 一起放入 `/opt/dingtalk/config`。升级时沿用当前已验证的 URL，配置保持 `method: POST`、`secret_type: bearer` 和空的 `json_template`。重启现有转发进程并确认它已注册 `org.freedesktop.Notifications`。已有 `unsent_cache.jsonl` 会一次性导入 `spool.db`，无法解析的行进入 `dead_letter`。
3. 确认 Hub 的公网入口与快照可用，再原子更新 `config.json` 的 `webhook_url` 和对应 Bearer 凭据。目标为 `https://hub.aumnertic.top/webhooks/dingtalk`。转发线程按次热读目标，D-Bus 写队列无需重启。检查新旧两侧高水位、队列和死信，并按 `cid:mid` 对账。
4. 测试 Tokyo Hub 重启期间的投递。记录一条可辨认的测试通知和边缘队列的位点，确认恢复后队列清空，Hub 仅有一行对应事件。用国内直连测量 HTTPS `/healthz`，用已同步时钟上钉钉 payload 的 `timestamp_ms` 与 Hub `received_at_ms` 之差测量入库延迟。验收目标为公网健康检查约 46–55 ms，真实钉钉通知入库小于 100 ms，且对账无漏单。
5. 在切流观察期保留旧 Worker 和 D1。此时如需回滚，先确认旧入口可用，再原子切回原 URL，继续使用新版 SQLite 队列。观察稳定后核对 D1 回灌结果，再解绑旧域名。把实际状态和验收结果补到 `~/infra/{cloudflare.md,domains/README.md,inventory.yaml,servers/gcp.md}`。

需要合并旧 D1 消息时，按旧表 ID 分页导出 `SELECT id, raw_json FROM messages WHERE id > ? AND id <= ? ORDER BY id LIMIT ?`。保留记录顺序，将每条结果写为一行 JSON，字段为 `id` 和原始字符串 `raw_json`。建议切流前先回灌高水位前的历史，切流后再回灌旧入口收尾的增量。

```bash
python3 deploy/replay-dingtalk.py d1-export.jsonl --after-id 0
```

在东京运行回灌时使用本地 TCP，`WEBHOOK_SECRET` 从进程环境读取。脚本逐条确认 Hub 回执，失败时输出最后一个已确认的 D1 ID。可以从该位点继续，也可以重放原文件进行幂等对账。旧消息的源时间取自原载荷，Hub 接收时间取回灌时间。

边缘队列参数从 `FORWARDER_CONFIG`、`FORWARDER_SPOOL`、`FORWARDER_CACHE` 获取，容器内默认为 `/config/{config.json,spool.db,unsent_cache.jsonl}`。发生配置错误或暂时停发时，通知仍会写队列。重试间隔和次数随数据库持久化。收到 200 后删除，400、413、422 转入死信，401 与 403 固定等待 60 秒，其余状态和网络问题使用带抖动的指数退避。发送线程会复用 Hub HTTPS 连接。空闲时每 30 秒检查一次连接，向 Hub 发送无鉴权的 `/healthz` 请求保温。遇到服务关闭的连接会重连，重试沿用同一条队列记录。

```bash
sqlite3 -readonly /opt/dingtalk/config/spool.db \
  'SELECT count(*) AS pending FROM outbox; SELECT status, count(*) FROM dead_letter GROUP BY status;'
```
