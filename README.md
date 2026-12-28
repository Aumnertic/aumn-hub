# aumn-hub

确定性的多源消息收件箱。守护进程将 Webhook 写入 SQLite WAL，用 jieba 和 FTS5 索引消息，通过本机 UDS、REST、同二进制 CLI 和只读 MCP 提供查询。

## 本机运行与多 Profile

`aumn-hub` 没有任何隐式全局默认路径或默认端口：所有命令都必须通过 `--profile <name>`（`AUMN_HUB_PROFILE`）或 `--config <path>`（`AUMN_HUB_CONFIG`；纯客户端查询命令也可直接传 `--socket` / `--url`）显式指定目标。每个 Profile 是位于 `~/.aumn/hub/profiles/<name>/`（可通过 `--profiles-dir` 或 `AUMN_HUB_PROFILES_DIR` 覆盖）下的自包含目录，内含各自的 `hub.toml`、`secrets.env`（`0600`）、`hub.db`、`hubd.sock` 与 `backups/`。

```bash
cargo build --release --locked

# 初始化一个自包含 Profile（自动生成 hub.toml 与 0600 的 secrets.env）
target/release/aumn-hub --profile dev init --listen 127.0.0.1:18080
target/release/aumn-hub --profile dev serve &
hub_pid=$!
curl --retry 5 --retry-connrefused -fsS http://127.0.0.1:18080/healthz
```

使用该 Profile 的凭据投递测试消息，并通过 `--profile`（或导出 `AUMN_HUB_PROFILE=dev`）经本机 UDS 查询。CLI 在指定 `--profile` / `--config` 时会自动读取对应 `hubd.sock` 与 `secrets.env` 中的客户端凭据（环境变量 `AUMN_HUB_TOKEN` 优先）：

```bash
source ~/.aumn/hub/profiles/dev/secrets.env
curl -sS http://127.0.0.1:18080/webhooks/dingtalk \
  -H "Authorization: Bearer $WEBHOOK_SECRET" -H 'Content-Type: application/json' \
  --data '{"title":"赛事群","content":"小陈: 请提交报名表","actions":["dingtalk_new_message$$12345$$m1$$1796000000000"]}'

export AUMN_HUB_PROFILE=dev
target/release/aumn-hub list --limit 20
target/release/aumn-hub unread --consumer hook-urgent --limit 50 --json
target/release/aumn-hub search 报名表 --source dingtalk --json
target/release/aumn-hub context --source dingtalk --cid 12345 --around-id 1 --json
target/release/aumn-hub ack --consumer hook-urgent --id 1 --json
target/release/aumn-hub backup /tmp/dev-snapshot.db
kill "$hub_pid"
```

`list` 按入库 ID 从新到旧列出消息，默认 20 条。`--limit` 可设为 1 到 200，`--json` 输出结构化结果。

无本地 Profile 时可直接传 `--socket <path>`（`AUMN_HUB_SOCKET`）或 `--url <https://... | http://127.0.0.1:...>`（`AUMN_HUB_URL`），并配合 `AUMN_HUB_TOKEN` 提供 Bearer 凭据。`serve` 的 TCP 监听地址必须显式配置且限回环，公网入口由 Caddy 提供 HTTPS。

## 凭据与自定义钥匙配置

无论是 TCP/HTTPS 还是本机 UDS，所有客户端接口（`/v1/*` 与 `/mcp`）均**强制要求 Bearer Token 鉴权**，不存在免密默认 UDS 放行，确保多 Profile 共机部署时跨 Profile 严格隔离。

`init` 默认会在 `secrets.env` 中生成三把独立钥匙，并在 `hub.toml` 中声明：

- **读写钥匙**（`HUB_READWRITE_TOKEN`，`scope = "readwrite"`）：拥有完整客户端权限（`read`、`mcp`、`conversations:write`、`cursors:write`），在 UDS 与 TCP/HTTPS 下均可用。**默认情况下，MCP、桌面端客户端、远程 CLI 和本机 Agent 均可直接使用读写钥匙**。
- **只读钥匙**（`HUB_READER_TOKEN`，`scope = "reader"`，别名 `"readonly"`）：严格只读（`read` + `mcp`），在 UDS 与 TCP 下均禁止修改会话备注/策略和推进/回拨游标（返回 `403`）。如需给桌面端 MCP 或监控脚本最小只读权限，可直接分发此钥匙。
- **Webhook 写入钥匙**（如 `WEBHOOK_SECRET`，`scope = "webhook:dingtalk"`）：仅限向对应来源的 `POST /webhooks/{source}` 写入，无法访问任何查询或 MCP 接口。

用户可以在 `hub.toml` 的 `[[tokens]]` 中自由增删任意数量的钥匙，自定义环境变量名、细粒度权限组合（`permissions`）以及允许的传输通道（`transports`）：

```toml
# 仅允许通过本机 UDS 读写的 Agent 钥匙（禁止公网 TCP 使用）
[[tokens]]
scope = "readwrite"
env = "HUB_LOCAL_AGENT_TOKEN"
transports = ["uds"]

# 仅允许远程 MCP 查询的钥匙（不能调 REST /v1/*）
[[tokens]]
env = "HUB_MCP_ONLY_TOKEN"
permissions = ["mcp"]
transports = ["tcp"]

# 允许读取、MCP 与会话打标，但禁止改动游标的桌面整理钥匙
[[tokens]]
env = "HUB_DESKTOP_TRIAGE_TOKEN"
permissions = ["read", "mcp", "conversations:write"]
```

可选 `permissions` 值：`read`、`mcp`、`conversations:write`、`cursors:write`（与 `scope` 二选一）；可选 `transports` 值：`uds`、`tcp`（省略时默认两者均允许）。

## REST API

| 接口 | 契约 | 所需权限 |
|---|---|---|
| `GET /healthz` | 返回服务名和 `latest_event_id` | 无 |
| `POST /webhooks/{source}` | 入库及已存在的相同外部 ID 都返回 200，以及 `ok`、`id`、`duplicate` | `webhook:<source>` 或原生验签 |
| `GET /v1/inbox` | 返回 `events`、`next_cursor`、`latest_event_id`、`has_more` | `read` |
| `GET /v1/inbox/{id}` | 返回单条事件。附 `include_raw=1` 时，`raw_json` 保留原始 UTF-8 请求体字符串 | `read` |
| `GET /v1/inbox/context` | 要求 `source`、`conversation_id`、`around_id`。返回按 ID 升序排列的上下文，`limit` 包含锚点 | `read` |
| `GET /v1/conversations` | 返回 `conversations`，支持 `source`、`policy`、`limit`、`offset` | `read` |
| `PATCH /v1/conversations/{source}/{cid}` | 修改 `alias` 或 `policy`。将 `alias` 设为 `null` 可清除备注 | `conversations:write` |
| `GET /v1/consumers/{id}` | 返回消费者游标。消费者第一次读取时默认位点为 0 | `read` |
| `GET /v1/consumers/{id}/backlog` | 返回消费者未确认积压总数与分来源统计 | `read` |
| `POST /v1/consumers/{id}/ack` | 接收 `{"id":123}`，位点只会单调前进。可带 `meta` 对象 | `cursors:write` |
| `PUT /v1/consumers/{id}/cursor` | 设置显式位点。向后移动需同时提交 `"rewind":true` | `cursors:write` |
| `POST /mcp` | 无会话 Streamable HTTP。工具为 `inbox_unread`、`inbox_search`、`inbox_context`、`conversations_list` | `mcp` |

增量查询带 `after_id` 或 `consumer` 时按 ID 升序返回。显式 `after_id` 优先，`to_id` 是包含的上界。可把第一次调用的 `latest_event_id` 用作后续分页的固定上界。查询只返回下一页所需的 `next_cursor`，处理成功后由调用方 ACK。查询与显式回拨都不会删除消息。常规查询默认从最新事件开始。

支持按 `source`、`conversation_id`、`policy` 和 `exclude_policy` 过滤，比如 `?policy!=mute`。搜索 `q` 接收普通文本，按分词后的关键词匹配 FTS5 并同时匹配会话备注。`display_title` 优先显示备注，原始会话名保存在 `conversation_title`。列表默认 50 条，上下文默认 15 条，单次最多 200 条。

普通 HTTP 错误返回 `{"error":{"code":"…","message":"…"}}`，MCP RPC 错误使用 JSON-RPC 错误对象。

桌面 MCP 客户端应将端点设为对应 Profile 的域名（如 `https://hub.example.com/mcp`）并携带 `Authorization: Bearer <token>`（默认可直接使用 `HUB_READWRITE_TOKEN`，也可改用严格只读的 `HUB_READER_TOKEN` 或自定义 `permissions = ["mcp"]` 钥匙）。客户端发送 `Origin` 时，需将对应 HTTP(S) origin 加入 `mcp_allowed_origins`。[Streamable HTTP 规范](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)

## 消息源

| 来源 | 接入方式 | 幂等键 |
|---|---|---|
| 钉钉 | `webhook:dingtalk` Bearer，兼容 momora 转发的 `actions`、`content`、`hints` 等字段 | `cid:mid`，其次为 `delivery_id`。无稳定 ID 的旧载荷按原始请求 SHA-256 去重 |
| 飞书 | `im.message.receive_v1` 加密事件订阅。配置验证 Token 和 Encrypt Key，处理 URL challenge、请求签名及 AES 解密 | `message_id` |
| Slack | Events API。配置 Signing Secret 并订阅 `message.*` 或 `app_mention`。按原始请求验 HMAC 和时间戳 | `event_id` |
| 邮件 | 邮件转发器使用 `webhook:email` Bearer 投递 JSON | 优先 `external_id` 或 `message_id` |
| 通用 | `webhook:custom` Bearer 投递规范化 JSON | 优先 `external_id`，其次为 `delivery_id` 或 `Idempotency-Key` |

飞书和 Slack 使用各自的原生签名协议。两者都可在 `config/hub.example.toml` 开启，密钥来源为进程环境变量或同目录 `secrets.env`。[飞书事件接收](https://open.feishu.cn/document/server-docs/event-subscription-guide/event-subscription-configure-/encrypt-key-encryption-configuration-case) · [Slack 请求验签](https://docs.slack.dev/authentication/verifying-requests-from-slack/)

邮件转发 JSON 示例。

```json
{
  "message_id": "<message@example.test>",
  "from": {"name":"值班员","email":"staff@example.test"},
  "subject": "报名提醒",
  "text": "请现场签到",
  "date": "2026-12-07T08:30:00+08:00",
  "references": ["<thread@example.test>"]
}
```

通用 JSON 示例。也可提供 `sender_name`、`sender_id`、`title`、`conversation_title` 和毫秒时间戳 `occurred_at_ms`。转发器重试时应复用同一幂等键。

```json
{
  "external_id": "notice-271",
  "conversation_id": "announcements",
  "chat_type": "channel",
  "body": "新通知待查阅",
  "meta": {"origin":"internal-notices"}
}
```

## 验证与部署

```bash
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
python3 -m unittest discover -s edge/momora-forwarder
cargo build --release --locked
python3 tests/local_smoke.py
```

本地演练使用临时目录和回环监听，覆盖 Release CLI 启动耗时、Hub 停机期间的持久化重试、重复投递、快照恢复和同步命令。快照测试依赖 `zstd`。多 Profile 生产安装、DNS、备份和割接步骤见 [东京部署手册](deploy/README.md)。

## 许可

本项目采用 [MIT 许可](LICENSE)。
