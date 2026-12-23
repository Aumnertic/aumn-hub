# aumn-hub 系统设计文档（DESIGN.md）

> **一句话定位**：运行在东京主力机（`tokyo`）上的纯确定性多源消息收件箱与检索网关——零 AI 依赖、零跨进程长连接耦合，统一承接各路消息 Webhook（钉钉 / 飞书 / Slack / 邮件等）幂等落库与中文全文检索，通过**单二进制三形态（本机 UDS/REST + 同二进制 CLI + `/mcp`）**向 [aumn-agent](../aumn-agent/DESIGN.md)、Bash Hooks、Codex 沙箱与桌面端客户端提供只读消息底座（大日历与个人 Todo 已独立拆分为兄弟服务 [aumn-cal](../aumn-cal/DESIGN.md)）。

---

## 0. 背景与职责边界

1. **极简纯粹的消息聚合网关（与日历、Agent 彻底解耦）**：
   - 本项目（`~/projects/Self/aumn-hub`）**只做一件事**：外部多源消息的验签接入、幂等去重、`jieba-rs` 中文分词 FTS5 全文索引、会话分级字典与消费者游标记录。
   - **不存日历/Todo**（已独立至 [aumn-cal](../aumn-cal/DESIGN.md)），**不维护向 Agent 推送的 SSE 长连接**（下游 `aumn-agent` 通过轻量 Muse 式 Bash Hook 探针按游标轮询本机接口，`<0.2ms` 零耦合）。
   - 即便 `aumn-agent` 或 `aumn-cal` 停机重构，钉钉与各渠道消息入库依然 100% 独立稳态运行。
2. **单二进制三形态输出（适配不同调用方）**：
   - **本机 UDS / HTTP REST**（每 Profile 自包含 `<profile_dir>/hubd.sock` + 独立回环端口）：供 `aumn-agent` 内置极薄原生工具 `inbox` 携带 Bearer Token 一步直调（编译期固定 Schema，零 Prefix Cache 抖动）；
   - **同二进制薄 CLI**（`aumn-hub --profile <name> init/serve/backup/list/unread/search/context/ack --json`）：内部直调本机 UDS/REST，供 `aumn-agent` 的 Bash Hooks（如 `@我` 破窗探针、群聊攒批巡检探针）与外部 Codex 沙箱直接调用；
   - **无状态 Streamable HTTP `/mcp`**：供桌面端 Claude Code / Antigravity 等外部工具按需挂载（`aumn-agent` 自身不挂载该 MCP，以保持主脑工具前缀绝对静止）。
3. **收拢并替代过渡期 `dingtalk-webhook`**：
   100% 兼容香港 `momora` 钉钉容器转发器的现行 JSON 载荷与 `Bearer <WEBHOOK_SECRET>` 鉴权，配合 `momora` 本地 `spool.db` 缓冲队列，消除此前跨 Cloudflare D1 的双库割裂。
4. **国内直连低延迟接入**：
   `hub.aumnertic.top` 在 Cloudflare DNS 设为 **灰云（`DNS only`）** 直指东京 `35.213.32.212`，由 Caddy v2.11 自动签发证书并开启 HTTP/3 QUIC。

---

## 1. 项目目录结构（单二进制 `serve` + CLI）

```text
~/projects/Self/aumn-hub/
├── Cargo.toml                   # edition = "2024"，依赖 axum / tokio / clap / rusqlite / jieba-rs / jiff
├── DESIGN.md                    # 本设计文档
├── PLAN.md                      # 落地执行计划
├── config/
│   └── hub.example.toml         # 自包含 Profile 配置模板（监听端口、相对路径、可自定义 Tokens）
├── migrations/
│   └── 0001_init.sql            # hub.db 初始化 Schema（仅收件箱与游标表）
├── edge/
│   └── momora-forwarder/        # momora notify_forwarder.py 升级版（内置 sqlite3 本地重试缓冲）
└── src/
    ├── main.rs                  # clap 入口：`init/serve/backup` + `list/unread/search/context/ack` CLI 子命令
    ├── lib.rs                   # 供集成测试复用的应用组装入口
    ├── config.rs                # 自包含 Profile、secrets.env 与 hub.toml 解析
    ├── error.rs                 # 统一结构化错误响应（{"error": {"code", "message"}}）
    ├── types.rs                 # Conversation / InboxEvent / ConsumerCursor
    ├── auth.rs                  # 多作用域 Token 常量时间校验（sha2 + subtle）
    ├── db.rs                    # rusqlite(bundled) WAL 封装 + jieba-rs 中文分词索引
    ├── connectors/              # Webhook 归一化器（dingtalk.rs / feishu.rs / slack.rs / generic.rs）
    ├── inbox.rs                 # 幂等写入、群会话字典维护、FTS5 检索与上下文查询、游标读写
    ├── mcp.rs                   # 无状态 POST /mcp（暴露只读检索工具供桌面端外部客户端使用）
    └── cli.rs                   # 同二进制薄 CLI 客户端（请求本机 UDS / HTTP 并输出 JSON 或紧凑文本）
```

### 核心依赖选型

| 职责 | Crate | 说明 |
|---|---|---|
| 异步、CLI 与 HTTP/UDS | `tokio`, `axum`, `clap`, `reqwest` / `hyper-util` | 单二进制同时承载服务端双监听（TCP + UDS）与本机 CLI 查询 |
| 数据库与分词 | `rusqlite` (`bundled`), `jieba-rs` | 编译期内嵌最新 SQLite（含 FTS5 / JSON1），单静态二进制直接部署 |
| 时区与哈希 | `jiff`, `sha2`, `subtle`, `hmac` | Bearer Token 常量时间比对，飞书原生 SHA-256 签名与 Slack HMAC 验签 |
| 配置与日志 | `serde`, `serde_json`, `toml`, `thiserror`, `tracing` | 轻量透明、零大模型 SDK 依赖 |

---

## 2. SQLite Schema 设计（`hub.db`）

启动统一执行：`PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;`

```sql
-- 1. 会话字典与分级策略
CREATE TABLE conversations (
  source          TEXT NOT NULL,                      -- 'dingtalk' | 'feishu' | 'slack' | 'email'
  conversation_id TEXT NOT NULL,                      -- 钉钉 cid / Slack channel_id
  chat_type       TEXT NOT NULL DEFAULT 'unknown'
                    CHECK (chat_type IN ('single', 'group', 'channel', 'system', 'unknown')),
  title           TEXT,                               -- 最新观测到的群名或联系人名
  alias           TEXT,                               -- 手动备注名（展示与检索优先）
  policy          TEXT NOT NULL DEFAULT 'normal'      -- 'mute' | 'digest_only' | 'normal' | 'priority'
                    CHECK (policy IN ('mute', 'digest_only', 'normal', 'priority')),
  last_event_id   INTEGER,
  updated_at_ms   INTEGER NOT NULL,
  PRIMARY KEY (source, conversation_id)
);

-- 2. 多源消息统一流水表（严格单调递增 id 驱动下游 Hook 探针与游标消费）
CREATE TABLE inbox_events (
  id                 INTEGER PRIMARY KEY AUTOINCREMENT,
  source             TEXT NOT NULL,                   -- 'dingtalk' | 'feishu' | 'slack' | 'email' | 'custom'
  external_id        TEXT,                            -- 幂等键：钉钉 "<cid>:<mid>"，无 mid 回退为 "delivery:<uuid>"
  conversation_id    TEXT,
  chat_type          TEXT NOT NULL DEFAULT 'unknown',
  conversation_title TEXT,
  sender_id          TEXT,
  sender_name        TEXT,                            -- 群聊自动从 "发送人: 正文" 拆分
  title              TEXT,
  body               TEXT NOT NULL,
  segmented_text     TEXT NOT NULL DEFAULT '',        -- jieba-rs 预分词文本，供 FTS5 索引
  occurred_at_ms     INTEGER,
  received_at_ms     INTEGER NOT NULL,
  meta_json          TEXT NOT NULL DEFAULT '{}',
  raw_json           TEXT NOT NULL                    -- 完整原始请求体，100% 无损溯源
);

CREATE UNIQUE INDEX idx_inbox_idempotent
  ON inbox_events(source, external_id)
  WHERE external_id IS NOT NULL;

CREATE INDEX idx_inbox_conv_id
  ON inbox_events(source, conversation_id, id DESC)
  WHERE conversation_id IS NOT NULL;

CREATE INDEX idx_inbox_received_at
  ON inbox_events(received_at_ms DESC, id DESC);

CREATE VIRTUAL TABLE inbox_events_fts USING fts5(
  conversation_title,
  sender_name,
  segmented_text,
  content='inbox_events',
  content_rowid='id',
  tokenize='unicode61'
);

-- 3. 下游消费者独立游标表（可选服务端托管游标，亦兼容 Hook 脚本本地 state_file）
CREATE TABLE consumer_cursors (
  consumer_id   TEXT PRIMARY KEY,                     -- 如 'hook-hub-urgent' / 'hook-hub-digest'
  last_event_id INTEGER NOT NULL DEFAULT 0,
  updated_at_ms INTEGER NOT NULL,
  meta_json     TEXT NOT NULL DEFAULT '{}'
);
```

> **钉钉 `actions` 解析规则**：`dingtalk_new_message$$<cid>$$<mid>$$<created_at>` 按 `$$` 切分后从尾部取倒数第 1 项为 `created_at`、倒数第 2 项为 `mid`、前缀拼回 `cid`（兼容含冒号或特殊字符的会话 ID）；`actions: []` 时回退使用边缘生成的 `delivery_id`。

---

## 3. HTTP / UDS / CLI / MCP 契约与权限隔离

### 3.1 凭据与可自定义作用域（Scoped & Custom Token Auth）

无论经由公网 HTTPS（TCP）还是本机 UDS，客户端访问均**强制校验 Bearer Token**，消除无鉴权 UDS 隐式信任，使多 Profile 共机部署时彼此严格隔离。每个 Profile 自动从同目录 `secrets.env`（进程环境变量优先）加载各自的密钥。

| 预设 Scope / 自定义能力 | 默认传输通道 | 权限边界 |
|---|---|---|
| `webhook:<source>` | TCP / UDS（按需可配 `transports`） | **仅限 `POST /webhooks/<source>`**（飞书和 Slack 使用各自的原生签名） |
| `readwrite`（读写钥匙） | TCP & UDS | 完整客户端权限：`read`、`mcp`、`conversations:write`、`cursors:write`（**默认 MCP、桌面端、CLI 与 Agent 均可使用**） |
| `reader` / `readonly`（只读钥匙） | TCP & UDS | 严格只读：`read` + `mcp`，禁止修改会话策略/备注与推进/回拨游标 |
| 自定义 `permissions` + `transports` | 用户自定（`["uds"]` / `["tcp"]` / 两者） | 自由组合 `read`、`mcp`、`conversations:write`、`cursors:write`，并可限制仅限本机 UDS 或仅限 TCP |

### 3.2 REST API 清单

- `GET /healthz` — 健康检查（含当前 Profile 最新 `latest_event_id` 快照）
- `POST /webhooks/dingtalk`、`POST /webhooks/:source` — 多源消息幂等入库
- `GET /v1/inbox` — 增量拉取与全文检索（支持 `after_id=`、`to_id=`、`consumer=`、`source=`、`conversation_id=`、`policy!=mute`、`q=` FTS5 搜索、`limit=`）
- `GET /v1/inbox/:id` — 单条详情（可选 `include_raw=1`）
- `GET /v1/inbox/context` — 拉取某会话在指定消息 `around_id` 前后的最近 N 条上下文
- `GET /v1/conversations`、`PATCH /v1/conversations/:source/:cid` — 群列表及 `alias` / `policy` 管理
- `GET /v1/consumers/:id`、`GET /v1/consumers/:id/backlog`、`POST /v1/consumers/:id/ack`、`PUT /v1/consumers/:id/cursor` — 游标查询、积压汇总、单调推进与显式 `rewind`
- `POST /mcp` — 无状态 Streamable HTTP MCP（暴露 `inbox_unread`、`inbox_search`、`inbox_context`、`conversations_list` 只读工具，供外部桌面客户端接入）

### 3.3 同二进制 CLI 子命令（强制显式目标，供 Bash Hooks 与 Codex Worker 直接调用）

所有命令必须显式指定 `--profile`（`AUMN_HUB_PROFILE`）或 `--config`（`AUMN_HUB_CONFIG`）；纯查询与 `ack` 命令也可显式指定 `--socket`（`AUMN_HUB_SOCKET`）或 `--url`（`AUMN_HUB_URL`，支持 HTTPS 与回环 HTTP）并携带 `AUMN_HUB_TOKEN`。

```bash
aumn-hub --profile personal init --listen 127.0.0.1:18080
aumn-hub --profile personal serve
aumn-hub --profile personal list --limit 20
aumn-hub --profile personal unread --consumer hook-urgent --limit 50 --json
aumn-hub --profile personal search "报名表" --source dingtalk --limit 20 --json
aumn-hub --profile personal context --source dingtalk --cid "<cid>" --around-id 1024 --limit 15 --json
aumn-hub --profile personal ack --consumer hook-urgent --id 1040
aumn-hub --profile personal backup /tmp/personal.db
```

---

## 4. `momora` 边缘转发器鲁棒性升级（`edge/momora-forwarder/`）

采用 Python 3 标准库内置 `sqlite3`（WAL 模式）替换原有的 `unsent_cache.jsonl` 全量重写：
1. D-Bus 回调捕获通知瞬间生成稳定 `delivery_id` 写入本地 `/opt/dingtalk/config/spool.db` `outbox` 表（`<0.3ms`），零网络阻塞；
2. 独立发送线程保序推送。`200 OK` 即删，`400/413/422` 移入 `dead_letter`，`401/403` 固定退避 60 秒。网络超时与临时 HTTP 失败按带抖动的指数退避自动重试。

---

## 5. 东京 `tokyo` 多 Profile 部署约定

- **自包含目录**：线上统一位于 `/var/lib/aumn-hub/profiles/<profile>/`（本机默认 `~/.aumn/hub/profiles/<profile>/`，可由 `--profiles-dir` / `AUMN_HUB_PROFILES_DIR` 指定），目录权限 `0710`（属主 `aumn-hub:aumn-hub`），内含各自的 `hub.toml`（`0600`）、`secrets.env`（`0600`）、`hub.db`（配 `.daemon.lock`）、`hubd.sock`（`0660`）与 `backups/`；无任何隐式全局配置或默认端口回退。
- **服务模板**：`aumn-hub@<profile>.service` 与 `aumn-hub-backup@<profile>.timer`（`ProtectSystem=strict` + `ReadWritePaths=/var/lib/aumn-hub/profiles/%i` 隔离每个进程的可写边界）；各用户 `aumn-agent` 通过 `aumn-agent-aumn-hub@.conf` 挂载 `SupplementaryGroups=aumn-hub` 并显式配置各自 Profile 的 `hubd.sock` 与 Bearer Token。
- **多域名绑定**：不同 Profile 监听不同回环端口（如 `127.0.0.1:18080`、`127.0.0.1:18081`），由 Caddy 将各自域名反代到对应端口；默认 `:80` 设为 `abort`。
- **备份**：每个 Profile 每 6 小时独立执行 `VACUUM INTO` + `zstd` 快照（`hub-<profile>-*.db.zst`），保留本地 14 天并可同步至各自异地子路径。
