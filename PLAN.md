# aumn-hub 执行计划（PLAN.md）

> 对应系统设计：[DESIGN.md](DESIGN.md) · 兄弟大日历/Todo 服务：[../aumn-cal/PLAN.md](../aumn-cal/PLAN.md) · 下游助理项目：[../aumn-agent/TODO.md](../aumn-agent/TODO.md)

> Phase 1–3 的实现已完成本地验证。2026-12-07 东京 Hub 上线，`momora` 已切换，旧 Cloudflare Worker 公网入口已下线。部署材料和实机验收状态见 [东京部署手册](deploy/README.md)。

---

## Phase 1：纯消息聚合底座实现（Webhook 入库 + FTS5 + REST/UDS + CLI + `/mcp`）

- [x] **1.1 初始化单二进制 Rust 工程**
  - 建立 `~/projects/Self/aumn-hub` Git 仓库（`edition = "2024"`），配齐 `axum`、`tokio`、`clap`、`rusqlite (bundled)`、`jieba-rs`、`jiff` 与统一错误响应模型。
- [x] **1.2 `hub.db` 存储与全文检索层**
  - 落地 `migrations/0001_init.sql`（WAL 模式），实现 `conversations`、`inbox_events`（含 `jieba-rs` 分词写入 `inbox_events_fts`）与 `consumer_cursors`。
- [x] **1.3 Scoped 鉴权与钉钉/通用 Webhook 接入**
  - 实现 `webhook:<source>` 单向只写 Token 与 `reader` 只读/检索 Token 隔离校验；
  - 实现钉钉 `momora` JSON 解析器（尾部切分 `$$`、群发送人拆分、`(source, external_id)` 幂等去重）。
- [x] **1.4 REST/UDS 查询接口、同二进制 CLI 与 `/mcp`**
  - 同时监听 `127.0.0.1:18080` 与本机 `/run/aumn-hub/hubd.sock`；
  - 完成 `/v1/inbox`（增量游标 + FTS5 检索）、`/v1/inbox/context`、`/v1/conversations` 与 `/v1/consumers/:id/{ack,cursor}`；
  - 完成 `aumn-hub unread / search / context / ack --json` CLI 子命令（供 Muse 式 Bash Hooks 与 Codex Worker 直接调用）；
  - 完成无状态 `POST /mcp` 只读工具端点（供桌面端 Claude Code / Antigravity 外部接入）。

**验收标准**：集成测试全绿（幂等去重、中文分词全文检索、游标单调推进与回拨、单向 Webhook Token 越权读取返回 `403`）；本机 CLI `aumn-hub unread --json` 在 `<5ms` 内返回增量消息。

本地验收测试通过。对 50 条事件连续执行 100 次 Release CLI，P95 低于 5 ms。可用 `python3 tests/local_smoke.py` 复测。

---

## Phase 2：`momora` 缓冲改造与东京 `tokyo` 生产上线

- [x] **2.1 实现 `momora` 边缘转发器（`edge/momora-forwarder/`）**
  - 基于 Python 标准库 `sqlite3` 实现 `spool.db` 本地 Outbox 持久化队列、指数退避重试与 `dead_letter` 死信隔离。
  - [ ] 在 momora 启用新版转发器和 SQLite 队列。现有转发器已热更新目标地址和写入凭据。
- [x] **2.2 部署东京 `tokyo`（全程走 `rex -S gcp`）**
  - [x] 提供安装脚本、配置样例、systemd 单元、Caddy 站点配置及六小时 `VACUUM INTO` 备份定时器；通过本地快照恢复演练。
  - [x] 配置东京 `/etc/aumn-hub`、`/var/lib/aumn-hub` 与 `aumn-hub.service`，启用六小时备份定时器并生成首份本机快照。
  - [x] 新增 `hub.aumnertic.top -> 35.213.32.212`（**灰云 `DNS only`**），启用 Caddy 自动 HTTPS 和 HTTP/3 监听。
  - [x] 每六小时同步快照至 Cloudflare 私有 R2 桶 `aumn-hub-backups/sqlite/`。已下载最新快照，SHA-256 与东京本机一致，解压后 SQLite `quick_check` 通过。
- [ ] **2.3 钉钉流量无损割接与文档归档**
  - [x] 提供旧 JSONL 队列导入、D1 历史回灌和可回滚的切流步骤；通过本地停机重发、幂等去重与回灌演练。
  - [x] `momora` 已切换至 `https://hub.aumnertic.top/webhooks/dingtalk`，D-Bus 验收通知得到 HTTP 200 并落为 Hub 事件 `38`。旧 D1 的 37 条记录全部回灌。
  - [x] 解绑原 `dingtalk.aumnertic.top`，回灌完成后删除 Cloudflare Worker 和 D1 `dingtalk-webhook`，同步更新 `~/infra`。
  - [ ] 核对生产 Hub 重启期间的真实消息与边缘队列，测量国内直连延迟和真实钉钉消息端到端延迟。当前实机 D-Bus 测试通知记录的入库延迟为 177 ms。

**验收标准**：国内直连 `https://hub.aumnertic.top/healthz` 稳定 ~46–55ms；真实钉钉消息入库端到端 `<100ms` 零丢单。

---

## Phase 3：多消息源 Connector 扩展（持续演进）

- [x] **3.1 更多消息源接入**：飞书机器人 / Slack / 邮件转发 / 通用通知 Webhook Connector。
