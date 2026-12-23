# 消费者积压概览

`GET /v1/consumers/{id}/backlog` 只读汇总一个消费者尚未确认的消息。可通过本地 Unix socket 或 TCP 访问，均需携带具备 `read` 权限的 Bearer 凭据（如 `HUB_READWRITE_TOKEN` 或 `HUB_READER_TOKEN`）。消费者 ID 应作为单个 URL 路径段编码；例如 `hook/daily` 写作 `hook%2Fdaily`。

```http
GET /v1/consumers/hook%2Fdaily/backlog HTTP/1.1
```

```json
{
  "consumer_id": "hook/daily",
  "last_event_id": 4,
  "latest_event_id": 9,
  "unread_count": 3,
  "oldest_event_id": 5,
  "oldest_received_at_ms": 1800000000000,
  "by_source": [
    {"source": "custom", "unread_count": 1, "oldest_event_id": 9, "oldest_received_at_ms": 1800000003000},
    {"source": "email", "unread_count": 2, "oldest_event_id": 5, "oldest_received_at_ms": 1800000000000}
  ]
}
```

- 同一次 SQLite 读事务中取得游标、收件箱高水位和实际记录数。ID 可以不连续，不能直接相减。未注册消费者从 0 开始；查询不创建、推进或回拨游标，也不返回消息内容和游标元数据。
- 统计所有来源、所有会话策略中 ID 大于游标的消息，不接受查询参数。`by_source` 按来源名称升序，仅列出有积压的来源。最早指最小未确认 ID，时间取该条记录的接收时间，而不是所有记录中最小的时间戳。
- 无积压时，`unread_count` 为 0，两个 `oldest_*` 字段为 `null`，`by_source` 为空数组。
- 精确汇总需要扫描未确认记录，适合按需查看。若要逐页消费，请用 `GET /v1/inbox` 并将首次读到的 `latest_event_id` 作为 `to_id` 上界，处理成功后再确认位点。
