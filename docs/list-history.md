# 按会话翻看历史消息

`aumn-hub list` 默认按入库 ID 从新到旧列出 20 条消息（需先通过 `--profile` / `AUMN_HUB_PROFILE`、`--config`、`--socket` 或 `--url` 显式指定目标）。用 `--source` 限定来源，`--cid`（或 `--conversation-id`）限定会话，还可以用 `--policy` 只看某类会话或用 `--exclude-policy` 排除某类会话。

```sh
aumn-hub --profile personal list --source dingtalk --cid 12345 --exclude-policy mute --limit 2 --json
```

假设这一页的 ID 是 103 和 98，且 `has_more` 为 `true`，用最后一条的 ID 98 继续向前翻：

```sh
aumn-hub --profile personal list --source dingtalk --cid 12345 --exclude-policy mute --limit 2 --before-id 98 --json
```

`--before-id` 只接受正整数，**不包含**指定 ID。新入库的消息不会将旧消息挤到下一页，筛选依然按查询时的会话策略生效。向旧翻页用 `events` 最后一条的 `id`，不是返回的 `next_cursor`（本页最新 ID）。浏览不会推进任何消费者的游标。
