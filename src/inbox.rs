use axum::http::StatusCode;
use jieba_rs::Jieba;
use rusqlite::{
    Connection, OptionalExtension, Row, TransactionBehavior, params, params_from_iter,
    types::{Type, Value as SqlValue},
};

use crate::{
    db::Db,
    error::{Error, Result},
    idempotency::IdempotencyKey,
    types::{
        CHAT_TYPES, ConsumerBacklog, ConsumerCursor, ContextQuery, Conversation, ConversationPatch,
        ConversationsQuery, CursorUpdate, EventContext, EventPage, InboxEvent, InboxQuery,
        MAX_LIMIT, NewEvent, POLICIES, SOURCES, SourceBacklog, WriteReceipt,
    },
    utf8_safe::{
        MAX_FTS_INDEX_BYTES, MAX_STORAGE_KEY_BYTES, MAX_TITLE_BYTES, normalize_storage_key,
        sanitize_single_line, truncate_utf8_bytes,
    },
};

const EVENT_COLUMNS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";
const CONVERSATION_COLUMNS: &str = "source, conversation_id, chat_type, title, alias, policy,
    last_event_id, updated_at_ms";

pub(crate) fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

struct PreparedIngest {
    event: NewEvent,
    segmented: String,
    meta_encoded: String,
    raw_json: String,
}

fn prepare_ingest_item(db: &Db, mut event: NewEvent, mut raw_json: String) -> Result<PreparedIngest> {
    if !CHAT_TYPES.contains(&event.chat_type.as_str()) {
        return Err(Error::invalid("Unknown chat_type"));
    }
    db.edge_observability()
        .sanitize_event_in_place(&mut event, &mut raw_json);
    if let Some(raw_ext) = event.external_id.take() {
        event.external_id = Some(
            normalize_storage_key(&raw_ext, MAX_STORAGE_KEY_BYTES)
                .ok_or_else(|| Error::invalid("external_id must be nonempty"))?,
        );
    }
    if let Some(raw_cid) = event.conversation_id.take() {
        event.conversation_id = Some(
            normalize_storage_key(&raw_cid, MAX_STORAGE_KEY_BYTES)
                .ok_or_else(|| Error::invalid("conversation_id must be nonempty"))?,
        );
    }
    if let Some(raw_sid) = event.sender_id.take() {
        event.sender_id = normalize_storage_key(&raw_sid, MAX_STORAGE_KEY_BYTES);
    }
    for slot in [
        &mut event.sender_name,
        &mut event.title,
        &mut event.conversation_title,
    ] {
        if let Some(raw_val) = slot.take() {
            let clean = sanitize_single_line(&raw_val, MAX_TITLE_BYTES);
            if !clean.is_empty() {
                *slot = Some(clean);
            }
        }
    }
    let bounded_body = truncate_utf8_bytes(&event.body, MAX_FTS_INDEX_BYTES);
    let text = [
        event.title.as_deref(),
        Some(bounded_body),
        event.conversation_title.as_deref(),
        event.sender_name.as_deref(),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>()
    .join("\n");
    let segmented = db.segment_for_index(&text);
    let meta_encoded = serde_json::to_string(&event.meta).map_err(Error::internal)?;
    Ok(PreparedIngest {
        event,
        segmented,
        meta_encoded,
        raw_json,
    })
}

fn insert_prepared_in_tx(
    tx: &Connection,
    source: &str,
    item: &PreparedIngest,
    received_at: i64,
) -> Result<WriteReceipt> {
    if let Some(key) = &item.event.external_id {
        let existing = tx
            .prepare_cached("SELECT id FROM inbox_events WHERE source = ?1 AND external_id = ?2")?
            .query_row(params![source, key], |row| row.get(0))
            .optional()?;
        if let Some(id) = existing {
            return Ok(WriteReceipt { ok: true, id, duplicate: true });
        }
    }
    tx.prepare_cached(
        "INSERT INTO inbox_events (
           source, external_id, conversation_id, chat_type, conversation_title, sender_id,
           sender_name, title, body, segmented_text, occurred_at_ms, received_at_ms, meta_json, raw_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
    )?
    .execute(params![
        source, item.event.external_id, item.event.conversation_id, item.event.chat_type,
        item.event.conversation_title, item.event.sender_id, item.event.sender_name, item.event.title,
        item.event.body, item.segmented, item.event.occurred_at_ms, received_at,
        item.meta_encoded, item.raw_json
    ])?;
    let id = tx.last_insert_rowid();
    if let Some(cid) = &item.event.conversation_id {
        tx.prepare_cached(
            "INSERT INTO conversations (source, conversation_id, chat_type, title, last_event_id, updated_at_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(source, conversation_id) DO UPDATE SET
               chat_type = COALESCE(NULLIF(excluded.chat_type, 'unknown'), conversations.chat_type),
               title = COALESCE(excluded.title, conversations.title),
               last_event_id = excluded.last_event_id,
               updated_at_ms = MAX(excluded.updated_at_ms, conversations.updated_at_ms)",
        )?
        .execute(params![
            source, cid, item.event.chat_type,
            item.event.conversation_title.as_ref().filter(|title| !title.is_empty()),
            id, received_at
        ])?;
    }
    Ok(WriteReceipt { ok: true, id, duplicate: false })
}

impl Db {
    pub async fn latest_event_id(&self) -> Result<i64> {
        self.run_read(|conn, _| Ok(latest(conn)?)).await
    }

    pub async fn ingest(
        &self,
        source: String,
        event: NewEvent,
        raw_json: String,
    ) -> Result<WriteReceipt> {
        let t0 = std::time::Instant::now();
        check_source(&source)?;
        let prepared = prepare_ingest_item(self, event, raw_json)?;
        let received_at = now_ms();
        let src_metric = source.clone();
        let (receipt, maybe_notif) = self.run_write(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let receipt = insert_prepared_in_tx(&tx, &source, &prepared, received_at)?;
            tx.commit()?;
            let notif = (!receipt.duplicate).then(|| {
                crate::stream_broker::sequence_ring::StreamNotification::from_ingested(
                    receipt.id,
                    &source,
                    &prepared.event,
                    received_at,
                )
            });
            Ok((receipt, notif))
        }).await?;
        self.edge_observability().telemetry.record_ingest(
            &src_metric,
            receipt.duplicate,
            t0.elapsed().as_micros() as u64,
        );
        if let Some(notif) = maybe_notif {
            self.sequence_broker().publish_committed(vec![notif]);
        }
        Ok(receipt)
    }

    pub async fn ingest_batch(
        &self,
        source: String,
        items: Vec<(NewEvent, String)>,
    ) -> Result<Vec<WriteReceipt>> {
        let t0 = std::time::Instant::now();
        check_source(&source)?;
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let mut prepared = Vec::with_capacity(items.len());
        for (ev, raw) in items {
            prepared.push(prepare_ingest_item(self, ev, raw)?);
        }
        let received_at = now_ms();
        let src_metric = source.clone();
        let (receipts, notifs) = self.run_write(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut receipts = Vec::with_capacity(prepared.len());
            let mut notifs = Vec::new();
            for item in &prepared {
                let r = insert_prepared_in_tx(&tx, &source, item, received_at)?;
                if !r.duplicate {
                    notifs.push(
                        crate::stream_broker::sequence_ring::StreamNotification::from_ingested(
                            r.id,
                            &source,
                            &item.event,
                            received_at,
                        ),
                    );
                }
                receipts.push(r);
            }
            tx.commit()?;
            Ok((receipts, notifs))
        }).await?;
        let elapsed_us = t0.elapsed().as_micros() as u64;
        for r in &receipts {
            self.edge_observability()
                .telemetry
                .record_ingest(&src_metric, r.duplicate, elapsed_us);
        }
        if !notifs.is_empty() {
            self.sequence_broker().publish_committed(notifs);
        }
        Ok(receipts)
    }

    pub async fn event(&self, id: i64, include_raw: bool) -> Result<InboxEvent> {
        if id <= 0 {
            return Err(Error::bad_request("id must be positive"));
        }
        self.run_read(move |conn, _| {
            let raw = if include_raw { ", i.raw_json" } else { "" };
            let sql = format!("SELECT {EVENT_COLUMNS}{raw}{EVENT_FROM} WHERE i.id = ?");
            conn.prepare_cached(&sql)?
                .query_row([id], |row| event_row(row, include_raw))
                .optional()?
                .ok_or_else(|| Error::not_found("Inbox event not found"))
        })
        .await
    }

    pub async fn inbox(&self, query: InboxQuery) -> Result<EventPage> {
        let limit = check_limit(query.limit, 50)?;
        for (name, id) in [("after_id", query.after_id), ("to_id", query.to_id)] {
            if id.is_some_and(|id| id < 0) {
                return Err(Error::bad_request(format!("{name} must be nonnegative")));
            }
        }
        if let Some(consumer) = &query.consumer {
            validate_key("consumer", consumer)?;
        }
        if let Some(cid) = &query.conversation_id {
            validate_key("conversation_id", cid)?;
        }
        if let Some(source) = &query.source {
            check_source(source)?;
        }
        for policy in [&query.policy, &query.exclude_policy].into_iter().flatten() {
            check_policy(policy)?;
        }
        if query.q.as_ref().is_some_and(|text| text.len() > 1024) {
            return Err(Error::bad_request("q must be at most 1024 bytes"));
        }

        self.run_read(move |conn, jieba| {
            let latest = latest(conn)?;
            let after = match (query.after_id, query.consumer) {
                (None, Some(consumer)) => Some(cursor(conn, consumer)?.last_event_id),
                (after, _) => after,
            };
            let mut sql = format!("SELECT {EVENT_COLUMNS}{EVENT_FROM} WHERE 1");
            let mut bindings = Vec::new();
            filter(&mut sql, &mut bindings, " AND i.id > ?", after);
            filter(&mut sql, &mut bindings, " AND i.id <= ?", Some(query.to_id.unwrap_or(latest).min(latest)));
            filter(&mut sql, &mut bindings, " AND i.source = ?", query.source);
            filter(&mut sql, &mut bindings, " AND i.conversation_id = ?", query.conversation_id);
            filter(&mut sql, &mut bindings, " AND COALESCE(c.policy, 'normal') = ?", query.policy);
            filter(&mut sql, &mut bindings, " AND COALESCE(c.policy, 'normal') != ?", query.exclude_policy);
            if let Some(text) = query.q.as_deref().map(str::trim).filter(|text| !text.is_empty()) {
                let tokens = segment(jieba, text, false);
                if tokens.is_empty() {
                    return Err(Error::bad_request("q must contain searchable text"));
                }
                let expression = tokens.iter().map(|token| {
                    format!("\"{}\"", token.replace('"', "\"\""))
                }).collect::<Vec<_>>().join(" AND ");
                sql.push_str(" AND (i.id IN (SELECT rowid FROM inbox_events_fts WHERE inbox_events_fts MATCH ?)
                    OR instr(lower(c.alias), lower(?)) > 0)");
                bindings.extend([expression.into(), text.to_owned().into()]);
            }
            sql.push_str(if after.is_some() { " ORDER BY i.id ASC" } else { " ORDER BY i.id DESC" });
            sql.push_str(" LIMIT ?");
            bindings.push((limit as i64 + 1).into());
            let mut events = read_events(conn, &sql, params_from_iter(bindings))?;
            let has_more = events.len() > limit;
            events.truncate(limit);
            let next_cursor = if after.is_some() { events.last() } else { events.first() }
                .map_or(after.unwrap_or_default(), |event| event.id);
            Ok(EventPage { events, next_cursor, latest_event_id: latest, has_more })
        }).await
    }

    pub async fn context(&self, query: ContextQuery) -> Result<EventContext> {
        check_source(&query.source)?;
        validate_key("conversation_id", &query.conversation_id)?;
        let limit = check_limit(query.limit, 15)?;
        if query.around_id <= 0 {
            return Err(Error::bad_request("around_id must be positive"));
        }
        self.run_read(move |conn, _| {
            let base = format!(
                "SELECT {EVENT_COLUMNS}{EVENT_FROM} WHERE i.source = ? AND i.conversation_id = ?"
            );
            let args = params![query.source, query.conversation_id, query.around_id];
            let anchor = conn
                .prepare_cached(&format!("{base} AND i.id = ?"))?
                .query_row(args, |row| event_row(row, false))
                .optional()?
                .ok_or_else(|| Error::not_found("Anchor event not found in conversation"))?;
            let neighbors = limit - 1;
            let args = params![
                query.source,
                query.conversation_id,
                query.around_id,
                neighbors
            ];
            let mut before = read_events(
                conn,
                &format!("{base} AND i.id < ? ORDER BY i.id DESC LIMIT ?"),
                args,
            )?;
            let mut after = read_events(
                conn,
                &format!("{base} AND i.id > ? ORDER BY i.id ASC LIMIT ?"),
                args,
            )?;
            let preceding = (neighbors / 2)
                .min(before.len())
                .max(neighbors.saturating_sub(after.len()).min(before.len()));
            before.truncate(preceding);
            after.truncate(neighbors - preceding);
            before.reverse();
            before.push(anchor);
            before.extend(after);
            Ok(EventContext {
                around_id: query.around_id,
                events: before,
            })
        })
        .await
    }

    pub async fn conversations(&self, query: ConversationsQuery) -> Result<Vec<Conversation>> {
        let limit = check_limit(query.limit, 50)?;
        if let Some(source) = &query.source {
            check_source(source)?;
        }
        if let Some(policy) = &query.policy {
            check_policy(policy)?;
        }
        self.run_read(move |conn, _| {
            let mut sql = format!("SELECT {CONVERSATION_COLUMNS} FROM conversations WHERE 1");
            let mut bindings = Vec::new();
            filter(&mut sql, &mut bindings, " AND source = ?", query.source);
            filter(&mut sql, &mut bindings, " AND policy = ?", query.policy);
            sql.push_str(" ORDER BY last_event_id DESC, source, conversation_id LIMIT ? OFFSET ?");
            bindings.extend([
                (limit as i64).into(),
                i64::from(query.offset.unwrap_or(0)).into(),
            ]);
            let mut stmt = conn.prepare_cached(&sql)?;
            let rows = stmt.query_map(params_from_iter(bindings), conversation_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
    }

    pub async fn patch_conversation(
        &self,
        source: String,
        cid: String,
        patch: ConversationPatch,
    ) -> Result<Conversation> {
        self.patch_conversation_with_key(source, cid, patch, None).await
    }

    pub async fn patch_conversation_with_key(
        &self,
        source: String,
        cid: String,
        patch: ConversationPatch,
        idem_key: Option<IdempotencyKey>,
    ) -> Result<Conversation> {
        check_source(&source)?;
        validate_key("conversation_id", &cid)?;
        if let Some(policy) = &patch.policy {
            check_policy(policy)?;
        }
        if let Some(Some(alias)) = &patch.alias {
            validate_key("alias", alias)?;
        }
        if patch.alias.is_none() && patch.policy.is_none() {
            return Err(Error::bad_request("Provide alias or policy"));
        }
        let scope = format!("patch_conv:{source}:{cid}");
        let snapshot = patch.clone();
        self.run_idempotent_mutation(scope, idem_key, &snapshot, move |conn| {
            let sql = format!(
                "UPDATE conversations SET
                    alias = CASE WHEN ?1 THEN ?2 ELSE alias END,
                    policy = COALESCE(?3, policy), updated_at_ms = MAX(?4, updated_at_ms)
                WHERE source = ?5 AND conversation_id = ?6 RETURNING {CONVERSATION_COLUMNS}"
            );
            conn.prepare_cached(&sql)?
                .query_row(
                    params![
                        patch.alias.is_some(),
                        patch.alias.flatten(),
                        patch.policy,
                        now_ms(),
                        source,
                        cid
                    ],
                    conversation_row,
                )
                .optional()?
                .ok_or_else(|| Error::not_found("Conversation not found"))
        })
        .await
    }

    pub async fn consumer(&self, consumer: String) -> Result<ConsumerCursor> {
        validate_key("consumer", &consumer)?;
        self.run_read(move |conn, _| Ok(cursor(conn, consumer)?)).await
    }

    pub async fn backlog(&self, consumer_id: String) -> Result<ConsumerBacklog> {
        validate_key("consumer", &consumer_id)?;
        self.run_read(move |conn, _| {
            // Read the cursor, high-water mark and counts from one WAL snapshot.
            let tx = conn.transaction()?;
            let last_event_id: i64 = tx
                .query_row(
                    "SELECT last_event_id FROM consumer_cursors WHERE consumer_id = ?",
                    [&consumer_id],
                    |row| row.get(0),
                )
                .optional()?
                .unwrap_or(0);
            let latest_event_id = latest(&tx)?;
            // IDs can have gaps. Pair each minimum ID with its own timestamp:
            // received_at_ms need not increase with insertion order.
            let by_source = tx
                .prepare_cached(
                    "WITH pending AS (
                         SELECT source, COUNT(*) AS unread_count, MIN(id) AS oldest_id
                         FROM inbox_events WHERE id > ? GROUP BY source
                     )
                     SELECT p.source, p.unread_count, p.oldest_id, i.received_at_ms
                     FROM pending p JOIN inbox_events i ON i.id = p.oldest_id
                     ORDER BY p.source",
                )?
                .query_map([last_event_id], |row| {
                    Ok(SourceBacklog {
                        source: row.get(0)?,
                        unread_count: row.get(1)?,
                        oldest_event_id: row.get(2)?,
                        oldest_received_at_ms: row.get(3)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            tx.commit()?;
            let oldest = by_source.iter().min_by_key(|item| item.oldest_event_id);
            Ok(ConsumerBacklog {
                consumer_id,
                last_event_id,
                latest_event_id,
                unread_count: by_source.iter().map(|item| item.unread_count).sum(),
                oldest_event_id: oldest.map(|item| item.oldest_event_id),
                oldest_received_at_ms: oldest.map(|item| item.oldest_received_at_ms),
                by_source,
            })
        })
        .await
    }

    pub async fn update_cursor(
        &self,
        consumer: String,
        update: CursorUpdate,
        is_ack: bool,
    ) -> Result<ConsumerCursor> {
        self.update_cursor_with_key(consumer, update, is_ack, None).await
    }

    pub async fn update_cursor_with_key(
        &self,
        consumer: String,
        update: CursorUpdate,
        is_ack: bool,
        idem_key: Option<IdempotencyKey>,
    ) -> Result<ConsumerCursor> {
        validate_key("consumer", &consumer)?;
        if update.id < 0 || (is_ack && update.rewind) {
            return Err(Error::bad_request(
                "ACK requires a nonnegative ID and cannot rewind",
            ));
        }
        let op = if is_ack { "ack" } else { "set" };
        let scope = format!("cursor_{op}:{consumer}");
        let snapshot = update.clone();
        self.run_idempotent_mutation(scope, idem_key, &snapshot, move |conn| {
            let mut current = cursor(conn, consumer)?;
            if update.id > latest(conn)? {
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "cursor_ahead",
                    "Cursor exceeds latest_event_id",
                ));
            }
            if update.id < current.last_event_id && !update.rewind {
                if is_ack {
                    return Ok(current);
                }
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "rewind_required",
                    "Set rewind=true to move the cursor back",
                ));
            }
            if let Some(meta) = update.meta {
                current.meta_json = meta;
            } else if update.id == current.last_event_id && current.updated_at_ms != 0 {
                return Ok(current);
            }
            current.last_event_id = update.id;
            current.updated_at_ms = now_ms().max(current.updated_at_ms);
            conn.execute(
                "INSERT INTO consumer_cursors (consumer_id, last_event_id, updated_at_ms, meta_json)
                 VALUES (?1, ?2, ?3, ?4) ON CONFLICT(consumer_id) DO UPDATE SET
                    last_event_id = excluded.last_event_id, updated_at_ms = excluded.updated_at_ms,
                    meta_json = excluded.meta_json",
                params![current.consumer_id, current.last_event_id, current.updated_at_ms,
                    serde_json::to_string(&current.meta_json).map_err(Error::internal)?],
            )?;
            Ok(current)
        })
        .await
    }
}

fn filter(
    sql: &mut String,
    bindings: &mut Vec<SqlValue>,
    clause: &str,
    value: Option<impl Into<SqlValue>>,
) {
    if let Some(value) = value {
        sql.push_str(clause);
        bindings.push(value.into());
    }
}

fn segment<'a>(jieba: &Jieba, text: &'a str, for_index: bool) -> Vec<&'a str> {
    let tokens = if for_index {
        jieba.cut_for_search(text, true)
    } else {
        jieba.cut(text, true)
    };
    tokens
        .into_iter()
        .map(|token| token.word)
        .filter(|word| word.chars().any(char::is_alphanumeric))
        .collect()
}

pub(crate) fn check_limit(limit: Option<u32>, default: u32) -> Result<usize> {
    let value = limit.unwrap_or(default);
    if !(1..=MAX_LIMIT).contains(&value) {
        return Err(Error::bad_request(format!(
            "limit must be between 1 and {MAX_LIMIT}"
        )));
    }
    Ok(value as usize)
}

pub(crate) fn check_source(source: &str) -> Result<()> {
    if SOURCES.contains(&source) {
        Ok(())
    } else {
        Err(Error::bad_request("Unknown source"))
    }
}

pub(crate) fn check_policy(policy: &str) -> Result<()> {
    if POLICIES.contains(&policy) {
        Ok(())
    } else {
        Err(Error::bad_request("Unknown conversation policy"))
    }
}

pub(crate) fn validate_key(name: &str, value: &str) -> Result<()> {
    if value.trim().is_empty() || value.len() > 1024 || value.chars().any(char::is_control) {
        return Err(Error::bad_request(format!(
            "{name} must be nonempty, at most 1024 bytes, and contain no control characters"
        )));
    }
    Ok(())
}

pub(crate) fn latest(conn: &Connection) -> rusqlite::Result<i64> {
    conn.query_row("SELECT COALESCE(MAX(id), 0) FROM inbox_events", [], |row| {
        row.get(0)
    })
}

fn cursor(conn: &Connection, consumer: String) -> rusqlite::Result<ConsumerCursor> {
    conn.prepare_cached("SELECT last_event_id, updated_at_ms, meta_json FROM consumer_cursors WHERE consumer_id = ?")?
        .query_row([&consumer], |row| Ok(ConsumerCursor {
            consumer_id: consumer.clone(), last_event_id: row.get(0)?, updated_at_ms: row.get(1)?,
            meta_json: read_meta(row, 2)?,
        })).optional().map(|cursor| cursor.unwrap_or(ConsumerCursor {
            consumer_id: consumer, last_event_id: 0, updated_at_ms: 0, meta_json: Default::default(),
        }))
}

fn read_meta(row: &Row<'_>, index: usize) -> rusqlite::Result<crate::types::Metadata> {
    serde_json::from_str(row.get_ref(index)?.as_str()?).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Text, Box::new(error))
    })
}

fn read_events(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> rusqlite::Result<Vec<InboxEvent>> {
    let mut stmt = conn.prepare_cached(sql)?;
    stmt.query_map(params, |row| event_row(row, false))?
        .collect()
}

pub(crate) fn event_row(row: &Row<'_>, include_raw: bool) -> rusqlite::Result<InboxEvent> {
    Ok(InboxEvent {
        id: row.get(0)?,
        source: row.get(1)?,
        event: NewEvent {
            external_id: row.get(2)?,
            conversation_id: row.get(3)?,
            chat_type: row.get(4)?,
            conversation_title: row.get(5)?,
            sender_id: row.get(6)?,
            sender_name: row.get(7)?,
            title: row.get(8)?,
            body: row.get(9)?,
            occurred_at_ms: row.get(10)?,
            meta: read_meta(row, 12)?,
        },
        received_at_ms: row.get(11)?,
        conversation_alias: row.get(13)?,
        display_title: row.get(14)?,
        policy: row.get(15)?,
        raw_json: if include_raw {
            Some(row.get(16)?)
        } else {
            None
        },
    })
}

fn conversation_row(row: &Row<'_>) -> rusqlite::Result<Conversation> {
    Ok(Conversation {
        source: row.get(0)?,
        conversation_id: row.get(1)?,
        chat_type: row.get(2)?,
        title: row.get(3)?,
        alias: row.get(4)?,
        policy: row.get(5)?,
        last_event_id: row.get(6)?,
        updated_at_ms: row.get(7)?,
    })
}
