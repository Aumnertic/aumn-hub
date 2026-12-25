//! Durable Competing-Consumer Groups, Conversation-Affinity Ordering & Visibility-Timeout Leases.
//!
//! Enables multiple `aumn-agent`, `aumn-cal`, or webhook worker replicas to consume from a shared
//! `group_id` without duplicate processing, lost events, or out-of-order conversation interleaving:
//! - **Conversation-Affinity Ordering**: While any member holds an active `leased` event for
//!   `(source, conversation_id)`, other members in the same group cannot claim subsequent events
//!   for that conversation until the earlier event is acknowledged or dead-lettered;
//! - **Visibility-Timeout Lease Reclamation**: Crashed workers' expired leases (`expires_at_ms <= now`)
//!   are automatically reclaimed on the next `claim` cycle (incrementing `attempt` and quarantine-routing
//!   poison pills that exceed `max_deliveries` into the Dead-Letter Queue);
//! - **Contiguous Committed Floor Watermark**: Advances `committed_floor_id` monotonically across
//!   contiguous `'acked'` and `'dlq'` sequence prefixes so scans never revisit completed history.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, event_row, latest, now_ms, validate_key},
    types::InboxEvent,
};

use super::backpressure::{DEFAULT_MAX_MEMBER_INFLIGHT, compute_claim_credit};

/// Default lease visibility timeout before an unacknowledged event becomes eligible for takeover (30s).
pub const DEFAULT_VISIBILITY_TIMEOUT_MS: i64 = 30_000;

/// Minimum permitted lease visibility timeout (`1 second`).
pub const MIN_VISIBILITY_TIMEOUT_MS: i64 = 1_000;

/// Maximum permitted lease visibility timeout (`30 minutes`).
pub const MAX_VISIBILITY_TIMEOUT_MS: i64 = 30 * 60 * 1_000;

/// Default maximum delivery attempts before a failing/expired event is quarantined in the DLQ.
pub const DEFAULT_MAX_DELIVERIES: u32 = 5;

pub(crate) const STREAM_BROKER_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS stream_consumer_groups (
    group_id               TEXT PRIMARY KEY,
    committed_floor_id     INTEGER NOT NULL DEFAULT 0 CHECK (committed_floor_id >= 0),
    visibility_timeout_ms  INTEGER NOT NULL DEFAULT 30000,
    max_deliveries         INTEGER NOT NULL DEFAULT 5,
    max_member_inflight    INTEGER NOT NULL DEFAULT 64,
    filter_source          TEXT,
    filter_exclude_policy  TEXT,
    conversation_affinity  INTEGER NOT NULL DEFAULT 1,
    created_at_ms          INTEGER NOT NULL,
    updated_at_ms          INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS stream_group_members (
    group_id           TEXT NOT NULL,
    member_id          TEXT NOT NULL,
    last_heartbeat_ms  INTEGER NOT NULL,
    claimed_total      INTEGER NOT NULL DEFAULT 0,
    acked_total        INTEGER NOT NULL DEFAULT 0,
    nacked_total       INTEGER NOT NULL DEFAULT 0,
    client_label       TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (group_id, member_id)
);

CREATE TABLE IF NOT EXISTS stream_event_leases (
    group_id          TEXT NOT NULL,
    event_id          INTEGER NOT NULL,
    lease_token       TEXT NOT NULL,
    member_id         TEXT NOT NULL,
    conversation_key  TEXT,
    attempt           INTEGER NOT NULL DEFAULT 1,
    state             TEXT NOT NULL CHECK (state IN ('leased', 'acked', 'retry_wait', 'dlq')),
    claimed_at_ms     INTEGER NOT NULL,
    expires_at_ms     INTEGER NOT NULL,
    retry_after_ms    INTEGER NOT NULL DEFAULT 0,
    last_error_code   TEXT,
    last_error_msg    TEXT,
    updated_at_ms     INTEGER NOT NULL,
    PRIMARY KEY (group_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_stream_leases_state
    ON stream_event_leases(group_id, state, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_stream_leases_member
    ON stream_event_leases(group_id, member_id, state);
CREATE INDEX IF NOT EXISTS idx_stream_leases_conv
    ON stream_event_leases(group_id, conversation_key, state)
    WHERE conversation_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS stream_dlq_entries (
    group_id            TEXT NOT NULL,
    event_id            INTEGER NOT NULL,
    last_member_id      TEXT NOT NULL,
    attempts            INTEGER NOT NULL,
    error_code          TEXT NOT NULL,
    error_message       TEXT NOT NULL,
    quarantined_at_ms   INTEGER NOT NULL,
    redriven_count      INTEGER NOT NULL DEFAULT 0,
    last_redriven_at_ms INTEGER,
    PRIMARY KEY (group_id, event_id)
);
CREATE INDEX IF NOT EXISTS idx_stream_dlq_quarantined
    ON stream_dlq_entries(group_id, quarantined_at_ms DESC);

CREATE TABLE IF NOT EXISTS stream_replay_sessions (
    session_id               TEXT PRIMARY KEY,
    target_consumer          TEXT NOT NULL,
    from_event_id            INTEGER NOT NULL,
    to_event_id              INTEGER NOT NULL,
    current_event_id         INTEGER NOT NULL,
    filter_source            TEXT,
    filter_conversation_id   TEXT,
    exclude_policy           TEXT,
    exclude_storm_suppressed INTEGER NOT NULL DEFAULT 0,
    status                   TEXT NOT NULL CHECK (status IN ('active', 'completed', 'aborted')),
    replayed_count           INTEGER NOT NULL DEFAULT 0,
    created_at_ms            INTEGER NOT NULL,
    updated_at_ms            INTEGER NOT NULL
);
";

const RAW_EVENT_COLS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";

/// Configuration payload for creating or updating a durable consumer group (`POST /v1/stream/groups`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsumerGroupSpec {
    pub group_id: String,
    pub initial_floor_id: Option<i64>,
    pub visibility_timeout_ms: Option<i64>,
    pub max_deliveries: Option<u32>,
    pub max_member_inflight: Option<usize>,
    pub filter_source: Option<String>,
    pub filter_exclude_policy: Option<String>,
    pub conversation_affinity: Option<bool>,
}

/// Persisted consumer group state and live lease metrics.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsumerGroupInfo {
    pub group_id: String,
    pub committed_floor_id: i64,
    pub latest_event_id: i64,
    pub visibility_timeout_ms: i64,
    pub max_deliveries: u32,
    pub max_member_inflight: usize,
    pub filter_source: Option<String>,
    pub filter_exclude_policy: Option<String>,
    pub conversation_affinity: bool,
    pub active_leased_count: i64,
    pub retry_waiting_count: i64,
    pub dlq_count: i64,
    pub estimated_lag: i64,
    pub active_members: Vec<GroupMemberStatus>,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Live worker replica status inside a consumer group.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupMemberStatus {
    pub member_id: String,
    pub inflight_leases: i64,
    pub claimed_total: i64,
    pub acked_total: i64,
    pub nacked_total: i64,
    pub last_heartbeat_ms: i64,
    pub client_label: String,
}

/// Request payload for `POST /v1/stream/groups/{group}/claim`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimBatchRequest {
    pub member_id: String,
    #[serde(default)]
    pub client_label: String,
    pub max_batch: Option<u32>,
    pub visibility_timeout_ms: Option<i64>,
    /// Optional explicit simulated clock timestamp (used for deterministic lease-expiry tests).
    pub now_override_ms: Option<i64>,
}

/// Single leased event envelope returned to a claiming consumer-group member.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeasedInboxEvent {
    pub lease_token: String,
    pub group_id: String,
    pub member_id: String,
    pub attempt: u32,
    pub claimed_at_ms: i64,
    pub expires_at_ms: i64,
    pub reclaimed_orphan: bool,
    pub event: InboxEvent,
}

/// Response returned by `POST /v1/stream/groups/{group}/claim`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ClaimBatchResponse {
    pub group_id: String,
    pub member_id: String,
    pub committed_floor_id: i64,
    pub latest_event_id: i64,
    pub expired_reclaimed_to_dlq: usize,
    pub member_inflight_after_claim: usize,
    pub leases: Vec<LeasedInboxEvent>,
}

/// Request payload for `POST /v1/stream/groups/{group}/heartbeat`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseHeartbeatRequest {
    pub member_id: String,
    /// Specific `event_id`s to renew; if empty, renews all currently active leases held by `member_id`.
    #[serde(default)]
    pub event_ids: Vec<i64>,
    pub extend_ms: Option<i64>,
    pub now_override_ms: Option<i64>,
}

/// Response returned by `POST /v1/stream/groups/{group}/heartbeat`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseHeartbeatResponse {
    pub group_id: String,
    pub member_id: String,
    pub renewed_count: usize,
    pub new_expires_at_ms: i64,
}

pub(crate) struct GroupConfigRow {
    pub group_id: String,
    pub committed_floor_id: i64,
    pub visibility_timeout_ms: i64,
    pub max_deliveries: u32,
    pub max_member_inflight: usize,
    pub filter_source: Option<String>,
    pub filter_exclude_policy: Option<String>,
    pub conversation_affinity: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

pub(crate) fn load_or_init_group_conn(
    conn: &Connection,
    group_id: &str,
    now: i64,
) -> Result<GroupConfigRow> {
    validate_key("group_id", group_id)?;
    if let Some(row) = query_group_row_opt(conn, group_id)? {
        return Ok(row);
    }
    conn.execute(
        "INSERT INTO stream_consumer_groups (
            group_id, committed_floor_id, visibility_timeout_ms, max_deliveries,
            max_member_inflight, conversation_affinity, created_at_ms, updated_at_ms
         ) VALUES (?1, 0, ?2, ?3, ?4, 1, ?5, ?5)",
        params![
            group_id,
            DEFAULT_VISIBILITY_TIMEOUT_MS,
            i64::from(DEFAULT_MAX_DELIVERIES),
            DEFAULT_MAX_MEMBER_INFLIGHT as i64,
            now,
        ],
    )?;
    query_group_row_opt(conn, group_id)?
        .ok_or_else(|| Error::internal("Failed to initialize consumer group"))
}

pub(crate) fn query_group_row_opt(
    conn: &Connection,
    group_id: &str,
) -> rusqlite::Result<Option<GroupConfigRow>> {
    conn.prepare_cached(
        "SELECT group_id, committed_floor_id, visibility_timeout_ms, max_deliveries,
                max_member_inflight, filter_source, filter_exclude_policy, conversation_affinity,
                created_at_ms, updated_at_ms
         FROM stream_consumer_groups WHERE group_id = ?1",
    )?
    .query_row([group_id], |r| {
        Ok(GroupConfigRow {
            group_id: r.get(0)?,
            committed_floor_id: r.get(1)?,
            visibility_timeout_ms: r.get(2)?,
            max_deliveries: r.get::<_, i64>(3)?.max(1) as u32,
            max_member_inflight: r.get::<_, i64>(4)?.max(1) as usize,
            filter_source: r.get(5)?,
            filter_exclude_policy: r.get(6)?,
            conversation_affinity: r.get::<_, i64>(7)? != 0,
            created_at_ms: r.get(8)?,
            updated_at_ms: r.get(9)?,
        })
    })
    .optional()
}

/// Advances `committed_floor_id` across any contiguous prefix of events `> committed_floor_id`
/// whose lease state is terminal (`'acked'` or `'dlq'`) or filtered out of the group's subscription.
pub(crate) fn advance_group_committed_floor(
    tx: &Connection,
    group: &GroupConfigRow,
    now: i64,
) -> rusqlite::Result<i64> {
    let mut floor = group.committed_floor_id;

    let mut stmt = tx.prepare_cached(
        "SELECT i.id, i.source, COALESCE(c.policy, 'normal'), l.state
         FROM inbox_events i
         LEFT JOIN conversations c ON c.source = i.source AND c.conversation_id = i.conversation_id
         LEFT JOIN stream_event_leases l ON l.group_id = ?1 AND l.event_id = i.id
         WHERE i.id > ?2
         ORDER BY i.id ASC LIMIT 256",
    )?;

    let rows = stmt
        .query_map(params![group.group_id, floor], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, Option<String>>(3)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    for (eid, src, pol, lease_state) in rows {
        let filtered_out = group.filter_source.as_deref().is_some_and(|fs| fs != src)
            || group.filter_exclude_policy.as_deref().is_some_and(|ep| ep == pol);

        let terminal = filtered_out
            || matches!(lease_state.as_deref(), Some("acked" | "dlq"));

        if terminal {
            floor = eid;
        } else {
            break;
        }
    }

    if floor > group.committed_floor_id {
        tx.execute(
            "UPDATE stream_consumer_groups
             SET committed_floor_id = ?1, updated_at_ms = MAX(updated_at_ms, ?2)
             WHERE group_id = ?3",
            params![floor, now, group.group_id],
        )?;
    }

    Ok(floor)
}

fn mint_lease_token(group_id: &str, member_id: &str, event_id: i64, attempt: u32, now: i64) -> String {
    let mut sha = Sha256::new();
    sha.update(group_id.as_bytes());
    sha.update([0]);
    sha.update(member_id.as_bytes());
    sha.update(event_id.to_le_bytes());
    sha.update(attempt.to_le_bytes());
    sha.update(now.to_le_bytes());
    format!("lse_{}", &hex::encode(sha.finalize())[..24])
}

fn make_conversation_key(ev: &InboxEvent) -> Option<String> {
    ev.event
        .conversation_id
        .as_deref()
        .filter(|c| !c.is_empty())
        .map(|cid| format!("{}:{cid}", ev.source))
}

impl Db {
    /// Creates or updates a durable competing-consumer group configuration.
    pub async fn upsert_consumer_group(&self, spec: ConsumerGroupSpec) -> Result<ConsumerGroupInfo> {
        validate_key("group_id", &spec.group_id)?;
        let vis = spec
            .visibility_timeout_ms
            .unwrap_or(DEFAULT_VISIBILITY_TIMEOUT_MS)
            .clamp(MIN_VISIBILITY_TIMEOUT_MS, MAX_VISIBILITY_TIMEOUT_MS);
        let max_deliv = spec.max_deliveries.unwrap_or(DEFAULT_MAX_DELIVERIES).clamp(1, 50);
        let max_inflight = spec
            .max_member_inflight
            .unwrap_or(DEFAULT_MAX_MEMBER_INFLIGHT)
            .clamp(1, 500);
        let affinity = spec.conversation_affinity.unwrap_or(true);
        if let Some(src) = &spec.filter_source {
            crate::inbox::check_source(src)?;
        }
        if let Some(pol) = &spec.filter_exclude_policy {
            crate::inbox::check_policy(pol)?;
        }
        let floor = spec.initial_floor_id.unwrap_or(0).max(0);

        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let high = latest(&tx)?;
            if floor > high {
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "cursor_ahead",
                    "initial_floor_id exceeds latest_event_id",
                ));
            }
            tx.execute(
                "INSERT INTO stream_consumer_groups (
                    group_id, committed_floor_id, visibility_timeout_ms, max_deliveries,
                    max_member_inflight, filter_source, filter_exclude_policy,
                    conversation_affinity, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?9)
                 ON CONFLICT(group_id) DO UPDATE SET
                    visibility_timeout_ms = excluded.visibility_timeout_ms,
                    max_deliveries = excluded.max_deliveries,
                    max_member_inflight = excluded.max_member_inflight,
                    filter_source = COALESCE(excluded.filter_source, stream_consumer_groups.filter_source),
                    filter_exclude_policy = COALESCE(excluded.filter_exclude_policy, stream_consumer_groups.filter_exclude_policy),
                    conversation_affinity = excluded.conversation_affinity,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    spec.group_id,
                    floor,
                    vis,
                    i64::from(max_deliv),
                    max_inflight as i64,
                    spec.filter_source,
                    spec.filter_exclude_policy,
                    i64::from(affinity),
                    now,
                ],
            )?;
            let info = build_group_info_conn(&tx, &spec.group_id, now)?;
            tx.commit()?;
            Ok(info)
        })
        .await
    }

    pub async fn list_consumer_groups(&self) -> Result<Vec<ConsumerGroupInfo>> {
        self.run_read(|conn, _| {
            let now = now_ms();
            let ids: Vec<String> = conn
                .prepare_cached("SELECT group_id FROM stream_consumer_groups ORDER BY group_id ASC")?
                .query_map([], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut out = Vec::with_capacity(ids.len());
            for gid in ids {
                out.push(build_group_info_conn(conn, &gid, now)?);
            }
            Ok(out)
        })
        .await
    }

    pub async fn get_consumer_group(&self, group_id: String) -> Result<ConsumerGroupInfo> {
        validate_key("group_id", &group_id)?;
        self.run_read(move |conn, _| build_group_info_conn(conn, &group_id, now_ms()))
            .await
    }

    /// Claims up to `max_batch` events for `member_id` in `group_id`, automatically reclaiming
    /// expired visibility-timeout leases from stalled members, routing max-attempt orphans to DLQ,
    /// and enforcing conversation-affinity ordering across competing workers.
    pub async fn claim_group_batch(
        &self,
        group_id: String,
        req: ClaimBatchRequest,
    ) -> Result<ClaimBatchResponse> {
        validate_key("group_id", &group_id)?;
        validate_key("member_id", &req.member_id)?;
        let requested_batch = check_limit(req.max_batch, 16)?;

        self.run_write(move |conn, _| {
            let now = req.now_override_ms.unwrap_or_else(now_ms);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut group = load_or_init_group_conn(&tx, &group_id, now)?;
            let vis_ms = req
                .visibility_timeout_ms
                .unwrap_or(group.visibility_timeout_ms)
                .clamp(MIN_VISIBILITY_TIMEOUT_MS, MAX_VISIBILITY_TIMEOUT_MS);

            // Step 1: Register / heartbeat member presence
            tx.execute(
                "INSERT INTO stream_group_members (group_id, member_id, last_heartbeat_ms, client_label)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(group_id, member_id) DO UPDATE SET
                    last_heartbeat_ms = MAX(stream_group_members.last_heartbeat_ms, excluded.last_heartbeat_ms),
                    client_label = CASE WHEN excluded.client_label != '' THEN excluded.client_label ELSE stream_group_members.client_label END",
                params![group_id, req.member_id, now, req.client_label],
            )?;

            // Step 2: Inspect expired `'leased'` items (`expires_at_ms <= now`). Any expired item
            // that has already reached `group.max_deliveries` is quarantined into `stream_dlq_entries`
            // immediately so poison pills that crash workers never loop infinitely!
            let expired_exhausted: Vec<(i64, String, i64)> = tx
                .prepare_cached(
                    "SELECT event_id, member_id, attempt
                     FROM stream_event_leases
                     WHERE group_id = ?1 AND state = 'leased' AND expires_at_ms <= ?2 AND attempt >= ?3
                     ORDER BY event_id ASC",
                )?
                .query_map(
                    params![group_id, now, i64::from(group.max_deliveries)],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let expired_reclaimed_to_dlq = expired_exhausted.len();
            for (eid, prev_member, attempts) in expired_exhausted {
                super::dlq::quarantine_to_dlq_in_tx(
                    &tx,
                    &group_id,
                    eid,
                    &prev_member,
                    attempts as u32,
                    "visibility_timeout_exhausted",
                    "Lease expired repeatedly and reached max_deliveries",
                    now,
                )?;
            }

            if expired_reclaimed_to_dlq > 0 {
                group.committed_floor_id = advance_group_committed_floor(&tx, &group, now)?;
            }

            // Step 3: Check member inflight credit budget
            let current_member_inflight: usize = tx.query_row(
                "SELECT COUNT(*) FROM stream_event_leases
                 WHERE group_id = ?1 AND member_id = ?2 AND state = 'leased' AND expires_at_ms > ?3",
                params![group_id, req.member_id, now],
                |r| Ok(r.get::<_, i64>(0)?.max(0) as usize),
            )?;

            let credit = compute_claim_credit(
                requested_batch,
                current_member_inflight,
                group.max_member_inflight,
            );
            let latest_id = latest(&tx)?;

            if credit == 0 {
                tx.commit()?;
                return Ok(ClaimBatchResponse {
                    group_id,
                    member_id: req.member_id,
                    committed_floor_id: group.committed_floor_id,
                    latest_event_id: latest_id,
                    expired_reclaimed_to_dlq,
                    member_inflight_after_claim: current_member_inflight,
                    leases: Vec::new(),
                });
            }

            // Step 4: Load active conversation locks held by OTHER members (when affinity is enabled)
            let mut locked_convs_by_others: BTreeSet<String> = BTreeSet::new();
            if group.conversation_affinity {
                let mut lock_stmt = tx.prepare_cached(
                    "SELECT DISTINCT conversation_key
                     FROM stream_event_leases
                     WHERE group_id = ?1
                       AND state = 'leased'
                       AND expires_at_ms > ?2
                       AND member_id != ?3
                       AND conversation_key IS NOT NULL",
                )?;
                let keys = lock_stmt
                    .query_map(params![group_id, now, req.member_id], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                locked_convs_by_others.extend(keys);
            }

            let mut leases = Vec::with_capacity(credit);
            let expires_at = now.saturating_add(vis_ms);

            // Step 5A: Reclaim eligible expired `'leased'` OR due `'retry_wait'` rows first
            // (preserving oldest sequence priority)
            let reclaimable: Vec<(i64, i64, String)> = tx
                .prepare_cached(
                    "SELECT event_id, attempt, state
                     FROM stream_event_leases
                     WHERE group_id = ?1
                       AND (
                           (state = 'leased' AND expires_at_ms <= ?2 AND attempt < ?3)
                           OR (state = 'retry_wait' AND retry_after_ms <= ?2)
                       )
                     ORDER BY event_id ASC LIMIT ?4",
                )?
                .query_map(
                    params![
                        group_id,
                        now,
                        i64::from(group.max_deliveries),
                        (credit * 3) as i64
                    ],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            for (eid, prev_attempt, prev_state) in reclaimable {
                if leases.len() >= credit {
                    break;
                }
                let Some(ev) = fetch_single_event_conn(&tx, eid)? else {
                    continue;
                };
                let conv_key = make_conversation_key(&ev);
                if group.conversation_affinity
                    && let Some(ck) = &conv_key
                    && locked_convs_by_others.contains(ck)
                {
                    continue;
                }
                let next_attempt = (prev_attempt.max(0) as u32).saturating_add(1);
                let token = mint_lease_token(&group_id, &req.member_id, eid, next_attempt, now);
                tx.execute(
                    "UPDATE stream_event_leases
                     SET lease_token = ?1, member_id = ?2, conversation_key = ?3, attempt = ?4,
                         state = 'leased', claimed_at_ms = ?5, expires_at_ms = ?6, updated_at_ms = ?5
                     WHERE group_id = ?7 AND event_id = ?8",
                    params![
                        token,
                        req.member_id,
                        conv_key,
                        i64::from(next_attempt),
                        now,
                        expires_at,
                        group_id,
                        eid,
                    ],
                )?;
                leases.push(LeasedInboxEvent {
                    lease_token: token,
                    group_id: group_id.clone(),
                    member_id: req.member_id.clone(),
                    attempt: next_attempt,
                    claimed_at_ms: now,
                    expires_at_ms: expires_at,
                    reclaimed_orphan: prev_state == "leased",
                    event: ev,
                });
            }

            // Step 5B: Claim brand-new unclaimed events `> group.committed_floor_id`
            if leases.len() < credit {
                let remaining = credit - leases.len();
                let mut sql = format!(
                    "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM}
                     WHERE i.id > ?1
                       AND NOT EXISTS (
                           SELECT 1 FROM stream_event_leases l
                           WHERE l.group_id = ?2 AND l.event_id = i.id
                       )"
                );
                if let Some(src) = &group.filter_source {
                    sql.push_str(&format!(" AND i.source = '{}'", src.replace('\'', "''")));
                }
                if let Some(excl) = &group.filter_exclude_policy {
                    sql.push_str(&format!(
                        " AND COALESCE(c.policy, 'normal') != '{}'",
                        excl.replace('\'', "''")
                    ));
                }
                sql.push_str(" ORDER BY i.id ASC LIMIT ?3");

                let candidates: Vec<InboxEvent> = tx
                    .prepare(&sql)?
                    .query_map(
                        params![group.committed_floor_id, group_id, (remaining * 4) as i64],
                        |r| event_row(r, false),
                    )?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                for ev in candidates {
                    if leases.len() >= credit {
                        break;
                    }
                    let conv_key = make_conversation_key(&ev);
                    if group.conversation_affinity
                        && let Some(ck) = &conv_key
                        && locked_convs_by_others.contains(ck)
                    {
                        // Also prevent claiming LATER events in this same conversation during this scan
                        continue;
                    }
                    let token = mint_lease_token(&group_id, &req.member_id, ev.id, 1, now);
                    tx.prepare_cached(
                        "INSERT INTO stream_event_leases (
                            group_id, event_id, lease_token, member_id, conversation_key,
                            attempt, state, claimed_at_ms, expires_at_ms, updated_at_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, 1, 'leased', ?6, ?7, ?6)",
                    )?
                    .execute(params![
                        group_id,
                        ev.id,
                        token,
                        req.member_id,
                        conv_key,
                        now,
                        expires_at,
                    ])?;

                    leases.push(LeasedInboxEvent {
                        lease_token: token,
                        group_id: group_id.clone(),
                        member_id: req.member_id.clone(),
                        attempt: 1,
                        claimed_at_ms: now,
                        expires_at_ms: expires_at,
                        reclaimed_orphan: false,
                        event: ev,
                    });
                }
            }

            if !leases.is_empty() {
                tx.execute(
                    "UPDATE stream_group_members
                     SET claimed_total = claimed_total + ?1, last_heartbeat_ms = MAX(last_heartbeat_ms, ?2)
                     WHERE group_id = ?3 AND member_id = ?4",
                    params![leases.len() as i64, now, group_id, req.member_id],
                )?;
            }

            let final_floor = advance_group_committed_floor(&tx, &group, now)?;
            let member_inflight_after = current_member_inflight + leases.len();
            tx.commit()?;

            Ok(ClaimBatchResponse {
                group_id,
                member_id: req.member_id,
                committed_floor_id: final_floor,
                latest_event_id: latest_id,
                expired_reclaimed_to_dlq,
                member_inflight_after_claim: member_inflight_after,
                leases,
            })
        })
        .await
    }

    /// Renews active visibility-timeout leases held by `member_id` in `group_id`.
    pub async fn heartbeat_group_leases(
        &self,
        group_id: String,
        req: LeaseHeartbeatRequest,
    ) -> Result<LeaseHeartbeatResponse> {
        validate_key("group_id", &group_id)?;
        validate_key("member_id", &req.member_id)?;

        self.run_write(move |conn, _| {
            let now = req.now_override_ms.unwrap_or_else(now_ms);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let group = load_or_init_group_conn(&tx, &group_id, now)?;
            let ext = req
                .extend_ms
                .unwrap_or(group.visibility_timeout_ms)
                .clamp(MIN_VISIBILITY_TIMEOUT_MS, MAX_VISIBILITY_TIMEOUT_MS);
            let new_expires = now.saturating_add(ext);

            let renewed = if req.event_ids.is_empty() {
                tx.execute(
                    "UPDATE stream_event_leases
                     SET expires_at_ms = MAX(expires_at_ms, ?1), updated_at_ms = ?2
                     WHERE group_id = ?3 AND member_id = ?4 AND state = 'leased' AND expires_at_ms > ?2",
                    params![new_expires, now, group_id, req.member_id],
                )?
            } else {
                let mut count = 0usize;
                for eid in &req.event_ids {
                    count += tx.execute(
                        "UPDATE stream_event_leases
                         SET expires_at_ms = MAX(expires_at_ms, ?1), updated_at_ms = ?2
                         WHERE group_id = ?3 AND member_id = ?4 AND event_id = ?5
                           AND state = 'leased' AND expires_at_ms > ?2",
                        params![new_expires, now, group_id, req.member_id, eid],
                    )?;
                }
                count
            };

            tx.execute(
                "INSERT INTO stream_group_members (group_id, member_id, last_heartbeat_ms)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(group_id, member_id) DO UPDATE SET
                    last_heartbeat_ms = MAX(stream_group_members.last_heartbeat_ms, excluded.last_heartbeat_ms)",
                params![group_id, req.member_id, now],
            )?;
            tx.commit()?;

            Ok(LeaseHeartbeatResponse {
                group_id,
                member_id: req.member_id,
                renewed_count: renewed,
                new_expires_at_ms: new_expires,
            })
        })
        .await
    }
}

pub(crate) fn fetch_single_event_conn(
    conn: &Connection,
    event_id: i64,
) -> rusqlite::Result<Option<InboxEvent>> {
    conn.prepare_cached(&format!("SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM} WHERE i.id = ?1"))?
        .query_row([event_id], |r| event_row(r, false))
        .optional()
}

pub(crate) fn build_group_info_conn(
    conn: &Connection,
    group_id: &str,
    now: i64,
) -> Result<ConsumerGroupInfo> {
    let row = query_group_row_opt(conn, group_id)?
        .ok_or_else(|| Error::not_found("Consumer group not found"))?;
    let latest_id = latest(conn)?;

    let (active_leased, retry_waiting, dlq_count): (i64, i64, i64) = conn.query_row(
        "SELECT
            COALESCE(SUM(CASE WHEN state = 'leased' AND expires_at_ms > ?2 THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN state = 'retry_wait' OR (state = 'leased' AND expires_at_ms <= ?2) THEN 1 ELSE 0 END), 0),
            COALESCE(SUM(CASE WHEN state = 'dlq' THEN 1 ELSE 0 END), 0)
         FROM stream_event_leases WHERE group_id = ?1",
        params![group_id, now],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;

    let unread_above_floor: i64 = conn.query_row(
        "SELECT COUNT(*) FROM inbox_events i
         WHERE i.id > ?1
           AND NOT EXISTS (
               SELECT 1 FROM stream_event_leases l
               WHERE l.group_id = ?2 AND l.event_id = i.id AND l.state IN ('acked', 'dlq')
           )",
        params![row.committed_floor_id, group_id],
        |r| r.get(0),
    )?;

    let active_members = conn
        .prepare_cached(
            "SELECT m.member_id,
                    (SELECT COUNT(*) FROM stream_event_leases l
                     WHERE l.group_id = m.group_id AND l.member_id = m.member_id
                       AND l.state = 'leased' AND l.expires_at_ms > ?2),
                    m.claimed_total, m.acked_total, m.nacked_total, m.last_heartbeat_ms, m.client_label
             FROM stream_group_members m
             WHERE m.group_id = ?1
             ORDER BY m.member_id ASC",
        )?
        .query_map(params![group_id, now], |r| {
            Ok(GroupMemberStatus {
                member_id: r.get(0)?,
                inflight_leases: r.get(1)?,
                claimed_total: r.get(2)?,
                acked_total: r.get(3)?,
                nacked_total: r.get(4)?,
                last_heartbeat_ms: r.get(5)?,
                client_label: r.get(6)?,
            })
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    Ok(ConsumerGroupInfo {
        group_id: row.group_id,
        committed_floor_id: row.committed_floor_id,
        latest_event_id: latest_id,
        visibility_timeout_ms: row.visibility_timeout_ms,
        max_deliveries: row.max_deliveries,
        max_member_inflight: row.max_member_inflight,
        filter_source: row.filter_source,
        filter_exclude_policy: row.filter_exclude_policy,
        conversation_affinity: row.conversation_affinity,
        active_leased_count: active_leased,
        retry_waiting_count: retry_waiting,
        dlq_count,
        estimated_lag: unread_above_floor,
        active_members,
        created_at_ms: row.created_at_ms,
        updated_at_ms: row.updated_at_ms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NewEvent;

    #[tokio::test]
    async fn enforces_conversation_affinity_across_competing_workers_and_reclaims_expired_leases() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        // Insert 2 events in room-A and 1 event in room-B
        for (cid, body) in [("room-A", "msg-1"), ("room-A", "msg-2"), ("room-B", "msg-3")] {
            db.ingest(
                "slack".into(),
                NewEvent {
                    conversation_id: Some(cid.into()),
                    body: body.into(),
                    ..Default::default()
                },
                "{}".into(),
            )
            .await
            .unwrap();
        }

        db.upsert_consumer_group(ConsumerGroupSpec {
            group_id: "patrol-workers".into(),
            initial_floor_id: Some(0),
            visibility_timeout_ms: Some(5_000),
            max_deliveries: Some(2),
            max_member_inflight: Some(10),
            filter_source: None,
            filter_exclude_policy: None,
            conversation_affinity: Some(true),
        })
        .await
        .unwrap();

        // Worker-1 claims 1 event at t=1_000 -> gets event 1 (room-A)
        let c1 = db
            .claim_group_batch(
                "patrol-workers".into(),
                ClaimBatchRequest {
                    member_id: "worker-1".into(),
                    client_label: "node-a".into(),
                    max_batch: Some(1),
                    visibility_timeout_ms: Some(5_000),
                    now_override_ms: Some(1_000),
                },
            )
            .await
            .unwrap();
        assert_eq!(c1.leases.len(), 1);
        assert_eq!(c1.leases[0].event.id, 1);

        // Worker-2 claims up to 5 events at t=1_500 -> MUST skip event 2 (room-A locked by worker-1!)
        // and receive ONLY event 3 (room-B)!
        let c2 = db
            .claim_group_batch(
                "patrol-workers".into(),
                ClaimBatchRequest {
                    member_id: "worker-2".into(),
                    client_label: "node-b".into(),
                    max_batch: Some(5),
                    visibility_timeout_ms: Some(5_000),
                    now_override_ms: Some(1_500),
                },
            )
            .await
            .unwrap();
        assert_eq!(c2.leases.len(), 1);
        assert_eq!(c2.leases[0].event.id, 3);
        db.ack_group_leases(
            "patrol-workers".into(),
            crate::stream_broker::dlq::GroupAckRequest {
                member_id: "worker-2".into(),
                event_ids: vec![3],
                lease_tokens: Vec::new(),
                sync_consumer_cursor: true,
            },
        )
        .await
        .unwrap();

        // Now simulate Worker-1 stalling past its visibility timeout (`1_000 + 5_000 = 6_000`).
        // At t=7_000, Worker-2 reclaims orphaned event 1 (`attempt = 2`) AND event 2 (`room-A`)!
        let c3 = db
            .claim_group_batch(
                "patrol-workers".into(),
                ClaimBatchRequest {
                    member_id: "worker-2".into(),
                    client_label: "node-b".into(),
                    max_batch: Some(5),
                    visibility_timeout_ms: Some(5_000),
                    now_override_ms: Some(7_000),
                },
            )
            .await
            .unwrap();
        let reclaimed_ids: Vec<i64> = c3.leases.iter().map(|l| l.event.id).collect();
        assert_eq!(reclaimed_ids, vec![1, 2]);
        assert!(c3.leases[0].reclaimed_orphan);
        assert_eq!(c3.leases[0].attempt, 2);
    }
}
