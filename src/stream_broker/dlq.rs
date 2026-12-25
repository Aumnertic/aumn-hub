//! Consumer-Group Lease Ack, Exponential-Backoff Nack & Dead-Letter Queue (`stream_dlq_entries`).
//!
//! Handles terminal acknowledgments (`ack`), transient retry scheduling (`nack` with bounded
//! exponential backoff), poison-pill quarantine into the Dead-Letter Queue (`stream_dlq_entries`)
//! once `attempt >= max_deliveries` or `permanent_reject == true`, plus DLQ inspection, redrive
//! back into active rotation, and purge operations.

use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, now_ms, validate_key},
    types::InboxEvent,
};

use super::consumer_group::{
    advance_group_committed_floor, fetch_single_event_conn, load_or_init_group_conn,
};

/// Base retry delay for first transient `nack` (`2 seconds`), doubling each attempt up to `5 minutes`.
pub const BASE_NACK_BACKOFF_MS: i64 = 2_000;
pub const MAX_NACK_BACKOFF_MS: i64 = 300_000;

/// Request payload for `POST /v1/stream/groups/{group}/ack`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupAckRequest {
    pub member_id: String,
    #[serde(default)]
    pub event_ids: Vec<i64>,
    /// Optional explicit lease tokens to verify exact lease fencing (`fencing_tokens`).
    #[serde(default)]
    pub lease_tokens: Vec<String>,
    /// Mirror `committed_floor_id` onto `consumer_cursors` under `group_id` for unified backlog visibility.
    #[serde(default = "default_true")]
    pub sync_consumer_cursor: bool,
}

fn default_true() -> bool {
    true
}

/// Response returned by `POST /v1/stream/groups/{group}/ack`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupAckResponse {
    pub group_id: String,
    pub member_id: String,
    pub acked_count: usize,
    pub stale_or_missing_ids: Vec<i64>,
    pub committed_floor_id: i64,
}

/// Request payload for `POST /v1/stream/groups/{group}/nack`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupNackRequest {
    pub member_id: String,
    pub event_id: i64,
    pub lease_token: Option<String>,
    #[serde(default = "default_error_code")]
    pub error_code: String,
    #[serde(default)]
    pub error_message: String,
    /// When `true`, skips remaining retry attempts and quarantines immediately into the DLQ.
    #[serde(default)]
    pub permanent_reject: bool,
    /// Optional explicit backoff delay override in milliseconds.
    pub backoff_override_ms: Option<i64>,
    pub now_override_ms: Option<i64>,
}

fn default_error_code() -> String {
    "handler_error".into()
}

/// Outcome disposition of a `nack` operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NackOutcome {
    ScheduledRetry,
    QuarantinedToDlq,
}

/// Response returned by `POST /v1/stream/groups/{group}/nack`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GroupNackResponse {
    pub group_id: String,
    pub event_id: i64,
    pub attempt: u32,
    pub outcome: NackOutcome,
    pub retry_after_ms: Option<i64>,
    pub committed_floor_id: i64,
}

/// Persisted Dead-Letter Queue entry enriched with the underlying [`InboxEvent`].
#[derive(Debug, Serialize, Deserialize)]
pub struct DlqEntryRecord {
    pub group_id: String,
    pub event_id: i64,
    pub last_member_id: String,
    pub attempts: u32,
    pub error_code: String,
    pub error_message: String,
    pub quarantined_at_ms: i64,
    pub redriven_count: u32,
    pub last_redriven_at_ms: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<InboxEvent>,
}

/// Request payload for `POST /v1/stream/groups/{group}/dlq/redrive`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DlqRedriveRequest {
    /// Specific `event_id`s to redrive; if empty, redrives up to `limit` oldest DLQ entries.
    #[serde(default)]
    pub event_ids: Vec<i64>,
    pub limit: Option<u32>,
}

/// Response returned by `POST /v1/stream/groups/{group}/dlq/redrive`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DlqRedriveResponse {
    pub group_id: String,
    pub redriven_event_ids: Vec<i64>,
    pub remaining_dlq_count: usize,
}

/// Computes deterministic exponential retry backoff (`2s, 4s, 8s, 16s ... <= 300s`).
pub fn compute_nack_backoff_ms(attempt: u32) -> i64 {
    let shift = attempt.saturating_sub(1).min(8);
    (BASE_NACK_BACKOFF_MS.saturating_mul(1_i64 << shift)).min(MAX_NACK_BACKOFF_MS)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn quarantine_to_dlq_in_tx(
    tx: &Connection,
    group_id: &str,
    event_id: i64,
    member_id: &str,
    attempts: u32,
    error_code: &str,
    error_message: &str,
    now: i64,
) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE stream_event_leases
         SET state = 'dlq', last_error_code = ?1, last_error_msg = ?2, updated_at_ms = ?3
         WHERE group_id = ?4 AND event_id = ?5",
        params![error_code, error_message, now, group_id, event_id],
    )?;

    tx.execute(
        "INSERT INTO stream_dlq_entries (
            group_id, event_id, last_member_id, attempts, error_code, error_message, quarantined_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(group_id, event_id) DO UPDATE SET
            last_member_id = excluded.last_member_id,
            attempts = excluded.attempts,
            error_code = excluded.error_code,
            error_message = excluded.error_message,
            quarantined_at_ms = excluded.quarantined_at_ms",
        params![
            group_id,
            event_id,
            member_id,
            i64::from(attempts),
            error_code,
            error_message,
            now
        ],
    )?;
    Ok(())
}

impl Db {
    /// Acknowledges one or more leased events for `(group_id, member_id)`, verifying lease
    /// ownership (and optional fencing tokens), advancing `committed_floor_id`, and optionally
    /// mirroring the committed floor onto `consumer_cursors`.
    pub async fn ack_group_leases(
        &self,
        group_id: String,
        req: GroupAckRequest,
    ) -> Result<GroupAckResponse> {
        validate_key("group_id", &group_id)?;
        validate_key("member_id", &req.member_id)?;
        if req.event_ids.is_empty() && req.lease_tokens.is_empty() {
            return Err(Error::bad_request(
                "Provide at least one event_id or lease_token to acknowledge",
            ));
        }

        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let group = load_or_init_group_conn(&tx, &group_id, now)?;

            let mut acked_count = 0usize;
            let mut stale_or_missing = Vec::new();

            if !req.lease_tokens.is_empty() {
                for tok in &req.lease_tokens {
                    let changed = tx.execute(
                        "UPDATE stream_event_leases
                         SET state = 'acked', updated_at_ms = ?1
                         WHERE group_id = ?2 AND member_id = ?3 AND lease_token = ?4
                           AND state IN ('leased', 'acked')",
                        params![now, group_id, req.member_id, tok],
                    )?;
                    if changed > 0 {
                        acked_count += 1;
                    }
                }
            }

            for &eid in &req.event_ids {
                let row: Option<(String, String)> = tx
                    .query_row(
                        "SELECT member_id, state FROM stream_event_leases
                         WHERE group_id = ?1 AND event_id = ?2",
                        params![group_id, eid],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .optional()?;

                match row {
                    Some((_, state)) if state == "acked" => {
                        // Idempotent duplicate ack
                        acked_count += 1;
                    }
                    Some((holder, state)) if holder == req.member_id && state == "leased" => {
                        tx.execute(
                            "UPDATE stream_event_leases
                             SET state = 'acked', updated_at_ms = ?1
                             WHERE group_id = ?2 AND event_id = ?3",
                            params![now, group_id, eid],
                        )?;
                        acked_count += 1;
                    }
                    _ => stale_or_missing.push(eid),
                }
            }

            if acked_count > 0 {
                tx.execute(
                    "INSERT INTO stream_group_members (group_id, member_id, last_heartbeat_ms, acked_total)
                     VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(group_id, member_id) DO UPDATE SET
                        acked_total = stream_group_members.acked_total + ?4,
                        last_heartbeat_ms = MAX(stream_group_members.last_heartbeat_ms, ?3)",
                    params![group_id, req.member_id, now, acked_count as i64],
                )?;
            }

            let floor = advance_group_committed_floor(&tx, &group, now)?;
            if req.sync_consumer_cursor && floor > 0 {
                tx.execute(
                    "INSERT INTO consumer_cursors (consumer_id, last_event_id, updated_at_ms, meta_json)
                     VALUES (?1, ?2, ?3, '{\"managed_by\":\"stream_group\"}')
                     ON CONFLICT(consumer_id) DO UPDATE SET
                        last_event_id = MAX(consumer_cursors.last_event_id, excluded.last_event_id),
                        updated_at_ms = MAX(consumer_cursors.updated_at_ms, excluded.updated_at_ms)",
                    params![group_id, floor, now],
                )?;
            }

            tx.commit()?;
            Ok(GroupAckResponse {
                group_id,
                member_id: req.member_id,
                acked_count,
                stale_or_missing_ids: stale_or_missing,
                committed_floor_id: floor,
            })
        })
        .await
    }

    /// Negatively acknowledges a leased event (`nack`), scheduling exponential-backoff redelivery
    /// OR quarantining into `stream_dlq_entries` when `permanent_reject` or `attempt >= max_deliveries`.
    pub async fn nack_group_lease(
        &self,
        group_id: String,
        req: GroupNackRequest,
    ) -> Result<GroupNackResponse> {
        validate_key("group_id", &group_id)?;
        validate_key("member_id", &req.member_id)?;
        if req.event_id <= 0 {
            return Err(Error::bad_request("event_id must be positive"));
        }

        self.run_write(move |conn, _| {
            let now = req.now_override_ms.unwrap_or_else(now_ms);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let group = load_or_init_group_conn(&tx, &group_id, now)?;

            let lease: Option<(String, String, i64, String)> = tx
                .query_row(
                    "SELECT member_id, lease_token, attempt, state
                     FROM stream_event_leases
                     WHERE group_id = ?1 AND event_id = ?2",
                    params![group_id, req.event_id],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
                )
                .optional()?;

            let Some((holder, current_token, attempt_i64, state)) = lease else {
                return Err(Error::not_found("Active lease not found for event_id"));
            };
            if state != "leased" || holder != req.member_id {
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "lease_stolen_or_closed",
                    "Event lease is no longer owned by this member",
                ));
            }
            if let Some(expected_tok) = &req.lease_token
                && expected_tok != &current_token
            {
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "lease_token_mismatch",
                    "Fencing lease_token does not match active lease",
                ));
            }

            let attempt = attempt_i64.max(1) as u32;
            let err_code = if req.error_code.trim().is_empty() {
                "handler_error"
            } else {
                req.error_code.trim()
            };
            let err_msg = req.error_message.trim();

            tx.execute(
                "UPDATE stream_group_members
                 SET nacked_total = nacked_total + 1, last_heartbeat_ms = MAX(last_heartbeat_ms, ?1)
                 WHERE group_id = ?2 AND member_id = ?3",
                params![now, group_id, req.member_id],
            )?;

            let (outcome, retry_after_ms) =
                if req.permanent_reject || attempt >= group.max_deliveries {
                    quarantine_to_dlq_in_tx(
                        &tx,
                        &group_id,
                        req.event_id,
                        &req.member_id,
                        attempt,
                        err_code,
                        err_msg,
                        now,
                    )?;
                    (NackOutcome::QuarantinedToDlq, None)
                } else {
                    let delay = req
                        .backoff_override_ms
                        .unwrap_or_else(|| compute_nack_backoff_ms(attempt))
                        .clamp(0, MAX_NACK_BACKOFF_MS);
                    let retry_at = now.saturating_add(delay);
                    tx.execute(
                        "UPDATE stream_event_leases
                         SET state = 'retry_wait', retry_after_ms = ?1,
                             last_error_code = ?2, last_error_msg = ?3, updated_at_ms = ?4
                         WHERE group_id = ?5 AND event_id = ?6",
                        params![retry_at, err_code, err_msg, now, group_id, req.event_id],
                    )?;
                    (NackOutcome::ScheduledRetry, Some(retry_at))
                };

            let floor = advance_group_committed_floor(&tx, &group, now)?;
            tx.commit()?;

            Ok(GroupNackResponse {
                group_id,
                event_id: req.event_id,
                attempt,
                outcome,
                retry_after_ms,
                committed_floor_id: floor,
            })
        })
        .await
    }

    pub async fn list_group_dlq(
        &self,
        group_id: String,
        include_events: bool,
        limit: Option<u32>,
    ) -> Result<Vec<DlqEntryRecord>> {
        validate_key("group_id", &group_id)?;
        let cap = check_limit(limit, 50)?;
        self.run_read(move |conn, _| {
            let mut stmt = conn.prepare_cached(
                "SELECT group_id, event_id, last_member_id, attempts, error_code, error_message,
                        quarantined_at_ms, redriven_count, last_redriven_at_ms
                 FROM stream_dlq_entries
                 WHERE group_id = ?1
                 ORDER BY quarantined_at_ms DESC, event_id DESC LIMIT ?2",
            )?;
            let raw_rows = stmt
                .query_map(params![group_id, cap as i64], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?.max(1) as u32,
                        r.get::<_, String>(4)?,
                        r.get::<_, String>(5)?,
                        r.get::<_, i64>(6)?,
                        r.get::<_, i64>(7)?.max(0) as u32,
                        r.get::<_, Option<i64>>(8)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let mut out = Vec::with_capacity(raw_rows.len());
            for (gid, eid, member, attempts, code, msg, q_at, r_cnt, r_at) in raw_rows {
                let ev = if include_events {
                    fetch_single_event_conn(conn, eid)?
                } else {
                    None
                };
                out.push(DlqEntryRecord {
                    group_id: gid,
                    event_id: eid,
                    last_member_id: member,
                    attempts,
                    error_code: code,
                    error_message: msg,
                    quarantined_at_ms: q_at,
                    redriven_count: r_cnt,
                    last_redriven_at_ms: r_at,
                    event: ev,
                });
            }
            Ok(out)
        })
        .await
    }

    /// Redrives quarantined DLQ entries back into `'retry_wait'` (`attempt = 0, retry_after_ms = 0`)
    /// and rewinds `committed_floor_id` below the redriven event IDs so the next `claim` picks them up.
    pub async fn redrive_group_dlq(
        &self,
        group_id: String,
        req: DlqRedriveRequest,
    ) -> Result<DlqRedriveResponse> {
        validate_key("group_id", &group_id)?;
        let cap = check_limit(req.limit, 50)?;

        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let _ = load_or_init_group_conn(&tx, &group_id, now)?;

            let target_ids: Vec<i64> = if !req.event_ids.is_empty() {
                req.event_ids
            } else {
                tx.prepare_cached(
                    "SELECT event_id FROM stream_dlq_entries
                     WHERE group_id = ?1 ORDER BY event_id ASC LIMIT ?2",
                )?
                .query_map(params![group_id, cap as i64], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };

            let mut redriven = Vec::new();
            let mut min_redriven_id: Option<i64> = None;

            for eid in target_ids {
                let removed = tx.execute(
                    "DELETE FROM stream_dlq_entries WHERE group_id = ?1 AND event_id = ?2",
                    params![group_id, eid],
                )?;
                if removed > 0 {
                    tx.execute(
                        "UPDATE stream_event_leases
                         SET state = 'retry_wait', attempt = 0, retry_after_ms = 0, updated_at_ms = ?1
                         WHERE group_id = ?2 AND event_id = ?3",
                        params![now, group_id, eid],
                    )?;
                    redriven.push(eid);
                    min_redriven_id = Some(min_redriven_id.map_or(eid, |cur| cur.min(eid)));
                }
            }

            if let Some(min_eid) = min_redriven_id {
                let new_floor = (min_eid - 1).max(0);
                tx.execute(
                    "UPDATE stream_consumer_groups
                     SET committed_floor_id = MIN(committed_floor_id, ?1), updated_at_ms = ?2
                     WHERE group_id = ?3",
                    params![new_floor, now, group_id],
                )?;
            }

            let remaining: i64 = tx.query_row(
                "SELECT COUNT(*) FROM stream_dlq_entries WHERE group_id = ?1",
                [&group_id],
                |r| r.get(0),
            )?;
            tx.commit()?;

            Ok(DlqRedriveResponse {
                group_id,
                redriven_event_ids: redriven,
                remaining_dlq_count: remaining.max(0) as usize,
            })
        })
        .await
    }

    pub async fn purge_group_dlq(&self, group_id: String) -> Result<usize> {
        validate_key("group_id", &group_id)?;
        self.run_write(move |conn, _| {
            let deleted = conn.execute(
                "DELETE FROM stream_dlq_entries WHERE group_id = ?1",
                [group_id],
            )?;
            Ok(deleted)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        stream_broker::consumer_group::{ClaimBatchRequest, ConsumerGroupSpec},
        types::NewEvent,
    };

    #[tokio::test]
    async fn nack_retries_with_backoff_quarantines_poison_pills_and_redrives_cleanly() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        for n in 1..=2 {
            db.ingest(
                "custom".into(),
                NewEvent {
                    conversation_id: Some(format!("conv-{n}")),
                    body: format!("payload-{n}"),
                    ..Default::default()
                },
                "{}".into(),
            )
            .await
            .unwrap();
        }

        db.upsert_consumer_group(ConsumerGroupSpec {
            group_id: "cal-bridge".into(),
            initial_floor_id: Some(0),
            visibility_timeout_ms: Some(10_000),
            max_deliveries: Some(2),
            max_member_inflight: Some(10),
            filter_source: None,
            filter_exclude_policy: None,
            conversation_affinity: Some(true),
        })
        .await
        .unwrap();

        let claim1 = db
            .claim_group_batch(
                "cal-bridge".into(),
                ClaimBatchRequest {
                    member_id: "w1".into(),
                    client_label: String::new(),
                    max_batch: Some(2),
                    visibility_timeout_ms: None,
                    now_override_ms: Some(1_000),
                },
            )
            .await
            .unwrap();
        assert_eq!(claim1.leases.len(), 2);

        // Nack event 1 on attempt 1 -> ScheduledRetry at `1_000 + 2_000 = 3_000`
        let nack1 = db
            .nack_group_lease(
                "cal-bridge".into(),
                GroupNackRequest {
                    member_id: "w1".into(),
                    event_id: 1,
                    lease_token: Some(claim1.leases[0].lease_token.clone()),
                    error_code: "upstream_503".into(),
                    error_message: "aumn-cal busy".into(),
                    permanent_reject: false,
                    backoff_override_ms: None,
                    now_override_ms: Some(1_000),
                },
            )
            .await
            .unwrap();
        assert_eq!(nack1.outcome, NackOutcome::ScheduledRetry);
        assert_eq!(nack1.retry_after_ms, Some(3_000));

        // Ack event 2 -> floor stays 0 because event 1 is still uncompleted!
        let ack2 = db
            .ack_group_leases(
                "cal-bridge".into(),
                GroupAckRequest {
                    member_id: "w1".into(),
                    event_ids: vec![2],
                    lease_tokens: Vec::new(),
                    sync_consumer_cursor: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(ack2.committed_floor_id, 0);

        // Re-claim event 1 at t=3_500 (`attempt == 2 == max_deliveries`) and Nack again -> DLQ!
        let claim2 = db
            .claim_group_batch(
                "cal-bridge".into(),
                ClaimBatchRequest {
                    member_id: "w1".into(),
                    client_label: String::new(),
                    max_batch: Some(2),
                    visibility_timeout_ms: None,
                    now_override_ms: Some(3_500),
                },
            )
            .await
            .unwrap();
        assert_eq!(claim2.leases.len(), 1);
        assert_eq!(claim2.leases[0].attempt, 2);

        let nack2 = db
            .nack_group_lease(
                "cal-bridge".into(),
                GroupNackRequest {
                    member_id: "w1".into(),
                    event_id: 1,
                    lease_token: None,
                    error_code: "poison_payload".into(),
                    error_message: "malformed calendar date".into(),
                    permanent_reject: false,
                    backoff_override_ms: None,
                    now_override_ms: Some(3_600),
                },
            )
            .await
            .unwrap();
        assert_eq!(nack2.outcome, NackOutcome::QuarantinedToDlq);
        // Once event 1 enters DLQ and event 2 was already acked, committed_floor_id jumps to 2!
        assert_eq!(nack2.committed_floor_id, 2);

        let dlq_items = db.list_group_dlq("cal-bridge".into(), true, None).await.unwrap();
        assert_eq!(dlq_items.len(), 1);
        assert_eq!(dlq_items[0].error_code, "poison_payload");

        // Redrive event 1 -> rewinds floor to 0 and makes event 1 claimable again!
        let redriven = db
            .redrive_group_dlq("cal-bridge".into(), DlqRedriveRequest::default())
            .await
            .unwrap();
        assert_eq!(redriven.redriven_event_ids, vec![1]);
        assert_eq!(redriven.remaining_dlq_count, 0);

        let claim3 = db
            .claim_group_batch(
                "cal-bridge".into(),
                ClaimBatchRequest {
                    member_id: "w1".into(),
                    client_label: String::new(),
                    max_batch: Some(2),
                    visibility_timeout_ms: None,
                    now_override_ms: Some(4_000),
                },
            )
            .await
            .unwrap();
        assert_eq!(claim3.leases.len(), 1);
        assert_eq!(claim3.leases[0].event.id, 1);
        assert_eq!(claim3.leases[0].attempt, 1);
    }
}
