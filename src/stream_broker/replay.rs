//! Deterministic Point-in-Time & Cursor-Range Replay Engine (`stream_replay_sessions`).
//!
//! Interlocks with `aumn-agent`'s `replay_range` workflows by creating isolated, durable shadow
//! replay sessions over historical event ranges `(from_event_id..=to_event_id)` or timestamp
//! windows `[from_timestamp_ms..=to_timestamp_ms]` WITHOUT mutating live production
//! `consumer_cursors` until an explicit `commit_to_live_cursor` action is requested.

use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, check_policy, check_source, event_row, latest, now_ms, validate_key},
    types::InboxEvent,
};

const RAW_EVENT_COLS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";

/// Lifecycle status of a shadow replay session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplaySessionStatus {
    Active,
    Completed,
    Aborted,
}

impl ReplaySessionStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Completed => "completed",
            Self::Aborted => "aborted",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw {
            "completed" => Self::Completed,
            "aborted" => Self::Aborted,
            _ => Self::Active,
        }
    }
}

/// Request payload for creating or previewing a historical replay session (`POST /v1/stream/replay`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CreateReplayRequest {
    pub target_consumer: String,
    /// Inclusive starting event ID (`>= 1`). If omitted, resolved from `from_timestamp_ms` or live cursor + 1.
    pub from_event_id: Option<i64>,
    /// Inclusive ending event ID. If omitted, resolved from `to_timestamp_ms` or `latest_event_id`.
    pub to_event_id: Option<i64>,
    /// Optional inclusive lower timestamp bound (`COALESCE(occurred_at_ms, received_at_ms) >= from_timestamp_ms`).
    pub from_timestamp_ms: Option<i64>,
    /// Optional inclusive upper timestamp bound (`COALESCE(occurred_at_ms, received_at_ms) <= to_timestamp_ms`).
    pub to_timestamp_ms: Option<i64>,
    pub filter_source: Option<String>,
    pub filter_conversation_id: Option<String>,
    pub exclude_policy: Option<String>,
    #[serde(default)]
    pub exclude_storm_suppressed: bool,
    /// When `true`, computes exact matching event counts and resolved ID bounds without persisting a session.
    #[serde(default)]
    pub dry_run: bool,
}

/// Persisted state of a shadow replay session.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplaySessionInfo {
    pub session_id: String,
    pub target_consumer: String,
    pub from_event_id: i64,
    pub to_event_id: i64,
    /// Last event ID delivered in this shadow session (`from_event_id - 1` prior to first step).
    pub current_event_id: i64,
    pub filter_source: Option<String>,
    pub filter_conversation_id: Option<String>,
    pub exclude_policy: Option<String>,
    pub exclude_storm_suppressed: bool,
    pub status: ReplaySessionStatus,
    pub replayed_count: i64,
    pub estimated_matching_total: i64,
    pub dry_run: bool,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Request payload for `POST /v1/stream/replay/{session_id}/next`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ReplayStepRequest {
    pub batch_size: Option<u32>,
    /// Automatically advance `current_event_id` checkpoint to the end of the returned batch (default `true`).
    pub advance_checkpoint: Option<bool>,
    /// When the replay reaches `to_event_id`, commit `to_event_id` onto the live `consumer_cursors` row.
    #[serde(default)]
    pub commit_live_cursor_on_complete: bool,
}

/// Batch envelope returned when stepping a shadow replay session forward.
#[derive(Debug, Serialize, Deserialize)]
pub struct ReplayStepResponse {
    pub session: ReplaySessionInfo,
    pub events: Vec<InboxEvent>,
    pub has_more: bool,
    pub live_cursor_committed: bool,
}

fn mint_replay_session_id(consumer: &str, from_id: i64, to_id: i64, now: i64) -> String {
    let mut sha = Sha256::new();
    sha.update(consumer.as_bytes());
    sha.update(from_id.to_le_bytes());
    sha.update(to_id.to_le_bytes());
    sha.update(now.to_le_bytes());
    format!("rpl_{}", &hex::encode(sha.finalize())[..20])
}

/// Resolves timestamp bounds or defaults into concrete `[from_event_id, to_event_id]` bounds.
fn resolve_replay_bounds_conn(
    conn: &Connection,
    req: &CreateReplayRequest,
) -> Result<(i64, i64)> {
    let high = latest(conn)?;
    if high == 0 {
        return Ok((1, 0));
    }

    let from_id = if let Some(explicit_from) = req.from_event_id {
        if explicit_from <= 0 {
            return Err(Error::bad_request("from_event_id must be >= 1"));
        }
        explicit_from
    } else if let Some(ts_from) = req.from_timestamp_ms {
        conn.query_row(
            "SELECT COALESCE(MIN(id), ?2) FROM inbox_events
             WHERE COALESCE(occurred_at_ms, received_at_ms) >= ?1",
            params![ts_from, high + 1],
            |r| r.get(0),
        )?
    } else {
        let live_cur: i64 = conn
            .query_row(
                "SELECT last_event_id FROM consumer_cursors WHERE consumer_id = ?1",
                [&req.target_consumer],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0);
        (live_cur + 1).max(1)
    };

    let to_id = if let Some(explicit_to) = req.to_event_id {
        if explicit_to < 0 {
            return Err(Error::bad_request("to_event_id must be nonnegative"));
        }
        explicit_to.min(high)
    } else if let Some(ts_to) = req.to_timestamp_ms {
        conn.query_row(
            "SELECT COALESCE(MAX(id), 0) FROM inbox_events
             WHERE COALESCE(occurred_at_ms, received_at_ms) <= ?1",
            [ts_to],
            |r| r.get(0),
        )?
    } else {
        high
    };

    if req.from_event_id.is_some() && req.to_event_id.is_some() && from_id > to_id && to_id > 0 {
        return Err(Error::bad_request("from_event_id cannot exceed to_event_id"));
    }

    Ok((from_id, to_id))
}

#[allow(clippy::too_many_arguments)]
fn count_matching_in_range_conn(
    conn: &Connection,
    from_id: i64,
    to_id: i64,
    filter_source: Option<&str>,
    filter_cid: Option<&str>,
    exclude_policy: Option<&str>,
    exclude_storm_suppressed: bool,
) -> rusqlite::Result<i64> {
    if from_id > to_id || to_id <= 0 {
        return Ok(0);
    }
    let mut sql = String::from(
        "SELECT COUNT(*) FROM inbox_events i
         LEFT JOIN conversations c ON c.source = i.source AND c.conversation_id = i.conversation_id
         WHERE i.id >= ? AND i.id <= ?",
    );
    let mut binds: Vec<rusqlite::types::Value> = vec![from_id.into(), to_id.into()];
    if let Some(src) = filter_source {
        sql.push_str(" AND i.source = ?");
        binds.push(src.to_owned().into());
    }
    if let Some(cid) = filter_cid {
        sql.push_str(" AND i.conversation_id = ?");
        binds.push(cid.to_owned().into());
    }
    if let Some(pol) = exclude_policy {
        sql.push_str(" AND COALESCE(c.policy, 'normal') != ?");
        binds.push(pol.to_owned().into());
    }
    if exclude_storm_suppressed {
        sql.push_str(
            " AND NOT EXISTS (
                SELECT 1 FROM triage_verdicts tv
                WHERE tv.event_id = i.id AND tv.storm_suppressed != 0
              )",
        );
    }
    conn.query_row(&sql, params_from_iter(binds), |r| r.get(0))
}

impl Db {
    /// Creates a new isolated shadow replay session (or executes a dry-run preview).
    pub async fn create_replay_session(
        &self,
        req: CreateReplayRequest,
    ) -> Result<ReplaySessionInfo> {
        validate_key("target_consumer", &req.target_consumer)?;
        if let Some(src) = &req.filter_source {
            check_source(src)?;
        }
        if let Some(cid) = &req.filter_conversation_id {
            validate_key("filter_conversation_id", cid)?;
        }
        if let Some(pol) = &req.exclude_policy {
            check_policy(pol)?;
        }

        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (from_id, to_id) = resolve_replay_bounds_conn(&tx, &req)?;
            let total = count_matching_in_range_conn(
                &tx,
                from_id,
                to_id,
                req.filter_source.as_deref(),
                req.filter_conversation_id.as_deref(),
                req.exclude_policy.as_deref(),
                req.exclude_storm_suppressed,
            )?;

            let current_id = (from_id - 1).max(0);
            let status = if from_id > to_id || total == 0 {
                ReplaySessionStatus::Completed
            } else {
                ReplaySessionStatus::Active
            };
            let session_id = if req.dry_run {
                "rpl_dry_run".to_owned()
            } else {
                mint_replay_session_id(&req.target_consumer, from_id, to_id, now)
            };

            if !req.dry_run {
                tx.execute(
                    "INSERT INTO stream_replay_sessions (
                        session_id, target_consumer, from_event_id, to_event_id, current_event_id,
                        filter_source, filter_conversation_id, exclude_policy,
                        exclude_storm_suppressed, status, replayed_count, created_at_ms, updated_at_ms
                     ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0, ?11, ?11)",
                    params![
                        session_id,
                        req.target_consumer,
                        from_id,
                        to_id,
                        current_id,
                        req.filter_source,
                        req.filter_conversation_id,
                        req.exclude_policy,
                        i64::from(req.exclude_storm_suppressed),
                        status.as_str(),
                        now,
                    ],
                )?;
            }

            tx.commit()?;
            Ok(ReplaySessionInfo {
                session_id,
                target_consumer: req.target_consumer,
                from_event_id: from_id,
                to_event_id: to_id,
                current_event_id: current_id,
                filter_source: req.filter_source,
                filter_conversation_id: req.filter_conversation_id,
                exclude_policy: req.exclude_policy,
                exclude_storm_suppressed: req.exclude_storm_suppressed,
                status,
                replayed_count: 0,
                estimated_matching_total: total,
                dry_run: req.dry_run,
                created_at_ms: now,
                updated_at_ms: now,
            })
        })
        .await
    }

    pub async fn get_replay_session(&self, session_id: String) -> Result<ReplaySessionInfo> {
        validate_key("session_id", &session_id)?;
        self.run_read(move |conn, _| load_replay_session_conn(conn, &session_id))
            .await
    }

    pub async fn list_replay_sessions(
        &self,
        target_consumer: Option<String>,
        limit: Option<u32>,
    ) -> Result<Vec<ReplaySessionInfo>> {
        let cap = check_limit(limit, 30)?;
        self.run_read(move |conn, _| {
            let ids: Vec<String> = if let Some(cons) = target_consumer.filter(|s| !s.is_empty()) {
                conn.prepare_cached(
                    "SELECT session_id FROM stream_replay_sessions
                     WHERE target_consumer = ?1 ORDER BY created_at_ms DESC LIMIT ?2",
                )?
                .query_map(params![cons, cap as i64], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                conn.prepare_cached(
                    "SELECT session_id FROM stream_replay_sessions
                     ORDER BY created_at_ms DESC LIMIT ?1",
                )?
                .query_map([cap as i64], |r| r.get(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            let mut out = Vec::with_capacity(ids.len());
            for sid in ids {
                out.push(load_replay_session_conn(conn, &sid)?);
            }
            Ok(out)
        })
        .await
    }

    /// Reads the next ordered batch of historical events from an active replay session,
    /// advancing the session's shadow checkpoint and optionally committing onto the live cursor
    /// once the session completes.
    pub async fn step_replay_session(
        &self,
        session_id: String,
        step: ReplayStepRequest,
    ) -> Result<ReplayStepResponse> {
        validate_key("session_id", &session_id)?;
        let limit = check_limit(step.batch_size, 50)?;
        let advance = step.advance_checkpoint.unwrap_or(true);

        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut session = load_replay_session_conn(&tx, &session_id)?;

            if session.status == ReplaySessionStatus::Aborted {
                return Err(Error::new(
                    StatusCode::CONFLICT,
                    "replay_aborted",
                    "Cannot step an aborted replay session",
                ));
            }
            if session.status == ReplaySessionStatus::Completed
                || session.current_event_id >= session.to_event_id
            {
                session.status = ReplaySessionStatus::Completed;
                tx.commit()?;
                return Ok(ReplayStepResponse {
                    session,
                    events: Vec::new(),
                    has_more: false,
                    live_cursor_committed: false,
                });
            }

            let mut sql = format!(
                "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM}
                 WHERE i.id > ? AND i.id <= ?"
            );
            let mut binds: Vec<rusqlite::types::Value> = vec![
                session.current_event_id.into(),
                session.to_event_id.into(),
            ];
            if let Some(src) = &session.filter_source {
                sql.push_str(" AND i.source = ?");
                binds.push(src.clone().into());
            }
            if let Some(cid) = &session.filter_conversation_id {
                sql.push_str(" AND i.conversation_id = ?");
                binds.push(cid.clone().into());
            }
            if let Some(pol) = &session.exclude_policy {
                sql.push_str(" AND COALESCE(c.policy, 'normal') != ?");
                binds.push(pol.clone().into());
            }
            if session.exclude_storm_suppressed {
                sql.push_str(
                    " AND NOT EXISTS (
                        SELECT 1 FROM triage_verdicts tv
                        WHERE tv.event_id = i.id AND tv.storm_suppressed != 0
                      )",
                );
            }
            sql.push_str(" ORDER BY i.id ASC LIMIT ?");
            binds.push((limit as i64 + 1).into());

            let mut events = tx
                .prepare(&sql)?
                .query_map(params_from_iter(binds), |r| event_row(r, false))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let has_more = events.len() > limit;
            events.truncate(limit);

            let mut live_committed = false;
            if advance {
                let next_cur = if has_more {
                    events.last().map_or(session.current_event_id, |e| e.id)
                } else {
                    session.to_event_id
                };
                let next_status = if has_more {
                    ReplaySessionStatus::Active
                } else {
                    ReplaySessionStatus::Completed
                };
                session.current_event_id = next_cur;
                session.replayed_count += events.len() as i64;
                session.status = next_status;
                session.updated_at_ms = now;

                tx.execute(
                    "UPDATE stream_replay_sessions
                     SET current_event_id = ?1, replayed_count = ?2, status = ?3, updated_at_ms = ?4
                     WHERE session_id = ?5",
                    params![
                        session.current_event_id,
                        session.replayed_count,
                        session.status.as_str(),
                        now,
                        session_id,
                    ],
                )?;

                if next_status == ReplaySessionStatus::Completed && step.commit_live_cursor_on_complete
                {
                    tx.execute(
                        "INSERT INTO consumer_cursors (consumer_id, last_event_id, updated_at_ms, meta_json)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(consumer_id) DO UPDATE SET
                            last_event_id = excluded.last_event_id,
                            updated_at_ms = excluded.updated_at_ms,
                            meta_json = excluded.meta_json",
                        params![
                            session.target_consumer,
                            session.to_event_id,
                            now,
                            format!("{{\"last_replay_session\":\"{session_id}\"}}"),
                        ],
                    )?;
                    live_committed = true;
                }
            }

            tx.commit()?;
            Ok(ReplayStepResponse {
                session,
                events,
                has_more,
                live_cursor_committed: live_committed,
            })
        })
        .await
    }

    pub async fn abort_replay_session(&self, session_id: String) -> Result<ReplaySessionInfo> {
        validate_key("session_id", &session_id)?;
        self.run_write(move |conn, _| {
            let now = now_ms();
            let changed = conn.execute(
                "UPDATE stream_replay_sessions
                 SET status = 'aborted', updated_at_ms = ?1
                 WHERE session_id = ?2 AND status = 'active'",
                params![now, session_id],
            )?;
            let _ = changed;
            load_replay_session_conn(conn, &session_id)
        })
        .await
    }
}

fn load_replay_session_conn(conn: &Connection, session_id: &str) -> Result<ReplaySessionInfo> {
    let row = conn
        .prepare_cached(
            "SELECT session_id, target_consumer, from_event_id, to_event_id, current_event_id,
                    filter_source, filter_conversation_id, exclude_policy,
                    exclude_storm_suppressed, status, replayed_count, created_at_ms, updated_at_ms
             FROM stream_replay_sessions WHERE session_id = ?1",
        )?
        .query_row([session_id], |r| {
            let st: String = r.get(9)?;
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
                r.get::<_, Option<String>>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, i64>(8)? != 0,
                ReplaySessionStatus::from_str_lossy(&st),
                r.get::<_, i64>(10)?,
                r.get::<_, i64>(11)?,
                r.get::<_, i64>(12)?,
            ))
        })
        .optional()?
        .ok_or_else(|| Error::not_found("Replay session not found"))?;

    let total = count_matching_in_range_conn(
        conn,
        row.2,
        row.3,
        row.5.as_deref(),
        row.6.as_deref(),
        row.7.as_deref(),
        row.8,
    )?;

    Ok(ReplaySessionInfo {
        session_id: row.0,
        target_consumer: row.1,
        from_event_id: row.2,
        to_event_id: row.3,
        current_event_id: row.4,
        filter_source: row.5,
        filter_conversation_id: row.6,
        exclude_policy: row.7,
        exclude_storm_suppressed: row.8,
        status: row.9,
        replayed_count: row.10,
        estimated_matching_total: total,
        dry_run: false,
        created_at_ms: row.11,
        updated_at_ms: row.12,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{CursorUpdate, NewEvent};

    #[tokio::test]
    async fn shadow_replay_session_isolates_live_cursor_until_explicit_commit() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        for n in 1..=6 {
            db.ingest(
                if n % 2 == 0 { "github".into() } else { "slack".into() },
                NewEvent {
                    conversation_id: Some("room".into()),
                    body: format!("ev-{n}"),
                    occurred_at_ms: Some(1_000_000 + n * 1_000),
                    ..Default::default()
                },
                "{}".into(),
            )
            .await
            .unwrap();
        }

        // Set live production cursor to 5
        db.update_cursor(
            "aumn-agent".into(),
            CursorUpdate {
                id: 5,
                meta: None,
                rewind: false,
            },
            true,
        )
        .await
        .unwrap();

        // Create a shadow replay session for timestamp window [1_002_000..=1_006_000] filtered to "github"
        let session = db
            .create_replay_session(CreateReplayRequest {
                target_consumer: "aumn-agent".into(),
                from_timestamp_ms: Some(1_002_000),
                to_timestamp_ms: Some(1_006_000),
                filter_source: Some("github".into()),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(session.from_event_id, 2);
        assert_eq!(session.to_event_id, 6);
        assert_eq!(session.estimated_matching_total, 3); // IDs 2, 4, 6

        // Step 1: batch_size = 2 -> gets IDs [2, 4], live cursor MUST still be 5!
        let step1 = db
            .step_replay_session(
                session.session_id.clone(),
                ReplayStepRequest {
                    batch_size: Some(2),
                    advance_checkpoint: Some(true),
                    commit_live_cursor_on_complete: false,
                },
            )
            .await
            .unwrap();
        let ids1: Vec<i64> = step1.events.iter().map(|e| e.id).collect();
        assert_eq!(ids1, vec![2, 4]);
        assert!(step1.has_more);
        assert_eq!(db.consumer("aumn-agent".into()).await.unwrap().last_event_id, 5);

        // Step 2 with commit_live_cursor_on_complete = true -> gets ID [6], completes, updates live cursor to 6!
        let step2 = db
            .step_replay_session(
                session.session_id.clone(),
                ReplayStepRequest {
                    batch_size: Some(2),
                    advance_checkpoint: Some(true),
                    commit_live_cursor_on_complete: true,
                },
            )
            .await
            .unwrap();
        let ids2: Vec<i64> = step2.events.iter().map(|e| e.id).collect();
        assert_eq!(ids2, vec![6]);
        assert!(!step2.has_more);
        assert!(step2.live_cursor_committed);
        assert_eq!(step2.session.status, ReplaySessionStatus::Completed);
        assert_eq!(db.consumer("aumn-agent".into()).await.unwrap().last_event_id, 6);
    }
}
