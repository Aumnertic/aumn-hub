//! Bidirectional Triage Feedback Loop & Snooze / Wake-on-Reply State Machine.
//!
//! Closes the federation loop between `aumn-hub`, `aumn-agent`, and `aumn-cal`:
//! - When `aumn-agent` replies to a thread (`agent_replied`), resolves an alert (`agent_resolved`),
//!   or flags false-positive noise (`agent_dismissed_noise`), or when `aumn-cal` confirms/cancels
//!   a linked proposal (`cal_event_confirmed`, `cal_todo_completed`), `aumn-hub` atomically:
//!   1. Clears active SLA breach timers (`sla_deadline_ms = NULL, sla_tier = 'none'`) on the
//!      event and its stitched thread;
//!   2. Updates linked `trilogy_proposals` and `trilogy_obligations` status;
//!   3. Adjusts sender VIP reputation when `learn_sender_preference` is enabled;
//! - Provides durable inbox snoozing (`trilogy_snoozes`) with `wake_on_reply` and due-timestamp
//!   awakening that emits real-time `StreamNotification` wakeups on `SequenceRingBroker`.

use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, event_row, now_ms, validate_key},
    stream_broker::sequence_ring::StreamNotification,
    triage_engine::vip_sla_scorer::{VipMatchKind, VipTier},
    types::InboxEvent,
};

const RAW_EVENT_COLS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";

/// Semantic feedback action reported back by `aumn-agent` or `aumn-cal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedbackOutcome {
    AgentReplied,
    AgentResolved,
    AgentDismissedNoise,
    EscalatedToUser,
    CalEventConfirmed,
    CalEventCancelled,
    CalTodoCompleted,
}

impl FeedbackOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AgentReplied => "agent_replied",
            Self::AgentResolved => "agent_resolved",
            Self::AgentDismissedNoise => "agent_dismissed_noise",
            Self::EscalatedToUser => "escalated_to_user",
            Self::CalEventConfirmed => "cal_event_confirmed",
            Self::CalEventCancelled => "cal_event_cancelled",
            Self::CalTodoCompleted => "cal_todo_completed",
        }
    }

    pub fn resolves_sla(self) -> bool {
        matches!(
            self,
            Self::AgentReplied
                | Self::AgentResolved
                | Self::AgentDismissedNoise
                | Self::CalEventConfirmed
                | Self::CalTodoCompleted
        )
    }
}

/// Request payload for `POST /v1/trilogy/feedback`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RecordFeedbackRequest {
    pub event_id: i64,
    #[serde(default = "default_actor")]
    pub actor_service: String,
    pub outcome: FeedbackOutcome,
    /// Optional linked `proposal_id` or `aumn-cal` entity ID (`"cal_event:42"`).
    pub proposal_id: Option<String>,
    pub external_ref: Option<String>,
    #[serde(default)]
    pub notes: String,
    /// Resolve all open SLA timers across the entire stitched thread cluster (default `true`).
    #[serde(default = "default_true")]
    pub resolve_entire_thread_sla: bool,
    /// Update `triage_vip_profiles` sender score weight based on dismissal or escalation.
    #[serde(default)]
    pub learn_sender_preference: bool,
}

fn default_actor() -> String {
    "aumn-agent".into()
}

fn default_true() -> bool {
    true
}

/// Persisted feedback audit record and side-effect summary.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FeedbackReceipt {
    pub feedback_id: i64,
    pub event_id: i64,
    pub thread_cluster_id: Option<String>,
    pub actor_service: String,
    pub outcome: String,
    pub sla_timers_cleared: usize,
    pub proposals_updated: usize,
    pub obligations_resolved: usize,
    pub sender_vip_adjusted: bool,
    pub recorded_at_ms: i64,
}

/// Request payload for `POST /v1/trilogy/snooze`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SnoozeEventRequest {
    pub event_id: i64,
    #[serde(default = "default_actor")]
    pub consumer_id: String,
    /// Explicit epoch timestamp in ms when the item should re-awaken. If omitted, `duration_ms` is added to `now`.
    pub snoozed_until_ms: Option<i64>,
    pub duration_ms: Option<i64>,
    #[serde(default)]
    pub reason: String,
    #[serde(default = "default_true")]
    pub wake_on_reply: bool,
}

/// Persisted snooze state row from `trilogy_snoozes`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnoozeRecord {
    pub event_id: i64,
    pub consumer_id: String,
    pub snoozed_until_ms: i64,
    pub reason: String,
    pub wake_on_reply: bool,
    pub state: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Report returned by `POST /v1/trilogy/snooze/awaken` (or MCP `hub_unsnooze_due`).
#[derive(Debug, Serialize, Deserialize)]
pub struct AwakenSnoozesReport {
    pub checked_at_ms: i64,
    pub awakened_by_timer: Vec<i64>,
    pub awakened_by_reply: Vec<i64>,
    pub events: Vec<InboxEvent>,
}

impl Db {
    /// Records bidirectional resolution/confirmation feedback from `aumn-agent` or `aumn-cal`
    /// and executes atomic SLA, proposal, obligation, and sender-learning updates.
    pub async fn record_trilogy_feedback(
        &self,
        req: RecordFeedbackRequest,
    ) -> Result<FeedbackReceipt> {
        if req.event_id <= 0 {
            return Err(Error::bad_request("event_id must be positive"));
        }
        validate_key("actor_service", &req.actor_service)?;

        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let sender_info: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT source, sender_id FROM inbox_events WHERE id = ?1",
                    [req.event_id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((_ev_source, sender_id_opt)) = sender_info else {
                return Err(Error::not_found("Inbox event not found"));
            };

            let thread_id: Option<String> = tx
                .query_row(
                    "SELECT thread_cluster_id FROM triage_verdicts WHERE event_id = ?1",
                    [req.event_id],
                    |r| r.get(0),
                )
                .optional()?;

            tx.execute(
                "INSERT INTO trilogy_feedback_events (
                    event_id, thread_cluster_id, actor_service, outcome, external_ref, notes, recorded_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    req.event_id,
                    thread_id,
                    req.actor_service,
                    req.outcome.as_str(),
                    req.external_ref,
                    req.notes,
                    now,
                ],
            )?;
            let feedback_id = tx.last_insert_rowid();

            // 1. Clear open SLA breach deadlines when resolved/replied/confirmed
            let mut sla_timers_cleared = 0usize;
            if req.outcome.resolves_sla() {
                if req.resolve_entire_thread_sla
                    && let Some(tid) = &thread_id
                {
                    sla_timers_cleared += tx.execute(
                        "UPDATE triage_verdicts
                         SET sla_deadline_ms = NULL, sla_tier = 'none'
                         WHERE thread_cluster_id = ?1 AND sla_deadline_ms IS NOT NULL",
                        [tid],
                    )?;
                } else {
                    sla_timers_cleared += tx.execute(
                        "UPDATE triage_verdicts
                         SET sla_deadline_ms = NULL, sla_tier = 'none'
                         WHERE event_id = ?1 AND sla_deadline_ms IS NOT NULL",
                        [req.event_id],
                    )?;
                }
            }

            // 2. Synchronize linked `trilogy_proposals` and `trilogy_obligations`
            let mut proposals_updated = 0usize;
            let new_prop_status = match req.outcome {
                FeedbackOutcome::CalEventConfirmed | FeedbackOutcome::CalTodoCompleted => {
                    Some("confirmed")
                }
                FeedbackOutcome::CalEventCancelled => Some("cancelled"),
                FeedbackOutcome::AgentDismissedNoise => Some("dismissed"),
                _ => None,
            };
            if let Some(target_status) = new_prop_status {
                if let Some(pid) = &req.proposal_id {
                    proposals_updated += tx.execute(
                        "UPDATE trilogy_proposals
                         SET status = ?1, cal_entity_id = COALESCE(?2, cal_entity_id), updated_at_ms = ?3
                         WHERE proposal_id = ?4",
                        params![target_status, req.external_ref, now, pid],
                    )?;
                } else {
                    proposals_updated += tx.execute(
                        "UPDATE trilogy_proposals
                         SET status = ?1, cal_entity_id = COALESCE(?2, cal_entity_id), updated_at_ms = ?3
                         WHERE event_id = ?4",
                        params![target_status, req.external_ref, now, req.event_id],
                    )?;
                }
            }

            let obligations_resolved = if matches!(
                req.outcome,
                FeedbackOutcome::AgentReplied
                    | FeedbackOutcome::AgentResolved
                    | FeedbackOutcome::CalTodoCompleted
            ) {
                tx.execute(
                    "UPDATE trilogy_obligations SET resolved = 1 WHERE event_id = ?1 AND resolved = 0",
                    [req.event_id],
                )?
            } else {
                0
            };

            // 3. Cancel any active snooze on an item once resolved
            if req.outcome.resolves_sla() {
                tx.execute(
                    "UPDATE trilogy_snoozes SET state = 'cancelled', updated_at_ms = ?1
                     WHERE event_id = ?2 AND state = 'snoozed'",
                    params![now, req.event_id],
                )?;
            }

            // 4. Optional sender VIP adaptive learning
            let mut sender_vip_adjusted = false;
            if req.learn_sender_preference
                && let Some(sid) = sender_id_opt.filter(|s| !s.trim().is_empty())
            {
                let learned = match req.outcome {
                    FeedbackOutcome::AgentDismissedNoise => Some((VipTier::AutomatedBot, -20)),
                    FeedbackOutcome::EscalatedToUser => Some((VipTier::CoreTeam, 22)),
                    _ => None,
                };
                if let Some((tier, delta)) = learned {
                    tx.execute(
                        "INSERT INTO triage_vip_profiles (pattern, match_kind, vip_tier, score_delta, notes, updated_at_ms)
                         VALUES (?1, ?2, ?3, ?4, 'learned_from_trilogy_feedback', ?5)
                         ON CONFLICT(pattern) DO UPDATE SET
                            vip_tier = excluded.vip_tier,
                            score_delta = excluded.score_delta,
                            updated_at_ms = excluded.updated_at_ms",
                        params![
                            sid,
                            VipMatchKind::ExactId.as_str(),
                            tier.as_str(),
                            delta,
                            now,
                        ],
                    )?;
                    sender_vip_adjusted = true;
                }
            }

            tx.commit()?;
            Ok(FeedbackReceipt {
                feedback_id,
                event_id: req.event_id,
                thread_cluster_id: thread_id,
                actor_service: req.actor_service,
                outcome: req.outcome.as_str().into(),
                sla_timers_cleared,
                proposals_updated,
                obligations_resolved,
                sender_vip_adjusted,
                recorded_at_ms: now,
            })
        })
        .await
    }

    pub async fn list_trilogy_feedback(
        &self,
        event_id: Option<i64>,
        limit: Option<u32>,
    ) -> Result<Vec<FeedbackReceipt>> {
        let cap = check_limit(limit, 50)?;
        self.run_read(move |conn, _| {
            let sql = if event_id.is_some() {
                "SELECT feedback_id, event_id, thread_cluster_id, actor_service, outcome, recorded_at_ms
                 FROM trilogy_feedback_events WHERE event_id = ?1 ORDER BY feedback_id DESC LIMIT ?2"
            } else {
                "SELECT feedback_id, event_id, thread_cluster_id, actor_service, outcome, recorded_at_ms
                 FROM trilogy_feedback_events WHERE ?1 IS NULL ORDER BY feedback_id DESC LIMIT ?2"
            };
            conn.prepare_cached(sql)?
                .query_map(params![event_id, cap as i64], |r| {
                    Ok(FeedbackReceipt {
                        feedback_id: r.get(0)?,
                        event_id: r.get(1)?,
                        thread_cluster_id: r.get(2)?,
                        actor_service: r.get(3)?,
                        outcome: r.get(4)?,
                        sla_timers_cleared: 0,
                        proposals_updated: 0,
                        obligations_resolved: 0,
                        sender_vip_adjusted: false,
                        recorded_at_ms: r.get(5)?,
                    })
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
        })
        .await
    }

    /// Snoozes an inbox item until `snoozed_until_ms` (or `now + duration_ms`), pausing active
    /// patrol reminders until due or until a fresh reply arrives in the conversation (`wake_on_reply`).
    pub async fn snooze_inbox_event(&self, req: SnoozeEventRequest) -> Result<SnoozeRecord> {
        if req.event_id <= 0 {
            return Err(Error::bad_request("event_id must be positive"));
        }
        validate_key("consumer_id", &req.consumer_id)?;
        let now = now_ms();
        let until_ms = match (req.snoozed_until_ms, req.duration_ms) {
            (Some(explicit), _) => explicit,
            (None, Some(dur)) if dur > 0 => now.saturating_add(dur),
            _ => {
                return Err(Error::bad_request(
                    "Provide snoozed_until_ms or a positive duration_ms",
                ));
            }
        };

        self.run_write(move |conn, _| {
            let exists: bool = conn
                .query_row("SELECT 1 FROM inbox_events WHERE id = ?1", [req.event_id], |_| Ok(true))
                .optional()?
                .unwrap_or(false);
            if !exists {
                return Err(Error::not_found("Inbox event not found"));
            }
            conn.execute(
                "INSERT INTO trilogy_snoozes (
                    event_id, consumer_id, snoozed_until_ms, reason, wake_on_reply, state, created_at_ms, updated_at_ms
                 ) VALUES (?1, ?2, ?3, ?4, ?5, 'snoozed', ?6, ?6)
                 ON CONFLICT(event_id) DO UPDATE SET
                    consumer_id = excluded.consumer_id,
                    snoozed_until_ms = excluded.snoozed_until_ms,
                    reason = excluded.reason,
                    wake_on_reply = excluded.wake_on_reply,
                    state = 'snoozed',
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    req.event_id,
                    req.consumer_id,
                    until_ms,
                    req.reason,
                    i64::from(req.wake_on_reply),
                    now,
                ],
            )?;
            Ok(SnoozeRecord {
                event_id: req.event_id,
                consumer_id: req.consumer_id,
                snoozed_until_ms: until_ms,
                reason: req.reason,
                wake_on_reply: req.wake_on_reply,
                state: "snoozed".into(),
                created_at_ms: now,
                updated_at_ms: now,
            })
        })
        .await
    }

    pub async fn cancel_snooze(&self, event_id: i64) -> Result<bool> {
        if event_id <= 0 {
            return Err(Error::bad_request("event_id must be positive"));
        }
        self.run_write(move |conn, _| {
            let updated = conn.execute(
                "UPDATE trilogy_snoozes SET state = 'cancelled', updated_at_ms = ?1
                 WHERE event_id = ?2 AND state = 'snoozed'",
                params![now_ms(), event_id],
            )?;
            Ok(updated > 0)
        })
        .await
    }

    pub async fn list_snoozes(
        &self,
        state_filter: Option<String>,
        limit: Option<u32>,
    ) -> Result<Vec<SnoozeRecord>> {
        let cap = check_limit(limit, 50)?;
        let st = state_filter.unwrap_or_else(|| "snoozed".into());
        self.run_read(move |conn, _| {
            conn.prepare_cached(
                "SELECT event_id, consumer_id, snoozed_until_ms, reason, wake_on_reply,
                        state, created_at_ms, updated_at_ms
                 FROM trilogy_snoozes
                 WHERE state = ?1
                 ORDER BY snoozed_until_ms ASC LIMIT ?2",
            )?
            .query_map(params![st, cap as i64], |r| {
                Ok(SnoozeRecord {
                    event_id: r.get(0)?,
                    consumer_id: r.get(1)?,
                    snoozed_until_ms: r.get(2)?,
                    reason: r.get(3)?,
                    wake_on_reply: r.get::<_, i64>(4)? != 0,
                    state: r.get(5)?,
                    created_at_ms: r.get(6)?,
                    updated_at_ms: r.get(7)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()
            .map_err(Into::into)
        })
        .await
    }

    /// Awakens all snoozed items whose `snoozed_until_ms <= as_of_ms` OR whose conversation/thread
    /// received a newer reply (`id > snoozed.event_id` when `wake_on_reply == true`), publishing
    /// wakeup frames to `SequenceRingBroker` so `aumn-agent` acts immediately.
    pub async fn awaken_due_snoozes(&self, as_of_ms: Option<i64>) -> Result<AwakenSnoozesReport> {
        let check_ms = as_of_ms.unwrap_or_else(now_ms);
        let (report, wake_notifs) = self
            .run_write(move |conn, _| {
                let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

                let timer_due: Vec<i64> = tx
                    .prepare_cached(
                        "SELECT event_id FROM trilogy_snoozes
                         WHERE state = 'snoozed' AND snoozed_until_ms <= ?1
                         ORDER BY snoozed_until_ms ASC LIMIT 100",
                    )?
                    .query_map([check_ms], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let reply_due: Vec<i64> = tx
                    .prepare_cached(
                        "SELECT s.event_id
                         FROM trilogy_snoozes s
                         JOIN inbox_events orig ON orig.id = s.event_id
                         WHERE s.state = 'snoozed'
                           AND s.snoozed_until_ms > ?1
                           AND s.wake_on_reply != 0
                           AND orig.conversation_id IS NOT NULL
                           AND EXISTS (
                               SELECT 1 FROM inbox_events newer
                               WHERE newer.source = orig.source
                                 AND newer.conversation_id = orig.conversation_id
                                 AND newer.id > orig.id
                           )
                         ORDER BY s.event_id ASC LIMIT 100",
                    )?
                    .query_map([check_ms], |r| r.get(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;

                let mut events = Vec::new();
                let mut notifs = Vec::new();

                for &eid in timer_due.iter().chain(reply_due.iter()) {
                    tx.execute(
                        "UPDATE trilogy_snoozes SET state = 'awakened', updated_at_ms = ?1
                         WHERE event_id = ?2 AND state = 'snoozed'",
                        params![check_ms, eid],
                    )?;
                    if let Some(ev) = tx
                        .prepare_cached(&format!(
                            "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM} WHERE i.id = ?1"
                        ))?
                        .query_row([eid], |r| event_row(r, false))
                        .optional()?
                    {
                        notifs.push(StreamNotification::from_ingested(
                            ev.id,
                            &ev.source,
                            &ev.event,
                            check_ms,
                        ));
                        events.push(ev);
                    }
                }

                tx.commit()?;
                Ok((
                    AwakenSnoozesReport {
                        checked_at_ms: check_ms,
                        awakened_by_timer: timer_due,
                        awakened_by_reply: reply_due,
                        events,
                    },
                    notifs,
                ))
            })
            .await?;

        if !wake_notifs.is_empty() {
            self.sequence_broker().publish_committed(wake_notifs);
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        triage_engine::store::TriageEvaluateRequest,
        trilogy_bridge::cal_outbox_sync::ExtractBatchRequest,
        types::NewEvent,
    };

    #[tokio::test]
    async fn feedback_clears_sla_confirms_proposal_and_snooze_wakes_on_reply() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        db.ingest(
            "dingtalk".into(),
            NewEvent {
                conversation_id: Some("team-chat".into()),
                sender_id: Some("lead@aumnertic.top".into()),
                title: Some("紧急：12月28日 15:00 答辩彩排".into()),
                body: "请大家务必确认出席 12月28日 15:00-16:00 答辩彩排。".into(),
                occurred_at_ms: Some(1_798_164_000_000),
                ..Default::default()
            },
            "{}".into(),
        )
        .await
        .unwrap();

        db.triage_evaluate_batch(TriageEvaluateRequest::default()).await.unwrap();
        let ext = db
            .trilogy_extract_batch(ExtractBatchRequest {
                event_id: Some(1),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(ext.created_proposals.len(), 1);
        let prop_id = ext.created_proposals[0].proposal_id.clone();

        // Snooze event 1 for 1 hour with wake_on_reply = true
        let snz = db
            .snooze_inbox_event(SnoozeEventRequest {
                event_id: 1,
                consumer_id: "aumn-agent".into(),
                snoozed_until_ms: Some(1_798_999_000_000),
                duration_ms: None,
                reason: "waiting for slides".into(),
                wake_on_reply: true,
            })
            .await
            .unwrap();
        assert_eq!(snz.state, "snoozed");

        // Second message arrives in same conversation -> wakes snooze early!
        db.ingest(
            "dingtalk".into(),
            NewEvent {
                conversation_id: Some("team-chat".into()),
                body: "PPT 已上传完毕！".into(),
                ..Default::default()
            },
            "{}".into(),
        )
        .await
        .unwrap();

        let woken = db.awaken_due_snoozes(Some(1_798_165_000_000)).await.unwrap();
        assert_eq!(woken.awakened_by_reply, vec![1]);

        // Now record `cal_event_confirmed` feedback -> clears SLA timer & marks proposal confirmed!
        let fb = db
            .record_trilogy_feedback(RecordFeedbackRequest {
                event_id: 1,
                actor_service: "aumn-cal".into(),
                outcome: FeedbackOutcome::CalEventConfirmed,
                proposal_id: Some(prop_id),
                external_ref: Some("cal_event:88".into()),
                notes: "User approved meeting".into(),
                resolve_entire_thread_sla: true,
                learn_sender_preference: false,
            })
            .await
            .unwrap();
        assert_eq!(fb.proposals_updated, 1);
        assert!(fb.sla_timers_cleared >= 1);

        let confirmed = db
            .list_trilogy_proposals(Some("confirmed".into()), None)
            .await
            .unwrap();
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].cal_entity_id.as_deref(), Some("cal_event:88"));
    }
}
