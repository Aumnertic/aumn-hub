//! `aumn-cal` Transactional Proposal Outbox, HMAC-SHA256 Bridge Signer & Wire Feed Adapter.
//!
//! Wire-compatible with `aumn-cal/src/agent_bridge/contracts.rs` and `aumn-agent/src/cal_client.rs`:
//! - Computes `x-aumn-signature-256: sha256=<hex>` over `{timestamp_ms}.{body}` alongside
//!   `x-aumn-timestamp` and `Idempotency-Key` headers;
//! - Persists extracted proposals in `trilogy_proposals` and transactional push jobs in
//!   `trilogy_cal_outbox` (`POST /v1/events/proposals` and `POST /v1/todos/proposals`);
//! - Serves `GET /v1/trilogy/cal-feed` matching `aumn-cal::HubInboxPage` (`body_text`,
//!   `event_type`, `next_after_id`, `has_more`).

use std::time::Duration;

use hmac::{Hmac, Mac};
use reqwest::{Client, StatusCode, Url};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, event_row, latest, now_ms},
    types::InboxEvent,
};

use super::{
    action_commitments::{
        ExistingThreadProposal, ExtractedObligation, RevisionAction, extract_obligations,
        reconcile_thread_proposal,
    },
    temporal_extractor::{
        DEFAULT_TRILOGY_TIMEZONE, ExtractedCommitmentProposal, ProposalKind,
        extract_proposals_from_event,
    },
};

pub const BRIDGE_SIGNATURE_HEADER: &str = "x-aumn-signature-256";
pub const BRIDGE_TIMESTAMP_HEADER: &str = "x-aumn-timestamp";
pub const BRIDGE_IDEMPOTENCY_HEADER: &str = "idempotency-key";

pub(crate) const TRILOGY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS trilogy_proposals (
    proposal_id        TEXT PRIMARY KEY,
    event_id           INTEGER NOT NULL,
    thread_cluster_id  TEXT,
    kind               TEXT NOT NULL,
    title              TEXT NOT NULL,
    category           TEXT NOT NULL,
    start_at_ms        INTEGER,
    end_at_ms          INTEGER,
    all_day            INTEGER NOT NULL DEFAULT 0,
    timezone           TEXT NOT NULL DEFAULT 'Asia/Shanghai',
    due_date           TEXT,
    due_at_ms          INTEGER,
    location           TEXT,
    priority           INTEGER NOT NULL DEFAULT 2,
    confidence         REAL NOT NULL,
    source_ref         TEXT NOT NULL,
    ics_uid            TEXT,
    status             TEXT NOT NULL CHECK (status IN (
                           'tentative', 'pushed_to_cal', 'confirmed',
                           'superseded', 'dismissed', 'cancelled'
                       )),
    cal_entity_id      TEXT,
    superseded_by      TEXT,
    notes              TEXT NOT NULL DEFAULT '',
    created_at_ms      INTEGER NOT NULL,
    updated_at_ms      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trilogy_prop_event ON trilogy_proposals(event_id);
CREATE INDEX IF NOT EXISTS idx_trilogy_prop_thread ON trilogy_proposals(thread_cluster_id);
CREATE INDEX IF NOT EXISTS idx_trilogy_prop_status ON trilogy_proposals(status, updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS trilogy_obligations (
    obligation_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id       INTEGER NOT NULL,
    direction      TEXT NOT NULL,
    summary        TEXT NOT NULL,
    counterparty   TEXT,
    confidence     REAL NOT NULL,
    resolved       INTEGER NOT NULL DEFAULT 0,
    created_at_ms  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trilogy_ob_event ON trilogy_obligations(event_id);

CREATE TABLE IF NOT EXISTS trilogy_cal_outbox (
    outbox_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id      TEXT NOT NULL UNIQUE,
    endpoint_path    TEXT NOT NULL,
    idempotency_key  TEXT NOT NULL,
    payload_json     TEXT NOT NULL,
    state            TEXT NOT NULL CHECK (state IN ('pending', 'delivered', 'failed')),
    attempts         INTEGER NOT NULL DEFAULT 0,
    last_error       TEXT,
    created_at_ms    INTEGER NOT NULL,
    updated_at_ms    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trilogy_outbox_state ON trilogy_cal_outbox(state, outbox_id ASC);

CREATE TABLE IF NOT EXISTS trilogy_snoozes (
    event_id          INTEGER PRIMARY KEY,
    consumer_id       TEXT NOT NULL,
    snoozed_until_ms  INTEGER NOT NULL,
    reason            TEXT NOT NULL DEFAULT '',
    wake_on_reply     INTEGER NOT NULL DEFAULT 1,
    state             TEXT NOT NULL CHECK (state IN ('snoozed', 'awakened', 'cancelled')),
    created_at_ms     INTEGER NOT NULL,
    updated_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trilogy_snooze_due ON trilogy_snoozes(state, snoozed_until_ms ASC);

CREATE TABLE IF NOT EXISTS trilogy_feedback_events (
    feedback_id        INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id           INTEGER NOT NULL,
    thread_cluster_id  TEXT,
    actor_service      TEXT NOT NULL,
    outcome            TEXT NOT NULL,
    external_ref       TEXT,
    notes              TEXT NOT NULL DEFAULT '',
    recorded_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trilogy_feedback_event ON trilogy_feedback_events(event_id);
";

const RAW_EVENT_COLS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";

/// Persisted proposal record stored in `trilogy_proposals`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredTrilogyProposal {
    pub proposal_id: String,
    pub event_id: i64,
    pub thread_cluster_id: Option<String>,
    pub kind: String,
    pub title: String,
    pub category: String,
    pub start_at_ms: Option<i64>,
    pub end_at_ms: Option<i64>,
    pub all_day: bool,
    pub timezone: String,
    pub due_date: Option<String>,
    pub due_at_ms: Option<i64>,
    pub location: Option<String>,
    pub priority: u8,
    pub confidence: f64,
    pub source_ref: String,
    pub ics_uid: Option<String>,
    pub status: String,
    pub cal_entity_id: Option<String>,
    pub superseded_by: Option<String>,
    pub notes: String,
    pub created_at_ms: i64,
    pub updated_at_ms: i64,
}

/// Request payload for `POST /v1/trilogy/extract`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExtractBatchRequest {
    pub event_id: Option<i64>,
    pub after_id: Option<i64>,
    pub limit: Option<u32>,
    #[serde(default)]
    pub timezone: String,
    /// Enqueue tentative calendar/todo proposals into `trilogy_cal_outbox` (default `true`).
    pub enqueue_cal_outbox: Option<bool>,
}

/// Result report returned by `POST /v1/trilogy/extract`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExtractBatchReport {
    pub scanned_events: usize,
    pub created_proposals: Vec<StoredTrilogyProposal>,
    pub superseded_ids: Vec<String>,
    pub cancelled_ids: Vec<String>,
    pub extracted_obligations: Vec<ExtractedObligation>,
    pub outbox_enqueued: usize,
}

/// Request payload for pushing queued proposals to `aumn-cal` (`POST /v1/trilogy/outbox/flush`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FlushCalOutboxRequest {
    /// Loopback `aumn-cal` base URL (e.g. `"http://127.0.0.1:18490"`). If omitted, performs a dry-run
    /// signed envelope preview without outbound network I/O.
    pub cal_base_url: Option<String>,
    pub bearer_token: Option<String>,
    pub hmac_secret: Option<String>,
    pub limit: Option<u32>,
}

/// Telemetry report returned after flushing `trilogy_cal_outbox`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlushCalOutboxReport {
    pub dry_run: bool,
    pub attempted: usize,
    pub delivered: usize,
    pub failed: usize,
    pub signed_previews: Vec<Value>,
}

/// Wire-compatible `aumn-cal::HubInboxEvent` emitted by `GET /v1/trilogy/cal-feed`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HubCalWireEvent {
    pub id: i64,
    pub source: String,
    pub event_type: String,
    pub conversation_id: Option<String>,
    pub sender_name: Option<String>,
    pub title: Option<String>,
    pub body_text: String,
    pub occurred_at_ms: i64,
    pub received_at_ms: i64,
    #[serde(default)]
    pub raw_meta: Value,
}

/// Wire-compatible `aumn-cal::HubInboxPage` returned by `GET /v1/trilogy/cal-feed`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HubCalWirePage {
    pub events: Vec<HubCalWireEvent>,
    pub next_after_id: i64,
    pub has_more: bool,
}

/// Computes `sha256=<hex>` HMAC-SHA256 over `{timestamp_ms}.{body}` matching
/// `aumn-cal::agent_bridge::contracts::compute_bridge_signature`.
pub fn compute_trilogy_bridge_signature(
    secret: &[u8],
    timestamp_ms: i64,
    body: &[u8],
) -> Result<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret)
        .map_err(|_| Error::bad_request("HMAC secret must not be empty"))?;
    mac.update(timestamp_ms.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    Ok(format!("sha256={}", hex::encode(mac.finalize().into_bytes())))
}

/// Serializes an [`ExtractedCommitmentProposal`] into the exact JSON payload expected by
/// `aumn-cal` `POST /v1/events/proposals` or `POST /v1/todos/proposals`.
pub fn build_cal_proposal_endpoint_and_json(prop: &ExtractedCommitmentProposal) -> (&'static str, Value) {
    match prop.kind {
        ProposalKind::CalendarEvent => (
            "/v1/events/proposals",
            json!({
                "title": prop.title,
                "category": prop.category,
                "start_at_ms": prop.start_at_ms.unwrap_or(0),
                "end_at_ms": prop.end_at_ms.unwrap_or(0),
                "all_day": prop.all_day,
                "timezone": prop.timezone,
                "location": prop.location,
                "notes": prop.notes,
                "confidence": prop.confidence,
                "source_ref": prop.source_ref,
                "reminders": [15],
            }),
        ),
        ProposalKind::DeadlineTodo | ProposalKind::ActionCommitment => (
            "/v1/todos/proposals",
            json!({
                "title": prop.title,
                "list": if prop.due_date.is_some() || prop.due_at_ms.is_some() { "scheduled" } else { "inbox" },
                "category": prop.category,
                "due_date": prop.due_date,
                "due_at_ms": prop.due_at_ms,
                "priority": prop.priority.clamp(1, 3),
                "notes": prop.notes,
                "confidence": prop.confidence,
                "source_ref": prop.source_ref,
            }),
        ),
    }
}

fn mint_proposal_id(event_id: i64, kind: ProposalKind, title: &str) -> String {
    let mut sha = Sha256::new();
    sha.update(event_id.to_le_bytes());
    sha.update(kind.as_str().as_bytes());
    sha.update(title.as_bytes());
    format!("prp_{}", &hex::encode(sha.finalize())[..20])
}

impl Db {
    /// Extracts temporal proposals, `.ics` invites, and conversational obligations across one event
    /// or a range of events, coalescing thread revisions and enqueueing `trilogy_cal_outbox` items.
    pub async fn trilogy_extract_batch(
        &self,
        req: ExtractBatchRequest,
    ) -> Result<ExtractBatchReport> {
        let tz = if req.timezone.trim().is_empty() {
            DEFAULT_TRILOGY_TIMEZONE.to_owned()
        } else {
            req.timezone.trim().to_owned()
        };
        // Validate timezone up front
        jiff::tz::TimeZone::get(&tz)
            .map_err(|_| Error::bad_request(format!("Unknown IANA timezone '{tz}'")))?;
        let limit = check_limit(req.limit, 50)?;
        let enqueue_outbox = req.enqueue_cal_outbox.unwrap_or(true);

        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let events: Vec<InboxEvent> = if let Some(eid) = req.event_id {
                if eid <= 0 {
                    return Err(Error::bad_request("event_id must be positive"));
                }
                tx.prepare_cached(&format!("SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM} WHERE i.id = ?1"))?
                    .query_row([eid], |r| event_row(r, false))
                    .optional()?
                    .into_iter()
                    .collect()
            } else {
                let after = req.after_id.unwrap_or(0).max(0);
                tx.prepare_cached(&format!(
                    "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM}
                     WHERE i.id > ?1
                       AND NOT EXISTS (SELECT 1 FROM trilogy_proposals tp WHERE tp.event_id = i.id)
                     ORDER BY i.id ASC LIMIT ?2"
                ))?
                .query_map(params![after, limit as i64], |r| event_row(r, false))?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };

            let mut created_proposals = Vec::new();
            let mut superseded_ids = Vec::new();
            let mut cancelled_ids = Vec::new();
            let mut all_obligations = Vec::new();
            let mut outbox_enqueued = 0usize;

            for ev in &events {
                let thread_id: Option<String> = tx
                    .query_row(
                        "SELECT thread_cluster_id FROM triage_verdicts WHERE event_id = ?1",
                        [ev.id],
                        |r| r.get(0),
                    )
                    .optional()?
                    .or_else(|| {
                        ev.event
                            .conversation_id
                            .as_ref()
                            .map(|cid| format!("conv:{}:{cid}", ev.source))
                    });

                let prior_thread_props = load_prior_thread_proposals(&tx, thread_id.as_deref())?;
                let extracted = extract_proposals_from_event(ev, &tz, now)?;

                for prop in extracted {
                    let action = reconcile_thread_proposal(&prop, &prior_thread_props);
                    match action {
                        RevisionAction::SkipExactDuplicate { .. } => continue,
                        RevisionAction::CancelExisting { cancelled_proposal_id } => {
                            tx.execute(
                                "UPDATE trilogy_proposals
                                 SET status = 'cancelled', updated_at_ms = ?1
                                 WHERE proposal_id = ?2",
                                params![now, cancelled_proposal_id],
                            )?;
                            cancelled_ids.push(cancelled_proposal_id);
                            continue;
                        }
                        RevisionAction::SupersedeExisting { superseded_proposal_id } => {
                            let new_id = mint_proposal_id(ev.id, prop.kind, &prop.title);
                            tx.execute(
                                "UPDATE trilogy_proposals
                                 SET status = 'superseded', superseded_by = ?1, updated_at_ms = ?2
                                 WHERE proposal_id = ?3",
                                params![new_id, now, superseded_proposal_id],
                            )?;
                            superseded_ids.push(superseded_proposal_id);
                            let stored = insert_proposal_in_tx(
                                &tx,
                                &new_id,
                                ev.id,
                                thread_id.as_deref(),
                                &prop,
                                enqueue_outbox,
                                now,
                                &mut outbox_enqueued,
                            )?;
                            created_proposals.push(stored);
                        }
                        RevisionAction::InsertFresh => {
                            if prop.is_cancellation {
                                continue;
                            }
                            let new_id = mint_proposal_id(ev.id, prop.kind, &prop.title);
                            let stored = insert_proposal_in_tx(
                                &tx,
                                &new_id,
                                ev.id,
                                thread_id.as_deref(),
                                &prop,
                                enqueue_outbox,
                                now,
                                &mut outbox_enqueued,
                            )?;
                            created_proposals.push(stored);
                        }
                    }
                }

                let obligations = extract_obligations(ev);
                for ob in obligations {
                    tx.execute(
                        "INSERT INTO trilogy_obligations (
                            event_id, direction, summary, counterparty, confidence, created_at_ms
                         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                        params![
                            ob.event_id,
                            ob.direction.as_str(),
                            ob.summary,
                            ob.counterparty,
                            ob.confidence,
                            now
                        ],
                    )?;
                    all_obligations.push(ob);
                }
            }

            tx.commit()?;
            Ok(ExtractBatchReport {
                scanned_events: events.len(),
                created_proposals,
                superseded_ids,
                cancelled_ids,
                extracted_obligations: all_obligations,
                outbox_enqueued,
            })
        })
        .await
    }

    pub async fn list_trilogy_proposals(
        &self,
        status: Option<String>,
        limit: Option<u32>,
    ) -> Result<Vec<StoredTrilogyProposal>> {
        let cap = check_limit(limit, 50)?;
        self.run_read(move |conn, _| {
            if let Some(st) = status.filter(|s| !s.is_empty()) {
                conn.prepare_cached(&format!(
                    "SELECT {PROPOSAL_COLS} FROM trilogy_proposals
                     WHERE status = ?1 ORDER BY updated_at_ms DESC LIMIT ?2"
                ))?
                .query_map(params![st, cap as i64], proposal_row)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
            } else {
                conn.prepare_cached(&format!(
                    "SELECT {PROPOSAL_COLS} FROM trilogy_proposals
                     ORDER BY updated_at_ms DESC LIMIT ?1"
                ))?
                .query_map([cap as i64], proposal_row)?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
            }
        })
        .await
    }

    /// Flushes pending `trilogy_cal_outbox` items to a loopback `aumn-cal` instance (or builds
    /// cryptographically signed preview envelopes in dry-run mode).
    pub async fn flush_trilogy_cal_outbox(
        &self,
        req: FlushCalOutboxRequest,
    ) -> Result<FlushCalOutboxReport> {
        let cap = check_limit(req.limit, 32)?;
        if let Some(raw_url) = &req.cal_base_url {
            validate_loopback_cal_url(raw_url)?;
        }

        let pending: Vec<(i64, String, String, String, String)> = self
            .run_read(move |conn, _| {
                conn.prepare_cached(
                    "SELECT outbox_id, proposal_id, endpoint_path, idempotency_key, payload_json
                     FROM trilogy_cal_outbox
                     WHERE state IN ('pending', 'failed') AND attempts < 5
                     ORDER BY outbox_id ASC LIMIT ?1",
                )?
                .query_map([cap as i64], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()
                .map_err(Into::into)
            })
            .await?;

        let ts_now = now_ms();
        let secret_bytes = req
            .hmac_secret
            .as_deref()
            .unwrap_or("trilogy-local-preview-secret")
            .as_bytes();

        if req.cal_base_url.is_none() {
            let mut previews = Vec::with_capacity(pending.len());
            for (_, prop_id, path, idem, payload) in &pending {
                let sig = compute_trilogy_bridge_signature(secret_bytes, ts_now, payload.as_bytes())?;
                previews.push(json!({
                    "proposal_id": prop_id,
                    "endpoint_path": path,
                    "headers": {
                        BRIDGE_TIMESTAMP_HEADER: ts_now.to_string(),
                        BRIDGE_SIGNATURE_HEADER: sig,
                        BRIDGE_IDEMPOTENCY_HEADER: idem,
                    },
                    "payload": serde_json::from_str::<Value>(payload).unwrap_or(Value::Null),
                }));
            }
            return Ok(FlushCalOutboxReport {
                dry_run: true,
                attempted: pending.len(),
                delivered: 0,
                failed: 0,
                signed_previews: previews,
            });
        }

        let base_url = req.cal_base_url.unwrap();
        let base_trimmed = base_url.trim_end_matches('/');
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .map_err(Error::internal)?;

        let mut delivered = 0usize;
        let mut failed = 0usize;

        for (outbox_id, prop_id, path, idem, payload) in pending {
            let target = format!("{base_trimmed}{path}");
            let mut builder = client
                .post(&target)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .header(BRIDGE_TIMESTAMP_HEADER, ts_now.to_string())
                .header(BRIDGE_IDEMPOTENCY_HEADER, &idem);

            if let Some(sec) = req.hmac_secret.as_deref().filter(|s| !s.is_empty()) {
                let sig = compute_trilogy_bridge_signature(sec.as_bytes(), ts_now, payload.as_bytes())?;
                builder = builder.header(BRIDGE_SIGNATURE_HEADER, sig);
            }
            if let Some(tok) = req.bearer_token.as_deref().filter(|s| !s.is_empty()) {
                builder = builder.bearer_auth(tok);
            }

            let send_res = builder.body(payload).send().await;
            match send_res {
                Ok(resp) if resp.status().is_success() => {
                    let body_json: Value = resp.json().await.unwrap_or(Value::Null);
                    let cal_id = body_json["id"]
                        .as_i64()
                        .map(|n| n.to_string())
                        .or_else(|| body_json["id"].as_str().map(str::to_owned));
                    self.mark_outbox_delivered(outbox_id, prop_id, cal_id).await?;
                    delivered += 1;
                }
                Ok(resp) => {
                    let err_msg = format!("aumn-cal HTTP {}", resp.status());
                    self.mark_outbox_failed(outbox_id, err_msg).await?;
                    failed += 1;
                }
                Err(err) => {
                    self.mark_outbox_failed(outbox_id, err.to_string()).await?;
                    failed += 1;
                }
            }
        }

        Ok(FlushCalOutboxReport {
            dry_run: false,
            attempted: delivered + failed,
            delivered,
            failed,
            signed_previews: Vec::new(),
        })
    }

    async fn mark_outbox_delivered(
        &self,
        outbox_id: i64,
        proposal_id: String,
        cal_entity_id: Option<String>,
    ) -> Result<()> {
        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute(
                "UPDATE trilogy_cal_outbox
                 SET state = 'delivered', attempts = attempts + 1, last_error = NULL, updated_at_ms = ?1
                 WHERE outbox_id = ?2",
                params![now, outbox_id],
            )?;
            tx.execute(
                "UPDATE trilogy_proposals
                 SET status = 'pushed_to_cal', cal_entity_id = COALESCE(?1, cal_entity_id), updated_at_ms = ?2
                 WHERE proposal_id = ?3 AND status = 'tentative'",
                params![cal_entity_id, now, proposal_id],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }

    async fn mark_outbox_failed(&self, outbox_id: i64, error_msg: String) -> Result<()> {
        self.run_write(move |conn, _| {
            conn.execute(
                "UPDATE trilogy_cal_outbox
                 SET state = 'failed', attempts = attempts + 1, last_error = ?1, updated_at_ms = ?2
                 WHERE outbox_id = ?3",
                params![error_msg, now_ms(), outbox_id],
            )?;
            Ok(())
        })
        .await
    }

    /// Serves the wire-compatible `aumn-cal::HubInboxPage` pull feed (`GET /v1/trilogy/cal-feed`),
    /// automatically filtering out storm-suppressed and auto-archived noise events.
    pub async fn trilogy_cal_wire_feed(
        &self,
        after_id: i64,
        limit: Option<u32>,
    ) -> Result<HubCalWirePage> {
        if after_id < 0 {
            return Err(Error::bad_request("after_id must be nonnegative"));
        }
        let cap = check_limit(limit, 50)?;
        self.run_read(move |conn, _| {
            let high = latest(conn)?;
            let mut stmt = conn.prepare_cached(&format!(
                "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM}
                 WHERE i.id > ?1 AND i.id <= ?2
                   AND COALESCE(c.policy, 'normal') != 'mute'
                   AND NOT EXISTS (
                       SELECT 1 FROM triage_verdicts tv
                       WHERE tv.event_id = i.id AND (tv.storm_suppressed != 0 OR tv.auto_archived != 0)
                   )
                 ORDER BY i.id ASC LIMIT ?3"
            ))?;
            let mut raw_events = stmt
                .query_map(params![after_id, high, cap as i64 + 1], |r| event_row(r, false))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let has_more = raw_events.len() > cap;
            raw_events.truncate(cap);
            let next_after_id = raw_events.last().map_or(after_id, |e| e.id);

            let wire_events = raw_events
                .into_iter()
                .map(|ev| HubCalWireEvent {
                    id: ev.id,
                    source: ev.source,
                    event_type: ev.event.chat_type,
                    conversation_id: ev.event.conversation_id,
                    sender_name: ev.event.sender_name,
                    title: ev.event.title.or(ev.display_title),
                    body_text: ev.event.body,
                    occurred_at_ms: ev.event.occurred_at_ms.unwrap_or(ev.received_at_ms),
                    received_at_ms: ev.received_at_ms,
                    raw_meta: Value::Object(ev.event.meta),
                })
                .collect();

            Ok(HubCalWirePage {
                events: wire_events,
                next_after_id,
                has_more,
            })
        })
        .await
    }
}

fn validate_loopback_cal_url(raw_url: &str) -> Result<Url> {
    let parsed = Url::parse(raw_url.trim()).map_err(|_| Error::bad_request("Invalid cal_base_url"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::bad_request("cal_base_url missing host"))?
        .trim_matches(['[', ']']);
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host == "127.0.0.1"
        || host == "::1";
    if !matches!(parsed.scheme(), "http" | "https") || (!is_loopback && parsed.scheme() != "https") {
        return Err(Error::new(
            StatusCode::BAD_REQUEST,
            "unsafe_cal_endpoint",
            "cal_base_url must target loopback http(s) or remote https",
        ));
    }
    Ok(parsed)
}

const PROPOSAL_COLS: &str = "proposal_id, event_id, thread_cluster_id, kind, title, category,
    start_at_ms, end_at_ms, all_day, timezone, due_date, due_at_ms, location, priority,
    confidence, source_ref, ics_uid, status, cal_entity_id, superseded_by, notes,
    created_at_ms, updated_at_ms";

#[allow(clippy::too_many_arguments)]
fn insert_proposal_in_tx(
    tx: &Connection,
    proposal_id: &str,
    event_id: i64,
    thread_id: Option<&str>,
    prop: &ExtractedCommitmentProposal,
    enqueue_outbox: bool,
    now: i64,
    outbox_enqueued: &mut usize,
) -> Result<StoredTrilogyProposal> {
    tx.execute(
        "INSERT INTO trilogy_proposals (
            proposal_id, event_id, thread_cluster_id, kind, title, category,
            start_at_ms, end_at_ms, all_day, timezone, due_date, due_at_ms,
            location, priority, confidence, source_ref, ics_uid, status, notes,
            created_at_ms, updated_at_ms
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10, ?11, ?12,
            ?13, ?14, ?15, ?16, ?17, 'tentative', ?18,
            ?19, ?19
         ) ON CONFLICT(proposal_id) DO UPDATE SET
            updated_at_ms = excluded.updated_at_ms",
        params![
            proposal_id,
            event_id,
            thread_id,
            prop.kind.as_str(),
            prop.title,
            prop.category,
            prop.start_at_ms,
            prop.end_at_ms,
            i64::from(prop.all_day),
            prop.timezone,
            prop.due_date,
            prop.due_at_ms,
            prop.location,
            i64::from(prop.priority),
            prop.confidence,
            prop.source_ref,
            prop.ics_uid,
            prop.notes,
            now,
        ],
    )?;

    if enqueue_outbox {
        let (endpoint, payload_val) = build_cal_proposal_endpoint_and_json(prop);
        let payload_json = serde_json::to_string(&payload_val).map_err(Error::internal)?;
        let idem_key = format!("hub-cal-{proposal_id}");
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO trilogy_cal_outbox (
                proposal_id, endpoint_path, idempotency_key, payload_json, state, created_at_ms, updated_at_ms
             ) VALUES (?1, ?2, ?3, ?4, 'pending', ?5, ?5)",
            params![proposal_id, endpoint, idem_key, payload_json, now],
        )?;
        *outbox_enqueued += inserted;
    }

    Ok(StoredTrilogyProposal {
        proposal_id: proposal_id.to_owned(),
        event_id,
        thread_cluster_id: thread_id.map(str::to_owned),
        kind: prop.kind.as_str().into(),
        title: prop.title.clone(),
        category: prop.category.clone(),
        start_at_ms: prop.start_at_ms,
        end_at_ms: prop.end_at_ms,
        all_day: prop.all_day,
        timezone: prop.timezone.clone(),
        due_date: prop.due_date.clone(),
        due_at_ms: prop.due_at_ms,
        location: prop.location.clone(),
        priority: prop.priority,
        confidence: prop.confidence,
        source_ref: prop.source_ref.clone(),
        ics_uid: prop.ics_uid.clone(),
        status: "tentative".into(),
        cal_entity_id: None,
        superseded_by: None,
        notes: prop.notes.clone(),
        created_at_ms: now,
        updated_at_ms: now,
    })
}

fn load_prior_thread_proposals(
    conn: &Connection,
    thread_id: Option<&str>,
) -> rusqlite::Result<Vec<ExistingThreadProposal>> {
    let Some(tid) = thread_id else {
        return Ok(Vec::new());
    };
    let mut stmt = conn.prepare_cached(
        "SELECT proposal_id, kind, title, ics_uid, status
         FROM trilogy_proposals
         WHERE thread_cluster_id = ?1
         ORDER BY created_at_ms ASC",
    )?;
    stmt.query_map([tid], |r| {
        Ok(ExistingThreadProposal {
            proposal_id: r.get(0)?,
            kind: r.get(1)?,
            title: r.get(2)?,
            ics_uid: r.get(3)?,
            status: r.get(4)?,
        })
    })?
    .collect()
}

pub(crate) fn proposal_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredTrilogyProposal> {
    Ok(StoredTrilogyProposal {
        proposal_id: row.get(0)?,
        event_id: row.get(1)?,
        thread_cluster_id: row.get(2)?,
        kind: row.get(3)?,
        title: row.get(4)?,
        category: row.get(5)?,
        start_at_ms: row.get(6)?,
        end_at_ms: row.get(7)?,
        all_day: row.get::<_, i64>(8)? != 0,
        timezone: row.get(9)?,
        due_date: row.get(10)?,
        due_at_ms: row.get(11)?,
        location: row.get(12)?,
        priority: row.get::<_, i64>(13)?.clamp(1, 3) as u8,
        confidence: row.get(14)?,
        source_ref: row.get(15)?,
        ics_uid: row.get(16)?,
        status: row.get(17)?,
        cal_entity_id: row.get(18)?,
        superseded_by: row.get(19)?,
        notes: row.get(20)?,
        created_at_ms: row.get(21)?,
        updated_at_ms: row.get(22)?,
    })
}
