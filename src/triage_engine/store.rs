//! Durable SQLite Triage Persistence, LSH Band Lookup, Union-Find Cluster Merging & Batch Re-Triage.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params, params_from_iter};
use serde::{Deserialize, Serialize};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, event_row, now_ms},
    types::InboxEvent,
};

use super::{
    noise_archiver::classify_noise,
    rules_compiler::{CompiledRuleSet, MatchedRuleTrace, RuleEvalContext, compile_rules_dsl},
    simhash_minhash::{
        HistoricalFingerprint, SignalFingerprint, StormPolicy, evaluate_storm,
    },
    thread_stitcher::{
        StitchedThreadCluster, extract_event_anchors, resolve_thread_cluster,
    },
    vip_sla_scorer::{
        SlaTier, VipMatchKind, VipProfile, VipTier, compute_sla_burn_ratio, score_event_urgency,
    },
};

pub(crate) const TRIAGE_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS triage_verdicts (
    event_id               INTEGER PRIMARY KEY,
    simhash_i64            INTEGER NOT NULL,
    minhash_blob           BLOB NOT NULL,
    band0                  INTEGER NOT NULL,
    band1                  INTEGER NOT NULL,
    band2                  INTEGER NOT NULL,
    band3                  INTEGER NOT NULL,
    storm_anchor_id        INTEGER,
    storm_occurrence       INTEGER NOT NULL DEFAULT 1,
    storm_suppressed       INTEGER NOT NULL DEFAULT 0,
    thread_cluster_id      TEXT NOT NULL,
    stitch_reason          TEXT NOT NULL,
    vip_tier               TEXT NOT NULL,
    urgency_score          INTEGER NOT NULL,
    sla_tier               TEXT NOT NULL,
    sla_deadline_ms        INTEGER,
    noise_category         TEXT NOT NULL,
    noise_confidence_bps   INTEGER NOT NULL DEFAULT 0,
    auto_archived          INTEGER NOT NULL DEFAULT 0,
    effective_policy       TEXT NOT NULL,
    tags_json              TEXT NOT NULL DEFAULT '[]',
    routed_consumers_json  TEXT NOT NULL DEFAULT '[]',
    matched_rules_json     TEXT NOT NULL DEFAULT '[]',
    evaluated_at_ms        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_triage_band0 ON triage_verdicts(band0, evaluated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_triage_band1 ON triage_verdicts(band1, evaluated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_triage_band2 ON triage_verdicts(band2, evaluated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_triage_band3 ON triage_verdicts(band3, evaluated_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_triage_cluster ON triage_verdicts(thread_cluster_id, event_id ASC);
CREATE INDEX IF NOT EXISTS idx_triage_sla ON triage_verdicts(sla_deadline_ms) WHERE sla_deadline_ms IS NOT NULL;

CREATE TABLE IF NOT EXISTS triage_thread_clusters (
    cluster_id        TEXT PRIMARY KEY,
    canonical_title   TEXT NOT NULL,
    root_event_id     INTEGER NOT NULL,
    latest_event_id   INTEGER NOT NULL,
    event_count       INTEGER NOT NULL DEFAULT 1,
    anchors_json      TEXT NOT NULL DEFAULT '[]',
    sources_json      TEXT NOT NULL DEFAULT '[]',
    participants_json TEXT NOT NULL DEFAULT '[]',
    updated_at_ms     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_triage_clusters_updated ON triage_thread_clusters(updated_at_ms DESC);

CREATE TABLE IF NOT EXISTS triage_vip_profiles (
    pattern       TEXT PRIMARY KEY,
    match_kind    TEXT NOT NULL,
    vip_tier      TEXT NOT NULL,
    score_delta   INTEGER,
    notes         TEXT NOT NULL DEFAULT '',
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS triage_dsl_rules (
    rule_name     TEXT PRIMARY KEY,
    dsl_source    TEXT NOT NULL,
    priority      INTEGER NOT NULL DEFAULT 0,
    enabled       INTEGER NOT NULL DEFAULT 1,
    updated_at_ms INTEGER NOT NULL
);
";

const RAW_EVENT_COLS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";

/// Persisted triage verdict record for a single inbox event.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TriageVerdictRecord {
    pub event_id: i64,
    pub simhash_hex: String,
    pub storm_anchor_id: Option<i64>,
    pub storm_occurrence: u32,
    pub storm_suppressed: bool,
    pub thread_cluster_id: String,
    pub stitch_reason: String,
    pub vip_tier: String,
    pub urgency_score: u8,
    pub sla_tier: String,
    pub sla_deadline_ms: Option<i64>,
    pub noise_category: String,
    pub noise_confidence_bps: u16,
    pub auto_archived: bool,
    pub effective_policy: String,
    pub tags: Vec<String>,
    pub routed_consumers: Vec<String>,
    pub matched_rules: Vec<MatchedRuleTrace>,
    pub evaluated_at_ms: i64,
}

/// Request parameters for batch triage evaluation (`POST /v1/triage/evaluate`).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TriageEvaluateRequest {
    #[serde(default)]
    pub after_id: i64,
    pub to_id: Option<i64>,
    pub limit: Option<u32>,
    #[serde(default)]
    pub force_recompute: bool,
    #[serde(default)]
    pub self_handles: Vec<String>,
    pub storm_window_ms: Option<i64>,
}

/// Summary returned after evaluating a batch of inbox events through the triage pipeline.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TriageBatchReport {
    pub evaluated_count: usize,
    pub storm_suppressed_count: usize,
    pub auto_archived_count: usize,
    pub break_glass_count: usize,
    pub last_evaluated_event_id: i64,
    pub verdicts: Vec<TriageVerdictRecord>,
}

/// Query filter for `GET /v1/triage/verdicts`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct TriageVerdictsQuery {
    pub after_event_id: Option<i64>,
    pub sla_tier: Option<String>,
    pub exclude_suppressed: Option<bool>,
    pub exclude_archived: Option<bool>,
    pub tag: Option<String>,
    pub consumer: Option<String>,
    pub limit: Option<u32>,
}

/// Detailed cross-channel thread view uniting cluster metadata and ordered member events.
#[derive(Debug, Serialize, Deserialize)]
pub struct ThreadClusterDetail {
    pub cluster: StitchedThreadCluster,
    pub events: Vec<InboxEvent>,
    pub verdicts: Vec<TriageVerdictRecord>,
}

/// Active alert storm rollup returned by `GET /v1/triage/storms`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StormRollupSummary {
    pub anchor_event_id: i64,
    pub latest_event_id: i64,
    pub total_occurrences: u32,
    pub suppressed_count: usize,
    pub simhash_hex: String,
    pub last_seen_at_ms: i64,
}

/// Active or approaching SLA breach item returned by `GET /v1/triage/sla-breaches`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlaBreachAlert {
    pub event_id: i64,
    pub thread_cluster_id: String,
    pub sla_tier: String,
    pub urgency_score: u8,
    pub sla_deadline_ms: i64,
    pub burn_ratio: f64,
    pub breached: bool,
    pub source: String,
    pub title: Option<String>,
    pub sender_name: Option<String>,
}

/// Stored DSL rule row from `triage_dsl_rules`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StoredDslRule {
    pub rule_name: String,
    pub dsl_source: String,
    pub priority: i32,
    pub enabled: bool,
    pub updated_at_ms: i64,
}

impl Db {
    /// Evaluates untriaged (or `force_recompute`) events in `(after_id, to_id]` through the
    /// 5-stage Triage Pipeline: SimHash/MinHash Storm Dedup -> Cross-Channel Thread Stitcher ->
    /// VIP/SLA Scorer -> Noise Auto-Archiver -> Declarative Routing Rules DSL.
    pub async fn triage_evaluate_batch(
        &self,
        req: TriageEvaluateRequest,
    ) -> Result<TriageBatchReport> {
        if req.after_id < 0 {
            return Err(Error::bad_request("after_id must be nonnegative"));
        }
        let limit = check_limit(req.limit, 50)?;
        let storm_policy = StormPolicy {
            window_ms: req.storm_window_ms.unwrap_or(super::simhash_minhash::DEFAULT_STORM_WINDOW_MS),
            ..StormPolicy::default()
        };

        self.run_write(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let vip_profiles = load_vip_profiles_conn(&tx)?;
            let compiled_rules = load_compiled_rules_conn(&tx)?;

            let mut sql = format!("SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM} WHERE i.id > ?1");
            if let Some(to) = req.to_id {
                sql.push_str(&format!(" AND i.id <= {}", to.max(0)));
            }
            if !req.force_recompute {
                sql.push_str(" AND NOT EXISTS (SELECT 1 FROM triage_verdicts tv WHERE tv.event_id = i.id)");
            }
            sql.push_str(" ORDER BY i.id ASC LIMIT ?2");

            let events: Vec<InboxEvent> = {
                let mut stmt = tx.prepare(&sql)?;
                let rows = stmt.query_map(params![req.after_id, limit as i64], |r| event_row(r, false))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };

            let handle_refs: Vec<&str> = req.self_handles.iter().map(String::as_str).collect();
            let mut verdicts = Vec::with_capacity(events.len());
            let mut storm_suppressed_count = 0usize;
            let mut auto_archived_count = 0usize;
            let mut break_glass_count = 0usize;
            let mut last_id = req.after_id;

            for ev in &events {
                last_id = ev.id;
                let verdict = evaluate_and_persist_one(
                    &tx,
                    ev,
                    &vip_profiles,
                    &compiled_rules,
                    &storm_policy,
                    &handle_refs,
                )?;
                if verdict.storm_suppressed {
                    storm_suppressed_count += 1;
                }
                if verdict.auto_archived {
                    auto_archived_count += 1;
                }
                if verdict.tags.iter().any(|t| t == "break_glass") {
                    break_glass_count += 1;
                }
                verdicts.push(verdict);
            }

            tx.commit()?;
            Ok(TriageBatchReport {
                evaluated_count: verdicts.len(),
                storm_suppressed_count,
                auto_archived_count,
                break_glass_count,
                last_evaluated_event_id: last_id,
                verdicts,
            })
        })
        .await
    }

    pub async fn get_triage_verdict(&self, event_id: i64) -> Result<TriageVerdictRecord> {
        if event_id <= 0 {
            return Err(Error::bad_request("event_id must be positive"));
        }
        self.run_read(move |conn, _| {
            conn.prepare_cached(&format!("SELECT {VERDICT_COLS} FROM triage_verdicts WHERE event_id = ?1"))?
                .query_row([event_id], verdict_row)
                .optional()?
                .ok_or_else(|| Error::not_found("Triage verdict not found for event"))
        })
        .await
    }

    pub async fn list_triage_verdicts(
        &self,
        q: TriageVerdictsQuery,
    ) -> Result<Vec<TriageVerdictRecord>> {
        let limit = check_limit(q.limit, 50)?;
        self.run_read(move |conn, _| {
            let mut sql = format!("SELECT {VERDICT_COLS} FROM triage_verdicts WHERE 1=1");
            let mut binds: Vec<rusqlite::types::Value> = Vec::new();
            if let Some(after) = q.after_event_id {
                sql.push_str(" AND event_id > ?");
                binds.push(after.into());
            }
            if let Some(sla) = q.sla_tier.filter(|s| !s.is_empty()) {
                sql.push_str(" AND sla_tier = ?");
                binds.push(sla.into());
            }
            if q.exclude_suppressed == Some(true) {
                sql.push_str(" AND storm_suppressed = 0");
            }
            if q.exclude_archived == Some(true) {
                sql.push_str(" AND auto_archived = 0");
            }
            sql.push_str(if q.after_event_id.is_some() {
                " ORDER BY event_id ASC LIMIT ?"
            } else {
                " ORDER BY event_id DESC LIMIT ?"
            });
            binds.push((limit as i64 * 2).into());

            let mut stmt = conn.prepare_cached(&sql)?;
            let all = stmt
                .query_map(params_from_iter(binds), verdict_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let filtered: Vec<TriageVerdictRecord> = all
                .into_iter()
                .filter(|v| {
                    let tag_ok = q.tag.as_ref().is_none_or(|t| v.tags.contains(t));
                    let cons_ok = q
                        .consumer
                        .as_ref()
                        .is_none_or(|c| v.routed_consumers.contains(c));
                    tag_ok && cons_ok
                })
                .take(limit)
                .collect();
            Ok(filtered)
        })
        .await
    }

    pub async fn list_thread_clusters(&self, limit: Option<u32>) -> Result<Vec<StitchedThreadCluster>> {
        let cap = check_limit(limit, 50)?;
        self.run_read(move |conn, _| {
            let mut stmt = conn.prepare_cached(
                "SELECT cluster_id, canonical_title, root_event_id, latest_event_id, event_count,
                        anchors_json, sources_json, participants_json, updated_at_ms
                 FROM triage_thread_clusters ORDER BY updated_at_ms DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map([cap as i64], cluster_row)?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
    }

    pub async fn get_thread_cluster_detail(&self, cluster_id: String) -> Result<ThreadClusterDetail> {
        self.run_read(move |conn, _| {
            let cluster = conn
                .prepare_cached(
                    "SELECT cluster_id, canonical_title, root_event_id, latest_event_id, event_count,
                            anchors_json, sources_json, participants_json, updated_at_ms
                     FROM triage_thread_clusters WHERE cluster_id = ?1",
                )?
                .query_row([&cluster_id], cluster_row)
                .optional()?
                .ok_or_else(|| Error::not_found("Thread cluster not found"))?;

            let verdicts = conn
                .prepare_cached(&format!(
                    "SELECT {VERDICT_COLS} FROM triage_verdicts WHERE thread_cluster_id = ?1 ORDER BY event_id ASC"
                ))?
                .query_map([&cluster_id], verdict_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let events = conn
                .prepare_cached(&format!(
                    "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM}
                     WHERE i.id IN (SELECT event_id FROM triage_verdicts WHERE thread_cluster_id = ?1)
                     ORDER BY i.id ASC"
                ))?
                .query_map([&cluster_id], |r| event_row(r, false))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            Ok(ThreadClusterDetail {
                cluster,
                events,
                verdicts,
            })
        })
        .await
    }

    pub async fn list_vip_profiles(&self) -> Result<Vec<VipProfile>> {
        self.run_read(|conn, _| Ok(load_vip_profiles_conn(conn)?)).await
    }

    pub async fn upsert_vip_profile(&self, mut profile: VipProfile) -> Result<VipProfile> {
        let pat = profile.pattern.trim().to_owned();
        if pat.is_empty() || pat.len() > 256 {
            return Err(Error::bad_request("VIP pattern must be 1..=256 characters"));
        }
        profile.pattern = pat;
        profile.updated_at_ms = now_ms();
        let saved = profile.clone();
        self.run_write(move |conn, _| {
            conn.execute(
                "INSERT INTO triage_vip_profiles (pattern, match_kind, vip_tier, score_delta, notes, updated_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(pattern) DO UPDATE SET
                    match_kind = excluded.match_kind, vip_tier = excluded.vip_tier,
                    score_delta = excluded.score_delta, notes = excluded.notes,
                    updated_at_ms = excluded.updated_at_ms",
                params![
                    profile.pattern,
                    profile.match_kind.as_str(),
                    profile.vip_tier.as_str(),
                    profile.score_delta,
                    profile.notes,
                    profile.updated_at_ms
                ],
            )?;
            Ok(saved)
        })
        .await
    }

    pub async fn delete_vip_profile(&self, pattern: String) -> Result<bool> {
        self.run_write(move |conn, _| {
            let removed = conn.execute("DELETE FROM triage_vip_profiles WHERE pattern = ?1", [pattern])?;
            Ok(removed > 0)
        })
        .await
    }

    pub async fn list_dsl_rules(&self) -> Result<Vec<StoredDslRule>> {
        self.run_read(|conn, _| {
            let mut stmt = conn.prepare_cached(
                "SELECT rule_name, dsl_source, priority, enabled, updated_at_ms
                 FROM triage_dsl_rules ORDER BY priority DESC, rule_name ASC",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok(StoredDslRule {
                    rule_name: r.get(0)?,
                    dsl_source: r.get(1)?,
                    priority: r.get(2)?,
                    enabled: r.get::<_, i64>(3)? != 0,
                    updated_at_ms: r.get(4)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
    }

    /// Compiles and atomically installs one or more declarative routing rules from a `.triage` stylesheet.
    pub async fn install_dsl_stylesheet(&self, dsl_source: String) -> Result<Vec<StoredDslRule>> {
        let compiled = compile_rules_dsl(&dsl_source).map_err(|e| Error::invalid(e.to_string()))?;
        if compiled.rules.is_empty() {
            return Err(Error::bad_request("Stylesheet contains no rule definitions"));
        }

        // Persist each parsed rule individually (re-serializing single-rule source blocks when multiple
        // rules are submitted together, or storing the original source when 1 rule is submitted).
        let is_single = compiled.rules.len() == 1;
        let now = now_ms();
        self.run_write(move |conn, _| {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let mut stored = Vec::with_capacity(compiled.rules.len());
            for ast in &compiled.rules {
                let single_src = if is_single {
                    dsl_source.clone()
                } else {
                    render_canonical_rule_dsl(ast)
                };
                tx.execute(
                    "INSERT INTO triage_dsl_rules (rule_name, dsl_source, priority, enabled, updated_at_ms)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(rule_name) DO UPDATE SET
                        dsl_source = excluded.dsl_source, priority = excluded.priority,
                        enabled = excluded.enabled, updated_at_ms = excluded.updated_at_ms",
                    params![ast.name, single_src, ast.priority, i64::from(ast.enabled), now],
                )?;
                stored.push(StoredDslRule {
                    rule_name: ast.name.clone(),
                    dsl_source: single_src,
                    priority: ast.priority,
                    enabled: ast.enabled,
                    updated_at_ms: now,
                });
            }
            tx.commit()?;
            Ok(stored)
        })
        .await
    }

    pub async fn list_active_storms(&self, limit: Option<u32>) -> Result<Vec<StormRollupSummary>> {
        let cap = check_limit(limit, 30)?;
        self.run_read(move |conn, _| {
            let mut stmt = conn.prepare_cached(
                "SELECT storm_anchor_id, MAX(event_id), MAX(storm_occurrence),
                        SUM(CASE WHEN storm_suppressed != 0 THEN 1 ELSE 0 END),
                        MAX(simhash_i64), MAX(evaluated_at_ms)
                 FROM triage_verdicts
                 WHERE storm_anchor_id IS NOT NULL
                 GROUP BY storm_anchor_id
                 ORDER BY MAX(evaluated_at_ms) DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map([cap as i64], |r| {
                let sim_i64: i64 = r.get(4)?;
                Ok(StormRollupSummary {
                    anchor_event_id: r.get(0)?,
                    latest_event_id: r.get(1)?,
                    total_occurrences: r.get::<_, i64>(2)?.max(1) as u32,
                    suppressed_count: r.get::<_, i64>(3)?.max(0) as usize,
                    simhash_hex: format!("{:016x}", sim_i64 as u64),
                    last_seen_at_ms: r.get(5)?,
                })
            })?;
            Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
        })
        .await
    }

    /// Lists non-suppressed, non-archived events with active SLAs whose burn ratio >= `min_burn_ratio`
    /// (default `0.75`, i.e., within 25% of breach or already breached).
    pub async fn list_sla_breaches(
        &self,
        as_of_ms: Option<i64>,
        min_burn_ratio: Option<f64>,
        limit: Option<u32>,
    ) -> Result<Vec<SlaBreachAlert>> {
        let now = as_of_ms.unwrap_or_else(now_ms);
        let threshold = min_burn_ratio.unwrap_or(0.75);
        let cap = check_limit(limit, 50)?;

        self.run_read(move |conn, _| {
            let mut stmt = conn.prepare_cached(
                "SELECT tv.event_id, tv.thread_cluster_id, tv.sla_tier, tv.urgency_score,
                        tv.sla_deadline_ms, COALESCE(i.occurred_at_ms, i.received_at_ms),
                        i.source, i.title, i.sender_name
                 FROM triage_verdicts tv
                 JOIN inbox_events i ON i.id = tv.event_id
                 WHERE tv.sla_deadline_ms IS NOT NULL
                   AND tv.storm_suppressed = 0
                   AND tv.auto_archived = 0
                 ORDER BY tv.sla_deadline_ms ASC LIMIT 250",
            )?;
            let rows = stmt.query_map([], |r| {
                let deadline: i64 = r.get(4)?;
                let start_ms: i64 = r.get(5)?;
                let burn = compute_sla_burn_ratio(start_ms, deadline, now);
                Ok((
                    burn,
                    SlaBreachAlert {
                        event_id: r.get(0)?,
                        thread_cluster_id: r.get(1)?,
                        sla_tier: r.get(2)?,
                        urgency_score: r.get::<_, i64>(3)?.clamp(0, 100) as u8,
                        sla_deadline_ms: deadline,
                        burn_ratio: burn,
                        breached: now >= deadline,
                        source: r.get(6)?,
                        title: r.get(7)?,
                        sender_name: r.get(8)?,
                    },
                ))
            })?;

            let mut alerts = Vec::new();
            for item in rows {
                let (burn, alert) = item?;
                if burn >= threshold {
                    alerts.push(alert);
                }
            }
            alerts.sort_by(|a, b| {
                b.burn_ratio
                    .partial_cmp(&a.burn_ratio)
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            alerts.truncate(cap);
            Ok(alerts)
        })
        .await
    }
}

const VERDICT_COLS: &str = "event_id, simhash_i64, storm_anchor_id, storm_occurrence,
    storm_suppressed, thread_cluster_id, stitch_reason, vip_tier, urgency_score, sla_tier,
    sla_deadline_ms, noise_category, noise_confidence_bps, auto_archived, effective_policy,
    tags_json, routed_consumers_json, matched_rules_json, evaluated_at_ms";

fn evaluate_and_persist_one(
    tx: &Connection,
    ev: &InboxEvent,
    vip_profiles: &[VipProfile],
    rules: &CompiledRuleSet,
    storm_policy: &StormPolicy,
    self_handles: &[&str],
) -> Result<TriageVerdictRecord> {
    let fp = SignalFingerprint::compute(ev.event.title.as_deref(), &ev.event.body);
    let lsh_candidates = query_lsh_candidates(tx, fp.bands, ev.id)?;
    let storm = evaluate_storm(
        ev.id,
        &ev.source,
        ev.received_at_ms,
        &fp,
        &lsh_candidates,
        storm_policy,
    );

    let anchors = extract_event_anchors(ev);
    let recent_clusters = load_recent_clusters_conn(tx, 200)?;
    let stitch = resolve_thread_cluster(ev, &anchors, &recent_clusters);
    persist_thread_stitch(tx, ev, &stitch)?;

    let urgency = score_event_urgency(ev, vip_profiles, self_handles);
    let noise = classify_noise(ev, &urgency);

    let rule_report = rules.evaluate(&RuleEvalContext {
        event: ev,
        thread_cluster_id: &stitch.cluster_id,
        storm: &storm,
        urgency: &urgency,
        noise: &noise,
    });

    let disp = rule_report.disposition;
    let evaluated_at_ms = now_ms();
    let minhash_blob = fp.encode_minhash_blob();
    let tags_json = serde_json::to_string(&disp.tags).map_err(Error::internal)?;
    let consumers_json = serde_json::to_string(&disp.routed_consumers).map_err(Error::internal)?;
    let rules_json = serde_json::to_string(&rule_report.matched_rules).map_err(Error::internal)?;

    // Suppress SLA deadline if final disposition suppressed or archived the event
    let final_sla_tier = if disp.storm_suppressed || disp.auto_archive {
        SlaTier::None
    } else {
        disp.sla_tier
    };
    let final_deadline = if final_sla_tier == SlaTier::None {
        None
    } else {
        disp.sla_deadline_ms
    };

    tx.prepare_cached(
        "INSERT INTO triage_verdicts (
            event_id, simhash_i64, minhash_blob, band0, band1, band2, band3,
            storm_anchor_id, storm_occurrence, storm_suppressed, thread_cluster_id, stitch_reason,
            vip_tier, urgency_score, sla_tier, sla_deadline_ms, noise_category, noise_confidence_bps,
            auto_archived, effective_policy, tags_json, routed_consumers_json, matched_rules_json, evaluated_at_ms
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7,
            ?8, ?9, ?10, ?11, ?12,
            ?13, ?14, ?15, ?16, ?17, ?18,
            ?19, ?20, ?21, ?22, ?23, ?24
         ) ON CONFLICT(event_id) DO UPDATE SET
            simhash_i64 = excluded.simhash_i64, minhash_blob = excluded.minhash_blob,
            band0 = excluded.band0, band1 = excluded.band1, band2 = excluded.band2, band3 = excluded.band3,
            storm_anchor_id = excluded.storm_anchor_id, storm_occurrence = excluded.storm_occurrence,
            storm_suppressed = excluded.storm_suppressed, thread_cluster_id = excluded.thread_cluster_id,
            stitch_reason = excluded.stitch_reason, vip_tier = excluded.vip_tier,
            urgency_score = excluded.urgency_score, sla_tier = excluded.sla_tier,
            sla_deadline_ms = excluded.sla_deadline_ms, noise_category = excluded.noise_category,
            noise_confidence_bps = excluded.noise_confidence_bps, auto_archived = excluded.auto_archived,
            effective_policy = excluded.effective_policy, tags_json = excluded.tags_json,
            routed_consumers_json = excluded.routed_consumers_json, matched_rules_json = excluded.matched_rules_json,
            evaluated_at_ms = excluded.evaluated_at_ms",
    )?
    .execute(params![
        ev.id,
        fp.simhash as i64,
        minhash_blob,
        i64::from(fp.bands[0]),
        i64::from(fp.bands[1]),
        i64::from(fp.bands[2]),
        i64::from(fp.bands[3]),
        storm.anchor_event_id,
        i64::from(storm.storm_occurrence),
        i64::from(disp.storm_suppressed),
        stitch.cluster_id,
        stitch.reason.as_str(),
        urgency.vip_tier.as_str(),
        i64::from(disp.urgency_score),
        final_sla_tier.as_str(),
        final_deadline,
        noise.category.as_str(),
        i64::from(noise.confidence_bps),
        i64::from(disp.auto_archive),
        disp.effective_policy,
        tags_json,
        consumers_json,
        rules_json,
        evaluated_at_ms,
    ])?;

    Ok(TriageVerdictRecord {
        event_id: ev.id,
        simhash_hex: format!("{:016x}", fp.simhash),
        storm_anchor_id: storm.anchor_event_id,
        storm_occurrence: storm.storm_occurrence,
        storm_suppressed: disp.storm_suppressed,
        thread_cluster_id: stitch.cluster_id,
        stitch_reason: stitch.reason.as_str().into(),
        vip_tier: urgency.vip_tier.as_str().into(),
        urgency_score: disp.urgency_score,
        sla_tier: final_sla_tier.as_str().into(),
        sla_deadline_ms: final_deadline,
        noise_category: noise.category.as_str().into(),
        noise_confidence_bps: noise.confidence_bps,
        auto_archived: disp.auto_archive,
        effective_policy: disp.effective_policy,
        tags: disp.tags,
        routed_consumers: disp.routed_consumers,
        matched_rules: rule_report.matched_rules,
        evaluated_at_ms,
    })
}

fn query_lsh_candidates(
    conn: &Connection,
    bands: [u16; 4],
    exclude_event_id: i64,
) -> rusqlite::Result<Vec<HistoricalFingerprint>> {
    let mut stmt = conn.prepare_cached(
        "SELECT tv.event_id, COALESCE(tv.storm_anchor_id, tv.event_id), i.source, i.conversation_id,
                i.received_at_ms, tv.simhash_i64, tv.minhash_blob, tv.storm_occurrence
         FROM triage_verdicts tv
         JOIN inbox_events i ON i.id = tv.event_id
         WHERE tv.event_id != ?5
           AND (tv.band0 = ?1 OR tv.band1 = ?2 OR tv.band2 = ?3 OR tv.band3 = ?4)
         ORDER BY tv.event_id DESC LIMIT 64",
    )?;
    let rows = stmt.query_map(
        params![
            i64::from(bands[0]),
            i64::from(bands[1]),
            i64::from(bands[2]),
            i64::from(bands[3]),
            exclude_event_id
        ],
        |r| {
            let blob: Vec<u8> = r.get(6)?;
            let minhash = SignalFingerprint::decode_minhash_blob(&blob)
                .unwrap_or([u32::MAX; super::simhash_minhash::MINHASH_PERMUTATIONS]);
            Ok(HistoricalFingerprint {
                event_id: r.get(0)?,
                anchor_event_id: r.get(1)?,
                source: r.get(2)?,
                conversation_id: r.get(3)?,
                received_at_ms: r.get(4)?,
                simhash: r.get::<_, i64>(5)? as u64,
                minhash,
                prior_storm_count: r.get::<_, i64>(7)?.max(1) as u32,
            })
        },
    )?;
    rows.collect()
}

fn persist_thread_stitch(
    tx: &Connection,
    ev: &InboxEvent,
    stitch: &super::thread_stitcher::StitchDecision,
) -> Result<()> {
    let existing = tx
        .prepare_cached(
            "SELECT cluster_id, canonical_title, root_event_id, latest_event_id, event_count,
                    anchors_json, sources_json, participants_json, updated_at_ms
             FROM triage_thread_clusters WHERE cluster_id = ?1",
        )?
        .query_row([&stitch.cluster_id], cluster_row)
        .optional()?;

    let mut anchors = existing.as_ref().map_or_else(Vec::new, |c| c.anchors.clone());
    let mut sources = existing.as_ref().map_or_else(Vec::new, |c| c.sources.clone());
    let mut participants = existing.as_ref().map_or_else(Vec::new, |c| c.participants.clone());
    let mut root_id = existing.as_ref().map_or(ev.id, |c| c.root_event_id.min(ev.id));
    let mut latest_id = existing.as_ref().map_or(ev.id, |c| c.latest_event_id.max(ev.id));
    let mut count = existing.as_ref().map_or(0_i64, |c| c.event_count);

    // Union-Find merge any secondary clusters bridged by shared anchors
    for sec_id in &stitch.merged_secondary_clusters {
        if let Some(sec) = tx
            .prepare_cached(
                "SELECT cluster_id, canonical_title, root_event_id, latest_event_id, event_count,
                        anchors_json, sources_json, participants_json, updated_at_ms
                 FROM triage_thread_clusters WHERE cluster_id = ?1",
            )?
            .query_row([sec_id], cluster_row)
            .optional()?
        {
            root_id = root_id.min(sec.root_event_id);
            latest_id = latest_id.max(sec.latest_event_id);
            count += sec.event_count;
            merge_unique(&mut anchors, &sec.anchors, 96);
            merge_unique(&mut sources, &sec.sources, 16);
            merge_unique(&mut participants, &sec.participants, 64);

            tx.execute(
                "UPDATE triage_verdicts SET thread_cluster_id = ?1 WHERE thread_cluster_id = ?2",
                params![stitch.cluster_id, sec_id],
            )?;
            tx.execute("DELETE FROM triage_thread_clusters WHERE cluster_id = ?1", [sec_id])?;
        }
    }

    // Check if this event was already counted on re-triage
    let already_in_cluster: bool = tx
        .query_row(
            "SELECT 1 FROM triage_verdicts WHERE event_id = ?1 AND thread_cluster_id = ?2",
            params![ev.id, stitch.cluster_id],
            |_| Ok(true),
        )
        .optional()?
        .unwrap_or(false);
    if !already_in_cluster {
        count += 1;
    }

    merge_unique(&mut anchors, &stitch.extracted_anchors, 96);
    merge_unique(&mut sources, std::slice::from_ref(&ev.source), 16);
    if let Some(p) = ev.event.sender_name.as_ref().or(ev.event.sender_id.as_ref()) {
        merge_unique(&mut participants, std::slice::from_ref(p), 64);
    }

    let updated_ms = ev.event.occurred_at_ms.unwrap_or(ev.received_at_ms).max(now_ms());
    tx.prepare_cached(
        "INSERT INTO triage_thread_clusters (
            cluster_id, canonical_title, root_event_id, latest_event_id, event_count,
            anchors_json, sources_json, participants_json, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
         ON CONFLICT(cluster_id) DO UPDATE SET
            canonical_title = excluded.canonical_title, root_event_id = excluded.root_event_id,
            latest_event_id = excluded.latest_event_id, event_count = excluded.event_count,
            anchors_json = excluded.anchors_json, sources_json = excluded.sources_json,
            participants_json = excluded.participants_json, updated_at_ms = excluded.updated_at_ms",
    )?
    .execute(params![
        stitch.cluster_id,
        stitch.canonical_title,
        root_id,
        latest_id,
        count.max(1),
        serde_json::to_string(&anchors).map_err(Error::internal)?,
        serde_json::to_string(&sources).map_err(Error::internal)?,
        serde_json::to_string(&participants).map_err(Error::internal)?,
        updated_ms,
    ])?;
    Ok(())
}

fn merge_unique(dst: &mut Vec<String>, items: &[String], cap: usize) {
    for item in items {
        if !item.is_empty() && !dst.contains(item) && dst.len() < cap {
            dst.push(item.clone());
        }
    }
}

fn load_recent_clusters_conn(
    conn: &Connection,
    limit: i64,
) -> rusqlite::Result<Vec<StitchedThreadCluster>> {
    let mut stmt = conn.prepare_cached(
        "SELECT cluster_id, canonical_title, root_event_id, latest_event_id, event_count,
                anchors_json, sources_json, participants_json, updated_at_ms
         FROM triage_thread_clusters ORDER BY updated_at_ms DESC LIMIT ?1",
    )?;
    stmt.query_map([limit], cluster_row)?.collect()
}

fn load_vip_profiles_conn(conn: &Connection) -> rusqlite::Result<Vec<VipProfile>> {
    let mut stmt = conn.prepare_cached(
        "SELECT pattern, match_kind, vip_tier, score_delta, notes, updated_at_ms
         FROM triage_vip_profiles ORDER BY pattern ASC",
    )?;
    stmt.query_map([], |r| {
        let kind_s: String = r.get(1)?;
        let tier_s: String = r.get(2)?;
        Ok(VipProfile {
            pattern: r.get(0)?,
            match_kind: VipMatchKind::from_str_lossy(&kind_s),
            vip_tier: VipTier::from_str_lossy(&tier_s),
            score_delta: r.get(3)?,
            notes: r.get(4)?,
            updated_at_ms: r.get(5)?,
        })
    })?
    .collect()
}

fn load_compiled_rules_conn(conn: &Connection) -> Result<CompiledRuleSet> {
    let mut stmt = conn.prepare_cached(
        "SELECT dsl_source FROM triage_dsl_rules WHERE enabled != 0 ORDER BY priority DESC, rule_name ASC",
    )?;
    let sources = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    if sources.is_empty() {
        return Ok(CompiledRuleSet::default());
    }
    let joined = sources.join("\n\n");
    compile_rules_dsl(&joined).map_err(Error::internal)
}

fn render_canonical_rule_dsl(ast: &super::rules_lexer_ast::RoutingRuleAst) -> String {
    let expr_str = render_expr(&ast.condition);
    let acts: Vec<String> = ast
        .actions
        .iter()
        .map(|a| match a {
            super::rules_lexer_ast::RuleAction::SetPolicy(p) => format!("set_policy(\"{p}\")"),
            super::rules_lexer_ast::RuleAction::SetSla(s) => format!("set_sla(\"{s}\")"),
            super::rules_lexer_ast::RuleAction::SetSlaWindowMs(ms) => format!("sla_window({ms}ms)"),
            super::rules_lexer_ast::RuleAction::AddTag(t) => format!("add_tag(\"{t}\")"),
            super::rules_lexer_ast::RuleAction::RouteConsumer(c) => format!("route(\"{c}\")"),
            super::rules_lexer_ast::RuleAction::SetAutoArchive(b) => format!("auto_archive({b})"),
            super::rules_lexer_ast::RuleAction::SetStormSuppressed(b) => format!("suppress_storm({b})"),
            super::rules_lexer_ast::RuleAction::BoostScore(d) => format!("boost_score({d})"),
            super::rules_lexer_ast::RuleAction::StopProcessing => "stop".into(),
        })
        .collect();
    format!(
        "rule \"{}\" priority {} enabled {} when {} then {};",
        ast.name.replace('"', "\\\""),
        ast.priority,
        ast.enabled,
        expr_str,
        acts.join(", ")
    )
}

fn render_expr(expr: &super::rules_lexer_ast::Expr) -> String {
    use super::rules_lexer_ast::Expr;
    match expr {
        Expr::ConstBool { value } => value.to_string(),
        Expr::FieldTruthy { field } => field.display_name(),
        Expr::Not { inner } => format!("not ({})", render_expr(inner)),
        Expr::And { left, right } => format!("({} and {})", render_expr(left), render_expr(right)),
        Expr::Or { left, right } => format!("({} or {})", render_expr(left), render_expr(right)),
        Expr::Compare { field, cmp, rhs } => {
            format!("{} {} {}", field.display_name(), cmp.symbol(), render_lit(rhs))
        }
    }
}

fn render_lit(lit: &super::rules_lexer_ast::DslLiteral) -> String {
    use super::rules_lexer_ast::DslLiteral;
    match lit {
        DslLiteral::Str(s) => format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")),
        DslLiteral::Int(n) => n.to_string(),
        DslLiteral::Bool(b) => b.to_string(),
        DslLiteral::DurationMs(ms) => format!("{ms}ms"),
        DslLiteral::Null => "null".into(),
        DslLiteral::List(items) => {
            let parts: Vec<String> = items.iter().map(render_lit).collect();
            format!("[{}]", parts.join(", "))
        }
    }
}

fn verdict_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TriageVerdictRecord> {
    let sim_i64: i64 = row.get(1)?;
    let tags_s: String = row.get(15)?;
    let cons_s: String = row.get(16)?;
    let rules_s: String = row.get(17)?;
    Ok(TriageVerdictRecord {
        event_id: row.get(0)?,
        simhash_hex: format!("{:016x}", sim_i64 as u64),
        storm_anchor_id: row.get(2)?,
        storm_occurrence: row.get::<_, i64>(3)?.max(1) as u32,
        storm_suppressed: row.get::<_, i64>(4)? != 0,
        thread_cluster_id: row.get(5)?,
        stitch_reason: row.get(6)?,
        vip_tier: row.get(7)?,
        urgency_score: row.get::<_, i64>(8)?.clamp(0, 100) as u8,
        sla_tier: row.get(9)?,
        sla_deadline_ms: row.get(10)?,
        noise_category: row.get(11)?,
        noise_confidence_bps: row.get::<_, i64>(12)?.clamp(0, 10_000) as u16,
        auto_archived: row.get::<_, i64>(13)? != 0,
        effective_policy: row.get(14)?,
        tags: serde_json::from_str(&tags_s).unwrap_or_default(),
        routed_consumers: serde_json::from_str(&cons_s).unwrap_or_default(),
        matched_rules: serde_json::from_str(&rules_s).unwrap_or_default(),
        evaluated_at_ms: row.get(18)?,
    })
}

fn cluster_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<StitchedThreadCluster> {
    let anc: String = row.get(5)?;
    let src: String = row.get(6)?;
    let part: String = row.get(7)?;
    Ok(StitchedThreadCluster {
        cluster_id: row.get(0)?,
        canonical_title: row.get(1)?,
        root_event_id: row.get(2)?,
        latest_event_id: row.get(3)?,
        event_count: row.get(4)?,
        anchors: serde_json::from_str(&anc).unwrap_or_default(),
        sources: serde_json::from_str(&src).unwrap_or_default(),
        participants: serde_json::from_str(&part).unwrap_or_default(),
        updated_at_ms: row.get(8)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NewEvent;
    use serde_json::{Map, json};

    #[tokio::test]
    async fn end_to_end_triage_pipeline_stitches_cross_channel_suppresses_storms_and_applies_dsl() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        db.upsert_vip_profile(VipProfile {
            pattern: "cto@aumnertic.top".into(),
            match_kind: VipMatchKind::ExactId,
            vip_tier: VipTier::Executive,
            score_delta: None,
            notes: "CTO".into(),
            updated_at_ms: 0,
        })
        .await
        .unwrap();

        db.install_dsl_stylesheet(
            r#"
            rule "contest-fasttrack" priority 90
            when body icontains_any ["报名表", "AUMN-200"] and not storm.suppressed
            then set_policy("priority"), add_tag("contest_ops"), route("hook-urgent");
            "#
            .into(),
        )
        .await
        .unwrap();

        // Event 1: Email from CTO referencing AUMN-200
        db.ingest(
            "email".into(),
            NewEvent {
                external_id: Some("<root-200@aumnertic.top>".into()),
                conversation_id: Some("<root-200@aumnertic.top>".into()),
                chat_type: "single".into(),
                sender_id: Some("cto@aumnertic.top".into()),
                sender_name: Some("CTO".into()),
                title: Some("AUMN-200 报名表截止核对".into()),
                body: "请在今晚 21:00 前完成 AUMN-200 报名表核对。".into(),
                occurred_at_ms: Some(1_796_000_000_000),
                meta: Map::new(),
                conversation_title: None,
            },
            "{}".into(),
        )
        .await
        .unwrap();

        // Event 2: Slack message referencing AUMN-200 (cross-channel stitch!)
        db.ingest(
            "slack".into(),
            NewEvent {
                external_id: Some("Ev-200-a".into()),
                conversation_id: Some("C01OPS".into()),
                chat_type: "channel".into(),
                sender_id: Some("U02BOB".into()),
                sender_name: Some("Bob".into()),
                title: None,
                body: "Working on AUMN-200 checklist right now.".into(),
                occurred_at_ms: Some(1_796_000_010_000),
                meta: Map::new(),
                conversation_title: Some("ops".into()),
            },
            "{}".into(),
        )
        .await
        .unwrap();

        // Event 3 & 4: Duplicate alert storm pair
        for (idx, trace) in [(3, "550e8400-e29b-41d4-a716-446655440000"), (4, "111e8400-e29b-41d4-a716-446655449999")] {
            db.ingest(
                "custom".into(),
                NewEvent {
                    external_id: Some(format!("alert-{idx}")),
                    conversation_id: Some("mon".into()),
                    chat_type: "system".into(),
                    title: Some("CPU Load High on worker-03".into()),
                    body: format!("2026-12-25T10:0{idx}:00Z trace={trace} CPU load exceeded 95% threshold"),
                    occurred_at_ms: Some(1_796_000_020_000),
                    ..Default::default()
                },
                "{}".into(),
            )
            .await
            .unwrap();
        }

        // Event 5: Bulk marketing newsletter
        let mut news_meta = Map::new();
        news_meta.insert("list_unsubscribe".into(), json!("<mailto:unsub@promo.example>"));
        db.ingest(
            "email".into(),
            NewEvent {
                external_id: Some("<news-5@promo.example>".into()),
                conversation_id: Some("<news-5@promo.example>".into()),
                chat_type: "channel".into(),
                sender_id: Some("marketing@promo.example".into()),
                title: Some("Exclusive discount 50% off!".into()),
                body: "Limited time offer — shop now or click here to unsubscribe.".into(),
                meta: news_meta,
                ..Default::default()
            },
            "{}".into(),
        )
        .await
        .unwrap();

        let report = db
            .triage_evaluate_batch(TriageEvaluateRequest::default())
            .await
            .unwrap();
        assert_eq!(report.evaluated_count, 5);
        assert_eq!(report.storm_suppressed_count, 1);
        assert_eq!(report.auto_archived_count, 1);
        assert!(report.break_glass_count >= 1);

        // Verify Event 1 (Email) and Event 2 (Slack) stitched into the SAME cross-channel thread cluster!
        let v1 = db.get_triage_verdict(1).await.unwrap();
        let v2 = db.get_triage_verdict(2).await.unwrap();
        assert_eq!(v1.thread_cluster_id, v2.thread_cluster_id);
        assert_eq!(v1.routed_consumers, vec!["hook-urgent"]);
        assert!(v1.tags.contains(&"contest_ops".to_owned()));

        let detail = db.get_thread_cluster_detail(v1.thread_cluster_id).await.unwrap();
        assert_eq!(detail.events.len(), 2);
        assert_eq!(detail.cluster.sources.len(), 2);

        let storms = db.list_active_storms(None).await.unwrap();
        assert_eq!(storms.len(), 1);
        assert_eq!(storms[0].anchor_event_id, 3);
    }
}
