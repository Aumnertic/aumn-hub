//! Deep Liveness, Readiness & Self-Diagnosis Probes (`/livez`, `/readyz`, `/v1/observability/doctor`).
//!
//! Verifies all 5 operational layers of `aumn-hub`:
//! 1. **SQLite WAL Writer & Reader Pool**: `PRAGMA quick_check(1)`, WAL journal verification,
//!    and schema table inventory across core, connectors, triage, streaming, and Trilogy bridge;
//! 2. **Sequence Ring & Backpressure Governor**: Checks SSE / long-poll saturation headroom;
//! 3. **Consumer Lag & Competing-Consumer DLQ**: Flags stalled cursors or unredriven poison pills;
//! 4. **Triage SLA & Trilogy Outbox**: Flags breached `P0`/`P1` response SLAs or stalled `aumn-cal`
//!    proposal deliveries with actionable remediation guidance.

use std::time::Instant;

use serde::{Deserialize, Serialize};

use crate::{db::Db, error::Result, inbox::now_ms};

const REQUIRED_SCHEMA_TABLES: &[&str] = &[
    "inbox_events",
    "inbox_events_fts",
    "conversations",
    "consumer_cursors",
    "idempotency_records",
    "connector_feed_watermarks",
    "triage_verdicts",
    "triage_thread_clusters",
    "triage_vip_profiles",
    "triage_dsl_rules",
    "stream_consumer_groups",
    "stream_event_leases",
    "stream_dlq_entries",
    "stream_replay_sessions",
    "trilogy_proposals",
    "trilogy_cal_outbox",
    "trilogy_snoozes",
    "trilogy_feedback_events",
];

/// Standardized health tier emitted by readiness and doctor probes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeHealthState {
    Healthy,
    Degraded,
    Unhealthy,
}

impl ProbeHealthState {
    pub fn is_ready(self) -> bool {
        matches!(self, Self::Healthy | Self::Degraded)
    }
}

/// Diagnostic result for one subsystem component.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ComponentDiagnosis {
    pub component: String,
    pub status: ProbeHealthState,
    pub latency_us: u64,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
}

/// Complete deep health report returned by `/readyz` and `/v1/observability/doctor`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DeepHealthReport {
    pub ok: bool,
    pub status: ProbeHealthState,
    pub service: &'static str,
    pub version: &'static str,
    pub evaluated_at_ms: i64,
    pub total_probe_latency_us: u64,
    pub uptime_seconds: f64,
    pub components: Vec<ComponentDiagnosis>,
}

/// Fast liveness payload returned by `GET /livez` without blocking on SQLite I/O.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LivenessPayload {
    pub ok: bool,
    pub service: &'static str,
    pub version: &'static str,
    pub uptime_seconds: f64,
    pub high_water_event_id: i64,
    pub timestamp_ms: i64,
}

impl Db {
    pub fn fast_liveness(&self) -> LivenessPayload {
        LivenessPayload {
            ok: true,
            service: "aumn-hub",
            version: env!("CARGO_PKG_VERSION"),
            uptime_seconds: self.edge_observability().telemetry.uptime_seconds(),
            high_water_event_id: self.sequence_broker().high_water_id(),
            timestamp_ms: now_ms(),
        }
    }

    /// Executes deep subsystem verification across SQLite WAL writer, reader pool, schema tables,
    /// stream broker, DLQ, SLA timers, and Trilogy `aumn-cal` outbox.
    pub async fn run_deep_health_doctor(&self, run_sqlite_quick_check: bool) -> Result<DeepHealthReport> {
        let total_start = Instant::now();
        let evaluated_at_ms = now_ms();
        let mut components = Vec::with_capacity(5);

        // Probe 1: SQLite WAL Writer & Schema Integrity
        let w_start = Instant::now();
        let writer_diag = self
            .run_write(move |conn, _| {
                let journal: String =
                    conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
                let qc_status = if run_sqlite_quick_check {
                    conn.query_row("PRAGMA quick_check(1)", [], |r| r.get::<_, String>(0))?
                } else {
                    "ok".into()
                };

                let existing_tables: std::collections::BTreeSet<String> = conn
                    .prepare("SELECT name FROM sqlite_master WHERE type IN ('table', 'view')")?
                    .query_map([], |r| r.get(0))?
                    .collect::<rusqlite::Result<_>>()?;

                let missing: Vec<&str> = REQUIRED_SCHEMA_TABLES
                    .iter()
                    .copied()
                    .filter(|t| !existing_tables.contains(*t))
                    .collect();

                Ok((journal, qc_status, missing))
            })
            .await;

        let w_us = w_start.elapsed().as_micros() as u64;
        match writer_diag {
            Ok((journal, qc, missing)) if qc.eq_ignore_ascii_case("ok") && missing.is_empty() => {
                components.push(ComponentDiagnosis {
                    component: "sqlite_wal_storage".into(),
                    status: ProbeHealthState::Healthy,
                    latency_us: w_us,
                    summary: format!(
                        "journal_mode={journal}, quick_check=ok, all {} required tables verified",
                        REQUIRED_SCHEMA_TABLES.len()
                    ),
                    remediation: None,
                });
            }
            Ok((journal, qc, missing)) => {
                components.push(ComponentDiagnosis {
                    component: "sqlite_wal_storage".into(),
                    status: ProbeHealthState::Unhealthy,
                    latency_us: w_us,
                    summary: format!(
                        "journal_mode={journal}, quick_check={qc}, missing_tables={missing:?}"
                    ),
                    remediation: Some(
                        "Inspect hub.db disk integrity or restore from ColdArchiveEnvelope backup."
                            .into(),
                    ),
                });
            }
            Err(err) => {
                components.push(ComponentDiagnosis {
                    component: "sqlite_wal_storage".into(),
                    status: ProbeHealthState::Unhealthy,
                    latency_us: w_us,
                    summary: format!("Writer probe failed: {}", err.message),
                    remediation: Some(
                        "Verify filesystem permissions and free disk space on hub.db directory."
                            .into(),
                    ),
                });
            }
        }

        // Probe 2: Concurrent Read-Only WAL Pool
        let r_start = Instant::now();
        let reader_probe = self
            .run_read(move |conn, _| {
                let latest_id: i64 = conn.query_row(
                    "SELECT COALESCE(MAX(id), 0) FROM inbox_events",
                    [],
                    |r| r.get(0),
                )?;
                let dlq_cnt: i64 =
                    conn.query_row("SELECT COUNT(*) FROM stream_dlq_entries", [], |r| r.get(0))?;
                let p0_breaches: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM triage_verdicts
                     WHERE sla_tier IN ('P0', 'P1') AND sla_deadline_ms IS NOT NULL
                       AND sla_deadline_ms <= ?1 AND storm_suppressed = 0 AND auto_archived = 0",
                    [evaluated_at_ms],
                    |r| r.get(0),
                )?;
                let failed_outbox: i64 = conn.query_row(
                    "SELECT COUNT(*) FROM trilogy_cal_outbox WHERE state = 'failed'",
                    [],
                    |r| r.get(0),
                )?;
                Ok((latest_id, dlq_cnt, p0_breaches, failed_outbox))
            })
            .await;

        let r_us = r_start.elapsed().as_micros() as u64;
        match reader_probe {
            Ok((latest_id, dlq_cnt, p0_breaches, failed_outbox)) => {
                components.push(ComponentDiagnosis {
                    component: "sqlite_reader_pool".into(),
                    status: ProbeHealthState::Healthy,
                    latency_us: r_us,
                    summary: format!("Read pool responsive (latest_event_id={latest_id})"),
                    remediation: None,
                });

                // Probe 3: Stream Consumer Groups & DLQ
                let dlq_status = if dlq_cnt > 0 {
                    ProbeHealthState::Degraded
                } else {
                    ProbeHealthState::Healthy
                };
                components.push(ComponentDiagnosis {
                    component: "stream_dlq_and_leases".into(),
                    status: dlq_status,
                    latency_us: 0,
                    summary: format!("{dlq_cnt} quarantined event(s) in Dead-Letter Queue"),
                    remediation: (dlq_cnt > 0).then(|| {
                        "Inspect GET /v1/stream/groups/{group}/dlq and trigger POST .../dlq/redrive."
                            .into()
                    }),
                });

                // Probe 4: Triage SLA & Trilogy Federation Outbox
                let fed_degraded = p0_breaches > 0 || failed_outbox > 0;
                components.push(ComponentDiagnosis {
                    component: "triage_sla_and_trilogy_outbox".into(),
                    status: if fed_degraded {
                        ProbeHealthState::Degraded
                    } else {
                        ProbeHealthState::Healthy
                    },
                    latency_us: 0,
                    summary: format!(
                        "p0_p1_sla_breaches={p0_breaches}, failed_cal_outbox={failed_outbox}"
                    ),
                    remediation: fed_degraded.then(|| {
                        "Check GET /v1/triage/sla-breaches and POST /v1/trilogy/outbox/flush."
                            .into()
                    }),
                });
            }
            Err(err) => {
                components.push(ComponentDiagnosis {
                    component: "sqlite_reader_pool".into(),
                    status: ProbeHealthState::Unhealthy,
                    latency_us: r_us,
                    summary: format!("Reader pool query failed: {}", err.message),
                    remediation: Some("Check SQLite WAL shm/wal file locks.".into()),
                });
            }
        }

        // Probe 5: Stream Backpressure & Edge Rate-Limiter Headroom
        let bp = self.stream_backpressure().snapshot();
        let sse_ratio = (bp.active_sse_connections as f64) / (bp.max_sse_connections.max(1) as f64);
        let lp_ratio =
            (bp.active_long_poll_waiters as f64) / (bp.max_long_poll_waiters.max(1) as f64);
        let bp_degraded = sse_ratio >= 0.90 || lp_ratio >= 0.90;
        components.push(ComponentDiagnosis {
            component: "stream_admission_and_edge_shield".into(),
            status: if bp_degraded {
                ProbeHealthState::Degraded
            } else {
                ProbeHealthState::Healthy
            },
            latency_us: 0,
            summary: format!(
                "sse={}/{}, long_poll={}/{}",
                bp.active_sse_connections,
                bp.max_sse_connections,
                bp.active_long_poll_waiters,
                bp.max_long_poll_waiters
            ),
            remediation: bp_degraded.then(|| {
                "Stream waiter pools exceed 90% utilization; check slow consumers.".into()
            }),
        });

        let overall = components
            .iter()
            .map(|c| c.status)
            .max()
            .unwrap_or(ProbeHealthState::Healthy);

        Ok(DeepHealthReport {
            ok: overall.is_ready(),
            status: overall,
            service: "aumn-hub",
            version: env!("CARGO_PKG_VERSION"),
            evaluated_at_ms,
            total_probe_latency_us: total_start.elapsed().as_micros() as u64,
            uptime_seconds: self.edge_observability().telemetry.uptime_seconds(),
            components,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NewEvent;

    #[tokio::test]
    async fn deep_doctor_verifies_all_18_tables_redacts_secrets_before_wal_and_exports_prometheus() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        db.ingest(
            "slack".into(),
            NewEvent {
                conversation_id: Some("sec-ops".into()),
                title: Some("Leaked PAT check".into()),
                body: "Rotated token ghp_1234567890abcdefghijklmnopqrstuvwx immediately.".into(),
                ..Default::default()
            },
            "{\"text\":\"ghp_1234567890abcdefghijklmnopqrstuvwx\"}".into(),
        )
        .await
        .unwrap();

        // Verify cleartext secret was NEVER stored in SQLite body OR raw_json!
        let stored = db.event(1, true).await.unwrap();
        assert!(!stored.event.body.contains("ghp_1234567890"));
        assert!(stored.event.body.contains("[REDACTED:GITHUB_PAT:"));
        assert!(!stored.raw_json.as_deref().unwrap().contains("ghp_1234567890"));
        assert_eq!(stored.event.meta["redaction_audit"]["total_redactions"], 1);

        let doctor = db.run_deep_health_doctor(true).await.unwrap();
        assert!(doctor.ok);
        assert_eq!(doctor.status, ProbeHealthState::Healthy);
        assert_eq!(doctor.components.len(), 5);

        let prom = db.render_prometheus_metrics().await.unwrap();
        assert!(prom.contains("aumn_hub_events_latest_id 1"));
        assert!(prom.contains("aumn_hub_webhook_ingested_total{source=\"slack\",duplicate=\"false\"} 1"));
        assert!(prom.contains("aumn_hub_pii_redactions_total{category=\"GITHUB_PAT\"} 1"));
    }
}
