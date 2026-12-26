//! Tamper-Evident SHA-256 Hash-Chained Edge Security & Lifecycle Audit Ledger.
//!
//! Records security-relevant edge events (webhook authentication failures, replay-nonce blocks,
//! token-bucket rate-limit throttles, pre-storage secret/PII redaction detections, retention
//! compactions, and cold-archive exports) into an append-only SQLite table (`edge_audit_ledger`)
//! where every row commits `entry_hash = SHA-256(prev_hash || seq || timestamp_ms || kind || actor || detail_json)`.
//!
//! Exposes cryptographic chain verification (`verify_audit_ledger_chain`) so operators or
//! automated patrols can detect any out-of-band row deletion or tampering in `hub.db`.

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, now_ms},
};

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub(crate) const EDGE_OBSERVABILITY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS edge_audit_ledger (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    recorded_at_ms INTEGER NOT NULL,
    category       TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('info', 'warn', 'high', 'critical')),
    source         TEXT NOT NULL,
    actor          TEXT NOT NULL,
    summary        TEXT NOT NULL,
    detail_json    TEXT NOT NULL DEFAULT '{}',
    prev_hash_hex  TEXT NOT NULL,
    entry_hash_hex TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_edge_audit_time ON edge_audit_ledger(recorded_at_ms DESC);
CREATE INDEX IF NOT EXISTS idx_edge_audit_cat ON edge_audit_ledger(category, seq DESC);
";

/// Severity classification of an immutable edge audit event.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Info,
    Warn,
    High,
    Critical,
}

impl AuditSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// Input specification for appending a new hash-chained security/lifecycle entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewAuditEntry {
    pub category: String,
    pub severity: AuditSeverity,
    pub source: String,
    pub actor: String,
    pub summary: String,
    #[serde(default = "empty_obj")]
    pub detail: Value,
}

fn empty_obj() -> Value {
    json!({})
}

/// Persisted row returned from `edge_audit_ledger`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditLedgerRecord {
    pub seq: i64,
    pub recorded_at_ms: i64,
    pub category: String,
    pub severity: String,
    pub source: String,
    pub actor: String,
    pub summary: String,
    pub detail: Value,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

/// Cryptographic integrity report produced by [`Db::verify_audit_ledger_chain`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditChainVerification {
    pub intact: bool,
    pub verified_entries: usize,
    pub head_seq: i64,
    pub head_hash_hex: String,
    pub broken_at_seq: Option<i64>,
    pub failure_reason: Option<String>,
}

/// Computes the deterministic SHA-256 link digest over canonical fields of an audit ledger row.
#[allow(clippy::too_many_arguments)]
pub fn compute_audit_entry_hash(
    prev_hash_hex: &str,
    recorded_at_ms: i64,
    category: &str,
    severity: &str,
    source: &str,
    actor: &str,
    summary: &str,
    detail_json: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prev_hash_hex.as_bytes());
    hasher.update([0u8]);
    hasher.update(recorded_at_ms.to_le_bytes());
    hasher.update([0u8]);
    hasher.update(category.as_bytes());
    hasher.update([0u8]);
    hasher.update(severity.as_bytes());
    hasher.update([0u8]);
    hasher.update(source.as_bytes());
    hasher.update([0u8]);
    hasher.update(actor.as_bytes());
    hasher.update([0u8]);
    hasher.update(summary.as_bytes());
    hasher.update([0u8]);
    hasher.update(detail_json.as_bytes());
    hex::encode(hasher.finalize())
}

pub(crate) fn append_audit_in_tx(
    tx: &Connection,
    entry: &NewAuditEntry,
    recorded_at_ms: i64,
) -> Result<AuditLedgerRecord> {
    let prev_hash: String = tx
        .query_row(
            "SELECT entry_hash_hex FROM edge_audit_ledger ORDER BY seq DESC LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| GENESIS_PREV_HASH.to_owned());

    let detail_json = serde_json::to_string(&entry.detail).map_err(Error::internal)?;
    let sev = entry.severity.as_str();
    let entry_hash = compute_audit_entry_hash(
        &prev_hash,
        recorded_at_ms,
        &entry.category,
        sev,
        &entry.source,
        &entry.actor,
        &entry.summary,
        &detail_json,
    );

    tx.prepare_cached(
        "INSERT INTO edge_audit_ledger (
            recorded_at_ms, category, severity, source, actor, summary, detail_json, prev_hash_hex, entry_hash_hex
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
    )?
    .execute(params![
        recorded_at_ms,
        entry.category,
        sev,
        entry.source,
        entry.actor,
        entry.summary,
        detail_json,
        prev_hash,
        entry_hash,
    ])?;

    let seq = tx.last_insert_rowid();
    Ok(AuditLedgerRecord {
        seq,
        recorded_at_ms,
        category: entry.category.clone(),
        severity: sev.into(),
        source: entry.source.clone(),
        actor: entry.actor.clone(),
        summary: entry.summary.clone(),
        detail: entry.detail.clone(),
        prev_hash_hex: prev_hash,
        entry_hash_hex: entry_hash,
    })
}

impl Db {
    /// Appends a tamper-evident hash-chained security or lifecycle event to `edge_audit_ledger`.
    pub async fn append_audit_event(&self, entry: NewAuditEntry) -> Result<AuditLedgerRecord> {
        if entry.category.trim().is_empty() || entry.summary.trim().is_empty() {
            return Err(Error::bad_request(
                "Audit entry requires nonempty category and summary",
            ));
        }
        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let rec = append_audit_in_tx(&tx, &entry, now)?;
            tx.commit()?;
            Ok(rec)
        })
        .await
    }

    pub async fn list_audit_events(
        &self,
        category: Option<String>,
        limit: Option<u32>,
    ) -> Result<Vec<AuditLedgerRecord>> {
        let cap = check_limit(limit, 50)?;
        self.run_read(move |conn, _| {
            let rows: Vec<AuditLedgerRecord> = if let Some(cat) = category.filter(|c| !c.is_empty()) {
                conn.prepare_cached(
                    "SELECT seq, recorded_at_ms, category, severity, source, actor, summary,
                            detail_json, prev_hash_hex, entry_hash_hex
                     FROM edge_audit_ledger
                     WHERE category = ?1
                     ORDER BY seq DESC LIMIT ?2",
                )?
                .query_map(params![cat, cap as i64], audit_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
            } else {
                conn.prepare_cached(
                    "SELECT seq, recorded_at_ms, category, severity, source, actor, summary,
                            detail_json, prev_hash_hex, entry_hash_hex
                     FROM edge_audit_ledger
                     ORDER BY seq DESC LIMIT ?1",
                )?
                .query_map([cap as i64], audit_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?
            };
            Ok(rows)
        })
        .await
    }

    /// Walks the entire `edge_audit_ledger` from genesis (`seq = 1`) through the head row,
    /// verifying contiguous sequence linkage, `prev_hash_hex` continuity, and `entry_hash_hex`
    /// SHA-256 integrity.
    pub async fn verify_audit_ledger_chain(&self) -> Result<AuditChainVerification> {
        self.run_read(|conn, _| {
            let mut stmt = conn.prepare_cached(
                "SELECT seq, recorded_at_ms, category, severity, source, actor, summary,
                        detail_json, prev_hash_hex, entry_hash_hex
                 FROM edge_audit_ledger
                 ORDER BY seq ASC",
            )?;
            let mut rows = stmt.query([])?;

            let mut expected_prev = GENESIS_PREV_HASH.to_owned();
            let mut expected_seq = 1_i64;
            let mut verified = 0usize;
            let mut head_seq = 0_i64;

            while let Some(r) = rows.next()? {
                let seq: i64 = r.get(0)?;
                let ts: i64 = r.get(1)?;
                let cat: String = r.get(2)?;
                let sev: String = r.get(3)?;
                let src: String = r.get(4)?;
                let act: String = r.get(5)?;
                let sum: String = r.get(6)?;
                let det: String = r.get(7)?;
                let prev_h: String = r.get(8)?;
                let entry_h: String = r.get(9)?;

                if seq != expected_seq {
                    return Ok(AuditChainVerification {
                        intact: false,
                        verified_entries: verified,
                        head_seq: seq,
                        head_hash_hex: entry_h,
                        broken_at_seq: Some(seq),
                        failure_reason: Some(format!(
                            "Sequence gap detected: expected seq {expected_seq}, found {seq}"
                        )),
                    });
                }

                if prev_h != expected_prev {
                    return Ok(AuditChainVerification {
                        intact: false,
                        verified_entries: verified,
                        head_seq: seq,
                        head_hash_hex: entry_h,
                        broken_at_seq: Some(seq),
                        failure_reason: Some("prev_hash_hex link mismatch".into()),
                    });
                }

                let recomputed =
                    compute_audit_entry_hash(&prev_h, ts, &cat, &sev, &src, &act, &sum, &det);
                if recomputed != entry_h {
                    return Ok(AuditChainVerification {
                        intact: false,
                        verified_entries: verified,
                        head_seq: seq,
                        head_hash_hex: entry_h,
                        broken_at_seq: Some(seq),
                        failure_reason: Some("entry_hash_hex content digest mismatch".into()),
                    });
                }

                expected_prev = entry_h;
                expected_seq += 1;
                head_seq = seq;
                verified += 1;
            }

            Ok(AuditChainVerification {
                intact: true,
                verified_entries: verified,
                head_seq,
                head_hash_hex: expected_prev,
                broken_at_seq: None,
                failure_reason: None,
            })
        })
        .await
    }
}

fn audit_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditLedgerRecord> {
    let det_s: String = r.get(7)?;
    Ok(AuditLedgerRecord {
        seq: r.get(0)?,
        recorded_at_ms: r.get(1)?,
        category: r.get(2)?,
        severity: r.get(3)?,
        source: r.get(4)?,
        actor: r.get(5)?,
        summary: r.get(6)?,
        detail: serde_json::from_str(&det_s).unwrap_or_else(|_| json!({})),
        prev_hash_hex: r.get(8)?,
        entry_hash_hex: r.get(9)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hash_chained_audit_ledger_verifies_intact_and_detects_sql_tampering() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        for idx in 1..=3 {
            db.append_audit_event(NewAuditEntry {
                category: "webhook_security".into(),
                severity: AuditSeverity::Warn,
                source: "github".into(),
                actor: "edge_shield".into(),
                summary: format!("Audit checkpoint #{idx}"),
                detail: json!({ "idx": idx }),
            })
            .await
            .unwrap();
        }

        let ok_ver = db.verify_audit_ledger_chain().await.unwrap();
        assert!(ok_ver.intact);
        assert_eq!(ok_ver.verified_entries, 3);

        // Simulate out-of-band SQLite tampering on row 2
        db.run_write(|conn, _| {
            conn.execute(
                "UPDATE edge_audit_ledger SET summary = 'tampered!' WHERE seq = 2",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();

        let bad_ver = db.verify_audit_ledger_chain().await.unwrap();
        assert!(!bad_ver.intact);
        assert_eq!(bad_ver.broken_at_seq, Some(2));
    }
}
