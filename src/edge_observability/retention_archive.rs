//! Policy-Driven Retention Compaction & Authenticated AES-256-CBC + HMAC-SHA256 Cold-Archive Exporter.
//!
//! Keeps `hub.db` compact and fast over years of 24/7 operation without losing historical signals:
//! 1. **Safety-First Retention Planner**: Applies distinct retention windows per conversation
//!    policy (`mute` = 7d, `digest_only` = 30d, `normal` = 90d, `priority` = 365d) while NEVER
//!    evicting events above any active `consumer_cursors` or `stream_consumer_groups` watermark,
//!    and NEVER evicting events with active SLA timers or pending `trilogy_proposals`;
//! 2. **Encrypt-then-MAC Cold-Archive Bundle (`AUMN-COLD-ARCHIVE-V1`)**:
//!    - Derives domain-separated 256-bit Encryption Key ($K_{\text{enc}}$) and 256-bit MAC Key
//!      ($K_{\text{mac}}$) from master secret + per-bundle salt via HMAC-SHA256 HKDF-Expand;
//!    - Encrypts NDJSON event records with `AES-256-CBC` (PKCS#7 padding);
//!    - Authenticates `(format_version || salt || iv || meta_header || ciphertext)` with
//!      constant-time `HMAC-SHA256` verified *prior* to PKCS#7 decryption (eliminating padding-oracle attacks!).

use aes::Aes256;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use base64::{Engine, engine::general_purpose::STANDARD};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    auth::equal,
    db::Db,
    error::{Error, Result},
    inbox::{event_row, now_ms},
    types::InboxEvent,
};

pub const ARCHIVE_FORMAT_VERSION: &str = "AUMN-COLD-ARCHIVE-V1";
const DAY_MS: i64 = 86_400_000;

const RAW_EVENT_COLS_WITH_RAW: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal'), i.raw_json";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";

/// Policy-tiered retention configuration for `POST /v1/observability/retention/compact`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetentionPolicyConfig {
    #[serde(default = "default_mute_days")]
    pub mute_ttl_days: u32,
    #[serde(default = "default_digest_days")]
    pub digest_only_ttl_days: u32,
    #[serde(default = "default_normal_days")]
    pub normal_ttl_days: u32,
    #[serde(default = "default_priority_days")]
    pub priority_ttl_days: u32,
    /// Maximum rows compacted in a single Immediate transaction (`1..=5_000`, default `500`).
    #[serde(default = "default_batch_limit")]
    pub max_delete_batch: usize,
    /// Protect unread events above the minimum active `consumer_cursors` / `stream_consumer_groups` floor.
    #[serde(default = "default_true")]
    pub protect_unconsumed_cursors: bool,
    /// Compute exact eligible rows and cold-archive bundle without deleting from SQLite.
    #[serde(default)]
    pub dry_run: bool,
    /// Optional passphrase/key material (>= 16 chars) to emit an encrypted [`ColdArchiveEnvelope`]
    /// containing all compacted events before deletion.
    pub archive_encryption_key: Option<String>,
    pub as_of_ms: Option<i64>,
}

fn default_mute_days() -> u32 { 7 }
fn default_digest_days() -> u32 { 30 }
fn default_normal_days() -> u32 { 90 }
fn default_priority_days() -> u32 { 365 }
fn default_batch_limit() -> usize { 500 }
fn default_true() -> bool { true }

impl Default for RetentionPolicyConfig {
    fn default() -> Self {
        Self {
            mute_ttl_days: 7,
            digest_only_ttl_days: 30,
            normal_ttl_days: 90,
            priority_ttl_days: 365,
            max_delete_batch: 500,
            protect_unconsumed_cursors: true,
            dry_run: false,
            archive_encryption_key: None,
            as_of_ms: None,
        }
    }
}

/// Authenticated Encrypt-then-MAC (`AES-256-CBC` + `HMAC-SHA256`) cold-archive bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdArchiveEnvelope {
    pub format_version: String,
    pub exported_at_ms: i64,
    pub event_count: usize,
    pub min_event_id: Option<i64>,
    pub max_event_id: Option<i64>,
    pub plaintext_sha256_hex: String,
    pub salt_hex: String,
    pub iv_hex: String,
    pub ciphertext_base64: String,
    pub hmac_sha256_hex: String,
}

/// Summary report emitted by `POST /v1/observability/retention/compact`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetentionCompactionReport {
    pub dry_run: bool,
    pub evaluated_at_ms: i64,
    pub protected_cursor_ceiling_id: Option<i64>,
    pub eligible_event_count: usize,
    pub deleted_events: usize,
    pub deleted_triage_verdicts: usize,
    pub purged_expired_idempotency: usize,
    pub wal_checkpointed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cold_archive: Option<ColdArchiveEnvelope>,
}

/// Request payload for standalone cold-archive export (`POST /v1/observability/archive/export`).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportColdArchiveRequest {
    pub from_event_id: i64,
    pub to_event_id: i64,
    pub encryption_key: String,
    #[serde(default = "default_true")]
    pub include_raw_json: bool,
}

/// Derives independent 32-byte encryption and MAC subkeys using domain-separated HMAC-SHA256 PRF.
fn derive_archive_subkeys(master_key: &str, salt: &[u8; 16]) -> Result<([u8; 32], [u8; 32])> {
    if master_key.trim().len() < 16 {
        return Err(Error::bad_request(
            "archive encryption_key must be at least 16 characters",
        ));
    }
    let prk_digest = {
        let mut extract = Hmac::<Sha256>::new_from_slice(salt)
            .map_err(|_| Error::internal("HMAC salt init failed"))?;
        extract.update(master_key.as_bytes());
        extract.finalize().into_bytes()
    };

    let mut enc_mac = Hmac::<Sha256>::new_from_slice(&prk_digest)
        .map_err(|_| Error::internal("HKDF enc init failed"))?;
    enc_mac.update(b"aumn-hub:cold-archive:aes256-enc:v1");
    enc_mac.update(&[0x01]);
    let k_enc: [u8; 32] = enc_mac.finalize().into_bytes().into();

    let mut auth_mac = Hmac::<Sha256>::new_from_slice(&prk_digest)
        .map_err(|_| Error::internal("HKDF mac init failed"))?;
    auth_mac.update(b"aumn-hub:cold-archive:hmac-sha256:v1");
    auth_mac.update(&[0x02]);
    let k_mac: [u8; 32] = auth_mac.finalize().into_bytes().into();

    Ok((k_enc, k_mac))
}

fn synthesize_salt_and_iv(exported_at_ms: i64, plaintext_sha: &[u8; 32]) -> ([u8; 16], [u8; 16]) {
    let mut h_salt = Sha256::new();
    h_salt.update(b"aumn-hub-salt:");
    h_salt.update(exported_at_ms.to_le_bytes());
    h_salt.update(plaintext_sha);
    let d1 = h_salt.finalize();

    let mut h_iv = Sha256::new();
    h_iv.update(b"aumn-hub-iv:");
    h_iv.update(&d1);
    h_iv.update(exported_at_ms.to_be_bytes());
    let d2 = h_iv.finalize();

    let mut salt = [0u8; 16];
    let mut iv = [0u8; 16];
    salt.copy_from_slice(&d1[..16]);
    iv.copy_from_slice(&d2[..16]);
    (salt, iv)
}

#[allow(clippy::too_many_arguments)]
fn compute_envelope_mac(
    k_mac: &[u8; 32],
    version: &str,
    exported_at_ms: i64,
    event_count: usize,
    min_id: Option<i64>,
    max_id: Option<i64>,
    salt: &[u8; 16],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<[u8; 32]> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(k_mac).map_err(|_| Error::internal("MAC key invalid"))?;
    mac.update(version.as_bytes());
    mac.update(&[0]);
    mac.update(exported_at_ms.to_le_bytes().as_slice());
    mac.update((event_count as u64).to_le_bytes().as_slice());
    mac.update(min_id.unwrap_or(-1).to_le_bytes().as_slice());
    mac.update(max_id.unwrap_or(-1).to_le_bytes().as_slice());
    mac.update(salt);
    mac.update(iv);
    mac.update(ciphertext);
    Ok(mac.finalize().into_bytes().into())
}

/// Encrypts a batch of [`InboxEvent`]s into an authenticated [`ColdArchiveEnvelope`] (`AES-256-CBC`
/// PKCS#7 + Encrypt-then-MAC `HMAC-SHA256`).
pub fn encrypt_events_to_cold_archive(
    events: &[InboxEvent],
    master_key: &str,
    exported_at_ms: i64,
) -> Result<ColdArchiveEnvelope> {
    let mut ndjson = Vec::new();
    for ev in events {
        let line = serde_json::to_string(ev).map_err(Error::internal)?;
        ndjson.extend_from_slice(line.as_bytes());
        ndjson.push(b'\n');
    }

    let plaintext_sha: [u8; 32] = Sha256::digest(&ndjson).into();
    let (salt, iv) = synthesize_salt_and_iv(exported_at_ms, &plaintext_sha);
    let (k_enc, k_mac) = derive_archive_subkeys(master_key, &salt)?;

    // Allocate padded buffer (`ndjson.len() + 16` rounded to 16-byte block boundary)
    let pad_room = 16 - (ndjson.len() % 16);
    let msg_len = ndjson.len();
    let mut buf = ndjson;
    buf.resize(msg_len + pad_room, 0u8);

    let ciphertext = cbc::Encryptor::<Aes256>::new((&k_enc).into(), (&iv).into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, msg_len)
        .map_err(|_| Error::internal("AES-256-CBC PKCS#7 encryption failed"))?;

    let min_id = events.iter().map(|e| e.id).min();
    let max_id = events.iter().map(|e| e.id).max();
    let mac_tag = compute_envelope_mac(
        &k_mac,
        ARCHIVE_FORMAT_VERSION,
        exported_at_ms,
        events.len(),
        min_id,
        max_id,
        &salt,
        &iv,
        ciphertext,
    )?;

    Ok(ColdArchiveEnvelope {
        format_version: ARCHIVE_FORMAT_VERSION.into(),
        exported_at_ms,
        event_count: events.len(),
        min_event_id: min_id,
        max_event_id: max_id,
        plaintext_sha256_hex: hex::encode(plaintext_sha),
        salt_hex: hex::encode(salt),
        iv_hex: hex::encode(iv),
        ciphertext_base64: STANDARD.encode(ciphertext),
        hmac_sha256_hex: hex::encode(mac_tag),
    })
}

/// Verifies the `HMAC-SHA256` tag in constant time BEFORE decrypting `AES-256-CBC`, then verifies
/// the inner `plaintext_sha256_hex` and reconstructs the original [`InboxEvent`] batch.
pub fn verify_and_decrypt_cold_archive(
    envelope: &ColdArchiveEnvelope,
    master_key: &str,
) -> Result<Vec<InboxEvent>> {
    if envelope.format_version != ARCHIVE_FORMAT_VERSION {
        return Err(Error::bad_request("Unsupported cold archive format_version"));
    }

    let salt_vec = hex::decode(&envelope.salt_hex)
        .map_err(|_| Error::bad_request("Invalid archive salt_hex"))?;
    let iv_vec =
        hex::decode(&envelope.iv_hex).map_err(|_| Error::bad_request("Invalid archive iv_hex"))?;
    let expected_mac_vec = hex::decode(&envelope.hmac_sha256_hex)
        .map_err(|_| Error::bad_request("Invalid archive hmac_sha256_hex"))?;
    let mut ciphertext = STANDARD
        .decode(&envelope.ciphertext_base64)
        .map_err(|_| Error::bad_request("Invalid archive ciphertext_base64"))?;

    let salt: [u8; 16] = salt_vec
        .try_into()
        .map_err(|_| Error::bad_request("Archive salt must be 16 bytes"))?;
    let iv: [u8; 16] = iv_vec
        .try_into()
        .map_err(|_| Error::bad_request("Archive IV must be 16 bytes"))?;
    let provided_mac: [u8; 32] = expected_mac_vec
        .try_into()
        .map_err(|_| Error::bad_request("Archive HMAC must be 32 bytes"))?;

    let (k_enc, k_mac) = derive_archive_subkeys(master_key, &salt)?;
    let computed_mac = compute_envelope_mac(
        &k_mac,
        &envelope.format_version,
        envelope.exported_at_ms,
        envelope.event_count,
        envelope.min_event_id,
        envelope.max_event_id,
        &salt,
        &iv,
        &ciphertext,
    )?;

    if !equal(&provided_mac, &computed_mac) {
        return Err(Error::unauthorized());
    }

    let plaintext = cbc::Decryptor::<Aes256>::new((&k_enc).into(), (&iv).into())
        .decrypt_padded_mut::<Pkcs7>(&mut ciphertext)
        .map_err(|_| Error::invalid("AES-256-CBC PKCS#7 decryption failed"))?;

    let actual_sha: [u8; 32] = Sha256::digest(plaintext).into();
    if hex::encode(actual_sha) != envelope.plaintext_sha256_hex {
        return Err(Error::invalid("Cold archive plaintext SHA-256 mismatch"));
    }

    let ndjson_str = std::str::from_utf8(plaintext)
        .map_err(|_| Error::invalid("Cold archive NDJSON is not valid UTF-8"))?;

    let mut events = Vec::with_capacity(envelope.event_count);
    for line in ndjson_str.lines().filter(|l| !l.trim().is_empty()) {
        let ev: InboxEvent = serde_json::from_str(line)
            .map_err(|_| Error::invalid("Malformed event record in cold archive"))?;
        events.push(ev);
    }

    if events.len() != envelope.event_count {
        return Err(Error::invalid("Cold archive event_count mismatch"));
    }
    Ok(events)
}

impl Db {
    /// Executes policy-tiered retention compaction with unconsumed-cursor protection, optional
    /// encrypted cold-archive generation, expired idempotency pruning, and passive WAL checkpointing.
    pub async fn compact_retention(
        &self,
        cfg: RetentionPolicyConfig,
    ) -> Result<RetentionCompactionReport> {
        let batch_cap = cfg.max_delete_batch.clamp(1, 5_000);
        if let Some(key) = &cfg.archive_encryption_key
            && key.trim().len() < 16
        {
            return Err(Error::bad_request(
                "archive_encryption_key must be at least 16 characters",
            ));
        }

        self.run_write(move |conn, _| {
            let as_of = cfg.as_of_ms.unwrap_or_else(now_ms);
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

            let ceiling_id = if cfg.protect_unconsumed_cursors {
                find_lowest_active_consumer_ceiling(&tx)?
            } else {
                None
            };

            let cut_mute = as_of.saturating_sub(i64::from(cfg.mute_ttl_days) * DAY_MS);
            let cut_digest = as_of.saturating_sub(i64::from(cfg.digest_only_ttl_days) * DAY_MS);
            let cut_normal = as_of.saturating_sub(i64::from(cfg.normal_ttl_days) * DAY_MS);
            let cut_priority = as_of.saturating_sub(i64::from(cfg.priority_ttl_days) * DAY_MS);

            let eligible: Vec<InboxEvent> = {
                let mut stmt = tx.prepare(&format!(
                    "SELECT {RAW_EVENT_COLS_WITH_RAW}{RAW_EVENT_FROM}
                     LEFT JOIN triage_verdicts tv ON tv.event_id = i.id
                     WHERE (?1 IS NULL OR i.id <= ?1)
                       AND tv.sla_deadline_ms IS NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM trilogy_proposals tp
                           WHERE tp.event_id = i.id AND tp.status IN ('tentative', 'pushed_to_cal')
                       )
                       AND NOT EXISTS (
                           SELECT 1 FROM stream_event_leases sl
                           WHERE sl.event_id = i.id AND sl.state IN ('leased', 'retry_wait')
                       )
                       AND (
                           (COALESCE(tv.effective_policy, c.policy, 'normal') = 'mute' AND i.received_at_ms <= ?2)
                           OR (COALESCE(tv.effective_policy, c.policy, 'normal') = 'digest_only' AND i.received_at_ms <= ?3)
                           OR (COALESCE(tv.effective_policy, c.policy, 'normal') = 'normal' AND i.received_at_ms <= ?4)
                           OR (COALESCE(tv.effective_policy, c.policy, 'normal') = 'priority' AND i.received_at_ms <= ?5)
                       )
                     ORDER BY i.id ASC LIMIT ?6"
                ))?;
                let rows = stmt.query_map(
                    params![
                        ceiling_id,
                        cut_mute,
                        cut_digest,
                        cut_normal,
                        cut_priority,
                        batch_cap as i64
                    ],
                    |r| event_row(r, true),
                )?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };

            let cold_archive = match &cfg.archive_encryption_key {
                Some(key) if !eligible.is_empty() => {
                    Some(encrypt_events_to_cold_archive(&eligible, key, as_of)?)
                }
                _ => None,
            };

            if cfg.dry_run {
                tx.commit()?;
                return Ok(RetentionCompactionReport {
                    dry_run: true,
                    evaluated_at_ms: as_of,
                    protected_cursor_ceiling_id: ceiling_id,
                    eligible_event_count: eligible.len(),
                    deleted_events: 0,
                    deleted_triage_verdicts: 0,
                    purged_expired_idempotency: 0,
                    wal_checkpointed: false,
                    cold_archive,
                });
            }

            let mut deleted_events = 0usize;
            let mut deleted_verdicts = 0usize;
            for ev in &eligible {
                deleted_verdicts +=
                    tx.execute("DELETE FROM triage_verdicts WHERE event_id = ?1", [ev.id])?;
                tx.execute("DELETE FROM trilogy_snoozes WHERE event_id = ?1", [ev.id])?;
                tx.execute("DELETE FROM stream_event_leases WHERE event_id = ?1", [ev.id])?;
                deleted_events +=
                    tx.execute("DELETE FROM inbox_events WHERE id = ?1", [ev.id])?;
            }

            let purged_idem = tx.execute(
                "DELETE FROM idempotency_records WHERE expires_at_ms <= ?1",
                [as_of],
            )?;
            tx.commit()?;

            let wal_checkpointed = if deleted_events > 0 {
                let _ = conn.execute_batch(
                    "PRAGMA wal_checkpoint(PASSIVE);
                     PRAGMA optimize;",
                );
                true
            } else {
                false
            };

            Ok(RetentionCompactionReport {
                dry_run: false,
                evaluated_at_ms: as_of,
                protected_cursor_ceiling_id: ceiling_id,
                eligible_event_count: eligible.len(),
                deleted_events,
                deleted_triage_verdicts: deleted_verdicts,
                purged_expired_idempotency: purged_idem,
                wal_checkpointed,
                cold_archive,
            })
        })
        .await
    }

    /// Exports an explicit `[from_event_id..=to_event_id]` range into an encrypted cold archive
    /// without mutating SQLite rows.
    pub async fn export_cold_archive_range(
        &self,
        req: ExportColdArchiveRequest,
    ) -> Result<ColdArchiveEnvelope> {
        if req.from_event_id <= 0 || req.to_event_id < req.from_event_id {
            return Err(Error::bad_request(
                "Invalid [from_event_id, to_event_id] export range",
            ));
        }
        if (req.to_event_id - req.from_event_id) > 10_000 {
            return Err(Error::bad_request(
                "Single archive export range cannot exceed 10,000 events",
            ));
        }
        let key = req.encryption_key.clone();
        if key.trim().len() < 16 {
            return Err(Error::bad_request(
                "encryption_key must be at least 16 characters",
            ));
        }

        self.run_read(move |conn, _| {
            let cols = if req.include_raw_json {
                RAW_EVENT_COLS_WITH_RAW
            } else {
                "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
                 i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
                 i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
                 COALESCE(c.policy, 'normal')"
            };
            let sql = format!(
                "SELECT {cols}{RAW_EVENT_FROM}
                 WHERE i.id >= ?1 AND i.id <= ?2
                 ORDER BY i.id ASC"
            );
            let events = conn
                .prepare_cached(&sql)?
                .query_map(params![req.from_event_id, req.to_event_id], |r| {
                    event_row(r, req.include_raw_json)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            encrypt_events_to_cold_archive(&events, &key, now_ms())
        })
        .await
    }
}

fn find_lowest_active_consumer_ceiling(conn: &Connection) -> rusqlite::Result<Option<i64>> {
    let min_cursor: Option<i64> = conn.query_row(
        "SELECT MIN(last_event_id) FROM consumer_cursors",
        [],
        |r| r.get(0),
    )?;
    let min_group: Option<i64> = conn.query_row(
        "SELECT MIN(committed_floor_id) FROM stream_consumer_groups",
        [],
        |r| r.get(0),
    )?;
    Ok(match (min_cursor, min_group) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ConversationPatch, CursorUpdate, NewEvent};

    #[tokio::test]
    async fn encrypt_then_mac_cold_archive_roundtrips_and_retention_protects_unread_cursors() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        for n in 1..=3 {
            db.ingest(
                "email".into(),
                NewEvent {
                    conversation_id: Some(format!("conv-{n}")),
                    title: Some(format!("Muted newsletter #{n}")),
                    body: format!("Archived content body #{n} — 历史归档验证"),
                    ..Default::default()
                },
                "{\"orig\":true}".into(),
            )
            .await
            .unwrap();
            db.patch_conversation(
                "email".into(),
                format!("conv-{n}"),
                ConversationPatch {
                    alias: None,
                    policy: Some("mute".into()),
                },
            )
            .await
            .unwrap();
        }

        // Consumer cursor is at event 2 -> event 3 is UNREAD and MUST be protected from compaction!
        db.update_cursor(
            "aumn-agent".into(),
            CursorUpdate {
                id: 2,
                meta: None,
                rewind: false,
            },
            true,
        )
        .await
        .unwrap();

        let future_ms = now_ms() + 30 * DAY_MS;
        let secret = "trilogy-archive-master-key-2026";
        let report = db
            .compact_retention(RetentionPolicyConfig {
                mute_ttl_days: 7,
                protect_unconsumed_cursors: true,
                archive_encryption_key: Some(secret.into()),
                as_of_ms: Some(future_ms),
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(report.protected_cursor_ceiling_id, Some(2));
        assert_eq!(report.deleted_events, 2);
        // Event 3 remains untouched in SQLite!
        assert!(db.event(3, false).await.is_ok());
        assert!(db.event(1, false).await.is_err());

        // Decrypt cold archive and verify exact lossless recovery + tamper rejection!
        let archive = report.cold_archive.unwrap();
        let recovered = verify_and_decrypt_cold_archive(&archive, secret).unwrap();
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].id, 1);
        assert!(recovered[1].event.body.contains("历史归档验证"));

        let mut tampered = archive.clone();
        tampered.event_count = 99;
        assert!(verify_and_decrypt_cold_archive(&tampered, secret).is_err());
        assert!(verify_and_decrypt_cold_archive(&archive, "wrong-master-key-12345").is_err());
    }
}
