//! Durable HTTP/UDS `Idempotency-Key` store for mutation endpoints and webhook deduplication.

use axum::http::{HeaderMap, StatusCode};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::{
    auth::{equal, header},
    db::Db,
    error::{Error, Result},
    inbox::now_ms,
};

pub const DEFAULT_IDEMPOTENCY_TTL_MS: i64 = 48 * 3_600 * 1_000;
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 255;

pub(crate) const IDEMPOTENCY_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS idempotency_records (
    scope           TEXT NOT NULL,
    idem_key        TEXT NOT NULL,
    request_sha256  BLOB NOT NULL,
    status_code     INTEGER NOT NULL,
    response_json   TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    expires_at_ms   INTEGER NOT NULL,
    PRIMARY KEY (scope, idem_key)
);
CREATE INDEX IF NOT EXISTS idx_idempotency_expires ON idempotency_records(expires_at_ms);
";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdempotencyKey(String);

impl IdempotencyKey {
    pub fn from_headers(headers: &HeaderMap) -> Result<Option<Self>> {
        let primary = headers.contains_key("idempotency-key");
        let alt = headers.contains_key("x-idempotency-key");
        if !primary && !alt {
            return Ok(None);
        }
        let raw = if primary {
            header(headers, "idempotency-key")
                .ok_or_else(|| Error::bad_request("Duplicate or invalid Idempotency-Key header"))?
        } else {
            header(headers, "x-idempotency-key")
                .ok_or_else(|| Error::bad_request("Duplicate or invalid X-Idempotency-Key header"))?
        };
        Self::parse(raw).map(Some)
    }

    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.len() > MAX_IDEMPOTENCY_KEY_LEN || !trimmed.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(Error::bad_request("Idempotency-Key must be 1..=255 printable ASCII graphic characters"));
        }
        Ok(Self(trimmed.to_owned()))
    }

    #[inline]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn extract_header_delivery_key(headers: &HeaderMap) -> Option<String> {
    for name in ["idempotency-key", "x-idempotency-key", "x-delivery-id", "x-request-id"] {
        if let Some(val) = header(headers, name) {
            let t = val.trim();
            if !t.is_empty() && t.len() <= MAX_IDEMPOTENCY_KEY_LEN && t.bytes().all(|b| b.is_ascii_graphic()) {
                return Some(format!("idem:{t}"));
            }
        }
    }
    None
}

pub fn fingerprint_request(scope: &str, payload: &impl Serialize) -> Result<[u8; 32]> {
    let payload_bytes = serde_json::to_vec(payload).map_err(Error::internal)?;
    let mut hasher = Sha256::new();
    hasher.update(scope.as_bytes());
    hasher.update([0u8]);
    hasher.update(&payload_bytes);
    Ok(hasher.finalize().into())
}

#[derive(Debug)]
pub enum IdempotencyLookup<T> {
    Miss,
    Replay(T),
}

#[cfg(test)]
fn ensure_schema(conn: &Connection) -> rusqlite::Result<()> {
    conn.execute_batch(IDEMPOTENCY_SCHEMA_SQL)
}

pub(crate) fn lookup_in_conn<T: DeserializeOwned>(
    conn: &Connection,
    scope: &str,
    key: &IdempotencyKey,
    expected_hash: &[u8; 32],
    now: i64,
) -> Result<IdempotencyLookup<T>> {
    let row: Option<(Vec<u8>, String, i64)> = conn
        .prepare_cached(
            "SELECT request_sha256, response_json, expires_at_ms
             FROM idempotency_records WHERE scope = ?1 AND idem_key = ?2",
        )?
        .query_row(params![scope, key.as_str()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .optional()?;
    let Some((stored_hash, response_json, expires_at_ms)) = row else {
        return Ok(IdempotencyLookup::Miss);
    };
    if expires_at_ms <= now {
        return Ok(IdempotencyLookup::Miss);
    }
    let Ok(stored_arr): std::result::Result<[u8; 32], _> = stored_hash.try_into() else {
        return Err(Error::internal("Corrupt idempotency_records digest"));
    };
    if !equal(&stored_arr, expected_hash) {
        return Err(Error::new(
            StatusCode::CONFLICT,
            "idempotency_conflict",
            "Idempotency-Key was already used with a different request payload",
        ));
    }
    Ok(IdempotencyLookup::Replay(serde_json::from_str::<T>(&response_json).map_err(Error::internal)?))
}

pub(crate) fn record_in_conn<T: Serialize>(
    conn: &Connection,
    scope: &str,
    key: &IdempotencyKey,
    request_hash: &[u8; 32],
    status: StatusCode,
    response: &T,
    now: i64,
    ttl_ms: i64,
) -> Result<()> {
    let encoded = serde_json::to_string(response).map_err(Error::internal)?;
    let expires_at = now.saturating_add(ttl_ms.max(1_000));
    conn.execute(
        "INSERT INTO idempotency_records (scope, idem_key, request_sha256, status_code, response_json, created_at_ms, expires_at_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(scope, idem_key) DO UPDATE SET
            request_sha256 = excluded.request_sha256, status_code = excluded.status_code,
            response_json = excluded.response_json, created_at_ms = excluded.created_at_ms,
            expires_at_ms = excluded.expires_at_ms",
        params![scope, key.as_str(), request_hash.as_slice(), i64::from(status.as_u16()), encoded, now, expires_at],
    )?;
    conn.execute(
        "DELETE FROM idempotency_records WHERE rowid IN (SELECT rowid FROM idempotency_records WHERE expires_at_ms <= ?1 LIMIT 32)",
        params![now],
    )?;
    Ok(())
}

impl Db {
    pub async fn run_idempotent_mutation<Req, Resp, F>(
        &self,
        scope: String,
        idem_key: Option<IdempotencyKey>,
        request_payload: &Req,
        mutate: F,
    ) -> Result<Resp>
    where
        Req: Serialize + Sync,
        Resp: Serialize + DeserializeOwned + Send + 'static,
        F: FnOnce(&Connection) -> Result<Resp> + Send + 'static,
    {
        let Some(key) = idem_key else {
            return self
                .run_write(move |conn, _| {
                    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
                    let out = mutate(&tx)?;
                    tx.commit()?;
                    Ok(out)
                })
                .await;
        };
        let req_hash = fingerprint_request(&scope, request_payload)?;
        self.run_write(move |conn, _| {
            let now = now_ms();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if let IdempotencyLookup::Replay(cached) = lookup_in_conn(&tx, &scope, &key, &req_hash, now)? {
                tx.commit()?;
                return Ok(cached);
            }
            let result = mutate(&tx)?;
            record_in_conn(&tx, &scope, &key, &req_hash, StatusCode::OK, &result, now, DEFAULT_IDEMPOTENCY_TTL_MS)?;
            tx.commit()?;
            Ok(result)
        })
        .await
    }

    pub async fn purge_expired_idempotency(&self, as_of_ms: i64) -> Result<usize> {
        self.run_write(move |conn, _| {
            Ok(conn.execute("DELETE FROM idempotency_records WHERE expires_at_ms <= ?1", params![as_of_ms])?)
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn validates_idempotency_headers_and_detects_payload_conflicts() {
        let mut headers = HeaderMap::new();
        assert_eq!(IdempotencyKey::from_headers(&headers).unwrap(), None);
        headers.insert("idempotency-key", "patrol-ack-001".parse().unwrap());
        let key = IdempotencyKey::from_headers(&headers).unwrap().unwrap();
        assert_eq!(key.as_str(), "patrol-ack-001");

        let mut bad = HeaderMap::new();
        bad.insert("idempotency-key", "has spaces".parse().unwrap());
        assert!(IdempotencyKey::from_headers(&bad).is_err());

        let conn = Connection::open_in_memory().unwrap();
        ensure_schema(&conn).unwrap();
        let h1 = fingerprint_request("ack:hook", &json!({"id": 10})).unwrap();
        let h2 = fingerprint_request("ack:hook", &json!({"id": 11})).unwrap();
        assert!(matches!(lookup_in_conn::<serde_json::Value>(&conn, "ack:hook", &key, &h1, 1_000).unwrap(), IdempotencyLookup::Miss));
        record_in_conn(&conn, "ack:hook", &key, &h1, StatusCode::OK, &json!({"last_event_id": 10}), 1_000, 60_000).unwrap();
        match lookup_in_conn::<serde_json::Value>(&conn, "ack:hook", &key, &h1, 2_000).unwrap() {
            IdempotencyLookup::Replay(val) => assert_eq!(val["last_event_id"], 10),
            IdempotencyLookup::Miss => panic!("expected replay"),
        }
        assert_eq!(lookup_in_conn::<serde_json::Value>(&conn, "ack:hook", &key, &h2, 2_000).unwrap_err().status, StatusCode::CONFLICT);
    }
}
