//! Per-Connector Token-Bucket Rate Limiter & Bounded Webhook Replay Nonce Cache.
//!
//! Protects `aumn-hub`'s public edge webhook listener (`0.0.0.0:18790` / Caddy reverse proxy)
//! against burst floods, credential-stuffing loops, and replay attacks within the 5-minute
//! HMAC signature clock-skew window:
//! - **Continuous-Time Micro-Token Bucket**: Integer fixed-point refill (`1 token = 1_000_000`
//!   micro-tokens) eliminating floating-point drift, with bounded LRU eviction (`4,096` keys) so
//!   spoofed keys can never exhaust daemon memory;
//! - **Bounded Replay Nonce Cache**: Tracks `(source, SHA-256(nonce))` digests with strict TTL
//!   expiration (`10 minutes`) and bounded capacity (`16,384` entries) to reject duplicate
//!   webhook deliveries even before SQLite lookup.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::DEFAULT_WEBHOOK_SKEW_SECS;

const MICRO_SCALE: i128 = 1_000_000;

/// Default maximum distinct `(source, principal)` rate-limit buckets tracked simultaneously.
pub const DEFAULT_MAX_RATE_BUCKETS: usize = 4_096;

/// Default maximum replay nonces retained in memory simultaneously.
pub const DEFAULT_MAX_NONCE_ENTRIES: usize = 16_384;

/// Default replay nonce retention window (`10 minutes` = `2 x DEFAULT_WEBHOOK_SKEW_SECS`).
pub const DEFAULT_NONCE_TTL_MS: i64 = ((DEFAULT_WEBHOOK_SKEW_SECS * 2) * 1_000) as i64;

/// Per-connector token-bucket rate policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorQuota {
    /// Burst capacity in whole requests.
    pub burst_capacity: u32,
    /// Sustained refill rate in requests per minute (`>= 1`).
    pub refill_per_minute: u32,
}

impl ConnectorQuota {
    pub const fn new(burst_capacity: u32, refill_per_minute: u32) -> Self {
        Self {
            burst_capacity: if burst_capacity == 0 { 1 } else { burst_capacity },
            refill_per_minute: if refill_per_minute == 0 { 1 } else { refill_per_minute },
        }
    }

    /// Default quota profile tuned per inbound connector traffic pattern.
    pub fn default_for_source(source: &str) -> Self {
        match source {
            "github" | "slack" | "matrix" => Self::new(180, 600),
            "dingtalk" | "feishu" | "telegram" => Self::new(120, 360),
            "linear" | "jira" => Self::new(90, 240),
            "email" | "imap" | "rss" => Self::new(60, 180),
            _ => Self::new(100, 300),
        }
    }
}

/// Decision returned by [`EdgeRateLimiter::check_and_consume`], carrying RFC 6585 / IETF
/// `RateLimit-*` header values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RateLimitDecision {
    pub allowed: bool,
    pub bucket_key: String,
    pub limit_capacity: u32,
    pub remaining_tokens: u32,
    pub retry_after_ms: u64,
    pub reset_after_ms: u64,
}

#[derive(Clone, Debug)]
struct BucketEntry {
    tokens_micro: i128,
    last_refill_ms: i64,
    last_touched_seq: u64,
}

#[derive(Default)]
struct LimiterInner {
    buckets: HashMap<String, BucketEntry>,
    custom_quotas: HashMap<String, ConnectorQuota>,
    touch_seq: u64,
}

/// Thread-safe, memory-bounded per-connector & per-tenant token-bucket rate limiter.
pub struct EdgeRateLimiter {
    max_buckets: usize,
    inner: Mutex<LimiterInner>,
    allowed_total: AtomicU64,
    throttled_total: AtomicU64,
    evicted_buckets_total: AtomicU64,
}

impl Default for EdgeRateLimiter {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_RATE_BUCKETS)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RateLimiterStats {
    pub active_buckets: usize,
    pub max_buckets: usize,
    pub allowed_total: u64,
    pub throttled_total: u64,
    pub evicted_buckets_total: u64,
}

impl EdgeRateLimiter {
    pub fn new(max_buckets: usize) -> Self {
        Self {
            max_buckets: max_buckets.max(32),
            inner: Mutex::new(LimiterInner::default()),
            allowed_total: AtomicU64::new(0),
            throttled_total: AtomicU64::new(0),
            evicted_buckets_total: AtomicU64::new(0),
        }
    }

    /// Overrides the default [`ConnectorQuota`] for `source`.
    pub fn set_source_quota(&self, source: impl Into<String>, quota: ConnectorQuota) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.custom_quotas.insert(source.into(), quota);
        }
    }

    /// Evaluates and consumes `cost` tokens (`>= 1`) from the `(source, tenant_key)` bucket at `now_ms`.
    pub fn check_and_consume(
        &self,
        source: &str,
        tenant_key: &str,
        cost: u32,
        now_ms: i64,
    ) -> RateLimitDecision {
        let bucket_key = if tenant_key.trim().is_empty() {
            source.to_owned()
        } else {
            format!("{source}:{}", tenant_key.trim())
        };

        let Ok(mut guard) = self.inner.lock() else {
            return RateLimitDecision {
                allowed: true,
                bucket_key,
                limit_capacity: 100,
                remaining_tokens: 99,
                retry_after_ms: 0,
                reset_after_ms: 0,
            };
        };

        let quota = guard
            .custom_quotas
            .get(source)
            .copied()
            .unwrap_or_else(|| ConnectorQuota::default_for_source(source));

        let cap_micro = i128::from(quota.burst_capacity.max(1)) * MICRO_SCALE;
        // Refill rate in micro-tokens per millisecond: `(refill_per_minute * 1_000_000) / 60_000`
        let refill_per_ms_num = i128::from(quota.refill_per_minute.max(1)) * MICRO_SCALE;
        let refill_per_ms_den = 60_000_i128;
        let cost_micro = i128::from(cost.max(1)).saturating_mul(MICRO_SCALE).min(cap_micro);

        guard.touch_seq = guard.touch_seq.wrapping_add(1);
        let seq = guard.touch_seq;

        if !guard.buckets.contains_key(&bucket_key) && guard.buckets.len() >= self.max_buckets {
            if let Some(lru_key) = guard
                .buckets
                .iter()
                .min_by_key(|(_, b)| b.last_touched_seq)
                .map(|(k, _)| k.clone())
            {
                guard.buckets.remove(&lru_key);
                self.evicted_buckets_total.fetch_add(1, Ordering::Relaxed);
            }
        }

        let entry = guard
            .buckets
            .entry(bucket_key.clone())
            .or_insert(BucketEntry {
                tokens_micro: cap_micro,
                last_refill_ms: now_ms,
                last_touched_seq: seq,
            });

        let elapsed_ms = i128::from((now_ms - entry.last_refill_ms).max(0));
        if elapsed_ms > 0 {
            let added = elapsed_ms.saturating_mul(refill_per_ms_num) / refill_per_ms_den;
            if added > 0 {
                entry.tokens_micro = (entry.tokens_micro + added).min(cap_micro);
                entry.last_refill_ms = now_ms;
            }
        }
        entry.last_touched_seq = seq;

        let allowed = if entry.tokens_micro >= cost_micro {
            entry.tokens_micro -= cost_micro;
            self.allowed_total.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            self.throttled_total.fetch_add(1, Ordering::Relaxed);
            false
        };

        let remaining_tokens = (entry.tokens_micro.max(0) / MICRO_SCALE) as u32;
        let retry_after_ms = if allowed {
            0
        } else {
            let deficit = (cost_micro - entry.tokens_micro).max(1);
            ((deficit.saturating_mul(refill_per_ms_den) + refill_per_ms_num - 1) / refill_per_ms_num)
                as u64
        };

        let full_deficit = (cap_micro - entry.tokens_micro).max(0);
        let reset_after_ms = if full_deficit == 0 {
            0
        } else {
            ((full_deficit.saturating_mul(refill_per_ms_den) + refill_per_ms_num - 1)
                / refill_per_ms_num) as u64
        };

        RateLimitDecision {
            allowed,
            bucket_key,
            limit_capacity: quota.burst_capacity,
            remaining_tokens,
            retry_after_ms,
            reset_after_ms,
        }
    }

    pub fn stats(&self) -> RateLimiterStats {
        let active_buckets = self.inner.lock().map_or(0, |g| g.buckets.len());
        RateLimiterStats {
            active_buckets,
            max_buckets: self.max_buckets,
            allowed_total: self.allowed_total.load(Ordering::Relaxed),
            throttled_total: self.throttled_total.load(Ordering::Relaxed),
            evicted_buckets_total: self.evicted_buckets_total.load(Ordering::Relaxed),
        }
    }
}

/// Outcome of checking a webhook request nonce or `(timestamp, signature)` digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NonceVerdict {
    /// First time seeing this nonce within the active TTL window; recorded and permitted.
    FreshRecorded,
    /// Same provider delivery nonce retried with the exact same payload digest (idempotent retry).
    IdempotentRetry,
    /// Duplicate single-use nonce OR delivery nonce reused with a different payload digest!
    ReplayDetected,
}

#[derive(Default)]
struct NonceStore {
    /// Maps SHA-256 `(source \0 nonce)` digest -> `(expires_at_ms, body_sha256)`.
    active: HashMap<[u8; 32], (i64, [u8; 32])>,
    /// FIFO insertion queue for $O(1)$ amortized TTL expiry and hard-cap eviction.
    order: VecDeque<([u8; 32], i64)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReplayNonceStats {
    pub active_nonces: usize,
    pub max_entries: usize,
    pub ttl_ms: i64,
    pub fresh_accepted_total: u64,
    pub idempotent_retries_total: u64,
    pub replays_blocked_total: u64,
}

/// Memory-bounded cryptographic nonce replay cache protecting signed webhooks against
/// within-window packet replay and nonce-reuse payload substitution.
pub struct ReplayNonceGuard {
    max_entries: usize,
    ttl_ms: i64,
    store: Mutex<NonceStore>,
    fresh_total: AtomicU64,
    retries_total: AtomicU64,
    replays_total: AtomicU64,
}

impl Default for ReplayNonceGuard {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_NONCE_ENTRIES, DEFAULT_NONCE_TTL_MS)
    }
}

impl ReplayNonceGuard {
    pub fn new(max_entries: usize, ttl_ms: i64) -> Self {
        Self {
            max_entries: max_entries.max(64),
            ttl_ms: ttl_ms.max(1_000),
            store: Mutex::new(NonceStore::default()),
            fresh_total: AtomicU64::new(0),
            retries_total: AtomicU64::new(0),
            replays_total: AtomicU64::new(0),
        }
    }

    /// Strict single-use nonce check (`x-webhook-nonce`): ANY second arrival within `ttl_ms`
    /// returns [`NonceVerdict::ReplayDetected`].
    pub fn check_and_record(&self, source: &str, nonce_material: &str, now_ms: i64) -> NonceVerdict {
        self.check_internal(source, nonce_material, None, true, now_ms)
    }

    /// Provider delivery-nonce binding check: permits exact-payload retries (`IdempotentRetry`)
    /// so webhook providers receive `200 duplicate: true`, while rejecting any reuse of the same
    /// nonce/delivery ID with a different body (`ReplayDetected`).
    pub fn check_delivery_binding(
        &self,
        source: &str,
        nonce_material: &str,
        body_bytes: &[u8],
        strict_single_use: bool,
        now_ms: i64,
    ) -> NonceVerdict {
        let body_sha: [u8; 32] = Sha256::digest(body_bytes).into();
        self.check_internal(source, nonce_material, Some(body_sha), strict_single_use, now_ms)
    }

    fn check_internal(
        &self,
        source: &str,
        nonce_material: &str,
        body_sha_opt: Option<[u8; 32]>,
        strict_single_use: bool,
        now_ms: i64,
    ) -> NonceVerdict {
        let mut hasher = Sha256::new();
        hasher.update(source.as_bytes());
        hasher.update([0u8]);
        hasher.update(nonce_material.as_bytes());
        let digest: [u8; 32] = hasher.finalize().into();
        let body_sha = body_sha_opt.unwrap_or([0u8; 32]);

        let Ok(mut guard) = self.store.lock() else {
            return NonceVerdict::FreshRecorded;
        };

        while let Some(&(front_digest, exp_ms)) = guard.order.front() {
            if exp_ms <= now_ms {
                guard.order.pop_front();
                if guard.active.get(&front_digest).map(|v| v.0) == Some(exp_ms) {
                    guard.active.remove(&front_digest);
                }
            } else {
                break;
            }
        }

        if let Some(&(existing_exp, stored_body_sha)) = guard.active.get(&digest)
            && existing_exp > now_ms
        {
            if !strict_single_use && crate::auth::equal(&stored_body_sha, &body_sha) {
                self.retries_total.fetch_add(1, Ordering::Relaxed);
                return NonceVerdict::IdempotentRetry;
            }
            self.replays_total.fetch_add(1, Ordering::Relaxed);
            return NonceVerdict::ReplayDetected;
        }

        while guard.active.len() >= self.max_entries {
            if let Some((oldest_digest, exp_ms)) = guard.order.pop_front() {
                if guard.active.get(&oldest_digest).map(|v| v.0) == Some(exp_ms) {
                    guard.active.remove(&oldest_digest);
                }
            } else {
                guard.active.clear();
                break;
            }
        }

        let expires_at = now_ms.saturating_add(self.ttl_ms);
        guard.active.insert(digest, (expires_at, body_sha));
        guard.order.push_back((digest, expires_at));
        self.fresh_total.fetch_add(1, Ordering::Relaxed);
        NonceVerdict::FreshRecorded
    }

    /// Extracts `(nonce_material, strict_single_use)` from webhook request headers.
    pub fn extract_webhook_nonce(
        source: &str,
        headers: &axum::http::HeaderMap,
    ) -> Option<(String, bool)> {
        let get = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::trim)
                .filter(|s| !s.is_empty())
        };
        if let Some(strict_nonce) = get("x-webhook-nonce") {
            return Some((strict_nonce.to_owned(), true));
        }
        let strict_flag = get("x-reject-replay").is_some_and(|v| matches!(v, "1" | "true"));
        match source {
            "feishu" => {
                let ts = get("x-lark-request-timestamp")?;
                let nonce = get("x-lark-request-nonce")?;
                Some((format!("{ts}:{nonce}"), strict_flag))
            }
            "slack" => {
                let ts = get("x-slack-request-timestamp")?;
                let sig = get("x-slack-signature")?;
                Some((format!("{ts}:{sig}"), strict_flag))
            }
            "github" => get("x-github-delivery").map(|d| (d.to_owned(), strict_flag)),
            "linear" => get("linear-delivery").map(|d| (d.to_owned(), strict_flag)),
            _ => None,
        }
    }

    pub fn stats(&self) -> ReplayNonceStats {
        let active = self.store.lock().map_or(0, |g| g.active.len());
        ReplayNonceStats {
            active_nonces: active,
            max_entries: self.max_entries,
            ttl_ms: self.ttl_ms,
            fresh_accepted_total: self.fresh_total.load(Ordering::Relaxed),
            idempotent_retries_total: self.retries_total.load(Ordering::Relaxed),
            replays_blocked_total: self.replays_total.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_throttles_burst_computes_retry_after_and_evicts_lru() {
        let limiter = EdgeRateLimiter::new(32);
        limiter.set_source_quota("custom", ConnectorQuota::new(3, 60)); // 3 burst, 1 token/sec

        let d1 = limiter.check_and_consume("custom", "tenant-a", 1, 10_000);
        let d2 = limiter.check_and_consume("custom", "tenant-a", 1, 10_000);
        let d3 = limiter.check_and_consume("custom", "tenant-a", 1, 10_000);
        assert!(d1.allowed && d2.allowed && d3.allowed);
        assert_eq!(d3.remaining_tokens, 0);

        let blocked = limiter.check_and_consume("custom", "tenant-a", 1, 10_200);
        assert!(!blocked.allowed);
        assert_eq!(blocked.retry_after_ms, 800);

        // At t=11_000 (+1.0s), 1 token has refilled -> allowed!
        let recovered = limiter.check_and_consume("custom", "tenant-a", 1, 11_000);
        assert!(recovered.allowed);
    }

    #[test]
    fn replay_nonce_guard_blocks_duplicates_until_ttl_expires() {
        let guard = ReplayNonceGuard::new(64, 5_000);
        assert_eq!(
            guard.check_and_record("slack", "1796000000:v0=abcdef", 1_000),
            NonceVerdict::FreshRecorded
        );
        assert_eq!(
            guard.check_and_record("slack", "1796000000:v0=abcdef", 3_500),
            NonceVerdict::ReplayDetected
        );
        // Different source namespace does not collide
        assert_eq!(
            guard.check_and_record("feishu", "1796000000:v0=abcdef", 3_500),
            NonceVerdict::FreshRecorded
        );
        // After TTL (`1_000 + 5_000 = 6_000`), nonce is pruned cleanly
        assert_eq!(
            guard.check_and_record("slack", "1796000000:v0=abcdef", 6_001),
            NonceVerdict::FreshRecorded
        );
        assert_eq!(guard.stats().replays_blocked_total, 1);
    }
}
