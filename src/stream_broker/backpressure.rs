//! Credit-Based Flow Control, Slow-Consumer Lag Telemetry & Priority Shedding Governor.
//!
//! Tracks active SSE stream connections, active long-poll waiters, and per-consumer backlog lag
//! regimes (`Healthy`, `Elevated`, `Congested`, `CriticalShedding`), computing deterministic
//! priority-shedding directives so urgent `priority` and `break_glass` signals are never starved
//! during flood conditions.

use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

use serde::{Deserialize, Serialize};

use crate::types::ConsumerBacklog;

/// Default hard cap on concurrent open SSE change-feed connections per Hub daemon.
pub const DEFAULT_MAX_SSE_SUBSCRIBERS: usize = 256;

/// Default hard cap on concurrent parked HTTP/UDS long-poll waiters per Hub daemon.
pub const DEFAULT_MAX_LONG_POLL_WAITERS: usize = 512;

/// Default maximum unacknowledged leased events permitted per competing-consumer group member.
pub const DEFAULT_MAX_MEMBER_INFLIGHT: usize = 64;

/// Coarse load & lag regime experienced by a consumer or the global stream broker.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LagRegime {
    /// Unread lag `< 50` events and oldest unread `< 60s`.
    Healthy,
    /// Unread lag `50..500` events or oldest unread `60s..5m`.
    Elevated,
    /// Unread lag `500..2500` events or oldest unread `5m..30m`: coalesce `digest_only` & skip `mute`.
    Congested,
    /// Unread lag `>= 2500` events or oldest unread `>= 30m`: prioritize `priority` & `break_glass` first.
    CriticalShedding,
}

impl LagRegime {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Elevated => "elevated",
            Self::Congested => "congested",
            Self::CriticalShedding => "critical_shedding",
        }
    }
}

/// Actionable flow-control directive computed for an `aumn-agent` or `aumn-cal` consumer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SheddingDirective {
    pub consumer_id: String,
    pub regime: LagRegime,
    pub unread_count: i64,
    pub oldest_lag_ms: i64,
    pub recommended_batch_size: u32,
    pub prioritize_urgent_only: bool,
    pub coalesce_digest_only: bool,
    pub drop_muted_conversations: bool,
    pub suppress_near_duplicates: bool,
    pub rationale: String,
}

/// RAII permit tracking an active SSE streaming connection.
#[derive(Debug)]
pub struct SseSubscriberPermit {
    counter: Arc<AtomicUsize>,
}

impl Drop for SseSubscriberPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII permit tracking an active parked long-poll request.
#[derive(Debug)]
pub struct LongPollWaiterPermit {
    counter: Arc<AtomicUsize>,
}

impl Drop for LongPollWaiterPermit {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Live telemetry snapshot of stream broker concurrency and flow-control counters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BackpressureSnapshot {
    pub active_sse_connections: usize,
    pub max_sse_connections: usize,
    pub active_long_poll_waiters: usize,
    pub max_long_poll_waiters: usize,
    pub rejected_sse_admissions: u64,
    pub rejected_long_poll_admissions: u64,
    pub sse_lag_resyncs: u64,
    pub total_frames_emitted: u64,
}

/// Shared lock-free admission and backpressure governor embedded alongside `SequenceRingBroker`.
pub struct BackpressureController {
    max_sse: usize,
    max_long_poll: usize,
    active_sse: Arc<AtomicUsize>,
    active_long_poll: Arc<AtomicUsize>,
    rejected_sse: AtomicU64,
    rejected_long_poll: AtomicU64,
    sse_lag_resyncs: AtomicU64,
    total_frames_emitted: AtomicU64,
}

impl Default for BackpressureController {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_SSE_SUBSCRIBERS, DEFAULT_MAX_LONG_POLL_WAITERS)
    }
}

impl BackpressureController {
    pub fn new(max_sse: usize, max_long_poll: usize) -> Self {
        Self {
            max_sse: max_sse.max(4),
            max_long_poll: max_long_poll.max(8),
            active_sse: Arc::new(AtomicUsize::new(0)),
            active_long_poll: Arc::new(AtomicUsize::new(0)),
            rejected_sse: AtomicU64::new(0),
            rejected_long_poll: AtomicU64::new(0),
            sse_lag_resyncs: AtomicU64::new(0),
            total_frames_emitted: AtomicU64::new(0),
        }
    }

    /// Atomically acquires a bounded SSE connection slot, returning `None` (`503 Service Unavailable`)
    /// when `max_sse` concurrent connections are already open.
    pub fn try_acquire_sse(&self) -> Option<SseSubscriberPermit> {
        let mut cur = self.active_sse.load(Ordering::Acquire);
        loop {
            if cur >= self.max_sse {
                self.rejected_sse.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self.active_sse.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(SseSubscriberPermit {
                        counter: Arc::clone(&self.active_sse),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Atomically acquires a bounded long-poll waiter slot, returning `None` when saturated.
    pub fn try_acquire_long_poll(&self) -> Option<LongPollWaiterPermit> {
        let mut cur = self.active_long_poll.load(Ordering::Acquire);
        loop {
            if cur >= self.max_long_poll {
                self.rejected_long_poll.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            match self.active_long_poll.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(LongPollWaiterPermit {
                        counter: Arc::clone(&self.active_long_poll),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    #[inline]
    pub fn record_sse_resync(&self) {
        self.sse_lag_resyncs.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn record_frames_emitted(&self, count: u64) {
        self.total_frames_emitted.fetch_add(count, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> BackpressureSnapshot {
        BackpressureSnapshot {
            active_sse_connections: self.active_sse.load(Ordering::Acquire),
            max_sse_connections: self.max_sse,
            active_long_poll_waiters: self.active_long_poll.load(Ordering::Acquire),
            max_long_poll_waiters: self.max_long_poll,
            rejected_sse_admissions: self.rejected_sse.load(Ordering::Relaxed),
            rejected_long_poll_admissions: self.rejected_long_poll.load(Ordering::Relaxed),
            sse_lag_resyncs: self.sse_lag_resyncs.load(Ordering::Relaxed),
            total_frames_emitted: self.total_frames_emitted.load(Ordering::Relaxed),
        }
    }
}

/// Evaluates a [`ConsumerBacklog`] snapshot at `now_ms` and produces an adaptive
/// [`SheddingDirective`] guiding batch sizing and low-priority shedding.
pub fn evaluate_consumer_backpressure(
    backlog: &ConsumerBacklog,
    now_ms: i64,
) -> SheddingDirective {
    let unread = backlog.unread_count.max(0);
    let oldest_lag_ms = backlog
        .oldest_received_at_ms
        .map_or(0, |ts| (now_ms - ts).max(0));

    let regime = if unread >= 2_500 || (unread >= 200 && oldest_lag_ms >= 30 * 60 * 1_000) {
        LagRegime::CriticalShedding
    } else if unread >= 500 || (unread >= 50 && oldest_lag_ms >= 5 * 60 * 1_000) {
        LagRegime::Congested
    } else if unread >= 50 || oldest_lag_ms >= 60 * 1_000 {
        LagRegime::Elevated
    } else {
        LagRegime::Healthy
    };

    let (batch_size, urgent_only, coalesce_digest, drop_muted, suppress_dups, rationale) =
        match regime {
            LagRegime::Healthy => (
                32,
                false,
                false,
                true,
                false,
                "Consumer cursor is real-time healthy; deliver full fidelity stream.".into(),
            ),
            LagRegime::Elevated => (
                64,
                false,
                false,
                true,
                true,
                format!(
                    "Elevated backlog ({unread} unread, {oldest_lag_ms}ms lag): suppress near-duplicate storm items."
                ),
            ),
            LagRegime::Congested => (
                128,
                false,
                true,
                true,
                true,
                format!(
                    "Congested backlog ({unread} unread, {oldest_lag_ms}ms lag): coalesce digest_only conversations."
                ),
            ),
            LagRegime::CriticalShedding => (
                200,
                true,
                true,
                true,
                true,
                format!(
                    "Critical lag ({unread} unread, {oldest_lag_ms}ms lag): drain priority & break_glass signals first."
                ),
            ),
        };

    SheddingDirective {
        consumer_id: backlog.consumer_id.clone(),
        regime,
        unread_count: unread,
        oldest_lag_ms,
        recommended_batch_size: batch_size,
        prioritize_urgent_only: urgent_only,
        coalesce_digest_only: coalesce_digest,
        drop_muted_conversations: drop_muted,
        suppress_near_duplicates: suppress_dups,
        rationale,
    }
}

/// Computes remaining credit window (`0..=max_inflight`) for a competing-consumer member.
pub fn compute_claim_credit(
    requested_batch: usize,
    member_current_inflight: usize,
    max_member_inflight: usize,
) -> usize {
    let cap = max_member_inflight.max(1);
    let available = cap.saturating_sub(member_current_inflight);
    requested_batch.min(available)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_admission_permits_and_escalates_shedding_regimes() {
        let ctrl = BackpressureController::new(4, 8);
        let p1 = ctrl.try_acquire_sse().unwrap();
        let p2 = ctrl.try_acquire_sse().unwrap();
        let p3 = ctrl.try_acquire_sse().unwrap();
        let p4 = ctrl.try_acquire_sse().unwrap();
        assert!(ctrl.try_acquire_sse().is_none());
        assert_eq!(ctrl.snapshot().rejected_sse_admissions, 1);
        drop((p1, p2, p3, p4));
        assert_eq!(ctrl.snapshot().active_sse_connections, 0);

        let critical_backlog = ConsumerBacklog {
            consumer_id: "aumn-agent".into(),
            last_event_id: 100,
            latest_event_id: 3_100,
            unread_count: 3_000,
            oldest_event_id: Some(101),
            oldest_received_at_ms: Some(1_000_000),
            by_source: Vec::new(),
        };
        let dir = evaluate_consumer_backpressure(&critical_backlog, 3_500_000);
        assert_eq!(dir.regime, LagRegime::CriticalShedding);
        assert!(dir.prioritize_urgent_only);
        assert_eq!(compute_claim_credit(20, 60, 64), 4);
    }
}
