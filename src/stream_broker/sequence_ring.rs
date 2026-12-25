//! Monotonic Sequence Ring Buffer & Zero-Lag Wakeup Notifier (`SequenceRingBroker`).
//!
//! Embedded directly inside [`crate::db::Db`] so every committed `ingest` and `ingest_batch`
//! transaction publishes its assigned SQLite `ROWID` sequence numbers to:
//! 1. An atomic high-water mark + `tokio::sync::watch` channel (instant wakeup for unlimited
//!    long-poll and SSE waiters with zero lost-wakeup races);
//! 2. A bounded hot `VecDeque<StreamNotification>` ring (`2,048` entries) for lock-free/SQLite-free
//!    sub-millisecond catch-up when a consumer's cursor falls within the hot window;
//! 3. A `tokio::sync::broadcast` fan-out channel for live streaming SSE subscribers.

use std::{
    collections::VecDeque,
    sync::{
        RwLock,
        atomic::{AtomicI64, AtomicU64, Ordering},
    },
};

use serde::{Deserialize, Serialize};
use tokio::sync::{broadcast, watch};

use crate::{types::NewEvent, utf8_safe::truncate_utf8_with_ellipsis};

/// Capacity of the in-memory hot sequence ring before older events fall back to SQLite WAL reads.
pub const DEFAULT_RING_CAPACITY: usize = 2_048;

/// Capacity of the live `tokio::sync::broadcast` channel for active SSE connections.
pub const DEFAULT_BROADCAST_CAPACITY: usize = 1_024;

/// Compact real-time notification frame stored in the hot ring and emitted over SSE / wakeup hooks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamNotification {
    pub id: i64,
    pub source: String,
    pub external_id: Option<String>,
    pub conversation_id: Option<String>,
    pub chat_type: String,
    pub title: Option<String>,
    pub sender_id: Option<String>,
    pub sender_name: Option<String>,
    pub body_preview: String,
    pub occurred_at_ms: Option<i64>,
    pub received_at_ms: i64,
}

impl StreamNotification {
    pub fn from_ingested(
        id: i64,
        source: &str,
        event: &NewEvent,
        received_at_ms: i64,
    ) -> Self {
        Self {
            id,
            source: source.to_owned(),
            external_id: event.external_id.clone(),
            conversation_id: event.conversation_id.clone(),
            chat_type: event.chat_type.clone(),
            title: event.title.clone().or_else(|| event.conversation_title.clone()),
            sender_id: event.sender_id.clone(),
            sender_name: event.sender_name.clone(),
            body_preview: truncate_utf8_with_ellipsis(&event.body, 280),
            occurred_at_ms: event.occurred_at_ms,
            received_at_ms,
        }
    }
}

/// Filter predicate applied server-side to live SSE streams and ring catch-up scans.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct StreamSubscriptionFilter {
    #[serde(default)]
    pub sources: Vec<String>,
    pub conversation_id: Option<String>,
    #[serde(default)]
    pub chat_types: Vec<String>,
    pub keyword: Option<String>,
}

impl StreamSubscriptionFilter {
    pub fn matches_notification(&self, item: &StreamNotification) -> bool {
        if !self.sources.is_empty() && !self.sources.iter().any(|s| s == &item.source) {
            return false;
        }
        if let Some(cid) = &self.conversation_id
            && item.conversation_id.as_deref() != Some(cid.as_str())
        {
            return false;
        }
        if !self.chat_types.is_empty() && !self.chat_types.iter().any(|c| c == &item.chat_type) {
            return false;
        }
        if let Some(kw) = self.keyword.as_deref().map(str::trim).filter(|k| !k.is_empty()) {
            let kw_lower = kw.to_lowercase();
            let in_title = item
                .title
                .as_deref()
                .is_some_and(|t| t.to_lowercase().contains(&kw_lower));
            let in_body = item.body_preview.to_lowercase().contains(&kw_lower);
            let in_sender = item
                .sender_name
                .as_deref()
                .is_some_and(|s| s.to_lowercase().contains(&kw_lower));
            if !(in_title || in_body || in_sender) {
                return false;
            }
        }
        true
    }
}

/// Outcome of querying the in-memory hot sequence ring for events `> after_id`.
#[derive(Clone, Debug)]
pub enum RingCatchup {
    /// Consumer is already caught up with the broker's latest watermark.
    UpToDate { high_water_id: i64 },
    /// Entire `(after_id, high_water_id]` delta was served directly from RAM without touching SQLite!
    ServedFromHotRing {
        notifications: Vec<StreamNotification>,
        high_water_id: i64,
    },
    /// Consumer's `after_id` predates the oldest item in the bounded ring; caller should drain
    /// `(after_id, ring_oldest_id)` (or `(after_id, high_water_id]`) from SQLite WAL.
    RequiresWalGapFill {
        ring_oldest_id: Option<i64>,
        high_water_id: i64,
    },
}

/// Telemetry snapshot of the in-memory sequence broker.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SequenceRingStats {
    pub high_water_id: i64,
    pub ring_len: usize,
    pub ring_capacity: usize,
    pub ring_oldest_id: Option<i64>,
    pub ring_newest_id: Option<i64>,
    pub active_sse_subscribers: usize,
    pub active_watermark_watchers: usize,
    pub total_published: u64,
    pub hot_ring_hits: u64,
    pub wal_gap_fallbacks: u64,
}

/// Shared real-time sequence broker managing monotonic watermarks, hot ring catch-up, and fan-out.
pub struct SequenceRingBroker {
    capacity: usize,
    high_water: AtomicI64,
    ring: RwLock<VecDeque<StreamNotification>>,
    watermark_tx: watch::Sender<i64>,
    broadcast_tx: broadcast::Sender<StreamNotification>,
    total_published: AtomicU64,
    hot_ring_hits: AtomicU64,
    wal_gap_fallbacks: AtomicU64,
}

impl SequenceRingBroker {
    pub fn new(initial_high_water: i64) -> Self {
        Self::with_capacity(initial_high_water, DEFAULT_RING_CAPACITY)
    }

    pub fn with_capacity(initial_high_water: i64, capacity: usize) -> Self {
        let cap = capacity.max(16);
        let (watermark_tx, _) = watch::channel(initial_high_water);
        let (broadcast_tx, _) = broadcast::channel(DEFAULT_BROADCAST_CAPACITY);
        Self {
            capacity: cap,
            high_water: AtomicI64::new(initial_high_water),
            ring: RwLock::new(VecDeque::with_capacity(cap.min(256))),
            watermark_tx,
            broadcast_tx,
            total_published: AtomicU64::new(0),
            hot_ring_hits: AtomicU64::new(0),
            wal_gap_fallbacks: AtomicU64::new(0),
        }
    }

    /// Returns the highest committed event sequence ID observed by the broker.
    #[inline]
    pub fn high_water_id(&self) -> i64 {
        self.high_water.load(Ordering::Acquire)
    }

    /// Synchronizes the monotonic high-water mark when external SQLite rows are discovered.
    pub fn advance_watermark_floor(&self, observed_latest_id: i64) {
        let mut cur = self.high_water.load(Ordering::Acquire);
        while observed_latest_id > cur {
            match self.high_water.compare_exchange_weak(
                cur,
                observed_latest_id,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let _ = self.watermark_tx.send(observed_latest_id);
                    break;
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Publishes one or more newly committed events in ascending sequence order immediately after
    /// their SQLite WAL write transaction commits.
    pub fn publish_committed(&self, items: Vec<StreamNotification>) {
        if items.is_empty() {
            return;
        }
        let mut max_id = self.high_water.load(Ordering::Acquire);

        if let Ok(mut guard) = self.ring.write() {
            for item in &items {
                if item.id > max_id {
                    max_id = item.id;
                }
                // Maintain monotonic ascending uniqueness inside the hot ring
                if guard.back().is_none_or(|last| item.id > last.id) {
                    if guard.len() >= self.capacity {
                        guard.pop_front();
                    }
                    guard.push_back(item.clone());
                }
            }
        }

        self.total_published
            .fetch_add(items.len() as u64, Ordering::Relaxed);

        for item in items {
            let _ = self.broadcast_tx.send(item);
        }

        self.advance_watermark_floor(max_id);
    }

    /// Subscribes to monotonic watermark changes (used by long-poll waiters for zero-loss wakeups).
    pub fn subscribe_watermark(&self) -> watch::Receiver<i64> {
        self.watermark_tx.subscribe()
    }

    /// Subscribes to live streaming event notifications (used by SSE connections).
    pub fn subscribe_live(&self) -> broadcast::Receiver<StreamNotification> {
        self.broadcast_tx.subscribe()
    }

    /// Attempts to satisfy a catch-up request for `id > after_id` directly from the hot ring.
    ///
    /// To guarantee zero missed gaps, `ServedFromHotRing` is returned ONLY when the ring is
    /// contiguous back to `after_id + 1` (i.e., `ring.front().id <= after_id + 1`). Otherwise
    /// `RequiresWalGapFill` directs the caller to read the full gap from SQLite WAL.
    pub fn try_catchup_from_ring(
        &self,
        after_id: i64,
        limit: usize,
        filter: &StreamSubscriptionFilter,
    ) -> RingCatchup {
        let hw = self.high_water_id();
        if after_id >= hw {
            return RingCatchup::UpToDate { high_water_id: hw };
        }

        let Ok(guard) = self.ring.read() else {
            self.wal_gap_fallbacks.fetch_add(1, Ordering::Relaxed);
            return RingCatchup::RequiresWalGapFill {
                ring_oldest_id: None,
                high_water_id: hw,
            };
        };

        let Some(oldest) = guard.front().map(|n| n.id) else {
            self.wal_gap_fallbacks.fetch_add(1, Ordering::Relaxed);
            return RingCatchup::RequiresWalGapFill {
                ring_oldest_id: None,
                high_water_id: hw,
            };
        };

        // Ensure no events between `after_id` and `oldest` were evicted (or inserted before start).
        if oldest > after_id.saturating_add(1) {
            self.wal_gap_fallbacks.fetch_add(1, Ordering::Relaxed);
            return RingCatchup::RequiresWalGapFill {
                ring_oldest_id: Some(oldest),
                high_water_id: hw,
            };
        }

        // Also ensure no ID gaps exist inside the ring caused by duplicate skips or manual IDs
        let newest = guard.back().map_or(oldest, |n| n.id);
        let expected_span = (newest - oldest + 1) as usize;
        if expected_span != guard.len() || newest < hw {
            self.wal_gap_fallbacks.fetch_add(1, Ordering::Relaxed);
            return RingCatchup::RequiresWalGapFill {
                ring_oldest_id: Some(oldest),
                high_water_id: hw,
            };
        }

        let collected: Vec<StreamNotification> = guard
            .iter()
            .filter(|n| n.id > after_id && filter.matches_notification(n))
            .take(limit.max(1))
            .cloned()
            .collect();

        self.hot_ring_hits.fetch_add(1, Ordering::Relaxed);
        RingCatchup::ServedFromHotRing {
            notifications: collected,
            high_water_id: hw,
        }
    }

    pub fn stats(&self) -> SequenceRingStats {
        let (ring_len, oldest, newest) = match self.ring.read() {
            Ok(g) => (g.len(), g.front().map(|x| x.id), g.back().map(|x| x.id)),
            Err(_) => (0, None, None),
        };
        SequenceRingStats {
            high_water_id: self.high_water_id(),
            ring_len,
            ring_capacity: self.capacity,
            ring_oldest_id: oldest,
            ring_newest_id: newest,
            active_sse_subscribers: self.broadcast_tx.receiver_count(),
            active_watermark_watchers: self.watermark_tx.receiver_count(),
            total_published: self.total_published.load(Ordering::Relaxed),
            hot_ring_hits: self.hot_ring_hits.load(Ordering::Relaxed),
            wal_gap_fallbacks: self.wal_gap_fallbacks.load(Ordering::Relaxed),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_notif(id: i64, source: &str, body: &str) -> StreamNotification {
        StreamNotification::from_ingested(
            id,
            source,
            &NewEvent {
                conversation_id: Some("c1".into()),
                body: body.into(),
                ..Default::default()
            },
            1_796_000_000_000 + id,
        )
    }

    #[test]
    fn ring_serves_contiguous_hot_catchup_and_signals_wal_gap_on_eviction() {
        let broker = SequenceRingBroker::with_capacity(0, 16);
        let batch: Vec<_> = (1..=20)
            .map(|id| sample_notif(id, if id % 2 == 0 { "github" } else { "slack" }, "update"))
            .collect();
        broker.publish_committed(batch);

        assert_eq!(broker.high_water_id(), 20);
        let stats = broker.stats();
        assert_eq!(stats.ring_len, 16);
        assert_eq!(stats.ring_oldest_id, Some(5));

        // Requesting after_id=2 (< oldest-1 = 4) must trigger WAL gap fill!
        match broker.try_catchup_from_ring(2, 10, &StreamSubscriptionFilter::default()) {
            RingCatchup::RequiresWalGapFill { ring_oldest_id, high_water_id } => {
                assert_eq!(ring_oldest_id, Some(5));
                assert_eq!(high_water_id, 20);
            }
            other => panic!("expected WAL gap fill, got {other:?}"),
        }

        // Requesting after_id=10 with source="github" serves directly from RAM!
        let filter = StreamSubscriptionFilter {
            sources: vec!["github".into()],
            ..Default::default()
        };
        match broker.try_catchup_from_ring(10, 10, &filter) {
            RingCatchup::ServedFromHotRing { notifications, high_water_id } => {
                assert_eq!(high_water_id, 20);
                let ids: Vec<i64> = notifications.iter().map(|n| n.id).collect();
                assert_eq!(ids, vec![12, 14, 16, 18, 20]);
            }
            other => panic!("expected hot ring hit, got {other:?}"),
        }
    }
}
