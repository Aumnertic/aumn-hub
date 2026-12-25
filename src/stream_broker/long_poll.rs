//! Zero-Lag HTTP/UDS Long-Poll Change-Feed (`GET /v1/stream/poll`).
//!
//! Eliminates `aumn-agent` and `aumn-cal` patrol polling delays without requiring persistent
//! SSE state when a request/response loop is preferred:
//! 1. Subscribes to [`crate::db::Db::sequence_broker`]'s `tokio::sync::watch` watermark *before*
//!    checking SQLite WAL so zero race window exists between empty check and sleep;
//! 2. Returns immediately (`waited_ms == 0`) whenever unread events `> after_id` already exist;
//! 3. Otherwise sleeps cleanly up to `wait_ms` (`0..=30_000`) and wakes in `<1ms` on commit!

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::now_ms,
    types::{ConsumerCursor, CursorUpdate, InboxEvent, InboxQuery},
};

use super::backpressure::{SheddingDirective, evaluate_consumer_backpressure};

/// Maximum long-poll hold duration permitted per HTTP/UDS request (`30 seconds`).
pub const MAX_LONG_POLL_WAIT_MS: u64 = 30_000;

/// Query parameters for `GET /v1/stream/poll`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct LongPollQuery {
    pub consumer: Option<String>,
    pub after_id: Option<i64>,
    /// Maximum milliseconds to wait for new events when caught up (`0..=30_000`, default `10_000`).
    pub wait_ms: Option<u64>,
    pub limit: Option<u32>,
    pub source: Option<String>,
    pub conversation_id: Option<String>,
    pub policy: Option<String>,
    pub exclude_policy: Option<String>,
    /// Automatically advance `consumer` cursor to `next_cursor` upon delivery (requires write auth).
    #[serde(default)]
    pub auto_ack: bool,
    /// Include adaptive [`SheddingDirective`] backpressure telemetry for `consumer`.
    #[serde(default)]
    pub include_backpressure: bool,
}

/// Structured response envelope returned by `GET /v1/stream/poll`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LongPollResponse {
    pub events: Vec<InboxEvent>,
    pub resumed_from_id: i64,
    pub next_cursor: i64,
    pub latest_event_id: i64,
    pub has_more: bool,
    pub timed_out: bool,
    pub waited_ms: u64,
    pub etag_cursor: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auto_acked_cursor: Option<ConsumerCursor>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shedding_directive: Option<SheddingDirective>,
}

/// Executes a race-free long-poll read against SQLite WAL + [`SequenceRingBroker`] watermark watch.
pub async fn execute_long_poll(
    db: &Db,
    q: LongPollQuery,
    can_write_cursor: bool,
) -> Result<LongPollResponse> {
    if q.auto_ack && q.consumer.is_none() {
        return Err(Error::bad_request("auto_ack=true requires a consumer parameter"));
    }
    if q.auto_ack && !can_write_cursor {
        return Err(Error::forbidden());
    }
    if q.after_id.is_some_and(|id| id < 0) {
        return Err(Error::bad_request("after_id must be nonnegative"));
    }

    let wait_budget_ms = q.wait_ms.unwrap_or(10_000).min(MAX_LONG_POLL_WAIT_MS);
    let _permit = if wait_budget_ms > 0 {
        Some(db.stream_backpressure().try_acquire_long_poll().ok_or_else(|| {
            Error::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "long_poll_capacity_exceeded",
                "Maximum concurrent long-poll waiters reached",
            )
        })?)
    } else {
        None
    };

    let resumed_from_id = match (q.after_id, &q.consumer) {
        (Some(after), _) => after,
        (None, Some(consumer)) => db.consumer(consumer.clone()).await?.last_event_id,
        (None, None) => 0,
    };

    let started = Instant::now();
    let deadline = started + Duration::from_millis(wait_budget_ms);

    // Subscribe to the watermark watch channel BEFORE querying SQLite so any concurrent commit
    // happening right after an empty WAL read marks `watermark_rx` as changed and wakes us!
    let mut watermark_rx = db.sequence_broker().subscribe_watermark();

    loop {
        let _observed_hw = *watermark_rx.borrow_and_update();

        let page = db
            .inbox(InboxQuery {
                after_id: Some(resumed_from_id),
                source: q.source.clone(),
                conversation_id: q.conversation_id.clone(),
                policy: q.policy.clone(),
                exclude_policy: q.exclude_policy.clone(),
                limit: q.limit,
                ..InboxQuery::default()
            })
            .await?;

        // Sync broker watermark floor in case rows were inserted via direct SQLite connection
        db.sequence_broker().advance_watermark_floor(page.latest_event_id);

        if !page.events.is_empty() || wait_budget_ms == 0 {
            let waited_ms = started.elapsed().as_millis() as u64;
            let timed_out = page.events.is_empty();
            return finalize_long_poll(db, &q, resumed_from_id, page, timed_out, waited_ms).await;
        }

        let now_inst = Instant::now();
        if now_inst >= deadline {
            let waited_ms = started.elapsed().as_millis() as u64;
            return finalize_long_poll(db, &q, resumed_from_id, page, true, waited_ms).await;
        }

        let remaining = deadline - now_inst;
        match tokio::time::timeout(remaining, watermark_rx.changed()).await {
            Ok(Ok(())) => {
                // Watermark advanced! Loop around to fetch matching events > resumed_from_id.
                continue;
            }
            Ok(Err(_)) | Err(_) => {
                // Channel closed or wait_ms timeout elapsed; perform one final check or return empty.
                let final_page = db
                    .inbox(InboxQuery {
                        after_id: Some(resumed_from_id),
                        source: q.source.clone(),
                        conversation_id: q.conversation_id.clone(),
                        policy: q.policy.clone(),
                        exclude_policy: q.exclude_policy.clone(),
                        limit: q.limit,
                        ..InboxQuery::default()
                    })
                    .await?;
                let timed_out = final_page.events.is_empty();
                let waited_ms = started.elapsed().as_millis() as u64;
                return finalize_long_poll(db, &q, resumed_from_id, final_page, timed_out, waited_ms)
                    .await;
            }
        }
    }
}

async fn finalize_long_poll(
    db: &Db,
    q: &LongPollQuery,
    resumed_from_id: i64,
    page: crate::types::EventPage,
    timed_out: bool,
    waited_ms: u64,
) -> Result<LongPollResponse> {
    if !page.events.is_empty() {
        db.stream_backpressure()
            .record_frames_emitted(page.events.len() as u64);
    }

    let auto_acked_cursor = if q.auto_ack
        && !page.events.is_empty()
        && let Some(consumer) = &q.consumer
    {
        Some(
            db.update_cursor(
                consumer.clone(),
                CursorUpdate {
                    id: page.next_cursor,
                    meta: None,
                    rewind: false,
                },
                true,
            )
            .await?,
        )
    } else {
        None
    };

    let shedding_directive = if q.include_backpressure
        && let Some(consumer) = &q.consumer
    {
        let backlog = db.backlog(consumer.clone()).await?;
        Some(evaluate_consumer_backpressure(&backlog, now_ms()))
    } else {
        None
    };

    let etag_cursor = format!("W/\"hub-{}-{}\"", page.next_cursor, page.latest_event_id);

    Ok(LongPollResponse {
        events: page.events,
        resumed_from_id,
        next_cursor: page.next_cursor,
        latest_event_id: page.latest_event_id,
        has_more: page.has_more,
        timed_out,
        waited_ms,
        etag_cursor,
        auto_acked_cursor,
        shedding_directive,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        stream_broker::sse_feed::{SseFeedQuery, open_sse_response},
        types::NewEvent,
    };
    use axum::{body::to_bytes, http::HeaderMap};

    #[tokio::test]
    async fn long_poll_wakes_immediately_on_commit_and_sse_streams_bounded_events() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        let db_writer = db.clone();
        let producer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(35)).await;
            db_writer
                .ingest(
                    "dingtalk".into(),
                    NewEvent {
                        conversation_id: Some("group-1".into()),
                        body: "instant wakeup signal".into(),
                        ..Default::default()
                    },
                    "{}".into(),
                )
                .await
                .unwrap();
        });

        let poll_resp = execute_long_poll(
            &db,
            LongPollQuery {
                consumer: Some("aumn-agent".into()),
                wait_ms: Some(4_000),
                auto_ack: true,
                include_backpressure: true,
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap();
        producer.await.unwrap();

        assert!(!poll_resp.timed_out);
        assert!(poll_resp.waited_ms < 2_000);
        assert_eq!(poll_resp.events.len(), 1);
        assert_eq!(poll_resp.next_cursor, 1);
        assert_eq!(
            poll_resp.auto_acked_cursor.unwrap().last_event_id,
            1
        );

        // Verify SSE endpoint streams `event: ready` + historical `event: inbox_event` (`id: 1`)
        // when resuming from `Last-Event-ID: 0` with `max_events = 1`!
        let mut hdrs = HeaderMap::new();
        hdrs.insert("last-event-id", "0".parse().unwrap());
        let sse_resp = open_sse_response(
            db,
            &hdrs,
            SseFeedQuery {
                max_events: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let raw_sse = to_bytes(sse_resp.into_body(), 64 * 1024).await.unwrap();
        let sse_text = std::str::from_utf8(&raw_sse).unwrap();
        assert!(sse_text.contains("event: ready\n"));
        assert!(sse_text.contains("id: 1\nevent: inbox_event\n"));
        assert!(sse_text.contains("instant wakeup signal"));
    }
}
