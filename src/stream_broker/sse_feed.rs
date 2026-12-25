//! Real-Time W3C Server-Sent Events (`text/event-stream`) Change-Feed (`GET /v1/stream/sse`).
//!
//! Streams live and catch-up inbox events over HTTP/1.1 or Unix Domain Sockets using a
//! zero-extra-crate [`SseMpscBody`] (`impl axum::body::HttpBody`) backed by `http_body_util::Full`:
//! - Resumes seamlessly from `Last-Event-ID` header, `?after_id=`, or `?consumer=` cursor;
//! - Drains historical backlog from SQLite WAL in bounded pages before switching to live push;
//! - Recovers automatically from `broadcast::error::RecvError::Lagged` by emitting an
//!   `event: resync_hint` frame and catching up missed sequence numbers from SQLite WAL.

use std::{
    convert::Infallible,
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::{Body, Bytes, HttpBody},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
};
use http_body_util::{BodyExt, Full, combinators::Frame as NextFrameFuture};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, mpsc};

use crate::{
    auth::header as single_header,
    db::Db,
    error::{Error, Result},
    inbox::now_ms,
    types::InboxQuery,
};

use super::{
    backpressure::SseSubscriberPermit,
    sequence_ring::StreamSubscriptionFilter,
};

/// Bounded per-client SSE frame queue capacity (`128` frames).
pub const SSE_CLIENT_CHANNEL_CAPACITY: usize = 128;

/// Default periodic SSE heartbeat interval (`15 seconds`).
pub const DEFAULT_SSE_HEARTBEAT_MS: u64 = 15_000;

type PollFrameOutput = <NextFrameFuture<'static, Full<Bytes>> as Future>::Output;

/// Query parameters accepted by `GET /v1/stream/sse`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct SseFeedQuery {
    pub after_id: Option<i64>,
    pub consumer: Option<String>,
    /// Comma-separated list of sources (e.g. `"github,slack,dingtalk"`).
    pub sources: Option<String>,
    pub conversation_id: Option<String>,
    pub exclude_policy: Option<String>,
    pub keyword: Option<String>,
    /// Optional cap on emitted `inbox_event` frames before closing cleanly.
    pub max_events: Option<usize>,
    /// Optional idle timeout in milliseconds (`20..=300_000`) after which the stream closes cleanly.
    pub idle_timeout_ms: Option<u64>,
    /// Heartbeat interval in milliseconds (`250..=60_000`, default `15_000`).
    pub heartbeat_ms: Option<u64>,
    /// Include full [`crate::types::InboxEvent`] JSON payload on each `inbox_event` frame (default `true`).
    pub full_event: Option<bool>,
}

/// Structured handshake payload emitted on the initial `event: ready` frame.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SseReadyPayload {
    pub resumed_from_id: i64,
    pub latest_event_id: i64,
    pub server_time_ms: i64,
}

/// Streaming [`HttpBody`] yielding W3C SSE frames from a bounded `tokio::sync::mpsc::Receiver`.
pub struct SseMpscBody {
    rx: mpsc::Receiver<Bytes>,
    _permit: SseSubscriberPermit,
}

impl HttpBody for SseMpscBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<PollFrameOutput> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let mut single = Full::new(chunk);
                let mut fut = single.frame();
                Future::poll(Pin::new(&mut fut), cx)
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Formats a W3C Server-Sent Events frame (`id:`, `event:`, `retry:`, and multi-line safe `data:`).
pub fn format_sse_frame(
    event_name: Option<&str>,
    event_id: Option<i64>,
    retry_ms: Option<u64>,
    data: &str,
) -> Bytes {
    let mut buf = String::with_capacity(data.len() + 64);
    if let Some(id) = event_id {
        buf.push_str(&format!("id: {id}\n"));
    }
    if let Some(name) = event_name.filter(|s| !s.is_empty() && !s.contains(['\r', '\n'])) {
        buf.push_str(&format!("event: {name}\n"));
    }
    if let Some(retry) = retry_ms {
        buf.push_str(&format!("retry: {retry}\n"));
    }
    if data.is_empty() {
        buf.push_str("data:\n");
    } else {
        for line in data.lines() {
            buf.push_str("data: ");
            buf.push_str(line.trim_end_matches('\r'));
            buf.push('\n');
        }
    }
    buf.push('\n');
    Bytes::from(buf)
}

/// Formats an SSE comment keepalive line (`: keepalive <timestamp_ms>\n\n`).
pub fn format_sse_keepalive(high_water_id: i64, now: i64) -> Bytes {
    Bytes::from(format!(": keepalive hw={high_water_id} ts={now}\n\n"))
}

/// Resolves initial SSE cursor precedence: `Last-Event-ID` header > `?after_id=` > `?consumer=` cursor > `latest_event_id`.
pub async fn resolve_initial_sse_cursor(
    db: &Db,
    headers: &HeaderMap,
    q: &SseFeedQuery,
) -> Result<(i64, i64)> {
    let latest = db.latest_event_id().await?;
    if headers.contains_key("last-event-id") {
        let raw = single_header(headers, "last-event-id")
            .ok_or_else(|| Error::bad_request("Invalid Last-Event-ID header"))?;
        let parsed = raw
            .trim()
            .parse::<i64>()
            .map_err(|_| Error::bad_request("Last-Event-ID must be a nonnegative integer"))?;
        if parsed < 0 {
            return Err(Error::bad_request("Last-Event-ID must be nonnegative"));
        }
        return Ok((parsed, latest));
    }
    if let Some(after) = q.after_id {
        if after < 0 {
            return Err(Error::bad_request("after_id must be nonnegative"));
        }
        return Ok((after, latest));
    }
    if let Some(consumer) = &q.consumer {
        let cur = db.consumer(consumer.clone()).await?;
        return Ok((cur.last_event_id, latest));
    }
    Ok((latest, latest))
}

/// Opens a streaming W3C `text/event-stream` HTTP response backed by [`Db`]'s sequence broker.
pub async fn open_sse_response(
    db: Db,
    headers: &HeaderMap,
    q: SseFeedQuery,
) -> Result<Response> {
    let permit = db.stream_backpressure().try_acquire_sse().ok_or_else(|| {
        Error::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "sse_capacity_exceeded",
            "Maximum concurrent SSE connections reached",
        )
    })?;

    let (mut cursor, latest) = resolve_initial_sse_cursor(&db, headers, &q).await?;
    let heartbeat_ms = q
        .heartbeat_ms
        .unwrap_or(DEFAULT_SSE_HEARTBEAT_MS)
        .clamp(250, 60_000);
    let idle_timeout = q
        .idle_timeout_ms
        .map(|ms| Duration::from_millis(ms.clamp(20, 300_000)));
    let max_events = q.max_events.filter(|&m| m > 0);
    let full_event = q.full_event.unwrap_or(true);

    let filter = StreamSubscriptionFilter {
        sources: q
            .sources
            .as_deref()
            .map(|csv| {
                csv.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        conversation_id: q.conversation_id.clone(),
        chat_types: Vec::new(),
        keyword: q.keyword.clone(),
    };
    let exclude_policy = q.exclude_policy.clone();

    // Subscribe to live broadcast BEFORE draining historical WAL gap so zero events can slip
    // between the historical drain and live tailing!
    let mut live_rx = db.sequence_broker().subscribe_live();
    let (tx, rx) = mpsc::channel::<Bytes>(SSE_CLIENT_CHANNEL_CAPACITY);

    tokio::spawn(async move {
        let ready = SseReadyPayload {
            resumed_from_id: cursor,
            latest_event_id: latest,
            server_time_ms: now_ms(),
        };
        let ready_frame = format_sse_frame(
            Some("ready"),
            None,
            Some(2_000),
            &serde_json::to_string(&ready).unwrap_or_else(|_| "{}".into()),
        );
        if tx.send(ready_frame).await.is_err() {
            return;
        }
        db.stream_backpressure().record_frames_emitted(1);

        let mut emitted_events = 0usize;

        // Phase 1: Drain historical WAL backlog `(cursor, current_latest]` if behind.
        if !drain_wal_gap(
            &db,
            &tx,
            &mut cursor,
            &filter,
            exclude_policy.as_deref(),
            full_event,
            max_events,
            &mut emitted_events,
        )
        .await
        {
            return;
        }
        if max_events.is_some_and(|cap| emitted_events >= cap) {
            return;
        }

        // Phase 2: Live push loop with heartbeat and lag-recovery resync
        let mut heartbeat = tokio::time::interval(Duration::from_millis(heartbeat_ms));
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let _ = heartbeat.tick().await;

        loop {
            let recv_fut = async {
                match idle_timeout {
                    Some(dur) => tokio::time::timeout(dur, live_rx.recv()).await.ok(),
                    None => Some(live_rx.recv().await),
                }
            };

            tokio::select! {
                biased;
                maybe_live = recv_fut => {
                    let Some(live_result) = maybe_live else {
                        // Idle timeout elapsed cleanly
                        let eof_frame = format_sse_frame(
                            Some("watermark"),
                            Some(cursor),
                            None,
                            &json!({"cursor": cursor, "reason": "idle_timeout"}).to_string(),
                        );
                        let _ = tx.send(eof_frame).await;
                        return;
                    };

                    match live_result {
                        Ok(notif) => {
                            if notif.id <= cursor {
                                continue;
                            }
                            if !filter.matches_notification(&notif) {
                                cursor = notif.id;
                                continue;
                            }
                            let payload_json = if full_event {
                                match db.event(notif.id, false).await {
                                    Ok(ev) => {
                                        if exclude_policy.as_deref().is_some_and(|p| ev.policy == p) {
                                            cursor = notif.id;
                                            continue;
                                        }
                                        serde_json::to_string(&ev).unwrap_or_default()
                                    }
                                    Err(_) => continue,
                                }
                            } else {
                                serde_json::to_string(&notif).unwrap_or_default()
                            };

                            cursor = notif.id;
                            let frame = format_sse_frame(Some("inbox_event"), Some(cursor), None, &payload_json);
                            if tx.send(frame).await.is_err() {
                                return;
                            }
                            db.stream_backpressure().record_frames_emitted(1);
                            emitted_events += 1;
                            if max_events.is_some_and(|cap| emitted_events >= cap) {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Lagged(skipped)) => {
                            db.stream_backpressure().record_sse_resync();
                            let hint = format_sse_frame(
                                Some("resync_hint"),
                                Some(cursor),
                                None,
                                &json!({"lagged_frames": skipped, "resync_from_id": cursor}).to_string(),
                            );
                            if tx.send(hint).await.is_err() {
                                return;
                            }
                            if !drain_wal_gap(
                                &db,
                                &tx,
                                &mut cursor,
                                &filter,
                                exclude_policy.as_deref(),
                                full_event,
                                max_events,
                                &mut emitted_events,
                            )
                            .await
                            {
                                return;
                            }
                            if max_events.is_some_and(|cap| emitted_events >= cap) {
                                return;
                            }
                        }
                        Err(broadcast::error::RecvError::Closed) => return,
                    }
                }
                _ = heartbeat.tick() => {
                    let hw = db.sequence_broker().high_water_id();
                    if tx.send(format_sse_keepalive(hw, now_ms())).await.is_err() {
                        return;
                    }
                }
            }
        }
    });

    let mut resp = Response::new(Body::new(SseMpscBody {
        rx,
        _permit: permit,
    }));
    *resp.status_mut() = StatusCode::OK;
    let hdrs = resp.headers_mut();
    hdrs.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    hdrs.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-cache, no-store"),
    );
    hdrs.insert(
        "x-accel-buffering",
        HeaderValue::from_static("no"),
    );
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn drain_wal_gap(
    db: &Db,
    tx: &mpsc::Sender<Bytes>,
    cursor: &mut i64,
    filter: &StreamSubscriptionFilter,
    exclude_policy: Option<&str>,
    full_event: bool,
    max_events: Option<usize>,
    emitted_events: &mut usize,
) -> bool {
    loop {
        let single_source = (filter.sources.len() == 1).then(|| filter.sources[0].clone());
        let page = match db
            .inbox(InboxQuery {
                after_id: Some(*cursor),
                source: single_source,
                conversation_id: filter.conversation_id.clone(),
                exclude_policy: exclude_policy.map(str::to_owned),
                q: filter.keyword.clone(),
                limit: Some(64),
                ..InboxQuery::default()
            })
            .await
        {
            Ok(p) => p,
            Err(_) => return false,
        };

        if page.events.is_empty() {
            break;
        }

        for ev in &page.events {
            *cursor = ev.id;
            if !filter.sources.is_empty() && !filter.sources.contains(&ev.source) {
                continue;
            }
            let data = if full_event {
                serde_json::to_string(ev).unwrap_or_default()
            } else {
                let compact = super::sequence_ring::StreamNotification::from_ingested(
                    ev.id,
                    &ev.source,
                    &ev.event,
                    ev.received_at_ms,
                );
                serde_json::to_string(&compact).unwrap_or_default()
            };
            let frame = format_sse_frame(Some("inbox_event"), Some(ev.id), None, &data);
            if tx.send(frame).await.is_err() {
                return false;
            }
            db.stream_backpressure().record_frames_emitted(1);
            *emitted_events += 1;
            if max_events.is_some_and(|cap| *emitted_events >= cap) {
                return true;
            }
        }

        if !page.has_more {
            break;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_multiline_w3c_sse_frames_cleanly() {
        let frame = format_sse_frame(
            Some("inbox_event"),
            Some(42),
            Some(2_000),
            "{\"line\":1}\n{\"line\":2}",
        );
        let text = std::str::from_utf8(&frame).unwrap();
        assert_eq!(
            text,
            "id: 42\nevent: inbox_event\nretry: 2000\ndata: {\"line\":1}\ndata: {\"line\":2}\n\n"
        );
    }
}
