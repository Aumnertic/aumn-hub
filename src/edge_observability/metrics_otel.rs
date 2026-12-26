//! Prometheus / OpenMetrics Text Exposition & W3C Trace-Context / OTLP Span Telemetry.
//!
//! Zero external metrics/tracing crates required:
//! - Lock-free HTTP request counters, webhook ingestion counters, PII redaction counters, and
//!   12-bucket cumulative latency histograms (`0.5ms ..= 2500ms`, `+Inf`);
//! - Live SQLite & Stream-Broker operational gauges (`aumn_hub_events_latest_id`,
//!   `aumn_hub_consumer_unread_events`, `aumn_hub_dlq_entries`, `aumn_hub_sla_breaches`,
//!   `aumn_hub_cal_outbox_pending`, `aumn_hub_stream_ring_len`);
//! - W3C Trace Context (`traceparent: 00-<32hex_trace_id>-<16hex_span_id>-<2hex_flags>`) parser,
//!   deterministic child `span_id` generator, response `x-trace-id` / `traceparent` echo, and a
//!   bounded 512-span OTLP-JSON-compatible trace ring buffer (`GET /v1/observability/traces`).

use std::{
    collections::{BTreeMap, VecDeque},
    fmt::Write as _,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use axum::http::HeaderMap;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{auth::header as single_header, db::Db, error::Result, inbox::now_ms};

/// Histogram upper bounds in microseconds (`0.5ms` up to `2.5s`).
pub const HISTOGRAM_BUCKETS_US: [u64; 11] = [
    500,        // 0.0005s
    1_000,      // 0.001s
    2_500,      // 0.0025s
    5_000,      // 0.005s
    10_000,     // 0.010s
    25_000,     // 0.025s
    50_000,     // 0.050s
    100_000,    // 0.100s
    250_000,    // 0.250s
    500_000,    // 0.500s
    2_500_000,  // 2.500s
];

const MAX_RETAINED_SPANS: usize = 512;

/// Parsed W3C Trace Context `traceparent` header (`version = 00`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct W3cTraceContext {
    pub trace_id: String,
    pub parent_span_id: Option<String>,
    pub span_id: String,
    pub trace_flags: u8,
    pub tracestate: Option<String>,
}

impl W3cTraceContext {
    /// Parses incoming `traceparent` (and optional `tracestate`) headers, or mints a fresh root
    /// trace context when absent or malformed so every request carries a valid 128-bit `trace_id`.
    pub fn from_headers_or_new(headers: &HeaderMap, seed_seq: u64, now_us: u64) -> Self {
        let tracestate = single_header(headers, "tracestate")
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 512)
            .map(str::to_owned);

        if let Some(raw_tp) = single_header(headers, "traceparent")
            && let Some((tid, pid, flags)) = parse_w3c_traceparent(raw_tp)
        {
            let child_span = mint_hex_id(b"child-span", &tid, seed_seq, now_us, 16);
            return Self {
                trace_id: tid,
                parent_span_id: Some(pid),
                span_id: child_span,
                trace_flags: flags,
                tracestate,
            };
        }

        let trace_id = mint_hex_id(b"root-trace", "aumn-hub", seed_seq, now_us, 32);
        let span_id = mint_hex_id(b"root-span", &trace_id, seed_seq, now_us, 16);
        Self {
            trace_id,
            parent_span_id: None,
            span_id,
            trace_flags: 0x01,
            tracestate,
        }
    }

    pub fn format_traceparent(&self) -> String {
        format!("00-{}-{}-{:02x}", self.trace_id, self.span_id, self.trace_flags)
    }
}

/// Parses `00-<32_lower_hex>-<16_lower_hex>-<2_lower_hex>`, rejecting all-zero trace or span IDs
/// per the W3C Trace Context specification.
pub fn parse_w3c_traceparent(raw: &str) -> Option<(String, String, u8)> {
    let mut parts = raw.trim().split('-');
    let ver = parts.next()?;
    let tid = parts.next()?;
    let sid = parts.next()?;
    let flg = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if ver != "00" || tid.len() != 32 || sid.len() != 16 || flg.len() != 2 {
        return None;
    }
    let valid_lower_hex = |s: &str| s.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
    if !valid_lower_hex(tid) || !valid_lower_hex(sid) || !valid_lower_hex(flg) {
        return None;
    }
    if tid.bytes().all(|b| b == b'0') || sid.bytes().all(|b| b == b'0') {
        return None;
    }
    let flags = u8::from_str_radix(flg, 16).ok()?;
    Some((tid.to_owned(), sid.to_owned(), flags))
}

fn mint_hex_id(domain: &[u8], parent: &str, seq: u64, now_us: u64, hex_chars: usize) -> String {
    let mut sha = Sha256::new();
    sha.update(domain);
    sha.update(parent.as_bytes());
    sha.update(seq.to_le_bytes());
    sha.update(now_us.to_le_bytes());
    let mut hex_out = hex::encode(sha.finalize());
    hex_out.truncate(hex_chars);
    if hex_out.bytes().all(|b| b == b'0') {
        hex_out.pop();
        hex_out.push('1');
    }
    hex_out
}

/// Exportable OpenTelemetry-compatible request/operation span record.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportedTraceSpan {
    pub trace_id: String,
    pub span_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    pub name: String,
    pub method: String,
    pub route_group: String,
    pub status_code: u16,
    pub start_time_ms: i64,
    pub duration_us: u64,
    pub error: bool,
}

/// Lock-free fixed-bucket latency histogram for an operational route family.
pub struct LatencyHistogram {
    buckets: [AtomicU64; 11],
    inf_count: AtomicU64,
    sum_us: AtomicU64,
}

impl Default for LatencyHistogram {
    fn default() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            inf_count: AtomicU64::new(0),
            sum_us: AtomicU64::new(0),
        }
    }
}

impl LatencyHistogram {
    pub fn observe_us(&self, duration_us: u64) {
        for (idx, &bound) in HISTOGRAM_BUCKETS_US.iter().enumerate() {
            if duration_us <= bound {
                self.buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.inf_count.fetch_add(1, Ordering::Relaxed);
        self.sum_us.fetch_add(duration_us, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> ([u64; 11], u64, u64) {
        let mut counts = [0u64; 11];
        for (i, slot) in self.buckets.iter().enumerate() {
            counts[i] = slot.load(Ordering::Relaxed);
        }
        (
            counts,
            self.inf_count.load(Ordering::Relaxed),
            self.sum_us.load(Ordering::Relaxed),
        )
    }
}

/// In-memory Prometheus & OTLP telemetry registry embedded inside [`crate::db::Db`].
pub struct TelemetryRegistry {
    started_at_ms: i64,
    span_seq: AtomicU64,
    http_histograms: [LatencyHistogram; 7],
    ingest_hist: LatencyHistogram,
    http_counts: Mutex<BTreeMap<(String, String, u16), u64>>,
    ingest_counts: Mutex<BTreeMap<(String, bool), u64>>,
    redaction_counts: Mutex<BTreeMap<String, u64>>,
    spans: Mutex<VecDeque<ExportedTraceSpan>>,
}

impl Default for TelemetryRegistry {
    fn default() -> Self {
        Self::new()
    }
}

const ROUTE_FAMILIES: [&str; 7] = [
    "health",
    "webhooks",
    "inbox",
    "connectors",
    "triage",
    "stream",
    "trilogy_and_obs",
];

pub fn classify_route_family(path: &str) -> (usize, &'static str) {
    if matches!(path, "/healthz" | "/livez" | "/readyz" | "/metrics") {
        (0, ROUTE_FAMILIES[0])
    } else if path.starts_with("/webhooks/") {
        (1, ROUTE_FAMILIES[1])
    } else if path.starts_with("/v1/inbox")
        || path.starts_with("/v1/conversations")
        || path.starts_with("/v1/consumers")
        || path == "/mcp"
    {
        (2, ROUTE_FAMILIES[2])
    } else if path.starts_with("/v1/connectors") {
        (3, ROUTE_FAMILIES[3])
    } else if path.starts_with("/v1/triage") {
        (4, ROUTE_FAMILIES[4])
    } else if path.starts_with("/v1/stream") {
        (5, ROUTE_FAMILIES[5])
    } else {
        (6, ROUTE_FAMILIES[6])
    }
}

impl TelemetryRegistry {
    pub fn new() -> Self {
        Self {
            started_at_ms: now_ms(),
            span_seq: AtomicU64::new(1),
            http_histograms: std::array::from_fn(|_| LatencyHistogram::default()),
            ingest_hist: LatencyHistogram::default(),
            http_counts: Mutex::new(BTreeMap::new()),
            ingest_counts: Mutex::new(BTreeMap::new()),
            redaction_counts: Mutex::new(BTreeMap::new()),
            spans: Mutex::new(VecDeque::with_capacity(128)),
        }
    }

    pub fn next_trace_context(&self, headers: &HeaderMap) -> W3cTraceContext {
        let seq = self.span_seq.fetch_add(1, Ordering::Relaxed);
        let now_us = (now_ms().max(0) as u64).saturating_mul(1_000);
        W3cTraceContext::from_headers_or_new(headers, seq, now_us)
    }

    pub fn record_http_request(
        &self,
        ctx: W3cTraceContext,
        method: &str,
        path: &str,
        status_code: u16,
        start_time_ms: i64,
        duration_us: u64,
    ) {
        let (fam_idx, fam_label) = classify_route_family(path);
        self.http_histograms[fam_idx].observe_us(duration_us);

        if let Ok(mut guard) = self.http_counts.lock() {
            *guard
                .entry((method.to_owned(), fam_label.to_owned(), status_code))
                .or_insert(0) += 1;
        }

        // Retain trace spans for non-scrape requests (or errors) so `/metrics` scrapes don't flood traces
        if path != "/metrics"
            && path != "/livez"
            && let Ok(mut guard) = self.spans.lock()
        {
            if guard.len() >= MAX_RETAINED_SPANS {
                guard.pop_front();
            }
            guard.push_back(ExportedTraceSpan {
                trace_id: ctx.trace_id,
                span_id: ctx.span_id,
                parent_span_id: ctx.parent_span_id,
                name: format!("{method} {fam_label}"),
                method: method.to_owned(),
                route_group: fam_label.to_owned(),
                status_code,
                start_time_ms,
                duration_us,
                error: status_code >= 500,
            });
        }
    }

    pub fn record_ingest(&self, source: &str, duplicate: bool, duration_us: u64) {
        self.ingest_hist.observe_us(duration_us);
        if let Ok(mut guard) = self.ingest_counts.lock() {
            *guard.entry((source.to_owned(), duplicate)).or_insert(0) += 1;
        }
    }

    pub fn record_redactions(&self, by_category: &BTreeMap<String, usize>) {
        if by_category.is_empty() {
            return;
        }
        if let Ok(mut guard) = self.redaction_counts.lock() {
            for (cat, &cnt) in by_category {
                *guard.entry(cat.clone()).or_insert(0) += cnt as u64;
            }
        }
    }

    pub fn recent_spans(&self, limit: usize, errors_only: bool) -> Vec<ExportedTraceSpan> {
        let cap = limit.clamp(1, MAX_RETAINED_SPANS);
        let Ok(guard) = self.spans.lock() else {
            return Vec::new();
        };
        guard
            .iter()
            .rev()
            .filter(|s| !errors_only || s.error || s.status_code >= 400)
            .take(cap)
            .cloned()
            .collect()
    }

    pub fn uptime_seconds(&self) -> f64 {
        ((now_ms() - self.started_at_ms).max(0) as f64) / 1_000.0
    }
}

struct LiveDbGauges {
    latest_event_id: i64,
    total_events: i64,
    total_conversations: i64,
    consumer_lags: Vec<(String, i64)>,
    dlq_entries: i64,
    active_sla_items: i64,
    breached_sla_items: i64,
    pending_cal_outbox: i64,
    active_snoozes: i64,
}

fn collect_live_db_gauges(conn: &Connection, now: i64) -> rusqlite::Result<LiveDbGauges> {
    let latest_event_id: i64 =
        conn.query_row("SELECT COALESCE(MAX(id), 0) FROM inbox_events", [], |r| r.get(0))?;
    let total_events: i64 =
        conn.query_row("SELECT COUNT(*) FROM inbox_events", [], |r| r.get(0))?;
    let total_conversations: i64 =
        conn.query_row("SELECT COUNT(*) FROM conversations", [], |r| r.get(0))?;

    let cursors: Vec<(String, i64)> = conn
        .prepare_cached("SELECT consumer_id, last_event_id FROM consumer_cursors ORDER BY consumer_id ASC LIMIT 32")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<rusqlite::Result<Vec<_>>>()?;

    let mut consumer_lags = Vec::with_capacity(cursors.len());
    for (cid, last_id) in cursors {
        let unread: i64 = conn.query_row(
            "SELECT COUNT(*) FROM inbox_events WHERE id > ?1",
            [last_id],
            |r| r.get(0),
        )?;
        consumer_lags.push((cid, unread));
    }

    let dlq_entries: i64 =
        conn.query_row("SELECT COUNT(*) FROM stream_dlq_entries", [], |r| r.get(0))?;
    let active_sla_items: i64 = conn.query_row(
        "SELECT COUNT(*) FROM triage_verdicts WHERE sla_deadline_ms IS NOT NULL AND storm_suppressed = 0 AND auto_archived = 0",
        [],
        |r| r.get(0),
    )?;
    let breached_sla_items: i64 = conn.query_row(
        "SELECT COUNT(*) FROM triage_verdicts WHERE sla_deadline_ms IS NOT NULL AND sla_deadline_ms <= ?1 AND storm_suppressed = 0 AND auto_archived = 0",
        [now],
        |r| r.get(0),
    )?;
    let pending_cal_outbox: i64 = conn.query_row(
        "SELECT COUNT(*) FROM trilogy_cal_outbox WHERE state != 'delivered'",
        [],
        |r| r.get(0),
    )?;
    let active_snoozes: i64 = conn.query_row(
        "SELECT COUNT(*) FROM trilogy_snoozes WHERE state = 'snoozed'",
        [],
        |r| r.get(0),
    )?;

    Ok(LiveDbGauges {
        latest_event_id,
        total_events,
        total_conversations,
        consumer_lags,
        dlq_entries,
        active_sla_items,
        breached_sla_items,
        pending_cal_outbox,
        active_snoozes,
    })
}

impl Db {
    /// Renders a complete Prometheus / OpenMetrics text exposition snapshot (`text/plain; version=0.0.4`).
    pub async fn render_prometheus_metrics(&self) -> Result<String> {
        let now = now_ms();
        let gauges = self
            .run_read(move |conn, _| Ok(collect_live_db_gauges(conn, now)?))
            .await?;

        let obs = self.edge_observability();
        let tel = &obs.telemetry;
        let rl_stats = obs.rate_limiter.stats();
        let nonce_stats = obs.nonce_guard.stats();
        let ring_stats = self.sequence_broker().stats();
        let bp_stats = self.stream_backpressure().snapshot();

        let mut out = String::with_capacity(8 * 1024);

        let _ = writeln!(out, "# HELP aumn_hub_uptime_seconds Seconds since aumn-hub daemon startup.");
        let _ = writeln!(out, "# TYPE aumn_hub_uptime_seconds gauge");
        let _ = writeln!(out, "aumn_hub_uptime_seconds {:.3}", tel.uptime_seconds());

        write_gauge(&mut out, "aumn_hub_events_latest_id", "Highest monotonic event sequence ID.", gauges.latest_event_id);
        write_gauge(&mut out, "aumn_hub_events_stored_total", "Current rows stored in inbox_events.", gauges.total_events);
        write_gauge(&mut out, "aumn_hub_conversations_total", "Tracked conversations across all connectors.", gauges.total_conversations);
        write_gauge(&mut out, "aumn_hub_stream_dlq_entries", "Poison-pill events currently quarantined in DLQ.", gauges.dlq_entries);
        write_gauge(&mut out, "aumn_hub_triage_sla_active", "Events with active response-time SLA deadlines.", gauges.active_sla_items);
        write_gauge(&mut out, "aumn_hub_triage_sla_breached", "Events whose response-time SLA deadline has elapsed.", gauges.breached_sla_items);
        write_gauge(&mut out, "aumn_hub_trilogy_cal_outbox_pending", "Tentative proposals awaiting delivery to aumn-cal.", gauges.pending_cal_outbox);
        write_gauge(&mut out, "aumn_hub_trilogy_snoozed_active", "Currently snoozed inbox items.", gauges.active_snoozes);

        write_gauge(&mut out, "aumn_hub_stream_ring_buffered", "Notifications buffered in hot RAM sequence ring.", ring_stats.ring_len as i64);
        write_gauge(&mut out, "aumn_hub_stream_sse_connections", "Active open W3C SSE change-feed streams.", bp_stats.active_sse_connections as i64);
        write_gauge(&mut out, "aumn_hub_stream_long_poll_waiters", "Active parked HTTP/UDS long-poll waiters.", bp_stats.active_long_poll_waiters as i64);

        let _ = writeln!(out, "# HELP aumn_hub_consumer_unread_events Unread event lag per registered consumer cursor.");
        let _ = writeln!(out, "# TYPE aumn_hub_consumer_unread_events gauge");
        for (consumer, unread) in &gauges.consumer_lags {
            let esc = escape_prom_label(consumer);
            let _ = writeln!(out, "aumn_hub_consumer_unread_events{{consumer=\"{esc}\"}} {unread}");
        }

        let _ = writeln!(out, "# HELP aumn_hub_rate_limit_decisions_total Edge token-bucket rate limiter verdicts.");
        let _ = writeln!(out, "# TYPE aumn_hub_rate_limit_decisions_total counter");
        let _ = writeln!(out, "aumn_hub_rate_limit_decisions_total{{outcome=\"allowed\"}} {}", rl_stats.allowed_total);
        let _ = writeln!(out, "aumn_hub_rate_limit_decisions_total{{outcome=\"throttled\"}} {}", rl_stats.throttled_total);

        let _ = writeln!(out, "# HELP aumn_hub_replay_nonces_total Webhook replay nonce verification outcomes.");
        let _ = writeln!(out, "# TYPE aumn_hub_replay_nonces_total counter");
        let _ = writeln!(out, "aumn_hub_replay_nonces_total{{outcome=\"fresh\"}} {}", nonce_stats.fresh_accepted_total);
        let _ = writeln!(out, "aumn_hub_replay_nonces_total{{outcome=\"replayed_blocked\"}} {}", nonce_stats.replays_blocked_total);

        if let Ok(ing) = tel.ingest_counts.lock() {
            let _ = writeln!(out, "# HELP aumn_hub_webhook_ingested_total Inbound events processed by source and duplicate flag.");
            let _ = writeln!(out, "# TYPE aumn_hub_webhook_ingested_total counter");
            for ((src, dup), cnt) in ing.iter() {
                let _ = writeln!(
                    out,
                    "aumn_hub_webhook_ingested_total{{source=\"{}\",duplicate=\"{dup}\"}} {cnt}",
                    escape_prom_label(src)
                );
            }
        }

        if let Ok(red) = tel.redaction_counts.lock() {
            let _ = writeln!(out, "# HELP aumn_hub_pii_redactions_total Pre-storage secrets and PII tokens scrubbed by category.");
            let _ = writeln!(out, "# TYPE aumn_hub_pii_redactions_total counter");
            for (cat, cnt) in red.iter() {
                let _ = writeln!(
                    out,
                    "aumn_hub_pii_redactions_total{{category=\"{}\"}} {cnt}",
                    escape_prom_label(cat)
                );
            }
        }

        if let Ok(http) = tel.http_counts.lock() {
            let _ = writeln!(out, "# HELP aumn_hub_http_requests_total Total HTTP/UDS requests handled by method, route_group, and status.");
            let _ = writeln!(out, "# TYPE aumn_hub_http_requests_total counter");
            for ((method, grp, status), cnt) in http.iter() {
                let _ = writeln!(
                    out,
                    "aumn_hub_http_requests_total{{method=\"{}\",route_group=\"{grp}\",status=\"{status}\"}} {cnt}",
                    escape_prom_label(method)
                );
            }
        }

        let _ = writeln!(out, "# HELP aumn_hub_http_request_duration_seconds HTTP request latency histogram by route_group.");
        let _ = writeln!(out, "# TYPE aumn_hub_http_request_duration_seconds histogram");
        for (idx, grp) in ROUTE_FAMILIES.iter().enumerate() {
            let (buckets, inf, sum_us) = tel.http_histograms[idx].snapshot();
            if inf == 0 {
                continue;
            }
            for (b_idx, &bound_us) in HISTOGRAM_BUCKETS_US.iter().enumerate() {
                let le_sec = (bound_us as f64) / 1_000_000.0;
                let _ = writeln!(
                    out,
                    "aumn_hub_http_request_duration_seconds_bucket{{route_group=\"{grp}\",le=\"{le_sec:.4}\"}} {}",
                    buckets[b_idx]
                );
            }
            let _ = writeln!(
                out,
                "aumn_hub_http_request_duration_seconds_bucket{{route_group=\"{grp}\",le=\"+Inf\"}} {inf}"
            );
            let _ = writeln!(
                out,
                "aumn_hub_http_request_duration_seconds_sum{{route_group=\"{grp}\"}} {:.6}",
                (sum_us as f64) / 1_000_000.0
            );
            let _ = writeln!(
                out,
                "aumn_hub_http_request_duration_seconds_count{{route_group=\"{grp}\"}} {inf}"
            );
        }

        Ok(out)
    }
}

fn write_gauge(out: &mut String, name: &str, help: &str, val: i64) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} gauge");
    let _ = writeln!(out, "{name} {val}");
}

fn escape_prom_label(raw: &str) -> String {
    raw.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_w3c_traceparent_and_rejects_all_zero_ids() {
        let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let (tid, sid, flags) = parse_w3c_traceparent(valid).unwrap();
        assert_eq!(tid, "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(sid, "00f067aa0ba902b7");
        assert_eq!(flags, 1);

        let zero_trace = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";
        assert!(parse_w3c_traceparent(zero_trace).is_none());

        let mut hdrs = HeaderMap::new();
        hdrs.insert("traceparent", valid.parse().unwrap());
        let child = W3cTraceContext::from_headers_or_new(&hdrs, 7, 1_000_000);
        assert_eq!(child.trace_id, tid);
        assert_eq!(child.parent_span_id.as_deref(), Some(sid.as_str()));
        assert_ne!(child.span_id, sid);
        assert!(parse_w3c_traceparent(&child.format_traceparent()).is_some());
    }
}
