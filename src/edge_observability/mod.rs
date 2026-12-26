//! Edge Security, Observability & Retention Lifecycle (`src/edge_observability/`).
//!
//! Hardens `aumn-hub` for 24/7 public webhook ingress and long-lived local operation:
//! - **Per-Connector Rate Limiter & Replay Nonce Cache (`rate_limit_nonce.rs`)**: Micro-token
//!   bucket with LRU eviction + bounded SHA-256 webhook replay nonce guard.
//! - **Pre-Storage Secret & PII Redactor (`pii_redactor.rs`)**: Scrubs leaked tokens, private keys,
//!   Luhn payment cards, and GB 11643-1999 IDs before SQLite WAL & FTS5 storage.
//! - **FTS5 Hybrid Search Planner & Ranker (`hybrid_search.rs`)**: Operator parser + BM25 +
//!   exponential recency + triage urgency + alias ranking with UTF-8 cluster-safe highlights.
//! - **Retention Compaction & Encrypted Cold Archive (`retention_archive.rs`)**: Policy-tiered
//!   compaction protecting unread cursors + Encrypt-then-MAC (`AES-256-CBC` + `HMAC-SHA256`) export.
//! - **Prometheus Metrics & W3C Trace-Context (`metrics_otel.rs`)**: OpenMetrics `/metrics` +
//!   `traceparent` propagation & OTLP span ring.
//! - **Deep Health & Doctor Probes (`health_probes.rs`)**: `/livez`, `/readyz`, `/v1/observability/doctor`.
//! - **Tamper-Evident Audit Ledger (`audit_ledger.rs`)**: SHA-256 hash-chained security audit trail.

pub mod audit_ledger;
pub mod health_probes;
pub mod hybrid_search;
pub mod metrics_otel;
pub mod pii_redactor;
pub mod rate_limit_nonce;
pub mod retention_archive;

use std::{
    sync::RwLock,
    time::Instant,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    AppState, RestJson, RestQuery,
    auth::{Reader, header as single_header},
    error::{Error, Result},
    inbox::now_ms,
    json_body, query,
};

use audit_ledger::{AuditChainVerification, AuditSeverity, NewAuditEntry};
use health_probes::{DeepHealthReport, LivenessPayload};
use hybrid_search::{HybridSearchRequest, HybridSearchResponse};
use metrics_otel::TelemetryRegistry;
use pii_redactor::{PiiSecretRedactor, RedactionMode};
use rate_limit_nonce::{
    ConnectorQuota, EdgeRateLimiter, NonceVerdict, RateLimitDecision, ReplayNonceGuard,
};
use retention_archive::{
    ColdArchiveEnvelope, ExportColdArchiveRequest, RetentionCompactionReport,
    RetentionPolicyConfig, verify_and_decrypt_cold_archive,
};

/// Shared runtime state for edge rate-limiting, replay-nonce protection, pre-storage PII/secret
/// redaction, and Prometheus/OTLP telemetry, embedded inside [`crate::db::Db`].
pub struct EdgeObservabilityRuntime {
    pub rate_limiter: EdgeRateLimiter,
    pub nonce_guard: ReplayNonceGuard,
    redactor: RwLock<PiiSecretRedactor>,
    pub telemetry: TelemetryRegistry,
}

impl Default for EdgeObservabilityRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl EdgeObservabilityRuntime {
    pub fn new() -> Self {
        Self {
            rate_limiter: EdgeRateLimiter::default(),
            nonce_guard: ReplayNonceGuard::default(),
            redactor: RwLock::new(PiiSecretRedactor::default()),
            telemetry: TelemetryRegistry::new(),
        }
    }

    pub fn redaction_mode(&self) -> RedactionMode {
        self.redactor.read().map_or(RedactionMode::SecretsAndVerifiedPii, |g| g.mode)
    }

    pub fn set_redaction_mode(&self, mode: RedactionMode) {
        if let Ok(mut guard) = self.redactor.write() {
            guard.mode = mode;
        }
    }

    pub fn sanitize_event_in_place(
        &self,
        event: &mut crate::types::NewEvent,
        raw_json: &mut String,
    ) {
        let report = match self.redactor.read() {
            Ok(guard) => guard.sanitize_inbound_before_storage(event, raw_json),
            Err(_) => return,
        };
        if report.total_redactions > 0 {
            self.telemetry.record_redactions(&report.by_category);
        }
    }

    pub fn preview_redaction(&self, text: &str, override_mode: Option<RedactionMode>) -> (String, pii_redactor::RedactionReport) {
        let mode = override_mode.unwrap_or_else(|| self.redaction_mode());
        let temp = PiiSecretRedactor::new(mode, "aumn-hub-preview");
        temp.redact_str(text)
    }

    /// Pre-authentication edge token-bucket rate-limit guard (`429 Too Many Requests`).
    pub fn check_webhook_rate_limit(
        &self,
        source: &str,
        headers: &HeaderMap,
    ) -> Result<RateLimitDecision> {
        let now = now_ms();
        let tenant = single_header(headers, "x-forwarded-for")
            .and_then(|xff| xff.split(',').next())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| single_header(headers, "x-real-ip"))
            .unwrap_or("default");

        let decision = self.rate_limiter.check_and_consume(source, tenant, 1, now);
        if !decision.allowed {
            return Err(Error::new(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limit_exceeded",
                format!(
                    "Rate limit exceeded for connector '{source}'; retry after {}ms",
                    decision.retry_after_ms
                ),
            ));
        }
        Ok(decision)
    }

    /// Post-authentication replay nonce verifier (executed only after signature/bearer verification
    /// succeeds so forged packets can never poison a legitimate sender's nonce slot).
    pub fn verify_authenticated_webhook_nonce(
        &self,
        source: &str,
        headers: &HeaderMap,
        body_bytes: &[u8],
    ) -> Result<()> {
        let now = now_ms();
        if let Some((nonce_material, strict_once)) =
            ReplayNonceGuard::extract_webhook_nonce(source, headers)
            && self.nonce_guard.check_delivery_binding(
                source,
                &nonce_material,
                body_bytes,
                strict_once,
                now,
            ) == NonceVerdict::ReplayDetected
        {
            return Err(Error::new(
                StatusCode::CONFLICT,
                "webhook_replay_detected",
                "Duplicate webhook nonce replayed or reused across mutated payload",
            ));
        }
        Ok(())
    }
}

/// Axum middleware recording per-route Prometheus latency histograms, request counters, and W3C
/// `traceparent` / `x-trace-id` distributed trace propagation headers.
pub(crate) async fn telemetry_middleware(
    State(app): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let start_inst = Instant::now();
    let start_ms = now_ms();
    let method = request.method().as_str().to_owned();
    let path = request.uri().path().to_owned();
    let trace_ctx = app
        .db
        .edge_observability()
        .telemetry
        .next_trace_context(request.headers());
    let traceparent_out = trace_ctx.format_traceparent();
    let trace_id_out = trace_ctx.trace_id.clone();

    let mut response = next.run(request).await;
    let duration_us = start_inst.elapsed().as_micros() as u64;
    let status = response.status().as_u16();

    app.db.edge_observability().telemetry.record_http_request(
        trace_ctx,
        &method,
        &path,
        status,
        start_ms,
        duration_us,
    );

    if let Ok(tp_val) = HeaderValue::from_str(&traceparent_out) {
        response.headers_mut().insert("traceparent", tp_val);
    }
    if let Ok(tid_val) = HeaderValue::from_str(&trace_id_out) {
        response.headers_mut().insert("x-trace-id", tid_val);
    }
    response
}

/// Mounts `/livez`, `/readyz`, `/metrics`, and `/v1/observability/*` endpoints.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/livez", get(livez))
        .route("/readyz", get(readyz))
        .route("/metrics", get(prometheus_metrics))
        .route("/v1/observability/metrics", get(prometheus_metrics))
        .route("/v1/observability/doctor", get(doctor_report))
        .route("/v1/observability/traces", get(list_traces))
        .route("/v1/observability/search", get(hybrid_search_endpoint))
        .route(
            "/v1/observability/rate-limit",
            get(rate_limit_status).put(update_rate_quota),
        )
        .route("/v1/observability/redaction", put(update_redaction_mode))
        .route("/v1/observability/redaction/preview", post(preview_redaction))
        .route("/v1/observability/retention/compact", post(compact_retention))
        .route("/v1/observability/archive/export", post(export_cold_archive))
        .route("/v1/observability/archive/verify", post(verify_cold_archive))
        .route("/v1/observability/audit", get(list_audit).post(append_audit))
        .route("/v1/observability/audit/verify", get(verify_audit_chain))
}

fn require_write_permission(reader: &Reader, app: &AppState) -> Result<()> {
    if !reader.local && !app.allow_tcp_cursor_writes {
        return Err(Error::forbidden());
    }
    Ok(())
}

async fn livez(State(app): State<AppState>) -> Json<LivenessPayload> {
    Json(app.db.fast_liveness())
}

async fn readyz(State(app): State<AppState>) -> Result<Response> {
    let report = app.db.run_deep_health_doctor(false).await?;
    let status = if report.ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    Ok((status, Json(report)).into_response())
}

async fn doctor_report(
    _: Reader,
    State(app): State<AppState>,
) -> Result<Json<DeepHealthReport>> {
    Ok(Json(app.db.run_deep_health_doctor(true).await?))
}

async fn prometheus_metrics(
    _: Reader,
    State(app): State<AppState>,
) -> Result<Response> {
    let text = app.db.render_prometheus_metrics().await?;
    let mut resp = text.into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    Ok(resp)
}

#[derive(Default, Deserialize)]
struct TracesQuery {
    limit: Option<usize>,
    errors_only: Option<bool>,
}

async fn list_traces(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<TracesQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let spans = app
        .db
        .edge_observability()
        .telemetry
        .recent_spans(q.limit.unwrap_or(50), q.errors_only.unwrap_or(false));
    Ok(Json(json!({ "spans": spans })))
}

async fn hybrid_search_endpoint(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<HybridSearchRequest>,
) -> Result<Json<HybridSearchResponse>> {
    Ok(Json(app.db.hybrid_search(query(input)?).await?))
}

async fn rate_limit_status(_: Reader, State(app): State<AppState>) -> Result<Json<Value>> {
    let obs = app.db.edge_observability();
    Ok(Json(json!({
        "rate_limiter": obs.rate_limiter.stats(),
        "replay_nonce_guard": obs.nonce_guard.stats(),
        "redaction_mode": obs.redaction_mode(),
    })))
}

#[derive(Deserialize)]
struct UpdateQuotaPayload {
    source: String,
    burst_capacity: u32,
    refill_per_minute: u32,
}

async fn update_rate_quota(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<UpdateQuotaPayload>,
) -> Result<Json<Value>> {
    require_write_permission(&reader, &app)?;
    let body = json_body(input)?;
    crate::inbox::check_source(&body.source)?;
    let quota = ConnectorQuota::new(body.burst_capacity, body.refill_per_minute);
    app.db
        .edge_observability()
        .rate_limiter
        .set_source_quota(body.source.clone(), quota);
    Ok(Json(json!({ "ok": true, "source": body.source, "quota": quota })))
}

#[derive(Deserialize)]
struct UpdateRedactionPayload {
    mode: RedactionMode,
}

async fn update_redaction_mode(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<UpdateRedactionPayload>,
) -> Result<Json<Value>> {
    require_write_permission(&reader, &app)?;
    let body = json_body(input)?;
    app.db.edge_observability().set_redaction_mode(body.mode);
    Ok(Json(json!({ "ok": true, "mode": body.mode })))
}

#[derive(Deserialize)]
struct PreviewRedactionPayload {
    text: String,
    mode: Option<RedactionMode>,
}

async fn preview_redaction(
    _: Reader,
    State(app): State<AppState>,
    input: RestJson<PreviewRedactionPayload>,
) -> Result<Json<Value>> {
    let body = json_body(input)?;
    let (scrubbed, report) = app
        .db
        .edge_observability()
        .preview_redaction(&body.text, body.mode);
    Ok(Json(json!({
        "redacted_text": scrubbed,
        "report": report,
    })))
}

async fn compact_retention(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<RetentionPolicyConfig>,
) -> Result<Json<RetentionCompactionReport>> {
    let cfg = json_body(input)?;
    if !cfg.dry_run {
        require_write_permission(&reader, &app)?;
    }
    let report = app.db.compact_retention(cfg).await?;
    if !report.dry_run && report.deleted_events > 0 {
        let _ = app
            .db
            .append_audit_event(NewAuditEntry {
                category: "retention_compaction".into(),
                severity: AuditSeverity::Info,
                source: "aumn-hub".into(),
                actor: "retention_compactor".into(),
                summary: format!("Compacted {} expired inbox event(s)", report.deleted_events),
                detail: json!({
                    "deleted_events": report.deleted_events,
                    "cold_archive_emitted": report.cold_archive.is_some(),
                }),
            })
            .await;
    }
    Ok(Json(report))
}

async fn export_cold_archive(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<ExportColdArchiveRequest>,
) -> Result<Json<ColdArchiveEnvelope>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(app.db.export_cold_archive_range(json_body(input)?).await?))
}

#[derive( Serialize, Deserialize)]
struct VerifyColdArchivePayload {
    envelope: ColdArchiveEnvelope,
    encryption_key: String,
}

async fn verify_cold_archive(
    _: Reader,
    input: RestJson<VerifyColdArchivePayload>,
) -> Result<Json<Value>> {
    let body = json_body(input)?;
    let events = verify_and_decrypt_cold_archive(&body.envelope, &body.encryption_key)?;
    Ok(Json(json!({
        "verified": true,
        "decrypted_event_count": events.len(),
        "first_event_id": events.first().map(|e| e.id),
        "last_event_id": events.last().map(|e| e.id),
    })))
}

#[derive(Default, Deserialize)]
struct AuditListQuery {
    category: Option<String>,
    limit: Option<u32>,
}

async fn list_audit(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<AuditListQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let entries = app.db.list_audit_events(q.category, q.limit).await?;
    Ok(Json(json!({ "entries": entries })))
}

async fn append_audit(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<NewAuditEntry>,
) -> Result<Json<Value>> {
    require_write_permission(&reader, &app)?;
    let rec = app.db.append_audit_event(json_body(input)?).await?;
    Ok(Json(json!({ "ok": true, "entry": rec })))
}

async fn verify_audit_chain(
    _: Reader,
    State(app): State<AppState>,
) -> Result<Json<AuditChainVerification>> {
    Ok(Json(app.db.verify_audit_ledger_chain().await?))
}
