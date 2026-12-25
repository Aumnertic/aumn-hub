//! Intelligent Signal Triage, Deduplication & Thread Clustering Engine (`src/triage_engine/`).
//!
//! 5-Stage deterministic inbox intelligence pipeline:
//! 1. **SimHash & MinHash Storm Suppression** (`simhash_minhash.rs`): 64-bit bilingual shingle
//!    SimHash with 4-band Pigeonhole LSH + 32-permutation universal MinHash Jaccard verification.
//! 2. **Cross-Channel Thread Stitcher** (`thread_stitcher.rs`): Union-Find thread clustering across
//!    RFC 5322 `Message-ID`/`References`, GitHub `owner/repo#num`, Linear/Jira keys, and chat threads.
//! 3. **Sender VIP & SLA Urgency Scorer** (`vip_sla_scorer.rs`): Reputation tiers, `P0`..`P3`
//!    response-time SLAs, and live deadline burn-rate monitoring.
//! 4. **Noise & Newsletter Auto-Archiver** (`noise_archiver.rs`): Bulk mail & bot-chatter
//!    suppression protected by zero-false-positive OTP/CVE/CI-failure/VIP safety guardrails.
//! 5. **Declarative Routing Rules DSL** (`rules_lexer_ast.rs`, `rules_compiler.rs`): Hand-written
//!    lexer, recursive-descent parser, static validator, and gas-metered evaluator.

pub mod noise_archiver;
pub mod rules_compiler;
pub mod rules_lexer_ast;
pub mod simhash_minhash;
pub mod store;
pub mod thread_stitcher;
pub mod vip_sla_scorer;

use axum::{
    Json, Router,
    extract::State,
    routing::{delete, get, post},
};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    AppState, RestJson, RestPath, RestQuery,
    auth::Reader,
    error::{Error, Result},
    json_body, path, query,
};

use rules_compiler::compile_rules_dsl;
use store::{
    SlaBreachAlert, StormRollupSummary, StoredDslRule, ThreadClusterDetail, TriageBatchReport,
    TriageEvaluateRequest, TriageVerdictRecord, TriageVerdictsQuery,
};
use thread_stitcher::StitchedThreadCluster;
use vip_sla_scorer::VipProfile;

/// Mounts `/v1/triage/*` REST endpoints into the `aumn-hub` router.
pub(crate) fn routes() -> Router<AppState> {
    Router::new()
        .route("/v1/triage/evaluate", post(evaluate_batch))
        .route("/v1/triage/verdicts", get(list_verdicts))
        .route("/v1/triage/verdicts/{event_id}", get(get_verdict))
        .route("/v1/triage/threads", get(list_threads))
        .route("/v1/triage/threads/{cluster_id}", get(get_thread_detail))
        .route("/v1/triage/vip", get(list_vip).put(put_vip))
        .route("/v1/triage/vip/{pattern}", delete(remove_vip))
        .route("/v1/triage/rules", get(list_rules).post(install_rules))
        .route("/v1/triage/rules/validate", post(validate_rules))
        .route("/v1/triage/storms", get(list_storms))
        .route("/v1/triage/sla-breaches", get(list_sla_breaches))
}

fn require_write_permission(reader: &Reader, app: &AppState) -> Result<()> {
    if !reader.local && !app.allow_tcp_cursor_writes {
        return Err(Error::forbidden());
    }
    Ok(())
}

async fn evaluate_batch(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<TriageEvaluateRequest>,
) -> Result<Json<TriageBatchReport>> {
    require_write_permission(&reader, &app)?;
    let req = json_body(input)?;
    Ok(Json(app.db.triage_evaluate_batch(req).await?))
}

async fn list_verdicts(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<TriageVerdictsQuery>,
) -> Result<Json<Value>> {
    let verdicts: Vec<TriageVerdictRecord> = app.db.list_triage_verdicts(query(input)?).await?;
    Ok(Json(json!({ "verdicts": verdicts })))
}

async fn get_verdict(
    _: Reader,
    State(app): State<AppState>,
    event_id: RestPath<i64>,
) -> Result<Json<TriageVerdictRecord>> {
    Ok(Json(app.db.get_triage_verdict(path(event_id)?).await?))
}

#[derive(Default, Deserialize)]
struct LimitOnlyQuery {
    limit: Option<u32>,
}

async fn list_threads(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<LimitOnlyQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let clusters: Vec<StitchedThreadCluster> = app.db.list_thread_clusters(q.limit).await?;
    Ok(Json(json!({ "clusters": clusters })))
}

async fn get_thread_detail(
    _: Reader,
    State(app): State<AppState>,
    cluster_id: RestPath<String>,
) -> Result<Json<ThreadClusterDetail>> {
    Ok(Json(
        app.db.get_thread_cluster_detail(path(cluster_id)?).await?,
    ))
}

async fn list_vip(_: Reader, State(app): State<AppState>) -> Result<Json<Value>> {
    let profiles = app.db.list_vip_profiles().await?;
    Ok(Json(json!({ "vip_profiles": profiles })))
}

async fn put_vip(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<VipProfile>,
) -> Result<Json<VipProfile>> {
    require_write_permission(&reader, &app)?;
    Ok(Json(app.db.upsert_vip_profile(json_body(input)?).await?))
}

async fn remove_vip(
    reader: Reader,
    State(app): State<AppState>,
    pattern: RestPath<String>,
) -> Result<Json<Value>> {
    require_write_permission(&reader, &app)?;
    let deleted = app.db.delete_vip_profile(path(pattern)?).await?;
    Ok(Json(json!({ "ok": true, "deleted": deleted })))
}

#[derive(Deserialize)]
struct DslStylesheetPayload {
    dsl: String,
}

async fn list_rules(_: Reader, State(app): State<AppState>) -> Result<Json<Value>> {
    let rules: Vec<StoredDslRule> = app.db.list_dsl_rules().await?;
    Ok(Json(json!({ "rules": rules })))
}

async fn install_rules(
    reader: Reader,
    State(app): State<AppState>,
    input: RestJson<DslStylesheetPayload>,
) -> Result<Json<Value>> {
    require_write_permission(&reader, &app)?;
    let payload = json_body(input)?;
    let installed = app.db.install_dsl_stylesheet(payload.dsl).await?;
    Ok(Json(json!({ "ok": true, "installed": installed })))
}

async fn validate_rules(
    _: Reader,
    input: RestJson<DslStylesheetPayload>,
) -> Result<Json<Value>> {
    let payload = json_body(input)?;
    match compile_rules_dsl(&payload.dsl) {
        Ok(compiled) => Ok(Json(json!({
            "valid": true,
            "rule_count": compiled.rules.len(),
            "rules": compiled.rules,
        }))),
        Err(err) => Ok(Json(json!({
            "valid": false,
            "error": {
                "line": err.line,
                "col": err.col,
                "message": err.message,
                "snippet": err.snippet,
            }
        }))),
    }
}

async fn list_storms(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<LimitOnlyQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let storms: Vec<StormRollupSummary> = app.db.list_active_storms(q.limit).await?;
    Ok(Json(json!({ "storms": storms })))
}

#[derive(Default, Deserialize)]
struct SlaBreachesQuery {
    as_of_ms: Option<i64>,
    min_burn_ratio: Option<f64>,
    limit: Option<u32>,
}

async fn list_sla_breaches(
    _: Reader,
    State(app): State<AppState>,
    input: RestQuery<SlaBreachesQuery>,
) -> Result<Json<Value>> {
    let q = query(input)?;
    let breaches: Vec<SlaBreachAlert> = app
        .db
        .list_sla_breaches(q.as_of_ms, q.min_burn_ratio, q.limit)
        .await?;
    Ok(Json(json!({ "sla_breaches": breaches })))
}
