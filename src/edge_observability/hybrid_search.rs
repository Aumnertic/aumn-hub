//! FTS5 BM25 + Exponential Recency + Triage-Urgency + Alias Hybrid Search Planner & Ranker.
//!
//! Parses Gmail/GitHub-style inline query operators (`source:github`, `-source:rss`, `from:alice`,
//! `in:ops`, `policy:priority`, `-policy:mute`, `sla:P0`, `tag:break_glass`, `is:unsnoozed`,
//! `"exact phrase"`, and bilingual CJK/English terms), retrieves lexical candidates via SQLite
//! FTS5 `bm25(inbox_events_fts)` on the concurrent WAL reader pool, and ranks them with an
//! explainable composite score uniting BM25, exponential recency decay, policy multipliers,
//! VIP/urgency signals, and UTF-8 cluster-safe highlighted snippets.

use jieba_rs::Jieba;
use rusqlite::{Connection, params_from_iter, types::Value as SqlValue};
use serde::{Deserialize, Serialize};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{check_limit, check_policy, check_source, event_row, now_ms},
    types::InboxEvent,
    utf8_safe::{safe_truncate_boundary, truncate_utf8_bytes},
};

const RAW_EVENT_COLS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";

/// Default exponential recency half-life (`72 hours` in milliseconds).
pub const DEFAULT_RECENCY_HALF_LIFE_MS: f64 = 72.0 * 3_600.0 * 1_000.0;

/// Parsed structured query AST produced by [`parse_hybrid_query`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedSearchQuery {
    pub include_sources: Vec<String>,
    pub exclude_sources: Vec<String>,
    pub from_senders: Vec<String>,
    pub in_conversations: Vec<String>,
    pub include_policies: Vec<String>,
    pub exclude_policies: Vec<String>,
    pub sla_tiers: Vec<String>,
    pub required_tags: Vec<String>,
    pub only_unsnoozed: bool,
    pub exclude_storm_suppressed: bool,
    pub exact_phrases: Vec<String>,
    pub free_terms: Vec<String>,
}

/// Request query parameters for `GET /v1/observability/search`.
#[derive(Clone, Debug, Default, Deserialize)]
pub struct HybridSearchRequest {
    pub q: String,
    pub limit: Option<u32>,
    pub after_id: Option<i64>,
    pub recency_half_life_hours: Option<f64>,
    /// Weight `[0.0..=1.0]` assigned to lexical BM25 vs recency/urgency signals (default `0.55`).
    pub lexical_weight: Option<f64>,
    pub as_of_ms: Option<i64>,
}

/// Explainable per-dimension score breakdown for a ranked search hit.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HybridScoreBreakdown {
    pub lexical_bm25_norm: f64,
    pub title_or_alias_bonus: f64,
    pub recency_decay: f64,
    pub triage_urgency_norm: f64,
    pub policy_multiplier: f64,
    pub storm_or_noise_penalty: f64,
    pub composite_score: f64,
}

/// Single ranked search result uniting the [`InboxEvent`], highlighted snippet, and score explanation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HybridSearchHit {
    pub rank: usize,
    pub composite_score: f64,
    pub snippet: String,
    pub explanation: HybridScoreBreakdown,
    pub event: InboxEvent,
}

/// Response returned by `GET /v1/observability/search`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HybridSearchResponse {
    pub parsed_plan: ParsedSearchQuery,
    pub fts_expression: Option<String>,
    pub candidate_pool_size: usize,
    pub hits: Vec<HybridSearchHit>,
}

/// Parses an operator-enriched search string into a [`ParsedSearchQuery`] execution plan.
pub fn parse_hybrid_query(raw_q: &str) -> Result<ParsedSearchQuery> {
    if raw_q.len() > 2_048 {
        return Err(Error::bad_request("Search query exceeds 2048 bytes"));
    }

    let tokens = tokenize_preserving_quotes(raw_q);
    let mut plan = ParsedSearchQuery {
        exclude_storm_suppressed: true,
        ..Default::default()
    };

    for (negated, is_quoted, tok) in tokens {
        if is_quoted {
            if !tok.trim().is_empty() {
                plan.exact_phrases.push(tok.trim().to_owned());
            }
            continue;
        }

        if let Some((raw_op, val)) = tok.split_once(':').filter(|(_, v)| !v.is_empty()) {
            let op = raw_op.to_ascii_lowercase();
            match op.as_str() {
                "source" | "src" => {
                    check_source(val)?;
                    if negated {
                        plan.exclude_sources.push(val.to_owned());
                    } else {
                        plan.include_sources.push(val.to_owned());
                    }
                    continue;
                }
                "policy" | "pol" => {
                    check_policy(val)?;
                    if negated {
                        plan.exclude_policies.push(val.to_owned());
                    } else {
                        plan.include_policies.push(val.to_owned());
                    }
                    continue;
                }
                "from" | "sender" if !negated => {
                    plan.from_senders.push(val.to_owned());
                    continue;
                }
                "in" | "conv" | "channel" if !negated => {
                    plan.in_conversations.push(val.to_owned());
                    continue;
                }
                "sla" if !negated => {
                    plan.sla_tiers.push(val.to_ascii_uppercase());
                    continue;
                }
                "tag" if !negated => {
                    plan.required_tags.push(val.to_owned());
                    continue;
                }
                "is" => {
                    match val.to_ascii_lowercase().as_str() {
                        "unsnoozed" => plan.only_unsnoozed = !negated,
                        "storm" | "all" => plan.exclude_storm_suppressed = negated,
                        _ => {}
                    }
                    continue;
                }
                _ => {}
            }
        }

        if !negated && !tok.trim().is_empty() {
            plan.free_terms.push(tok);
        }
    }

    Ok(plan)
}

fn tokenize_preserving_quotes(raw: &str) -> Vec<(bool, bool, String)> {
    let mut out = Vec::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }

        let mut negated = false;
        if chars[i] == '-' && i + 1 < chars.len() && !chars[i + 1].is_whitespace() {
            negated = true;
            i += 1;
        }

        if i < chars.len() && chars[i] == '"' {
            i += 1;
            let mut phrase = String::new();
            while i < chars.len() && chars[i] != '"' {
                phrase.push(chars[i]);
                i += 1;
            }
            if i < chars.len() && chars[i] == '"' {
                i += 1;
            }
            out.push((negated, true, phrase));
        } else {
            let mut word = String::new();
            while i < chars.len() && !chars[i].is_whitespace() {
                word.push(chars[i]);
                i += 1;
            }
            out.push((negated, false, word));
        }
    }

    out
}

/// Builds an FTS5 `MATCH` boolean expression combining Jieba-segmented CJK/ASCII terms and phrases.
fn build_fts5_expression(jieba: &Jieba, plan: &ParsedSearchQuery) -> Option<String> {
    let mut clauses = Vec::new();

    for phrase in &plan.exact_phrases {
        let segs = segment_query_tokens(jieba, phrase);
        if segs.len() == 1 {
            clauses.push(format!("\"{}\"", segs[0].replace('"', "\"\"")));
        } else if segs.len() > 1 {
            let inner = segs
                .into_iter()
                .map(|s| s.replace('"', "\"\""))
                .collect::<Vec<_>>()
                .join(" ");
            clauses.push(format!("\"{inner}\""));
        }
    }

    for term in &plan.free_terms {
        for seg in segment_query_tokens(jieba, term) {
            let escaped = seg.replace('"', "\"\"");
            if seg.is_ascii() && seg.len() >= 3 {
                clauses.push(format!("\"{escaped}\"*"));
            } else {
                clauses.push(format!("\"{escaped}\""));
            }
        }
    }

    (!clauses.is_empty()).then(|| clauses.join(" AND "))
}

fn segment_query_tokens(jieba: &Jieba, text: &str) -> Vec<String> {
    jieba
        .cut(text, true)
        .into_iter()
        .map(|s| s.word.trim().to_lowercase())
        .filter(|s| s.chars().any(char::is_alphanumeric))
        .collect()
}

/// Generates a UTF-8 cluster-safe snippet around the earliest matched term, wrapping hit tokens
/// in `<<...>>` markers without splitting multi-byte CJK or emoji scalars.
pub fn build_highlighted_snippet(body: &str, terms: &[String], max_bytes: usize) -> String {
    let clean = body.replace('\n', " ");
    let trimmed = clean.trim();
    if trimmed.is_empty() {
        return String::new();
    }

    let lower = trimmed.to_lowercase();
    let first_hit_byte = terms
        .iter()
        .filter(|t| !t.is_empty())
        .filter_map(|t| lower.find(&t.to_lowercase()))
        .min()
        .unwrap_or(0);

    let window_cap = max_bytes.max(80);
    let raw_start = first_hit_byte.saturating_sub(window_cap / 3);
    let mut start = raw_start;
    while start > 0 && !trimmed.is_char_boundary(start) {
        start -= 1;
    }

    let tail = &trimmed[start..];
    let slice = truncate_utf8_bytes(tail, window_cap);
    let mut highlighted = slice.to_owned();

    for term in terms {
        if term.len() >= 2 && !term.contains(['<', '>']) {
            highlighted = highlight_case_insensitive(&highlighted, term);
        }
    }

    let prefix = if start > 0 { "…" } else { "" };
    let suffix = if start + safe_truncate_boundary(tail, window_cap) < trimmed.len() {
        "…"
    } else {
        ""
    };
    format!("{prefix}{highlighted}{suffix}")
}

fn highlight_case_insensitive(text: &str, needle: &str) -> String {
    // Exact byte-length safe replacement for ASCII or identical-length UTF-8 lowercase matches
    let needle_lower = needle.to_lowercase();
    if needle_lower.is_empty() {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 16);
    let mut rest = text;

    while let Some(pos) = find_unicode_ci(rest, &needle_lower) {
        let matched_len = rest[pos..]
            .char_indices()
            .nth(needle.chars().count())
            .map_or(rest.len() - pos, |(i, _)| i);
        out.push_str(&rest[..pos]);
        out.push_str("<<");
        out.push_str(&rest[pos..pos + matched_len]);
        out.push_str(">>");
        rest = &rest[pos + matched_len..];
    }
    out.push_str(rest);
    out
}

fn find_unicode_ci(haystack: &str, needle_lower: &str) -> Option<usize> {
    let n_chars: Vec<char> = needle_lower.chars().collect();
    if n_chars.is_empty() {
        return None;
    }
    for (byte_idx, _) in haystack.char_indices() {
        let mut h_iter = haystack[byte_idx..].chars();
        let mut all_eq = true;
        for &nc in &n_chars {
            let Some(hc) = h_iter.next() else {
                return None;
            };
            if hc.to_lowercase().next() != Some(nc) {
                all_eq = false;
                break;
            }
        }
        if all_eq {
            return Some(byte_idx);
        }
    }
    None
}

impl Db {
    /// Executes the hybrid FTS5 BM25 + Recency + Triage-Urgency search planner on the concurrent
    /// WAL reader pool.
    pub async fn hybrid_search(&self, req: HybridSearchRequest) -> Result<HybridSearchResponse> {
        let plan = parse_hybrid_query(&req.q)?;
        let limit = check_limit(req.limit, 25)?;
        let half_life_ms = req
            .recency_half_life_hours
            .unwrap_or(72.0)
            .clamp(0.5, 8_760.0)
            * 3_600_000.0;
        let lex_w = req.lexical_weight.unwrap_or(0.55).clamp(0.0, 1.0);
        let as_of = req.as_of_ms.unwrap_or_else(now_ms);
        let after_id = req.after_id.unwrap_or(0).max(0);

        self.run_read(move |conn, jieba| {
            let fts_expr = build_fts5_expression(jieba, &plan);
            let candidates = retrieve_hybrid_candidates(conn, &plan, fts_expr.as_deref(), after_id, limit * 5)?;
            let candidate_pool_size = candidates.len();

            let mut highlight_terms = plan.exact_phrases.clone();
            highlight_terms.extend(plan.free_terms.clone());

            let ln2 = std::f64::consts::LN_2;
            let mut scored_hits: Vec<HybridSearchHit> = Vec::with_capacity(candidates.len());

            for cand in candidates {
                // SQLite `bm25()` returns negative numbers (more negative = better lexical match).
                let raw_bm25_pos = (-cand.raw_bm25).max(0.0);
                let lexical_bm25_norm = if fts_expr.is_some() {
                    raw_bm25_pos / (1.5 + raw_bm25_pos)
                } else {
                    0.5
                };

                let title_bonus = compute_title_or_alias_bonus(&cand.event, &highlight_terms);
                let event_ts = cand
                    .event
                    .event
                    .occurred_at_ms
                    .unwrap_or(cand.event.received_at_ms);
                let age_ms = (as_of - event_ts).max(0) as f64;
                let recency_decay = (-ln2 * (age_ms / half_life_ms)).exp();

                let triage_urgency_norm = f64::from(cand.urgency_score.unwrap_or(40)) / 100.0;

                let policy_multiplier = match cand.event.policy.as_str() {
                    "priority" => 1.32,
                    "normal" => 1.00,
                    "digest_only" => 0.68,
                    "mute" => 0.25,
                    _ => 1.00,
                };

                let storm_or_noise_penalty = if cand.storm_suppressed || cand.auto_archived {
                    0.45
                } else {
                    1.00
                };

                let non_lex_w = 1.0 - lex_w;
                let base_score = (lex_w * (lexical_bm25_norm + title_bonus).min(1.25))
                    + (non_lex_w * (0.60 * recency_decay + 0.40 * triage_urgency_norm));
                let composite_score =
                    ((base_score * policy_multiplier * storm_or_noise_penalty) * 10_000.0).round()
                        / 10_000.0;

                let snippet = build_highlighted_snippet(&cand.event.event.body, &highlight_terms, 220);

                scored_hits.push(HybridSearchHit {
                    rank: 0,
                    composite_score,
                    snippet,
                    explanation: HybridScoreBreakdown {
                        lexical_bm25_norm,
                        title_or_alias_bonus: title_bonus,
                        recency_decay,
                        triage_urgency_norm,
                        policy_multiplier,
                        storm_or_noise_penalty,
                        composite_score,
                    },
                    event: cand.event,
                });
            }

            scored_hits.sort_by(|a, b| {
                b.composite_score
                    .partial_cmp(&a.composite_score)
                    .unwrap_or(std::cmp::Ordering::Equal)
                    .then_with(|| b.event.id.cmp(&a.event.id))
            });
            scored_hits.truncate(limit);
            for (idx, hit) in scored_hits.iter_mut().enumerate() {
                hit.rank = idx + 1;
            }

            Ok(HybridSearchResponse {
                parsed_plan: plan,
                fts_expression: fts_expr,
                candidate_pool_size,
                hits: scored_hits,
            })
        })
        .await
    }
}

struct CandidateRow {
    event: InboxEvent,
    raw_bm25: f64,
    urgency_score: Option<u8>,
    storm_suppressed: bool,
    auto_archived: bool,
}

fn compute_title_or_alias_bonus(ev: &InboxEvent, terms: &[String]) -> f64 {
    if terms.is_empty() {
        return 0.0;
    }
    let title_lower = ev
        .display_title
        .as_deref()
        .or(ev.event.title.as_deref())
        .unwrap_or("")
        .to_lowercase();
    let alias_lower = ev.conversation_alias.as_deref().unwrap_or("").to_lowercase();

    let mut bonus: f64 = 0.0;
    for t in terms {
        let tl = t.to_lowercase();
        if !tl.is_empty() {
            if !alias_lower.is_empty() && alias_lower.contains(&tl) {
                bonus += 0.22;
            } else if !title_lower.is_empty() && title_lower.contains(&tl) {
                bonus += 0.16;
            }
        }
    }
    bonus.min(0.35)
}

fn retrieve_hybrid_candidates(
    conn: &Connection,
    plan: &ParsedSearchQuery,
    fts_expr: Option<&str>,
    after_id: i64,
    cap: usize,
) -> rusqlite::Result<Vec<CandidateRow>> {
    let mut binds: Vec<SqlValue> = Vec::new();
    let mut sql = if let Some(expr) = fts_expr {
        binds.push(expr.to_owned().into());
        format!(
            "SELECT {RAW_EVENT_COLS}, fts.bm25_score,
                    tv.urgency_score, COALESCE(tv.storm_suppressed, 0), COALESCE(tv.auto_archived, 0),
                    COALESCE(tv.tags_json, '[]')
             {RAW_EVENT_FROM}
             JOIN (
                 SELECT rowid AS fid, bm25(inbox_events_fts) AS bm25_score
                 FROM inbox_events_fts WHERE inbox_events_fts MATCH ?
             ) fts ON fts.fid = i.id
             LEFT JOIN triage_verdicts tv ON tv.event_id = i.id
             WHERE i.id > ?"
        )
    } else {
        format!(
            "SELECT {RAW_EVENT_COLS}, -1.0 AS bm25_score,
                    tv.urgency_score, COALESCE(tv.storm_suppressed, 0), COALESCE(tv.auto_archived, 0),
                    COALESCE(tv.tags_json, '[]')
             {RAW_EVENT_FROM}
             LEFT JOIN triage_verdicts tv ON tv.event_id = i.id
             WHERE i.id > ?"
        )
    };
    binds.push(after_id.into());

    append_in_clause(&mut sql, &mut binds, " AND i.source", &plan.include_sources, true);
    append_in_clause(&mut sql, &mut binds, " AND i.source", &plan.exclude_sources, false);
    append_in_clause(
        &mut sql,
        &mut binds,
        " AND COALESCE(c.policy, 'normal')",
        &plan.include_policies,
        true,
    );
    append_in_clause(
        &mut sql,
        &mut binds,
        " AND COALESCE(c.policy, 'normal')",
        &plan.exclude_policies,
        false,
    );
    append_in_clause(&mut sql, &mut binds, " AND tv.sla_tier", &plan.sla_tiers, true);

    for sender in &plan.from_senders {
        sql.push_str(
            " AND (instr(lower(COALESCE(i.sender_id, '')), lower(?)) > 0
                OR instr(lower(COALESCE(i.sender_name, '')), lower(?)) > 0)",
        );
        binds.push(sender.clone().into());
        binds.push(sender.clone().into());
    }

    for conv in &plan.in_conversations {
        sql.push_str(
            " AND (instr(lower(COALESCE(i.conversation_id, '')), lower(?)) > 0
                OR instr(lower(COALESCE(c.alias, '')), lower(?)) > 0
                OR instr(lower(COALESCE(i.conversation_title, '')), lower(?)) > 0)",
        );
        binds.push(conv.clone().into());
        binds.push(conv.clone().into());
        binds.push(conv.clone().into());
    }

    if plan.only_unsnoozed {
        sql.push_str(
            " AND NOT EXISTS (
                SELECT 1 FROM trilogy_snoozes snz
                WHERE snz.event_id = i.id AND snz.state = 'snoozed'
              )",
        );
    }
    if plan.exclude_storm_suppressed {
        sql.push_str(" AND COALESCE(tv.storm_suppressed, 0) = 0");
    }

    sql.push_str(if fts_expr.is_some() {
        " ORDER BY fts.bm25_score ASC, i.id DESC LIMIT ?"
    } else {
        " ORDER BY i.id DESC LIMIT ?"
    });
    binds.push((cap.clamp(25, 500) as i64).into());

    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(binds), |r| {
        let ev = event_row(r, false)?;
        let raw_bm25: f64 = r.get(16)?;
        let urg_opt: Option<i64> = r.get(17)?;
        let storm_sup: i64 = r.get(18)?;
        let auto_arch: i64 = r.get(19)?;
        let tags_json: String = r.get(20)?;
        Ok((
            CandidateRow {
                event: ev,
                raw_bm25,
                urgency_score: urg_opt.map(|u| u.clamp(0, 100) as u8),
                storm_suppressed: storm_sup != 0,
                auto_archived: auto_arch != 0,
            },
            tags_json,
        ))
    })?;

    let mut out = Vec::new();
    for item in rows {
        let (cand, tags_raw) = item?;
        if !plan.required_tags.is_empty() {
            let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
            if !plan.required_tags.iter().all(|req| tags.contains(req)) {
                continue;
            }
        }
        out.push(cand);
    }
    Ok(out)
}

fn append_in_clause(
    sql: &mut String,
    binds: &mut Vec<SqlValue>,
    col_prefix: &str,
    items: &[String],
    positive: bool,
) {
    if items.is_empty() {
        return;
    }
    let op = if positive { "IN" } else { "NOT IN" };
    let placeholders = std::iter::repeat_n("?", items.len())
        .collect::<Vec<_>>()
        .join(", ");
    sql.push_str(&format!("{col_prefix} {op} ({placeholders})"));
    for item in items {
        binds.push(item.clone().into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ConversationPatch, NewEvent};

    #[tokio::test]
    async fn hybrid_search_parses_operators_ranks_priority_recent_hits_first_and_highlights_cjk() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();

        // Older muted event mentioning 报名表
        db.ingest(
            "dingtalk".into(),
            NewEvent {
                conversation_id: Some("old-chat".into()),
                title: Some("去年报名表归档".into()),
                body: "旧年度报名表仅供参考。".into(),
                occurred_at_ms: Some(1_700_000_000_000),
                ..Default::default()
            },
            "{}".into(),
        )
        .await
        .unwrap();
        db.patch_conversation(
            "dingtalk".into(),
            "old-chat".into(),
            ConversationPatch {
                alias: None,
                policy: Some("digest_only".into()),
            },
        )
        .await
        .unwrap();

        // Recent priority event from Alice mentioning 报名表
        db.ingest(
            "dingtalk".into(),
            NewEvent {
                conversation_id: Some("contest-hq".into()),
                sender_name: Some("Alice".into()),
                title: Some("2026挑战杯决赛报名表核对".into()),
                body: "请各队在今晚前核对挑战杯决赛报名表！".into(),
                occurred_at_ms: Some(1_798_164_000_000),
                ..Default::default()
            },
            "{}".into(),
        )
        .await
        .unwrap();
        db.patch_conversation(
            "dingtalk".into(),
            "contest-hq".into(),
            ConversationPatch {
                alias: Some(Some("挑战杯群".into())),
                policy: Some("priority".into()),
            },
        )
        .await
        .unwrap();

        let resp = db
            .hybrid_search(HybridSearchRequest {
                q: "source:dingtalk -policy:mute 报名表".into(),
                as_of_ms: Some(1_798_165_000_000),
                ..Default::default()
            })
            .await
            .unwrap();

        assert_eq!(resp.hits.len(), 2);
        // Priority + recent event #2 MUST rank #1 above older digest_only event #1!
        assert_eq!(resp.hits[0].event.id, 2);
        assert!(resp.hits[0].composite_score > resp.hits[1].composite_score);
        assert!(resp.hits[0].snippet.contains("<<报名表>>"));
    }
}
