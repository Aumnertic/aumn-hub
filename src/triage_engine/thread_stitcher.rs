//! Cross-Channel Conversation Thread Stitcher.
//!
//! Unites fragmented conversations across Email (`Message-ID` / `In-Reply-To` / `References`),
//! GitHub (`owner/repo#42`), Linear/Jira (`AUMN-108`, `HUB-77`), and Chat channels (DingTalk,
//! Feishu, Slack, Telegram, Matrix) into coherent `StitchedThreadCluster` timelines.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    connectors_ext::email_rfc5322::strip_reply_prefixes,
    types::InboxEvent,
};

/// Maximum temporal gap (72 hours) allowed when stitching purely by normalized subject similarity.
pub const SUBJECT_PROXIMITY_WINDOW_MS: i64 = 72 * 3_600 * 1_000;

/// Typed cross-channel entity anchor extracted from an event's headers, metadata, or body text.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ThreadAnchor {
    /// Anchor namespace: `"msgid"`, `"gh"`, `"ticket"`, `"conv"`, or `"subj"`.
    pub kind: String,
    /// Canonical lowercase/normalized value (e.g. `"aumnertic/aumn-hub#42"`, `"AUMN-108"`).
    pub key: String,
}

impl ThreadAnchor {
    pub fn new(kind: &str, key: impl Into<String>) -> Self {
        Self {
            kind: kind.to_owned(),
            key: key.into(),
        }
    }

    pub fn composite_token(&self) -> String {
        format!("{}:{}", self.kind, self.key)
    }
}

/// Reason explaining why an event was stitched into an existing cross-channel thread cluster.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StitchReason {
    NewCluster,
    MessageIdHeaderChain,
    CrossChannelEntityRef,
    NativeChannelThread,
    NormalizedSubjectProximity,
}

impl StitchReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NewCluster => "new_cluster",
            Self::MessageIdHeaderChain => "message_id_header_chain",
            Self::CrossChannelEntityRef => "cross_channel_entity_ref",
            Self::NativeChannelThread => "native_channel_thread",
            Self::NormalizedSubjectProximity => "normalized_subject_proximity",
        }
    }
}

/// Existing persisted thread cluster summary used during incremental stitching.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StitchedThreadCluster {
    pub cluster_id: String,
    pub canonical_title: String,
    pub root_event_id: i64,
    pub latest_event_id: i64,
    pub event_count: i64,
    pub anchors: Vec<String>,
    pub sources: Vec<String>,
    pub participants: Vec<String>,
    pub updated_at_ms: i64,
}

/// Result of stitching one [`InboxEvent`] against active thread clusters.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StitchDecision {
    pub cluster_id: String,
    pub reason: StitchReason,
    pub canonical_title: String,
    pub extracted_anchors: Vec<String>,
    /// Secondary existing cluster IDs that bridged into the primary cluster via newly discovered
    /// shared anchors (Union-Find cross-channel merge).
    pub merged_secondary_clusters: Vec<String>,
}

/// Extracts all deterministic cross-channel [`ThreadAnchor`]s from an [`InboxEvent`].
pub fn extract_event_anchors(ev: &InboxEvent) -> Vec<ThreadAnchor> {
    let mut set = BTreeSet::new();
    let meta = &ev.event.meta;

    // 1. Explicit RFC 5322 Email Message-ID / In-Reply-To / References chain
    for field in ["message_id", "in_reply_to"] {
        if let Some(mid) = meta.get(field).and_then(Value::as_str)
            && let Some(clean) = normalize_angle_msg_id(mid)
        {
            set.insert(ThreadAnchor::new("msgid", clean));
        }
    }
    if let Some(refs) = meta.get("references") {
        match refs {
            Value::Array(arr) => {
                for r in arr.iter().filter_map(Value::as_str) {
                    if let Some(clean) = normalize_angle_msg_id(r) {
                        set.insert(ThreadAnchor::new("msgid", clean));
                    }
                }
            }
            Value::String(line) => {
                for tok in line.split_whitespace() {
                    if let Some(clean) = normalize_angle_msg_id(tok) {
                        set.insert(ThreadAnchor::new("msgid", clean));
                    }
                }
            }
            _ => {}
        }
    }

    // 2. Structured connector metadata (GitHub repo#number, Linear/Jira ticket identifier, Slack/Matrix thread)
    if let (Some(repo), Some(num)) = (
        meta.get("repository").and_then(Value::as_str),
        meta.get("pr_number")
            .and_then(Value::as_i64)
            .or_else(|| meta.get("issue_number").and_then(Value::as_i64)),
    ) {
        set.insert(ThreadAnchor::new("gh", format!("{}#{num}", repo.to_ascii_lowercase())));
    }
    for ticket_field in ["identifier", "issue_key"] {
        if let Some(key) = meta.get(ticket_field).and_then(Value::as_str)
            && is_valid_ticket_key(key)
        {
            set.insert(ThreadAnchor::new("ticket", key.to_ascii_uppercase()));
        }
    }

    // 3. Native channel conversation/thread anchor
    if let Some(cid) = ev.event.conversation_id.as_deref().filter(|c| !c.is_empty()) {
        // Check if conversation_id itself is a `<msg-id>` or `owner/repo#num` or `linear:KEY`
        if cid.starts_with('<') && cid.ends_with('>') {
            if let Some(clean) = normalize_angle_msg_id(cid) {
                set.insert(ThreadAnchor::new("msgid", clean));
            }
        } else if let Some(rest) = cid.strip_prefix("linear:").or_else(|| cid.strip_prefix("jira:")) {
            if is_valid_ticket_key(rest) {
                set.insert(ThreadAnchor::new("ticket", rest.to_ascii_uppercase()));
            }
        } else if looks_like_github_ref(cid) {
            set.insert(ThreadAnchor::new("gh", cid.to_ascii_lowercase()));
        }

        if let Some(thread_ts) = meta.get("thread_ts").and_then(Value::as_str) {
            set.insert(ThreadAnchor::new("conv", format!("{}:{cid}:{thread_ts}", ev.source)));
        } else if let Some(root_id) = meta
            .get("thread_root_id")
            .or_else(|| meta.get("root_id"))
            .and_then(Value::as_str)
        {
            set.insert(ThreadAnchor::new("conv", format!("{}:{cid}:{root_id}", ev.source)));
        } else {
            set.insert(ThreadAnchor::new("conv", format!("{}:{cid}", ev.source)));
        }
    }

    // 4. Scan title & body for cross-channel GitHub refs (`owner/repo#123`, GitHub URLs) and
    //    Linear/Jira issue keys (`AUMN-108`, `HUB-77`) so a Slack/DingTalk chat discussing
    //    `Aumnertic/aumn-hub#42` or `AUMN-108` stitches directly onto the GitHub/Linear thread!
    let combined_text = match ev.event.title.as_deref() {
        Some(t) => format!("{t}\n{}", &ev.event.body[..ev.event.body.len().min(16 * 1024)]),
        None => ev.event.body[..ev.event.body.len().min(16 * 1024)].to_owned(),
    };
    for gh_ref in scan_github_references(&combined_text) {
        set.insert(ThreadAnchor::new("gh", gh_ref));
    }
    for ticket in scan_ticket_keys(&combined_text) {
        set.insert(ThreadAnchor::new("ticket", ticket));
    }

    // 5. Normalized subject fingerprint (`subj:<normalized>`) for email/notification subject matching
    if let Some(raw_subj) = ev
        .event
        .title
        .as_deref()
        .or(ev.event.conversation_title.as_deref())
    {
        if let Some(norm_subj) = normalize_subject_key(raw_subj) {
            set.insert(ThreadAnchor::new("subj", norm_subj));
        }
    }

    set.into_iter().collect()
}

/// Evaluates extracted anchors against existing [`StitchedThreadCluster`] candidates and chooses
/// either an existing cluster (recording any secondary clusters to Union-Find merge) or mints
/// a deterministic new `cluster_id`.
pub fn resolve_thread_cluster(
    ev: &InboxEvent,
    anchors: &[ThreadAnchor],
    existing_candidates: &[StitchedThreadCluster],
) -> StitchDecision {
    let anchor_tokens: Vec<String> = anchors.iter().map(ThreadAnchor::composite_token).collect();
    let canonical_title = derive_canonical_thread_title(ev);
    let event_ts = ev.event.occurred_at_ms.unwrap_or(ev.received_at_ms);

    // Rank matching clusters by anchor strength:
    // Priority 1: `msgid:` (RFC 5322 chain)
    // Priority 2: `gh:` or `ticket:` (Cross-channel entity reference!)
    // Priority 3: `conv:` (Native channel conversation/thread)
    // Priority 4: `subj:` within `SUBJECT_PROXIMITY_WINDOW_MS`
    let mut matched: Vec<(&StitchedThreadCluster, StitchReason, u8)> = Vec::new();

    for cluster in existing_candidates {
        let cluster_set: BTreeSet<&str> = cluster.anchors.iter().map(String::as_str).collect();
        let mut best_for_cluster: Option<(StitchReason, u8)> = None;

        for anc in anchors {
            let tok = anc.composite_token();
            if !cluster_set.contains(tok.as_str()) {
                continue;
            }
            let cand = match anc.kind.as_str() {
                "msgid" => Some((StitchReason::MessageIdHeaderChain, 4)),
                "gh" | "ticket" => Some((StitchReason::CrossChannelEntityRef, 3)),
                "conv" => Some((StitchReason::NativeChannelThread, 2)),
                "subj" => {
                    let within_window = event_ts.abs_diff(cluster.updated_at_ms)
                        <= SUBJECT_PROXIMITY_WINDOW_MS as u64;
                    within_window.then_some((StitchReason::NormalizedSubjectProximity, 1))
                }
                _ => None,
            };
            if let Some((reason, rank)) = cand
                && best_for_cluster.is_none_or(|(_, r)| rank > r)
            {
                best_for_cluster = Some((reason, rank));
            }
        }

        if let Some((reason, rank)) = best_for_cluster {
            matched.push((cluster, reason, rank));
        }
    }

    matched.sort_by(|a, b| {
        b.2.cmp(&a.2)
            .then_with(|| a.0.root_event_id.cmp(&b.0.root_event_id))
    });

    if let Some((primary, reason, top_rank)) = matched.first() {
        let mut secondary = Vec::new();
        // Only merge secondary clusters when bridged by strong deterministic anchors (rank >= 2)
        if *top_rank >= 2 {
            for (other, _, rank) in matched.iter().skip(1) {
                if *rank >= 2 && other.cluster_id != primary.cluster_id {
                    secondary.push(other.cluster_id.clone());
                }
            }
        }
        return StitchDecision {
            cluster_id: primary.cluster_id.clone(),
            reason: *reason,
            canonical_title: if primary.canonical_title.is_empty() {
                canonical_title
            } else {
                primary.canonical_title.clone()
            },
            extracted_anchors: anchor_tokens,
            merged_secondary_clusters: secondary,
        };
    }

    let seed = anchor_tokens
        .first()
        .cloned()
        .unwrap_or_else(|| format!("event:{}:{}", ev.source, ev.id));
    let digest = hex::encode(Sha256::digest(seed.as_bytes()));
    let cluster_id = format!(" thr_{}", &digest[..16]).trim().to_owned();

    StitchDecision {
        cluster_id,
        reason: StitchReason::NewCluster,
        canonical_title,
        extracted_anchors: anchor_tokens,
        merged_secondary_clusters: Vec::new(),
    }
}

pub fn derive_canonical_thread_title(ev: &InboxEvent) -> String {
    if let Some(t) = ev
        .display_title
        .as_deref()
        .or(ev.event.title.as_deref())
        .or(ev.event.conversation_title.as_deref())
    {
        let stripped = strip_reply_prefixes(t);
        if !stripped.is_empty() {
            return stripped;
        }
    }
    let first_line = ev.event.body.lines().next().unwrap_or("").trim();
    if !first_line.is_empty() {
        let cap = first_line.char_indices().nth(72).map_or(first_line.len(), |(i, _)| i);
        return first_line[..cap].to_owned();
    }
    format!("{}:{}", ev.source, ev.id)
}

fn normalize_angle_msg_id(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(['<', '>']).trim();
    (!trimmed.is_empty() && trimmed.len() <= 320 && trimmed.contains('@'))
        .then(|| trimmed.to_ascii_lowercase())
}

fn normalize_subject_key(raw: &str) -> Option<String> {
    let mut s = strip_reply_prefixes(raw);
    // Strip leading bracket tags like `[PR repo#1]`, `[EXTERNAL]`, `[JIRA]`
    while s.starts_with('[') {
        if let Some(close) = s.find(']') {
            s = s[close + 1..].trim_start().to_owned();
        } else {
            break;
        }
    }
    let compact: String = s
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect();
    // Require at least 6 alphanumeric/CJK characters to avoid false-positive merging on "hello"/"通知"
    (compact.chars().count() >= 6).then(|| {
        if compact.len() > 96 {
            let h = hex::encode(Sha256::digest(compact.as_bytes()));
            format!("h:{}", &h[..24])
        } else {
            compact
        }
    })
}

fn looks_like_github_ref(s: &str) -> bool {
    let Some((repo_part, num_part)) = s.split_once('#') else {
        return false;
    };
    let Some((owner, repo)) = repo_part.split_once('/') else {
        return false;
    };
    !owner.is_empty()
        && !repo.is_empty()
        && !repo.contains('/')
        && !num_part.is_empty()
        && num_part.bytes().all(|b| b.is_ascii_digit())
}

/// Scans free-form text for `owner/repo#123` and `github.com/owner/repo/(pull|issues)/123`.
pub fn scan_github_references(text: &str) -> Vec<String> {
    let mut out = Vec::new();

    for raw_tok in text.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| {
            matches!(c, '(' | ')' | '[' | ']' | '<' | '>' | ',' | '.' | ';' | ':' | '"' | '\'')
        });
        if let Some(after_gh) = tok
            .strip_prefix("https://github.com/")
            .or_else(|| tok.strip_prefix("http://github.com/"))
        {
            let segs: Vec<&str> = after_gh.split('/').collect();
            if segs.len() >= 4
                && matches!(segs[2], "pull" | "issues")
                && let Some(num) = segs[3]
                    .split(['#', '?'])
                    .next()
                    .filter(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            {
                let key = format!("{}/{}#{num}", segs[0].to_ascii_lowercase(), segs[1].to_ascii_lowercase());
                if !out.contains(&key) {
                    out.push(key);
                }
            }
            continue;
        }
        if looks_like_github_ref(tok) {
            let (repo_part, num_part) = tok.split_once('#').unwrap();
            let valid_chars = repo_part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.'));
            if valid_chars {
                let key = format!("{}#{num_part}", repo_part.to_ascii_lowercase());
                if !out.contains(&key) {
                    out.push(key);
                }
            }
        }
    }

    out
}

fn is_valid_ticket_key(candidate: &str) -> bool {
    let Some((proj, num)) = candidate.split_once('-') else {
        return false;
    };
    // Exclude common non-ticket prefixes (`CVE-2026`, `UTF-8`, `SHA-256`, `ISO-8601`, `RFC-5322`, `SEV-1`)
    if matches!(
        proj.to_ascii_uppercase().as_str(),
        "CVE" | "UTF" | "SHA" | "AES" | "ISO" | "RFC" | "SEV" | "HTTP" | "TLS" | "GMT" | "UTC"
    ) {
        return false;
    }
    proj.len() >= 2
        && proj.len() <= 10
        && proj.as_bytes()[0].is_ascii_uppercase()
        && proj.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        && !num.is_empty()
        && num.len() <= 6
        && num.bytes().all(|b| b.is_ascii_digit())
}

/// Scans free-form text for uppercase issue tracker keys (`AUMN-108`, `ENG-42`, `HUB-77`).
pub fn scan_ticket_keys(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw_tok in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '-') {
        if is_valid_ticket_key(raw_tok) {
            let key = raw_tok.to_owned();
            if !out.contains(&key) {
                out.push(key);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NewEvent;
    use serde_json::Map;

    fn make_event(id: i64, source: &str, cid: &str, title: Option<&str>, body: &str) -> InboxEvent {
        InboxEvent {
            id,
            source: source.into(),
            event: NewEvent {
                external_id: Some(format!("ext-{id}")),
                conversation_id: Some(cid.into()),
                chat_type: "channel".into(),
                conversation_title: title.map(str::to_owned),
                sender_id: Some("u1".into()),
                sender_name: Some("Alice".into()),
                title: title.map(str::to_owned),
                body: body.into(),
                occurred_at_ms: Some(1_796_000_000_000),
                meta: Map::new(),
            },
            received_at_ms: 1_796_000_000_000,
            conversation_alias: None,
            display_title: title.map(str::to_owned),
            policy: "normal".into(),
            raw_json: None,
        }
    }

    #[test]
    fn stitches_github_pr_linear_ticket_and_slack_discussion_into_one_cross_channel_thread() {
        let gh_ev = make_event(
            1,
            "github",
            "Aumnertic/aumn-hub#42",
            Some("[PR Aumnertic/aumn-hub#42] Fix WAL pool for AUMN-108"),
            "Implements concurrent reader connections.",
        );
        let gh_anchors = extract_event_anchors(&gh_ev);
        let d1 = resolve_thread_cluster(&gh_ev, &gh_anchors, &[]);
        assert_eq!(d1.reason, StitchReason::NewCluster);

        let existing = vec![StitchedThreadCluster {
            cluster_id: d1.cluster_id.clone(),
            canonical_title: d1.canonical_title.clone(),
            root_event_id: 1,
            latest_event_id: 1,
            event_count: 1,
            anchors: d1.extracted_anchors.clone(),
            sources: vec!["github".into()],
            participants: vec!["Alice".into()],
            updated_at_ms: 1_796_000_000_000,
        }];

        // Now a Slack message in `#eng-backend` references `https://github.com/Aumnertic/aumn-hub/pull/42`
        // and `AUMN-108` without sharing any native Slack/GitHub conversation_id!
        let slack_ev = make_event(
            2,
            "slack",
            "C99BACKEND",
            None,
            "Can someone review https://github.com/Aumnertic/aumn-hub/pull/42 so we can close AUMN-108 before UTF-8 / CVE-2026 checks?",
        );
        let slack_anchors = extract_event_anchors(&slack_ev);
        // Ensure CVE-2026 and UTF-8 were NOT misclassified as Jira tickets
        assert!(!slack_anchors.iter().any(|a| a.key.starts_with("CVE-") || a.key.starts_with("UTF-")));

        let d2 = resolve_thread_cluster(&slack_ev, &slack_anchors, &existing);
        assert_eq!(d2.cluster_id, d1.cluster_id);
        assert_eq!(d2.reason, StitchReason::CrossChannelEntityRef);
    }
}
