//! Multi-Factor Sender VIP Reputation & SLA Urgency Scorer.
//!
//! Computes deterministic urgency scores (`0..=100`), assigns `SlaTier` response budgets
//! (`P0` = 15m, `P1` = 1h, `P2` = 4h, `P3` = 24h, `None`), and tracks SLA deadline burn rates
//! across bilingual (Chinese + English) messages, direct mentions, CI/security flags, and
//! configured `VipProfile` sender policies.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::InboxEvent;

/// VIP classification tier governing sender baseline priority and SLA escalation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VipTier {
    Executive,
    CoreTeam,
    ExternalPartner,
    TrustedService,
    Standard,
    AutomatedBot,
    MutedSender,
}

impl VipTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Executive => "executive",
            Self::CoreTeam => "core_team",
            Self::ExternalPartner => "external_partner",
            Self::TrustedService => "trusted_service",
            Self::Standard => "standard",
            Self::AutomatedBot => "automated_bot",
            Self::MutedSender => "muted_sender",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "executive" | "exec" | "vip" => Self::Executive,
            "core_team" | "teammate" | "team" => Self::CoreTeam,
            "external_partner" | "partner" => Self::ExternalPartner,
            "trusted_service" | "service" => Self::TrustedService,
            "automated_bot" | "bot" => Self::AutomatedBot,
            "muted_sender" | "muted" => Self::MutedSender,
            _ => Self::Standard,
        }
    }

    pub fn default_score_delta(self) -> i32 {
        match self {
            Self::Executive => 36,
            Self::CoreTeam => 22,
            Self::ExternalPartner => 14,
            Self::TrustedService => 8,
            Self::Standard => 0,
            Self::AutomatedBot => -14,
            Self::MutedSender => -45,
        }
    }

    pub fn is_human_vip(self) -> bool {
        matches!(self, Self::Executive | Self::CoreTeam | Self::ExternalPartner)
    }
}

/// Pattern matching mode for a persisted [`VipProfile`] rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VipMatchKind {
    ExactId,
    EmailDomain,
    DisplayNameContains,
    SourcePrefix,
}

impl VipMatchKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExactId => "exact_id",
            Self::EmailDomain => "email_domain",
            Self::DisplayNameContains => "display_name_contains",
            Self::SourcePrefix => "source_prefix",
        }
    }

    pub fn from_str_lossy(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "email_domain" | "domain" => Self::EmailDomain,
            "display_name_contains" | "name" => Self::DisplayNameContains,
            "source_prefix" | "prefix" => Self::SourcePrefix,
            _ => Self::ExactId,
        }
    }
}

/// Persisted sender VIP override rule stored in `triage_vip_profiles`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VipProfile {
    pub pattern: String,
    pub match_kind: VipMatchKind,
    pub vip_tier: VipTier,
    /// Optional explicit score delta overriding `vip_tier.default_score_delta()`.
    pub score_delta: Option<i32>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub updated_at_ms: i64,
}

impl VipProfile {
    pub fn matches_event(&self, ev: &InboxEvent) -> bool {
        let pat = self.pattern.trim();
        if pat.is_empty() {
            return false;
        }
        let sender_id = ev.event.sender_id.as_deref().unwrap_or("");
        let sender_name = ev.event.sender_name.as_deref().unwrap_or("");

        match self.match_kind {
            VipMatchKind::ExactId => {
                sender_id.eq_ignore_ascii_case(pat) || sender_name.eq_ignore_ascii_case(pat)
            }
            VipMatchKind::EmailDomain => {
                let dom = pat.trim_start_matches("*@").trim_start_matches('@');
                sender_id
                    .rsplit_once('@')
                    .is_some_and(|(_, d)| d.eq_ignore_ascii_case(dom))
            }
            VipMatchKind::DisplayNameContains => {
                sender_name.to_lowercase().contains(&pat.to_lowercase())
            }
            VipMatchKind::SourcePrefix => {
                let composite = format!("{}:{sender_id}", ev.source);
                composite.to_ascii_lowercase().starts_with(&pat.to_ascii_lowercase())
            }
        }
    }

    pub fn effective_delta(&self) -> i32 {
        self.score_delta.unwrap_or_else(|| self.vip_tier.default_score_delta())
    }
}

/// Response-time SLA tier derived from urgency score and policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SlaTier {
    /// Immediate break-glass alert (`15 minutes` response target).
    P0,
    /// High-urgency operational or VIP thread (`1 hour` response target).
    P1,
    /// Standard actionable conversation (`4 hours` response target).
    P2,
    /// Routine informational / low-priority item (`24 hours` review window).
    P3,
    /// Archived, muted, or suppressed item carrying no response SLA.
    None,
}

impl SlaTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::P0 => "P0",
            Self::P1 => "P1",
            Self::P2 => "P2",
            Self::P3 => "P3",
            Self::None => "none",
        }
    }

    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_uppercase().as_str() {
            "P0" | "BREAK_GLASS" | "CRITICAL" => Some(Self::P0),
            "P1" | "HIGH" | "URGENT" => Some(Self::P1),
            "P2" | "NORMAL" | "MEDIUM" => Some(Self::P2),
            "P3" | "LOW" => Some(Self::P3),
            "NONE" | "ARCHIVE" | "MUTE" => Some(Self::None),
            _ => None,
        }
    }

    /// Response budget in milliseconds (`None` if no response SLA applies).
    pub fn budget_ms(self) -> Option<i64> {
        match self {
            Self::P0 => Some(15 * 60 * 1_000),
            Self::P1 => Some(60 * 60 * 1_000),
            Self::P2 => Some(4 * 3_600 * 1_000),
            Self::P3 => Some(24 * 3_600 * 1_000),
            Self::None => None,
        }
    }
}

/// Complete VIP & SLA scoring output for an inbox event.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UrgencyScoreCard {
    pub vip_tier: VipTier,
    pub matched_vip_pattern: Option<String>,
    pub urgency_score: u8,
    pub sla_tier: SlaTier,
    pub sla_deadline_ms: Option<i64>,
    pub break_glass_candidate: bool,
    pub factors: Vec<String>,
}

/// Computes the deterministic [`UrgencyScoreCard`] for `ev` against configured `vip_profiles`
/// and optional self-handle aliases (for direct `@mention` detection).
pub fn score_event_urgency(
    ev: &InboxEvent,
    vip_profiles: &[VipProfile],
    self_handles: &[&str],
) -> UrgencyScoreCard {
    let mut score: i32 = 30;
    let mut factors = Vec::new();

    // 1. Resolve VIP profile (choose matching profile with highest absolute priority / delta)
    let mut best_vip: Option<&VipProfile> = None;
    for prof in vip_profiles {
        if prof.matches_event(ev)
            && best_vip.is_none_or(|cur| prof.effective_delta() > cur.effective_delta())
        {
            best_vip = Some(prof);
        }
    }

    let (vip_tier, matched_vip_pattern) = if let Some(prof) = best_vip {
        let delta = prof.effective_delta();
        score += delta;
        factors.push(format!("vip:{}({delta:+})", prof.vip_tier.as_str()));
        (prof.vip_tier, Some(prof.pattern.clone()))
    } else if looks_like_automated_bot_sender(ev) {
        score += VipTier::AutomatedBot.default_score_delta();
        factors.push("heuristic:automated_bot(-14)".into());
        (VipTier::AutomatedBot, None)
    } else {
        (VipTier::Standard, None)
    };

    // 2. Conversation policy baseline adjustment
    match ev.policy.as_str() {
        "priority" => {
            score += 22;
            factors.push("conv_policy:priority(+22)".into());
        }
        "digest_only" => {
            score -= 18;
            factors.push("conv_policy:digest_only(-18)".into());
        }
        "mute" => {
            score -= 45;
            factors.push("conv_policy:mute(-45)".into());
        }
        _ => {}
    }

    // 3. Chat topology (1:1 DM vs broadcast channel vs system notification)
    match ev.event.chat_type.as_str() {
        "single" => {
            score += 18;
            factors.push("chat_type:single_dm(+18)".into());
        }
        "group" => {
            score += 6;
            factors.push("chat_type:group(+6)".into());
        }
        "system" => {
            score -= 4;
        }
        _ => {}
    }

    // 4. Structured connector urgency flags (`urgent`, `requires_action`, `ci_failed`, `security_alert`, `urgent_broadcast`)
    let meta = &ev.event.meta;
    if meta_flag_true(meta, "security_alert") {
        score += 34;
        factors.push("meta:security_alert(+34)".into());
    }
    if meta_flag_true(meta, "urgent") || meta_flag_true(meta, "urgent_broadcast") {
        score += 24;
        factors.push("meta:urgent_signal(+24)".into());
    }
    if meta_flag_true(meta, "requires_action") || meta_flag_true(meta, "ci_failed") {
        score += 18;
        factors.push("meta:action_or_ci_failed(+18)".into());
    }
    if let Some(urg_hint) = meta
        .get("hints")
        .and_then(|h| h.get("urgency"))
        .and_then(Value::as_i64)
        && urg_hint >= 2
    {
        score += 16;
        factors.push("meta:dingtalk_critical_hint(+16)".into());
    }

    // 5. Direct `@mention` inspection
    let combined = match ev.event.title.as_deref() {
        Some(t) => format!("{t}\n{}", ev.event.body),
        None => ev.event.body.clone(),
    };
    let lowered = combined.to_lowercase();

    if has_direct_mention(ev, &lowered, self_handles) {
        score += 24;
        factors.push("direct_mention(+24)".into());
    }

    // 6. Bilingual critical incident & deadline lexicon
    if contains_any(
        &lowered,
        &[
            "sev0", "sev1", "sev-1", "p0 ", "[p0]", "production down", "outage", "data loss",
            "宕机", "生产故障", "严重故障", "紧急抢修", "立刻处理",
        ],
    ) {
        score += 30;
        factors.push("lexicon:critical_incident(+30)".into());
    } else if contains_any(
        &lowered,
        &[
            "urgent", "asap", "blocker", "blocking", "action required", "immediately",
            "紧急", "务必", "加急", "阻塞", "马上", "今天截止", "今晚截止",
        ],
    ) {
        score += 18;
        factors.push("lexicon:urgent_action(+18)".into());
    } else if contains_any(
        &lowered,
        &[
            "deadline", "ddl", "due by", "submit", "defense", "interview",
            "截止", "报名表", "提交", "答辩", "面试", "续费", "缴费",
        ],
    ) {
        score += 10;
        factors.push("lexicon:temporal_commitment(+10)".into());
    }

    let clamped = score.clamp(0, 100) as u8;
    let sla_tier = if ev.policy == "mute" || vip_tier == VipTier::MutedSender || clamped < 15 {
        SlaTier::None
    } else if clamped >= 82 {
        SlaTier::P0
    } else if clamped >= 64 {
        SlaTier::P1
    } else if clamped >= 40 {
        SlaTier::P2
    } else {
        SlaTier::P3
    };

    let anchor_ts = ev
        .event
        .occurred_at_ms
        .filter(|&t| t > 0)
        .unwrap_or(ev.received_at_ms);
    let sla_deadline_ms = sla_tier.budget_ms().map(|b| anchor_ts.saturating_add(b));
    let break_glass_candidate = sla_tier == SlaTier::P0 && ev.policy != "mute";

    UrgencyScoreCard {
        vip_tier,
        matched_vip_pattern,
        urgency_score: clamped,
        sla_tier,
        sla_deadline_ms,
        break_glass_candidate,
        factors,
    }
}

/// Computes the dimensionless SLA burn ratio (`0.0` at arrival, `1.0` at deadline, `> 1.0` breached).
pub fn compute_sla_burn_ratio(
    occurred_or_received_ms: i64,
    sla_deadline_ms: i64,
    as_of_ms: i64,
) -> f64 {
    let budget = (sla_deadline_ms - occurred_or_received_ms).max(1) as f64;
    let elapsed = (as_of_ms - occurred_or_received_ms).max(0) as f64;
    elapsed / budget
}

fn meta_flag_true(meta: &serde_json::Map<String, Value>, key: &str) -> bool {
    meta.get(key).and_then(Value::as_bool) == Some(true)
}

fn has_direct_mention(ev: &InboxEvent, lowered_text: &str, self_handles: &[&str]) -> bool {
    let meta = &ev.event.meta;
    for field in ["mentions", "mentioned_users"] {
        if let Some(arr) = meta.get(field).and_then(Value::as_array)
            && !arr.is_empty()
        {
            if self_handles.is_empty() {
                return true;
            }
            for item in arr {
                let s = item
                    .as_str()
                    .or_else(|| item["name"].as_str())
                    .unwrap_or("");
                if self_handles.iter().any(|h| s.eq_ignore_ascii_case(h)) {
                    return true;
                }
            }
        }
    }
    for handle in self_handles {
        let h = handle.trim().trim_start_matches('@').to_lowercase();
        if !h.is_empty() && lowered_text.contains(&format!("@{h}")) {
            return true;
        }
    }
    lowered_text.contains("@所有人") || lowered_text.contains("@all")
}

fn looks_like_automated_bot_sender(ev: &InboxEvent) -> bool {
    let sid = ev.event.sender_id.as_deref().unwrap_or("").to_ascii_lowercase();
    let sname = ev.event.sender_name.as_deref().unwrap_or("").to_ascii_lowercase();
    sid.ends_with("[bot]")
        || sname.ends_with("[bot]")
        || sid.starts_with("noreply@")
        || sid.starts_with("no-reply@")
        || sid.starts_with("notifications@")
        || matches!(sname.as_str(), "dependabot" | "renovate" | "github-actions")
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| haystack.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NewEvent;
    use serde_json::Map;

    #[test]
    fn scores_exec_vip_dm_as_p0_break_glass_and_bot_chatter_as_low_sla() {
        let profiles = vec![VipProfile {
            pattern: "*@board.aumnertic.top".into(),
            match_kind: VipMatchKind::EmailDomain,
            vip_tier: VipTier::Executive,
            score_delta: None,
            notes: "Leadership".into(),
            updated_at_ms: 0,
        }];

        let exec_dm = InboxEvent {
            id: 1,
            source: "email".into(),
            event: NewEvent {
                external_id: Some("m1".into()),
                conversation_id: Some("c1".into()),
                chat_type: "single".into(),
                title: Some("紧急：今晚截止前请核对竞赛决赛名单".into()),
                body: "务必在 22:00 前确认。".into(),
                sender_id: Some("dean@board.aumnertic.top".into()),
                sender_name: Some("Dean".into()),
                occurred_at_ms: Some(1_000_000),
                meta: Map::new(),
                conversation_title: None,
            },
            received_at_ms: 1_000_000,
            conversation_alias: None,
            display_title: None,
            policy: "normal".into(),
            raw_json: None,
        };

        let card = score_event_urgency(&exec_dm, &profiles, &["aumnertic"]);
        assert_eq!(card.vip_tier, VipTier::Executive);
        assert_eq!(card.sla_tier, SlaTier::P0);
        assert!(card.break_glass_candidate);
        assert_eq!(card.sla_deadline_ms, Some(1_000_000 + 15 * 60 * 1_000));
        assert!((compute_sla_burn_ratio(1_000_000, card.sla_deadline_ms.unwrap(), 1_900_000) - 1.0).abs() < 1e-6);

        let bot_ping = InboxEvent {
            id: 2,
            source: "github".into(),
            event: NewEvent {
                external_id: Some("m2".into()),
                conversation_id: Some("repo#1".into()),
                chat_type: "system".into(),
                title: Some("Bump patch dependency".into()),
                body: "Routine automated PR.".into(),
                sender_id: Some("dependabot[bot]".into()),
                sender_name: Some("dependabot[bot]".into()),
                occurred_at_ms: Some(1_000_000),
                meta: Map::new(),
                conversation_title: None,
            },
            received_at_ms: 1_000_000,
            conversation_alias: None,
            display_title: None,
            policy: "digest_only".into(),
            raw_json: None,
        };
        let bot_card = score_event_urgency(&bot_ping, &profiles, &[]);
        assert_eq!(bot_card.vip_tier, VipTier::AutomatedBot);
        assert_eq!(bot_card.sla_tier, SlaTier::None);
        assert!(!bot_card.break_glass_candidate);
    }
}
