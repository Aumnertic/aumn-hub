//! Action-Item Obligation Classifier & Thread-Level Proposal Revision Coalescer.
//!
//! Distinguishes first-person promises (`SelfObligation`), incoming requests (`IncomingAsk`),
//! and external blockers (`WaitingOnCounterparty`) across bilingual threads, and prevents
//! duplicate `aumn-cal` proposals when follow-up messages reschedule or cancel an earlier plan.

use serde::{Deserialize, Serialize};

use crate::{types::InboxEvent, utf8_safe::truncate_chars};

use super::temporal_extractor::ExtractedCommitmentProposal;

/// Directional ownership category of an extracted conversational obligation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ObligationDirection {
    /// First-person commitment ("I will submit...", "我今晚发给您...").
    SelfObligation,
    /// Direct request aimed at the recipient/group ("Please review...", "请大家核对...").
    IncomingAsk,
    /// Waiting on a third party ("Waiting on ops...", "等财务审批后...").
    WaitingOnCounterparty,
}

impl ObligationDirection {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SelfObligation => "self_obligation",
            Self::IncomingAsk => "incoming_ask",
            Self::WaitingOnCounterparty => "waiting_on_counterparty",
        }
    }
}

/// Structured conversational action item or waiting-on tracker entry extracted from an event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtractedObligation {
    pub event_id: i64,
    pub direction: ObligationDirection,
    pub summary: String,
    pub counterparty: Option<String>,
    pub confidence: f64,
    pub source_ref: String,
}

/// Existing persisted proposal summary used to detect revisions or cancellations in the same thread.
#[derive(Clone, Debug)]
pub struct ExistingThreadProposal {
    pub proposal_id: String,
    pub kind: String,
    pub title: String,
    pub ics_uid: Option<String>,
    pub status: String,
}

/// Resolution instruction telling the persistence layer whether a newly extracted proposal creates
/// a fresh tentative item, supersedes a rescheduled draft, or cancels an active proposal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum RevisionAction {
    InsertFresh,
    SupersedeExisting { superseded_proposal_id: String },
    CancelExisting { cancelled_proposal_id: String },
    SkipExactDuplicate { existing_proposal_id: String },
}

/// Scans `ev` sentence-by-sentence for high-signal action commitments and waiting-on items.
pub fn extract_obligations(ev: &InboxEvent) -> Vec<ExtractedObligation> {
    let source_ref = format!("aumn-hub:{}", ev.id);
    let counterparty = ev
        .event
        .sender_name
        .clone()
        .or_else(|| ev.event.sender_id.clone());

    let mut out = Vec::new();
    for raw_sentence in split_bilingual_sentences(&ev.event.body) {
        let trimmed = raw_sentence.trim();
        if trimmed.chars().count() < 5 {
            continue;
        }
        let lower = trimmed.to_lowercase();

        let matched = if has_any(
            &lower,
            &[
                "i will ",
                "i'll ",
                "i am going to ",
                "let me send",
                "我会",
                "我今晚",
                "我明天",
                "我稍后",
                "我来负责",
                "由我提交",
            ],
        ) {
            Some((ObligationDirection::SelfObligation, 0.85))
        } else if has_any(
            &lower,
            &[
                "waiting on ",
                "waiting for ",
                "blocked on ",
                "pending approval from",
                "等待",
                "等助教",
                "等老师",
                "待审批",
                "等对方确认",
            ],
        ) {
            Some((ObligationDirection::WaitingOnCounterparty, 0.82))
        } else if has_any(
            &lower,
            &[
                "please review",
                "please submit",
                "please confirm",
                "could you ",
                "can you ",
                "action required",
                "请大家",
                "请各",
                "请务必",
                "麻烦确认",
                "麻烦提交",
                "请尽快",
                "需要填写",
            ],
        ) {
            Some((ObligationDirection::IncomingAsk, 0.86))
        } else {
            None
        };

        if let Some((direction, confidence)) = matched {
            let summary = truncate_chars(trimmed, 140).to_owned();
            if !out.iter().any(|existing: &ExtractedObligation| existing.summary == summary) {
                out.push(ExtractedObligation {
                    event_id: ev.id,
                    direction,
                    summary,
                    counterparty: counterparty.clone(),
                    confidence,
                    source_ref: source_ref.clone(),
                });
            }
            if out.len() >= 6 {
                break;
            }
        }
    }

    out
}

/// Reconciles a newly extracted [`ExtractedCommitmentProposal`] against active proposals in the
/// same stitched thread or carrying the same RFC 5545 `UID`.
pub fn reconcile_thread_proposal(
    incoming: &ExtractedCommitmentProposal,
    prior_in_thread: &[ExistingThreadProposal],
) -> RevisionAction {
    // 1. Exact RFC 5545 iCalendar UID match takes highest precedence
    if let Some(uid) = incoming.ics_uid.as_deref().filter(|u| !u.is_empty())
        && let Some(prev) = prior_in_thread
            .iter()
            .find(|p| p.ics_uid.as_deref() == Some(uid) && p.status != "superseded")
    {
        if incoming.is_cancellation {
            return RevisionAction::CancelExisting {
                cancelled_proposal_id: prev.proposal_id.clone(),
            };
        }
        return RevisionAction::SupersedeExisting {
            superseded_proposal_id: prev.proposal_id.clone(),
        };
    }

    // 2. Thread-level cancellation or reschedule ("改到12月29日", "会议取消")
    let active_same_kind: Vec<&ExistingThreadProposal> = prior_in_thread
        .iter()
        .filter(|p| {
            p.kind == incoming.kind.as_str()
                && matches!(p.status.as_str(), "tentative" | "pushed_to_cal" | "confirmed")
        })
        .collect();

    if incoming.is_cancellation
        && let Some(prev) = active_same_kind.last()
    {
        return RevisionAction::CancelExisting {
            cancelled_proposal_id: prev.proposal_id.clone(),
        };
    }

    if incoming.is_revision
        && let Some(prev) = active_same_kind.last()
    {
        return RevisionAction::SupersedeExisting {
            superseded_proposal_id: prev.proposal_id.clone(),
        };
    }

    // 3. Deduplicate identical normalized title in the same thread when non-revision
    let norm_in = normalize_title_tokens(&incoming.title);
    if !norm_in.is_empty()
        && let Some(dup) = active_same_kind
            .iter()
            .find(|p| normalize_title_tokens(&p.title) == norm_in)
    {
        return RevisionAction::SkipExactDuplicate {
            existing_proposal_id: dup.proposal_id.clone(),
        };
    }

    RevisionAction::InsertFresh
}

fn split_bilingual_sentences(body: &str) -> Vec<&str> {
    body.split(['\n', '。', '！', '？', ';', '；'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

fn normalize_title_tokens(title: &str) -> String {
    title
        .chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn has_any(haystack: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|p| haystack.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        trilogy_bridge::temporal_extractor::ProposalKind,
        types::NewEvent,
    };

    #[test]
    fn classifies_bilingual_obligations_and_supersedes_rescheduled_thread_proposals() {
        let ev = InboxEvent {
            id: 12,
            source: "slack".into(),
            event: NewEvent {
                sender_name: Some("Alice".into()),
                body: "Please review the migration PR before noon。\n我今晚提交性能压测报告。\nWaiting on SRE approval for prod rollout.".into(),
                ..Default::default()
            },
            received_at_ms: 1_000_000,
            conversation_alias: None,
            display_title: None,
            policy: "normal".into(),
            raw_json: None,
        };

        let obs = extract_obligations(&ev);
        assert_eq!(obs.len(), 3);
        assert_eq!(obs[0].direction, ObligationDirection::IncomingAsk);
        assert_eq!(obs[1].direction, ObligationDirection::SelfObligation);
        assert_eq!(obs[2].direction, ObligationDirection::WaitingOnCounterparty);

        let prior = vec![ExistingThreadProposal {
            proposal_id: "prop_old_1".into(),
            kind: "calendar_event".into(),
            title: "AI课题组周会".into(),
            ics_uid: None,
            status: "tentative".into(),
        }];
        let rescheduled = ExtractedCommitmentProposal {
            kind: ProposalKind::CalendarEvent,
            title: "AI课题组周会改期".into(),
            category: "meeting".into(),
            start_at_ms: Some(2_000_000),
            end_at_ms: Some(2_090_000),
            all_day: false,
            timezone: "Asia/Shanghai".into(),
            due_date: None,
            due_at_ms: None,
            location: None,
            priority: 2,
            confidence: 0.89,
            source_ref: "aumn-hub:13".into(),
            ics_uid: None,
            is_revision: true,
            is_cancellation: false,
            matched_expression: "12月29日 16:00".into(),
            notes: String::new(),
        };
        assert_eq!(
            reconcile_thread_proposal(&rescheduled, &prior),
            RevisionAction::SupersedeExisting {
                superseded_proposal_id: "prop_old_1".into()
            }
        );
    }
}
