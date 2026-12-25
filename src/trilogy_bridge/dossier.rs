//! Pre-Meeting & Patrol Thread Context Dossier Synthesizer.
//!
//! Assembles cross-channel conversation timelines, participant interaction summaries, unresolved
//! action commitments, linked `aumn-cal` proposals, and SLA status into structured JSON + concise
//! Markdown briefings for `aumn-agent` T-30m pre-meeting preparation and break-glass escalation.

use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::{
    db::Db,
    error::{Error, Result},
    inbox::{event_row, validate_key},
    types::InboxEvent,
    utf8_safe::truncate_chars,
};

use super::cal_outbox_sync::{StoredTrilogyProposal, proposal_row};

const RAW_EVENT_COLS: &str = "i.id, i.source, i.external_id, i.conversation_id, i.chat_type,
    i.conversation_title, i.sender_id, i.sender_name, i.title, i.body, i.occurred_at_ms,
    i.received_at_ms, i.meta_json, c.alias, COALESCE(c.alias, i.conversation_title, c.title),
    COALESCE(c.policy, 'normal')";
const RAW_EVENT_FROM: &str = " FROM inbox_events i LEFT JOIN conversations c
    ON c.source = i.source AND c.conversation_id = i.conversation_id";
const PROPOSAL_COLS: &str = "proposal_id, event_id, thread_cluster_id, kind, title, category,
    start_at_ms, end_at_ms, all_day, timezone, due_date, due_at_ms, location, priority,
    confidence, source_ref, ics_uid, status, cal_entity_id, superseded_by, notes,
    created_at_ms, updated_at_ms";

/// Open conversational obligation summarized inside a thread or participant dossier.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DossierObligationItem {
    pub obligation_id: i64,
    pub event_id: i64,
    pub direction: String,
    pub summary: String,
    pub counterparty: Option<String>,
    pub resolved: bool,
}

/// Complete synthesized dossier for a stitched cross-channel thread cluster or sender profile.
#[derive(Debug, Serialize, Deserialize)]
pub struct ContextDossier {
    pub subject_key: String,
    pub title: String,
    pub channels_involved: Vec<String>,
    pub participants: Vec<String>,
    pub total_events: usize,
    pub highest_urgency_score: u8,
    pub active_sla_tier: Option<String>,
    pub earliest_sla_deadline_ms: Option<i64>,
    pub proposals: Vec<StoredTrilogyProposal>,
    pub open_obligations: Vec<DossierObligationItem>,
    pub recent_events: Vec<InboxEvent>,
    pub markdown_briefing: String,
}

impl Db {
    /// Compiles a unified cross-channel briefing dossier for `cluster_id` (or falls back to
    /// `conversation_id` lookup if `cluster_id` refers to a raw conversation key).
    pub async fn compile_thread_dossier(&self, cluster_id: String) -> Result<ContextDossier> {
        validate_key("cluster_id", &cluster_id)?;
        self.run_read(move |conn, _| {
            let mut events: Vec<InboxEvent> = conn
                .prepare_cached(&format!(
                    "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM}
                     WHERE i.id IN (SELECT event_id FROM triage_verdicts WHERE thread_cluster_id = ?1)
                        OR i.conversation_id = ?1
                     ORDER BY i.id ASC LIMIT 100"
                ))?
                .query_map([&cluster_id], |r| event_row(r, false))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            if events.is_empty() {
                return Err(Error::not_found("No events found for thread cluster or conversation"));
            }

            let title = events
                .iter()
                .find_map(|e| e.display_title.clone().or_else(|| e.event.title.clone()))
                .unwrap_or_else(|| cluster_id.clone());

            let proposals: Vec<StoredTrilogyProposal> = conn
                .prepare_cached(&format!(
                    "SELECT {PROPOSAL_COLS} FROM trilogy_proposals
                     WHERE thread_cluster_id = ?1
                        OR event_id IN (SELECT event_id FROM triage_verdicts WHERE thread_cluster_id = ?1)
                        OR event_id IN (SELECT id FROM inbox_events WHERE conversation_id = ?1)
                     ORDER BY updated_at_ms DESC LIMIT 20"
                ))?
                .query_map([&cluster_id], proposal_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            build_dossier_from_events(conn, cluster_id, title, &mut events, proposals)
        })
        .await
    }

    /// Compiles a participant interaction dossier across all channels for `sender_query`
    /// (matching `sender_id` or `sender_name`).
    pub async fn compile_participant_dossier(&self, sender_query: String) -> Result<ContextDossier> {
        validate_key("sender_query", &sender_query)?;
        self.run_read(move |conn, _| {
            let mut events: Vec<InboxEvent> = conn
                .prepare_cached(&format!(
                    "SELECT {RAW_EVENT_COLS}{RAW_EVENT_FROM}
                     WHERE lower(i.sender_id) = lower(?1) OR lower(i.sender_name) = lower(?1)
                     ORDER BY i.id ASC LIMIT 100"
                ))?
                .query_map([&sender_query], |r| event_row(r, false))?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            if events.is_empty() {
                return Err(Error::not_found("No events found for participant"));
            }

            let proposals: Vec<StoredTrilogyProposal> = conn
                .prepare_cached(&format!(
                    "SELECT {PROPOSAL_COLS} FROM trilogy_proposals
                     WHERE event_id IN (
                         SELECT id FROM inbox_events
                         WHERE lower(sender_id) = lower(?1) OR lower(sender_name) = lower(?1)
                     )
                     ORDER BY updated_at_ms DESC LIMIT 20"
                ))?
                .query_map([&sender_query], proposal_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;

            let title = format!("Participant Dossier: {sender_query}");
            build_dossier_from_events(conn, sender_query, title, &mut events, proposals)
        })
        .await
    }
}

fn build_dossier_from_events(
    conn: &rusqlite::Connection,
    subject_key: String,
    title: String,
    events: &mut Vec<InboxEvent>,
    proposals: Vec<StoredTrilogyProposal>,
) -> Result<ContextDossier> {
    let mut channels = Vec::new();
    let mut participants = Vec::new();
    let mut max_score = 0u8;
    let mut active_sla: Option<String> = None;
    let mut min_deadline: Option<i64> = None;
    let mut open_obligations = Vec::new();

    for ev in events.iter() {
        if !channels.contains(&ev.source) {
            channels.push(ev.source.clone());
        }
        if let Some(p) = ev.event.sender_name.as_ref().or(ev.event.sender_id.as_ref())
            && !participants.contains(p)
        {
            participants.push(p.clone());
        }

        if let Ok((score, sla, deadline)) = conn.query_row(
            "SELECT urgency_score, sla_tier, sla_deadline_ms
             FROM triage_verdicts WHERE event_id = ?1",
            [ev.id],
            |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<i64>>(2)?)),
        ) {
            let sc = score.clamp(0, 100) as u8;
            if sc > max_score {
                max_score = sc;
            }
            if let Some(dl) = deadline
                && min_deadline.is_none_or(|cur| dl < cur)
            {
                min_deadline = Some(dl);
                active_sla = Some(sla);
            }
        }

        let obs = conn
            .prepare_cached(
                "SELECT obligation_id, event_id, direction, summary, counterparty, resolved
                 FROM trilogy_obligations WHERE event_id = ?1 AND resolved = 0",
            )?
            .query_map(params![ev.id], |r| {
                Ok(DossierObligationItem {
                    obligation_id: r.get(0)?,
                    event_id: r.get(1)?,
                    direction: r.get(2)?,
                    summary: r.get(3)?,
                    counterparty: r.get(4)?,
                    resolved: r.get::<_, i64>(5)? != 0,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        open_obligations.extend(obs);
    }

    let total_events = events.len();
    if events.len() > 15 {
        let drop_n = events.len() - 15;
        events.drain(0..drop_n);
    }

    let markdown_briefing = render_markdown_briefing(
        &title,
        &channels,
        &participants,
        total_events,
        max_score,
        active_sla.as_deref(),
        &proposals,
        &open_obligations,
        events,
    );

    Ok(ContextDossier {
        subject_key,
        title,
        channels_involved: channels,
        participants,
        total_events,
        highest_urgency_score: max_score,
        active_sla_tier: active_sla,
        earliest_sla_deadline_ms: min_deadline,
        proposals,
        open_obligations,
        recent_events: std::mem::take(events),
        markdown_briefing,
    })
}

#[allow(clippy::too_many_arguments)]
fn render_markdown_briefing(
    title: &str,
    channels: &[String],
    participants: &[String],
    total_events: usize,
    max_score: u8,
    active_sla: Option<&str>,
    proposals: &[StoredTrilogyProposal],
    obligations: &[DossierObligationItem],
    recent_events: &[InboxEvent],
) -> String {
    let mut md = String::with_capacity(1024);
    md.push_str(&format!("# {title}\n\n"));
    md.push_str(&format!(
        "- **Channels**: {} | **Events**: {total_events} | **Peak Urgency**: {max_score}/100",
        channels.join(", ")
    ));
    if let Some(sla) = active_sla {
        md.push_str(&format!(" | **Active SLA**: {sla}"));
    }
    md.push('\n');
    if !participants.is_empty() {
        md.push_str(&format!("- **Participants**: {}\n", participants.join(", ")));
    }

    if !proposals.is_empty() {
        md.push_str("\n## Calendar & Deadline Proposals\n");
        for p in proposals.iter().take(8) {
            md.push_str(&format!(
                "- `[{}]` **{}** ({}, status: `{}`)\n",
                p.kind, p.title, p.category, p.status
            ));
        }
    }

    if !obligations.is_empty() {
        md.push_str("\n## Open Action Commitments\n");
        for ob in obligations.iter().take(8) {
            md.push_str(&format!(
                "- `[#{} {}]` {}\n",
                ob.event_id, ob.direction, ob.summary
            ));
        }
    }

    md.push_str("\n## Recent Timeline Excerpts\n");
    for ev in recent_events.iter().rev().take(6).rev() {
        let who = ev
            .event
            .sender_name
            .as_deref()
            .or(ev.event.sender_id.as_deref())
            .unwrap_or("unknown");
        let single_line = ev.event.body.replace('\n', " ");
        let snippet = truncate_chars(&single_line, 120);
        md.push_str(&format!("- `[#{} {}]` **{who}**: {snippet}\n", ev.id, ev.source));
    }

    md
}
