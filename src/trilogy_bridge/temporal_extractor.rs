//! Bilingual (Chinese + English) Deterministic Temporal Commitment, Deadline & Meeting Extractor.
//!
//! Resolves explicit and relative dates/times in inbound messages (`2026-12-28`, `12月28日下午3点半`,
//! `本周五 14:00-15:30`, `明天晚上9点前`, `by Friday 5pm`, `EOD`) relative to the event's
//! `occurred_at_ms` anchor and IANA timezone (`jiff::tz::TimeZone`), producing wire-compatible
//! `aumn-cal` tentative event and todo proposals (`source_ref: "aumn-hub:<id>"`).

use jiff::{
    Timestamp, ToSpan,
    civil::{Date, Time, Weekday},
    tz::TimeZone,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    error::{Error, Result},
    types::InboxEvent,
    utf8_safe::truncate_chars,
};

use super::ics_parser::{extract_embedded_ics_blocks, parse_ics_document};

/// Default IANA timezone used when evaluating civil dates and relative clock expressions.
pub const DEFAULT_TRILOGY_TIMEZONE: &str = "Asia/Shanghai";

/// Discriminator distinguishing timed calendar events from deadline/action todos.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposalKind {
    CalendarEvent,
    DeadlineTodo,
    ActionCommitment,
}

impl ProposalKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::CalendarEvent => "calendar_event",
            Self::DeadlineTodo => "deadline_todo",
            Self::ActionCommitment => "action_commitment",
        }
    }
}

/// Extracted temporal proposal wire-compatible with both `aumn-cal` `/v1/events/proposals`
/// & `/v1/todos/proposals` and `aumn-agent::ProposalCalendarRequest`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtractedCommitmentProposal {
    pub kind: ProposalKind,
    pub title: String,
    pub category: String,
    pub start_at_ms: Option<i64>,
    pub end_at_ms: Option<i64>,
    pub all_day: bool,
    pub timezone: String,
    pub due_date: Option<String>,
    pub due_at_ms: Option<i64>,
    pub location: Option<String>,
    pub priority: u8,
    pub confidence: f64,
    pub source_ref: String,
    pub ics_uid: Option<String>,
    pub is_revision: bool,
    pub is_cancellation: bool,
    pub matched_expression: String,
    pub notes: String,
}

/// Extracts all `.ics` invitations AND natural-language temporal commitments/deadlines from `ev`.
pub fn extract_proposals_from_event(
    ev: &InboxEvent,
    timezone_name: &str,
    fallback_now_ms: i64,
) -> Result<Vec<ExtractedCommitmentProposal>> {
    let tz_name = if timezone_name.trim().is_empty() {
        DEFAULT_TRILOGY_TIMEZONE
    } else {
        timezone_name.trim()
    };
    let zone = TimeZone::get(tz_name)
        .map_err(|_| Error::bad_request(format!("Unknown IANA timezone '{tz_name}'")))?;

    let source_ref = format!("aumn-hub:{}", ev.id);
    let mut out = Vec::new();

    // Stage 1: Check structured `meta["ics_attachments"]` (captured by `email_rfc5322`) and embedded `.ics` blocks
    let mut raw_ics_blobs: Vec<String> = Vec::new();
    if let Some(arr) = ev.event.meta.get("ics_attachments").and_then(Value::as_array) {
        for item in arr.iter().filter_map(Value::as_str) {
            raw_ics_blobs.push(item.to_owned());
        }
    }
    for inline_block in extract_embedded_ics_blocks(&ev.event.body) {
        raw_ics_blobs.push(inline_block.to_owned());
    }

    for ics_text in &raw_ics_blobs {
        let bundle = parse_ics_document(ics_text, tz_name);
        for ics_ev in bundle.events {
            out.push(ExtractedCommitmentProposal {
                kind: ProposalKind::CalendarEvent,
                title: ics_ev.summary,
                category: "meeting".into(),
                start_at_ms: Some(ics_ev.start_at_ms),
                end_at_ms: Some(ics_ev.end_at_ms),
                all_day: ics_ev.all_day,
                timezone: ics_ev.timezone,
                due_date: None,
                due_at_ms: None,
                location: ics_ev.location,
                priority: 2,
                confidence: 0.98,
                source_ref: source_ref.clone(),
                ics_uid: Some(ics_ev.uid),
                is_revision: ics_ev.sequence > 0,
                is_cancellation: ics_ev.cancelled,
                matched_expression: "rfc5545_vevent".into(),
                notes: ics_ev.description.unwrap_or_default(),
            });
        }
        for ics_td in bundle.todos {
            out.push(ExtractedCommitmentProposal {
                kind: ProposalKind::DeadlineTodo,
                title: ics_td.summary,
                category: "deadline".into(),
                start_at_ms: None,
                end_at_ms: None,
                all_day: ics_td.due_date.is_some(),
                timezone: tz_name.to_owned(),
                due_date: ics_td.due_date,
                due_at_ms: ics_td.due_at_ms,
                location: None,
                priority: ics_td.priority,
                confidence: 0.96,
                source_ref: source_ref.clone(),
                ics_uid: Some(ics_td.uid),
                is_revision: ics_td.sequence > 0,
                is_cancellation: ics_td.completed,
                matched_expression: "rfc5545_vtodo".into(),
                notes: ics_td.description.unwrap_or_default(),
            });
        }
    }

    // If explicit high-confidence `.ics` components were already extracted, return them without
    // double-proposing fuzzy prose duplicates from the same email body.
    if !out.is_empty() {
        return Ok(out);
    }

    // Stage 2: Natural-language bilingual temporal commitment & deadline extraction
    let anchor_ms = ev
        .event
        .occurred_at_ms
        .filter(|&t| t > 0)
        .unwrap_or(if ev.received_at_ms > 0 {
            ev.received_at_ms
        } else {
            fallback_now_ms
        });
    let anchor_ts = Timestamp::from_millisecond(anchor_ms).unwrap_or(Timestamp::UNIX_EPOCH);
    let anchor_date = anchor_ts.to_zoned(zone.clone()).date();

    let combined = match ev.event.title.as_deref() {
        Some(t) if !t.trim().is_empty() => format!("{}\n{}", t.trim(), ev.event.body.trim()),
        _ => ev.event.body.trim().to_owned(),
    };
    if combined.is_empty() {
        return Ok(out);
    }
    let lowered = combined.to_lowercase();

    let is_cancellation = contains_any(
        &lowered,
        &["meeting cancelled", "event canceled", "会议取消", "取消本次组会", "答辩取消"],
    );
    let is_revision = contains_any(
        &lowered,
        &[
            "rescheduled to", "moved to", "postponed to", "改期到", "改到", "顺延至", "调整到", "推迟到",
        ],
    );

    let is_meeting = contains_any(
        &lowered,
        &[
            "meeting", "sync", "standup", "interview", "defense", "lecture", "seminar", "call",
            "zoom", "会议", "组会", "答辩", "面试", "讲座", "讨论会", "腾讯会议", "飞书会议",
        ],
    );
    let is_deadline = contains_any(
        &lowered,
        &[
            "deadline", "ddl", "due ", "due:", "submit by", "before eod", "expires on",
            "截止", "到期", "续费", "提交", "之前完成", "前上交", "前填写",
        ],
    );
    let is_action = contains_any(
        &lowered,
        &[
            "action required", "please review", "todo:", "sign up",
            "报名表", "缴费", "核对", "办理", "请大家填写", "务必确认",
        ],
    );

    if !(is_meeting || is_deadline || is_action) {
        return Ok(out);
    }

    let category = infer_domain_category(&lowered);
    let priority = infer_commitment_priority(&lowered, is_deadline);
    let clean_title = derive_proposal_title(ev, &combined);
    let location = extract_meeting_location(&combined);

    let parsed_date = parse_bilingual_date(&combined, &lowered, anchor_date);
    let parsed_clock = parse_clock_span(&combined, &lowered);

    if is_meeting
        && let Some((date, date_phrase)) = parsed_date
    {
        let ((sh, sm), end_hm, clock_phrase, has_explicit_clock) = match parsed_clock {
            Some(span) => (span.start, span.end, span.phrase, true),
            None => ((14, 0), Some((15, 0)), "default_14:00".into(), false),
        };
        let start_ms = civil_date_hm_to_ms(date, sh, sm, &zone)?;
        let end_ms = match end_hm {
            Some((eh, em)) => civil_date_hm_to_ms(date, eh, em, &zone)?.max(start_ms + 900_000),
            None => start_ms + 3_600_000,
        };
        let confidence = if has_explicit_clock { 0.89 } else { 0.74 };
        out.push(ExtractedCommitmentProposal {
            kind: ProposalKind::CalendarEvent,
            title: clean_title,
            category,
            start_at_ms: Some(start_ms),
            end_at_ms: Some(end_ms),
            all_day: false,
            timezone: tz_name.to_owned(),
            due_date: None,
            due_at_ms: None,
            location,
            priority,
            confidence,
            source_ref,
            ics_uid: None,
            is_revision,
            is_cancellation,
            matched_expression: format!("{date_phrase} {clock_phrase}"),
            notes: truncate_chars(&ev.event.body, 400).to_owned(),
        });
        return Ok(out);
    }

    if is_deadline
        && let Some((date, date_phrase)) = parsed_date
    {
        if let Some(span) = parsed_clock {
            let (dh, dm) = span.end.unwrap_or(span.start);
            let due_ms = civil_date_hm_to_ms(date, dh, dm, &zone)?;
            out.push(ExtractedCommitmentProposal {
                kind: ProposalKind::DeadlineTodo,
                title: clean_title,
                category,
                start_at_ms: None,
                end_at_ms: None,
                all_day: false,
                timezone: tz_name.to_owned(),
                due_date: Some(date.to_string()),
                due_at_ms: Some(due_ms),
                location: None,
                priority,
                confidence: 0.91,
                source_ref,
                ics_uid: None,
                is_revision,
                is_cancellation,
                matched_expression: format!("{date_phrase} {}", span.phrase),
                notes: truncate_chars(&ev.event.body, 400).to_owned(),
            });
            return Ok(out);
        }

        out.push(ExtractedCommitmentProposal {
            kind: ProposalKind::DeadlineTodo,
            title: clean_title,
            category,
            start_at_ms: None,
            end_at_ms: None,
            all_day: true,
            timezone: tz_name.to_owned(),
            due_date: Some(date.to_string()),
            due_at_ms: None,
            location: None,
            priority,
            confidence: 0.84,
            source_ref,
            ics_uid: None,
            is_revision,
            is_cancellation,
            matched_expression: date_phrase,
            notes: truncate_chars(&ev.event.body, 400).to_owned(),
        });
        return Ok(out);
    }

    // Also inspect structured `meta["due_date"]` (e.g. from Linear or Jira issues!)
    if let Some(meta_due) = ev.event.meta.get("due_date").and_then(Value::as_str)
        && parse_iso_date_token(meta_due).is_some()
    {
        out.push(ExtractedCommitmentProposal {
            kind: ProposalKind::DeadlineTodo,
            title: clean_title,
            category,
            start_at_ms: None,
            end_at_ms: None,
            all_day: true,
            timezone: tz_name.to_owned(),
            due_date: Some(meta_due.to_owned()),
            due_at_ms: None,
            location: None,
            priority,
            confidence: 0.93,
            source_ref,
            ics_uid: None,
            is_revision,
            is_cancellation,
            matched_expression: format!("meta.due_date={meta_due}"),
            notes: truncate_chars(&ev.event.body, 400).to_owned(),
        });
        return Ok(out);
    }

    if is_action || is_deadline {
        out.push(ExtractedCommitmentProposal {
            kind: ProposalKind::ActionCommitment,
            title: clean_title,
            category,
            start_at_ms: None,
            end_at_ms: None,
            all_day: true,
            timezone: tz_name.to_owned(),
            due_date: parsed_date.map(|(d, _)| d.to_string()),
            due_at_ms: None,
            location: None,
            priority,
            confidence: 0.70,
            source_ref,
            ics_uid: None,
            is_revision,
            is_cancellation,
            matched_expression: "actionable_keyword".into(),
            notes: truncate_chars(&ev.event.body, 400).to_owned(),
        });
    }

    Ok(out)
}

fn civil_date_hm_to_ms(date: Date, hour: i8, minute: i8, zone: &TimeZone) -> Result<i64> {
    let t = Time::new(hour.clamp(0, 23), minute.clamp(0, 59), 0, 0)
        .map_err(|e| Error::internal(e.to_string()))?;
    let zdt = date
        .to_datetime(t)
        .to_zoned(zone.clone())
        .map_err(|e| Error::internal(e.to_string()))?;
    Ok(zdt.timestamp().as_millisecond())
}

fn parse_bilingual_date(text: &str, lowered: &str, anchor: Date) -> Option<(Date, String)> {
    // 1. Explicit ISO `YYYY-MM-DD` or `YYYY/MM/DD`
    for tok in text.split(|c: char| !c.is_ascii_digit() && c != '-' && c != '/') {
        if let Some(d) = parse_iso_date_token(tok) {
            return Some((d, tok.to_owned()));
        }
    }

    // 2. Chinese `[YYYY年]M月D日` / `M月D号`
    if let Some((d, matched)) = scan_chinese_month_day(text, anchor) {
        return Some((d, matched));
    }

    // 3. English month name (`Dec 28`, `December 28`)
    if let Some((d, matched)) = scan_english_month_day(lowered, anchor) {
        return Some((d, matched));
    }

    // 4. Relative day offsets (`今天`/`今晚`/`today`/`tonight`/`eod`, `明天`/`tomorrow`, `后天`, `大后天`)
    for (needle, add_days) in [
        ("大后天", 3),
        ("后天", 2),
        ("明天", 1),
        ("明日", 1),
        ("明早", 1),
        ("明晚", 1),
        ("tomorrow", 1),
        ("今天", 0),
        ("今日", 0),
        ("今晚", 0),
        ("今早", 0),
        ("today", 0),
        ("tonight", 0),
        ("by eod", 0),
    ] {
        if lowered.contains(needle)
            && let Ok(target) = anchor.checked_add(add_days.days())
        {
            return Some((target, needle.to_owned()));
        }
    }

    // 5. Chinese & English weekday references (`下周一..日`, `本周一..日`, `周一..日`, `next friday`, `this wednesday`)
    scan_weekday_reference(lowered, anchor)
}

fn parse_iso_date_token(tok: &str) -> Option<Date> {
    let sep = if tok.contains('-') { '-' } else if tok.contains('/') { '/' } else { return None };
    let mut parts = tok.split(sep);
    let y: i16 = parts.next()?.parse().ok()?;
    let m: i8 = parts.next()?.parse().ok()?;
    let d: i8 = parts.next()?.parse().ok()?;
    if parts.next().is_some() || !(2020..=2100).contains(&y) {
        return None;
    }
    Date::new(y, m, d).ok()
}

fn scan_chinese_month_day(text: &str, anchor: Date) -> Option<(Date, String)> {
    let yue_pos = text.find('月')?;
    let day_after = &text[yue_pos + '月'.len_utf8()..];
    let day_digits: String = day_after.chars().take_while(char::is_ascii_digit).collect();
    let after_digits = &day_after[day_digits.len()..];
    if day_digits.is_empty() || !(after_digits.starts_with('日') || after_digits.starts_with('号')) {
        return None;
    }
    let day: i8 = day_digits.parse().ok()?;

    let before_yue = &text[..yue_pos];
    let month_rev: String = before_yue.chars().rev().take_while(char::is_ascii_digit).collect();
    if month_rev.is_empty() {
        return None;
    }
    let month_str: String = month_rev.chars().rev().collect();
    let month: i8 = month_str.parse().ok()?;

    let before_month = &before_yue[..before_yue.len() - month_str.len()];
    let year = if let Some(before_nian) = before_month.strip_suffix('年') {
        let y_rev: String = before_nian.chars().rev().take_while(char::is_ascii_digit).collect();
        let y_str: String = y_rev.chars().rev().collect();
        y_str.parse::<i16>().ok().unwrap_or_else(|| anchor.year())
    } else {
        let mut y = anchor.year();
        if let Ok(cand) = Date::new(y, month, day)
            && cand < anchor
            && (anchor.month() - month) > 6
        {
            y += 1;
        }
        y
    };

    let date = Date::new(year, month, day).ok()?;
    Some((date, format!("{year}-{month:02}-{day:02}")))
}

fn scan_english_month_day(lowered: &str, anchor: Date) -> Option<(Date, String)> {
    let months = [
        ("january", 1), ("jan", 1), ("february", 2), ("feb", 2), ("march", 3), ("mar", 3),
        ("april", 4), ("apr", 4), ("may", 5), ("june", 6), ("jun", 6), ("july", 7), ("jul", 7),
        ("august", 8), ("aug", 8), ("september", 9), ("sep", 9), ("october", 10), ("oct", 10),
        ("november", 11), ("nov", 11), ("december", 12), ("dec", 12),
    ];
    let words: Vec<&str> = lowered
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .collect();
    for pair in words.windows(2) {
        if let Some(&(_, m)) = months.iter().find(|&&(name, _)| name == pair[0]) {
            let day_clean = pair[1]
                .trim_end_matches("st")
                .trim_end_matches("nd")
                .trim_end_matches("rd")
                .trim_end_matches("th");
            if let Ok(d) = day_clean.parse::<i8>()
                && let Ok(date) = Date::new(anchor.year(), m, d)
            {
                return Some((date, format!("{} {}", pair[0], pair[1])));
            }
        }
    }
    None
}

fn scan_weekday_reference(lowered: &str, anchor: Date) -> Option<(Date, String)> {
    let cn_days = [
        ("一", Weekday::Monday),
        ("二", Weekday::Tuesday),
        ("三", Weekday::Wednesday),
        ("四", Weekday::Thursday),
        ("五", Weekday::Friday),
        ("六", Weekday::Saturday),
        ("日", Weekday::Sunday),
        ("天", Weekday::Sunday),
    ];
    for prefix in ["下周", "下星期", "本周", "这周", "周", "星期"] {
        for (suffix, target_wd) in cn_days {
            let pat = format!("{prefix}{suffix}");
            if lowered.contains(&pat) {
                let next_week = prefix.starts_with('下');
                let resolved = resolve_weekday_offset(anchor, target_wd, next_week)?;
                return Some((resolved, pat));
            }
        }
    }

    let en_days = [
        ("monday", Weekday::Monday),
        ("tuesday", Weekday::Tuesday),
        ("wednesday", Weekday::Wednesday),
        ("thursday", Weekday::Thursday),
        ("friday", Weekday::Friday),
        ("saturday", Weekday::Saturday),
        ("sunday", Weekday::Sunday),
    ];
    for (name, target_wd) in en_days {
        let next_pat = format!("next {name}");
        if lowered.contains(&next_pat) {
            return Some((resolve_weekday_offset(anchor, target_wd, true)?, next_pat));
        }
        let this_pat = format!("this {name}");
        if lowered.contains(&this_pat) || lowered.contains(&format!("by {name}")) || lowered.contains(&format!("on {name}")) {
            return Some((resolve_weekday_offset(anchor, target_wd, false)?, name.to_owned()));
        }
    }
    None
}

fn resolve_weekday_offset(anchor: Date, target: Weekday, force_next_week: bool) -> Option<Date> {
    let cur_num = i64::from(anchor.weekday().to_monday_one_offset());
    let tgt_num = i64::from(target.to_monday_one_offset());
    let delta = if force_next_week {
        (7 - cur_num) + tgt_num
    } else if tgt_num >= cur_num {
        tgt_num - cur_num
    } else {
        7 - (cur_num - tgt_num)
    };
    anchor.checked_add(delta.days()).ok()
}

struct ClockSpan {
    start: (i8, i8),
    end: Option<(i8, i8)>,
    phrase: String,
}

fn parse_clock_span(text: &str, lowered: &str) -> Option<ClockSpan> {
    let pm_hint = contains_any(lowered, &["下午", "晚上", "今晚", "明晚", "傍晚"]);

    // 1. `HH:MM-HH:MM` or `HH:MM` (with optional `am`/`pm`)
    for raw_tok in lowered.split_whitespace() {
        let tok = raw_tok.trim_matches(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '-' | '~'));
        if let Some((lhs, rhs)) = tok.split_once(['-', '~'])
            && let (Some(s), Some(e)) = (parse_hm_token(lhs, pm_hint), parse_hm_token(rhs, pm_hint))
        {
            return Some(ClockSpan {
                start: s,
                end: Some(e),
                phrase: tok.to_owned(),
            });
        }
        if let Some(s) = parse_hm_token(tok, pm_hint) {
            return Some(ClockSpan {
                start: s,
                end: None,
                phrase: tok.to_owned(),
            });
        }
    }

    // 2. Chinese colloquial clock: `(上午|下午|晚上)?(\d{1,2})点(半|\d{1,2}分?)?`
    if let Some(dian_pos) = text.find('点') {
        let before = &text[..dian_pos];
        let h_rev: String = before.chars().rev().take_while(char::is_ascii_digit).collect();
        if !h_rev.is_empty() {
            let h_str: String = h_rev.chars().rev().collect();
            if let Ok(mut h) = h_str.parse::<i8>()
                && (0..=23).contains(&h)
            {
                if pm_hint && (1..=11).contains(&h) {
                    h += 12;
                }
                let after = &text[dian_pos + '点'.len_utf8()..];
                let min = if after.starts_with('半') {
                    30
                } else {
                    let m_str: String = after.chars().take_while(char::is_ascii_digit).collect();
                    m_str.parse::<i8>().ok().filter(|&m| (0..=59).contains(&m)).unwrap_or(0)
                };
                return Some(ClockSpan {
                    start: (h, min),
                    end: None,
                    phrase: format!("{h:02}:{min:02}"),
                });
            }
        }
    }

    if lowered.contains("by eod") || lowered.contains("今晚截止") {
        return Some(ClockSpan {
            start: (23, 59),
            end: None,
            phrase: "23:59".into(),
        });
    }
    None
}

fn parse_hm_token(tok: &str, default_pm: bool) -> Option<(i8, i8)> {
    let (core, is_pm, is_am) = if let Some(s) = tok.strip_suffix("pm") {
        (s, true, false)
    } else if let Some(s) = tok.strip_suffix("am") {
        (s, false, true)
    } else {
        (tok, default_pm, false)
    };

    let (mut h, m): (i8, i8) = if let Some((hs, ms)) = core.split_once(':') {
        if ms.len() != 2 || hs.is_empty() || hs.len() > 2 {
            return None;
        }
        (hs.parse().ok()?, ms.parse().ok()?)
    } else if (is_pm || is_am) && !core.is_empty() && core.len() <= 2 {
        (core.parse().ok()?, 0)
    } else {
        return None;
    };

    if !(0..=23).contains(&h) || !(0..=59).contains(&m) {
        return None;
    }
    if is_pm && (1..=11).contains(&h) {
        h += 12;
    } else if is_am && h == 12 {
        h = 0;
    }
    Some((h, m))
}

fn extract_meeting_location(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        for prefix in ["地点:", "地点：", "会议室:", "会议室：", "Location:", "Room:", "腾讯会议:", "腾讯会议："] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let loc = rest.trim();
                if !loc.is_empty() {
                    return Some(truncate_chars(loc, 96).to_owned());
                }
            }
        }
    }
    None
}

fn infer_domain_category(lowered: &str) -> String {
    if contains_any(lowered, &["contest", "hackathon", "竞赛", "美赛", "挑战杯", "比赛"]) {
        "contest"
    } else if contains_any(lowered, &["renewal", "domain", "tls", "server", "续费", "域名", "证书", "运维"]) {
        "infra"
    } else if contains_any(lowered, &["lecture", "exam", "homework", "course", "课程", "考试", "作业", "实验"]) {
        "class"
    } else if contains_any(lowered, &["deadline", "ddl", "截止"]) {
        "deadline"
    } else if contains_any(lowered, &["meeting", "sync", "interview", "defense", "会议", "组会", "答辩", "面试"]) {
        "meeting"
    } else {
        "general"
    }
    .to_owned()
}

fn infer_commitment_priority(lowered: &str, is_deadline: bool) -> u8 {
    if contains_any(lowered, &["urgent", "asap", "critical", "紧急", "务必", "立刻", "今晚"]) {
        3
    } else if is_deadline {
        2
    } else {
        1
    }
}

fn derive_proposal_title(ev: &InboxEvent, combined: &str) -> String {
    if let Some(t) = ev.event.title.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return truncate_chars(t, 96).to_owned();
    }
    let first = combined
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("Inbox Commitment");
    truncate_chars(first, 96).to_owned()
}

fn contains_any(hay: &str, needles: &[&str]) -> bool {
    needles.iter().any(|n| hay.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::NewEvent;
    use serde_json::Map;

    #[test]
    fn extracts_bilingual_meeting_spans_and_relative_deadlines() {
        // Anchor: Friday 2026-12-25 10:00 Asia/Shanghai
        let anchor_ms = 1_798_164_000_000_i64;
        let meeting_ev = InboxEvent {
            id: 77,
            source: "dingtalk".into(),
            event: NewEvent {
                conversation_id: Some("lab-group".into()),
                title: Some("AI课题组周会改期通知".into()),
                body: "各位同学，本周组会改到12月28日 14:30-16:00 进行。\n地点：理科楼 402".into(),
                occurred_at_ms: Some(anchor_ms),
                meta: Map::new(),
                ..Default::default()
            },
            received_at_ms: anchor_ms,
            conversation_alias: None,
            display_title: None,
            policy: "priority".into(),
            raw_json: None,
        };

        let props = extract_proposals_from_event(&meeting_ev, "Asia/Shanghai", anchor_ms).unwrap();
        assert_eq!(props.len(), 1);
        let p = &props[0];
        assert_eq!(p.kind, ProposalKind::CalendarEvent);
        assert!(p.is_revision);
        assert_eq!(p.source_ref, "aumn-hub:77");
        assert_eq!(p.location.as_deref(), Some("理科楼 402"));
        assert_eq!(p.end_at_ms.unwrap() - p.start_at_ms.unwrap(), 90 * 60 * 1_000);

        let ddl_ev = InboxEvent {
            id: 78,
            source: "email".into(),
            event: NewEvent {
                title: Some("紧急：挑战杯报名表提交".into()),
                body: "请各队在明天下午5点前完成报名表提交与核对（截止）。".into(),
                occurred_at_ms: Some(anchor_ms),
                ..Default::default()
            },
            received_at_ms: anchor_ms,
            conversation_alias: None,
            display_title: None,
            policy: "normal".into(),
            raw_json: None,
        };
        let ddl_props = extract_proposals_from_event(&ddl_ev, "Asia/Shanghai", anchor_ms).unwrap();
        assert_eq!(ddl_props.len(), 1);
        assert_eq!(ddl_props[0].kind, ProposalKind::DeadlineTodo);
        assert_eq!(ddl_props[0].category, "contest");
        assert_eq!(ddl_props[0].priority, 3);
        assert!(ddl_props[0].due_at_ms.is_some());
    }
}
