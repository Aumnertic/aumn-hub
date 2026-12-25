//! Pure-Rust RFC 5545 iCalendar (`.ics`) & iTIP (`REQUEST`, `CANCEL`, `REPLY`) Attachment Ingestor.
//!
//! Parses inline `text/calendar` MIME parts (stored in `meta["ics_attachments"]`) and raw `.ics`
//! blocks without external iCalendar dependencies:
//! - Unfolds RFC 5545 §3.1 CRLF/LF + SPACE/HTAB continuation lines and unescapes `\n`, `\,`, `\;`;
//! - Extracts `VCALENDAR` (`METHOD`, `X-WR-TIMEZONE`), `VEVENT`, and `VTODO` components;
//! - Resolves `VALUE=DATE` (`YYYYMMDD`), UTC (`YYYYMMDDTHHMMSSZ`), and `TZID=<IANA>` local civil
//!   timestamps (`jiff::tz::TimeZone`) plus ISO-8601 `DURATION` (`PT1H30M`, `P1D`) into exact
//!   Unix epoch milliseconds ready for `aumn-cal` proposal synchronization.

use jiff::{
    Timestamp,
    civil::{Date, Time},
    tz::TimeZone,
};
use serde::{Deserialize, Serialize};

/// Normalized iTIP method on an inbound `VCALENDAR` envelope.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IcsMethod {
    Publish,
    Request,
    Reply,
    Cancel,
}

impl IcsMethod {
    pub fn from_raw(raw: Option<&str>) -> Self {
        match raw.unwrap_or("PUBLISH").trim().to_ascii_uppercase().as_str() {
            "REQUEST" => Self::Request,
            "REPLY" => Self::Reply,
            "CANCEL" => Self::Cancel,
            _ => Self::Publish,
        }
    }

    pub fn is_cancellation(self) -> bool {
        self == Self::Cancel
    }
}

/// Extracted `VEVENT` meeting or calendar invitation from an `.ics` attachment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedIcsEvent {
    pub uid: String,
    pub sequence: u32,
    pub method: IcsMethod,
    pub summary: String,
    pub description: Option<String>,
    pub location: Option<String>,
    pub organizer: Option<String>,
    pub attendees: Vec<String>,
    pub start_at_ms: i64,
    pub end_at_ms: i64,
    pub all_day: bool,
    pub timezone: String,
    pub rrule: Option<String>,
    pub status: String,
    pub cancelled: bool,
}

/// Extracted `VTODO` task commitment from an `.ics` attachment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedIcsTodo {
    pub uid: String,
    pub sequence: u32,
    pub method: IcsMethod,
    pub summary: String,
    pub description: Option<String>,
    pub due_at_ms: Option<i64>,
    pub due_date: Option<String>,
    pub priority: u8,
    pub status: String,
    pub completed: bool,
}

/// Complete parsed result of a `VCALENDAR` payload.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ParsedIcsBundle {
    pub calendar_name: Option<String>,
    pub default_timezone: Option<String>,
    pub events: Vec<ParsedIcsEvent>,
    pub todos: Vec<ParsedIcsTodo>,
}

#[derive(Clone, Debug)]
struct ContentLine {
    name: String,
    params: Vec<(String, String)>,
    value: String,
}

impl ContentLine {
    fn param(&self, key_upper: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|(k, _)| k == key_upper)
            .map(|(_, v)| v.as_str())
    }
}

/// Parses one or more `VCALENDAR` blocks from `raw_ics` using `fallback_tz` (e.g. `"Asia/Shanghai"`)
/// whenever floating local timestamps lack an explicit `TZID` or `Z` UTC suffix.
pub fn parse_ics_document(raw_ics: &str, fallback_tz: &str) -> ParsedIcsBundle {
    let lines = unfold_and_parse_lines(raw_ics);
    let mut bundle = ParsedIcsBundle::default();

    let mut cal_method = IcsMethod::Publish;
    let mut cal_tz: Option<String> = None;

    let mut in_vevent = false;
    let mut in_vtodo = false;
    let mut in_valarm = false;
    let mut comp_lines: Vec<ContentLine> = Vec::new();

    for line in lines {
        if line.name == "BEGIN" {
            match line.value.trim().to_ascii_uppercase().as_str() {
                "VALARM" => in_valarm = true,
                "VEVENT" if !in_valarm => {
                    in_vevent = true;
                    in_vtodo = false;
                    comp_lines.clear();
                }
                "VTODO" if !in_valarm => {
                    in_vtodo = true;
                    in_vevent = false;
                    comp_lines.clear();
                }
                _ => {}
            }
            continue;
        }

        if line.name == "END" {
            match line.value.trim().to_ascii_uppercase().as_str() {
                "VALARM" => in_valarm = false,
                "VEVENT" if in_vevent => {
                    let eff_tz = cal_tz.as_deref().unwrap_or(fallback_tz);
                    if let Some(ev) = build_ics_event(&comp_lines, cal_method, eff_tz) {
                        bundle.events.push(ev);
                    }
                    in_vevent = false;
                    comp_lines.clear();
                }
                "VTODO" if in_vtodo => {
                    let eff_tz = cal_tz.as_deref().unwrap_or(fallback_tz);
                    if let Some(td) = build_ics_todo(&comp_lines, cal_method, eff_tz) {
                        bundle.todos.push(td);
                    }
                    in_vtodo = false;
                    comp_lines.clear();
                }
                _ => {}
            }
            continue;
        }

        if in_valarm {
            continue;
        }

        if in_vevent || in_vtodo {
            comp_lines.push(line);
        } else {
            match line.name.as_str() {
                "METHOD" => cal_method = IcsMethod::from_raw(Some(&line.value)),
                "X-WR-TIMEZONE" | "TZID" if cal_tz.is_none() => {
                    let tz_clean = line.value.trim();
                    if !tz_clean.is_empty() {
                        cal_tz = Some(tz_clean.to_owned());
                        bundle.default_timezone = cal_tz.clone();
                    }
                }
                "X-WR-CALNAME" => {
                    let cname = unescape_ics_text(&line.value);
                    if !cname.trim().is_empty() {
                        bundle.calendar_name = Some(cname.trim().to_owned());
                    }
                }
                _ => {}
            }
        }
    }

    bundle
}

/// Scans free-form email or message text for inline `BEGIN:VCALENDAR ... END:VCALENDAR` blocks.
pub fn extract_embedded_ics_blocks(body: &str) -> Vec<&str> {
    let mut blocks = Vec::new();
    let mut cursor = 0;
    while let Some(rel_start) = body[cursor..].find("BEGIN:VCALENDAR") {
        let start = cursor + rel_start;
        let Some(rel_end) = body[start..].find("END:VCALENDAR") else {
            break;
        };
        let end = start + rel_end + "END:VCALENDAR".len();
        blocks.push(&body[start..end]);
        cursor = end;
    }
    blocks
}

fn build_ics_event(
    props: &[ContentLine],
    method: IcsMethod,
    default_tz: &str,
) -> Option<ParsedIcsEvent> {
    let dtstart_prop = props.iter().find(|p| p.name == "DTSTART")?;
    let (start_ms, all_day, resolved_tz) = parse_ics_datetime(dtstart_prop, default_tz)?;

    let end_ms = if let Some(dtend_prop) = props.iter().find(|p| p.name == "DTEND") {
        parse_ics_datetime(dtend_prop, &resolved_tz)
            .map(|(ms, _, _)| ms)
            .unwrap_or_else(|| default_end_ms(start_ms, all_day))
    } else if let Some(dur_prop) = props.iter().find(|p| p.name == "DURATION") {
        let delta = parse_ics_duration_ms(&dur_prop.value).unwrap_or(3_600_000);
        start_ms.saturating_add(delta)
    } else {
        default_end_ms(start_ms, all_day)
    };

    let summary = find_prop_text(props, "SUMMARY").unwrap_or_else(|| "Calendar Invitation".into());
    let uid = find_prop_raw(props, "UID")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("auto-uid-{start_ms}-{}", summary.len()));
    let sequence = find_prop_raw(props, "SEQUENCE")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);
    let status = find_prop_raw(props, "STATUS")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "CONFIRMED".into());
    let cancelled = method.is_cancellation() || status == "CANCELLED";

    let organizer = props
        .iter()
        .find(|p| p.name == "ORGANIZER")
        .map(format_cal_address);
    let attendees: Vec<String> = props
        .iter()
        .filter(|p| p.name == "ATTENDEE")
        .map(format_cal_address)
        .filter(|s| !s.is_empty())
        .take(32)
        .collect();

    Some(ParsedIcsEvent {
        uid,
        sequence,
        method,
        summary,
        description: find_prop_text(props, "DESCRIPTION"),
        location: find_prop_text(props, "LOCATION"),
        organizer,
        attendees,
        start_at_ms: start_ms,
        end_at_ms: end_ms.max(start_ms + 60_000),
        all_day,
        timezone: resolved_tz,
        rrule: find_prop_raw(props, "RRULE").map(|s| s.trim().to_owned()),
        status,
        cancelled,
    })
}

fn build_ics_todo(
    props: &[ContentLine],
    method: IcsMethod,
    default_tz: &str,
) -> Option<ParsedIcsTodo> {
    let summary = find_prop_text(props, "SUMMARY")?;
    let uid = find_prop_raw(props, "UID")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("auto-vtodo-{}", summary.len()));
    let sequence = find_prop_raw(props, "SEQUENCE")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(0);

    let (due_at_ms, due_date) = if let Some(due_prop) = props.iter().find(|p| p.name == "DUE") {
        match parse_ics_datetime(due_prop, default_tz) {
            Some((_ms, true, _)) => (None, format_yyyymmdd_iso(&due_prop.value)),
            Some((ms, false, _)) => (Some(ms), None),
            None => (None, None),
        }
    } else {
        (None, None)
    };

    // RFC 5545 PRIORITY: 1..4 = High (3), 5 = Medium (2), 6..9 or 0 = Normal/Low (1)
    let rfc_prio = find_prop_raw(props, "PRIORITY")
        .and_then(|s| s.trim().parse::<u8>().ok())
        .unwrap_or(0);
    let priority = match rfc_prio {
        1..=4 => 3,
        5 => 2,
        _ => 1,
    };

    let status = find_prop_raw(props, "STATUS")
        .map(|s| s.trim().to_ascii_uppercase())
        .unwrap_or_else(|| "NEEDS-ACTION".into());
    let completed = status == "COMPLETED" || method.is_cancellation();

    Some(ParsedIcsTodo {
        uid,
        sequence,
        method,
        summary,
        description: find_prop_text(props, "DESCRIPTION"),
        due_at_ms,
        due_date,
        priority,
        status,
        completed,
    })
}

fn default_end_ms(start_ms: i64, all_day: bool) -> i64 {
    if all_day {
        start_ms.saturating_add(86_400_000)
    } else {
        start_ms.saturating_add(3_600_000)
    }
}

fn format_cal_address(prop: &ContentLine) -> String {
    let addr = prop
        .value
        .trim()
        .strip_prefix("mailto:")
        .or_else(|| prop.value.trim().strip_prefix("MAILTO:"))
        .unwrap_or_else(|| prop.value.trim());
    match prop.param("CN").filter(|cn| !cn.trim().is_empty()) {
        Some(cn) => format!("{} <{addr}>", unescape_ics_text(cn).trim()),
        None => addr.to_owned(),
    }
}

fn find_prop_raw<'a>(props: &'a [ContentLine], name: &str) -> Option<&'a str> {
    props
        .iter()
        .find(|p| p.name == name)
        .map(|p| p.value.as_str())
}

fn find_prop_text(props: &[ContentLine], name: &str) -> Option<String> {
    let raw = find_prop_raw(props, name)?;
    let unescaped = unescape_ics_text(raw);
    let trimmed = unescaped.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn unfold_and_parse_lines(raw_ics: &str) -> Vec<ContentLine> {
    let mut logical_lines: Vec<String> = Vec::new();
    for raw_line in raw_ics.lines() {
        let stripped = raw_line.trim_end_matches('\r');
        if let Some(cont) = stripped.strip_prefix(' ').or_else(|| stripped.strip_prefix('\t')) {
            if let Some(last) = logical_lines.last_mut() {
                last.push_str(cont);
            }
            continue;
        }
        if !stripped.trim().is_empty() {
            logical_lines.push(stripped.to_owned());
        }
    }

    logical_lines
        .into_iter()
        .filter_map(|line| parse_content_line(&line))
        .collect()
}

fn parse_content_line(line: &str) -> Option<ContentLine> {
    let colon_idx = find_unquoted_byte(line, b':')?;
    let head = &line[..colon_idx];
    let value = line[colon_idx + 1..].to_owned();

    let mut parts = split_unquoted_semicolons(head);
    let name = parts.first()?.trim().to_ascii_uppercase();
    if name.is_empty() {
        return None;
    }

    let mut params = Vec::new();
    for seg in parts.drain(1.min(parts.len())..) {
        if let Some((k, v)) = seg.split_once('=') {
            params.push((
                k.trim().to_ascii_uppercase(),
                v.trim().trim_matches('"').to_owned(),
            ));
        }
    }

    Some(ContentLine {
        name,
        params,
        value,
    })
}

fn find_unquoted_byte(s: &str, target: u8) -> Option<usize> {
    let mut in_quotes = false;
    for (idx, b) in s.bytes().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == target && !in_quotes {
            return Some(idx);
        }
    }
    None
}

fn split_unquoted_semicolons(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut in_quotes = false;
    let mut start = 0;
    for (idx, b) in s.bytes().enumerate() {
        if b == b'"' {
            in_quotes = !in_quotes;
        } else if b == b';' && !in_quotes {
            out.push(&s[start..idx]);
            start = idx + 1;
        }
    }
    out.push(&s[start..]);
    out
}

pub fn unescape_ics_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n' | 'N') => out.push('\n'),
                Some(',') => out.push(','),
                Some(';') => out.push(';'),
                Some('\\') => out.push('\\'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn resolve_iana_zone(tz_param: Option<&str>, fallback_tz: &str) -> (TimeZone, String) {
    if let Some(raw_tz) = tz_param.map(str::trim).filter(|s| !s.is_empty()) {
        let mapped = map_windows_tz_alias(raw_tz);
        if let Ok(z) = TimeZone::get(mapped) {
            return (z, mapped.to_owned());
        }
    }
    if let Ok(z) = TimeZone::get(fallback_tz) {
        (z, fallback_tz.to_owned())
    } else {
        (TimeZone::UTC, "UTC".into())
    }
}

/// Maps common Microsoft Exchange / Outlook Windows `TZID` names onto standard IANA zones.
fn map_windows_tz_alias(raw: &str) -> &str {
    match raw {
        "China Standard Time" => "Asia/Shanghai",
        "Tokyo Standard Time" => "Asia/Tokyo",
        "Pacific Standard Time" => "America/Los_Angeles",
        "Eastern Standard Time" => "America/New_York",
        "Central European Standard Time" | "W. Europe Standard Time" => "Europe/Berlin",
        "GMT Standard Time" => "Europe/London",
        "UTC" | "Etc/UTC" => "UTC",
        other => other,
    }
}

fn parse_ics_datetime(prop: &ContentLine, default_tz: &str) -> Option<(i64, bool, String)> {
    let raw = prop.value.trim();
    let is_date_only = prop
        .param("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("DATE"))
        || (raw.len() == 8 && raw.bytes().all(|b| b.is_ascii_digit()));

    let (zone, zone_name) = resolve_iana_zone(prop.param("TZID"), default_tz);

    if is_date_only && raw.len() >= 8 {
        let date = parse_compact_date(&raw[..8])?;
        let zdt = date.at(0, 0, 0, 0).to_zoned(zone).ok()?;
        return Some((zdt.timestamp().as_millisecond(), true, zone_name));
    }

    let (date_part, time_part) = raw.split_once('T')?;
    let date = parse_compact_date(date_part)?;
    let is_utc = time_part.ends_with('Z') || time_part.ends_with('z');
    let digits = time_part.trim_end_matches(['Z', 'z']);
    if digits.len() < 4 {
        return None;
    }
    let hour: i8 = digits[0..2].parse().ok()?;
    let min: i8 = digits[2..4].parse().ok()?;
    let sec: i8 = if digits.len() >= 6 {
        digits[4..6].parse().ok()?
    } else {
        0
    };
    let time = Time::new(hour, min, sec, 0).ok()?;

    if is_utc {
        let zdt = date.to_datetime(time).to_zoned(TimeZone::UTC).ok()?;
        Some((zdt.timestamp().as_millisecond(), false, "UTC".into()))
    } else {
        let zdt = date.to_datetime(time).to_zoned(zone).ok()?;
        Some((zdt.timestamp().as_millisecond(), false, zone_name))
    }
}

fn parse_compact_date(yyyymmdd: &str) -> Option<Date> {
    if yyyymmdd.len() != 8 {
        return None;
    }
    let y: i16 = yyyymmdd[0..4].parse().ok()?;
    let m: i8 = yyyymmdd[4..6].parse().ok()?;
    let d: i8 = yyyymmdd[6..8].parse().ok()?;
    Date::new(y, m, d).ok()
}

fn format_yyyymmdd_iso(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (trimmed.len() >= 8).then(|| parse_compact_date(&trimmed[..8]).map(|d| d.to_string()))?
}

/// Parses RFC 5545 `DURATION` values (`PT1H30M`, `P2D`, `P1W`, `PT45M`) into milliseconds.
pub fn parse_ics_duration_ms(raw: &str) -> Option<i64> {
    let mut s = raw.trim();
    let negative = if let Some(rest) = s.strip_prefix('-') {
        s = rest;
        true
    } else {
        s = s.strip_prefix('+').unwrap_or(s);
        false
    };
    s = s.strip_prefix('P')?;

    let mut total_ms: i64 = 0;
    let mut in_time = false;
    let mut acc_num: i64 = 0;
    let mut has_digits = false;

    for ch in s.chars() {
        if ch == 'T' {
            in_time = true;
            continue;
        }
        if ch.is_ascii_digit() {
            acc_num = acc_num.checked_mul(10)?.checked_add(i64::from(ch as u8 - b'0'))?;
            has_digits = true;
            continue;
        }
        if !has_digits {
            return None;
        }
        let unit_ms = match (in_time, ch) {
            (false, 'W') => 7 * 86_400_000_i64,
            (false, 'D') => 86_400_000,
            (true, 'H') => 3_600_000,
            (true, 'M') => 60_000,
            (true, 'S') => 1_000,
            _ => return None,
        };
        total_ms = total_ms.checked_add(acc_num.checked_mul(unit_ms)?)?;
        acc_num = 0;
        has_digits = false;
    }

    let _ = Timestamp::UNIX_EPOCH;
    Some(if negative { -total_ms } else { total_ms })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_folded_itip_vevent_and_vtodo_with_windows_and_iana_timezones() {
        let ics = concat!(
            "BEGIN:VCALENDAR\r\n",
            "VERSION:2.0\r\n",
            "METHOD:REQUEST\r\n",
            "X-WR-TIMEZONE:China Standard Time\r\n",
            "BEGIN:VEVENT\r\n",
            "UID:defense-2026@contest.org\r\n",
            "SEQUENCE:2\r\n",
            "SUMMARY:全国总决赛答辩\\, 第一组\r\n",
            "DESCRIPTION:请提前15分钟入会调试屏幕共享\\n携带学生证\r\n",
            "LOCATION:腾讯会议 888-999-000\r\n",
            "ORGANIZER;CN=\"组委会\":mailto:chair@contest.org\r\n",
            "ATTENDEE;CN=\"Team Lead\";PARTSTAT=NEEDS-ACTION:mailto:lead@aumnertic.top\r\n",
            "DTSTART;TZID=\"China Standard Time\":20261228T143000\r\n",
            "DURATION:PT1H30M\r\n",
            "END:VEVENT\r\n",
            "BEGIN:VTODO\r\n",
            "UID:todo-slides-2026@contest.org\r\n",
            "SUMMARY:上传最终答辩 PPT\r\n",
            "DUE;VALUE=DATE:20261227\r\n",
            "PRIORITY:1\r\n",
            "END:VTODO\r\n",
            "END:VCALENDAR\r\n"
        );

        let bundle = parse_ics_document(ics, "Asia/Shanghai");
        assert_eq!(bundle.events.len(), 1);
        let ev = &bundle.events[0];
        assert_eq!(ev.uid, "defense-2026@contest.org");
        assert_eq!(ev.sequence, 2);
        assert_eq!(ev.method, IcsMethod::Request);
        assert_eq!(ev.summary, "全国总决赛答辩, 第一组");
        assert_eq!(ev.timezone, "Asia/Shanghai");
        assert_eq!(ev.end_at_ms - ev.start_at_ms, 90 * 60 * 1_000);
        assert!(!ev.cancelled);

        assert_eq!(bundle.todos.len(), 1);
        let td = &bundle.todos[0];
        assert_eq!(td.due_date.as_deref(), Some("2026-12-27"));
        assert_eq!(td.priority, 3);
    }
}
