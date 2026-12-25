//! Pure-Rust Streaming RSS 2.0, Atom 1.0, RDF 1.0, and JSON Feed 1.1 Parser & Conditional-GET Poller.

use std::{collections::BTreeSet, net::IpAddr, time::Duration};

use reqwest::{Client, StatusCode, Url, header};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    connectors::{parse_timestamp, string},
    db::Db,
    error::{Error, Result},
    inbox::now_ms,
    types::{NewEvent, WriteReceipt},
    utf8_safe::{MAX_TITLE_BYTES, sanitize_multiline_body, sanitize_single_line},
};

pub(crate) const FEED_WATERMARK_SCHEMA_SQL: &str = "
CREATE TABLE IF NOT EXISTS connector_feed_watermarks (
    feed_id                 TEXT PRIMARY KEY,
    feed_url                TEXT NOT NULL DEFAULT '',
    etag                    TEXT,
    last_modified           TEXT,
    seen_fingerprints_json  TEXT NOT NULL DEFAULT '[]',
    last_polled_at_ms       INTEGER NOT NULL DEFAULT 0,
    total_ingested          INTEGER NOT NULL DEFAULT 0
);
";

const MAX_SEEN_FINGERPRINTS: usize = 256;
pub const MAX_FEED_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_FEED_TIMEOUT_SECS: u64 = 12;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FeedWatermark {
    pub feed_id: String,
    pub feed_url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    #[serde(default)]
    pub seen_fingerprints: Vec<String>,
    pub last_polled_at_ms: i64,
    pub total_ingested: i64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct FeedWatermarkUpdate {
    pub feed_url: Option<String>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    #[serde(default)]
    pub seen_fingerprints: Vec<String>,
    pub ingested_delta: Option<i64>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PollFeedRequest {
    pub feed_url: Option<String>,
    pub inline_payload: Option<String>,
    pub inline_etag: Option<String>,
    pub inline_last_modified: Option<String>,
    #[serde(default)]
    pub allow_loopback_http: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PollCycleReport {
    pub feed_id: String,
    pub feed_url: String,
    pub not_modified: bool,
    pub fetched_bytes: usize,
    pub parsed_entries: usize,
    pub unseen_entries: usize,
    pub ingested_new: usize,
    pub duplicates: usize,
    pub watermark: FeedWatermark,
    pub receipts: Vec<WriteReceipt>,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedFeed {
    pub format: &'static str,
    pub feed_id: String,
    pub feed_title: Option<String>,
    pub site_url: Option<String>,
    pub entries: Vec<ParsedFeedEntry>,
}

#[derive(Clone, Debug, Default)]
pub struct ParsedFeedEntry {
    pub guid: String,
    pub title: Option<String>,
    pub url: Option<String>,
    pub author: Option<String>,
    pub summary_text: String,
    pub published_at_ms: Option<i64>,
    pub categories: Vec<String>,
}

pub fn parse_feed_to_events(raw: &str, default_feed_id: Option<&str>) -> Result<Vec<NewEvent>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(Error::bad_request("Feed body cannot be empty"));
    }
    let parsed = if trimmed.starts_with('{') {
        let doc: Value = serde_json::from_str(trimmed).map_err(|_| Error::bad_request("Invalid JSON feed"))?;
        match string(&doc["xml"]).or_else(|| string(&doc["feed_xml"])) {
            Some(xml) => parse_xml_feed(xml, string(&doc["feed_id"]).or(default_feed_id))?,
            None => parse_json_feed(&doc, default_feed_id)?,
        }
    } else {
        parse_xml_feed(trimmed, default_feed_id)?
    };
    let conv_id = format!("feed:{}", parsed.feed_id);
    let conv_title = parsed.feed_title.clone().unwrap_or_else(|| parsed.feed_id.clone());

    Ok(parsed.entries.into_iter().map(|e| {
        let mut meta = Map::new();
        meta.insert("feed_format".into(), json!(parsed.format));
        meta.insert("feed_id".into(), json!(parsed.feed_id));
        if let Some(s) = &parsed.site_url { meta.insert("site_url".into(), json!(s)); }
        if let Some(u) = &e.url { meta.insert("entry_url".into(), json!(u)); }
        if !e.categories.is_empty() { meta.insert("categories".into(), json!(e.categories)); }
        let headline = e.title.clone().unwrap_or_else(|| conv_title.clone());
        let body = match (&e.url, e.summary_text.trim().is_empty()) {
            (Some(u), true) => format!("{headline}\n{u}"),
            (Some(u), false) => format!("{}\n\nLink: {u}", e.summary_text.trim()),
            (None, true) => headline,
            (None, false) => e.summary_text,
        };
        NewEvent {
            external_id: Some(format!("rss:{}:{}", parsed.feed_id, e.guid)),
            conversation_id: Some(conv_id.clone()),
            chat_type: "channel".into(),
            conversation_title: Some(conv_title.clone()),
            sender_id: e.author.clone(),
            sender_name: e.author.or_else(|| parsed.feed_title.clone()),
            title: e.title,
            body,
            occurred_at_ms: e.published_at_ms,
            meta,
        }
    }).collect())
}

fn parse_json_feed(doc: &Value, default_feed_id: Option<&str>) -> Result<ParsedFeed> {
    let items = doc["items"].as_array().ok_or_else(|| Error::invalid("JSON Feed requires items array"))?;
    let feed_title = string(&doc["title"]).map(|t| sanitize_single_line(t, MAX_TITLE_BYTES));
    let site_url = string(&doc["home_page_url"]).or_else(|| string(&doc["feed_url"])).map(str::to_owned);
    let feed_id = default_feed_id.map(str::to_owned)
        .or_else(|| string(&doc["feed_url"]).map(str::to_owned))
        .or_else(|| site_url.clone()).or_else(|| feed_title.clone()).unwrap_or_else(|| "json-feed".into());

    let entries = items.iter().map(|item| {
        let title = string(&item["title"]).map(|t| sanitize_single_line(t, MAX_TITLE_BYTES));
        let url = string(&item["url"]).or_else(|| string(&item["external_url"])).map(str::to_owned);
        let text = if let Some(p) = string(&item["content_text"]) {
            sanitize_multiline_body(p, 64 * 1024)
        } else if let Some(h) = string(&item["content_html"]).or_else(|| string(&item["summary"])) {
            strip_html_to_text(h)
        } else {
            String::new()
        };
        let guid = string(&item["id"]).map(str::to_owned).or_else(|| url.clone())
            .unwrap_or_else(|| fingerprint_item(title.as_deref(), &text));
        let author = string(&item["authors"][0]["name"]).or_else(|| string(&item["author"]["name"]))
            .map(|a| sanitize_single_line(a, MAX_TITLE_BYTES));
        let published_at_ms = string(&item["date_published"]).or_else(|| string(&item["date_modified"])).and_then(parse_feed_date);
        let categories = item["tags"].as_array().into_iter().flatten().filter_map(Value::as_str).map(str::to_owned).collect();
        ParsedFeedEntry { guid, title, url, author, summary_text: text, published_at_ms, categories }
    }).collect();
    Ok(ParsedFeed { format: "json_feed", feed_id, feed_title, site_url, entries })
}

pub fn parse_xml_feed(xml: &str, default_feed_id: Option<&str>) -> Result<ParsedFeed> {
    let head = xml[..xml.len().min(2048)].to_ascii_lowercase();
    if head.contains("<feed") && !head.contains("<rss") {
        parse_xml_entries(xml, default_feed_id, true)
    } else if head.contains("<rss") || head.contains("<rdf") || head.contains("<channel") {
        parse_xml_entries(xml, default_feed_id, false)
    } else {
        Err(Error::invalid("Unrecognized XML feed root"))
    }
}

fn clean_tag(xml: &str, tags: &[&str], limit: usize) -> Option<String> {
    extract_first_tag_text(xml, tags).map(|t| sanitize_single_line(&decode_xml_entities(&t), limit)).filter(|t| !t.is_empty())
}

fn parse_xml_entries(xml: &str, default_feed_id: Option<&str>, is_atom: bool) -> Result<ParsedFeed> {
    let item_tag = if is_atom { "entry" } else { "item" };
    let head = xml.find(&format!("<{item_tag}")).map_or(xml, |i| &xml[..i]);
    let feed_title = clean_tag(head, &["title"], MAX_TITLE_BYTES);
    let site_url = if is_atom {
        extract_atom_link_href(head)
    } else {
        extract_first_tag_text(head, &["link"]).map(|u| decode_xml_entities(u.trim())).filter(|u| !u.is_empty())
    };
    let atom_id = is_atom.then(|| extract_first_tag_text(head, &["id"]).map(|i| decode_xml_entities(i.trim())).filter(|i| !i.is_empty())).flatten();
    let feed_id = default_feed_id.map(str::to_owned).or(atom_id).or_else(|| site_url.clone()).or_else(|| feed_title.clone())
        .unwrap_or_else(|| if is_atom { "atom-feed".into() } else { "rss-feed".into() });

    let entries = extract_all_tag_blocks(xml, item_tag).into_iter().map(|b| {
        let title = clean_tag(b, &["title"], MAX_TITLE_BYTES);
        let url = if is_atom {
            extract_atom_link_href(b)
        } else {
            extract_first_tag_text(b, &["link"]).map(|u| decode_xml_entities(u.trim())).filter(|u| !u.is_empty())
        };
        let raw_desc = extract_first_tag_text(b, &["content:encoded", "content", "description", "summary"]).unwrap_or_default();
        let summary_text = strip_html_to_text(&raw_desc);
        let guid = extract_first_tag_text(b, &["guid", "id"]).map(|g| decode_xml_entities(g.trim())).filter(|g| !g.is_empty())
            .or_else(|| url.clone()).unwrap_or_else(|| fingerprint_item(title.as_deref(), &summary_text));
        let author = if is_atom {
            extract_all_tag_blocks(b, "author").into_iter().next().and_then(|ab| clean_tag(ab, &["name", "email"], MAX_TITLE_BYTES))
        } else {
            clean_tag(b, &["dc:creator", "author", "creator"], MAX_TITLE_BYTES)
        };
        let published_at_ms = extract_first_tag_text(b, &["pubDate", "pubdate", "dc:date", "published", "updated"])
            .and_then(|d| parse_feed_date(&decode_xml_entities(&d)));
        let categories = if is_atom {
            extract_atom_categories(b)
        } else {
            extract_all_tag_blocks(b, "category").into_iter()
                .map(|c| sanitize_single_line(&decode_xml_entities(&strip_cdata(c)), 128)).filter(|c| !c.is_empty()).collect()
        };
        ParsedFeedEntry { guid, title, url, author, summary_text, published_at_ms, categories }
    }).collect();

    Ok(ParsedFeed { format: if is_atom { "atom" } else { "rss" }, feed_id, feed_title, site_url, entries })
}

fn extract_all_tag_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let (open_pat, close_pat) = (format!("<{tag}"), format!("</{tag}>"));
    let (mut blocks, mut cursor) = (Vec::new(), 0);
    while let Some(rel) = find_ci(&xml[cursor..], &open_pat) {
        let after = cursor + rel + open_pat.len();
        if !matches!(xml.as_bytes().get(after), Some(b'>' | b' ' | b'\t' | b'\r' | b'\n' | b'/')) {
            cursor = after;
            continue;
        }
        let Some(rel_gt) = xml[after..].find('>') else { break };
        let gt = after + rel_gt;
        if xml[after..gt].trim_end().ends_with('/') {
            cursor = gt + 1;
            continue;
        }
        let inner = gt + 1;
        let Some(rel_close) = find_ci(&xml[inner..], &close_pat) else { break };
        blocks.push(&xml[inner..inner + rel_close]);
        cursor = inner + rel_close + close_pat.len();
    }
    blocks
}

fn extract_first_tag_text(xml: &str, candidates: &[&str]) -> Option<String> {
    candidates.iter().find_map(|tag| extract_all_tag_blocks(xml, tag).into_iter().next().map(strip_cdata))
}

fn extract_atom_link_href(xml: &str) -> Option<String> {
    let (mut fallback, mut cursor) = (None, 0);
    while let Some(rel) = find_ci(&xml[cursor..], "<link") {
        let start = cursor + rel;
        let Some(rel_gt) = xml[start..].find('>') else { break };
        let slice = &xml[start..start + rel_gt + 1];
        if let Some(href) = extract_xml_attr(slice, "href") {
            if extract_xml_attr(slice, "rel").unwrap_or_else(|| "alternate".into()).eq_ignore_ascii_case("alternate") {
                return Some(decode_xml_entities(&href));
            }
            fallback.get_or_insert_with(|| decode_xml_entities(&href));
        }
        cursor = start + rel_gt + 1;
    }
    fallback
}

fn extract_atom_categories(xml: &str) -> Vec<String> {
    let (mut cats, mut cursor) = (Vec::new(), 0);
    while let Some(rel) = find_ci(&xml[cursor..], "<category") {
        let start = cursor + rel;
        let Some(rel_gt) = xml[start..].find('>') else { break };
        let slice = &xml[start..start + rel_gt + 1];
        if let Some(term) = extract_xml_attr(slice, "label").or_else(|| extract_xml_attr(slice, "term")) {
            let clean = sanitize_single_line(&decode_xml_entities(&term), 128);
            if !clean.is_empty() && !cats.contains(&clean) {
                cats.push(clean);
            }
        }
        cursor = start + rel_gt + 1;
    }
    cats
}

fn extract_xml_attr(tag: &str, attr: &str) -> Option<String> {
    let pat = format!("{attr}=");
    let rest = tag[find_ci(tag, &pat)? + pat.len()..].trim_start();
    let q = rest.chars().next().filter(|&q| q == '"' || q == '\'')?;
    let after = &rest[q.len_utf8()..];
    Some(after[..after.find(q)?].to_owned())
}

fn find_ci(haystack: &str, needle: &str) -> Option<usize> {
    (!needle.is_empty() && haystack.len() >= needle.len()).then(|| {
        haystack.as_bytes().windows(needle.len()).position(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
    })?
}

fn strip_cdata(raw: &str) -> String {
    let (mut out, mut rest) = (String::with_capacity(raw.len()), raw.trim());
    while let Some(start) = rest.find("<![CDATA[") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 9..];
        let Some(end) = after.find("]]>") else { out.push_str(after); return out; };
        out.push_str(&after[..end]);
        rest = &after[end + 3..];
    }
    out.push_str(rest);
    out
}

pub fn strip_html_to_text(input: &str) -> String {
    let outer = if input.contains("&lt;") && !input.contains('<') { decode_xml_entities(input) } else { strip_cdata(input) };
    let (mut out, mut cursor, bytes) = (String::with_capacity(outer.len().min(64 * 1024)), 0, outer.as_bytes());
    while cursor < bytes.len() {
        if bytes[cursor] == b'<' {
            let tail = &outer[cursor..];
            if let Some(skip) = skip_html_block(tail, "script").or_else(|| skip_html_block(tail, "style")) {
                cursor += skip;
                continue;
            }
            if let Some(gt) = tail.find('>') {
                let name = tail[1..gt].trim().trim_start_matches('/').split_whitespace().next().unwrap_or("");
                if matches!(name.to_ascii_lowercase().as_str(), "br" | "p" | "div" | "li" | "tr" | "h1" | "h2" | "h3" | "h4" | "blockquote")
                    && !out.ends_with('\n')
                {
                    out.push('\n');
                }
                cursor += gt + 1;
                continue;
            }
        }
        let next_lt = outer[cursor..].find('<').map_or(outer.len(), |r| cursor + r);
        out.push_str(&decode_xml_entities(&outer[cursor..next_lt]));
        cursor = next_lt;
    }
    let (mut lines, mut blanks) = (Vec::new(), 0);
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            blanks += 1;
            if blanks <= 1 && !lines.is_empty() { lines.push(String::new()); }
        } else {
            blanks = 0;
            lines.push(t.to_owned());
        }
    }
    sanitize_multiline_body(lines.join("\n").trim(), 64 * 1024)
}

fn skip_html_block(tail: &str, tag: &str) -> Option<usize> {
    let open = format!("<{tag}");
    tail.get(..open.len()).filter(|p| p.eq_ignore_ascii_case(&open))?;
    let close = format!("</{tag}>");
    find_ci(tail, &close).map(|pos| pos + close.len())
}

pub fn decode_xml_entities(input: &str) -> String {
    if !input.contains('&') { return input.to_owned(); }
    let (mut out, mut rest) = (String::with_capacity(input.len()), input);
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';').filter(|&s| s <= 12)
            && let Some(decoded) = resolve_entity(&after[..semi])
        {
            out.push_str(&decoded);
            rest = &after[semi + 1..];
            continue;
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn resolve_entity(entity: &str) -> Option<String> {
    if let Some(h) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
        return char::from_u32(u32::from_str_radix(h, 16).ok()?).map(|c| c.to_string());
    }
    if let Some(d) = entity.strip_prefix('#') {
        return char::from_u32(d.parse::<u32>().ok()?).map(|c| c.to_string());
    }
    Some(match entity {
        "amp" => "&", "lt" => "<", "gt" => ">", "quot" | "rdquo" | "ldquo" => "\"",
        "apos" | "rsquo" | "lsquo" => "'", "nbsp" => " ", "mdash" => "—", "ndash" => "–", "hellip" => "…",
        _ => return None,
    }.to_owned())
}

fn parse_feed_date(raw: &str) -> Option<i64> {
    let clean = raw.trim();
    (!clean.is_empty()).then(|| {
        parse_timestamp(clean).or_else(|| jiff::fmt::rfc2822::parse(clean).ok().map(|dt| dt.timestamp().as_millisecond()))
    })?
}

fn fingerprint_item(title: Option<&str>, text: &str) -> String {
    let mut sha = Sha256::new();
    if let Some(t) = title { sha.update(t.as_bytes()); }
    sha.update([0u8]);
    sha.update(text.as_bytes());
    format!("sha256:{}", &hex::encode(sha.finalize())[..24])
}

pub fn validate_feed_url(raw_url: &str, allow_loopback_http: bool) -> Result<Url> {
    let parsed = Url::parse(raw_url.trim()).map_err(|_| Error::bad_request("Invalid feed_url"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() || parsed.fragment().is_some() {
        return Err(Error::bad_request("feed_url must not contain credentials or fragments"));
    }
    let clean = parsed.host_str().ok_or_else(|| Error::bad_request("feed_url missing host"))?.trim_matches(['[', ']']);
    let ip = clean.parse::<IpAddr>().ok();
    if let Some(addr) = ip {
        if is_ssrf_blocked_ip(addr, allow_loopback_http) { return Err(Error::forbidden()); }
    } else if (clean.eq_ignore_ascii_case("localhost") && !allow_loopback_http)
        || clean.ends_with(".internal") || clean.ends_with(".local")
    {
        return Err(Error::forbidden());
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http && (clean.eq_ignore_ascii_case("localhost") || ip.is_some_and(|a| a.is_loopback())) => Ok(parsed),
        _ => Err(Error::bad_request("feed_url must use https://")),
    }
}

fn is_ssrf_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
    match ip {
        IpAddr::V4(v4) if v4.is_loopback() => !allow_loopback,
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_broadcast() || v4.is_unspecified()
            || v4.is_multicast() || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64),
        IpAddr::V6(v6) if v6.is_loopback() => !allow_loopback,
        IpAddr::V6(v6) => {
            let s0 = v6.segments()[0];
            v6.is_unspecified() || v6.is_multicast() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
        }
    }
}

pub async fn poll_feed_once(db: &Db, feed_id: String, req: PollFeedRequest) -> Result<PollCycleReport> {
    if feed_id.trim().is_empty() || feed_id.len() > 256 {
        return Err(Error::bad_request("feed_id must be 1..=256 characters"));
    }
    let prior = db.get_feed_watermark(feed_id.clone()).await?;
    let feed_url = req.feed_url
        .or_else(|| prior.as_ref().map(|w| w.feed_url.clone()).filter(|u| !u.is_empty()))
        .unwrap_or_else(|| format!("inline://{feed_id}"));

    let (not_modified, raw_body, etag, last_mod) = if let Some(inline) = req.inline_payload {
        let hit = matches!((&req.inline_etag, prior.as_ref().and_then(|w| w.etag.as_ref())), (Some(a), Some(b)) if a == b);
        (hit, if hit { String::new() } else { inline }, req.inline_etag, req.inline_last_modified)
    } else {
        let url = validate_feed_url(&feed_url, req.allow_loopback_http)?;
        fetch_remote_feed(&url, prior.as_ref().and_then(|w| w.etag.as_deref()), prior.as_ref().and_then(|w| w.last_modified.as_deref())).await?
    };

    if not_modified {
        let watermark = db.upsert_feed_watermark(feed_id.clone(), FeedWatermarkUpdate {
            feed_url: Some(feed_url.clone()), etag, last_modified: last_mod, seen_fingerprints: Vec::new(), ingested_delta: Some(0),
        }).await?;
        return Ok(PollCycleReport {
            feed_id, feed_url, not_modified: true, fetched_bytes: 0, parsed_entries: 0,
            unseen_entries: 0, ingested_new: 0, duplicates: 0, watermark, receipts: Vec::new(),
        });
    }

    let fetched_bytes = raw_body.len();
    let parsed = parse_feed_to_events(&raw_body, Some(&feed_id))?;
    let parsed_entries = parsed.len();
    let seen: BTreeSet<&str> = prior.as_ref().map(|w| w.seen_fingerprints.iter().map(String::as_str).collect()).unwrap_or_default();
    let (mut fresh_fps, mut batch) = (Vec::new(), Vec::new());
    for ev in parsed {
        let key = ev.external_id.clone().unwrap_or_default();
        if !key.is_empty() {
            fresh_fps.push(key.clone());
            if seen.contains(key.as_str()) { continue; }
        }
        let raw_item = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".into());
        batch.push((ev, raw_item));
    }
    let unseen_entries = batch.len();
    let receipts = if batch.is_empty() { Vec::new() } else { db.ingest_batch("rss".into(), batch).await? };
    let duplicates = receipts.iter().filter(|r| r.duplicate).count();
    let ingested_new = receipts.len().saturating_sub(duplicates);
    let watermark = db.upsert_feed_watermark(feed_id.clone(), FeedWatermarkUpdate {
        feed_url: Some(feed_url.clone()), etag, last_modified: last_mod,
        seen_fingerprints: fresh_fps, ingested_delta: Some(ingested_new as i64),
    }).await?;

    Ok(PollCycleReport {
        feed_id, feed_url, not_modified: false, fetched_bytes, parsed_entries,
        unseen_entries, ingested_new, duplicates, watermark, receipts,
    })
}

async fn fetch_remote_feed(url: &Url, etag: Option<&str>, since: Option<&str>) -> Result<(bool, String, Option<String>, Option<String>)> {
    let client = Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(DEFAULT_FEED_TIMEOUT_SECS)).build().map_err(Error::internal)?;
    let mut req = client.get(url.clone()).header(header::USER_AGENT, concat!("aumn-hub/", env!("CARGO_PKG_VERSION")));
    if let Some(v) = etag.filter(|s| !s.is_empty()) { req = req.header(header::IF_NONE_MATCH, v); }
    if let Some(v) = since.filter(|s| !s.is_empty()) { req = req.header(header::IF_MODIFIED_SINCE, v); }
    let mut resp = req.send().await.map_err(|e| Error::new(StatusCode::BAD_GATEWAY, "feed_fetch_failed", e.to_string()))?;
    let status = resp.status();
    let new_etag = resp.headers().get(header::ETAG).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let new_mod = resp.headers().get(header::LAST_MODIFIED).and_then(|v| v.to_str().ok()).map(str::to_owned);
    if status == StatusCode::NOT_MODIFIED { return Ok((true, String::new(), new_etag, new_mod)); }
    if !status.is_success() { return Err(Error::new(StatusCode::BAD_GATEWAY, "feed_upstream_error", format!("HTTP {status}"))); }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| Error::new(StatusCode::BAD_GATEWAY, "feed_read_failed", e.to_string()))? {
        if buf.len().saturating_add(chunk.len()) > MAX_FEED_RESPONSE_BYTES {
            return Err(Error::new(StatusCode::PAYLOAD_TOO_LARGE, "feed_too_large", "Feed exceeds 2 MiB"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok((false, String::from_utf8(buf).map_err(|_| Error::invalid("Feed body must be UTF-8"))?, new_etag, new_mod))
}

fn watermark_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<FeedWatermark> {
    let raw: String = row.get(4)?;
    Ok(FeedWatermark {
        feed_id: row.get(0)?, feed_url: row.get(1)?, etag: row.get(2)?, last_modified: row.get(3)?,
        seen_fingerprints: serde_json::from_str(&raw).unwrap_or_default(),
        last_polled_at_ms: row.get(5)?, total_ingested: row.get(6)?,
    })
}

impl Db {
    pub async fn list_feed_watermarks(&self) -> Result<Vec<FeedWatermark>> {
        self.run_read(|conn, _| {
            let mut stmt = conn.prepare_cached(
                "SELECT feed_id, feed_url, etag, last_modified, seen_fingerprints_json, last_polled_at_ms, total_ingested
                 FROM connector_feed_watermarks ORDER BY feed_id ASC",
            )?;
            Ok(stmt.query_map([], watermark_row)?.collect::<rusqlite::Result<Vec<_>>>()?)
        }).await
    }

    pub async fn get_feed_watermark(&self, feed_id: String) -> Result<Option<FeedWatermark>> {
        self.run_read(move |conn, _| {
            Ok(conn.prepare_cached(
                "SELECT feed_id, feed_url, etag, last_modified, seen_fingerprints_json, last_polled_at_ms, total_ingested
                 FROM connector_feed_watermarks WHERE feed_id = ?1",
            )?.query_row(params![feed_id], watermark_row).optional()?)
        }).await
    }

    pub async fn upsert_feed_watermark(&self, feed_id: String, update: FeedWatermarkUpdate) -> Result<FeedWatermark> {
        if feed_id.trim().is_empty() || feed_id.len() > 512 { return Err(Error::bad_request("Invalid feed_id")); }
        self.run_write(move |conn, _| {
            let existing: Option<(String, Option<String>, Option<String>, String, i64)> = conn.query_row(
                "SELECT feed_url, etag, last_modified, seen_fingerprints_json, total_ingested
                 FROM connector_feed_watermarks WHERE feed_id = ?1",
                params![feed_id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            ).optional()?;
            let (prev_url, prev_etag, prev_mod, prev_seen_raw, prev_total) = existing.unwrap_or_default();
            let mut merged: Vec<String> = serde_json::from_str(&prev_seen_raw).unwrap_or_default();
            for fp in update.seen_fingerprints {
                if !fp.is_empty() && !merged.contains(&fp) { merged.push(fp); }
            }
            if merged.len() > MAX_SEEN_FINGERPRINTS { merged.drain(0..(merged.len() - MAX_SEEN_FINGERPRINTS)); }
            let (feed_url, etag, last_modified) = (update.feed_url.unwrap_or(prev_url), update.etag.or(prev_etag), update.last_modified.or(prev_mod));
            let (total_ingested, polled_at) = (prev_total.saturating_add(update.ingested_delta.unwrap_or(0)), now_ms());
            let seen_json = serde_json::to_string(&merged).map_err(Error::internal)?;
            conn.execute(
                "INSERT INTO connector_feed_watermarks (feed_id, feed_url, etag, last_modified, seen_fingerprints_json, last_polled_at_ms, total_ingested)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(feed_id) DO UPDATE SET
                    feed_url = excluded.feed_url, etag = excluded.etag, last_modified = excluded.last_modified,
                    seen_fingerprints_json = excluded.seen_fingerprints_json,
                    last_polled_at_ms = excluded.last_polled_at_ms, total_ingested = excluded.total_ingested",
                params![feed_id, feed_url, etag, last_modified, seen_json, polled_at, total_ingested],
            )?;
            Ok(FeedWatermark { feed_id, feed_url, etag, last_modified, seen_fingerprints: merged, last_polled_at_ms: polled_at, total_ingested })
        }).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rss2_and_atom_feeds_and_blocks_ssrf_targets() {
        let rss = r#"<?xml version="1.0" encoding="UTF-8"?>
        <rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/"><channel>
          <title>Rust Security &amp; Releases</title><link>https://blog.rust-lang.org</link>
          <item>
            <title><![CDATA[Rust 1.90.0 Security Advisory — CVE-2026-0001]]></title>
            <link>https://blog.rust-lang.org/2026/12/25/advisory.html</link><guid>rust-1.90-cve</guid>
            <dc:creator>Rust Security Team</dc:creator>
            <pubDate>Fri, 25 Dec 2026 08:00:00 +0000</pubDate>
            <description><![CDATA[<p>Please upgrade <b>immediately</b>.<br/>Details &amp; mitigation inside.</p><script>evil()</script>]]></description>
          </item>
        </channel></rss>"#;
        let events = parse_feed_to_events(rss, Some("rust-sec")).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].external_id.as_deref(), Some("rss:rust-sec:rust-1.90-cve"));
        assert!(events[0].body.contains("Please upgrade immediately."));
        assert!(!events[0].body.contains("evil()"));
        assert!(validate_feed_url("https://blog.rust-lang.org/feed.xml", false).is_ok());
        assert!(validate_feed_url("https://169.254.169.254/latest/meta-data", true).is_err());
    }

    #[tokio::test]
    async fn conditional_etag_poll_ingests_once_and_short_circuits_304() {
        let dir = tempfile::tempdir().unwrap();
        let db = Db::open(&dir.path().join("hub.db")).unwrap();
        let xml = r#"<rss version="2.0"><channel><title>Eng</title><item><guid>p1</guid><title>One</title><description>A</description></item></channel></rss>"#;
        let first = poll_feed_once(&db, "eng".into(), PollFeedRequest {
            inline_payload: Some(xml.into()), inline_etag: Some("e1".into()), ..Default::default()
        }).await.unwrap();
        assert_eq!(first.ingested_new, 1);
        let second = poll_feed_once(&db, "eng".into(), PollFeedRequest {
            inline_payload: Some(xml.into()), inline_etag: Some("e1".into()), ..Default::default()
        }).await.unwrap();
        assert!(second.not_modified);
        assert_eq!(second.ingested_new, 0);
    }
}
