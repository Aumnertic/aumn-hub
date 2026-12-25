//! GitHub Webhooks connector (`X-Hub-Signature-256` constant-time HMAC-SHA256 + comprehensive
//! normalization for Issues, Pull Requests, Reviews, Comments, Push commits, Releases, Workflow
//! CI runs, Check Runs, Discussions, and Security Advisories).

use axum::http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::{
    auth::{Auth, hash, header, verify_hmac_sha256_hex},
    connectors::{id, parse_object, parse_timestamp, string, timestamp},
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    types::NewEvent,
    utf8_safe::{MAX_TITLE_BYTES, sanitize_multiline_body, sanitize_single_line},
};

use super::ExtendedInbound;

pub const SUPPORTED_GITHUB_EVENTS: &[&str] = &[
    "ping", "issues", "issue_comment", "pull_request", "pull_request_review",
    "pull_request_review_comment", "push", "release", "workflow_run", "check_run",
    "discussion", "discussion_comment", "dependabot_alert", "secret_scanning_alert",
    "code_scanning_alert",
];

fn insert_str(meta: &mut Map<String, Value>, key: &str, val: Option<&str>) {
    if let Some(v) = val.filter(|s| !s.is_empty()) {
        meta.insert(key.into(), Value::String(v.to_owned()));
    }
}

pub fn normalize(auth: &Auth, headers: &HeaderMap, raw: &str) -> Result<ExtendedInbound> {
    if let Some(secret) = auth.native_ext.github_secret.as_deref() {
        let sig = header(headers, "x-hub-signature-256").ok_or_else(Error::unauthorized)?;
        if !verify_hmac_sha256_hex(secret.as_bytes(), &[raw.as_bytes()], sig, Some("sha256=")) {
            return Err(Error::unauthorized());
        }
    }

    let payload = parse_object(raw)?;
    let event_type = header(headers, "x-github-event")
        .or_else(|| string(&payload["github_event"]))
        .unwrap_or("generic")
        .trim()
        .to_ascii_lowercase();

    if event_type == "ping" {
        return Ok(ExtendedInbound::Pong(
            string(&payload["zen"]).unwrap_or("github_webhook_ready").to_owned(),
        ));
    }

    let delivery_id = header(headers, "x-github-delivery")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(|d| format!("gh:delivery:{d}"))
        .or_else(|| extract_header_delivery_key(headers));

    let repo = string(&payload["repository"]["full_name"])
        .or_else(|| string(&payload["organization"]["login"]))
        .unwrap_or("github/unknown")
        .to_owned();

    let action = string(&payload["action"]).unwrap_or("");
    if should_ignore_noisy_action(&event_type, action, &payload) {
        return Ok(ExtendedInbound::Ignore);
    }

    let sender_login = string(&payload["sender"]["login"]).map(str::to_owned);
    let sender_id = id(&payload["sender"]["id"]).or_else(|| sender_login.clone());

    let built = match event_type.as_str() {
        "issues" => normalize_issue(&payload, &repo, action),
        "issue_comment" => normalize_issue_comment(&payload, &repo, action),
        "pull_request" => normalize_pull_request(&payload, &repo, action),
        "pull_request_review" => normalize_pr_review(&payload, &repo, action),
        "pull_request_review_comment" => normalize_pr_review_comment(&payload, &repo, action),
        "push" => normalize_push(&payload, &repo),
        "release" => normalize_release(&payload, &repo, action),
        "workflow_run" => normalize_workflow_run(&payload, &repo, action),
        "check_run" => normalize_check_run(&payload, &repo, action),
        "discussion" | "discussion_comment" => {
            normalize_discussion(&payload, &repo, &event_type, action)
        }
        "dependabot_alert" | "secret_scanning_alert" | "code_scanning_alert" => {
            normalize_security_alert(&payload, &repo, &event_type, action)
        }
        _ => normalize_fallback(&payload, &repo, &event_type, action, raw),
    }?;

    let Some(mut ev) = built else {
        return Ok(ExtendedInbound::Ignore);
    };

    if ev.external_id.is_none() {
        ev.external_id = Some(
            delivery_id.unwrap_or_else(|| format!("gh:sha256:{}", hex::encode(hash(raw.as_bytes())))),
        );
    } else {
        insert_str(&mut ev.meta, "github_delivery", delivery_id.as_deref());
    }
    if ev.sender_id.is_none() {
        ev.sender_id = sender_id;
    }
    if ev.sender_name.is_none() {
        ev.sender_name = sender_login;
    }
    ev.meta.insert("github_event".into(), Value::String(event_type));
    ev.meta.insert("repository".into(), Value::String(repo));
    insert_str(&mut ev.meta, "action", Some(action));

    let mentions = extract_github_mentions(&ev.body);
    if !mentions.is_empty() {
        ev.meta.insert("mentions".into(), Value::from(mentions));
    }
    Ok(ExtendedInbound::Single(Box::new(ev)))
}

fn should_ignore_noisy_action(event_type: &str, action: &str, payload: &Value) -> bool {
    match event_type {
        "issues" | "pull_request" => matches!(
            action,
            "labeled" | "unlabeled" | "milestoned" | "demilestoned" | "auto_merge_enabled"
        ),
        "issue_comment" | "pull_request_review_comment" | "discussion_comment" => {
            action == "deleted"
        }
        "workflow_run" => {
            action == "in_progress"
                || (action == "completed"
                    && matches!(
                        payload["workflow_run"]["conclusion"].as_str(),
                        Some("skipped" | "neutral")
                    ))
        }
        "check_run" => {
            action != "completed"
                || matches!(
                    payload["check_run"]["conclusion"].as_str(),
                    Some("success" | "skipped" | "neutral")
                )
        }
        "push" => payload["deleted"].as_bool() == Some(true),
        _ => false,
    }
}

fn normalize_issue(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let issue = &payload["issue"];
    let num = issue["number"]
        .as_i64()
        .ok_or_else(|| Error::invalid("GitHub issues payload missing issue.number"))?;
    let title = sanitize_single_line(string(&issue["title"]).unwrap_or("Untitled Issue"), MAX_TITLE_BYTES);
    let body = sanitize_multiline_body(string(&issue["body"]).unwrap_or(""), 64 * 1024);
    let labels = collect_list(&issue["labels"], "name");
    let assignees = collect_list(&issue["assignees"], "login");

    let mut meta = Map::new();
    meta.insert("issue_number".into(), json!(num));
    insert_str(&mut meta, "html_url", string(&issue["html_url"]));
    insert_str(&mut meta, "state", string(&issue["state"]));
    if !labels.is_empty() {
        meta.insert("labels".into(), json!(labels));
    }
    if !assignees.is_empty() {
        meta.insert("assignees".into(), json!(assignees));
    }

    Ok(Some(NewEvent {
        external_id: id(&issue["id"]).map(|iid| format!("gh:issue:{iid}:{action}")),
        conversation_id: Some(format!("{repo}#{num}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{repo}#{num} {title}")),
        title: Some(format!("[{repo}#{num}] ({action}) {title}")),
        body: if body.is_empty() { format!("[{repo}#{num}] Issue {action}: {title}") } else { body },
        occurred_at_ms: timestamp(&issue["updated_at"]).or_else(|| timestamp(&issue["created_at"])),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_issue_comment(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let issue = &payload["issue"];
    let comment = &payload["comment"];
    let num = issue["number"]
        .as_i64()
        .ok_or_else(|| Error::invalid("GitHub issue_comment missing issue.number"))?;
    let cid = id(&comment["id"]).ok_or_else(|| Error::invalid("GitHub issue_comment missing id"))?;
    let title = sanitize_single_line(string(&issue["title"]).unwrap_or("Issue Thread"), MAX_TITLE_BYTES);

    let mut meta = Map::new();
    meta.insert("issue_number".into(), json!(num));
    meta.insert("comment_id".into(), json!(cid));
    meta.insert("is_pull_request".into(), json!(issue.get("pull_request").is_some_and(|v| !v.is_null())));
    insert_str(&mut meta, "html_url", string(&comment["html_url"]));

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:issue_comment:{cid}:{action}")),
        conversation_id: Some(format!("{repo}#{num}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{repo}#{num} {title}")),
        title: Some(format!("Re: [{repo}#{num}] {title}")),
        body: sanitize_multiline_body(string(&comment["body"]).unwrap_or(""), 64 * 1024),
        occurred_at_ms: timestamp(&comment["updated_at"]).or_else(|| timestamp(&comment["created_at"])),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_pull_request(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let pr = &payload["pull_request"];
    let num = pr["number"]
        .as_i64()
        .or_else(|| payload["number"].as_i64())
        .ok_or_else(|| Error::invalid("GitHub pull_request missing number"))?;
    let title = sanitize_single_line(string(&pr["title"]).unwrap_or("Untitled PR"), MAX_TITLE_BYTES);
    let merged = pr["merged"].as_bool().unwrap_or(false);
    let draft = pr["draft"].as_bool().unwrap_or(false);
    let eff = if action == "closed" && merged { "merged" } else { action };
    let head_ref = string(&pr["head"]["ref"]).unwrap_or("head");
    let base_ref = string(&pr["base"]["ref"]).unwrap_or("base");
    let clean = sanitize_multiline_body(string(&pr["body"]).unwrap_or(""), 64 * 1024);
    let body = if clean.is_empty() {
        format!("PR #{num} ({head_ref} -> {base_ref}) {eff}: {title}")
    } else {
        clean
    };

    let mut meta = Map::new();
    meta.insert("pr_number".into(), json!(num));
    meta.insert("merged".into(), json!(merged));
    meta.insert("draft".into(), json!(draft));
    meta.insert("head_ref".into(), json!(head_ref));
    meta.insert("base_ref".into(), json!(base_ref));
    insert_str(&mut meta, "html_url", string(&pr["html_url"]));
    let reviewers = collect_list(&pr["requested_reviewers"], "login");
    if !reviewers.is_empty() {
        meta.insert("requested_reviewers".into(), json!(reviewers));
    }
    let labels = collect_list(&pr["labels"], "name");
    if !labels.is_empty() {
        meta.insert("labels".into(), json!(labels));
    }

    let sha = string(&pr["head"]["sha"]).unwrap_or("nosha");
    let ext_id = if eff == "synchronize" {
        format!("gh:pr:{repo}:{num}:sync:{sha}")
    } else {
        format!("gh:pr:{repo}:{num}:{eff}")
    };

    Ok(Some(NewEvent {
        external_id: Some(ext_id),
        conversation_id: Some(format!("{repo}#{num}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{repo}#{num} {title}")),
        title: Some(format!("[PR {repo}#{num}] ({eff}) {title}")),
        body,
        occurred_at_ms: timestamp(&pr["updated_at"]).or_else(|| timestamp(&pr["created_at"])),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_pr_review(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let pr = &payload["pull_request"];
    let rev = &payload["review"];
    let num = pr["number"].as_i64().ok_or_else(|| Error::invalid("GitHub review missing PR number"))?;
    let rid = id(&rev["id"]).ok_or_else(|| Error::invalid("GitHub review missing id"))?;
    let title = sanitize_single_line(string(&pr["title"]).unwrap_or("PR"), MAX_TITLE_BYTES);
    let state = string(&rev["state"]).unwrap_or("commented");
    let text = sanitize_multiline_body(string(&rev["body"]).unwrap_or(""), 64 * 1024);

    let mut meta = Map::new();
    meta.insert("pr_number".into(), json!(num));
    meta.insert("review_id".into(), json!(rid));
    meta.insert("review_state".into(), json!(state));
    if state.eq_ignore_ascii_case("changes_requested") {
        meta.insert("requires_action".into(), json!(true));
    }
    insert_str(&mut meta, "html_url", string(&rev["html_url"]));

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:pr_review:{rid}:{action}")),
        conversation_id: Some(format!("{repo}#{num}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{repo}#{num} {title}")),
        title: Some(format!("[Review:{state}] {repo}#{num} {title}")),
        body: if text.is_empty() { format!("Review {state} on {repo}#{num} ({title})") } else { text },
        occurred_at_ms: timestamp(&rev["submitted_at"]),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_pr_review_comment(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let pr = &payload["pull_request"];
    let c = &payload["comment"];
    let num = pr["number"].as_i64().ok_or_else(|| Error::invalid("GitHub review comment missing PR"))?;
    let cid = id(&c["id"]).ok_or_else(|| Error::invalid("GitHub review comment missing id"))?;
    let title = sanitize_single_line(string(&pr["title"]).unwrap_or("PR"), MAX_TITLE_BYTES);
    let path = string(&c["path"]).unwrap_or("");
    let line = c["line"].as_i64().or_else(|| c["original_line"].as_i64());
    let text = sanitize_multiline_body(string(&c["body"]).unwrap_or(""), 64 * 1024);
    let loc = match (path.is_empty(), line) {
        (false, Some(ln)) => format!("{path}:{ln}"),
        (false, None) => path.to_owned(),
        _ => String::new(),
    };

    let mut meta = Map::new();
    meta.insert("pr_number".into(), json!(num));
    meta.insert("comment_id".into(), json!(cid));
    insert_str(&mut meta, "path", Some(path));
    if let Some(ln) = line {
        meta.insert("line".into(), json!(ln));
    }
    insert_str(&mut meta, "html_url", string(&c["html_url"]));

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:pr_diff_comment:{cid}:{action}")),
        conversation_id: Some(format!("{repo}#{num}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{repo}#{num} {title}")),
        title: Some(format!("Diff comment on {repo}#{num} {loc}").trim().to_owned()),
        body: if loc.is_empty() { text } else { format!("[{loc}]\n{text}") },
        occurred_at_ms: timestamp(&c["updated_at"]).or_else(|| timestamp(&c["created_at"])),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_push(payload: &Value, repo: &str) -> Result<Option<NewEvent>> {
    let git_ref = string(&payload["ref"]).unwrap_or("refs/heads/unknown");
    let branch = git_ref
        .strip_prefix("refs/heads/")
        .or_else(|| git_ref.strip_prefix("refs/tags/"))
        .unwrap_or(git_ref);
    let after_sha = string(&payload["after"]).unwrap_or("unknown");
    let forced = payload["forced"].as_bool().unwrap_or(false);
    let commits = payload["commits"].as_array();
    let count = commits.map_or(0, Vec::len);
    if count == 0 && !forced {
        return Ok(None);
    }

    let mut lines = Vec::new();
    if let Some(list) = commits {
        for item in list.iter().take(12) {
            let sha = string(&item["id"]).unwrap_or("???????");
            let headline = string(&item["message"]).unwrap_or("").lines().next().unwrap_or("");
            let author = string(&item["author"]["username"])
                .or_else(|| string(&item["author"]["name"]))
                .unwrap_or("unknown");
            lines.push(format!("- {} ({author}): {headline}", &sha[..sha.len().min(7)]));
        }
        if count > 12 {
            lines.push(format!("... and {} more commits", count - 12));
        }
    } else {
        lines.push(format!("Force-pushed {branch} to {after_sha}"));
    }

    let mut meta = Map::new();
    meta.insert("ref".into(), json!(git_ref));
    meta.insert("branch".into(), json!(branch));
    meta.insert("after".into(), json!(after_sha));
    meta.insert("forced".into(), json!(forced));
    meta.insert("commit_count".into(), json!(count));
    insert_str(&mut meta, "compare_url", string(&payload["compare"]));

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:push:{repo}:{branch}:{after_sha}")),
        conversation_id: Some(format!("{repo}@{branch}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{repo} ({branch})")),
        sender_name: string(&payload["pusher"]["name"]).map(str::to_owned),
        title: Some(format!("[{repo}@{branch}] {count} commit(s){}", if forced { " [FORCE]" } else { "" })),
        body: lines.join("\n"),
        occurred_at_ms: string(&payload["head_commit"]["timestamp"]).and_then(parse_timestamp),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_release(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let rel = &payload["release"];
    let tag = string(&rel["tag_name"]).unwrap_or("untagged");
    let name = sanitize_single_line(string(&rel["name"]).unwrap_or(tag), MAX_TITLE_BYTES);
    let notes = sanitize_multiline_body(string(&rel["body"]).unwrap_or(""), 64 * 1024);
    let mut meta = Map::new();
    meta.insert("tag_name".into(), json!(tag));
    meta.insert("prerelease".into(), json!(rel["prerelease"].as_bool().unwrap_or(false)));
    insert_str(&mut meta, "html_url", string(&rel["html_url"]));

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:release:{repo}:{tag}:{action}")),
        conversation_id: Some(format!("{repo}:releases")),
        chat_type: "system".into(),
        conversation_title: Some(format!("{repo} Releases")),
        title: Some(format!("[Release {repo}] {name} ({tag}) {action}")),
        body: if notes.is_empty() { format!("Release {tag} ({action})") } else { notes },
        occurred_at_ms: timestamp(&rel["published_at"]).or_else(|| timestamp(&rel["created_at"])),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_workflow_run(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let run = &payload["workflow_run"];
    let rid = id(&run["id"]).ok_or_else(|| Error::invalid("workflow_run missing id"))?;
    let wf = sanitize_single_line(string(&run["name"]).unwrap_or("CI"), MAX_TITLE_BYTES);
    let branch = string(&run["head_branch"]).unwrap_or("unknown");
    let conclusion = string(&run["conclusion"]).unwrap_or(action);
    let failed = matches!(conclusion, "failure" | "timed_out" | "action_required");

    let mut meta = Map::new();
    meta.insert("workflow_run_id".into(), json!(rid));
    meta.insert("branch".into(), json!(branch));
    meta.insert("conclusion".into(), json!(conclusion));
    meta.insert("ci_failed".into(), json!(failed));
    insert_str(&mut meta, "html_url", string(&run["html_url"]));
    let msg = string(&run["head_commit"]["message"]).unwrap_or("").lines().next().unwrap_or("");

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:wf:{rid}:{action}:{conclusion}")),
        conversation_id: Some(format!("{repo}@ci:{branch}")),
        chat_type: "system".into(),
        conversation_title: Some(format!("{repo} CI ({branch})")),
        title: Some(format!("[CI:{conclusion}] {repo} / {wf} ({branch})")),
        body: format!("Workflow '{wf}' on {repo}@{branch} finished with '{conclusion}'. {msg}").trim().to_owned(),
        occurred_at_ms: timestamp(&run["updated_at"]),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_check_run(payload: &Value, repo: &str, action: &str) -> Result<Option<NewEvent>> {
    let check = &payload["check_run"];
    let cid = id(&check["id"]).ok_or_else(|| Error::invalid("check_run missing id"))?;
    let name = sanitize_single_line(string(&check["name"]).unwrap_or("Check"), MAX_TITLE_BYTES);
    let conclusion = string(&check["conclusion"]).unwrap_or("unknown");
    let summary = sanitize_multiline_body(
        string(&check["output"]["summary"])
            .or_else(|| string(&check["output"]["title"]))
            .unwrap_or("Check run reported non-passing conclusion."),
        32 * 1024,
    );
    let mut meta = Map::new();
    meta.insert("check_run_id".into(), json!(cid));
    meta.insert("conclusion".into(), json!(conclusion));
    meta.insert("ci_failed".into(), json!(true));
    insert_str(&mut meta, "html_url", string(&check["html_url"]));

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:check:{cid}:{action}:{conclusion}")),
        conversation_id: Some(format!("{repo}@checks")),
        chat_type: "system".into(),
        conversation_title: Some(format!("{repo} Checks")),
        title: Some(format!("[Check:{conclusion}] {repo} / {name}")),
        body: summary,
        occurred_at_ms: timestamp(&check["completed_at"]),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_discussion(payload: &Value, repo: &str, event_type: &str, action: &str) -> Result<Option<NewEvent>> {
    let disc = &payload["discussion"];
    let num = disc["number"].as_i64().ok_or_else(|| Error::invalid("GitHub discussion missing number"))?;
    let title = sanitize_single_line(string(&disc["title"]).unwrap_or("Discussion"), MAX_TITLE_BYTES);
    let (ext_id, body, ts) = if event_type == "discussion_comment" {
        let c = &payload["comment"];
        let cid = id(&c["id"]).unwrap_or_else(|| num.to_string());
        (
            format!("gh:disc_comment:{cid}:{action}"),
            sanitize_multiline_body(string(&c["body"]).unwrap_or(""), 64 * 1024),
            timestamp(&c["updated_at"]).or_else(|| timestamp(&c["created_at"])),
        )
    } else {
        (
            format!("gh:disc:{repo}:{num}:{action}"),
            sanitize_multiline_body(string(&disc["body"]).unwrap_or(&title), 64 * 1024),
            timestamp(&disc["updated_at"]).or_else(|| timestamp(&disc["created_at"])),
        )
    };
    let mut meta = Map::new();
    meta.insert("discussion_number".into(), json!(num));
    insert_str(&mut meta, "category", string(&disc["category"]["name"]));

    Ok(Some(NewEvent {
        external_id: Some(ext_id),
        conversation_id: Some(format!("{repo}#discussion-{num}")),
        chat_type: "channel".into(),
        conversation_title: Some(format!("{repo} Discussion #{num}: {title}")),
        title: Some(format!("[Discussion #{num}] {title}")),
        body,
        occurred_at_ms: ts,
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_security_alert(payload: &Value, repo: &str, event_type: &str, action: &str) -> Result<Option<NewEvent>> {
    let alert = &payload["alert"];
    let num = id(&alert["number"]).unwrap_or_else(|| "0".into());
    let sev = string(&alert["security_advisory"]["severity"])
        .or_else(|| string(&alert["rule"]["security_severity_level"]))
        .unwrap_or("high");
    let summary = string(&alert["security_advisory"]["summary"])
        .or_else(|| string(&alert["rule"]["description"]))
        .or_else(|| string(&alert["secret_type_display_name"]))
        .unwrap_or("Repository security alert");
    let mut meta = Map::new();
    meta.insert("alert_number".into(), json!(num));
    meta.insert("severity".into(), json!(sev));
    meta.insert("security_alert".into(), json!(true));
    insert_str(&mut meta, "html_url", string(&alert["html_url"]));

    Ok(Some(NewEvent {
        external_id: Some(format!("gh:{event_type}:{repo}:{num}:{action}")),
        conversation_id: Some(format!("{repo}:security")),
        chat_type: "system".into(),
        conversation_title: Some(format!("{repo} Security Alerts")),
        title: Some(format!("[Security:{sev}] {repo} #{num} ({action})")),
        body: sanitize_multiline_body(summary, 32 * 1024),
        occurred_at_ms: timestamp(&alert["updated_at"]).or_else(|| timestamp(&alert["created_at"])),
        meta,
        ..NewEvent::default()
    }))
}

fn normalize_fallback(payload: &Value, repo: &str, event_type: &str, action: &str, raw: &str) -> Result<Option<NewEvent>> {
    let headline = if action.is_empty() {
        format!("[{repo}] GitHub {event_type}")
    } else {
        format!("[{repo}] GitHub {event_type} ({action})")
    };
    let body = string(&payload["body"])
        .or_else(|| string(&payload["description"]))
        .map(|s| sanitize_multiline_body(s, 32 * 1024))
        .unwrap_or_else(|| headline.clone());
    Ok(Some(NewEvent {
        external_id: Some(format!("gh:raw:{}", hex::encode(hash(raw.as_bytes())))),
        conversation_id: Some(format!("{repo}:{event_type}")),
        chat_type: "system".into(),
        conversation_title: Some(repo.to_owned()),
        title: Some(headline),
        body,
        meta: Map::new(),
        ..NewEvent::default()
    }))
}

fn collect_list(arr: &Value, field: &str) -> Vec<String> {
    arr.as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| string(&item[field]).or_else(|| item.as_str()))
        .map(str::to_owned)
        .collect()
}

pub fn extract_github_mentions(markdown: &str) -> Vec<String> {
    let mut mentions = Vec::new();
    let bytes = markdown.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'@' {
            let preceded = i > 0
                && (bytes[i - 1].is_ascii_alphanumeric() || matches!(bytes[i - 1], b'.' | b'_' | b'-'));
            if !preceded {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len()
                    && (bytes[end].is_ascii_alphanumeric() || matches!(bytes[end], b'-' | b'_' | b'/'))
                {
                    end += 1;
                }
                let handle = markdown[start..end].trim_matches(['-', '/']);
                if !handle.is_empty() && handle.len() <= 64 && !mentions.iter().any(|m| m == handle) {
                    mentions.push(handle.to_owned());
                }
                i = end;
                continue;
            }
        }
        i += 1;
    }
    mentions
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::NativeConnectorSecrets;
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    #[test]
    fn verifies_github_hmac_and_normalizes_pr_review_and_mentions() {
        let secret = "gh-webhook-secret";
        let auth = Auth::new([]).unwrap().with_native_secrets(NativeConnectorSecrets {
            github_secret: Some(secret.into()),
            ..Default::default()
        });
        let payload = json!({
            "action": "submitted",
            "repository": {"full_name": "Aumnertic/aumn-hub"},
            "sender": {"login": "reviewer-bot", "id": 77},
            "pull_request": {"number": 42, "title": "Add WAL reader pool"},
            "review": {
                "id": 9001,
                "state": "changes_requested",
                "body": "cc @aumnertic @team/core please check busy_timeout vs user@example.com",
                "submitted_at": "2026-12-25T08:00:00Z"
            }
        })
        .to_string();
        let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(payload.as_bytes());
        let sig = format!("sha256={}", hex::encode(mac.finalize().into_bytes()));
        let mut headers = HeaderMap::new();
        headers.insert("x-github-event", "pull_request_review".parse().unwrap());
        headers.insert("x-github-delivery", "deliv-123".parse().unwrap());
        headers.insert("x-hub-signature-256", sig.parse().unwrap());

        let ExtendedInbound::Single(ev) = normalize(&auth, &headers, &payload).unwrap() else {
            panic!("expected single event");
        };
        assert_eq!(ev.conversation_id.as_deref(), Some("Aumnertic/aumn-hub#42"));
        assert_eq!(ev.sender_name.as_deref(), Some("reviewer-bot"));
        assert_eq!(ev.meta["requires_action"], json!(true));
        assert_eq!(ev.meta["mentions"], json!(["aumnertic", "team/core"]));

        let mut bad = headers;
        bad.insert(
            "x-hub-signature-256",
            "sha256=0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .unwrap(),
        );
        assert!(normalize(&auth, &bad, &payload).is_err());
    }
}
