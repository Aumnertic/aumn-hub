//! Extended Slack Events API v2, Block Kit AST flattener, mrkdwn entity parser,
//! interactive payload (`block_actions` / `shortcut`), and reaction/file-share normalizer.

use axum::http::HeaderMap;
use serde_json::{Map, Value, json};

use crate::{
    connectors::{Inbound, id, slack::slack_time, string},
    error::{Error, Result},
    idempotency::extract_header_delivery_key,
    types::NewEvent,
    utf8_safe::{MAX_TITLE_BYTES, sanitize_multiline_body, sanitize_single_line},
};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlackMentions {
    pub users: Vec<String>,
    pub groups: Vec<String>,
    pub channels: Vec<String>,
    pub broadcast: bool,
}

pub fn extract_slack_mentions(mrkdwn: &str) -> SlackMentions {
    let mut out = SlackMentions::default();
    let mut rest = mrkdwn;
    while let Some(open) = rest.find('<') {
        let after = &rest[open + 1..];
        let Some(close) = after.find('>') else { break };
        let primary = after[..close].split('|').next().unwrap_or("").trim();
        if let Some(uid) = primary.strip_prefix('@').filter(|s| !s.is_empty()) {
            if !out.users.iter().any(|u| u == uid) {
                out.users.push(uid.to_owned());
            }
        } else if let Some(cid) = primary.strip_prefix('#').filter(|s| !s.is_empty()) {
            if !out.channels.iter().any(|c| c == cid) {
                out.channels.push(cid.to_owned());
            }
        } else if let Some(dir) = primary.strip_prefix('!') {
            if matches!(dir, "here" | "channel" | "everyone") {
                out.broadcast = true;
            } else if let Some(gid) = dir.strip_prefix("subteam^").filter(|s| !s.is_empty())
                && !out.groups.iter().any(|g| g == gid)
            {
                out.groups.push(gid.to_owned());
            }
        }
        rest = &after[close + 1..];
    }
    out
}

pub fn render_slack_mrkdwn_plain(mrkdwn: &str) -> String {
    let unesc = |s: &str| s.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&");
    let mut out = String::with_capacity(mrkdwn.len());
    let mut cursor = 0;
    while let Some(rel_open) = mrkdwn[cursor..].find('<') {
        let open = cursor + rel_open;
        out.push_str(&unesc(&mrkdwn[cursor..open]));
        let after = &mrkdwn[open + 1..];
        let Some(rel_close) = after.find('>') else {
            out.push_str(&unesc(&mrkdwn[open..]));
            return out;
        };
        let token = &after[..rel_close];
        if let Some(uid) = token.strip_prefix('@') {
            out.push('@');
            out.push_str(uid.split_once('|').map_or(uid, |(_, l)| l));
        } else if let Some(cid) = token.strip_prefix('#') {
            out.push('#');
            out.push_str(cid.split_once('|').map_or(cid, |(_, l)| l));
        } else if let Some(bang) = token.strip_prefix('!') {
            let label = bang.split_once('|').map_or(bang, |(_, l)| l);
            if !label.starts_with('@') {
                out.push('@');
            }
            out.push_str(label);
        } else if let Some((url, label)) = token.split_once('|') {
            out.push_str(&format!("{label} ({url})"));
        } else {
            out.push_str(token);
        }
        cursor = open + 1 + rel_close + 1;
    }
    out.push_str(&unesc(&mrkdwn[cursor..]));
    out
}

pub fn extract_blocks_and_attachments_text(container: &Value) -> String {
    let mut lines = Vec::new();
    if let Some(blocks) = container["blocks"].as_array() {
        for b in blocks {
            collect_block_text(b, &mut lines);
        }
    }
    if let Some(attachments) = container["attachments"].as_array() {
        for att in attachments {
            if let Some(t) = string(&att["title"]) {
                lines.push(t.to_owned());
            }
            if let Some(t) = string(&att["text"]).or_else(|| string(&att["fallback"])) {
                lines.push(t.to_owned());
            }
            if let Some(fields) = att["fields"].as_array() {
                for f in fields {
                    match (string(&f["title"]), string(&f["value"])) {
                        (Some(t), Some(v)) => lines.push(format!("{t}: {v}")),
                        (None, Some(v)) => lines.push(v.to_owned()),
                        _ => {}
                    }
                }
            }
            if let Some(sub) = att["blocks"].as_array() {
                for b in sub {
                    collect_block_text(b, &mut lines);
                }
            }
        }
    }
    sanitize_multiline_body(&lines.join("\n"), 64 * 1024)
}

fn collect_block_text(block: &Value, lines: &mut Vec<String>) {
    match block["type"].as_str().unwrap_or_default() {
        "header" | "section" => {
            if let Some(t) = string(&block["text"]["text"]) {
                lines.push(t.to_owned());
            }
            if let Some(fields) = block["fields"].as_array() {
                for f in fields {
                    if let Some(t) = string(&f["text"]) {
                        lines.push(t.to_owned());
                    }
                }
            }
        }
        "context" => {
            if let Some(els) = block["elements"].as_array() {
                let parts: Vec<&str> = els.iter().filter_map(|e| string(&e["text"]).or_else(|| string(&e["alt_text"]))).collect();
                if !parts.is_empty() {
                    lines.push(parts.join(" | "));
                }
            }
        }
        "rich_text" => {
            if let Some(els) = block["elements"].as_array() {
                for el in els {
                    collect_rich_el(el, lines);
                }
            }
        }
        _ => {}
    }
}

fn collect_rich_el(element: &Value, lines: &mut Vec<String>) {
    let kind = element["type"].as_str().unwrap_or_default();
    match kind {
        "rich_text_section" | "rich_text_preformatted" | "rich_text_quote" => {
            let mut buf = if kind == "rich_text_quote" { "> ".to_owned() } else { String::new() };
            if let Some(items) = element["elements"].as_array() {
                for leaf in items {
                    append_leaf(leaf, &mut buf);
                }
            }
            let t = buf.trim();
            if !t.is_empty() {
                lines.push(t.to_owned());
            }
        }
        "rich_text_list" => {
            let ordered = element["style"].as_str() == Some("ordered");
            if let Some(items) = element["elements"].as_array() {
                for (idx, sub) in items.iter().enumerate() {
                    let mut sub_lines = Vec::new();
                    collect_rich_el(sub, &mut sub_lines);
                    if !sub_lines.is_empty() {
                        let p = if ordered { format!("{}. ", idx + 1) } else { "- ".into() };
                        lines.push(format!("{p}{}", sub_lines.join(" ")));
                    }
                }
            }
        }
        _ => {}
    }
}

fn append_leaf(leaf: &Value, buf: &mut String) {
    match leaf["type"].as_str().unwrap_or_default() {
        "text" => {
            if let Some(t) = leaf["text"].as_str() {
                buf.push_str(t);
            }
        }
        "user" => {
            if let Some(u) = string(&leaf["user_id"]) {
                buf.push_str(&format!("<@{u}>"));
            }
        }
        "channel" => {
            if let Some(c) = string(&leaf["channel_id"]) {
                buf.push_str(&format!("<#{c}>"));
            }
        }
        "usergroup" => {
            if let Some(g) = string(&leaf["usergroup_id"]) {
                buf.push_str(&format!("<!subteam^{g}>"));
            }
        }
        "broadcast" => {
            if let Some(r) = string(&leaf["range"]) {
                buf.push_str(&format!("<!{r}>"));
            }
        }
        "link" => {
            if let Some(url) = string(&leaf["url"]) {
                match string(&leaf["text"]) {
                    Some(l) => buf.push_str(&format!("<{url}|{l}>")),
                    None => buf.push_str(url),
                }
            }
        }
        "emoji" => {
            if let Some(n) = string(&leaf["name"]) {
                buf.push_str(&format!(":{n}:"));
            }
        }
        _ => {}
    }
}

pub(crate) fn normalize_auxiliary_event(data: &Value, headers: &HeaderMap) -> Result<Inbound> {
    let outer = &data["event"];
    let kind = outer["type"].as_str().unwrap_or_default();
    let event_id = id(&data["event_id"])
        .or_else(|| extract_header_delivery_key(headers))
        .ok_or_else(|| Error::invalid("Missing Slack event_id"))?;

    match kind {
        "reaction_added" => {
            let reaction = string(&outer["reaction"]).unwrap_or("reaction");
            let channel = id(&outer["item"]["channel"]).ok_or_else(|| Error::invalid("Missing item.channel"))?;
            let item_ts = string(&outer["item"]["ts"]).unwrap_or("");
            let mut meta = Map::new();
            meta.insert("type".into(), json!("reaction_added"));
            meta.insert("reaction".into(), json!(reaction));
            if !item_ts.is_empty() {
                meta.insert("target_ts".into(), json!(item_ts));
            }
            Ok(NewEvent {
                external_id: Some(event_id),
                conversation_id: Some(channel),
                chat_type: "channel".into(),
                sender_id: id(&outer["user"]),
                body: format!("Added reaction :{reaction}: to message {item_ts}").trim().to_owned(),
                occurred_at_ms: string(&outer["event_ts"]).and_then(slack_time),
                meta,
                ..NewEvent::default()
            }
            .into())
        }
        "file_shared" => {
            let channel = id(&outer["channel_id"]).ok_or_else(|| Error::invalid("Missing channel_id"))?;
            let fid = id(&outer["file_id"]).unwrap_or_else(|| "file".into());
            let fname = string(&outer["file"]["name"])
                .or_else(|| string(&outer["file"]["title"]))
                .map(|n| sanitize_single_line(n, MAX_TITLE_BYTES))
                .unwrap_or_else(|| fid.clone());
            let mut meta = Map::new();
            meta.insert("type".into(), json!("file_shared"));
            meta.insert("file_id".into(), json!(fid));
            Ok(NewEvent {
                external_id: Some(event_id),
                conversation_id: Some(channel),
                chat_type: "channel".into(),
                sender_id: id(&outer["user_id"]),
                title: Some(format!("Shared file: {fname}")),
                body: format!("Shared file '{fname}'"),
                occurred_at_ms: string(&outer["event_ts"]).and_then(slack_time),
                meta,
                ..NewEvent::default()
            }
            .into())
        }
        _ => Ok(Inbound::Ignore),
    }
}

pub(crate) fn normalize_interactive(data: &Value, headers: &HeaderMap) -> Result<Inbound> {
    let act = data["actions"].as_array().and_then(|a| a.first());
    let action_id = act.and_then(|a| string(&a["action_id"])).or_else(|| string(&data["callback_id"])).unwrap_or("interactive_action");
    let action_val = act.and_then(|a| string(&a["value"]).or_else(|| string(&a["selected_option"]["value"]))).unwrap_or("");
    let trigger_id = id(&data["trigger_id"])
        .or_else(|| act.and_then(|a| string(&a["action_ts"]).map(str::to_owned)))
        .or_else(|| extract_header_delivery_key(headers))
        .ok_or_else(|| Error::invalid("Slack interactive payload missing trigger_id"))?;
    let channel = id(&data["channel"]["id"])
        .or_else(|| id(&data["container"]["channel_id"]))
        .unwrap_or_else(|| "slack:interactive".into());

    let mut meta = Map::new();
    meta.insert("interactive_type".into(), json!(string(&data["type"]).unwrap_or("block_actions")));
    meta.insert("action_id".into(), json!(action_id));
    if !action_val.is_empty() {
        meta.insert("action_value".into(), json!(action_val));
    }

    Ok(NewEvent {
        external_id: Some(format!("slack:interactive:{trigger_id}")),
        conversation_id: Some(channel),
        chat_type: "channel".into(),
        conversation_title: string(&data["channel"]["name"]).map(str::to_owned),
        sender_id: id(&data["user"]["id"]),
        sender_name: string(&data["user"]["username"]).or_else(|| string(&data["user"]["name"])).map(str::to_owned),
        title: Some(format!("Slack Action: {action_id}")),
        body: if action_val.is_empty() {
            format!("Triggered Slack action '{action_id}'")
        } else {
            format!("Triggered Slack action '{action_id}' with value '{action_val}'")
        },
        occurred_at_ms: act.and_then(|a| string(&a["action_ts"])).or_else(|| string(&data["container"]["message_ts"])).and_then(slack_time),
        meta,
    }
    .into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flattens_rich_text_blocks_and_parses_slack_mentions() {
        let container = json!({
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": "SEV-1 Incident Alert"}},
                {"type": "rich_text", "elements": [{"type": "rich_text_section", "elements": [
                    {"type": "broadcast", "range": "channel"},
                    {"type": "text", "text": " Please page "},
                    {"type": "user", "user_id": "U01ALICE"},
                    {"type": "text", "text": " in "},
                    {"type": "channel", "channel_id": "C99OPS"}
                ]}]}
            ]
        });
        let extracted = extract_blocks_and_attachments_text(&container);
        assert!(extracted.contains("SEV-1 Incident Alert"));
        let mentions = extract_slack_mentions(&extracted);
        assert!(mentions.broadcast);
        assert_eq!(mentions.users, vec!["U01ALICE"]);
        assert_eq!(mentions.channels, vec!["C99OPS"]);
        assert_eq!(
            render_slack_mrkdwn_plain("Check <https://runbook.local|Runbook> &amp; <@U01ALICE|alice>"),
            "Check Runbook (https://runbook.local) & @alice"
        );
    }
}
