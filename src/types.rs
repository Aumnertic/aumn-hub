use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

pub const SOURCES: &[&str] = &[
    "dingtalk", "feishu", "slack", "email", "custom", "github", "linear", "jira", "rss", "imap",
    "telegram", "matrix",
];
pub const CHAT_TYPES: &[&str] = &["single", "group", "channel", "system", "unknown"];
pub const POLICIES: &[&str] = &["mute", "digest_only", "normal", "priority"];
pub const MAX_LIMIT: u32 = 200;

pub type Metadata = Map<String, Value>;

pub(crate) fn unknown_chat_type() -> String {
    "unknown".into()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NewEvent {
    pub external_id: Option<String>,
    pub conversation_id: Option<String>,
    #[serde(default = "unknown_chat_type")]
    pub chat_type: String,
    pub conversation_title: Option<String>,
    pub sender_id: Option<String>,
    pub sender_name: Option<String>,
    pub title: Option<String>,
    pub body: String,
    pub occurred_at_ms: Option<i64>,
    #[serde(default, rename = "meta_json", alias = "meta")]
    pub meta: Metadata,
}

impl Default for NewEvent {
    fn default() -> Self {
        Self {
            external_id: None,
            conversation_id: None,
            chat_type: unknown_chat_type(),
            conversation_title: None,
            sender_id: None,
            sender_name: None,
            title: None,
            body: String::new(),
            occurred_at_ms: None,
            meta: Metadata::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InboxEvent {
    pub id: i64,
    pub source: String,
    #[serde(flatten)]
    pub event: NewEvent,
    pub received_at_ms: i64,
    pub conversation_alias: Option<String>,
    pub display_title: Option<String>,
    pub policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_json: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EventPage {
    pub events: Vec<InboxEvent>,
    pub next_cursor: i64,
    pub latest_event_id: i64,
    pub has_more: bool,
}

#[derive(Debug, Serialize)]
pub struct EventContext {
    pub around_id: i64,
    pub events: Vec<InboxEvent>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct InboxQuery {
    pub after_id: Option<i64>,
    pub to_id: Option<i64>,
    pub consumer: Option<String>,
    pub source: Option<String>,
    #[serde(alias = "cid")]
    pub conversation_id: Option<String>,
    pub policy: Option<String>,
    #[serde(rename = "exclude_policy", alias = "policy!")]
    pub exclude_policy: Option<String>,
    pub q: Option<String>,
    pub limit: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContextQuery {
    pub source: String,
    #[serde(alias = "cid")]
    pub conversation_id: String,
    pub around_id: i64,
    pub limit: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationsQuery {
    pub source: Option<String>,
    pub policy: Option<String>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Conversation {
    pub source: String,
    pub conversation_id: String,
    pub chat_type: String,
    pub title: Option<String>,
    pub alias: Option<String>,
    pub policy: String,
    pub last_event_id: Option<i64>,
    pub updated_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversationPatch {
    #[serde(default, deserialize_with = "deserialize_nullable_patch")]
    pub alias: Option<Option<String>>,
    pub policy: Option<String>,
}

fn deserialize_nullable_patch<'de, D>(d: D) -> std::result::Result<Option<Option<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(d).map(Some)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ConsumerCursor {
    pub consumer_id: String,
    pub last_event_id: i64,
    pub updated_at_ms: i64,
    pub meta_json: Metadata,
}

#[derive(Debug, Serialize)]
pub struct ConsumerBacklog {
    pub consumer_id: String,
    pub last_event_id: i64,
    pub latest_event_id: i64,
    pub unread_count: i64,
    pub oldest_event_id: Option<i64>,
    pub oldest_received_at_ms: Option<i64>,
    pub by_source: Vec<SourceBacklog>,
}

#[derive(Debug, Serialize)]
pub struct SourceBacklog {
    pub source: String,
    pub unread_count: i64,
    pub oldest_event_id: i64,
    pub oldest_received_at_ms: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CursorUpdate {
    #[serde(alias = "last_event_id", alias = "event_id", alias = "to_id")]
    pub id: i64,
    #[serde(default, alias = "meta_json", skip_serializing_if = "Option::is_none")]
    pub meta: Option<Metadata>,
    #[serde(default)]
    pub rewind: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WriteReceipt {
    pub ok: bool,
    pub id: i64,
    pub duplicate: bool,
}
