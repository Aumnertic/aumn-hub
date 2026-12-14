use std::{
    error::Error,
    io::{self, Write},
    path::PathBuf,
    time::Duration,
};

use aumn_hub::{
    config::{DEFAULT_CONFIG, DEFAULT_LISTEN, DEFAULT_SOCKET},
    types::{ContextQuery, CursorUpdate, InboxQuery},
};
use clap::{Args, Parser, Subcommand};
use reqwest::{Client, Method, Url};
use serde_json::Value;

#[derive(Parser)]
#[command(version, about = "Inbox gateway and local client")]
pub struct Cli {
    #[arg(long, env = "AUMN_HUB_SOCKET", global = true, conflicts_with = "url")]
    socket: Option<PathBuf>,
    #[arg(long, env = "AUMN_HUB_URL", global = true)]
    url: Option<Url>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Start the TCP and Unix socket listeners.
    Serve {
        #[arg(long, env = "AUMN_HUB_CONFIG", default_value = DEFAULT_CONFIG)]
        config: PathBuf,
    },
    /// List the newest messages in descending ID order.
    List {
        #[command(flatten)]
        selection: Selection,
        /// Show older messages only. Use the last (oldest) ID from the previous page.
        #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
        before_id: Option<i64>,
        /// Maximum number of messages to display (1–200).
        #[arg(long, default_value_t = 20)]
        limit: u32,
        #[arg(long)]
        json: bool,
    },
    /// Read events in ascending ID order.
    Unread {
        #[command(flatten)]
        filters: Filters,
        #[arg(long)]
        json: bool,
    },
    /// Search indexed message text and conversation aliases.
    Search {
        query: String,
        #[command(flatten)]
        filters: Filters,
        #[arg(long)]
        json: bool,
    },
    /// Read messages on either side of an event in a conversation.
    Context {
        #[arg(long)]
        source: String,
        #[arg(long, visible_alias = "conversation-id")]
        cid: String,
        #[arg(long)]
        around_id: i64,
        #[arg(long)]
        limit: Option<u32>,
        #[arg(long)]
        json: bool,
    },
    /// Advance a consumer cursor.
    Ack {
        #[arg(long)]
        consumer: String,
        #[arg(long)]
        id: i64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
pub struct Filters {
    #[arg(long)]
    consumer: Option<String>,
    #[arg(long)]
    after_id: Option<i64>,
    #[arg(long)]
    to_id: Option<i64>,
    #[command(flatten)]
    selection: Selection,
    #[arg(long)]
    limit: Option<u32>,
}

#[derive(Args)]
pub struct Selection {
    /// Only messages from this source.
    #[arg(long)]
    source: Option<String>,
    /// Only messages from this conversation.
    #[arg(long, visible_alias = "conversation-id")]
    cid: Option<String>,
    /// Only conversations with this policy.
    #[arg(long)]
    policy: Option<String>,
    /// Skip conversations with this policy.
    #[arg(long)]
    exclude_policy: Option<String>,
}

impl From<Selection> for InboxQuery {
    fn from(selection: Selection) -> Self {
        Self {
            source: selection.source,
            conversation_id: selection.cid,
            policy: selection.policy,
            exclude_policy: selection.exclude_policy,
            ..Self::default()
        }
    }
}

impl From<Filters> for InboxQuery {
    fn from(filters: Filters) -> Self {
        Self {
            consumer: filters.consumer,
            after_id: filters.after_id,
            to_id: filters.to_id,
            limit: filters.limit,
            ..filters.selection.into()
        }
    }
}

impl Cli {
    pub async fn run(self) -> Result<(), Box<dyn Error>> {
        let client = LocalClient::new(self.socket, self.url)?;
        let (request, json) = match self.command {
            Command::Serve { .. } => unreachable!("serve uses the server runtime"),
            Command::List {
                selection,
                before_id,
                limit,
                json,
            } => {
                let query = InboxQuery {
                    // The API's upper bound is inclusive; --before-id is exclusive.
                    to_id: before_id.map(|id| id - 1),
                    limit: Some(limit),
                    ..selection.into()
                };
                (
                    client.request(Method::GET, &["v1", "inbox"]).query(&query),
                    json,
                )
            }
            Command::Unread { filters, json } => {
                let mut query = InboxQuery::from(filters);
                if query.consumer.is_none() && query.after_id.is_none() {
                    query.after_id = Some(0);
                }
                (
                    client.request(Method::GET, &["v1", "inbox"]).query(&query),
                    json,
                )
            }
            Command::Search {
                query,
                filters,
                json,
            } => {
                if query.trim().is_empty() {
                    return Err("search requires a nonempty query".into());
                }
                let params = InboxQuery {
                    q: Some(query),
                    ..filters.into()
                };
                (
                    client.request(Method::GET, &["v1", "inbox"]).query(&params),
                    json,
                )
            }
            Command::Context {
                source,
                cid,
                around_id,
                limit,
                json,
            } => {
                let params = ContextQuery {
                    source,
                    conversation_id: cid,
                    around_id,
                    limit,
                };
                (
                    client
                        .request(Method::GET, &["v1", "inbox", "context"])
                        .query(&params),
                    json,
                )
            }
            Command::Ack { consumer, id, json } => {
                let update = CursorUpdate {
                    id,
                    rewind: false,
                    meta: None,
                };
                (
                    client
                        .request(Method::POST, &["v1", "consumers", &consumer, "ack"])
                        .json(&update),
                    json,
                )
            }
        };
        let response = request
            .send()
            .await
            .map_err(|error| client.transport_error(error))?;
        let status = response.status();
        let body: Value = response.json().await?;
        if !status.is_success() {
            let code = body["error"]["code"].as_str().unwrap_or("request_failed");
            let detail = body["error"]["message"]
                .as_str()
                .unwrap_or("Hub request failed");
            return Err(format!("{status} {code}: {detail}").into());
        }
        let mut output = io::BufWriter::new(io::stdout().lock());
        if json {
            serde_json::to_writer(&mut output, &body)?;
            writeln!(output)?;
        } else if let Some(events) = body["events"].as_array() {
            for event in events {
                writeln!(
                    output,
                    "{}\t{}\t{}\t{}\t{}",
                    event["id"],
                    safe_text(&event["source"]),
                    safe_text(&event["display_title"]),
                    safe_text(&event["sender_name"]),
                    safe_text(&event["body"]),
                )?;
            }
        } else {
            writeln!(
                output,
                "{}\t{}",
                safe_text(&body["consumer_id"]),
                body["last_event_id"]
            )?;
        }
        output.flush()?;
        Ok(())
    }
}

fn safe_text(value: &Value) -> String {
    value
        .as_str()
        .unwrap_or_default()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

struct LocalClient {
    client: Client,
    base: Url,
    token: Option<String>,
    socket: Option<PathBuf>,
}

impl LocalClient {
    fn new(socket: Option<PathBuf>, url: Option<Url>) -> Result<Self, Box<dyn Error>> {
        let builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5));
        if let Some(base) = url {
            let loopback = base.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            if !loopback
                || base.scheme() != "http"
                || base.path() != "/"
                || base.query().is_some()
                || base.fragment().is_some()
                || !base.username().is_empty()
                || base.password().is_some()
            {
                return Err("--url must be a loopback HTTP origin".into());
            }
            let token = std::env::var("AUMN_HUB_TOKEN")
                .ok()
                .filter(|token| !token.trim().is_empty())
                .ok_or("AUMN_HUB_TOKEN is required with --url")?;
            return Ok(Self {
                client: builder.build()?,
                base,
                token: Some(token),
                socket: None,
            });
        }
        let socket = socket.unwrap_or_else(|| PathBuf::from(DEFAULT_SOCKET));
        let client = builder.unix_socket(socket.clone()).build()?;
        Ok(Self {
            client,
            base: Url::parse(&format!("http://{DEFAULT_LISTEN}"))?,
            token: None,
            socket: Some(socket),
        })
    }

    fn transport_error(&self, error: reqwest::Error) -> Box<dyn Error> {
        let Some(socket) = self.socket.as_ref().filter(|_| error.is_connect()) else {
            return error.into();
        };
        let mut cause: &dyn Error = &error;
        while let Some(source) = cause.source() {
            cause = source;
        }
        format!("cannot connect to Hub socket {}: {cause}", socket.display()).into()
    }

    fn request(&self, method: Method, segments: &[&str]) -> reqwest::RequestBuilder {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("HTTP origin")
            .pop_if_empty()
            .extend(segments.iter().copied());
        let request = self.client.request(method, url);
        match &self.token {
            Some(token) => request.bearer_auth(token),
            None => request,
        }
    }
}
