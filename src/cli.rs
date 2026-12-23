use std::{
    error::Error,
    io::{self, Write},
    net::SocketAddr,
    path::PathBuf,
    time::Duration,
};

use aumn_hub::{
    config::{self, Config},
    types::{ContextQuery, CursorUpdate, InboxQuery},
};
use clap::{Args, Parser, Subcommand};
use reqwest::{Client, Method, Url};
use serde_json::Value;

#[derive(Parser)]
#[command(version, about = "Inbox gateway and local client")]
pub struct Cli {
    /// Named self-contained profile under <profiles-dir>/<profile>/
    #[arg(
        long,
        global = true,
        env = "AUMN_HUB_PROFILE",
        conflicts_with = "config"
    )]
    profile: Option<String>,
    /// Root directory containing self-contained profile directories (default: ~/.aumn/hub/profiles)
    #[arg(long, global = true, env = "AUMN_HUB_PROFILES_DIR")]
    profiles_dir: Option<PathBuf>,
    /// Explicit path to hub.toml
    #[arg(
        long,
        global = true,
        env = "AUMN_HUB_CONFIG",
        conflicts_with = "profile"
    )]
    config: Option<PathBuf>,
    /// Explicit Unix domain socket path
    #[arg(long, global = true, env = "AUMN_HUB_SOCKET", conflicts_with = "url")]
    socket: Option<PathBuf>,
    /// Explicit HTTPS or loopback HTTP origin
    #[arg(long, global = true, env = "AUMN_HUB_URL", conflicts_with = "socket")]
    url: Option<Url>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Initialize a self-contained profile directory (hub.toml and secrets.env).
    Init {
        /// Loopback HTTP listen address for this profile (e.g. 127.0.0.1:18080).
        #[arg(long)]
        listen: SocketAddr,
        #[arg(long)]
        json: bool,
    },
    /// Start the TCP and Unix socket listeners.
    Serve,
    /// Create a verified online SQLite snapshot of the profile database.
    Backup {
        /// Path of a new SQLite snapshot file.
        destination: PathBuf,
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
    pub fn resolve_config_path(&self) -> Result<Option<PathBuf>, Box<dyn Error>> {
        if let Some(path) = &self.config {
            if path.as_os_str().is_empty() {
                return Err("--config path cannot be empty".into());
            }
            return Ok(Some(path.clone()));
        }
        if let Some(profile) = &self.profile {
            return Ok(Some(config::profile_config_path(
                self.profiles_dir.as_deref(),
                profile,
            )?));
        }
        Ok(None)
    }

    pub fn require_config_path(&self, command: &str) -> Result<PathBuf, Box<dyn Error>> {
        self.resolve_config_path()?.ok_or_else(|| {
            format!(
                "explicit target required for `{command}`: pass --profile <NAME> (AUMN_HUB_PROFILE) or --config <PATH> (AUMN_HUB_CONFIG)"
            )
            .into()
        })
    }

    pub async fn run(self) -> Result<(), Box<dyn Error>> {
        let maybe_config = self
            .resolve_config_path()?
            .map(|path| Config::load(&path))
            .transpose()?;
        if maybe_config.is_none() && self.socket.is_none() && self.url.is_none() {
            return Err(
                "explicit target required: pass --profile <NAME> (AUMN_HUB_PROFILE), --config <PATH> (AUMN_HUB_CONFIG), --socket <PATH> (AUMN_HUB_SOCKET), or --url <URL> (AUMN_HUB_URL)"
                    .into(),
            );
        }
        let needs_cursor_write = matches!(self.command, Command::Ack { .. });
        let client = LocalClient::new(
            maybe_config.as_ref(),
            self.socket,
            self.url,
            needs_cursor_write,
        )?;
        let (request, json) = match self.command {
            Command::Init { .. } | Command::Serve | Command::Backup { .. } => {
                unreachable!("init/serve/backup are handled before the client runtime")
            }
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
    token: String,
    socket: Option<PathBuf>,
}

impl LocalClient {
    fn new(
        config: Option<&Config>,
        socket: Option<PathBuf>,
        url: Option<Url>,
        needs_cursor_write: bool,
    ) -> Result<Self, Box<dyn Error>> {
        let builder = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none());
        let (client, base, resolved_socket) = if let Some(base) = url {
            let loopback = base.host_str().is_some_and(|host| {
                host == "localhost"
                    || host
                        .trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
            let allowed_scheme = base.scheme() == "https" || (base.scheme() == "http" && loopback);
            if !allowed_scheme
                || base.path() != "/"
                || base.query().is_some()
                || base.fragment().is_some()
                || !base.username().is_empty()
                || base.password().is_some()
            {
                return Err("--url must be an HTTPS or loopback HTTP origin".into());
            }
            let client = builder.timeout(Duration::from_secs(15)).build()?;
            (client, base, None)
        } else {
            let sock = match socket {
                Some(path) => path,
                None => config
                    .ok_or("socket or profile config required")?
                    .uds_path
                    .clone(),
            };
            let client = builder
                .timeout(Duration::from_secs(5))
                .tls_built_in_root_certs(false)
                .unix_socket(sock.clone())
                .build()?;
            (client, Url::parse("http://localhost")?, Some(sock))
        };

        let for_uds = resolved_socket.is_some();
        let token = match config {
            Some(cfg) => cfg.resolve_cli_token(for_uds, needs_cursor_write),
            None => std::env::var("AUMN_HUB_TOKEN")
                .ok()
                .filter(|token| !token.trim().is_empty()),
        }
        .ok_or(
            "AUMN_HUB_TOKEN is required (or pass --profile / --config with a matching client token in secrets.env)",
        )?;

        Ok(Self {
            client,
            base,
            token,
            socket: resolved_socket,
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
        self.client.request(method, url).bearer_auth(&self.token)
    }
}
