use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use serde::Deserialize;

pub const DEFAULT_CONFIG: &str = "/etc/aumn-hub/hub.toml";
pub const DEFAULT_SOCKET: &str = "/run/aumn-hub/hubd.sock";
pub const DEFAULT_LISTEN: &str = "127.0.0.1:18080";

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub uds_path: PathBuf,
    pub db_path: PathBuf,
    pub allow_tcp_cursor_writes: bool,
    pub mcp_allowed_origins: Vec<String>,
    pub tokens: Vec<TokenConfig>,
    pub slack: Option<SlackConfig>,
    pub feishu: Option<FeishuConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    pub scope: String,
    pub env: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    pub signing_secret_env: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeishuConfig {
    pub verification_token_env: String,
    pub encrypt_key_env: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: DEFAULT_LISTEN.parse().unwrap(),
            uds_path: DEFAULT_SOCKET.into(),
            db_path: "/var/lib/aumn-hub/hub.db".into(),
            allow_tcp_cursor_writes: false,
            mcp_allowed_origins: Vec::new(),
            tokens: Vec::new(),
            slack: None,
            feishu: None,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let input = std::fs::read_to_string(path)
            .map_err(|err| format!("Read {}: {err}", path.display()))?;
        let config = toml::from_str::<Self>(&input)
            .map_err(|err| format!("Invalid {}: {}", path.display(), err.message()))?;
        if !config.listen.ip().is_loopback() {
            return Err(
                "listen must be loopback; expose the service through the HTTPS proxy".into(),
            );
        }
        for origin in &config.mcp_allowed_origins {
            let url = reqwest::Url::parse(origin)?;
            if !matches!(url.scheme(), "https" | "http")
                || url.origin().ascii_serialization() != *origin
            {
                return Err("mcp_allowed_origins must contain exact HTTP(S) origins".into());
            }
        }
        Ok(config)
    }
}
