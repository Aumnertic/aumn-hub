use std::{
    collections::BTreeMap,
    fs::{self, DirBuilder, File},
    io::{ErrorKind, Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

use serde::Deserialize;

use crate::auth::{Permissions, Scope, TokenGrant, Transports};

pub const DEFAULT_PROFILES_REL: &str = ".aumn/hub/profiles";
pub const CONFIG_FILE_NAME: &str = "hub.toml";
pub const SECRETS_FILE_NAME: &str = "secrets.env";

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen: Option<SocketAddr>,
    pub uds_path: PathBuf,
    pub db_path: PathBuf,
    pub mcp_allowed_origins: Vec<String>,
    pub tokens: Vec<TokenConfig>,
    pub slack: Option<SlackConfig>,
    pub feishu: Option<FeishuConfig>,
    #[serde(skip)]
    pub secrets: BTreeMap<String, String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TokenConfig {
    pub env: String,
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub permissions: Option<Vec<String>>,
    #[serde(default)]
    pub transports: Option<Vec<String>>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    pub signing_secret_env: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeishuConfig {
    pub verification_token_env: String,
    pub encrypt_key_env: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen: None,
            uds_path: "hubd.sock".into(),
            db_path: "hub.db".into(),
            mcp_allowed_origins: Vec::new(),
            tokens: Vec::new(),
            slack: None,
            feishu: None,
            secrets: BTreeMap::new(),
        }
    }
}

pub struct InitializedProfile {
    pub profile_dir: PathBuf,
    pub config_path: PathBuf,
    pub secrets_path: PathBuf,
    pub listen: SocketAddr,
}

pub fn validate_profile_name(raw: &str) -> Result<&str, String> {
    if raw.is_empty() || raw.len() > 64 {
        return Err("profile name must be 1..=64 characters".into());
    }
    let mut bytes = raw.bytes();
    let first = bytes.next().unwrap();
    if !(first.is_ascii_alphanumeric()
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
    {
        return Err(format!(
            "invalid profile name {raw:?}: must start with an ASCII letter or digit and contain only [a-zA-Z0-9_-]"
        ));
    }
    Ok(raw)
}

pub fn expand_tilde(path: &Path) -> Result<PathBuf, String> {
    if path == Path::new("~") {
        return home_dir();
    }
    if let Ok(rest) = path.strip_prefix("~") {
        return Ok(home_dir()?.join(rest));
    }
    Ok(path.to_path_buf())
}

fn home_dir() -> Result<PathBuf, String> {
    let home = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .ok_or_else(|| {
            "HOME is not set; specify --profiles-dir (AUMN_HUB_PROFILES_DIR) or --config".to_owned()
        })?;
    if !home.is_absolute() {
        return Err("HOME must be an absolute path".into());
    }
    Ok(home)
}

pub fn resolve_profiles_dir(explicit: Option<&Path>) -> Result<PathBuf, String> {
    let raw = if let Some(dir) = explicit.filter(|p| !p.as_os_str().is_empty()) {
        expand_tilde(dir)?
    } else if let Some(dir) = env_nonempty("AUMN_HUB_PROFILES_DIR") {
        expand_tilde(Path::new(&dir))?
    } else {
        home_dir()?.join(DEFAULT_PROFILES_REL)
    };
    std::path::absolute(&raw)
        .map_err(|err| format!("resolve profiles dir {}: {err}", raw.display()))
}

pub fn profile_dir(profiles_dir: Option<&Path>, profile: &str) -> Result<PathBuf, String> {
    let name = validate_profile_name(profile)?;
    Ok(resolve_profiles_dir(profiles_dir)?.join(name))
}

pub fn profile_config_path(profiles_dir: Option<&Path>, profile: &str) -> Result<PathBuf, String> {
    Ok(profile_dir(profiles_dir, profile)?.join(CONFIG_FILE_NAME))
}

pub fn initialize_profile(
    config_path: &Path,
    listen: SocketAddr,
) -> Result<InitializedProfile, String> {
    if !listen.ip().is_loopback() {
        return Err("listen must be loopback; expose the service through the HTTPS proxy".into());
    }
    let expanded = expand_tilde(config_path)?;
    let abs_config = std::path::absolute(&expanded)
        .map_err(|err| format!("resolve {}: {err}", config_path.display()))?;
    let dir = abs_config
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| "config path must have a parent directory".to_owned())?;
    if abs_config.exists() {
        return Err(format!("config already exists at {}", abs_config.display()));
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o710)
        .create(dir)
        .map_err(|err| format!("create {}: {err}", dir.display()))?;

    let secrets_path = dir.join(SECRETS_FILE_NAME);
    if !secrets_path.exists() {
        let secrets_text = format!(
            "# Self-contained profile secrets (mode 0600).\n\
             WEBHOOK_SECRET={}\n\
             HUB_READWRITE_TOKEN={}\n\
             HUB_READER_TOKEN={}\n",
            random_hex_32()?,
            random_hex_32()?,
            random_hex_32()?,
        );
        write_private_noclobber(&secrets_path, secrets_text.as_bytes())?;
    }

    let config_text = format!(
        "# Each profile runs as its own process and must specify an explicit loopback listen address.\n\
         listen = \"{listen}\"\n\
         # Relative paths resolve inside this profile's directory (<profiles_dir>/<profile>/).\n\
         uds_path = \"hubd.sock\"\n\
         db_path = \"hub.db\"\n\
         mcp_allowed_origins = []\n\n\
         # Tokens are loaded from process env first, then this profile's secrets.env (mode 0600).\n\
         # Both UDS and TCP require Bearer authentication.\n\
         # Default keys:\n\
         #   - scope = \"readwrite\": read, MCP, conversation updates, and cursor ack/rewind (UDS & TCP)\n\
         #   - scope = \"reader\" (alias \"readonly\"): read and MCP only (strictly read-only)\n\
         #   - scope = \"webhook:<source>\": ingest only for that source (dingtalk, email, custom)\n\
         # Customize keys with `permissions = [\"read\", \"mcp\", \"conversations:write\", \"cursors:write\"]`\n\
         # and/or `transports = [\"uds\", \"tcp\"]`.\n\n\
         [[tokens]]\n\
         scope = \"webhook:dingtalk\"\n\
         env = \"WEBHOOK_SECRET\"\n\n\
         [[tokens]]\n\
         scope = \"readwrite\"\n\
         env = \"HUB_READWRITE_TOKEN\"\n\n\
         [[tokens]]\n\
         scope = \"reader\"\n\
         env = \"HUB_READER_TOKEN\"\n"
    );
    write_private_noclobber(&abs_config, config_text.as_bytes())?;
    let _ = File::open(dir).and_then(|f| f.sync_all());

    Ok(InitializedProfile {
        profile_dir: dir.to_path_buf(),
        config_path: abs_config,
        secrets_path,
        listen,
    })
}

fn random_hex_32() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    let mut file = File::open("/dev/urandom").map_err(|err| format!("open /dev/urandom: {err}"))?;
    file.read_exact(&mut bytes)
        .map_err(|err| format!("read /dev/urandom: {err}"))?;
    Ok(hex::encode(bytes))
}

fn write_private_noclobber(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| "target file must have a parent directory".to_owned())?;
    let mut tmp = tempfile::NamedTempFile::new_in(parent)
        .map_err(|err| format!("create temp file in {}: {err}", parent.display()))?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("chmod {}: {err}", target.display()))?;
    tmp.write_all(bytes)
        .map_err(|err| format!("write {}: {err}", target.display()))?;
    tmp.as_file()
        .sync_all()
        .map_err(|err| format!("sync {}: {err}", target.display()))?;
    tmp.persist_noclobber(target)
        .map(|_| ())
        .map_err(|err| format!("write {}: {}", target.display(), err.error))
}

fn resolve_in(base_dir: &Path, path: &Path) -> Result<PathBuf, String> {
    let expanded = expand_tilde(path)?;
    Ok(if expanded.is_absolute() {
        expanded
    } else {
        base_dir.join(expanded)
    })
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, Box<dyn std::error::Error>> {
        let expanded = expand_tilde(path)?;
        let abs_path = std::path::absolute(&expanded)
            .map_err(|err| format!("Resolve {}: {err}", path.display()))?;
        let base_dir = abs_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or("Config file path must have a parent directory")?;
        let input = fs::read_to_string(&abs_path)
            .map_err(|err| format!("Read {}: {err}", abs_path.display()))?;
        let mut config = toml::from_str::<Self>(&input)
            .map_err(|err| format!("Invalid {}: {}", abs_path.display(), err.message()))?;
        config.uds_path = resolve_in(base_dir, &config.uds_path)?;
        config.db_path = resolve_in(base_dir, &config.db_path)?;
        if let Some(listen) = config.listen
            && !listen.ip().is_loopback()
        {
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
        for entry in &config.tokens {
            entry.resolve_grant()?;
        }
        config.secrets = read_secrets_env(&base_dir.join(SECRETS_FILE_NAME))?;
        Ok(config)
    }

    pub fn lookup_secret(&self, name: &str) -> Result<String, String> {
        validate_env_name(name)?;
        if let Some(value) = env_nonempty_trimmed(name) {
            return Ok(value);
        }
        if let Some(value) = self.secrets.get(name).filter(|v| !v.trim().is_empty()) {
            return Ok(value.clone());
        }
        Err(format!(
            "Required secret {name} is missing or empty in environment and secrets.env"
        ))
    }

    pub fn resolve_cli_token(&self, for_uds: bool, needs_cursor_write: bool) -> Option<String> {
        if let Some(token) = env_nonempty_trimmed("AUMN_HUB_TOKEN") {
            return Some(token);
        }
        if let Some(token) = self
            .secrets
            .get("AUMN_HUB_TOKEN")
            .filter(|v| !v.trim().is_empty())
        {
            return Some(token.clone());
        }
        let mut best: Option<(u8, String)> = None;
        for entry in &self.tokens {
            let Ok(grant) = entry.resolve_grant() else {
                continue;
            };
            let Some(perms) = grant.scope.permissions() else {
                continue;
            };
            if !grant.transports.allows(for_uds) {
                continue;
            }
            let Ok(secret) = self.lookup_secret(&entry.env) else {
                continue;
            };
            let score = cli_token_score(perms, needs_cursor_write);
            if best.as_ref().is_none_or(|(current, _)| score > *current) {
                best = Some((score, secret));
            }
        }
        best.map(|(_, secret)| secret)
    }
}

fn cli_token_score(perms: Permissions, needs_cursor_write: bool) -> u8 {
    if needs_cursor_write {
        if perms.cursors_write && perms.read {
            4
        } else if perms.cursors_write {
            3
        } else if perms.read {
            2
        } else {
            1
        }
    } else if perms.read && perms.cursors_write {
        4
    } else if perms.read {
        3
    } else if perms.mcp {
        2
    } else {
        1
    }
}

impl TokenConfig {
    pub fn resolve_grant(&self) -> Result<TokenGrant, String> {
        validate_env_name(&self.env)?;
        let scope = match (&self.scope, &self.permissions) {
            (Some(_), Some(_)) => {
                return Err("Token cannot specify both scope and permissions".into());
            }
            (None, None) => {
                return Err("Each token must specify either scope or permissions".into());
            }
            (Some(scope), None) => Scope::parse(scope)?,
            (None, Some(list)) => Scope::Custom(Permissions::parse_list(list)?),
        };
        let transports = match &self.transports {
            None => Transports::ALL,
            Some(list) => Transports::parse_list(list)?,
        };
        Ok(TokenGrant { scope, transports })
    }
}

pub fn validate_env_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err("Invalid secret environment variable name".into());
    }
    Ok(())
}

fn env_nonempty(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

fn env_nonempty_trimmed(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

pub fn read_secrets_env(path: &Path) -> Result<BTreeMap<String, String>, String> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(format!("read {}: {err}", path.display())),
    };
    if raw.contains('\0') {
        return Err(format!("invalid NUL byte in {}", path.display()));
    }
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let mut vars = BTreeMap::new();
    for (idx, raw_line) in raw.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = match line.strip_prefix("export") {
            Some(rest) if rest.starts_with(|c: char| c.is_ascii_whitespace()) => rest.trim_start(),
            _ => line,
        };
        let Some((raw_key, raw_val)) = line.split_once('=') else {
            return Err(format!(
                "invalid syntax in {} at line {line_no}",
                path.display()
            ));
        };
        let key = raw_key.trim();
        let valid_key = !key.is_empty()
            && key
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !valid_key {
            return Err(format!(
                "invalid variable name in {} at line {line_no}",
                path.display()
            ));
        }
        let value = parse_env_value(raw_val, path, line_no)?;
        vars.insert(key.to_owned(), value);
    }
    Ok(vars)
}

fn parse_env_value(raw: &str, path: &Path, line_no: usize) -> Result<String, String> {
    let trimmed = raw.trim_start();
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some((val, tail)) = rest.split_once('\'') else {
            return Err(format!(
                "unterminated quote in {} at line {line_no}",
                path.display()
            ));
        };
        let tail = tail.trim_start();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err(format!(
                "unexpected trailing characters in {} at line {line_no}",
                path.display()
            ));
        }
        return Ok(val.to_owned());
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        let mut closed = false;
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    closed = true;
                    break;
                }
                '\\' => {
                    let Some(esc) = chars.next() else {
                        return Err(format!(
                            "unterminated escape in {} at line {line_no}",
                            path.display()
                        ));
                    };
                    match esc {
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        '"' | '\\' | '$' | '`' => out.push(esc),
                        other => {
                            out.push('\\');
                            out.push(other);
                        }
                    }
                }
                other => out.push(other),
            }
        }
        if !closed {
            return Err(format!(
                "unterminated quote in {} at line {line_no}",
                path.display()
            ));
        }
        let tail = chars.as_str().trim_start();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err(format!(
                "unexpected trailing characters in {} at line {line_no}",
                path.display()
            ));
        }
        return Ok(out);
    }
    if trimmed.starts_with('#') {
        return Ok(String::new());
    }
    let mut end = trimmed.len();
    for (i, ch) in trimmed.char_indices() {
        if ch == '#' && i > 0 && trimmed.as_bytes()[i - 1].is_ascii_whitespace() {
            end = i;
            break;
        }
    }
    Ok(trimmed[..end].trim_end().to_owned())
}
