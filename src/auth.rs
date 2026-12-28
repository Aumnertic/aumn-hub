use std::sync::Arc;

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, header, request::Parts},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{
    AppState,
    config::Config,
    error::{Error, Result},
    types::SOURCES,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Permissions {
    pub read: bool,
    pub mcp: bool,
    pub conversations_write: bool,
    pub cursors_write: bool,
}

impl Permissions {
    pub const READ_ONLY: Self = Self {
        read: true,
        mcp: true,
        conversations_write: false,
        cursors_write: false,
    };

    pub const READ_WRITE: Self = Self {
        read: true,
        mcp: true,
        conversations_write: true,
        cursors_write: true,
    };

    pub fn parse_list(items: &[String]) -> std::result::Result<Self, String> {
        if items.is_empty() {
            return Err("Token permissions must not be empty".into());
        }
        let mut perms = Self {
            read: false,
            mcp: false,
            conversations_write: false,
            cursors_write: false,
        };
        for item in items {
            let slot = match item.as_str() {
                "read" => &mut perms.read,
                "mcp" => &mut perms.mcp,
                "conversations:write" => &mut perms.conversations_write,
                "cursors:write" => &mut perms.cursors_write,
                other => return Err(format!("Unknown token permission {other}")),
            };
            if *slot {
                return Err(format!("Duplicate token permission {item}"));
            }
            *slot = true;
        }
        Ok(perms)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Transports {
    pub uds: bool,
    pub tcp: bool,
}

impl Transports {
    pub const ALL: Self = Self {
        uds: true,
        tcp: true,
    };
    pub const UDS_ONLY: Self = Self {
        uds: true,
        tcp: false,
    };
    pub const TCP_ONLY: Self = Self {
        uds: false,
        tcp: true,
    };

    pub fn allows(self, local: bool) -> bool {
        if local { self.uds } else { self.tcp }
    }

    pub fn parse_list(items: &[String]) -> std::result::Result<Self, String> {
        if items.is_empty() {
            return Err("Token transports must not be empty".into());
        }
        let mut transports = Self {
            uds: false,
            tcp: false,
        };
        for item in items {
            let slot = match item.as_str() {
                "uds" => &mut transports.uds,
                "tcp" => &mut transports.tcp,
                other => return Err(format!("Unknown token transport {other}")),
            };
            if *slot {
                return Err(format!("Duplicate token transport {item}"));
            }
            *slot = true;
        }
        Ok(transports)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    ReadWrite,
    Reader,
    Custom(Permissions),
    Webhook(&'static str),
}

impl Scope {
    pub fn parse(value: &str) -> std::result::Result<Self, String> {
        match value {
            "readwrite" => Ok(Self::ReadWrite),
            "reader" | "readonly" => Ok(Self::Reader),
            other => {
                let source = other
                    .strip_prefix("webhook:")
                    .and_then(|name| SOURCES.iter().copied().find(|source| *source == name))
                    .ok_or_else(|| format!("Unknown token scope {other}"))?;
                if matches!(source, "feishu" | "slack") {
                    return Err(format!("Configure {source} native signature verification"));
                }
                Ok(Self::Webhook(source))
            }
        }
    }

    pub fn permissions(self) -> Option<Permissions> {
        match self {
            Self::ReadWrite => Some(Permissions::READ_WRITE),
            Self::Reader => Some(Permissions::READ_ONLY),
            Self::Custom(perms) => Some(perms),
            Self::Webhook(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenGrant {
    pub scope: Scope,
    pub transports: Transports,
}

impl TokenGrant {
    pub const fn new(scope: Scope) -> Self {
        Self {
            scope,
            transports: Transports::ALL,
        }
    }

    pub const fn with_transports(scope: Scope, transports: Transports) -> Self {
        Self { scope, transports }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LocalSocket;

#[derive(Clone)]
pub struct Auth {
    tokens: Arc<[([u8; 32], TokenGrant)]>,
    pub(crate) slack_secret: Option<Arc<str>>,
    pub(crate) feishu: Option<FeishuAuth>,
}

#[derive(Clone)]
pub(crate) struct FeishuAuth {
    pub token: Arc<str>,
    pub encrypt_key: Arc<str>,
}

impl Auth {
    pub fn from_config(config: &Config) -> std::result::Result<Self, String> {
        let tokens = config
            .tokens
            .iter()
            .map(|entry| {
                let grant = entry.resolve_grant()?;
                let secret = config.lookup_secret(&entry.env)?;
                if !secret
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b',')
                {
                    return Err(format!(
                        "{} must contain a single HTTP Bearer credential",
                        entry.env
                    ));
                }
                Ok((grant, secret))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut auth = Self::from_grants(tokens)?;
        auth.slack_secret = config
            .slack
            .as_ref()
            .map(|slack| {
                config
                    .lookup_secret(&slack.signing_secret_env)
                    .map(Arc::from)
            })
            .transpose()?;
        if let Some(feishu) = &config.feishu {
            auth.feishu = Some(FeishuAuth {
                token: config.lookup_secret(&feishu.verification_token_env)?.into(),
                encrypt_key: config.lookup_secret(&feishu.encrypt_key_env)?.into(),
            });
        }
        Ok(auth)
    }

    pub fn new(
        tokens: impl IntoIterator<Item = (Scope, String)>,
    ) -> std::result::Result<Self, String> {
        Self::from_grants(
            tokens
                .into_iter()
                .map(|(scope, secret)| (TokenGrant::new(scope), secret)),
        )
    }

    pub fn from_grants(
        tokens: impl IntoIterator<Item = (TokenGrant, String)>,
    ) -> std::result::Result<Self, String> {
        let mut entries = Vec::new();
        for (grant, secret) in tokens {
            if secret.is_empty() {
                return Err("Bearer credentials must be nonempty".into());
            }
            let digest = hash(secret.as_bytes());
            if entries.iter().any(|(existing, _)| equal(&digest, existing)) {
                return Err("Each token must have a distinct credential".into());
            }
            entries.push((digest, grant));
        }
        Ok(Self {
            tokens: entries.into(),
            slack_secret: None,
            feishu: None,
        })
    }

    fn bearer_grant(&self, headers: &HeaderMap) -> Result<TokenGrant> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let token = values
            .next()
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("bearer"))
            .map(|(_, token)| token.trim())
            .filter(|token| !token.is_empty() && values.next().is_none())
            .ok_or_else(Error::unauthorized)?;

        let digest = hash(token.as_bytes());
        let mut grant = None;
        for (expected, candidate) in self.tokens.iter() {
            if equal(&digest, expected) {
                grant = Some(*candidate);
            }
        }
        grant.ok_or_else(Error::unauthorized)
    }

    pub(crate) fn webhook(&self, source: &str, headers: &HeaderMap, local: bool) -> Result<()> {
        let grant = self.bearer_grant(headers)?;
        if !grant.transports.allows(local) {
            return Err(Error::forbidden());
        }
        match grant.scope {
            Scope::Webhook(allowed) if allowed == source => Ok(()),
            _ => Err(Error::forbidden()),
        }
    }

    pub(crate) fn client(&self, headers: &HeaderMap, local: bool) -> Result<Permissions> {
        let grant = self.bearer_grant(headers)?;
        if !grant.transports.allows(local) {
            return Err(Error::forbidden());
        }
        grant.scope.permissions().ok_or_else(Error::forbidden)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct ClientAuth(pub Permissions);

impl ClientAuth {
    pub fn require_read(self) -> Result<()> {
        self.0.read.then_some(()).ok_or_else(Error::forbidden)
    }

    pub fn require_mcp(self) -> Result<()> {
        self.0.mcp.then_some(()).ok_or_else(Error::forbidden)
    }

    pub fn require_conversations_write(self) -> Result<()> {
        self.0
            .conversations_write
            .then_some(())
            .ok_or_else(Error::forbidden)
    }

    pub fn require_cursors_write(self) -> Result<()> {
        self.0
            .cursors_write
            .then_some(())
            .ok_or_else(Error::forbidden)
    }
}

impl FromRequestParts<AppState> for ClientAuth {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self> {
        let local = parts.extensions.get::<LocalSocket>().is_some();
        Ok(Self(state.auth.client(&parts.headers, local)?))
    }
}

pub(crate) fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn equal(left: &[u8; 32], right: &[u8; 32]) -> bool {
    bool::from(left.ct_eq(right))
}

pub(crate) fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}
