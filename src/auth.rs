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

#[derive(Clone, Copy)]
pub enum Scope {
    Reader,
    Webhook(&'static str),
}

#[derive(Clone, Copy)]
pub(crate) struct LocalSocket;

#[derive(Clone)]
pub struct Auth {
    tokens: Arc<[([u8; 32], Scope)]>,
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
                let scope = match entry.scope.as_str() {
                    "reader" => Scope::Reader,
                    value => {
                        let source = value
                            .strip_prefix("webhook:")
                            .and_then(|name| SOURCES.iter().copied().find(|source| *source == name))
                            .ok_or_else(|| format!("Unknown token scope {value}"))?;
                        if matches!(source, "feishu" | "slack") {
                            return Err(format!(
                                "Configure {source} native signature verification"
                            ));
                        }
                        Scope::Webhook(source)
                    }
                };
                let secret = read_secret(&entry.env)?;
                if !secret
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() && byte != b',')
                {
                    return Err(format!(
                        "{} must contain a single HTTP Bearer credential",
                        entry.env
                    ));
                }
                Ok((scope, secret))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut auth = Self::new(tokens)?;
        auth.slack_secret = config
            .slack
            .as_ref()
            .map(|slack| read_secret(&slack.signing_secret_env).map(Arc::from))
            .transpose()?;
        if let Some(feishu) = &config.feishu {
            auth.feishu = Some(FeishuAuth {
                token: read_secret(&feishu.verification_token_env)?.into(),
                encrypt_key: read_secret(&feishu.encrypt_key_env)?.into(),
            });
        }
        Ok(auth)
    }

    pub fn new(
        tokens: impl IntoIterator<Item = (Scope, String)>,
    ) -> std::result::Result<Self, String> {
        let mut entries = Vec::new();
        for (scope, secret) in tokens {
            if secret.is_empty() {
                return Err("Bearer credentials must be nonempty".into());
            }
            let digest = hash(secret.as_bytes());
            if entries.iter().any(|(existing, _)| equal(&digest, existing)) {
                return Err("Each token must have a distinct credential".into());
            }
            entries.push((digest, scope));
        }
        Ok(Self {
            tokens: entries.into(),
            slack_secret: None,
            feishu: None,
        })
    }

    fn bearer_scope(&self, headers: &HeaderMap) -> Result<Scope> {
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
        let mut scope = None;
        for (expected, candidate) in self.tokens.iter() {
            if equal(&digest, expected) {
                scope = Some(*candidate);
            }
        }
        scope.ok_or_else(Error::unauthorized)
    }

    pub(crate) fn webhook(&self, source: &str, headers: &HeaderMap) -> Result<()> {
        match self.bearer_scope(headers)? {
            Scope::Webhook(allowed) if allowed == source => Ok(()),
            _ => Err(Error::forbidden()),
        }
    }
}

pub(crate) struct Reader {
    pub local: bool,
}

impl FromRequestParts<AppState> for Reader {
    type Rejection = Error;

    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self> {
        let local = parts.extensions.get::<LocalSocket>().is_some();
        if local && !parts.headers.contains_key(header::AUTHORIZATION) {
            return Ok(Self { local });
        }
        match state.auth.bearer_scope(&parts.headers)? {
            Scope::Reader => Ok(Self { local }),
            _ => Err(Error::forbidden()),
        }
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

fn read_secret(name: &str) -> std::result::Result<String, String> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err("Invalid secret environment variable name".into());
    }
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("Required environment variable {name} is missing or empty"))
}
