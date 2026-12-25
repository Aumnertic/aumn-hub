use std::sync::Arc;

use axum::{
    extract::FromRequestParts,
    http::{HeaderMap, header, request::Parts},
};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use subtle::{Choice, ConstantTimeEq};

use crate::{
    AppState,
    config::Config,
    error::{Error, Result},
    types::SOURCES,
};

/// Default maximum clock skew permitted for signed webhook timestamps (5 minutes).
pub const DEFAULT_WEBHOOK_SKEW_SECS: u64 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scope {
    Reader,
    Webhook(&'static str),
}

#[derive(Clone, Copy)]
pub(crate) struct LocalSocket;

#[derive(Clone, Default)]
pub struct NativeConnectorSecrets {
    pub github_secret: Option<Arc<str>>,
    pub linear_secret: Option<Arc<str>>,
    pub jira_secret: Option<Arc<str>>,
    pub telegram_secret: Option<Arc<str>>,
    pub matrix_secret: Option<Arc<str>>,
}

#[derive(Clone)]
pub struct Auth {
    tokens: Arc<[([u8; 32], Scope)]>,
    pub(crate) slack_secret: Option<Arc<str>>,
    pub(crate) feishu: Option<FeishuAuth>,
    pub(crate) native_ext: NativeConnectorSecrets,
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
        auth.native_ext = NativeConnectorSecrets {
            github_secret: optional_env_secret("AUMN_HUB_GITHUB_WEBHOOK_SECRET"),
            linear_secret: optional_env_secret("AUMN_HUB_LINEAR_WEBHOOK_SECRET"),
            jira_secret: optional_env_secret("AUMN_HUB_JIRA_WEBHOOK_SECRET"),
            telegram_secret: optional_env_secret("AUMN_HUB_TELEGRAM_SECRET_TOKEN"),
            matrix_secret: optional_env_secret("AUMN_HUB_MATRIX_HS_TOKEN"),
        };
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
            native_ext: NativeConnectorSecrets::default(),
        })
    }

    pub fn with_native_secrets(mut self, secrets: NativeConnectorSecrets) -> Self {
        self.native_ext = secrets;
        self
    }

    pub(crate) fn bearer_scope(&self, headers: &HeaderMap) -> Result<Scope> {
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
        let mut matched_idx = 0usize;
        let mut found = Choice::from(0u8);
        for (idx, (expected, _)) in self.tokens.iter().enumerate() {
            let eq = digest.ct_eq(expected);
            // Branchless index selection using subtle::Choice mask so scan time is independent
            // of which token slot matched.
            let mask = usize::from(eq.unwrap_u8()).wrapping_neg();
            matched_idx = (matched_idx & !mask) | (idx & mask);
            found |= eq;
        }
        if bool::from(found) {
            Ok(self.tokens[matched_idx].1)
        } else {
            Err(Error::unauthorized())
        }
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

/// Constant-time string equality check that protects both content and exact byte length.
pub fn constant_time_str_eq(left: &str, right: &str) -> bool {
    let left_hash = hash(left.as_bytes());
    let right_hash = hash(right.as_bytes());
    let len_eq = (left.len() as u64).ct_eq(&(right.len() as u64));
    let digest_eq = left_hash.ct_eq(&right_hash);
    bool::from(len_eq & digest_eq)
}

/// Decodes a 64-character ASCII hex digest into 32 bytes without secret-dependent early exits.
fn decode_hex_32_ct(hex_str: &str) -> ([u8; 32], Choice) {
    let bytes = hex_str.as_bytes();
    let len_ok = (bytes.len() as u64).ct_eq(&64u64);
    let mut out = [0u8; 32];
    let mut all_valid = 1u8;

    for i in 0..32 {
        let hi_b = bytes.get(i * 2).copied().unwrap_or(b'g');
        let lo_b = bytes.get(i * 2 + 1).copied().unwrap_or(b'g');
        let (hi, hi_ok) = hex_nibble(hi_b);
        let (lo, lo_ok) = hex_nibble(lo_b);
        out[i] = (hi << 4) | lo;
        all_valid &= hi_ok & lo_ok;
    }

    (out, len_ok & Choice::from(all_valid))
}

#[inline]
fn hex_nibble(byte: u8) -> (u8, u8) {
    match byte {
        b'0'..=b'9' => (byte - b'0', 1),
        b'a'..=b'f' => (byte - b'a' + 10, 1),
        b'A'..=b'F' => (byte - b'A' + 10, 1),
        _ => (0, 0),
    }
}

/// Computes `HMAC-SHA256(secret, concat(segments))` and compares it in constant time against
/// `candidate_hex` (optionally prefixed with `expected_prefix` such as `"sha256="` or `"v0="`).
pub fn verify_hmac_sha256_hex(
    secret: &[u8],
    segments: &[&[u8]],
    candidate_header: &str,
    expected_prefix: Option<&str>,
) -> bool {
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
        return false;
    };
    for seg in segments {
        mac.update(seg);
    }
    let expected: [u8; 32] = mac.finalize().into_bytes().into();

    let trimmed = candidate_header.trim();
    let (hex_part, prefix_ok) = match expected_prefix {
        Some(prefix) => match strip_ascii_case_insensitive_prefix(trimmed, prefix) {
            Some(rest) => (rest, Choice::from(1u8)),
            None => (trimmed, Choice::from(0u8)),
        },
        None => (trimmed, Choice::from(1u8)),
    };

    let (decoded, hex_ok) = decode_hex_32_ct(hex_part);
    let mac_ok = expected.ct_eq(&decoded);
    bool::from(prefix_ok & hex_ok & mac_ok)
}

/// Computes `SHA-256(concat(segments))` and compares it in constant time against `candidate_hex`.
pub fn verify_sha256_hex(segments: &[&[u8]], candidate_hex: &str) -> bool {
    let mut sha = Sha256::new();
    for seg in segments {
        sha.update(seg);
    }
    let expected: [u8; 32] = sha.finalize().into();
    let (decoded, hex_ok) = decode_hex_32_ct(candidate_hex.trim());
    let digest_ok = expected.ct_eq(&decoded);
    bool::from(hex_ok & digest_ok)
}

fn strip_ascii_case_insensitive_prefix<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    if text.len() < prefix.len() || !text.is_char_boundary(prefix.len()) {
        return None;
    }
    let (head, tail) = text.split_at(prefix.len());
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

/// Validates a webhook request timestamp (expressed either in Unix epoch seconds or milliseconds)
/// against `now_ms`, rejecting stale or future-skewed deliveries outside `max_skew_secs`.
pub fn verify_timestamp_window(raw_ts: &str, now_ms: i64, max_skew_secs: u64) -> bool {
    let Ok(parsed) = raw_ts.trim().parse::<i64>() else {
        return false;
    };
    if parsed <= 0 {
        return false;
    }
    // Distinguish millisecond timestamps (>= 10^11, year >= 1973 in ms / year 5138 in s)
    // from second timestamps.
    let ts_ms = if parsed >= 100_000_000_000 {
        parsed
    } else {
        match parsed.checked_mul(1_000) {
            Some(v) => v,
            None => return false,
        }
    };
    let max_skew_ms = max_skew_secs.saturating_mul(1_000);
    ts_ms.abs_diff(now_ms) <= max_skew_ms
}

pub(crate) fn header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn optional_env_secret(name: &str) -> Option<Arc<str>> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(Arc::from)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_hmac_and_sha256_verifiers_handle_prefixes_and_malformed_hex() {
        let secret = b"top-secret-key";
        let mut mac = Hmac::<Sha256>::new_from_slice(secret).unwrap();
        mac.update(b"v0:1700000000:{\"ok\":true}");
        let hex_tag = hex::encode(mac.finalize().into_bytes());

        assert!(verify_hmac_sha256_hex(
            secret,
            &[b"v0:", b"1700000000", b":", b"{\"ok\":true}"],
            &format!("v0={hex_tag}"),
            Some("v0="),
        ));
        assert!(verify_hmac_sha256_hex(
            secret,
            &[b"v0:", b"1700000000", b":", b"{\"ok\":true}"],
            &format!("V0={}", hex_tag.to_ascii_uppercase()),
            Some("v0="),
        ));
        assert!(!verify_hmac_sha256_hex(
            secret,
            &[b"v0:", b"1700000000", b":", b"{\"ok\":true}"],
            &hex_tag,
            Some("v0="),
        ));
        assert!(!verify_hmac_sha256_hex(
            secret,
            &[b"v0:", b"1700000000", b":", b"{\"ok\":true}"],
            "v0=not-valid-hex",
            Some("v0="),
        ));

        let sha_hex = hex::encode(Sha256::digest(b"tsnoncekeybody"));
        assert!(verify_sha256_hex(
            &[b"ts", b"nonce", b"key", b"body"],
            &sha_hex
        ));
        assert!(!verify_sha256_hex(
            &[b"ts", b"nonce", b"key", b"body!"],
            &sha_hex
        ));
    }

    #[test]
    fn timestamp_window_accepts_seconds_and_millis_within_skew() {
        let now = 1_796_000_000_000_i64;
        assert!(verify_timestamp_window("1796000000", now, 300));
        assert!(verify_timestamp_window("1796000000000", now, 300));
        assert!(verify_timestamp_window("1795999705", now, 300));
        assert!(!verify_timestamp_window("1795999699", now, 300));
        assert!(!verify_timestamp_window("1796000301", now, 300));
        assert!(!verify_timestamp_window("invalid", now, 300));
    }
}
