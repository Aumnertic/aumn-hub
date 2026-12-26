//! Pre-Storage Secret & PII Redactor (`PiiSecretRedactor`).
//!
//! Scrubs leaked API credentials, private keys, JWTs, payment card numbers (verified via Luhn
//! checksum), Mainland China 18-digit Resident IDs (verified via ISO 7064 Mod 11-2 check digit),
//! and sensitive phone/token patterns BEFORE persistence into SQLite WAL `inbox_events` and FTS5:
//! - Emits deterministic 8-hex-char SHA-256 Correlation Tags (`[REDACTED:GITHUB_PAT:a1b2c3d4]`)
//!   so operators can tell whether two alerts leaked the *same* token without storing cleartext;
//! - Preserves surrounding UTF-8 / CJK scalars and recursively sanitizes `meta` & `raw_json`
//!   JSON trees so scrubbed `raw_json` always remains 100% valid JSON!

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::types::NewEvent;

/// Operating mode of the pre-storage [`PiiSecretRedactor`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    /// Scrubs high-risk secrets (API keys, private keys, JWTs, bearer tokens) AND verified PII
    /// (Luhn payment cards, ISO 7064 Mod 11-2 ID cards). Enabled by default!
    #[default]
    SecretsAndVerifiedPii,
    /// Scrubs credentials, private keys, JWTs, and cloud tokens only.
    SecretsOnly,
    /// Scrubs all secrets, verified PII, AND email/mobile contact numbers aggressively.
    StrictPiiAndContacts,
    /// Disabled (passes payload through untouched).
    Disabled,
}

/// Summary of redactions applied to a text buffer or [`NewEvent`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactionReport {
    pub total_redactions: usize,
    pub by_category: BTreeMap<String, usize>,
}

impl RedactionReport {
    fn record(&mut self, category: &str) {
        self.total_redactions += 1;
        *self.by_category.entry(category.to_owned()).or_insert(0) += 1;
    }

    pub fn merge(&mut self, other: Self) {
        self.total_redactions += other.total_redactions;
        for (cat, cnt) in other.by_category {
            *self.by_category.entry(cat).or_insert(0) += cnt;
        }
    }
}

/// Stateless, deterministic pre-storage secret and PII scrubber.
#[derive(Clone, Debug)]
pub struct PiiSecretRedactor {
    pub mode: RedactionMode,
    salt: String,
}

impl Default for PiiSecretRedactor {
    fn default() -> Self {
        Self {
            mode: RedactionMode::SecretsAndVerifiedPii,
            salt: "aumn-hub-redactor-v1".into(),
        }
    }
}

impl PiiSecretRedactor {
    pub fn new(mode: RedactionMode, salt: impl Into<String>) -> Self {
        Self {
            mode,
            salt: salt.into(),
        }
    }

    /// Scrubs `event` (`title`, `body`, `meta`) and `raw_json` in place prior to WAL insertion,
    /// recording a non-sensitive `redaction_audit` summary in `event.meta` whenever findings occur.
    pub fn sanitize_inbound_before_storage(
        &self,
        event: &mut NewEvent,
        raw_json: &mut String,
    ) -> RedactionReport {
        if self.mode == RedactionMode::Disabled {
            return RedactionReport::default();
        }

        let mut total = RedactionReport::default();

        if let Some(title) = event.title.take() {
            let (clean, rep) = self.redact_str(&title);
            total.merge(rep);
            event.title = Some(clean);
        }

        let (clean_body, body_rep) = self.redact_str(&event.body);
        total.merge(body_rep);
        event.body = clean_body;

        let mut meta_report = RedactionReport::default();
        self.redact_json_map(&mut event.meta, &mut meta_report, 0);
        total.merge(meta_report);

        // Sanitize `raw_json`: if valid JSON, scrub all string leaves and re-serialize cleanly so
        // quotes/escapes can never be broken; otherwise scrub as raw text.
        if !raw_json.is_empty() {
            if let Ok(mut parsed) = serde_json::from_str::<Value>(raw_json) {
                let mut raw_rep = RedactionReport::default();
                self.redact_json_value(&mut parsed, &mut raw_rep, 0);
                if raw_rep.total_redactions > 0
                    && let Ok(reencoded) = serde_json::to_string(&parsed)
                {
                    *raw_json = reencoded;
                }
            } else {
                let (clean_raw, raw_rep) = self.redact_str(raw_json);
                if raw_rep.total_redactions > 0 {
                    *raw_json = clean_raw;
                }
            }
        }

        if total.total_redactions > 0 {
            event.meta.insert(
                "redaction_audit".into(),
                json!({
                    "total_redactions": total.total_redactions,
                    "categories": total.by_category,
                }),
            );
        }

        total
    }

    fn redact_json_map(&self, map: &mut Map<String, Value>, rep: &mut RedactionReport, depth: usize) {
        if depth > 16 {
            return;
        }
        for (k, v) in map.iter_mut() {
            if k == "redaction_audit" {
                continue;
            }
            if is_sensitive_key_name(k)
                && let Value::String(secret_val) = v
                && !secret_val.is_empty()
                && !secret_val.starts_with("[REDACTED:")
            {
                *secret_val = self.placeholder("SECRET_FIELD", secret_val);
                rep.record("SECRET_FIELD");
                continue;
            }
            self.redact_json_value(v, rep, depth + 1);
        }
    }

    fn redact_json_value(&self, val: &mut Value, rep: &mut RedactionReport, depth: usize) {
        if depth > 16 {
            return;
        }
        match val {
            Value::String(s) => {
                let (clean, sub_rep) = self.redact_str(s);
                if sub_rep.total_redactions > 0 {
                    *s = clean;
                    rep.merge(sub_rep);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    self.redact_json_value(item, rep, depth + 1);
                }
            }
            Value::Object(map) => self.redact_json_map(map, rep, depth + 1),
            _ => {}
        }
    }

    /// Scrubs all configured secret and PII patterns in `input`, returning `(redacted_text, report)`.
    pub fn redact_str(&self, input: &str) -> (String, RedactionReport) {
        if self.mode == RedactionMode::Disabled || input.is_empty() {
            return (input.to_owned(), RedactionReport::default());
        }

        let mut report = RedactionReport::default();
        // Stage 1: Multi-line PEM Private Key blocks (`-----BEGIN ... PRIVATE KEY----- ... -----END ...-----`)
        let after_pem = self.scrub_pem_blocks(input, &mut report);

        // Stage 2: Token-level scan preserving exact intervening whitespace and punctuation
        let mut out = String::with_capacity(after_pem.len());
        let mut cursor = 0usize;
        let bytes = after_pem.as_bytes();

        while cursor < bytes.len() {
            // Handle `Authorization: Bearer <token>` or `Bearer <token>` patterns
            if let Some((consumed, replacement, cat)) = self.try_match_bearer(&after_pem[cursor..]) {
                out.push_str(&replacement);
                report.record(cat);
                cursor += consumed;
                continue;
            }

            let ch = after_pem[cursor..].chars().next().unwrap();
            if is_token_delimiter(ch) {
                out.push(ch);
                cursor += ch.len_utf8();
                continue;
            }

            let start = cursor;
            while cursor < bytes.len() {
                let c = after_pem[cursor..].chars().next().unwrap();
                if is_token_delimiter(c) {
                    break;
                }
                cursor += c.len_utf8();
            }
            let raw_token = &after_pem[start..cursor];
            out.push_str(&self.scrub_single_token(raw_token, &mut report));
        }

        // Stage 3: Spaced/hyphenated Credit Card spans (`4111 1111 1111 1111` or `4111-1111-1111-1111`)
        let final_text = if matches!(
            self.mode,
            RedactionMode::SecretsAndVerifiedPii | RedactionMode::StrictPiiAndContacts
        ) {
            self.scrub_spaced_luhn_cards(&out, &mut report)
        } else {
            out
        };

        (final_text, report)
    }

    fn scrub_pem_blocks(&self, input: &str, report: &mut RedactionReport) -> String {
        const BEGIN_MARKER: &str = "-----BEGIN ";
        const KEY_MARKER: &str = "PRIVATE KEY-----";
        if !input.contains(BEGIN_MARKER) || !input.contains(KEY_MARKER) {
            return input.to_owned();
        }
        let mut out = String::with_capacity(input.len());
        let mut rest = input;

        while let Some(start) = rest.find(BEGIN_MARKER) {
            let candidate = &rest[start..];
            let first_line_end = candidate.find('\n').unwrap_or(candidate.len());
            if candidate[..first_line_end].contains(KEY_MARKER)
                && let Some(end_marker_pos) = candidate.find("-----END ")
            {
                let tail = &candidate[end_marker_pos..];
                let end_offset = tail
                    .find("-----")
                    .and_then(|_| tail[9..].find("-----").map(|p| 9 + p + 5))
                    .unwrap_or(tail.len());
                let full_pem = &candidate[..end_marker_pos + end_offset];
                out.push_str(&rest[..start]);
                out.push_str(&self.placeholder("PEM_PRIVATE_KEY", full_pem));
                report.record("PEM_PRIVATE_KEY");
                rest = &candidate[end_marker_pos + end_offset..];
                continue;
            }
            out.push_str(&rest[..start + BEGIN_MARKER.len()]);
            rest = &rest[start + BEGIN_MARKER.len()..];
        }
        out.push_str(rest);
        out
    }

    fn try_match_bearer(&self, tail: &str) -> Option<(usize, String, &'static str)> {
        let prefix = "bearer ";
        if tail.len() <= prefix.len() || !tail.is_char_boundary(prefix.len()) {
            return None;
        }
        if !tail[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return None;
        }
        let after = &tail[prefix.len()..];
        let tok_len = after
            .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | ']'))
            .unwrap_or(after.len());
        let secret = &after[..tok_len];
        if secret.len() < 16 || secret.starts_with("[REDACTED:") {
            return None;
        }
        let rep = format!(
            "{}{}",
            &tail[..prefix.len()],
            self.placeholder("BEARER_TOKEN", secret)
        );
        Some((prefix.len() + tok_len, rep, "BEARER_TOKEN"))
    }

    fn scrub_single_token(&self, raw_token: &str, report: &mut RedactionReport) -> String {
        if raw_token.contains("[REDACTED:") {
            return raw_token.to_owned();
        }
        // Handle `key=secret` pairs like `api_key=sk-123456...` or `token=ghp_...`
        if let Some((k, v)) = raw_token.split_once('=')
            && !k.is_empty()
            && !v.is_empty()
        {
            if is_sensitive_key_name(k) && v.len() >= 8 {
                report.record("KV_SECRET");
                return format!("{k}={}", self.placeholder("KV_SECRET", v));
            }
            let scrubbed_v = self.scrub_core_value(v, report);
            if scrubbed_v != v {
                return format!("{k}={scrubbed_v}");
            }
        }
        self.scrub_core_value(raw_token, report)
    }

    fn scrub_core_value(&self, token: &str, report: &mut RedactionReport) -> String {
        let trim_chars = ['.', ',', ':', ';', '(', ')', '[', ']', '<', '>', '"', '\''];
        let start_trim = token.trim_start_matches(trim_chars);
        let leading_len = token.len() - start_trim.len();
        let core = start_trim.trim_end_matches(trim_chars);
        if core.is_empty() {
            return token.to_owned();
        }
        let trailing = &start_trim[core.len()..];
        let leading = &token[..leading_len];

        if let Some(cat) = detect_secret_token_category(core) {
            report.record(cat);
            return format!("{leading}{}{trailing}", self.placeholder(cat, core));
        }

        if matches!(
            self.mode,
            RedactionMode::SecretsAndVerifiedPii | RedactionMode::StrictPiiAndContacts
        ) {
            if is_valid_cn_resident_id_18(core) {
                report.record("CN_RESIDENT_ID");
                return format!("{leading}{}{trailing}", self.placeholder("CN_RESIDENT_ID", core));
            }
            if is_valid_luhn_card(core) {
                report.record("PAYMENT_CARD");
                return format!("{leading}{}{trailing}", self.placeholder("PAYMENT_CARD", core));
            }
        }

        if self.mode == RedactionMode::StrictPiiAndContacts {
            if is_cn_mobile_number(core) {
                report.record("CN_MOBILE");
                return format!("{leading}{}{trailing}", self.placeholder("CN_MOBILE", core));
            }
            if looks_like_email_address(core) {
                report.record("EMAIL_PII");
                return format!("{leading}{}{trailing}", self.placeholder("EMAIL_PII", core));
            }
        }

        token.to_owned()
    }

    fn scrub_spaced_luhn_cards(&self, input: &str, report: &mut RedactionReport) -> String {
        // Scan runs of `[0-9 -]` with 13..=19 digits and 1..=3 separators (` ` or `-`)
        let bytes = input.as_bytes();
        let mut out = String::with_capacity(input.len());
        let mut i = 0;

        while i < bytes.len() {
            if bytes[i].is_ascii_digit() {
                let mut end = i;
                let mut digit_count = 0usize;
                let mut sep_count = 0usize;
                while end < bytes.len()
                    && (bytes[end].is_ascii_digit() || matches!(bytes[end], b' ' | b'-'))
                {
                    if bytes[end].is_ascii_digit() {
                        digit_count += 1;
                    } else {
                        sep_count += 1;
                    }
                    if digit_count > 19 || sep_count > 4 {
                        break;
                    }
                    end += 1;
                }
                let candidate = input[i..end].trim_end_matches([' ', '-']);
                let cand_len = candidate.len();
                let compact_digits: String =
                    candidate.chars().filter(char::is_ascii_digit).collect();
                if (13..=19).contains(&compact_digits.len())
                    && candidate.contains([' ', '-'])
                    && is_valid_luhn_card(&compact_digits)
                {
                    out.push_str(&self.placeholder("PAYMENT_CARD", &compact_digits));
                    report.record("PAYMENT_CARD");
                    i += cand_len;
                    continue;
                }
            }
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn placeholder(&self, category: &str, raw_secret: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(self.salt.as_bytes());
        hasher.update([0u8]);
        hasher.update(category.as_bytes());
        hasher.update([0u8]);
        hasher.update(raw_secret.as_bytes());
        let tag = hex::encode(hasher.finalize());
        format!("[REDACTED:{category}:{}]", &tag[..8])
    }
}

fn is_token_delimiter(ch: char) -> bool {
    ch.is_whitespace()
        || matches!(
            ch,
            '"' | '\'' | ',' | ';' | '(' | ')' | '[' | ']' | '{' | '}'
                | '，' | '。' | '；' | '：' | '！' | '？' | '、' | '（' | '）' | '【' | '】' | '《' | '》' | '“' | '”'
        )
}

fn is_sensitive_key_name(key: &str) -> bool {
    let lower = key.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "client_secret"
            | "api_key"
            | "apikey"
            | "access_token"
            | "refresh_token"
            | "private_key"
            | "signing_secret"
            | "authorization"
    )
}

fn detect_secret_token_category(tok: &str) -> Option<&'static str> {
    if (tok.starts_with("ghp_")
        || tok.starts_with("gho_")
        || tok.starts_with("ghu_")
        || tok.starts_with("ghs_")
        || tok.starts_with("ghr_"))
        && tok.len() >= 30
        && tok[4..].bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Some("GITHUB_PAT");
    }
    if tok.starts_with("github_pat_") && tok.len() >= 40 {
        return Some("GITHUB_FINE_PAT");
    }
    if (tok.starts_with("xoxb-")
        || tok.starts_with("xoxp-")
        || tok.starts_with("xoxa-")
        || tok.starts_with("xapp-"))
        && tok.len() >= 24
    {
        return Some("SLACK_TOKEN");
    }
    if (tok.starts_with("AKIA") || tok.starts_with("ASIA"))
        && tok.len() == 20
        && tok.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return Some("AWS_ACCESS_KEY");
    }
    if tok.starts_with("AIza")
        && tok.len() == 39
        && tok.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Some("GCP_API_KEY");
    }
    if (tok.starts_with("sk-proj-") || tok.starts_with("sk-ant-") || tok.starts_with("sk-live-"))
        && tok.len() >= 28
    {
        return Some("LLM_OR_STRIPE_KEY");
    }
    if tok.starts_with("sk-")
        && tok.len() >= 36
        && tok[3..].bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Some("API_SECRET_KEY");
    }
    // Three-segment Base64URL JWT (`eyJ... . eyJ... . <sig>`)
    if tok.starts_with("eyJ") {
        let mut parts = tok.split('.');
        if let (Some(h), Some(p), Some(s), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
            && h.len() >= 8
            && p.starts_with("eyJ")
            && p.len() >= 10
            && s.len() >= 16
        {
            return Some("JWT_TOKEN");
        }
    }
    None
}

/// Validates 13..=19 digit payment card numbers using the ISO/IEC 7812 Luhn checksum
/// (rejecting all-zero/constant runs).
pub fn is_valid_luhn_card(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let first = digits.as_bytes()[0];
    // Major IIN prefixes: 3 (Amex/JCB), 4 (Visa), 5 (Mastercard), 6 (UnionPay/Discover)
    if !matches!(first, b'3'..=b'6') || digits.bytes().all(|b| b == first) {
        return false;
    }

    let mut sum = 0u32;
    let mut double = false;
    for b in digits.bytes().rev() {
        let mut d = u32::from(b - b'0');
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
    }
    sum % 10 == 0
}

/// Validates 18-character Mainland China Resident ID numbers (`GB 11643-1999` / ISO 7064 Mod 11-2)
/// including plausible province prefix (`11..=83`), birth year (`1900..=2099`), and check digit.
pub fn is_valid_cn_resident_id_18(s: &str) -> bool {
    if s.len() != 18 {
        return false;
    }
    let b = s.as_bytes();
    if !b[..17].iter().all(u8::is_ascii_digit) {
        return false;
    }
    if !(b[17].is_ascii_digit() || matches!(b[17], b'X' | b'x')) {
        return false;
    }
    let prov: u8 = (b[0] - b'0') * 10 + (b[1] - b'0');
    if !(11..=83).contains(&prov) {
        return false;
    }
    let year: u16 = u16::from(b[6] - b'0') * 1000
        + u16::from(b[7] - b'0') * 100
        + u16::from(b[8] - b'0') * 10
        + u16::from(b[9] - b'0');
    let month: u8 = (b[10] - b'0') * 10 + (b[11] - b'0');
    let day: u8 = (b[12] - b'0') * 10 + (b[13] - b'0');
    if !(1900..=2099).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }

    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK_CHARS: [u8; 11] = [b'1', b'0', b'X', b'9', b'8', b'7', b'6', b'5', b'4', b'3', b'2'];
    let sum: u32 = b[..17]
        .iter()
        .zip(WEIGHTS)
        .map(|(&digit, w)| u32::from(digit - b'0') * w)
        .sum();
    let expected = CHECK_CHARS[(sum % 11) as usize];
    b[17].to_ascii_uppercase() == expected
}

fn is_cn_mobile_number(s: &str) -> bool {
    let core = s.strip_prefix("+86").or_else(|| s.strip_prefix("86-")).unwrap_or(s);
    core.len() == 11
        && core.as_bytes()[0] == b'1'
        && matches!(core.as_bytes()[1], b'3'..=b'9')
        && core.bytes().all(|b| b.is_ascii_digit())
}

fn looks_like_email_address(s: &str) -> bool {
    let Some((local, domain)) = s.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && domain.contains('.')
        && !domain.starts_with('.')
        && !domain.ends_with('.')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_github_pat_jwt_pem_luhn_card_and_cn_id_without_false_positive_snowflakes() {
        let redactor = PiiSecretRedactor::default();
        // Valid GB 11643-1999 test ID: 11010519491231002X
        // Valid Visa Luhn test number: 4111 1111 1111 1111
        // Non-Luhn 18-digit order snowflake: 999999202612250001 (must NOT be redacted!)
        let text = concat!(
            "告警：发现泄露 token ghp_1234567890abcdefghijklmnopqrstuvwx 与 AWS AKIAIOSFODNN7EXAMPLE，\n",
            "身份证 11010519491231002X，测试卡号 4111 1111 1111 1111，正常订单号 999999202612250001。\n",
            "-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----"
        );

        let (scrubbed, report) = redactor.redact_str(text);
        assert_eq!(report.total_redactions, 5);
        assert!(!scrubbed.contains("ghp_1234567890"));
        assert!(!scrubbed.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!scrubbed.contains("11010519491231002X"));
        assert!(!scrubbed.contains("4111 1111 1111 1111"));
        assert!(!scrubbed.contains("MIIBOgIBAAJBA"));
        // Normal 18-digit order ID and Chinese context remain intact!
        assert!(scrubbed.contains("正常订单号 999999202612250001"));
        assert!(scrubbed.contains("[REDACTED:GITHUB_PAT:"));
        assert!(scrubbed.contains("[REDACTED:PEM_PRIVATE_KEY:"));
    }
}
