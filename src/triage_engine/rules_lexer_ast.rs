//! Declarative Routing Rules DSL — Hand-Written UTF-8 Lexer, Caret Diagnostics & Typed AST.
//!
//! Example rule syntax:
//! ```text
//! rule "prod-sev1-breakglass" priority 100 enabled true
//! when source in ["github", "slack", "dingtalk"]
//!   and (body icontains_any ["SEV1", "宕机", "outage"] or meta.ci_failed == true)
//!   and not noise.auto_archive
//! then set_policy("priority"), set_sla("P0"), add_tag("break_glass"), route("hook-urgent"), boost_score(20);
//! ```

use serde::{Deserialize, Serialize};

/// 1-indexed line and column span for diagnostic reporting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Span {
    pub line: usize,
    pub col: usize,
    pub byte_offset: usize,
}

/// Structured DSL parse or static-validation error with caret context.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("line {line}, col {col}: {message}")]
pub struct DslError {
    pub line: usize,
    pub col: usize,
    pub message: String,
    pub snippet: String,
}

impl DslError {
    pub fn at(source: &str, span: Span, message: impl Into<String>) -> Self {
        let line_text = source
            .lines()
            .nth(span.line.saturating_sub(1))
            .unwrap_or("")
            .trim_end();
        let caret_pad = " ".repeat(span.col.saturating_sub(1).min(120));
        Self {
            line: span.line,
            col: span.col,
            message: message.into(),
            snippet: format!("{line_text}\n{caret_pad}^"),
        }
    }
}

/// Lexical token kinds produced by [`lex_dsl`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenKind {
    // Keywords
    Rule,
    Priority,
    Enabled,
    When,
    Then,
    Stop,
    And,
    Or,
    Not,
    In,
    Contains,
    IContains,
    ContainsAny,
    IContainsAny,
    StartsWith,
    EndsWith,
    MatchesGlob,
    Bool(bool),
    Null,

    // Literals & Identifiers
    Ident(String),
    Str(String),
    Int(i64),
    DurationMs(i64),

    // Punctuation & Operators
    LParen,
    RParen,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    EqEq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    Eof,
}

#[derive(Clone, Debug)]
pub struct Token {
    pub kind: TokenKind,
    pub span: Span,
}

/// Typed literal value in DSL expressions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "value", rename_all = "snake_case")]
pub enum DslLiteral {
    Str(String),
    Int(i64),
    Bool(bool),
    DurationMs(i64),
    Null,
    List(Vec<DslLiteral>),
}

/// Strongly-typed field reference resolved against an inbox event and its preliminary triage scores.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "field", content = "subkey", rename_all = "snake_case")]
pub enum FieldPath {
    EventId,
    Source,
    ChatType,
    ConversationId,
    ConversationTitle,
    SenderId,
    SenderName,
    SenderVip,
    Title,
    Body,
    Policy,
    UrgencyScore,
    UrgencySla,
    UrgencyBreakGlass,
    NoiseCategory,
    NoiseAutoArchive,
    NoiseConfidenceBps,
    StormNearDuplicate,
    StormSuppressed,
    StormOccurrence,
    ThreadClusterId,
    Meta(String),
}

impl FieldPath {
    pub fn from_segments(segments: &[String], source: &str, span: Span) -> std::result::Result<Self, DslError> {
        match segments {
            [single] => match single.as_str() {
                "id" | "event_id" => Ok(Self::EventId),
                "source" => Ok(Self::Source),
                "chat_type" => Ok(Self::ChatType),
                "conversation_id" | "cid" => Ok(Self::ConversationId),
                "conversation_title" => Ok(Self::ConversationTitle),
                "sender_id" => Ok(Self::SenderId),
                "sender_name" => Ok(Self::SenderName),
                "title" | "subject" => Ok(Self::Title),
                "body" | "text" => Ok(Self::Body),
                "policy" => Ok(Self::Policy),
                other => Err(DslError::at(
                    source,
                    span,
                    format!("Unknown top-level field '{other}'"),
                )),
            },
            [ns, leaf] => match (ns.as_str(), leaf.as_str()) {
                ("sender", "id") => Ok(Self::SenderId),
                ("sender", "name") => Ok(Self::SenderName),
                ("sender", "vip") => Ok(Self::SenderVip),
                ("urgency", "score") => Ok(Self::UrgencyScore),
                ("urgency", "sla") => Ok(Self::UrgencySla),
                ("urgency", "break_glass") => Ok(Self::UrgencyBreakGlass),
                ("noise", "category") => Ok(Self::NoiseCategory),
                ("noise", "auto_archive") | ("noise", "is_bulk") => Ok(Self::NoiseAutoArchive),
                ("noise", "confidence_bps") => Ok(Self::NoiseConfidenceBps),
                ("storm", "near_duplicate") => Ok(Self::StormNearDuplicate),
                ("storm", "suppressed") => Ok(Self::StormSuppressed),
                ("storm", "occurrence") => Ok(Self::StormOccurrence),
                ("thread", "cluster_id") => Ok(Self::ThreadClusterId),
                ("meta", key) if !key.is_empty() => Ok(Self::Meta(key.to_owned())),
                _ => Err(DslError::at(
                    source,
                    span,
                    format!("Unknown qualified field '{ns}.{leaf}'"),
                )),
            },
            [ns, mid, leaf] if ns == "meta" => Ok(Self::Meta(format!("{mid}.{leaf}"))),
            _ => Err(DslError::at(
                source,
                span,
                format!("Unsupported field path '{}'", segments.join(".")),
            )),
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            Self::EventId => "event_id".into(),
            Self::Source => "source".into(),
            Self::ChatType => "chat_type".into(),
            Self::ConversationId => "conversation_id".into(),
            Self::ConversationTitle => "conversation_title".into(),
            Self::SenderId => "sender.id".into(),
            Self::SenderName => "sender.name".into(),
            Self::SenderVip => "sender.vip".into(),
            Self::Title => "title".into(),
            Self::Body => "body".into(),
            Self::Policy => "policy".into(),
            Self::UrgencyScore => "urgency.score".into(),
            Self::UrgencySla => "urgency.sla".into(),
            Self::UrgencyBreakGlass => "urgency.break_glass".into(),
            Self::NoiseCategory => "noise.category".into(),
            Self::NoiseAutoArchive => "noise.auto_archive".into(),
            Self::NoiseConfidenceBps => "noise.confidence_bps".into(),
            Self::StormNearDuplicate => "storm.near_duplicate".into(),
            Self::StormSuppressed => "storm.suppressed".into(),
            Self::StormOccurrence => "storm.occurrence".into(),
            Self::ThreadClusterId => "thread.cluster_id".into(),
            Self::Meta(k) => format!("meta.{k}"),
        }
    }
}

/// Comparison and string-matching operators supported in rule predicates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompareOp {
    Eq,
    NotEq,
    Lt,
    LtEq,
    Gt,
    GtEq,
    In,
    Contains,
    IContains,
    ContainsAny,
    IContainsAny,
    StartsWith,
    EndsWith,
    MatchesGlob,
}

impl CompareOp {
    pub fn symbol(self) -> &'static str {
        match self {
            Self::Eq => "==",
            Self::NotEq => "!=",
            Self::Lt => "<",
            Self::LtEq => "<=",
            Self::Gt => ">",
            Self::GtEq => ">=",
            Self::In => "in",
            Self::Contains => "contains",
            Self::IContains => "icontains",
            Self::ContainsAny => "contains_any",
            Self::IContainsAny => "icontains_any",
            Self::StartsWith => "starts_with",
            Self::EndsWith => "ends_with",
            Self::MatchesGlob => "matches_glob",
        }
    }
}

/// Boolean AST expression tree for a routing rule's `when` clause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expr {
    ConstBool { value: bool },
    FieldTruthy { field: FieldPath },
    Compare {
        field: FieldPath,
        cmp: CompareOp,
        rhs: DslLiteral,
    },
    Not { inner: Box<Expr> },
    And { left: Box<Expr>, right: Box<Expr> },
    Or { left: Box<Expr>, right: Box<Expr> },
}

/// Side-effect free declarative triage mutation emitted by a matching rule's `then` clause.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", content = "arg", rename_all = "snake_case")]
pub enum RuleAction {
    /// Override effective policy (`"mute"`, `"digest_only"`, `"normal"`, `"priority"`).
    SetPolicy(String),
    /// Override SLA tier (`"P0"`, `"P1"`, `"P2"`, `"P3"`, `"none"`).
    SetSla(String),
    /// Override custom SLA budget duration in milliseconds (e.g. `sla_window(15m)`).
    SetSlaWindowMs(i64),
    /// Add a semantic tag (e.g. `"break_glass"`, `"security"`, `"finance"`).
    AddTag(String),
    /// Route event notification to a target consumer cursor/group (e.g. `"hook-urgent"`).
    RouteConsumer(String),
    /// Set `auto_archive` flag explicitly (`true` or `false`).
    SetAutoArchive(bool),
    /// Set `storm_suppressed` flag explicitly (`true` or `false`).
    SetStormSuppressed(bool),
    /// Add signed delta (`-100..=100`) to `urgency_score`.
    BoostScore(i32),
    /// Halt evaluation of lower-priority rules after applying this rule's actions.
    StopProcessing,
}

/// Complete parsed & validated AST for a single declarative routing rule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutingRuleAst {
    pub name: String,
    pub priority: i32,
    pub enabled: bool,
    pub condition: Expr,
    pub actions: Vec<RuleAction>,
    pub stop_after_match: bool,
}

/// Hand-written UTF-8 lexer turning DSL source text into [`Token`]s with 1-indexed line/column spans.
pub fn lex_dsl(source: &str) -> std::result::Result<Vec<Token>, DslError> {
    let mut tokens = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;

    while i < bytes.len() {
        let ch = source[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        // Whitespace
        if ch == '\n' {
            i += 1;
            line += 1;
            col = 1;
            continue;
        }
        if ch.is_whitespace() {
            i += ch_len;
            col += 1;
            continue;
        }

        // Line comments: `# ...` or `// ...`
        if ch == '#' || (ch == '/' && bytes.get(i + 1) == Some(&b'/')) {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let span = Span {
            line,
            col,
            byte_offset: i,
        };

        // Two-character comparison operators
        if let Some(&next_b) = bytes.get(i + 1) {
            let two = match (bytes[i], next_b) {
                (b'=', b'=') => Some(TokenKind::EqEq),
                (b'!', b'=') => Some(TokenKind::NotEq),
                (b'<', b'=') => Some(TokenKind::LtEq),
                (b'>', b'=') => Some(TokenKind::GtEq),
                (b'&', b'&') => Some(TokenKind::And),
                (b'|', b'|') => Some(TokenKind::Or),
                _ => None,
            };
            if let Some(kind) = two {
                tokens.push(Token { kind, span });
                i += 2;
                col += 2;
                continue;
            }
        }

        // Single-character punctuation & operators
        let single = match bytes[i] {
            b'(' => Some(TokenKind::LParen),
            b')' => Some(TokenKind::RParen),
            b'[' => Some(TokenKind::LBracket),
            b']' => Some(TokenKind::RBracket),
            b',' => Some(TokenKind::Comma),
            b';' => Some(TokenKind::Semi),
            b'.' => Some(TokenKind::Dot),
            b'<' => Some(TokenKind::Lt),
            b'>' => Some(TokenKind::Gt),
            b'!' => Some(TokenKind::Not),
            _ => None,
        };
        if let Some(kind) = single {
            tokens.push(Token { kind, span });
            i += 1;
            col += 1;
            continue;
        }

        // Quoted string literal (`"..."` or `'...'`)
        if ch == '"' || ch == '\'' {
            let quote = ch;
            i += 1;
            col += 1;
            let mut val = String::new();
            let mut closed = false;

            while i < bytes.len() {
                let c = source[i..].chars().next().unwrap();
                let c_len = c.len_utf8();
                if c == quote {
                    i += c_len;
                    col += 1;
                    closed = true;
                    break;
                }
                if c == '\\' {
                    i += 1;
                    col += 1;
                    if i >= bytes.len() {
                        break;
                    }
                    let esc = source[i..].chars().next().unwrap();
                    let esc_len = esc.len_utf8();
                    let mapped = match esc {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '\\' => '\\',
                        '"' => '"',
                        '\'' => '\'',
                        other => other,
                    };
                    val.push(mapped);
                    i += esc_len;
                    col += 1;
                    continue;
                }
                if c == '\n' {
                    return Err(DslError::at(
                        source,
                        span,
                        "Unterminated string literal before newline",
                    ));
                }
                val.push(c);
                i += c_len;
                col += 1;
            }
            if !closed {
                return Err(DslError::at(source, span, "Unterminated string literal"));
            }
            tokens.push(Token {
                kind: TokenKind::Str(val),
                span,
            });
            continue;
        }

        // Signed/unsigned integer or duration literal (`100`, `-20`, `15m`, `4h`, `2d`, `30s`, `500ms`)
        if ch.is_ascii_digit()
            || (ch == '-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit))
        {
            let start = i;
            if ch == '-' {
                i += 1;
                col += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
                col += 1;
            }
            let num_slice = &source[start..i];
            let num_val = num_slice
                .parse::<i64>()
                .map_err(|_| DslError::at(source, span, format!("Invalid integer '{num_slice}'")))?;

            let unit_start = i;
            while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
                i += 1;
                col += 1;
            }
            let unit = &source[unit_start..i];
            if unit.is_empty() {
                tokens.push(Token {
                    kind: TokenKind::Int(num_val),
                    span,
                });
            } else {
                if num_val < 0 {
                    return Err(DslError::at(
                        source,
                        span,
                        "Duration literal must be nonnegative",
                    ));
                }
                let mult = match unit {
                    "ms" => 1_i64,
                    "s" | "sec" => 1_000,
                    "m" | "min" => 60_000,
                    "h" | "hr" => 3_600_000,
                    "d" | "day" => 86_400_000,
                    _ => {
                        return Err(DslError::at(
                            source,
                            span,
                            format!("Unknown duration unit '{unit}' (expected ms, s, m, h, d)"),
                        ));
                    }
                };
                let dur_ms = num_val.checked_mul(mult).ok_or_else(|| {
                    DslError::at(source, span, "Duration literal overflowed i64 milliseconds")
                })?;
                tokens.push(Token {
                    kind: TokenKind::DurationMs(dur_ms),
                    span,
                });
            }
            continue;
        }

        // Identifier or keyword
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len()
                && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'-'))
            {
                i += 1;
                col += 1;
            }
            let raw_ident = &source[start..i];
            let kind = match raw_ident.to_ascii_lowercase().as_str() {
                "rule" => TokenKind::Rule,
                "priority" => TokenKind::Priority,
                "enabled" => TokenKind::Enabled,
                "when" => TokenKind::When,
                "then" => TokenKind::Then,
                "stop" => TokenKind::Stop,
                "and" => TokenKind::And,
                "or" => TokenKind::Or,
                "not" => TokenKind::Not,
                "in" => TokenKind::In,
                "contains" => TokenKind::Contains,
                "icontains" => TokenKind::IContains,
                "contains_any" => TokenKind::ContainsAny,
                "icontains_any" => TokenKind::IContainsAny,
                "starts_with" => TokenKind::StartsWith,
                "ends_with" => TokenKind::EndsWith,
                "matches_glob" => TokenKind::MatchesGlob,
                "true" => TokenKind::Bool(true),
                "false" => TokenKind::Bool(false),
                "null" | "none" => TokenKind::Null,
                _ => TokenKind::Ident(raw_ident.to_owned()),
            };
            tokens.push(Token { kind, span });
            continue;
        }

        return Err(DslError::at(
            source,
            span,
            format!("Unexpected character '{ch}' in routing rule DSL"),
        ));
    }

    tokens.push(Token {
        kind: TokenKind::Eof,
        span: Span {
            line,
            col,
            byte_offset: bytes.len(),
        },
    });
    Ok(tokens)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexes_bilingual_rule_tokens_durations_and_reports_caret_errors() {
        let src = r#"
        # Emergency routing rule
        rule "urgent-contest" priority 90
        when source in ["dingtalk", "email"] and body icontains_any ["报名表", "答辩"]
        then set_policy("priority"), sla_window(15m);
        "#;
        let toks = lex_dsl(src).unwrap();
        assert!(toks.iter().any(|t| t.kind == TokenKind::Rule));
        assert!(toks.iter().any(|t| t.kind == TokenKind::IContainsAny));
        assert!(toks.iter().any(|t| t.kind == TokenKind::DurationMs(900_000)));

        let err = lex_dsl("rule \"broken\nwhen true then stop;").unwrap_err();
        assert_eq!(err.line, 1);
        assert!(err.snippet.contains('^'));
    }
}
