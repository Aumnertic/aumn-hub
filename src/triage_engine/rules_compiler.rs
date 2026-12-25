//! Declarative Routing Rules DSL — Recursive-Descent + Pratt Precedence Compiler & Evaluator.
//!
//! Compiles `.triage` rule stylesheets into priority-ordered [`CompiledRuleSet`] programs,
//! statically validates policies (`mute`, `digest_only`, `normal`, `priority`) and SLA tiers
//! (`P0`..`P3`, `none`), and executes gas-metered short-circuit evaluation with per-rule
//! explainability traces.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{InboxEvent, POLICIES};

use super::{
    noise_archiver::NoiseVerdict,
    rules_lexer_ast::{
        CompareOp, DslError, DslLiteral, Expr, FieldPath, RoutingRuleAst, RuleAction, Span, Token,
        TokenKind, lex_dsl,
    },
    simhash_minhash::StormDisposition,
    vip_sla_scorer::{SlaTier, UrgencyScoreCard},
};

/// Maximum AST expression nodes evaluated per event across a rule set to guarantee `<20µs` execution.
pub const MAX_RULE_EVAL_STEPS: usize = 4_096;

/// Priority-sorted, statically validated collection of declarative routing rules.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct CompiledRuleSet {
    pub rules: Vec<RoutingRuleAst>,
}

/// Mutable triage disposition refined by matching rules in a [`CompiledRuleSet`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MutableTriageDisposition {
    pub effective_policy: String,
    pub urgency_score: u8,
    pub sla_tier: SlaTier,
    pub sla_deadline_ms: Option<i64>,
    pub auto_archive: bool,
    pub storm_suppressed: bool,
    pub tags: Vec<String>,
    pub routed_consumers: Vec<String>,
}

/// Audit record of one matched rule during evaluation.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MatchedRuleTrace {
    pub rule_name: String,
    pub priority: i32,
    pub actions_applied: Vec<String>,
    pub halted_chain: bool,
}

/// Full output returned by [`CompiledRuleSet::evaluate`].
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RuleEvaluationReport {
    pub disposition: MutableTriageDisposition,
    pub matched_rules: Vec<MatchedRuleTrace>,
    pub steps_consumed: usize,
    pub budget_exhausted: bool,
}

/// Compiles a multi-rule DSL document into a priority-sorted [`CompiledRuleSet`].
pub fn compile_rules_dsl(source: &str) -> std::result::Result<CompiledRuleSet, DslError> {
    let tokens = lex_dsl(source)?;
    let mut parser = Parser {
        source,
        tokens: &tokens,
        pos: 0,
    };
    let mut rules = Vec::new();
    while !matches!(parser.peek().kind, TokenKind::Eof) {
        let rule = parser.parse_rule()?;
        if rules.iter().any(|r: &RoutingRuleAst| r.name == rule.name) {
            return Err(DslError::at(
                source,
                parser.peek().span,
                format!("Duplicate routing rule name '{}'", rule.name),
            ));
        }
        rules.push(rule);
    }

    // Sort by descending priority while preserving original declaration order on ties.
    rules.sort_by(|a, b| b.priority.cmp(&a.priority));
    Ok(CompiledRuleSet { rules })
}

struct Parser<'a> {
    source: &'a str,
    tokens: &'a [Token],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &'a Token {
        &self.tokens[self.pos.min(self.tokens.len() - 1)]
    }

    fn bump(&mut self) -> &'a Token {
        let tok = &self.tokens[self.pos.min(self.tokens.len() - 1)];
        if self.pos + 1 < self.tokens.len() {
            self.pos += 1;
        }
        tok
    }

    fn err<T>(&self, span: Span, msg: impl Into<String>) -> std::result::Result<T, DslError> {
        Err(DslError::at(self.source, span, msg))
    }

    fn expect_str(&mut self, context: &str) -> std::result::Result<(String, Span), DslError> {
        let tok = self.bump();
        match &tok.kind {
            TokenKind::Str(s) => Ok((s.clone(), tok.span)),
            _ => self.err(tok.span, format!("Expected string literal for {context}")),
        }
    }

    fn parse_rule(&mut self) -> std::result::Result<RoutingRuleAst, DslError> {
        let head = self.bump();
        if head.kind != TokenKind::Rule {
            return self.err(head.span, "Expected 'rule' declaration");
        }
        let (name, name_span) = self.expect_str("rule name")?;
        if name.trim().is_empty() || name.len() > 128 {
            return self.err(name_span, "Rule name must be 1..=128 characters");
        }

        let mut priority: i32 = 0;
        let mut enabled = true;

        loop {
            match self.peek().kind {
                TokenKind::Priority => {
                    self.bump();
                    let tok = self.bump();
                    let TokenKind::Int(val) = tok.kind else {
                        return self.err(tok.span, "Expected integer after 'priority'");
                    };
                    priority = val.clamp(-10_000, 10_000) as i32;
                }
                TokenKind::Enabled => {
                    self.bump();
                    let tok = self.bump();
                    let TokenKind::Bool(b) = tok.kind else {
                        return self.err(tok.span, "Expected true or false after 'enabled'");
                    };
                    enabled = b;
                }
                _ => break,
            }
        }

        let when_tok = self.bump();
        if when_tok.kind != TokenKind::When {
            return self.err(when_tok.span, "Expected 'when' clause in rule");
        }
        let condition = self.parse_or_expr(0)?;

        let then_tok = self.bump();
        if then_tok.kind != TokenKind::Then {
            return self.err(then_tok.span, "Expected 'then' action clause in rule");
        }

        let mut actions = Vec::new();
        let mut stop_after_match = false;
        loop {
            let act = self.parse_action()?;
            if act == RuleAction::StopProcessing {
                stop_after_match = true;
            }
            actions.push(act);
            if self.peek().kind == TokenKind::Comma {
                self.bump();
                if matches!(self.peek().kind, TokenKind::Semi | TokenKind::Rule | TokenKind::Eof) {
                    break;
                }
            } else {
                break;
            }
        }

        if self.peek().kind == TokenKind::Semi {
            self.bump();
        }

        Ok(RoutingRuleAst {
            name,
            priority,
            enabled,
            condition,
            actions,
            stop_after_match,
        })
    }

    fn parse_or_expr(&mut self, depth: usize) -> std::result::Result<Expr, DslError> {
        if depth > 32 {
            return self.err(self.peek().span, "Rule expression nesting exceeds maximum depth 32");
        }
        let mut left = self.parse_and_expr(depth + 1)?;
        while self.peek().kind == TokenKind::Or {
            self.bump();
            let right = self.parse_and_expr(depth + 1)?;
            left = Expr::Or {
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_and_expr(&mut self, depth: usize) -> std::result::Result<Expr, DslError> {
        let mut left = self.parse_unary_expr(depth + 1)?;
        while self.peek().kind == TokenKind::And {
            self.bump();
            let right = self.parse_unary_expr(depth + 1)?;
            left = Expr::And {
                left: Box::new(left),
                right: Box::new(right),
            };
        }
        Ok(left)
    }

    fn parse_unary_expr(&mut self, depth: usize) -> std::result::Result<Expr, DslError> {
        if self.peek().kind == TokenKind::Not {
            self.bump();
            let inner = self.parse_unary_expr(depth + 1)?;
            return Ok(Expr::Not {
                inner: Box::new(inner),
            });
        }
        if self.peek().kind == TokenKind::LParen {
            let open_span = self.bump().span;
            let inner = self.parse_or_expr(depth + 1)?;
            if self.peek().kind != TokenKind::RParen {
                return self.err(open_span, "Unclosed '(' in rule expression");
            }
            self.bump();
            return Ok(inner);
        }
        self.parse_predicate()
    }

    fn parse_predicate(&mut self) -> std::result::Result<Expr, DslError> {
        if let TokenKind::Bool(b) = self.peek().kind {
            self.bump();
            return Ok(Expr::ConstBool { value: b });
        }

        let (field, field_span) = self.parse_field_path()?;

        let cmp = match self.peek().kind {
            TokenKind::EqEq => Some(CompareOp::Eq),
            TokenKind::NotEq => Some(CompareOp::NotEq),
            TokenKind::Lt => Some(CompareOp::Lt),
            TokenKind::LtEq => Some(CompareOp::LtEq),
            TokenKind::Gt => Some(CompareOp::Gt),
            TokenKind::GtEq => Some(CompareOp::GtEq),
            TokenKind::In => Some(CompareOp::In),
            TokenKind::Contains => Some(CompareOp::Contains),
            TokenKind::IContains => Some(CompareOp::IContains),
            TokenKind::ContainsAny => Some(CompareOp::ContainsAny),
            TokenKind::IContainsAny => Some(CompareOp::IContainsAny),
            TokenKind::StartsWith => Some(CompareOp::StartsWith),
            TokenKind::EndsWith => Some(CompareOp::EndsWith),
            TokenKind::MatchesGlob => Some(CompareOp::MatchesGlob),
            _ => None,
        };

        let Some(cmp_op) = cmp else {
            // Bare boolean field reference like `when noise.auto_archive` or `when not storm.suppressed`
            let _ = field_span;
            return Ok(Expr::FieldTruthy { field });
        };
        let op_span = self.bump().span;
        let rhs = self.parse_literal()?;

        if matches!(
            cmp_op,
            CompareOp::In | CompareOp::ContainsAny | CompareOp::IContainsAny
        ) && !matches!(rhs, DslLiteral::List(_))
        {
            return self.err(
                op_span,
                format!("Operator '{}' requires a bracketed list '[...]'", cmp_op.symbol()),
            );
        }

        Ok(Expr::Compare {
            field,
            cmp: cmp_op,
            rhs,
        })
    }

    fn parse_field_path(&mut self) -> std::result::Result<(FieldPath, Span), DslError> {
        let first = self.bump();
        let first_span = first.span;
        let mut segs = Vec::new();
        match &first.kind {
            TokenKind::Ident(s) => segs.push(s.clone()),
            _ => {
                return self.err(
                    first_span,
                    "Expected field identifier (e.g. source, body, sender.vip, meta.key)",
                );
            }
        }
        while self.peek().kind == TokenKind::Dot {
            self.bump();
            let sub = self.bump();
            match &sub.kind {
                TokenKind::Ident(s) => segs.push(s.clone()),
                // Allow keywords as meta subkeys (e.g. `meta.in` or `meta.priority`)
                TokenKind::Priority => segs.push("priority".into()),
                TokenKind::Enabled => segs.push("enabled".into()),
                _ => return self.err(sub.span, "Expected sub-field name after '.'"),
            }
        }
        let path = FieldPath::from_segments(&segs, self.source, first_span)?;
        Ok((path, first_span))
    }

    fn parse_literal(&mut self) -> std::result::Result<DslLiteral, DslError> {
        let tok = self.bump();
        match &tok.kind {
            TokenKind::Str(s) => Ok(DslLiteral::Str(s.clone())),
            TokenKind::Int(n) => Ok(DslLiteral::Int(*n)),
            TokenKind::Bool(b) => Ok(DslLiteral::Bool(*b)),
            TokenKind::DurationMs(d) => Ok(DslLiteral::DurationMs(*d)),
            TokenKind::Null => Ok(DslLiteral::Null),
            TokenKind::LBracket => {
                let open_span = tok.span;
                let mut items = Vec::new();
                while self.peek().kind != TokenKind::RBracket {
                    if matches!(self.peek().kind, TokenKind::Eof) {
                        return self.err(open_span, "Unclosed '[' in list literal");
                    }
                    let elem = self.parse_literal()?;
                    if matches!(elem, DslLiteral::List(_)) {
                        return self.err(open_span, "Nested lists are not supported");
                    }
                    items.push(elem);
                    if self.peek().kind == TokenKind::Comma {
                        self.bump();
                    } else {
                        break;
                    }
                }
                if self.peek().kind != TokenKind::RBracket {
                    return self.err(open_span, "Expected ']' after list literal");
                }
                self.bump();
                Ok(DslLiteral::List(items))
            }
            _ => self.err(tok.span, "Expected literal value (string, integer, bool, null, or [...])"),
        }
    }

    fn parse_action(&mut self) -> std::result::Result<RuleAction, DslError> {
        let tok = self.bump();
        let span = tok.span;
        if tok.kind == TokenKind::Stop {
            if self.peek().kind == TokenKind::LParen {
                self.bump();
                if self.peek().kind != TokenKind::RParen {
                    return self.err(span, "stop() takes no arguments");
                }
                self.bump();
            }
            return Ok(RuleAction::StopProcessing);
        }

        let TokenKind::Ident(action_name) = &tok.kind else {
            return self.err(
                span,
                "Expected action call (set_policy, set_sla, sla_window, add_tag, tag, route, auto_archive, suppress_storm, boost_score, stop)",
            );
        };
        let name_lower = action_name.to_ascii_lowercase();

        let lp = self.bump();
        if lp.kind != TokenKind::LParen {
            return self.err(lp.span, format!("Expected '(' after action '{action_name}'"));
        }

        let action = match name_lower.as_str() {
            "set_policy" | "policy" => {
                let (pol, p_span) = self.expect_str("set_policy")?;
                if !POLICIES.contains(&pol.as_str()) {
                    return self.err(
                        p_span,
                        format!("Invalid policy '{pol}' (expected mute, digest_only, normal, priority)"),
                    );
                }
                RuleAction::SetPolicy(pol)
            }
            "set_sla" | "sla" => {
                let next = self.peek();
                if let TokenKind::DurationMs(ms) = next.kind {
                    self.bump();
                    RuleAction::SetSlaWindowMs(ms)
                } else {
                    let (tier, t_span) = self.expect_str("set_sla")?;
                    if SlaTier::from_str_opt(&tier).is_none() {
                        return self.err(
                            t_span,
                            format!("Invalid SLA tier '{tier}' (expected P0, P1, P2, P3, none)"),
                        );
                    }
                    RuleAction::SetSla(tier)
                }
            }
            "sla_window" => {
                let arg = self.bump();
                let ms = match arg.kind {
                    TokenKind::DurationMs(ms) => ms,
                    TokenKind::Int(ms) if ms >= 0 => ms,
                    _ => return self.err(arg.span, "sla_window(...) expects a duration like 15m or 2h"),
                };
                RuleAction::SetSlaWindowMs(ms)
            }
            "add_tag" | "tag" => {
                let (tag, t_span) = self.expect_str("add_tag")?;
                if tag.trim().is_empty() || tag.len() > 64 {
                    return self.err(t_span, "Tag must be 1..=64 characters");
                }
                RuleAction::AddTag(tag)
            }
            "route" | "route_consumer" => {
                let (consumer, c_span) = self.expect_str("route")?;
                if consumer.trim().is_empty() || consumer.len() > 128 {
                    return self.err(c_span, "Consumer route target must be 1..=128 characters");
                }
                RuleAction::RouteConsumer(consumer)
            }
            "auto_archive" | "archive" => {
                let b = if self.peek().kind == TokenKind::RParen {
                    true
                } else {
                    let b_tok = self.bump();
                    let TokenKind::Bool(val) = b_tok.kind else {
                        return self.err(b_tok.span, "auto_archive(...) expects true or false");
                    };
                    val
                };
                RuleAction::SetAutoArchive(b)
            }
            "suppress_storm" => {
                let b_tok = self.bump();
                let TokenKind::Bool(val) = b_tok.kind else {
                    return self.err(b_tok.span, "suppress_storm(...) expects true or false");
                };
                RuleAction::SetStormSuppressed(val)
            }
            "boost_score" | "add_score" => {
                let n_tok = self.bump();
                let TokenKind::Int(delta) = n_tok.kind else {
                    return self.err(n_tok.span, "boost_score(...) expects a signed integer (-100..=100)");
                };
                RuleAction::BoostScore(delta.clamp(-100, 100) as i32)
            }
            _ => {
                return self.err(
                    span,
                    format!("Unknown routing rule action '{action_name}'"),
                );
            }
        };

        let rp = self.bump();
        if rp.kind != TokenKind::RParen {
            return self.err(rp.span, format!("Expected ')' closing action '{action_name}'"));
        }
        Ok(action)
    }
}

/// Evaluation context uniting an [`InboxEvent`] with preliminary SimHash/Thread/VIP/Noise signals.
pub struct RuleEvalContext<'a> {
    pub event: &'a InboxEvent,
    pub thread_cluster_id: &'a str,
    pub storm: &'a StormDisposition,
    pub urgency: &'a UrgencyScoreCard,
    pub noise: &'a NoiseVerdict,
}

impl CompiledRuleSet {
    /// Evaluates all enabled rules in priority order against `ctx`, mutating the final
    /// [`MutableTriageDisposition`] and recording an explainability trace.
    pub fn evaluate(&self, ctx: &RuleEvalContext<'_>) -> RuleEvaluationReport {
        let mut disp = MutableTriageDisposition {
            effective_policy: if ctx.noise.auto_archive {
                ctx.noise.suggested_policy.clone()
            } else {
                ctx.event.policy.clone()
            },
            urgency_score: ctx.urgency.urgency_score,
            sla_tier: ctx.urgency.sla_tier,
            sla_deadline_ms: ctx.urgency.sla_deadline_ms,
            auto_archive: ctx.noise.auto_archive,
            storm_suppressed: ctx.storm.is_suppressed,
            tags: Vec::new(),
            routed_consumers: Vec::new(),
        };

        if ctx.urgency.break_glass_candidate && !disp.storm_suppressed && !disp.auto_archive {
            disp.tags.push("break_glass".into());
        }

        let mut steps = 0usize;
        let mut budget_exhausted = false;
        let mut matched_rules = Vec::new();
        let anchor_ts = ctx
            .event
            .event
            .occurred_at_ms
            .filter(|&t| t > 0)
            .unwrap_or(ctx.event.received_at_ms);

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if steps >= MAX_RULE_EVAL_STEPS {
                budget_exhausted = true;
                break;
            }
            if !eval_expr(&rule.condition, ctx, &disp, &mut steps) {
                if steps >= MAX_RULE_EVAL_STEPS {
                    budget_exhausted = true;
                    break;
                }
                continue;
            }

            let mut applied = Vec::new();
            let mut halted = rule.stop_after_match;

            for action in &rule.actions {
                match action {
                    RuleAction::SetPolicy(pol) => {
                        disp.effective_policy.clone_from(pol);
                        applied.push(format!("set_policy({pol})"));
                    }
                    RuleAction::SetSla(raw_tier) => {
                        if let Some(tier) = SlaTier::from_str_opt(raw_tier) {
                            disp.sla_tier = tier;
                            disp.sla_deadline_ms = tier.budget_ms().map(|b| anchor_ts.saturating_add(b));
                            applied.push(format!("set_sla({})", tier.as_str()));
                        }
                    }
                    RuleAction::SetSlaWindowMs(ms) => {
                        disp.sla_deadline_ms = Some(anchor_ts.saturating_add(*ms));
                        applied.push(format!("sla_window({ms}ms)"));
                    }
                    RuleAction::AddTag(tag) => {
                        if !disp.tags.contains(tag) {
                            disp.tags.push(tag.clone());
                        }
                        applied.push(format!("add_tag({tag})"));
                    }
                    RuleAction::RouteConsumer(consumer) => {
                        if !disp.routed_consumers.contains(consumer) {
                            disp.routed_consumers.push(consumer.clone());
                        }
                        applied.push(format!("route({consumer})"));
                    }
                    RuleAction::SetAutoArchive(flag) => {
                        disp.auto_archive = *flag;
                        applied.push(format!("auto_archive({flag})"));
                    }
                    RuleAction::SetStormSuppressed(flag) => {
                        disp.storm_suppressed = *flag;
                        applied.push(format!("suppress_storm({flag})"));
                    }
                    RuleAction::BoostScore(delta) => {
                        let next = (i32::from(disp.urgency_score) + *delta).clamp(0, 100) as u8;
                        disp.urgency_score = next;
                        applied.push(format!("boost_score({delta:+})->{next}"));
                    }
                    RuleAction::StopProcessing => {
                        halted = true;
                        applied.push("stop()".into());
                    }
                }
            }

            matched_rules.push(MatchedRuleTrace {
                rule_name: rule.name.clone(),
                priority: rule.priority,
                actions_applied: applied,
                halted_chain: halted,
            });

            if halted {
                break;
            }
        }

        RuleEvaluationReport {
            disposition: disp,
            matched_rules,
            steps_consumed: steps,
            budget_exhausted,
        }
    }
}

#[derive(Clone, Debug)]
enum RuntimeVal {
    Str(String),
    Int(i64),
    Bool(bool),
    StrList(Vec<String>),
    Null,
}

fn resolve_field(field: &FieldPath, ctx: &RuleEvalContext<'_>, disp: &MutableTriageDisposition) -> RuntimeVal {
    let ev = ctx.event;
    let opt_str = |o: &Option<String>| o.clone().map_or(RuntimeVal::Null, RuntimeVal::Str);
    match field {
        FieldPath::EventId => RuntimeVal::Int(ev.id),
        FieldPath::Source => RuntimeVal::Str(ev.source.clone()),
        FieldPath::ChatType => RuntimeVal::Str(ev.event.chat_type.clone()),
        FieldPath::ConversationId => opt_str(&ev.event.conversation_id),
        FieldPath::ConversationTitle => ev.display_title.clone().or_else(|| ev.event.conversation_title.clone()).map_or(RuntimeVal::Null, RuntimeVal::Str),
        FieldPath::SenderId => opt_str(&ev.event.sender_id),
        FieldPath::SenderName => opt_str(&ev.event.sender_name),
        FieldPath::SenderVip => RuntimeVal::Str(ctx.urgency.vip_tier.as_str().into()),
        FieldPath::Title => opt_str(&ev.event.title),
        FieldPath::Body => RuntimeVal::Str(ev.event.body.clone()),
        FieldPath::Policy => RuntimeVal::Str(disp.effective_policy.clone()),
        FieldPath::UrgencyScore => RuntimeVal::Int(i64::from(disp.urgency_score)),
        FieldPath::UrgencySla => RuntimeVal::Str(disp.sla_tier.as_str().into()),
        FieldPath::UrgencyBreakGlass => RuntimeVal::Bool(ctx.urgency.break_glass_candidate),
        FieldPath::NoiseCategory => RuntimeVal::Str(ctx.noise.category.as_str().into()),
        FieldPath::NoiseAutoArchive => RuntimeVal::Bool(disp.auto_archive),
        FieldPath::NoiseConfidenceBps => RuntimeVal::Int(i64::from(ctx.noise.confidence_bps)),
        FieldPath::StormNearDuplicate => RuntimeVal::Bool(ctx.storm.is_near_duplicate),
        FieldPath::StormSuppressed => RuntimeVal::Bool(disp.storm_suppressed),
        FieldPath::StormOccurrence => RuntimeVal::Int(i64::from(ctx.storm.storm_occurrence)),
        FieldPath::ThreadClusterId => RuntimeVal::Str(ctx.thread_cluster_id.to_owned()),
        FieldPath::Meta(subkey) => resolve_json_meta(&ev.event.meta, subkey),
    }
}

fn resolve_json_meta(meta: &serde_json::Map<String, Value>, dotted: &str) -> RuntimeVal {
    let mut cur: Option<&Value> = None;
    for (idx, seg) in dotted.split('.').enumerate() {
        cur = if idx == 0 { meta.get(seg) } else { cur.and_then(|v| v.get(seg)) };
    }
    match cur {
        None | Some(Value::Null) => RuntimeVal::Null,
        Some(Value::Bool(b)) => RuntimeVal::Bool(*b),
        Some(Value::Number(n)) => n.as_i64().map_or(RuntimeVal::Null, RuntimeVal::Int),
        Some(Value::String(s)) => RuntimeVal::Str(s.clone()),
        Some(Value::Array(arr)) => RuntimeVal::StrList(arr.iter().filter_map(|i| i.as_str().map(str::to_owned)).collect()),
        Some(other) => RuntimeVal::Str(other.to_string()),
    }
}

fn eval_expr(expr: &Expr, ctx: &RuleEvalContext<'_>, disp: &MutableTriageDisposition, steps: &mut usize) -> bool {
    if *steps >= MAX_RULE_EVAL_STEPS {
        return false;
    }
    *steps += 1;
    match expr {
        Expr::ConstBool { value } => *value,
        Expr::FieldTruthy { field } => match resolve_field(field, ctx, disp) {
            RuntimeVal::Bool(b) => b,
            RuntimeVal::Int(n) => n != 0,
            RuntimeVal::Str(s) => !s.is_empty(),
            RuntimeVal::StrList(l) => !l.is_empty(),
            RuntimeVal::Null => false,
        },
        Expr::Not { inner } => !eval_expr(inner, ctx, disp, steps),
        Expr::And { left, right } => eval_expr(left, ctx, disp, steps) && eval_expr(right, ctx, disp, steps),
        Expr::Or { left, right } => eval_expr(left, ctx, disp, steps) || eval_expr(right, ctx, disp, steps),
        Expr::Compare { field, cmp, rhs } => eval_compare(&resolve_field(field, ctx, disp), *cmp, rhs),
    }
}

fn eval_compare(lhs: &RuntimeVal, cmp: CompareOp, rhs: &DslLiteral) -> bool {
    match cmp {
        CompareOp::Eq => literal_equals(lhs, rhs),
        CompareOp::NotEq => !literal_equals(lhs, rhs),
        CompareOp::Lt | CompareOp::LtEq | CompareOp::Gt | CompareOp::GtEq => {
            let (Some(l_num), Some(r_num)) = (runtime_as_i64(lhs), literal_as_i64(rhs)) else { return false };
            match cmp {
                CompareOp::Lt => l_num < r_num,
                CompareOp::LtEq => l_num <= r_num,
                CompareOp::Gt => l_num > r_num,
                _ => l_num >= r_num,
            }
        }
        CompareOp::In => matches!(rhs, DslLiteral::List(items) if items.iter().any(|i| literal_equals(lhs, i))),
        CompareOp::Contains | CompareOp::IContains => {
            let DslLiteral::Str(needle) = rhs else { return false };
            let ci = cmp == CompareOp::IContains;
            match lhs {
                RuntimeVal::Str(hay) => str_contains(hay, needle, ci),
                RuntimeVal::StrList(list) => list.iter().any(|e| if ci { e.to_lowercase() == needle.to_lowercase() } else { e == needle }),
                _ => false,
            }
        }
        CompareOp::ContainsAny | CompareOp::IContainsAny => {
            let DslLiteral::List(items) = rhs else { return false };
            let ci = cmp == CompareOp::IContainsAny;
            items.iter().any(|item| match (lhs, item) {
                (RuntimeVal::Str(hay), DslLiteral::Str(needle)) => str_contains(hay, needle, ci),
                (RuntimeVal::StrList(list), DslLiteral::Str(needle)) => list.iter().any(|e| str_contains(e, needle, ci)),
                _ => false,
            })
        }
        CompareOp::StartsWith => matches!((lhs, rhs), (RuntimeVal::Str(hay), DslLiteral::Str(p)) if hay.starts_with(p.as_str())),
        CompareOp::EndsWith => matches!((lhs, rhs), (RuntimeVal::Str(hay), DslLiteral::Str(s)) if hay.ends_with(s.as_str())),
        CompareOp::MatchesGlob => matches!((lhs, rhs), (RuntimeVal::Str(hay), DslLiteral::Str(pat)) if simple_glob_match(pat, hay)),
    }
}

fn str_contains(hay: &str, needle: &str, ci: bool) -> bool {
    if !ci { hay.contains(needle) } else { hay.to_lowercase().contains(&needle.to_lowercase()) }
}

fn literal_equals(lhs: &RuntimeVal, rhs: &DslLiteral) -> bool {
    match (lhs, rhs) {
        (RuntimeVal::Null, DslLiteral::Null) => true,
        (RuntimeVal::Bool(a), DslLiteral::Bool(b)) => a == b,
        (RuntimeVal::Int(a), DslLiteral::Int(b) | DslLiteral::DurationMs(b)) => a == b,
        (RuntimeVal::Str(a), DslLiteral::Str(b)) => a == b,
        _ => false,
    }
}

fn runtime_as_i64(v: &RuntimeVal) -> Option<i64> {
    if let RuntimeVal::Int(n) = v { Some(*n) } else { None }
}

fn literal_as_i64(v: &DslLiteral) -> Option<i64> {
    match v {
        DslLiteral::Int(n) | DslLiteral::DurationMs(n) => Some(*n),
        _ => None,
    }
}

/// Iterative `*` and `?` wildcard matcher (zero recursion, bounded $O(N \cdot M)$).
pub fn simple_glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        triage_engine::{
            noise_archiver::classify_noise,
            simhash_minhash::{SignalFingerprint, StormPolicy, evaluate_storm},
            vip_sla_scorer::score_event_urgency,
        },
        types::NewEvent,
    };
    use serde_json::{Map, json};

    #[test]
    fn compiles_and_executes_priority_ordered_routing_rules_with_short_circuit_stop() {
        let dsl = r#"
        rule "tag-all-github" priority 10
        when source == "github"
        then add_tag("vcs"), route("hook-dev");

        rule "critical-ci-breakglass" priority 100
        when source in ["github", "gitlab"]
          and (meta.ci_failed == true or body icontains_any ["SEV1", "panic"])
          and not noise.auto_archive
        then set_policy("priority"), set_sla("P0"), add_tag("break_glass"), route("hook-urgent"), boost_score(25), stop;
        "#;

        let compiled = compile_rules_dsl(dsl).unwrap();
        assert_eq!(compiled.rules.len(), 2);
        // Priority 100 rule must run before priority 10 rule!
        assert_eq!(compiled.rules[0].name, "critical-ci-breakglass");

        let mut meta = Map::new();
        meta.insert("ci_failed".into(), json!(true));
        let ev = InboxEvent {
            id: 42,
            source: "github".into(),
            event: NewEvent {
                external_id: Some("gh:wf:99".into()),
                conversation_id: Some("Aumnertic/aumn-hub@ci:main".into()),
                chat_type: "system".into(),
                conversation_title: Some("CI main".into()),
                sender_id: Some("actions".into()),
                sender_name: Some("GitHub Actions".into()),
                title: Some("[CI:failure] Cargo test failed".into()),
                body: "thread panicked at connection pool test".into(),
                occurred_at_ms: Some(2_000_000),
                meta,
            },
            received_at_ms: 2_000_000,
            conversation_alias: None,
            display_title: None,
            policy: "normal".into(),
            raw_json: None,
        };

        let fp = SignalFingerprint::compute(ev.event.title.as_deref(), &ev.event.body);
        let storm = evaluate_storm(ev.id, &ev.source, ev.received_at_ms, &fp, &[], &StormPolicy::default());
        let urgency = score_event_urgency(&ev, &[], &[]);
        let noise = classify_noise(&ev, &urgency);

        let report = compiled.evaluate(&RuleEvalContext {
            event: &ev,
            thread_cluster_id: "thr_abc",
            storm: &storm,
            urgency: &urgency,
            noise: &noise,
        });

        // `stop` halted the lower-priority rule!
        assert_eq!(report.matched_rules.len(), 1);
        assert_eq!(report.matched_rules[0].rule_name, "critical-ci-breakglass");
        assert_eq!(report.disposition.effective_policy, "priority");
        assert_eq!(report.disposition.sla_tier, SlaTier::P0);
        assert!(report.disposition.tags.contains(&"break_glass".to_owned()));
        assert_eq!(report.disposition.routed_consumers, vec!["hook-urgent"]);
    }
}
