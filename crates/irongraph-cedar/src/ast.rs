use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AstEffect {
    Permit,
    Forbid,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntityMatch {
    Any,
    Eq { entity_type: String, id: String },
    In { entity_type: String, id: String },
    InSet(Vec<(String, String)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionKind {
    When,
    Unless,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    Bool(bool),
    Int(i64),
    Str(String),
    ContextField(String),
    ResourceIn { entity_type: String, id: String },
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Eq(Box<Expr>, Box<Expr>),
    Ne(Box<Expr>, Box<Expr>),
    Lt(Box<Expr>, Box<Expr>),
    Le(Box<Expr>, Box<Expr>),
    Gt(Box<Expr>, Box<Expr>),
    Ge(Box<Expr>, Box<Expr>),
}

#[derive(Debug, Clone)]
pub struct PolicyStmt {
    pub id: String,
    pub effect: AstEffect,
    pub principal: EntityMatch,
    pub action: EntityMatch,
    pub resource: EntityMatch,
    pub condition: Option<(ConditionKind, Expr)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Ident(String),
    Str(String),
    Int(i64),
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Comma,
    Semi,
    Dot,
    ColonColon,
    EqEq,
    BangEq,
    Le,
    Ge,
    Lt,
    Gt,
    AndAnd,
    OrOr,
    Bang,
}

fn tokenize(src: &str) -> Result<Vec<Token>> {
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut tokens = Vec::new();
    while i < bytes.len() {
        let ch = bytes[i] as char;
        if ch.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if ch == '/' && i + 1 < bytes.len() && bytes[i + 1] as char == '/' {
            while i < bytes.len() && bytes[i] as char != '\n' {
                i += 1;
            }
            continue;
        }
        if ch == '"' {
            i += 1;
            let mut s = String::new();
            while i < bytes.len() && bytes[i] as char != '"' {
                if bytes[i] as char == '\\' && i + 1 < bytes.len() {
                    i += 1;
                }
                s.push(bytes[i] as char);
                i += 1;
            }
            if i >= bytes.len() {
                bail!("Unterminated string literal in Cedar policy");
            }
            i += 1;
            tokens.push(Token::Str(s));
            continue;
        }
        if ch.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && (bytes[i] as char).is_ascii_digit() {
                i += 1;
            }
            let num: i64 = src[start..i].parse()?;
            tokens.push(Token::Int(num));
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len()
                && ((bytes[i] as char).is_ascii_alphanumeric() || bytes[i] as char == '_')
            {
                i += 1;
            }
            tokens.push(Token::Ident(src[start..i].to_string()));
            continue;
        }

        let two = if i + 1 < bytes.len() {
            Some(&src[i..i + 2])
        } else {
            None
        };
        match two {
            Some("::") => {
                tokens.push(Token::ColonColon);
                i += 2;
                continue;
            }
            Some("==") => {
                tokens.push(Token::EqEq);
                i += 2;
                continue;
            }
            Some("!=") => {
                tokens.push(Token::BangEq);
                i += 2;
                continue;
            }
            Some("<=") => {
                tokens.push(Token::Le);
                i += 2;
                continue;
            }
            Some(">=") => {
                tokens.push(Token::Ge);
                i += 2;
                continue;
            }
            Some("&&") => {
                tokens.push(Token::AndAnd);
                i += 2;
                continue;
            }
            Some("||") => {
                tokens.push(Token::OrOr);
                i += 2;
                continue;
            }
            _ => {}
        }

        match ch {
            '(' => tokens.push(Token::LParen),
            ')' => tokens.push(Token::RParen),
            '{' => tokens.push(Token::LBrace),
            '}' => tokens.push(Token::RBrace),
            '[' => tokens.push(Token::LBracket),
            ']' => tokens.push(Token::RBracket),
            ',' => tokens.push(Token::Comma),
            ';' => tokens.push(Token::Semi),
            '.' => tokens.push(Token::Dot),
            '<' => tokens.push(Token::Lt),
            '>' => tokens.push(Token::Gt),
            '!' => tokens.push(Token::Bang),
            other => bail!("Unexpected character '{other}' in Cedar policy"),
        }
        i += 1;
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Result<Token> {
        let tok = self
            .tokens
            .get(self.pos)
            .cloned()
            .ok_or_else(|| anyhow!("Unexpected EOF in Cedar policy"))?;
        self.pos += 1;
        Ok(tok)
    }

    fn expect(&mut self, expected: Token) -> Result<()> {
        let got = self.next()?;
        if got != expected {
            bail!("Expected {expected:?}, got {got:?}");
        }
        Ok(())
    }

    fn expect_ident(&mut self, name: &str) -> Result<()> {
        match self.next()? {
            Token::Ident(s) if s == name => Ok(()),
            other => bail!("Expected identifier '{name}', got {other:?}"),
        }
    }

    fn parse_entity_ref(&mut self) -> Result<(String, String)> {
        let mut parts = Vec::new();
        loop {
            match self.next()? {
                Token::Ident(seg) => parts.push(seg),
                other => bail!("Expected entity type segment, got {other:?}"),
            }
            self.expect(Token::ColonColon)?;
            if let Some(Token::Str(_)) = self.peek() {
                if let Token::Str(id) = self.next()? {
                    return Ok((parts.join("::"), id));
                }
            }
        }
    }

    fn parse_scope_clause(&mut self, var_name: &str) -> Result<EntityMatch> {
        self.expect_ident(var_name)?;
        match self.peek() {
            Some(Token::EqEq) => {
                self.next()?;
                let (et, id) = self.parse_entity_ref()?;
                Ok(EntityMatch::Eq {
                    entity_type: et,
                    id,
                })
            }
            Some(Token::Ident(s)) if s == "in" => {
                self.next()?;
                if matches!(self.peek(), Some(Token::LBracket)) {
                    self.next()?;
                    let mut set = Vec::new();
                    while !matches!(self.peek(), Some(Token::RBracket)) {
                        set.push(self.parse_entity_ref()?);
                        if matches!(self.peek(), Some(Token::Comma)) {
                            self.next()?;
                        }
                    }
                    self.expect(Token::RBracket)?;
                    Ok(EntityMatch::InSet(set))
                } else {
                    let (et, id) = self.parse_entity_ref()?;
                    Ok(EntityMatch::In {
                        entity_type: et,
                        id,
                    })
                }
            }
            _ => Ok(EntityMatch::Any),
        }
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Token::OrOr)) {
            self.next()?;
            let rhs = self.parse_and()?;
            lhs = Expr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_cmp()?;
        while matches!(self.peek(), Some(Token::AndAnd)) {
            self.next()?;
            let rhs = self.parse_cmp()?;
            lhs = Expr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        let lhs = self.parse_unary()?;
        let op = match self.peek() {
            Some(Token::EqEq) => Some(Token::EqEq),
            Some(Token::BangEq) => Some(Token::BangEq),
            Some(Token::Lt) => Some(Token::Lt),
            Some(Token::Le) => Some(Token::Le),
            Some(Token::Gt) => Some(Token::Gt),
            Some(Token::Ge) => Some(Token::Ge),
            _ => None,
        };
        if let Some(tok) = op {
            self.next()?;
            let rhs = self.parse_unary()?;
            Ok(match tok {
                Token::EqEq => Expr::Eq(Box::new(lhs), Box::new(rhs)),
                Token::BangEq => Expr::Ne(Box::new(lhs), Box::new(rhs)),
                Token::Lt => Expr::Lt(Box::new(lhs), Box::new(rhs)),
                Token::Le => Expr::Le(Box::new(lhs), Box::new(rhs)),
                Token::Gt => Expr::Gt(Box::new(lhs), Box::new(rhs)),
                Token::Ge => Expr::Ge(Box::new(lhs), Box::new(rhs)),
                _ => unreachable!(),
            })
        } else {
            Ok(lhs)
        }
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        if matches!(self.peek(), Some(Token::Bang)) {
            self.next()?;
            return Ok(Expr::Not(Box::new(self.parse_unary()?)));
        }
        self.parse_primary()
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        match self.next()? {
            Token::LParen => {
                let inner = self.parse_or()?;
                self.expect(Token::RParen)?;
                Ok(inner)
            }
            Token::Int(v) => Ok(Expr::Int(v)),
            Token::Str(s) => Ok(Expr::Str(s)),
            Token::Ident(id) if id == "true" => Ok(Expr::Bool(true)),
            Token::Ident(id) if id == "false" => Ok(Expr::Bool(false)),
            Token::Ident(id) if id == "context" => {
                self.expect(Token::Dot)?;
                match self.next()? {
                    Token::Ident(field) => Ok(Expr::ContextField(field)),
                    other => bail!("Expected context field name, got {other:?}"),
                }
            }
            Token::Ident(id) if id == "resource" => {
                self.expect_ident("in")?;
                let (et, gid) = self.parse_entity_ref()?;
                Ok(Expr::ResourceIn {
                    entity_type: et,
                    id: gid,
                })
            }
            other => bail!("Unexpected token in Cedar expression: {other:?}"),
        }
    }

    fn parse_policies(&mut self) -> Result<Vec<PolicyStmt>> {
        let mut out = Vec::new();
        while self.peek().is_some() {
            let effect = match self.next()? {
                Token::Ident(s) if s == "permit" => AstEffect::Permit,
                Token::Ident(s) if s == "forbid" => AstEffect::Forbid,
                other => bail!("Expected 'permit' or 'forbid', got {other:?}"),
            };
            self.expect(Token::LParen)?;
            let principal = self.parse_scope_clause("principal")?;
            self.expect(Token::Comma)?;
            let action = self.parse_scope_clause("action")?;
            self.expect(Token::Comma)?;
            let resource = self.parse_scope_clause("resource")?;
            self.expect(Token::RParen)?;

            let condition = match self.peek() {
                Some(Token::Ident(s)) if s == "when" || s == "unless" => {
                    let kind = if s == "when" {
                        ConditionKind::When
                    } else {
                        ConditionKind::Unless
                    };
                    self.next()?;
                    self.expect(Token::LBrace)?;
                    let expr = self.parse_or()?;
                    self.expect(Token::RBrace)?;
                    Some((kind, expr))
                }
                _ => None,
            };
            self.expect(Token::Semi)?;

            let idx = out.len() + 1;
            out.push(PolicyStmt {
                id: format!("cedar_policy_{idx}_{effect:?}").to_lowercase(),
                effect,
                principal,
                action,
                resource,
                condition,
            });
        }
        Ok(out)
    }
}

pub fn parse_cedar_bundle(src: &str) -> Result<Vec<PolicyStmt>> {
    let tokens = tokenize(src)?;
    let mut parser = Parser { tokens, pos: 0 };
    parser.parse_policies()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvalVal {
    Bool(bool),
    Int(i64),
    Str(String),
}

pub fn eval_expr(
    expr: &Expr,
    ctx_map: &HashMap<String, EvalVal>,
    resource_is_tier0: bool,
) -> Result<EvalVal> {
    match expr {
        Expr::Bool(b) => Ok(EvalVal::Bool(*b)),
        Expr::Int(i) => Ok(EvalVal::Int(*i)),
        Expr::Str(s) => Ok(EvalVal::Str(s.clone())),
        Expr::ContextField(f) => ctx_map
            .get(f)
            .cloned()
            .ok_or_else(|| anyhow!("Unknown Cedar context field 'context.{f}'")),
        Expr::ResourceIn { entity_type, id } => Ok(EvalVal::Bool(
            entity_type == "AssetGroup" && id == "Tier0_ControlPlane" && resource_is_tier0,
        )),
        Expr::Not(inner) => match eval_expr(inner, ctx_map, resource_is_tier0)? {
            EvalVal::Bool(b) => Ok(EvalVal::Bool(!b)),
            other => bail!("Logical NOT expects bool, got {other:?}"),
        },
        Expr::And(a, b) => match eval_expr(a, ctx_map, resource_is_tier0)? {
            EvalVal::Bool(false) => Ok(EvalVal::Bool(false)),
            EvalVal::Bool(true) => eval_expr(b, ctx_map, resource_is_tier0),
            other => bail!("Logical AND expects bool, got {other:?}"),
        },
        Expr::Or(a, b) => match eval_expr(a, ctx_map, resource_is_tier0)? {
            EvalVal::Bool(true) => Ok(EvalVal::Bool(true)),
            EvalVal::Bool(false) => eval_expr(b, ctx_map, resource_is_tier0),
            other => bail!("Logical OR expects bool, got {other:?}"),
        },
        Expr::Eq(a, b) => Ok(EvalVal::Bool(
            eval_expr(a, ctx_map, resource_is_tier0)? == eval_expr(b, ctx_map, resource_is_tier0)?,
        )),
        Expr::Ne(a, b) => Ok(EvalVal::Bool(
            eval_expr(a, ctx_map, resource_is_tier0)? != eval_expr(b, ctx_map, resource_is_tier0)?,
        )),
        Expr::Lt(a, b) | Expr::Le(a, b) | Expr::Gt(a, b) | Expr::Ge(a, b) => {
            let lv = eval_expr(a, ctx_map, resource_is_tier0)?;
            let rv = eval_expr(b, ctx_map, resource_is_tier0)?;
            match (lv, rv) {
                (EvalVal::Int(x), EvalVal::Int(y)) => Ok(EvalVal::Bool(match expr {
                    Expr::Lt(_, _) => x < y,
                    Expr::Le(_, _) => x <= y,
                    Expr::Gt(_, _) => x > y,
                    Expr::Ge(_, _) => x >= y,
                    _ => unreachable!(),
                })),
                (l, r) => bail!("Numeric comparison expects ints, got {l:?} and {r:?}"),
            }
        }
    }
}
