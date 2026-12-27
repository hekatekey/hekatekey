//! SCIM filters (RFC 7644 §3.4.2.2): the full ABNF — `eq ne co sw ew gt ge
//! lt le pr`, `and`/`or`/`not`, grouping with parentheses, and complex
//! attribute filters (`emails[type eq "work" and value co "@example.com"]`)
//! — parsed into a [`Filter`] and evaluated against the JSON
//! representation of a resource, driven by the schema: string comparisons
//! follow the attribute's `caseExact` (after Unicode preparation, see
//! [`super::precis`]), `dateTime` compares chronologically, and ordering
//! operators on booleans and binaries are refused with `invalidFilter`.
//!
//! Precedence is grouping, then `not`, then `and`, then `or`; operators,
//! logical keywords and the literals `true`/`false`/`null` are
//! case-insensitive (ABNF literals are). An attribute a resource does not
//! have — including one its resource type does not define — has no value
//! (§3.4.2.1).

use std::cmp::Ordering;
use std::fmt;

use chrono::{DateTime, FixedOffset};
use serde_json::{Number, Value};

use super::error::ScimError;
use super::path::AttrPath;
use super::precis::fold;
use super::schema::{resolve, AttrDef, AttrType, ResourceKind};

/// A comparison operator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompareOp {
    Eq,
    Ne,
    Co,
    Sw,
    Ew,
    Gt,
    Ge,
    Lt,
    Le,
}

impl CompareOp {
    pub const ALL: [CompareOp; 9] = [
        CompareOp::Eq,
        CompareOp::Ne,
        CompareOp::Co,
        CompareOp::Sw,
        CompareOp::Ew,
        CompareOp::Gt,
        CompareOp::Ge,
        CompareOp::Lt,
        CompareOp::Le,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            CompareOp::Eq => "eq",
            CompareOp::Ne => "ne",
            CompareOp::Co => "co",
            CompareOp::Sw => "sw",
            CompareOp::Ew => "ew",
            CompareOp::Gt => "gt",
            CompareOp::Ge => "ge",
            CompareOp::Lt => "lt",
            CompareOp::Le => "le",
        }
    }

    fn parse(word: &str) -> Option<CompareOp> {
        CompareOp::ALL
            .into_iter()
            .find(|op| op.as_str().eq_ignore_ascii_case(word))
    }

    fn is_ordering(self) -> bool {
        matches!(
            self,
            CompareOp::Gt | CompareOp::Ge | CompareOp::Lt | CompareOp::Le
        )
    }

    fn is_substring(self) -> bool {
        matches!(self, CompareOp::Co | CompareOp::Sw | CompareOp::Ew)
    }
}

/// A comparison value (`compValue`).
#[derive(Clone, Debug, PartialEq)]
pub enum CompValue {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
}

impl fmt::Display for CompValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompValue::Null => f.write_str("null"),
            CompValue::Bool(b) => write!(f, "{b}"),
            CompValue::Number(n) => write!(f, "{n}"),
            CompValue::String(s) => f.write_str(&serde_json::to_string(s).map_err(|_| fmt::Error)?),
        }
    }
}

/// A parsed filter.
#[derive(Clone, Debug, PartialEq)]
pub enum Filter {
    /// `attrPath pr`
    Present(AttrPath),
    /// `attrPath op compValue`
    Compare(AttrPath, CompareOp, CompValue),
    /// `attrPath[valFilter]`: the inner filter applies to one value of the
    /// complex attribute at a time.
    Complex(AttrPath, Box<Filter>),
    /// `not (filter)`
    Not(Box<Filter>),
    And(Box<Filter>, Box<Filter>),
    Or(Box<Filter>, Box<Filter>),
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fn grouped(f: &mut fmt::Formatter<'_>, filter: &Filter, parens: bool) -> fmt::Result {
            if parens {
                write!(f, "({filter})")
            } else {
                write!(f, "{filter}")
            }
        }
        match self {
            Filter::Present(path) => write!(f, "{path} pr"),
            Filter::Compare(path, op, value) => write!(f, "{path} {} {value}", op.as_str()),
            Filter::Complex(path, inner) => write!(f, "{path}[{inner}]"),
            Filter::Not(inner) => write!(f, "not ({inner})"),
            Filter::And(left, right) => {
                grouped(f, left, matches!(**left, Filter::Or(..)))?;
                f.write_str(" and ")?;
                grouped(
                    f,
                    right,
                    matches!(**right, Filter::Or(..) | Filter::And(..)),
                )
            }
            Filter::Or(left, right) => {
                grouped(f, left, false)?;
                f.write_str(" or ")?;
                grouped(f, right, matches!(**right, Filter::Or(..)))
            }
        }
    }
}

// ── tokenizer ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq)]
enum Token {
    LParen,
    RParen,
    LBracket,
    RBracket,
    Word(String),
    Str(String),
}

fn tokenize(input: &str) -> Result<Vec<Token>, ScimError> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b' ' | b'\t' | b'\r' | b'\n' => i += 1,
            b'(' => {
                tokens.push(Token::LParen);
                i += 1;
            }
            b')' => {
                tokens.push(Token::RParen);
                i += 1;
            }
            b'[' => {
                tokens.push(Token::LBracket);
                i += 1;
            }
            b']' => {
                tokens.push(Token::RBracket);
                i += 1;
            }
            b'"' => {
                let start = i;
                i += 1;
                let mut closed = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' => i += 2,
                        b'"' => {
                            closed = true;
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                if !closed || i > bytes.len() {
                    return Err(ScimError::invalid_filter("unterminated string"));
                }
                let literal: String = serde_json::from_str(&input[start..i])
                    .map_err(|_| ScimError::invalid_filter("invalid string literal"))?;
                tokens.push(Token::Str(literal));
            }
            _ => {
                let start = i;
                while i < bytes.len()
                    && !matches!(
                        bytes[i],
                        b' ' | b'\t' | b'\r' | b'\n' | b'(' | b')' | b'[' | b']' | b'"'
                    )
                {
                    i += 1;
                }
                tokens.push(Token::Word(input[start..i].to_string()));
            }
        }
    }
    Ok(tokens)
}

// ── parser ───────────────────────────────────────────────────────────────

/// Longest filter expression accepted, in bytes. `POST /.search` accepts
/// JSON bodies up to 1 MiB, so without a length cap one request could feed
/// a large literal into the tokenizer and evaluator.
pub const MAX_FILTER_BYTES: usize = 16 * 1024;

/// Deepest grouping (`(`, `not (`, `[`) a filter may nest. Parsing,
/// validation, evaluation and drop all recurse once per level, so an
/// unbounded depth lets one request overflow the stack and abort the server.
const MAX_FILTER_DEPTH: usize = 32;

/// Most `and`/`or` operators in one filter. Chains build a tree as deep as
/// they are long, with the same recursion hazard as nesting.
const MAX_FILTER_OPERATORS: usize = 256;

struct Parser {
    tokens: Vec<Token>,
    pos: usize,
    in_brackets: bool,
    depth: usize,
    operators: usize,
}

fn keyword(token: Option<&Token>, word: &str) -> bool {
    matches!(token, Some(Token::Word(w)) if w.eq_ignore_ascii_case(word))
}

impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.pos)
    }

    fn next(&mut self) -> Option<Token> {
        let token = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        token
    }

    fn expect(&mut self, wanted: Token, what: &str) -> Result<(), ScimError> {
        match self.next() {
            Some(token) if token == wanted => Ok(()),
            _ => Err(ScimError::invalid_filter(format!("expected {what}"))),
        }
    }

    fn enter(&mut self) -> Result<(), ScimError> {
        self.depth += 1;
        if self.depth > MAX_FILTER_DEPTH {
            return Err(ScimError::invalid_filter(format!(
                "filter nests deeper than {MAX_FILTER_DEPTH} levels"
            )));
        }
        Ok(())
    }

    fn operator(&mut self) -> Result<(), ScimError> {
        self.pos += 1;
        self.operators += 1;
        if self.operators > MAX_FILTER_OPERATORS {
            return Err(ScimError::invalid_filter(format!(
                "filter has more than {MAX_FILTER_OPERATORS} logical operators"
            )));
        }
        Ok(())
    }

    fn parse_or(&mut self) -> Result<Filter, ScimError> {
        let mut left = self.parse_and()?;
        while keyword(self.peek(), "or") {
            self.operator()?;
            let right = self.parse_and()?;
            left = Filter::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_and(&mut self) -> Result<Filter, ScimError> {
        let mut left = self.parse_unary()?;
        while keyword(self.peek(), "and") {
            self.operator()?;
            let right = self.parse_unary()?;
            left = Filter::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }

    fn parse_unary(&mut self) -> Result<Filter, ScimError> {
        if keyword(self.peek(), "not") && self.tokens.get(self.pos + 1) == Some(&Token::LParen) {
            self.pos += 2;
            self.enter()?;
            let inner = self.parse_or()?;
            self.expect(Token::RParen, "')'")?;
            self.depth -= 1;
            return Ok(Filter::Not(Box::new(inner)));
        }
        match self.next() {
            Some(Token::LParen) => {
                self.enter()?;
                let inner = self.parse_or()?;
                self.expect(Token::RParen, "')'")?;
                self.depth -= 1;
                Ok(inner)
            }
            Some(Token::Word(word)) => self.parse_attribute_expression(&word),
            Some(other) => Err(ScimError::invalid_filter(format!(
                "unexpected {}",
                describe(&other)
            ))),
            None => Err(ScimError::invalid_filter("unexpected end of filter")),
        }
    }

    fn parse_attribute_expression(&mut self, word: &str) -> Result<Filter, ScimError> {
        let path = AttrPath::parse(word).map_err(ScimError::invalid_filter)?;
        if path.is_schema_only() {
            return Err(ScimError::invalid_filter(format!(
                "{word:?} names a schema, not an attribute"
            )));
        }
        if self.peek() == Some(&Token::LBracket) {
            if self.in_brackets {
                return Err(ScimError::invalid_filter(
                    "complex attribute filters cannot be nested",
                ));
            }
            if path.sub.is_some() {
                return Err(ScimError::invalid_filter(
                    "a value filter must follow a complex attribute, not a sub-attribute",
                ));
            }
            self.pos += 1;
            self.in_brackets = true;
            let inner = self.parse_or()?;
            self.in_brackets = false;
            self.expect(Token::RBracket, "']'")?;
            return Ok(Filter::Complex(path, Box::new(inner)));
        }
        let op = match self.next() {
            Some(Token::Word(op)) => op,
            _ => {
                return Err(ScimError::invalid_filter(format!(
                    "expected an operator after {word:?}"
                )))
            }
        };
        if op.eq_ignore_ascii_case("pr") {
            return Ok(Filter::Present(path));
        }
        let op = CompareOp::parse(&op)
            .ok_or_else(|| ScimError::invalid_filter(format!("unknown operator {op:?}")))?;
        let value = match self.next() {
            Some(Token::Str(s)) => CompValue::String(s),
            Some(Token::Word(w)) if w.eq_ignore_ascii_case("true") => CompValue::Bool(true),
            Some(Token::Word(w)) if w.eq_ignore_ascii_case("false") => CompValue::Bool(false),
            Some(Token::Word(w)) if w.eq_ignore_ascii_case("null") => CompValue::Null,
            Some(Token::Word(w)) => match serde_json::from_str::<Number>(&w) {
                Ok(n) if w.starts_with(|c: char| c == '-' || c.is_ascii_digit()) => {
                    CompValue::Number(n)
                }
                _ => {
                    return Err(ScimError::invalid_filter(format!(
                        "{w:?} is not a valid comparison value (strings are quoted)"
                    )))
                }
            },
            _ => {
                return Err(ScimError::invalid_filter(format!(
                    "expected a value after {}",
                    op.as_str()
                )))
            }
        };
        Ok(Filter::Compare(path, op, value))
    }
}

fn describe(token: &Token) -> String {
    match token {
        Token::LParen => "'('".into(),
        Token::RParen => "')'".into(),
        Token::LBracket => "'['".into(),
        Token::RBracket => "']'".into(),
        Token::Word(w) => format!("{w:?}"),
        Token::Str(s) => format!("string {s:?}"),
    }
}

fn parse_with(input: &str, in_brackets: bool) -> Result<Filter, ScimError> {
    if input.len() > MAX_FILTER_BYTES {
        return Err(ScimError::invalid_filter(format!(
            "filter exceeds maximum length of {MAX_FILTER_BYTES} bytes"
        )));
    }
    let tokens = tokenize(input)?;
    if tokens.is_empty() {
        return Err(ScimError::invalid_filter("empty filter"));
    }
    let mut parser = Parser {
        tokens,
        pos: 0,
        in_brackets,
        depth: 0,
        operators: 0,
    };
    let filter = parser.parse_or()?;
    if let Some(token) = parser.peek() {
        return Err(ScimError::invalid_filter(format!(
            "unexpected {}",
            describe(token)
        )));
    }
    Ok(filter)
}

/// Parse a `filter` query parameter (or SearchRequest `filter`). Every
/// failure is 400 `invalidFilter`.
pub fn parse(input: &str) -> Result<Filter, ScimError> {
    parse_with(input, false)
}

/// Parse the `valFilter` between the brackets of a PATCH path: attribute
/// names inside are sub-attributes of the bracketed attribute, and
/// brackets cannot nest.
pub fn parse_value_filter(input: &str) -> Result<Filter, ScimError> {
    parse_with(input, true)
}

// ── evaluation ───────────────────────────────────────────────────────────

/// What attribute names in a filter are relative to.
#[derive(Clone, Copy, Debug)]
pub enum Scope {
    /// A whole resource of this type.
    Resource(ResourceKind),
    /// One value of this complex attribute (inside `[...]`).
    Element(&'static AttrDef),
}

/// What an unspecified `primary` is (RFC 7643 §2.4).
static UNSPECIFIED_PRIMARY: Value = Value::Bool(false);

/// The values `path` addresses within `node`, and the definition of those
/// values. Unknown attributes have no definition and no value. Arrays are
/// flattened: `emails.type` yields every email's type.
pub fn raw_values<'a>(
    node: &'a Value,
    scope: Scope,
    path: &AttrPath,
) -> (Option<&'static AttrDef>, Vec<&'a Value>) {
    let mut out = Vec::new();
    match scope {
        Scope::Resource(kind) => {
            if path.is_schema_only() {
                return (None, out);
            }
            let Some(resolved) = resolve(
                kind,
                path.schema.as_deref(),
                &path.attr,
                path.sub.as_deref(),
            ) else {
                return (None, out);
            };
            let container = match resolved.container {
                Some(urn) => node.get(urn),
                None => Some(node),
            };
            let Some(value) = container.and_then(|c| c.get(resolved.attr.name)) else {
                return (Some(resolved.leaf()), out);
            };
            match resolved.sub {
                Some(sub) => {
                    let elements: Vec<&Value> = match value {
                        Value::Array(items) => items.iter().collect(),
                        other => vec![other],
                    };
                    for element in elements {
                        match element.get(sub.name) {
                            Some(v) => push_flat(v, &mut out),
                            None if sub.name == "primary" => out.push(&UNSPECIFIED_PRIMARY),
                            None => {}
                        }
                    }
                }
                None => push_flat(value, &mut out),
            }
            (Some(resolved.leaf()), out)
        }
        Scope::Element(parent) => {
            if path.schema.is_some() || path.sub.is_some() {
                return (None, out);
            }
            let Some(def) = parent.sub(&path.attr) else {
                return (None, out);
            };
            match node.get(def.name) {
                Some(v) => push_flat(v, &mut out),
                None if def.name == "primary" => out.push(&UNSPECIFIED_PRIMARY),
                None => {}
            }
            (Some(def), out)
        }
    }
}

fn push_flat<'a>(value: &'a Value, out: &mut Vec<&'a Value>) {
    match value {
        Value::Array(items) => out.extend(items.iter()),
        Value::Null => {}
        other => out.push(other),
    }
}

/// The comparable values of `path`: like [`raw_values`], except that a
/// multi-valued complex attribute named without a sub-attribute compares
/// its `value` sub-attribute (`emails co "x"` is `emails.value co "x"`).
/// `Err` when the path names a single-valued complex attribute, which has
/// no comparable value.
fn comparable_values<'a>(
    node: &'a Value,
    scope: Scope,
    path: &AttrPath,
) -> Result<(Option<&'static AttrDef>, Vec<&'a Value>), ()> {
    let (def, values) = raw_values(node, scope, path);
    match def {
        Some(def) if def.is_complex() => {
            if !def.multi_valued {
                return Err(());
            }
            let value_def = def.sub("value").ok_or(())?;
            Ok((
                Some(value_def),
                values
                    .into_iter()
                    .filter_map(|element| element.get("value"))
                    .collect(),
            ))
        }
        other => Ok((other, values)),
    }
}

fn is_empty_value(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(items) => items.iter().all(is_empty_value),
        Value::Object(map) => map.values().all(is_empty_value),
        _ => false,
    }
}

fn as_bool(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(b) => Some(*b),
        Value::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        Value::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

fn comp_bool(value: &CompValue) -> Option<bool> {
    match value {
        CompValue::Bool(b) => Some(*b),
        CompValue::String(s) if s.eq_ignore_ascii_case("true") => Some(true),
        CompValue::String(s) if s.eq_ignore_ascii_case("false") => Some(false),
        _ => None,
    }
}

pub(crate) fn parse_datetime(raw: &str) -> Option<DateTime<FixedOffset>> {
    DateTime::parse_from_rfc3339(raw).ok()
}

fn ordered(op: CompareOp, ordering: Ordering) -> bool {
    match op {
        CompareOp::Eq => ordering == Ordering::Equal,
        CompareOp::Gt => ordering == Ordering::Greater,
        CompareOp::Ge => ordering != Ordering::Less,
        CompareOp::Lt => ordering == Ordering::Less,
        CompareOp::Le => ordering != Ordering::Greater,
        _ => false,
    }
}

/// Whether one actual value satisfies `op expected`, for every operator
/// but `ne` (which is "no value is equal").
fn compare_one(op: CompareOp, def: Option<&AttrDef>, actual: &Value, expected: &CompValue) -> bool {
    let ty = def.map(|d| d.ty).unwrap_or(AttrType::String);
    let case_exact = def.is_some_and(|d| d.case_exact);
    match ty {
        AttrType::Boolean => match (as_bool(actual), comp_bool(expected)) {
            (Some(a), Some(b)) => op == CompareOp::Eq && a == b,
            _ => false,
        },
        AttrType::Integer | AttrType::Decimal => match (actual.as_f64(), expected) {
            (Some(a), CompValue::Number(b)) => b
                .as_f64()
                .and_then(|b| a.partial_cmp(&b))
                .is_some_and(|ordering| ordered(op, ordering)),
            _ => false,
        },
        AttrType::DateTime if !op.is_substring() => {
            let (Some(a), CompValue::String(b)) = (actual.as_str(), expected) else {
                return false;
            };
            match (parse_datetime(a), parse_datetime(b)) {
                (Some(a), Some(b)) => ordered(op, a.cmp(&b)),
                _ => false,
            }
        }
        _ => {
            let (Some(a), CompValue::String(b)) = (actual.as_str(), expected) else {
                return false;
            };
            let a = fold(a, case_exact);
            let b = fold(b, case_exact);
            match op {
                CompareOp::Co => a.contains(&b),
                CompareOp::Sw => a.starts_with(&b),
                CompareOp::Ew => a.ends_with(&b),
                other => ordered(other, a.cmp(&b)),
            }
        }
    }
}

fn evaluate(filter: &Filter, scope: Scope, node: &Value) -> bool {
    match filter {
        Filter::And(left, right) => evaluate(left, scope, node) && evaluate(right, scope, node),
        Filter::Or(left, right) => evaluate(left, scope, node) || evaluate(right, scope, node),
        Filter::Not(inner) => !evaluate(inner, scope, node),
        Filter::Present(path) => {
            let (_, values) = raw_values(node, scope, path);
            values.iter().any(|value| !is_empty_value(value))
        }
        Filter::Complex(path, inner) => {
            let (def, values) = raw_values(node, scope, path);
            let Some(def) = def.filter(|def| def.is_complex()) else {
                return false;
            };
            values
                .into_iter()
                .filter(|value| value.is_object())
                .any(|element| evaluate(inner, Scope::Element(def), element))
        }
        Filter::Compare(path, op, expected) => {
            let Ok((def, values)) = comparable_values(node, scope, path) else {
                return false;
            };
            if *expected == CompValue::Null {
                let present = values.iter().any(|value| !is_empty_value(value));
                return match op {
                    CompareOp::Eq => !present,
                    CompareOp::Ne => present,
                    _ => false,
                };
            }
            match op {
                CompareOp::Ne => !values
                    .iter()
                    .any(|value| compare_one(CompareOp::Eq, def, value, expected)),
                op => values
                    .iter()
                    .any(|value| compare_one(*op, def, value, expected)),
            }
        }
    }
}

/// A [`CompValue`] with its constant string normalizations computed once,
/// so evaluating a filter across many resources avoids re-running Unicode
/// preparation and RFC 3339 parsing for every resource.
#[derive(Clone, Debug)]
enum PreparedValue {
    Null,
    Bool(bool),
    Number(Option<f64>),
    String {
        folded_ci: String,
        folded_cs: String,
        parsed_dt: Option<DateTime<FixedOffset>>,
        parsed_bool: Option<bool>,
    },
}

impl PreparedValue {
    fn from_comp(value: &CompValue) -> Self {
        match value {
            CompValue::Null => Self::Null,
            CompValue::Bool(b) => Self::Bool(*b),
            CompValue::Number(n) => Self::Number(n.as_f64()),
            CompValue::String(s) => Self::String {
                folded_ci: fold(s, false),
                folded_cs: fold(s, true),
                parsed_dt: parse_datetime(s),
                parsed_bool: if s.eq_ignore_ascii_case("true") {
                    Some(true)
                } else if s.eq_ignore_ascii_case("false") {
                    Some(false)
                } else {
                    None
                },
            },
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::String { parsed_bool, .. } => *parsed_bool,
            _ => None,
        }
    }
}

/// A [`Filter`] prepared for repeated evaluation across a collection of
/// resources (constant comparison operands are folded once).
#[derive(Clone, Debug)]
pub struct PreparedFilter {
    root: PreparedNode,
}

#[derive(Clone, Debug)]
enum PreparedNode {
    Present(AttrPath),
    Compare(AttrPath, CompareOp, PreparedValue),
    Complex(AttrPath, Box<PreparedNode>),
    Not(Box<PreparedNode>),
    And(Box<PreparedNode>, Box<PreparedNode>),
    Or(Box<PreparedNode>, Box<PreparedNode>),
}

impl PreparedNode {
    fn from_filter(filter: &Filter) -> Self {
        match filter {
            Filter::Present(path) => Self::Present(path.clone()),
            Filter::Compare(path, op, value) => {
                Self::Compare(path.clone(), *op, PreparedValue::from_comp(value))
            }
            Filter::Complex(path, inner) => {
                Self::Complex(path.clone(), Box::new(Self::from_filter(inner)))
            }
            Filter::Not(inner) => Self::Not(Box::new(Self::from_filter(inner))),
            Filter::And(left, right) => Self::And(
                Box::new(Self::from_filter(left)),
                Box::new(Self::from_filter(right)),
            ),
            Filter::Or(left, right) => Self::Or(
                Box::new(Self::from_filter(left)),
                Box::new(Self::from_filter(right)),
            ),
        }
    }
}

fn compare_prepared(
    op: CompareOp,
    def: Option<&AttrDef>,
    actual: &Value,
    expected: &PreparedValue,
) -> bool {
    let ty = def.map(|d| d.ty).unwrap_or(AttrType::String);
    let case_exact = def.is_some_and(|d| d.case_exact);
    match ty {
        AttrType::Boolean => match (as_bool(actual), expected.as_bool()) {
            (Some(a), Some(b)) => op == CompareOp::Eq && a == b,
            _ => false,
        },
        AttrType::Integer | AttrType::Decimal => match (actual.as_f64(), expected) {
            (Some(a), PreparedValue::Number(Some(b))) => a
                .partial_cmp(b)
                .is_some_and(|ordering| ordered(op, ordering)),
            _ => false,
        },
        AttrType::DateTime if !op.is_substring() => {
            let (
                Some(a),
                PreparedValue::String {
                    parsed_dt: Some(b), ..
                },
            ) = (actual.as_str(), expected)
            else {
                return false;
            };
            match parse_datetime(a) {
                Some(a) => ordered(op, a.cmp(b)),
                None => false,
            }
        }
        _ => {
            let (
                Some(a),
                PreparedValue::String {
                    folded_ci,
                    folded_cs,
                    ..
                },
            ) = (actual.as_str(), expected)
            else {
                return false;
            };
            let a = fold(a, case_exact);
            let b = if case_exact { folded_cs } else { folded_ci };
            match op {
                CompareOp::Co => a.contains(b.as_str()),
                CompareOp::Sw => a.starts_with(b.as_str()),
                CompareOp::Ew => a.ends_with(b.as_str()),
                other => ordered(other, a.as_str().cmp(b.as_str())),
            }
        }
    }
}

fn evaluate_prepared(filter: &PreparedNode, scope: Scope, node: &Value) -> bool {
    match filter {
        PreparedNode::And(left, right) => {
            evaluate_prepared(left, scope, node) && evaluate_prepared(right, scope, node)
        }
        PreparedNode::Or(left, right) => {
            evaluate_prepared(left, scope, node) || evaluate_prepared(right, scope, node)
        }
        PreparedNode::Not(inner) => !evaluate_prepared(inner, scope, node),
        PreparedNode::Present(path) => {
            let (_, values) = raw_values(node, scope, path);
            values.iter().any(|value| !is_empty_value(value))
        }
        PreparedNode::Complex(path, inner) => {
            let (def, values) = raw_values(node, scope, path);
            let Some(def) = def.filter(|def| def.is_complex()) else {
                return false;
            };
            values
                .into_iter()
                .filter(|value| value.is_object())
                .any(|element| evaluate_prepared(inner, Scope::Element(def), element))
        }
        PreparedNode::Compare(path, op, expected) => {
            let Ok((def, values)) = comparable_values(node, scope, path) else {
                return false;
            };
            if matches!(expected, PreparedValue::Null) {
                let present = values.iter().any(|value| !is_empty_value(value));
                return match op {
                    CompareOp::Eq => !present,
                    CompareOp::Ne => present,
                    _ => false,
                };
            }
            match op {
                CompareOp::Ne => !values
                    .iter()
                    .any(|value| compare_prepared(CompareOp::Eq, def, value, expected)),
                op => values
                    .iter()
                    .any(|value| compare_prepared(*op, def, value, expected)),
            }
        }
    }
}

impl PreparedFilter {
    /// Whether the resource `node` (of type `kind`) matches.
    pub fn matches(&self, kind: ResourceKind, node: &Value) -> bool {
        evaluate_prepared(&self.root, Scope::Resource(kind), node)
    }
}

impl Filter {
    /// Prepare this filter for evaluating many resources by normalizing its
    /// constant comparison operands once.
    pub fn prepare(&self) -> PreparedFilter {
        PreparedFilter {
            root: PreparedNode::from_filter(self),
        }
    }

    /// Whether the resource `node` (of type `kind`) matches. Call
    /// [`Filter::validate`] first: evaluation itself never fails, and a
    /// comparison the schema does not allow simply does not match.
    pub fn matches(&self, kind: ResourceKind, node: &Value) -> bool {
        evaluate(self, Scope::Resource(kind), node)
    }

    /// Whether one value of a complex attribute matches (the filter of a
    /// PATCH path).
    pub fn matches_element(&self, parent: &'static AttrDef, element: &Value) -> bool {
        evaluate(self, Scope::Element(parent), element)
    }

    /// Refuse comparisons the schema of any of `kinds` forbids: ordering on
    /// booleans and binaries, substring or ordering on booleans and
    /// numbers, a value of the wrong type, comparing a single-valued complex
    /// attribute, or a value filter on a simple attribute. Attributes a type
    /// does not define are not an error (they have no value).
    pub fn validate(&self, kinds: &[ResourceKind]) -> Result<(), ScimError> {
        for kind in kinds {
            validate_in(self, Scope::Resource(*kind))?;
        }
        Ok(())
    }

    /// [`Filter::validate`] for the filter of a PATCH path on `parent`.
    pub fn validate_element(&self, parent: &'static AttrDef) -> Result<(), ScimError> {
        validate_in(self, Scope::Element(parent))
    }

    /// Whether any attribute path in this filter satisfies `predicate`.
    pub fn mentions(&self, predicate: &dyn Fn(&AttrPath) -> bool) -> bool {
        match self {
            Filter::Present(path) | Filter::Compare(path, _, _) => predicate(path),
            Filter::Complex(path, inner) => predicate(path) || inner.mentions(predicate),
            Filter::Not(inner) => inner.mentions(predicate),
            Filter::And(left, right) | Filter::Or(left, right) => {
                left.mentions(predicate) || right.mentions(predicate)
            }
        }
    }
}

fn definition(scope: Scope, path: &AttrPath) -> Option<&'static AttrDef> {
    match scope {
        Scope::Resource(kind) => resolve(
            kind,
            path.schema.as_deref(),
            &path.attr,
            path.sub.as_deref(),
        )
        .map(|r| r.leaf()),
        Scope::Element(parent) => {
            if path.schema.is_some() || path.sub.is_some() {
                None
            } else {
                parent.sub(&path.attr)
            }
        }
    }
}

fn validate_in(filter: &Filter, scope: Scope) -> Result<(), ScimError> {
    match filter {
        Filter::And(left, right) | Filter::Or(left, right) => {
            validate_in(left, scope)?;
            validate_in(right, scope)
        }
        Filter::Not(inner) => validate_in(inner, scope),
        Filter::Present(_) => Ok(()),
        Filter::Complex(path, inner) => {
            if matches!(scope, Scope::Element(_)) {
                return Err(ScimError::invalid_filter(
                    "complex attribute filters cannot be nested",
                ));
            }
            match definition(scope, path) {
                Some(def) if def.is_complex() => validate_in(inner, Scope::Element(def)),
                Some(def) => Err(ScimError::invalid_filter(format!(
                    "{} is not a complex attribute",
                    def.name
                ))),
                None => Ok(()),
            }
        }
        Filter::Compare(path, op, value) => {
            let Some(mut def) = definition(scope, path) else {
                return Ok(());
            };
            if def.is_complex() {
                match def.sub("value") {
                    Some(value_def) if def.multi_valued => def = value_def,
                    _ => {
                        return Err(ScimError::invalid_filter(format!(
                            "{} is a complex attribute; compare one of its sub-attributes",
                            def.name
                        )))
                    }
                }
            }
            check_comparison(def, *op, value)
        }
    }
}

fn check_comparison(def: &AttrDef, op: CompareOp, value: &CompValue) -> Result<(), ScimError> {
    let refuse = |why: &str| {
        Err(ScimError::invalid_filter(format!(
            "{} {} {value}: {why}",
            def.name,
            op.as_str()
        )))
    };
    if *value == CompValue::Null {
        return if matches!(op, CompareOp::Eq | CompareOp::Ne) {
            Ok(())
        } else {
            refuse("null only compares with eq and ne")
        };
    }
    match def.ty {
        AttrType::Boolean => {
            if !matches!(op, CompareOp::Eq | CompareOp::Ne) {
                return refuse("a boolean attribute only supports eq and ne");
            }
            if comp_bool(value).is_none() {
                return refuse("compare a boolean attribute with true or false");
            }
        }
        AttrType::Binary => {
            if op.is_ordering() {
                return refuse("a binary attribute cannot be ordered");
            }
            if !matches!(value, CompValue::String(_)) {
                return refuse("compare a binary attribute with a base64 string");
            }
        }
        AttrType::Integer | AttrType::Decimal => {
            if op.is_substring() {
                return refuse("a numeric attribute does not support co, sw or ew");
            }
            if !matches!(value, CompValue::Number(_)) {
                return refuse("compare a numeric attribute with a number");
            }
        }
        AttrType::DateTime => match value {
            CompValue::String(s) if op.is_substring() || parse_datetime(s).is_some() => {}
            _ => return refuse("compare a dateTime attribute with an RFC 3339 date-time string"),
        },
        AttrType::String | AttrType::Reference | AttrType::Complex => {
            if !matches!(value, CompValue::String(_)) {
                return refuse("compare a string attribute with a quoted string");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::{ScimType, ENTERPRISE_USER_SCHEMA, USER_SCHEMA};
    use serde_json::json;

    fn user() -> Value {
        json!({
            "schemas": [USER_SCHEMA, ENTERPRISE_USER_SCHEMA],
            "id": "2819c223-7f76-453a-919d-413861904646",
            "userName": "Bjensen@Example.com",
            "name": { "familyName": "Jensen", "givenName": "Barbara" },
            "title": "Tour Guide",
            "userType": "Employee",
            "active": true,
            "emails": [
                { "value": "bjensen@example.com", "type": "work", "primary": true },
                { "value": "babs@jensen.org", "type": "home" }
            ],
            "x509Certificates": [{ "value": "MIIB" }],
            "meta": {
                "resourceType": "User",
                "created": "2011-08-01T18:29:49.793Z",
                "lastModified": "2011-08-01T18:29:49.793Z"
            },
            ENTERPRISE_USER_SCHEMA: {
                "employeeNumber": "701984",
                "manager": { "value": "26118915-6090-4610-87e4-49d8ca9f808d" }
            }
        })
    }

    fn check(filter: &str) -> bool {
        let parsed = parse(filter).unwrap_or_else(|e| panic!("{filter}: {e}"));
        parsed.validate(&[ResourceKind::User]).unwrap();
        parsed.matches(ResourceKind::User, &user())
    }

    fn invalid(filter: &str) -> ScimError {
        match parse(filter) {
            Err(e) => e,
            Ok(parsed) => parsed.validate(&[ResourceKind::User]).expect_err(filter),
        }
    }

    // req: rfc7644-3.4.2.2-b, rfc7644-3.4.2.2-e
    #[test]
    fn every_operator_matches_as_the_rfc_describes() {
        assert!(check(r#"userName eq "bjensen@example.com""#));
        assert!(!check(r#"userName ne "bjensen@example.com""#));
        assert!(check(r#"name.familyName co "ens""#));
        assert!(check(r#"userName sw "BJ""#));
        assert!(check(r#"userName ew ".COM""#));
        assert!(check("title pr"));
        assert!(!check("nickName pr"));
        assert!(check(r#"meta.lastModified gt "2011-05-13T04:42:34Z""#));
        assert!(check(r#"meta.lastModified ge "2011-08-01T18:29:49.793Z""#));
        assert!(check(r#"meta.lastModified lt "2012-01-01T00:00:00+02:00""#));
        assert!(check(
            r#"meta.lastModified le "2011-08-01T20:29:49.793+02:00""#
        ));
        assert!(check(r#"title gt "A""#) && !check(r#"title lt "A""#));
        assert!(check("active eq true") && !check("active eq false"));
        assert!(check(r#"emails co "example.com""#));
        assert!(check(r#"emails.type eq "home""#));
        assert!(check(
            r#"urn:ietf:params:scim:schemas:core:2.0:User:userName sw "b""#
        ));
        assert!(check(
            r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber eq "701984""#
        ));
        assert!(check(
            r#"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value pr"#
        ));
        assert!(check("nickName eq null"));
        assert!(!check("title eq null"));
    }

    // req: rfc7644-3.4.2.2-f
    #[test]
    fn precedence_is_grouping_then_not_then_and_then_or() {
        // or binds looser than and: true or (false and false) = true.
        assert!(check(r#"title pr or nickName pr and userType eq "x""#));
        // Grouping overrides: (true or false) and false = false.
        assert!(!check(r#"(title pr or nickName pr) and userType eq "x""#));
        assert!(check(r#"not (nickName pr) and title pr"#));
        assert!(!check(r#"not (title pr or nickName pr)"#));
        assert!(check(
            r#"userType eq "Employee" and (emails co "example.com" or emails.value co "example.org")"#
        ));
        let parsed = parse("a pr or b pr and c pr").unwrap();
        assert!(matches!(parsed, Filter::Or(_, ref right) if matches!(**right, Filter::And(..))));
        let parsed = parse("NOT (a pr) AND b pr").unwrap();
        assert!(matches!(parsed, Filter::And(ref left, _) if matches!(**left, Filter::Not(_))));
    }

    // req: rfc7644-3.4.2.2-d
    #[test]
    fn a_complex_filter_applies_to_one_value_at_a_time() {
        assert!(check(
            r#"emails[type eq "work" and value co "@example.com"]"#
        ));
        // The work email is not at jensen.org, and the home one is not work:
        // both conditions must hold for the SAME value.
        assert!(!check(
            r#"emails[type eq "work" and value co "jensen.org"]"#
        ));
        assert!(check(r#"emails[type eq "home" and not (primary eq true)]"#));
        assert!(check(r#"name[givenName eq "barbara"]"#));
        assert!(!check(r#"emails[type eq "other"]"#));
    }

    // req: rfc7644-3.4.2.2-i, rfc7643-7-f, rfc7643-4.1.1-c
    #[test]
    fn case_sensitivity_follows_case_exact() {
        // userName is caseExact false.
        assert!(check(r#"userName eq "BJENSEN@EXAMPLE.COM""#));
        // id is caseExact true.
        assert!(check(r#"id eq "2819c223-7f76-453a-919d-413861904646""#));
        assert!(!check(r#"id eq "2819C223-7F76-453A-919D-413861904646""#));
        // meta.resourceType is caseExact.
        assert!(!check(r#"meta.resourceType eq "user""#));
        assert!(check(r#"meta.resourceType eq "User""#));
    }

    // req: rfc7643-2.4-c
    #[test]
    fn an_unspecified_primary_is_false() {
        assert!(check(r#"emails[type eq "home" and primary eq false]"#));
        assert!(!check(r#"emails[type eq "work" and primary eq false]"#));
        assert!(check(r#"emails.primary eq false"#));
    }

    // req: rfc7644-3.4.2.2-c
    #[test]
    fn ordering_booleans_and_binaries_is_an_invalid_filter() {
        for filter in [
            "active gt true",
            "active le false",
            r#"x509Certificates.value gt "MII""#,
            r#"x509Certificates.value lt "MII""#,
        ] {
            let err = invalid(filter);
            assert_eq!(err.status, 400);
            assert_eq!(
                err.scim_type,
                Some(super::super::error::ScimType::InvalidFilter),
                "{filter}"
            );
        }
    }

    // req: rfc7644-3.4.2.2-h
    #[test]
    fn unknown_operators_and_malformed_filters_are_invalid() {
        for filter in [
            r#"userName xx "a""#,
            r#"userName eq"#,
            r#"userName eq bob"#,
            r#"(userName pr"#,
            r#"userName pr)"#,
            r#"emails[type eq "work""#,
            r#"emails[type[x eq "y"] pr]"#,
            r#"userName eq "a" and"#,
            r#"not userName pr"#,
            r#"name eq "x""#,
            r#"title eq 5"#,
            r#"meta.created gt "yesterday""#,
            r#"userName pr pr"#,
            "",
            r#"emails.value[type eq "work"]"#,
        ] {
            let err = invalid(filter);
            assert_eq!(
                err.scim_type,
                Some(super::super::error::ScimType::InvalidFilter),
                "{filter:?}"
            );
        }
    }

    // req: rfc7644-3.4.2.1-d
    #[test]
    fn an_attribute_the_type_lacks_has_no_value() {
        let parsed = parse(r#"displayName eq "x" or members pr"#).unwrap();
        parsed
            .validate(&[ResourceKind::User, ResourceKind::Group])
            .unwrap();
        assert!(!parsed.matches(ResourceKind::User, &user()));
        assert!(parse("members pr")
            .unwrap()
            .validate(&[ResourceKind::User])
            .is_ok());
        assert!(!check("members pr"));
        assert!(check("not (members pr)"));
    }

    #[test]
    fn deeply_nested_or_very_long_filters_are_rejected_not_a_stack_overflow() {
        // Each of these used to recurse once per level (parse, evaluate,
        // validate, drop) and overflow the thread stack, aborting the server.
        let n = 200_000;
        let parens = format!("{}userName pr{}", "(".repeat(n), ")".repeat(n));
        assert_eq!(
            parse(&parens).unwrap_err().scim_type,
            Some(ScimType::InvalidFilter)
        );
        let nots = format!("{}userName pr{}", "not (".repeat(n), ")".repeat(n));
        assert_eq!(
            parse(&nots).unwrap_err().scim_type,
            Some(ScimType::InvalidFilter)
        );
        let chain = vec!["userName pr"; n].join(" and ");
        assert_eq!(
            parse(&chain).unwrap_err().scim_type,
            Some(ScimType::InvalidFilter)
        );
        // Reasonable filters still parse.
        let ok = format!("{}userName pr{}", "(".repeat(32), ")".repeat(32));
        assert!(parse(&ok).is_ok());
        assert!(parse(&vec!["userName pr"; 100].join(" or ")).is_ok());
    }

    #[test]
    fn keywords_and_literals_are_case_insensitive() {
        assert!(check(
            r#"userName EQ "bjensen@example.com" AND active Eq True"#
        ));
        assert!(check(r#"active eq "True""#));
        let parsed = parse(r#"a EQ NULL"#).unwrap();
        assert_eq!(parsed, parse("a eq null").unwrap());
    }

    /// A tiny deterministic generator, so the round-trip property runs over
    /// many shapes without a property-testing dependency.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn pick<T: Clone>(&mut self, items: &[T]) -> T {
            items[(self.next() % items.len() as u64) as usize].clone()
        }
    }

    fn random_path(rng: &mut Rng, inside: bool) -> AttrPath {
        let names = [
            "userName", "title", "emails", "name", "active", "value", "type",
        ];
        let mut path = AttrPath::simple(rng.pick(&names));
        if !inside {
            match rng.next() % 4 {
                0 => path.sub = Some(rng.pick(&["value", "givenName", "type"]).to_string()),
                1 => path.schema = Some(USER_SCHEMA.to_string()),
                2 => {
                    path.schema = Some(ENTERPRISE_USER_SCHEMA.to_string());
                    path.attr = "manager".into();
                    path.sub = Some("value".into());
                }
                _ => {}
            }
        }
        path
    }

    fn random_value(rng: &mut Rng) -> CompValue {
        match rng.next() % 5 {
            0 => CompValue::Null,
            1 => CompValue::Bool(rng.next().is_multiple_of(2)),
            2 => CompValue::Number(Number::from(rng.next() % 1000)),
            3 => CompValue::Number(serde_json::from_str("-12.5e3").unwrap()),
            _ => CompValue::String(rng.pick(&[
                "plain".to_string(),
                "with \"quotes\" and \\ slash".to_string(),
                "spaces ( ) [ ] and brackets".to_string(),
                "ünïcödé ｗｉｄｅ".to_string(),
                String::new(),
            ])),
        }
    }

    fn random_filter(rng: &mut Rng, depth: u32, inside: bool) -> Filter {
        let leaf = depth == 0 || rng.next().is_multiple_of(3);
        if leaf {
            return match rng.next() % 3 {
                0 => Filter::Present(random_path(rng, inside)),
                1 if !inside => {
                    let mut path = random_path(rng, true);
                    path.attr = "emails".into();
                    Filter::Complex(path, Box::new(random_filter(rng, 2, true)))
                }
                _ => Filter::Compare(
                    random_path(rng, inside),
                    rng.pick(&CompareOp::ALL),
                    random_value(rng),
                ),
            };
        }
        let left = Box::new(random_filter(rng, depth - 1, inside));
        let right = Box::new(random_filter(rng, depth - 1, inside));
        match rng.next() % 3 {
            0 => Filter::And(left, right),
            1 => Filter::Or(left, right),
            _ => Filter::Not(left),
        }
    }

    // req: rfc7644-3.4.2.2-e, rfc7644-3.4.2.2-f
    #[test]
    fn rendering_then_parsing_gives_back_the_same_filter() {
        let mut rng = Rng(0x5eed_cafe_f00d_d00d);
        for _ in 0..5000 {
            let filter = random_filter(&mut rng, 4, false);
            let text = filter.to_string();
            let reparsed = parse(&text).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(reparsed, filter, "{text}");
            // Rendering is stable.
            assert_eq!(reparsed.to_string(), text);
        }
    }

    #[test]
    fn whitespace_and_redundant_parentheses_do_not_change_the_meaning() {
        let canonical = parse(r#"userName eq "a" and (title pr or nickName pr)"#).unwrap();
        for variant in [
            r#"  userName   eq  "a"   and ( title pr or nickName pr )  "#,
            r#"((userName eq "a")) and ((title pr) or (nickName pr))"#,
        ] {
            assert_eq!(parse(variant).unwrap(), canonical, "{variant}");
        }
    }

    #[test]
    fn rejects_filters_exceeding_max_bytes() {
        let huge = format!(r#"userName eq "{}""#, "a".repeat(MAX_FILTER_BYTES));
        let err = parse(&huge).expect_err("oversized filter must be rejected");
        assert_eq!(err.status, 400);
        let err = parse_value_filter(&huge).expect_err("oversized value filter must be rejected");
        assert_eq!(err.status, 400);
    }

    #[test]
    fn prepared_filter_matches_identically_to_filter() {
        let samples = [
            serde_json::json!({
                "userName": "Ünïcödé",
                "active": true,
                "meta": { "created": "2026-01-02T03:04:05Z" },
                "emails": [{ "value": "Work@Example.COM", "type": "work" }]
            }),
            serde_json::json!({
                "userName": "other",
                "active": false,
                "meta": { "created": "2025-01-01T00:00:00Z" },
                "emails": [{ "value": "home@example.com", "type": "home" }]
            }),
        ];
        for expr in [
            r#"userName eq "ünïcödé""#,
            r#"userName co "NÏC""#,
            r#"active eq true"#,
            r#"meta.created gt "2025-06-01T00:00:00Z""#,
            r#"emails[type eq "work" and value ew "@example.com"]"#,
            r#"not (userName eq "other")"#,
        ] {
            let filter = parse(expr).unwrap();
            let prepared = filter.prepare();
            for sample in &samples {
                assert_eq!(
                    prepared.matches(ResourceKind::User, sample),
                    filter.matches(ResourceKind::User, sample),
                    "mismatch for {expr} on {sample}"
                );
            }
        }
    }
}
