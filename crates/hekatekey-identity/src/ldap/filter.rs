//! Search filters (RFC 4515) as values.
//!
//! What a person typed is always a field of a [`Filter`], never a piece of a
//! filter's text, so it cannot change what the filter asks. Text is parsed
//! only for the filters an administrator writes (`customUserSearchFilter`,
//! `groups.ldap.filter`), and written only for logs and tests.

use std::fmt;

/// Longest filter read, in bytes.
pub const MAX_FILTER: usize = 8 * 1024;
/// Deepest nesting read.
const MAX_DEPTH: usize = 16;

/// `memberOf:1.2.840.113556.1.4.1941:=` follows nested groups in Active
/// Directory (`LDAP_MATCHING_RULE_IN_CHAIN`).
pub const RULE_IN_CHAIN: &str = "1.2.840.113556.1.4.1941";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filter {
    And(Vec<Filter>),
    Or(Vec<Filter>),
    Not(Box<Filter>),
    Present(String),
    Equal(String, Vec<u8>),
    AtLeast(String, Vec<u8>),
    AtMost(String, Vec<u8>),
    Approximately(String, Vec<u8>),
    Substrings {
        attribute: String,
        initial: Option<Vec<u8>>,
        any: Vec<Vec<u8>>,
        end: Option<Vec<u8>>,
    },
    Extensible {
        attribute: Option<String>,
        rule: Option<String>,
        dn_attributes: bool,
        value: Vec<u8>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not an LDAP filter")]
pub struct InvalidFilter;

impl Filter {
    pub fn equal(attribute: &str, value: impl AsRef<[u8]>) -> Self {
        Filter::Equal(attribute.to_string(), value.as_ref().to_vec())
    }

    /// Entries with every one of `classes`.
    pub fn object_classes(classes: &[String]) -> Vec<Filter> {
        classes
            .iter()
            .map(|class| Filter::equal("objectClass", class))
            .collect()
    }

    pub fn parse(raw: &str) -> Result<Self, InvalidFilter> {
        let raw = raw.trim();
        if raw.len() > MAX_FILTER {
            return Err(InvalidFilter);
        }
        let (filter, rest) = parse(raw, 0)?;
        if rest.trim().is_empty() {
            Ok(filter)
        } else {
            Err(InvalidFilter)
        }
    }
}

/// Whether `name` is an attribute description (RFC 4512 §2.5): a name or
/// an OID, with options.
pub fn is_attribute(name: &str) -> bool {
    let mut parts = name.split(';');
    let base = parts.next().unwrap_or_default();
    let word = |part: &str| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    let named = base.starts_with(|c: char| c.is_ascii_alphabetic()) && word(base);
    (named || is_oid(base)) && parts.all(word)
}

fn is_oid(raw: &str) -> bool {
    raw.contains('.')
        && raw
            .split('.')
            .all(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()))
}

fn parse(raw: &str, depth: usize) -> Result<(Filter, &str), InvalidFilter> {
    if depth > MAX_DEPTH {
        return Err(InvalidFilter);
    }
    let inner = raw.trim_start().strip_prefix('(').ok_or(InvalidFilter)?;
    let close = |rest: &str| -> Option<usize> { rest.find(')') };
    match inner.chars().next().ok_or(InvalidFilter)? {
        kind @ ('&' | '|') => {
            let mut rest = inner[1..].trim_start();
            let mut parts = Vec::new();
            while !rest.starts_with(')') {
                let (part, after) = parse(rest, depth + 1)?;
                parts.push(part);
                rest = after.trim_start();
            }
            if parts.is_empty() {
                return Err(InvalidFilter);
            }
            let filter = if kind == '&' {
                Filter::And(parts)
            } else {
                Filter::Or(parts)
            };
            Ok((filter, &rest[1..]))
        }
        '!' => {
            let (part, rest) = parse(&inner[1..], depth + 1)?;
            let rest = rest.trim_start().strip_prefix(')').ok_or(InvalidFilter)?;
            Ok((Filter::Not(Box::new(part)), rest))
        }
        _ => {
            let end = close(inner).ok_or(InvalidFilter)?;
            Ok((item(&inner[..end])?, &inner[end + 1..]))
        }
    }
}

fn item(raw: &str) -> Result<Filter, InvalidFilter> {
    let (left, right) = raw.split_once('=').ok_or(InvalidFilter)?;
    let (left, kind) = match left.as_bytes().last() {
        Some(kind @ (b'>' | b'<' | b'~' | b':')) => (&left[..left.len() - 1], *kind),
        _ => (left, b'='),
    };
    let left = left.trim();
    if kind == b':' {
        return extensible(left, right);
    }
    if !is_attribute(left) {
        return Err(InvalidFilter);
    }
    let attribute = left.to_string();
    if kind != b'=' {
        let value = unescape(right)?;
        return Ok(match kind {
            b'>' => Filter::AtLeast(attribute, value),
            b'<' => Filter::AtMost(attribute, value),
            _ => Filter::Approximately(attribute, value),
        });
    }
    if right == "*" {
        return Ok(Filter::Present(attribute));
    }
    let mut parts: Vec<Vec<u8>> = Vec::new();
    for part in right.split('*') {
        parts.push(raw_value(part)?);
    }
    if parts.len() == 1 {
        return Ok(Filter::Equal(attribute, parts.remove(0)));
    }
    let some = |part: Vec<u8>| (!part.is_empty()).then_some(part);
    let end = parts.pop().and_then(some);
    let initial = some(parts.remove(0));
    if parts.iter().any(Vec::is_empty) || (initial.is_none() && end.is_none() && parts.is_empty()) {
        return Err(InvalidFilter);
    }
    Ok(Filter::Substrings {
        attribute,
        initial,
        any: parts,
        end,
    })
}

fn extensible(left: &str, right: &str) -> Result<Filter, InvalidFilter> {
    let mut parts = left.split(':');
    let attribute = parts.next().filter(|a| !a.is_empty());
    let mut dn_attributes = false;
    let mut rule = None;
    for part in parts {
        if part.eq_ignore_ascii_case("dn") && !dn_attributes && rule.is_none() {
            dn_attributes = true;
        } else if rule.is_none() && is_attribute(part) {
            rule = Some(part.to_string());
        } else {
            return Err(InvalidFilter);
        }
    }
    if attribute.is_some_and(|a| !is_attribute(a)) || (attribute.is_none() && rule.is_none()) {
        return Err(InvalidFilter);
    }
    Ok(Filter::Extensible {
        attribute: attribute.map(str::to_string),
        rule,
        dn_attributes,
        value: unescape(right)?,
    })
}

fn unescape(raw: &str) -> Result<Vec<u8>, InvalidFilter> {
    if raw.contains('*') {
        return Err(InvalidFilter);
    }
    raw_value(raw)
}

fn raw_value(raw: &str) -> Result<Vec<u8>, InvalidFilter> {
    let mut value = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'\\' => {
                let mut digit = || {
                    bytes
                        .next()
                        .and_then(|b| char::from(b).to_digit(16))
                        .ok_or(InvalidFilter)
                };
                let (high, low) = (digit()?, digit()?);
                value.push((high * 16 + low) as u8);
            }
            b'(' | b')' | 0 => return Err(InvalidFilter),
            byte => value.push(byte),
        }
    }
    Ok(value)
}

/// `value` as it is written inside a filter (RFC 4515 §3).
struct Escaped<'a>(&'a [u8]);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for &byte in self.0 {
            match byte {
                b'*' | b'(' | b')' | b'\\' => write!(f, "\\{byte:02x}")?,
                0x20..=0x7e => write!(f, "{}", char::from(byte))?,
                byte => write!(f, "\\{byte:02x}")?,
            }
        }
        Ok(())
    }
}

impl fmt::Display for Filter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let all = |f: &mut fmt::Formatter<'_>, sign: char, parts: &[Filter]| {
            write!(f, "({sign}")?;
            parts.iter().try_for_each(|part| write!(f, "{part}"))?;
            f.write_str(")")
        };
        match self {
            Filter::And(parts) => all(f, '&', parts),
            Filter::Or(parts) => all(f, '|', parts),
            Filter::Not(part) => write!(f, "(!{part})"),
            Filter::Present(attribute) => write!(f, "({attribute}=*)"),
            Filter::Equal(attribute, value) => write!(f, "({attribute}={})", Escaped(value)),
            Filter::AtLeast(attribute, value) => write!(f, "({attribute}>={})", Escaped(value)),
            Filter::AtMost(attribute, value) => write!(f, "({attribute}<={})", Escaped(value)),
            Filter::Approximately(attribute, value) => {
                write!(f, "({attribute}~={})", Escaped(value))
            }
            Filter::Substrings {
                attribute,
                initial,
                any,
                end,
            } => {
                write!(f, "({attribute}=")?;
                if let Some(initial) = initial {
                    write!(f, "{}", Escaped(initial))?;
                }
                f.write_str("*")?;
                for part in any {
                    write!(f, "{}*", Escaped(part))?;
                }
                if let Some(end) = end {
                    write!(f, "{}", Escaped(end))?;
                }
                f.write_str(")")
            }
            Filter::Extensible {
                attribute,
                rule,
                dn_attributes,
                value,
            } => {
                write!(f, "({}", attribute.as_deref().unwrap_or_default())?;
                if *dn_attributes {
                    f.write_str(":dn")?;
                }
                if let Some(rule) = rule {
                    write!(f, ":{rule}")?;
                }
                write!(f, ":={})", Escaped(value))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn written_filters_are_read_back() {
        for raw in [
            "(uid=ana)",
            "(&(objectClass=person)(|(uid=ana)(mail=ana@example.org)))",
            "(!(userAccountControl:1.2.840.113556.1.4.803:=2))",
            "(memberOf:1.2.840.113556.1.4.1941:=cn=a,dc=x)",
            "(cn=*)",
            "(cn=a*b*c)",
            "(cn=*b*)",
            r"(cn=a\2ab\28\29\5c)",
            "(modifyTimestamp>=20260101000000Z)",
            "(ou:dn:=people)",
        ] {
            assert_eq!(Filter::parse(raw).unwrap().to_string(), raw);
        }
        assert_eq!(
            Filter::parse(" (& (a=1) (b=2) ) ").unwrap().to_string(),
            "(&(a=1)(b=2))"
        );
    }

    #[test]
    fn malformed_filters_are_refused() {
        for bad in [
            "",
            "uid=ana",
            "(uid=ana",
            "(uid=ana))",
            "(uid=ana)(uid=b)",
            "(&)",
            "(=x)",
            "(u id=x)",
            r"(uid=\zz)",
            "(cn=a**b)",
            "(cn>=a*)",
            "(:=x)",
        ] {
            assert!(Filter::parse(bad).is_err(), "{bad}");
        }
        let deep = format!("{}(a=1){}", "(!".repeat(20), ")".repeat(20));
        assert!(Filter::parse(&deep).is_err());
    }

    proptest! {
        #[test]
        fn a_value_is_only_ever_a_value(value in proptest::collection::vec(any::<u8>(), 0..40)) {
            let filter = Filter::And(vec![
                Filter::equal("objectClass", "person"),
                Filter::equal("uid", &value),
            ]);
            prop_assert_eq!(Filter::parse(&filter.to_string()), Ok(filter));
        }

        #[test]
        fn parsing_never_panics(raw in "\\PC{0,60}") {
            let _ = Filter::parse(&raw);
        }
    }
}
