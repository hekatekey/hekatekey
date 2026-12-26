//! Distinguished names (RFC 4514) of directory entries.
//!
//! The name a server returns is sent back byte for byte when it is used
//! (to bind, to modify); what is parsed here only answers whether two names
//! are the same entry and whether one is under another. Any attribute type
//! is accepted, unlike in [`crate::mtls::dn`], and values compare without
//! regard to case, as every directory's naming attributes do.

use std::fmt;

use crate::mtls::dn::prepare;

/// Longest name read, in bytes.
pub const MAX_DN: usize = 8 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("not a distinguished name")]
pub struct InvalidDn;

/// One `type=value` pair, both ready to compare.
type Pair = (String, String);

/// A parsed name. Equality is "names the same entry".
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Dn {
    /// The leaf first, as written; the pairs of each RDN sorted.
    rdns: Vec<Vec<Pair>>,
}

impl Dn {
    pub fn parse(raw: &str) -> Result<Self, InvalidDn> {
        if raw.len() > MAX_DN {
            return Err(InvalidDn);
        }
        if raw.trim().is_empty() {
            return Ok(Dn { rdns: Vec::new() });
        }
        let mut rdns = Vec::new();
        let mut rest = raw;
        loop {
            let mut pairs = Vec::new();
            let more = loop {
                let (attribute, after) = rest.split_once('=').ok_or(InvalidDn)?;
                let attribute = attribute.trim();
                if !super::filter::is_attribute(attribute) {
                    return Err(InvalidDn);
                }
                let (value, end, after) = value(after)?;
                pairs.push((attribute.to_ascii_lowercase(), prepare(&value, true)));
                rest = after;
                match end {
                    Some('+') => continue,
                    Some(_) => break true,
                    None => break false,
                }
            };
            pairs.sort();
            rdns.push(pairs);
            if !more {
                return Ok(Dn { rdns });
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }

    /// Whether this is `base` or an entry below it.
    pub fn is_within(&self, base: &Dn) -> bool {
        self.rdns.len() >= base.rdns.len()
            && self.rdns[self.rdns.len() - base.rdns.len()..] == base.rdns[..]
    }
}

/// Reads one value: it, the separator that ended it, and what follows.
fn value(raw: &str) -> Result<(String, Option<char>, &str), InvalidDn> {
    let raw = raw.trim_start_matches(' ');
    let mut bytes: Vec<u8> = Vec::new();
    // Up to here, spaces were escaped and stay.
    let mut kept = 0;
    let mut chars = raw.char_indices();
    let mut end = (None, "");
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' => {
                let rest = &raw[at + 1..];
                let hex = rest
                    .get(..2)
                    .filter(|pair| pair.bytes().all(|b| b.is_ascii_hexdigit()));
                if let Some(pair) = hex {
                    bytes.push(u8::from_str_radix(pair, 16).map_err(|_| InvalidDn)?);
                    chars.next();
                    chars.next();
                } else {
                    let (_, escaped) = chars.next().ok_or(InvalidDn)?;
                    if !matches!(
                        escaped,
                        ' ' | '"' | '#' | '+' | ',' | ';' | '<' | '=' | '>' | '\\' | '/'
                    ) {
                        return Err(InvalidDn);
                    }
                    bytes.push(escaped as u8);
                }
                kept = bytes.len();
            }
            ',' | ';' | '+' => {
                end = (Some(c), &raw[at + 1..]);
                break;
            }
            '"' | '\0' => return Err(InvalidDn),
            _ => bytes.extend(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    while bytes.len() > kept && bytes.last() == Some(&b' ') {
        bytes.pop();
    }
    let text = String::from_utf8(bytes).map_err(|_| InvalidDn)?;
    Ok((text, end.0, end.1))
}

/// The value of `attribute` in the first RDN of `raw`, as written.
pub fn leaf(raw: &str, attribute: &str) -> Option<String> {
    let mut rest = raw;
    loop {
        let (name, after) = rest.split_once('=')?;
        let (value, end, after) = value(after).ok()?;
        if name.trim().eq_ignore_ascii_case(attribute) {
            return Some(value);
        }
        if end != Some('+') {
            return None;
        }
        rest = after;
    }
}

/// `value` as it is written inside a name (RFC 4514 §2.4).
pub struct Escaped<'a>(pub &'a str);

impl fmt::Display for Escaped<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let last = self.0.chars().count().saturating_sub(1);
        for (at, c) in self.0.chars().enumerate() {
            match c {
                '"' | '+' | ',' | ';' | '<' | '>' | '\\' | '=' => write!(f, "\\{c}")?,
                '#' if at == 0 => f.write_str("\\#")?,
                ' ' if at == 0 || at == last => f.write_str("\\ ")?,
                c if c.is_control() => {
                    for byte in c.encode_utf8(&mut [0; 4]).bytes() {
                        write!(f, "\\{byte:02x}")?;
                    }
                }
                c => write!(f, "{c}")?,
            }
        }
        Ok(())
    }
}

/// The name of the entry `attribute=value` right below `base`.
pub fn child(attribute: &str, value: &str, base: &str) -> String {
    let base = base.trim();
    let separator = if base.is_empty() { "" } else { "," };
    format!("{attribute}={}{separator}{base}", Escaped(value))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn dn(raw: &str) -> Dn {
        Dn::parse(raw).unwrap_or_else(|_| panic!("{raw}"))
    }

    #[test]
    fn names_compare_whatever_their_spelling() {
        assert_eq!(
            dn("uid=Ana, ou=People,dc=Example,dc=org"),
            dn("UID=ana,OU=people,DC=example,DC=org")
        );
        assert_eq!(dn(r"cn=Silva\, Ana,dc=x"), dn(r"CN=silva\2C ana,DC=X"));
        assert_eq!(dn("cn=a+uid=b,dc=x"), dn("uid=B+cn=A,dc=x"));
        assert_ne!(dn("cn=a,cn=b"), dn("cn=b,cn=a"));
        assert_ne!(dn(r"cn=a\,dc=x"), dn("cn=a,dc=x"));
        assert!(dn("").is_empty());
    }

    #[test]
    fn an_entry_is_below_its_base_only() {
        let base = dn("ou=people,dc=example,dc=org");
        assert!(dn("uid=ana,ou=People,dc=example,dc=org").is_within(&base));
        assert!(base.is_within(&base));
        assert!(!dn("uid=ana,ou=other,dc=example,dc=org").is_within(&base));
        assert!(!dn("dc=example,dc=org").is_within(&base));
        // A value that only looks like the base.
        assert!(!dn(r"uid=ana\,ou=people\,dc=example\,dc=org").is_within(&base));
    }

    #[test]
    fn a_leaf_keeps_its_case() {
        assert_eq!(
            leaf(r"CN=Sales\, North,ou=g", "cn").as_deref(),
            Some("Sales, North")
        );
        assert_eq!(leaf("uid=a+cn=B,cn=c", "cn").as_deref(), Some("B"));
        assert_eq!(leaf("uid=a,cn=c", "cn"), None);
    }

    #[test]
    fn malformed_names_are_refused() {
        for bad in [
            "ana", "=x", "cn=a,", r"cn=a\", r"cn=a\q", "c n=a", "cn=\"a\"", r"cn=\ff",
        ] {
            assert!(Dn::parse(bad).is_err(), "{bad}");
        }
        assert!(Dn::parse(&format!("cn={}", "a".repeat(MAX_DN))).is_err());
    }

    proptest! {
        #[test]
        fn a_value_never_leaves_its_place(value in "\\PC{1,40}") {
            let base = dn("ou=people,dc=x");
            let name = dn(&child("uid", &value, "ou=people,dc=x"));
            prop_assert_eq!(name.rdns.len(), 3);
            prop_assert!(name.is_within(&base));
            prop_assert_eq!(&name.rdns[0], &vec![("uid".to_string(), prepare(&value, true))]);
        }

        #[test]
        fn parsing_never_panics(raw in "\\PC{0,60}") {
            let _ = Dn::parse(&raw);
        }
    }
}
