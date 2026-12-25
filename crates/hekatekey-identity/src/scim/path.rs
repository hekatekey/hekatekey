//! Attribute paths (RFC 7644 §3.10, the `attrPath` rule of §3.4.2.2) and
//! PATCH paths (§3.5.2, `PATH = attrPath / valuePath [subAttr]`).
//!
//! A path may carry a schema URN prefix: `name.givenName`,
//! `urn:ietf:params:scim:schemas:core:2.0:User:name.givenName`,
//! `urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value`,
//! or the extension URN alone (the whole extension). Because schema URNs
//! themselves contain `:` and `.` (`...:2.0:User`), the known URNs are
//! matched as prefixes first; an unknown URN is split at its last `:`.

use std::fmt;

use super::error::ScimError;
use super::filter::{self, Filter};
use super::schema::is_attr_name;
use super::{ENTERPRISE_USER_SCHEMA, GROUP_SCHEMA, USER_SCHEMA};

/// `[schema ":"] attr ["." sub]`. `attr` is empty only when the path is a
/// bare extension URN (the whole extension object).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttrPath {
    pub schema: Option<String>,
    pub attr: String,
    pub sub: Option<String>,
}

impl AttrPath {
    pub fn simple(attr: &str) -> Self {
        AttrPath {
            schema: None,
            attr: attr.to_string(),
            sub: None,
        }
    }

    /// Whether this is a bare schema URN (the whole extension).
    pub fn is_schema_only(&self) -> bool {
        self.attr.is_empty()
    }

    /// Parse `raw`. Errors are plain messages; the caller decides the
    /// `scimType` (`invalidFilter`, `invalidPath`, ...).
    pub fn parse(raw: &str) -> Result<AttrPath, String> {
        if raw.is_empty() {
            return Err("empty attribute path".into());
        }
        let (schema, rest) = split_schema(raw)?;
        if rest.is_empty() {
            return match schema {
                Some(schema) => Ok(AttrPath {
                    schema: Some(schema),
                    attr: String::new(),
                    sub: None,
                }),
                None => Err(format!("{raw:?} is not an attribute path")),
            };
        }
        let mut parts = rest.split('.');
        let attr = parts.next().unwrap_or_default();
        let sub = parts.next();
        if parts.next().is_some() {
            return Err(format!("{raw:?} nests deeper than attribute.subAttribute"));
        }
        if !is_attr_name(attr) || attr == "$ref" {
            return Err(format!("{attr:?} is not a valid attribute name"));
        }
        if let Some(sub) = sub {
            if !is_attr_name(sub) {
                return Err(format!("{sub:?} is not a valid sub-attribute name"));
            }
        }
        Ok(AttrPath {
            schema,
            attr: attr.to_string(),
            sub: sub.map(str::to_string),
        })
    }
}

impl fmt::Display for AttrPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(schema) = &self.schema {
            f.write_str(schema)?;
            if self.attr.is_empty() {
                return Ok(());
            }
            f.write_str(":")?;
        }
        f.write_str(&self.attr)?;
        if let Some(sub) = &self.sub {
            write!(f, ".{sub}")?;
        }
        Ok(())
    }
}

const KNOWN_SCHEMAS: [&str; 3] = [ENTERPRISE_USER_SCHEMA, USER_SCHEMA, GROUP_SCHEMA];

/// `(schema URN, remainder)`.
fn split_schema(raw: &str) -> Result<(Option<String>, &str), String> {
    if !raw
        .as_bytes()
        .get(..4)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"urn:"))
    {
        return Ok((None, raw));
    }
    for known in KNOWN_SCHEMAS {
        if raw
            .as_bytes()
            .get(..known.len())
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(known.as_bytes()))
        {
            let rest = &raw[known.len()..];
            if rest.is_empty() {
                return Ok((Some(known.to_string()), ""));
            }
            if let Some(rest) = rest.strip_prefix(':') {
                return Ok((Some(known.to_string()), rest));
            }
        }
    }
    // An unknown URN: the attribute is after the last colon.
    match raw.rfind(':') {
        Some(index) if index > 4 => Ok((Some(raw[..index].to_string()), &raw[index + 1..])),
        _ => Err(format!("{raw:?} is not a valid attribute path")),
    }
}

/// A PATCH operation's `path`: `attrPath`, or `attrPath[valFilter]`
/// optionally followed by `.subAttr`.
#[derive(Clone, Debug, PartialEq)]
pub struct PatchPath {
    pub attr: AttrPath,
    pub filter: Option<Filter>,
    /// The sub-attribute after a value filter (`emails[type eq "work"].value`).
    pub sub: Option<String>,
}

impl PatchPath {
    /// Parse a PATCH path; failures are 400 `invalidPath`.
    pub fn parse(raw: &str) -> Result<PatchPath, ScimError> {
        let raw = raw.trim();
        let invalid = |message: String| ScimError::invalid_path(format!("path {raw:?}: {message}"));
        let Some(open) = raw.find('[') else {
            let attr = AttrPath::parse(raw).map_err(invalid)?;
            return Ok(PatchPath {
                attr,
                filter: None,
                sub: None,
            });
        };
        let close = raw
            .rfind(']')
            .filter(|close| *close > open)
            .ok_or_else(|| invalid("unbalanced '['".into()))?;
        let attr = AttrPath::parse(&raw[..open]).map_err(invalid)?;
        if attr.sub.is_some() || attr.is_schema_only() {
            return Err(invalid(
                "a value filter must follow a multi-valued attribute".into(),
            ));
        }
        let filter =
            filter::parse_value_filter(&raw[open + 1..close]).map_err(|e| invalid(e.detail))?;
        let after = &raw[close + 1..];
        let sub = if after.is_empty() {
            None
        } else {
            let sub = after
                .strip_prefix('.')
                .filter(|sub| is_attr_name(sub))
                .ok_or_else(|| invalid(format!("unexpected {after:?} after the filter")))?;
            Some(sub.to_string())
        };
        Ok(PatchPath {
            attr,
            filter: Some(filter),
            sub,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_dotted_and_urn_paths_parse() {
        assert_eq!(
            AttrPath::parse("userName").unwrap(),
            AttrPath::simple("userName")
        );
        let p = AttrPath::parse("name.givenName").unwrap();
        assert_eq!(
            (p.attr.as_str(), p.sub.as_deref()),
            ("name", Some("givenName"))
        );
        let p = AttrPath::parse(
            "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:manager.value",
        )
        .unwrap();
        assert_eq!(p.schema.as_deref(), Some(ENTERPRISE_USER_SCHEMA));
        assert_eq!(
            (p.attr.as_str(), p.sub.as_deref()),
            ("manager", Some("value"))
        );
        let p = AttrPath::parse("URN:IETF:PARAMS:SCIM:SCHEMAS:CORE:2.0:USER:userName").unwrap();
        assert_eq!(p.schema.as_deref(), Some(USER_SCHEMA));
        assert_eq!(p.attr, "userName");
        let p = AttrPath::parse(ENTERPRISE_USER_SCHEMA).unwrap();
        assert!(p.is_schema_only());
        assert_eq!(p.to_string(), ENTERPRISE_USER_SCHEMA);
        let p = AttrPath::parse("urn:example:custom:1.0:thing").unwrap();
        assert_eq!(p.schema.as_deref(), Some("urn:example:custom:1.0"));
        assert_eq!(p.attr, "thing");
        for bad in ["", "a.b.c", "1abc", "name.", ".x", "a b", "urn:"] {
            assert!(AttrPath::parse(bad).is_err(), "{bad}");
        }
        assert!(AttrPath::parse("members.$ref").is_ok());
    }

    #[test]
    fn patch_paths_with_value_filters_and_trailing_sub_attributes() {
        let p = PatchPath::parse(r#"emails[type eq "work"].value"#).unwrap();
        assert_eq!(p.attr.attr, "emails");
        assert!(p.filter.is_some());
        assert_eq!(p.sub.as_deref(), Some("value"));
        let p = PatchPath::parse(r#"members[value eq "2819c223-7f76-453a-919d-413861904646"]"#)
            .unwrap();
        assert_eq!(p.sub, None);
        let p = PatchPath::parse(
            r#"addresses[type eq "work" and (primary eq true or region pr)].streetAddress"#,
        )
        .unwrap();
        assert_eq!(p.sub.as_deref(), Some("streetAddress"));
        for bad in [
            "emails[type eq \"work\"",
            "emails.value[type eq \"work\"]",
            "emails[type eq \"work\"]value",
            "emails[type zz \"work\"]",
            "emails[]",
        ] {
            let err = PatchPath::parse(bad).unwrap_err();
            assert_eq!(
                err.scim_type,
                Some(super::super::error::ScimType::InvalidPath),
                "{bad}"
            );
        }
    }
}
