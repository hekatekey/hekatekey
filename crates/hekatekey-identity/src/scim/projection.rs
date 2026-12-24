//! `attributes` and `excludedAttributes` (RFC 7644 §3.4.2.5, §3.9): which
//! attributes a response carries.
//!
//! - With `attributes`, a resource carries `schemas`, every attribute whose
//!   `returned` is `always` (`id`), and the listed attributes — whole, or
//!   only the listed sub-attributes (`name.givenName`, `emails.value`).
//! - With `excludedAttributes`, it carries everything it normally would
//!   except the listed ones; `always` attributes are never excluded.
//! - `returned: never` attributes (`password`) are never in a
//!   representation to begin with, and nothing here can add them.
//!
//! Names are matched case-insensitively and may carry a schema URN; a bare
//! extension URN names the whole extension. Names no schema defines are
//! ignored.

use serde_json::{Map, Value};

use super::path::AttrPath;
use super::schema::{resolve, AttrDef, ResourceKind, Returned};

/// Parsed `attributes`/`excludedAttributes`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Projection {
    include: Option<Vec<AttrPath>>,
    exclude: Vec<AttrPath>,
}

fn parse_list<'a>(items: impl Iterator<Item = &'a str>) -> Vec<AttrPath> {
    items
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .filter_map(|item| AttrPath::parse(item).ok())
        .collect()
}

/// What a projection keeps of one attribute.
enum Selection {
    All,
    Subs(Vec<&'static str>),
}

impl Projection {
    /// From the comma-separated query parameters.
    pub fn from_params(attributes: Option<&str>, excluded: Option<&str>) -> Self {
        Projection {
            include: attributes
                .map(|raw| parse_list(raw.split(',')))
                .filter(|list| !list.is_empty()),
            exclude: excluded
                .map(|raw| parse_list(raw.split(',')))
                .unwrap_or_default(),
        }
    }

    /// From SearchRequest arrays.
    pub fn from_lists(attributes: &[String], excluded: &[String]) -> Self {
        Projection {
            include: Some(parse_list(attributes.iter().map(String::as_str)))
                .filter(|list| !list.is_empty()),
            exclude: parse_list(excluded.iter().map(String::as_str)),
        }
    }

    /// Whether the projection names anything (a PATCH answers 200 with the
    /// resource when `attributes` was given, RFC 7644 §3.5.2).
    pub fn has_attributes(&self) -> bool {
        self.include.is_some()
    }

    /// Which part of `container:attr` the paths in `list` select.
    fn select(
        kind: ResourceKind,
        list: &[AttrPath],
        container: Option<&'static str>,
        def: &'static AttrDef,
    ) -> Option<Selection> {
        let mut subs = Vec::new();
        for path in list {
            if path.is_schema_only() {
                if container.is_some_and(|c| {
                    path.schema
                        .as_deref()
                        .is_some_and(|s| s.eq_ignore_ascii_case(c))
                }) {
                    return Some(Selection::All);
                }
                continue;
            }
            let Some(resolved) = resolve(
                kind,
                path.schema.as_deref(),
                &path.attr,
                path.sub.as_deref(),
            ) else {
                continue;
            };
            if resolved.container != container || resolved.attr.name != def.name {
                continue;
            }
            match resolved.sub {
                None => return Some(Selection::All),
                Some(sub) => subs.push(sub.name),
            }
        }
        (!subs.is_empty()).then_some(Selection::Subs(subs))
    }

    /// `resource` (the full representation of a `kind` resource) as this
    /// projection shapes it.
    pub fn apply(&self, kind: ResourceKind, resource: &Value) -> Value {
        let Some(object) = resource.as_object() else {
            return resource.clone();
        };
        let mut out = Map::new();
        for (key, value) in object {
            if key == "schemas" {
                out.insert(key.clone(), value.clone());
                continue;
            }
            if let Some(extension) = kind.extension(key) {
                let Some(inner) = value.as_object() else {
                    continue;
                };
                let mut kept = Map::new();
                for (name, item) in inner {
                    let Some(def) = extension.attribute(name) else {
                        continue;
                    };
                    if let Some(item) = self.keep(kind, Some(extension.id), def, item) {
                        kept.insert(name.clone(), item);
                    }
                }
                if !kept.is_empty() {
                    out.insert(key.clone(), Value::Object(kept));
                }
                continue;
            }
            let Some(def) = resolve(kind, None, key, None).map(|r| r.attr) else {
                continue;
            };
            if let Some(item) = self.keep(kind, None, def, value) {
                out.insert(key.clone(), item);
            }
        }
        Value::Object(out)
    }

    fn keep(
        &self,
        kind: ResourceKind,
        container: Option<&'static str>,
        def: &'static AttrDef,
        value: &Value,
    ) -> Option<Value> {
        if def.returned == Returned::Never {
            return None;
        }
        if def.returned == Returned::Always {
            return Some(value.clone());
        }
        if let Some(include) = &self.include {
            return match Projection::select(kind, include, container, def)? {
                Selection::All => Some(value.clone()),
                Selection::Subs(subs) => only_subs(value, &subs),
            };
        }
        if def.returned == Returned::Request {
            return None;
        }
        match Projection::select(kind, &self.exclude, container, def) {
            None => Some(value.clone()),
            Some(Selection::All) => None,
            Some(Selection::Subs(subs)) => without_subs(value, &subs),
        }
    }
}

type Object = Map<String, Value>;

fn map_elements(value: &Value, f: &dyn Fn(&Object) -> Object) -> Option<Value> {
    match value {
        Value::Object(object) => {
            let kept = f(object);
            (!kept.is_empty()).then_some(Value::Object(kept))
        }
        Value::Array(items) => {
            let kept: Vec<Value> = items
                .iter()
                .filter_map(Value::as_object)
                .map(f)
                .filter(|m| !m.is_empty())
                .map(Value::Object)
                .collect();
            (!kept.is_empty()).then_some(Value::Array(kept))
        }
        _ => None,
    }
}

fn only_subs(value: &Value, subs: &[&str]) -> Option<Value> {
    map_elements(value, &|object| {
        object
            .iter()
            .filter(|(k, _)| subs.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    })
}

fn without_subs(value: &Value, subs: &[&str]) -> Option<Value> {
    map_elements(value, &|object| {
        object
            .iter()
            .filter(|(k, _)| !subs.contains(&k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scim::{ENTERPRISE_USER_SCHEMA, USER_SCHEMA};
    use serde_json::json;

    fn user() -> Value {
        json!({
            "schemas": [USER_SCHEMA, ENTERPRISE_USER_SCHEMA],
            "id": "u1",
            "userName": "bjensen",
            "name": { "givenName": "Barbara", "familyName": "Jensen" },
            "emails": [{ "value": "b@example.com", "type": "work" }],
            "active": true,
            "meta": { "resourceType": "User", "location": "https://x/Users/u1" },
            ENTERPRISE_USER_SCHEMA: { "department": "Tours", "employeeNumber": "7" }
        })
    }

    // req: rfc7644-3.9-a, rfc7644-3.4.2.5-a
    #[test]
    fn attributes_returns_the_minimum_set_plus_what_was_asked() {
        let out = Projection::from_params(Some("userName,name.givenName,EMAILS.value"), None)
            .apply(ResourceKind::User, &user());
        assert_eq!(
            out,
            json!({
                "schemas": [USER_SCHEMA, ENTERPRISE_USER_SCHEMA],
                "id": "u1",
                "userName": "bjensen",
                "name": { "givenName": "Barbara" },
                "emails": [{ "value": "b@example.com" }]
            })
        );
        let out =
            Projection::from_params(Some(&format!("{ENTERPRISE_USER_SCHEMA}:department")), None)
                .apply(ResourceKind::User, &user());
        assert_eq!(
            out[ENTERPRISE_USER_SCHEMA],
            json!({ "department": "Tours" })
        );
        assert!(out.get("userName").is_none());
        let out = Projection::from_params(Some(ENTERPRISE_USER_SCHEMA), None)
            .apply(ResourceKind::User, &user());
        assert_eq!(out[ENTERPRISE_USER_SCHEMA]["employeeNumber"], "7");
        let out = Projection::from_params(Some(&format!("{USER_SCHEMA}:userName")), None)
            .apply(ResourceKind::User, &user());
        assert_eq!(out["userName"], "bjensen");
    }

    // req: rfc7644-3.9-b, rfc7644-3.4.2.5-b
    #[test]
    fn excluded_attributes_removes_all_but_the_always_returned() {
        let out = Projection::from_params(None, Some("emails,name.familyName,id,meta,nope"))
            .apply(ResourceKind::User, &user());
        assert_eq!(out["id"], "u1", "id is returned always");
        assert!(out.get("emails").is_none());
        assert!(out.get("meta").is_none());
        assert_eq!(out["name"], json!({ "givenName": "Barbara" }));
        assert_eq!(out["userName"], "bjensen");
        let out = Projection::from_params(None, Some(ENTERPRISE_USER_SCHEMA))
            .apply(ResourceKind::User, &user());
        assert!(out.get(ENTERPRISE_USER_SCHEMA).is_none());
    }

    // req: rfc7643-4.1.1-e, rfc7643-4.1.1-j, rfc7643-7-k
    #[test]
    fn a_password_is_never_returned_even_when_asked_for() {
        let mut resource = user();
        resource["password"] = json!("secret");
        let out =
            Projection::from_params(Some("password"), None).apply(ResourceKind::User, &resource);
        assert!(out.get("password").is_none());
        let out =
            Projection::from_params(None, Some("emails")).apply(ResourceKind::User, &resource);
        assert!(out.get("password").is_none());
    }

    #[test]
    fn no_projection_is_the_identity() {
        assert_eq!(
            Projection::default().apply(ResourceKind::User, &user()),
            user()
        );
        assert_eq!(
            Projection::from_params(Some(" , "), Some("")).apply(ResourceKind::User, &user()),
            user()
        );
    }
}
