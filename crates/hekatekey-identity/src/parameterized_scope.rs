//! Keycloak parameterized client scopes (`name:value`).
//!
//! String, boolean, integer, custom and username accept a value. Boolean is
//! not repeatable. Custom matches the whole value, and both the pattern and
//! the value are length-capped: Keycloak runs the admin's regexp with no cap
//! (weakness #50470). `user-delegation` and `client-delegation` are refused.
//! Keycloak grants them only after FGAP v2 `delegate`, and this server has
//! no such permission. Accepting the scope would widen impersonation.
//! `always.display.consent` on a parameterized scope that is shown means the
//! user is asked every time. A client that does not ask consent cannot
//! request it.

use regex::Regex;
use serde_json::{Map, Value};

/// `ClientScopeModel.IS_PARAMETERIZED_SCOPE`.
pub const IS_PARAMETERIZED: &str = "is.parameterized.scope";
/// The attribute name from before Keycloak renamed it. Same meaning.
pub const IS_DYNAMIC: &str = "is.dynamic.scope";
pub const SCOPE_TYPE: &str = "parameterized.scope.type";
pub const REGEXP: &str = "parameterized.scope.regexp";
pub const DYNAMIC_REGEXP: &str = "dynamic.scope.regexp";
pub const REPEATABLE: &str = "parameterized.scope.repeatable";
/// `ClientScopeModel` attribute `isAllowUserDataAccess` reads.
pub const ALLOW_USER_DATA: &str = "parameterized.scope.allow.user.data";
/// `ClientScopeModel.IS_ALWAYS_CONSENT`.
pub const ALWAYS_CONSENT: &str = "always.display.consent";
/// `ClientScopeModel.DISPLAY_ON_CONSENT_SCREEN`.
pub const DISPLAY_ON_CONSENT: &str = "display.on.consent.screen";

/// A requested parameter longer than this is refused.
pub const MAX_PARAMETER_LEN: usize = 256;
/// An admin regexp longer than this is refused when the scope is stored.
pub const MAX_REGEXP_LEN: usize = 128;

const DELEGATION: &str =
    "user-delegation and client-delegation scopes are not granted: there is no delegate permission";

/// Whether the attributes mark a parameterized scope.
pub fn flag(attributes: &Map<String, Value>) -> bool {
    truthy(attributes.get(IS_PARAMETERIZED)) || truthy(attributes.get(IS_DYNAMIC))
}

/// Whether a stored client scope is parameterized.
pub fn stored(scope: &crate::keycloak_storage::ClientScopeRow) -> bool {
    scope
        .representation
        .get("attributes")
        .and_then(Value::as_object)
        .is_some_and(flag)
}

/// Why this definition cannot be stored. `None` when it is not parameterized
/// or when a supported type is well formed.
pub fn refuse_definition(attributes: &Map<String, Value>) -> Option<String> {
    if !flag(attributes) {
        return None;
    }
    match attributes
        .get(SCOPE_TYPE)
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "" if truthy(attributes.get(IS_DYNAMIC)) => None,
        "" => Some("a parameterized scope requires parameterized.scope.type".into()),
        "user-delegation" | "client-delegation" => Some(DELEGATION.into()),
        "string" | "boolean" | "integer" | "username" => None,
        "custom" => refuse_regexp(regexp_of(attributes)),
        other => Some(format!(
            "parameterized scope type {other:?} is not supported"
        )),
    }
}

/// The value of `name:value`, trimmed. An empty value is not a parameter.
pub fn parameter<'a>(name: &str, token: &'a str) -> Option<&'a str> {
    let rest = token.strip_prefix(name)?.strip_prefix(':')?;
    let rest = rest.trim();
    (!rest.is_empty()).then_some(rest)
}

/// Whether `token` is `name:value` for this parameterized scope, and whether
/// the type accepts the value.
///
/// `None` when the token is not a parameter of this scope. Username
/// existence is not decided here: the caller checks it once the user is known.
pub fn accepts(attributes: &Map<String, Value>, name: &str, token: &str) -> Option<bool> {
    if !flag(attributes) {
        return None;
    }
    let value = parameter(name, token)?;
    if value.len() > MAX_PARAMETER_LEN {
        return Some(false);
    }
    Some(match type_name(attributes) {
        "" if truthy(attributes.get(IS_DYNAMIC)) => {
            crate::keycloak_representation::scope::dynamic_scope_matches(
                name,
                attributes.get(DYNAMIC_REGEXP).and_then(Value::as_str),
                token,
            )
        }
        "string" | "username" => true,
        "boolean" => value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false"),
        "integer" => parse_long(value),
        "custom" => matches_regexp(regexp_of(attributes), value),
        _ => false,
    })
}

/// Whether this parameterized scope may be requested more than once.
/// Boolean is never repeatable. An explicit `false` stops the others too.
pub fn repeatable(attributes: &Map<String, Value>) -> bool {
    if type_name(attributes) == "boolean" {
        return false;
    }
    match attributes.get(REPEATABLE) {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("false") => false,
        Some(Value::String(value)) if value.eq_ignore_ascii_case("true") => true,
        _ => !matches!(
            type_name(attributes),
            "user-delegation" | "client-delegation"
        ),
    }
}

pub fn is_username(attributes: &Map<String, Value>) -> bool {
    flag(attributes) && type_name(attributes) == "username"
}

/// Keycloak `ClientScopeModel.isAlwaysConsent`: the scope is parameterized,
/// it is shown on the consent screen (absent means shown), and
/// `always.display.consent` is the word true. A scope that is not
/// parameterized ignores the attribute. `yes` is not true.
pub fn always_consent(attributes: &Map<String, Value>) -> bool {
    if !flag(attributes) {
        return false;
    }
    let shown = match attributes.get(DISPLAY_ON_CONSENT) {
        None => true,
        Some(value) => truthy(Some(value)),
    };
    shown && truthy(attributes.get(ALWAYS_CONSENT))
}

/// Whether an administrator opted in to copying the target user's data.
/// Absent means off. There is no FGAP `users().canView` to stand in for it.
pub fn allow_user_data(attributes: &Map<String, Value>) -> bool {
    flag(attributes) && truthy(attributes.get(ALLOW_USER_DATA))
}

/// A requested token whose parameter the type rejects, or the second request
/// of a scope that is not repeatable. `None` when every parameterized
/// request is acceptable on its own.
pub fn refused<'a>(
    scopes: impl IntoIterator<Item = (&'a str, &'a Map<String, Value>, bool)>,
    asked: &'a [String],
) -> Option<&'a str> {
    let scopes: Vec<_> = scopes.into_iter().collect();
    for (name, attributes, api) in &scopes {
        if *api || !flag(attributes) {
            continue;
        }
        let mut hits: Vec<&str> = Vec::new();
        for token in asked {
            // A longer parameterized name owns this request. The shorter
            // one neither grants it nor rejects its value.
            if beaten(name, token, &scopes) {
                continue;
            }
            match accepts(attributes, name, token) {
                Some(true) => hits.push(token.as_str()),
                Some(false) => return Some(token.as_str()),
                None => {}
            }
        }
        if hits.len() > 1 && !repeatable(attributes) {
            return Some(hits[1]);
        }
    }
    None
}

/// `token` is `other:value` for a parameterized scope whose name is longer
/// than `name`. Keycloak binds only that longest prefix.
fn beaten(name: &str, token: &str, scopes: &[(&str, &Map<String, Value>, bool)]) -> bool {
    scopes.iter().any(|(other, attributes, api)| {
        !*api && other.len() > name.len() && flag(attributes) && parameter(other, token).is_some()
    })
}

fn type_name(attributes: &Map<String, Value>) -> &str {
    attributes
        .get(SCOPE_TYPE)
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn regexp_of(attributes: &Map<String, Value>) -> &str {
    attributes
        .get(REGEXP)
        .or_else(|| attributes.get(DYNAMIC_REGEXP))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn refuse_regexp(pattern: &str) -> Option<String> {
    if pattern.is_empty() {
        return Some("custom scope type requires a regex pattern".into());
    }
    if pattern.len() > MAX_REGEXP_LEN {
        return Some("parameterized.scope.regexp is too long".into());
    }
    if Regex::new(&anchored(pattern)).is_err() {
        return Some("parameterized.scope.regexp is not a valid pattern".into());
    }
    None
}

/// Java `String.matches` anchors the whole parameter.
fn anchored(pattern: &str) -> String {
    format!("^(?:{pattern})$")
}

fn matches_regexp(pattern: &str, value: &str) -> bool {
    if pattern.is_empty() || pattern.len() > MAX_REGEXP_LEN {
        return false;
    }
    Regex::new(&anchored(pattern))
        .ok()
        .is_some_and(|compiled| compiled.is_match(value))
}

/// Java `Long.parseLong`, including a leading `+`.
fn parse_long(value: &str) -> bool {
    let value = value.strip_prefix('+').unwrap_or(value);
    !value.is_empty() && value.parse::<i64>().is_ok()
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(value)) => value.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn attrs(kind: &str) -> Map<String, Value> {
        json!({
            "is.parameterized.scope": "true",
            "parameterized.scope.type": kind
        })
        .as_object()
        .unwrap()
        .clone()
    }

    #[test]
    fn each_safe_type_accepts_its_own_values() {
        let integer = attrs("integer");
        assert_eq!(accepts(&integer, "contract", "contract:42"), Some(true));
        assert_eq!(accepts(&integer, "contract", "contract:+7"), Some(true));
        assert_eq!(accepts(&integer, "contract", "contract:-1"), Some(true));
        assert_eq!(accepts(&integer, "contract", "contract:nope"), Some(false));
        assert_eq!(accepts(&integer, "contract", "contract:1.5"), Some(false));
        assert_eq!(accepts(&integer, "contract", "reports:read"), None);
        assert_eq!(accepts(&integer, "contract", "contract"), None);

        let boolean = attrs("boolean");
        assert_eq!(accepts(&boolean, "flag", "flag:TRUE"), Some(true));
        assert_eq!(accepts(&boolean, "flag", "flag:yes"), Some(false));
        assert!(!repeatable(&boolean));

        let mut custom = attrs("custom");
        custom.insert(REGEXP.into(), Value::String("^[a-z]{2}-[0-9]+$".into()));
        assert_eq!(accepts(&custom, "ticket", "ticket:ab-12"), Some(true));
        assert_eq!(accepts(&custom, "ticket", "ticket:NOPE"), Some(false));
        assert!(refuse_definition(&attrs("custom")).is_some());
        assert!(refuse_definition(&attrs("user-delegation")).is_some());
        assert!(refuse_definition(&attrs("string")).is_none());
    }

    #[test]
    fn a_boolean_asked_twice_is_refused_and_an_integer_may_repeat() {
        let boolean = attrs("boolean");
        let integer = attrs("integer");
        let scopes = [("flag", &boolean, false), ("contract", &integer, false)];
        let twice = vec!["flag:true".into(), "flag:false".into()];
        assert_eq!(refused(scopes, &twice), Some("flag:false"));
        let numbers = vec!["contract:42".into(), "contract:7".into()];
        assert_eq!(refused(scopes, &numbers), None);
    }

    #[test]
    fn always_consent_is_a_shown_parameterized_scope_with_the_word_true() {
        let mut shown = attrs("integer");
        assert!(!always_consent(&shown));
        shown.insert(ALWAYS_CONSENT.into(), Value::String("true".into()));
        assert!(always_consent(&shown));
        shown.insert(ALWAYS_CONSENT.into(), Value::String("TRUE".into()));
        assert!(always_consent(&shown));
        shown.insert(ALWAYS_CONSENT.into(), Value::String("yes".into()));
        assert!(!always_consent(&shown));

        shown.insert(ALWAYS_CONSENT.into(), Value::String("true".into()));
        shown.insert(DISPLAY_ON_CONSENT.into(), Value::String("false".into()));
        assert!(!always_consent(&shown));
        shown.insert(DISPLAY_ON_CONSENT.into(), Value::String("TRUE".into()));
        assert!(always_consent(&shown));

        let mut plain = Map::new();
        plain.insert(ALWAYS_CONSENT.into(), Value::String("true".into()));
        assert!(!always_consent(&plain));
    }
}
