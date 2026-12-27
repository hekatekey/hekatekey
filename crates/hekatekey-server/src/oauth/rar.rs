//! Rich authorization requests (RFC 9396) in the server: the registry of
//! types in force for an organization, checking a request's
//! `authorization_details`, and showing entries to people.
//!
//! The rules themselves (parsing, the JSON Schema subset, narrowing,
//! enrichment, audience filtering) are
//! `hekatekey_identity::authorization_details`. Where the parameter is
//! accepted: the authorization endpoint (also inside request objects), the
//! device authorization endpoint, the backchannel authentication endpoint,
//! and the token endpoint (narrowing an authorization code, refresh token
//! or token exchange grant).
//!
//! # Showing entries
//!
//! Consent and approval pages list each entry by its type's `display`: a
//! one-line `title` template over the entry (minijinja, sandboxed, with a
//! fuel limit, rendered as plain text — the page escapes it like any other
//! value) and labelled fields picked by JSON Pointer. A type without a
//! display definition is shown as its flattened fields. Nothing a client
//! sent is ever rendered as markup.

use hekatekey_identity::authorization_details::{
    display_value, entry_type, flatten, parse, parse_value, DetailsError, Registry,
};
use hekatekey_identity::oauth_client::OAuthClient;
use minijinja::Environment;
use serde_json::{json, Value};
use uuid::Uuid;

use crate::state::HekatekeyState;
use crate::ui::template_language;
use crate::ApiError;

/// Template instructions one title may spend.
const TITLE_FUEL: u64 = 5_000;
/// Longest rendered title shown.
const MAX_TITLE_CHARS: usize = 200;
/// Longest title a template may produce; a longer one is not shown.
const MAX_TITLE_BYTES: usize = 64 * 1024;

fn title_environment() -> Environment<'static> {
    let mut env = template_language::environment(TITLE_FUEL);
    env.set_recursion_limit(8);
    env
}

/// Whether `source` is a usable title template.
pub(crate) fn compile_title(source: &str) -> Result<(), String> {
    if source.len() > 1000 {
        return Err("at most 1000 characters".to_string());
    }
    let env = title_environment();
    template_language::check_inline(source)?;
    env.template_from_str(source)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// `source` rendered over `entry`, as plain text on one line.
fn render_title(source: &str, entry: &Value) -> Option<String> {
    let env = title_environment();
    template_language::check_inline(source).ok()?;
    let template = env.template_from_str(source).ok()?;
    let rendered = template_language::render(&template, entry, MAX_TITLE_BYTES).ok()?;
    let line: String = rendered
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_TITLE_CHARS)
        .collect();
    let line = line.trim().to_string();
    (!line.is_empty()).then_some(line)
}

/// The registry in force for `org` (the global one for `None`).
pub(crate) async fn registry_for(
    state: &HekatekeyState,
    org: Option<Uuid>,
) -> Result<Registry, ApiError> {
    let settings = match org {
        Some(org) => state.org_settings(org).await?,
        None => state.global_settings().await?,
    };
    Ok(settings.grants.details.clone())
}

/// Parse and check a request's `authorization_details` for `client`
/// against `registry` (§5).
pub(crate) fn check(
    raw: &str,
    registry: &Registry,
    client: &OAuthClient,
) -> Result<Vec<Value>, DetailsError> {
    let entries = parse(raw)?;
    registry.validate(&entries, client.authorization_details_types())?;
    Ok(entries)
}

/// [`check`] for an already decoded value (a request object claim).
pub(crate) fn check_value(
    value: &Value,
    registry: &Registry,
    client: &OAuthClient,
) -> Result<Vec<Value>, DetailsError> {
    let entries = parse_value(value)?;
    registry.validate(&entries, client.authorization_details_types())?;
    Ok(entries)
}

/// Entries as the pages show them (§3.1: with the scopes, on the same
/// screen): `[{type, name, description, title, fields: [{label, value}]}]`.
pub(crate) fn describe(registry: &Registry, entries: &[Value]) -> Vec<Value> {
    entries
        .iter()
        .map(|entry| {
            let kind = registry.get(entry_type(entry));
            let title = kind
                .and_then(|kind| kind.display.title.as_deref())
                .and_then(|source| render_title(source, entry));
            let fields: Vec<Value> = match kind.filter(|kind| !kind.display.fields.is_empty()) {
                Some(kind) => kind
                    .display
                    .fields
                    .iter()
                    .filter_map(|field| {
                        display_value(entry, &field.pointer)
                            .map(|value| json!({ "label": field.label, "value": value }))
                    })
                    .collect(),
                None => flatten(entry)
                    .into_iter()
                    .map(|(label, value)| json!({ "label": label, "value": value }))
                    .collect(),
            };
            json!({
                "type": entry_type(entry),
                "name": kind
                    .and_then(|kind| kind.name.clone())
                    .unwrap_or_else(|| entry_type(entry).to_string()),
                "description": kind.and_then(|kind| kind.description.clone()),
                "title": title,
                "fields": fields,
            })
        })
        .collect()
}

/// One line per entry, for an email or a notification.
pub(crate) fn summary_lines(registry: &Registry, entries: &[Value]) -> Vec<String> {
    describe(registry, entries)
        .into_iter()
        .map(|described| {
            if let Some(title) = described["title"].as_str() {
                return title.to_string();
            }
            let name = described["name"].as_str().unwrap_or_default().to_string();
            let fields: Vec<String> = described["fields"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|f| {
                    format!(
                        "{}: {}",
                        f["label"].as_str().unwrap_or_default(),
                        f["value"].as_str().unwrap_or_default()
                    )
                })
                .collect();
            if fields.is_empty() {
                name
            } else {
                format!("{name} ({})", fields.join(", "))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hekatekey_identity::authorization_details::example_payment_type;

    #[test]
    fn entries_are_shown_by_their_display_or_flattened() {
        let registry = Registry::new(vec![example_payment_type()]);
        let entries = vec![
            json!({
                "type": "https://hekatekey.dev/rar/payment-initiation",
                "instructedAmount": {"currency": "BRL", "amount": "500.00"},
                "creditorName": "Supplier <Y>",
                "creditorAccount": {"iban": "BR15000000000000000000000000"},
            }),
            json!({"type": "urn:unregistered", "actions": ["read"]}),
        ];
        let described = describe(&registry, &entries);
        assert_eq!(
            described[0]["title"], "Pay BRL 500.00 to Supplier <Y>",
            "plain text: the page escapes it"
        );
        assert_eq!(described[0]["name"], "Payment");
        assert_eq!(described[0]["fields"][0]["label"], "Account");
        assert_eq!(
            described[0]["fields"].as_array().unwrap().len(),
            1,
            "absent fields are skipped"
        );
        assert_eq!(described[1]["name"], "urn:unregistered");
        assert_eq!(described[1]["fields"][0]["value"], "read");
        let lines = summary_lines(&registry, &entries);
        assert_eq!(lines[0], "Pay BRL 500.00 to Supplier <Y>");
        assert_eq!(lines[1], "urn:unregistered (actions: read)");
    }

    #[test]
    fn titles_are_sandboxed_and_bounded() {
        assert!(compile_title("{{ creditorName }}").is_ok());
        assert!(compile_title("{% for x in %}").is_err());
        assert!(compile_title("{% extends 'base.html' %}").is_err());
        assert!(compile_title("{% block a %}x{% endblock %}").is_err());
        assert!(compile_title("{% for i in range(100000) %}x{% endfor %}").is_err());
        let looping = concat!(
            "{% for a in [0,1,2,3,4,5,6,7,8,9] %}",
            "{% for b in [0,1,2,3,4,5,6,7,8,9] %}",
            "{% for c in [0,1,2,3,4,5,6,7,8,9] %}",
            "{% for d in [0,1,2,3,4,5,6,7,8,9] %}",
            "x",
            "{% endfor %}{% endfor %}{% endfor %}{% endfor %}",
        );
        assert!(compile_title(looping).is_ok());
        assert_eq!(render_title(looping, &json!({})), None, "out of fuel");
        let long = render_title("{{ a }}", &json!({"a": "y".repeat(500)})).unwrap();
        assert_eq!(long.chars().count(), MAX_TITLE_CHARS);
        assert_eq!(
            render_title("{{ a }}", &json!({"a": "line\nbreak"})).as_deref(),
            Some("line break")
        );
    }
}
