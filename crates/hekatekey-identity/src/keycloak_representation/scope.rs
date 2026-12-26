//! A ClientScopeRepresentation.

use serde_json::{json, Map, Value};

use super::Refusal;
use crate::keycloak_storage::BuiltinScope;

/// `ClientScopeResource.scopeNamePattern`: printable ASCII except space,
/// `"` and `\`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// The stored part of a representation, and its name.
pub fn parse(mut body: Map<String, Value>) -> Result<(String, Value), Refusal> {
    let name = match body.remove("name") {
        Some(Value::String(name)) => name,
        _ => return Err(Refusal::invalid("name is required")),
    };
    if !valid_name(&name) {
        return Err(Refusal::invalid(format!(
            "Unexpected name \"{name}\" for ClientScope"
        )));
    }
    body.remove("id");
    Ok((name, Value::Object(body)))
}

pub const OPENID_CONNECT: &str = "openid-connect";

fn builtin(
    name: &'static str,
    description: &str,
    consent_text: Option<&str>,
    include_in_token_scope: bool,
    optional: Option<bool>,
) -> BuiltinScope {
    let mut attributes = Map::new();
    attributes.insert(
        "include.in.token.scope".into(),
        Value::String(include_in_token_scope.to_string()),
    );
    attributes.insert(
        "display.on.consent.screen".into(),
        Value::String(consent_text.is_some().to_string()),
    );
    if let Some(text) = consent_text {
        attributes.insert("consent.screen.text".into(), Value::String(text.into()));
    }
    BuiltinScope {
        name,
        representation: json!({
            "description": description,
            "protocol": OPENID_CONNECT,
            "attributes": attributes,
        }),
        optional,
    }
}

/// Keycloak's built-in OpenID Connect scopes of a new realm and whether
/// each is a default (`Some(false)`) or optional (`Some(true)`) scope
/// (`OIDCLoginProtocolFactory.java:438-640`,
/// `DefaultClientScopes.java:49-57`).
pub fn builtins() -> Vec<BuiltinScope> {
    vec![
        builtin(
            "profile",
            "OpenID Connect built-in scope: profile",
            Some("${profileScopeConsentText}"),
            true,
            Some(false),
        ),
        builtin(
            "email",
            "OpenID Connect built-in scope: email",
            Some("${emailScopeConsentText}"),
            true,
            Some(false),
        ),
        builtin(
            "address",
            "OpenID Connect built-in scope: address",
            Some("${addressScopeConsentText}"),
            true,
            Some(true),
        ),
        builtin(
            "phone",
            "OpenID Connect built-in scope: phone",
            Some("${phoneScopeConsentText}"),
            true,
            Some(true),
        ),
        builtin(
            "offline_access",
            "OpenID Connect built-in scope: offline_access",
            Some("${offlineAccessScopeConsentText}"),
            true,
            Some(true),
        ),
        builtin(
            "roles",
            "OpenID Connect scope for add user roles to the access token",
            Some("${rolesScopeConsentText}"),
            false,
            Some(false),
        ),
        builtin(
            "web-origins",
            "OpenID Connect scope for add allowed web origins to the access token",
            None,
            false,
            Some(false),
        ),
        builtin(
            "microprofile-jwt",
            "Microprofile - JWT built-in scope",
            None,
            true,
            Some(true),
        ),
        builtin(
            "acr",
            "OpenID Connect scope for add acr (authentication context class reference) to the token",
            None,
            false,
            Some(false),
        ),
        builtin(
            "basic",
            "OpenID Connect scope for add all basic claims to the token",
            None,
            false,
            Some(false),
        ),
        builtin(
            "service_account",
            "Specific scope for a client enabled for service accounts",
            None,
            false,
            None,
        ),
        builtin(
            "organization",
            "Additional claims about the organization a subject belongs to",
            Some("${organizationScopeConsentText}"),
            true,
            Some(true),
        ),
    ]
}
