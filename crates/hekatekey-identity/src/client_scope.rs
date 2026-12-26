//! Keycloak's client scopes: the ones every realm starts with, and what the
//! server accepts of one's representation.

use serde_json::{json, Map, Value};

use crate::keycloak_storage::BuiltinScope;
use crate::oidc::ORGANIZATIONS;
use crate::protocol_mapper::{builtin_mappers, OPENID_CONNECT};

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
        mappers: builtin_mappers(name),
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

/// `ClientScopeResource.scopeNamePattern`: printable ASCII except space,
/// `"` and `\\`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// The name of a ClientScopeRepresentation and the part of it that is
/// stored, without the id and the name. `Err` says why it is refused.
pub fn parse(mut scope: Map<String, Value>) -> Result<(String, Value), String> {
    let Some(Value::String(name)) = scope.remove("name") else {
        return Err("name is required".into());
    };
    if !valid_name(&name) {
        return Err(format!("Unexpected name \"{name}\" for ClientScope"));
    }
    // The server answers for these itself.
    if name == "openid" || name == ORGANIZATIONS {
        return Err(format!("the scope {name:?} is the server's own"));
    }
    match scope.get("protocol").and_then(Value::as_str) {
        None => {
            scope.insert("protocol".into(), OPENID_CONNECT.into());
        }
        Some(OPENID_CONNECT) => {}
        Some(other) => {
            return Err(format!(
                "protocol {other:?} is not supported: only {OPENID_CONNECT} scopes have an effect"
            ))
        }
    }
    let parameterized = scope
        .get("attributes")
        .and_then(|attributes| attributes.get("is.parameterized.scope"))
        .is_some_and(|v| v == "true" || v == true);
    if parameterized {
        return Err("parameterized scopes (is.parameterized.scope) are not supported".into());
    }
    scope.remove("id");
    Ok((name, Value::Object(scope)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_json(scope: Value) -> Result<(String, Value), String> {
        parse(scope.as_object().unwrap().clone())
    }

    #[test]
    fn a_scope_keeps_all_but_its_id_and_name() {
        let (name, stored) =
            parse_json(json!({"id": "x", "name": "Billing/v1", "description": "d"})).unwrap();
        assert_eq!(name, "Billing/v1");
        assert_eq!(
            stored,
            json!({"description": "d", "protocol": "openid-connect"})
        );
    }

    #[test]
    fn scopes_without_effect_or_of_the_server_are_refused() {
        for scope in [
            json!({}),
            json!({"name": "a b"}),
            json!({"name": "openid"}),
            json!({"name": "organizations"}),
            json!({"name": "a", "protocol": "saml"}),
            json!({"name": "a", "attributes": {"is.parameterized.scope": "true"}}),
        ] {
            assert!(parse_json(scope.clone()).is_err(), "{scope}");
        }
    }
}
