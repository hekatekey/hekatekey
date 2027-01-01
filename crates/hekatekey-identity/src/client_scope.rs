//! Keycloak's client scopes: the ones every realm starts with.

use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::keycloak_storage::BuiltinScope;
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

/// While a client's service account is on, the realm scope `service_account`
/// is one of its default scopes. While the account is off, that link is
/// gone. Keycloak does this in `ClientManager.updateClientServiceAccount`:
/// an optional link is promoted, a missing one is added, and turning the
/// account off removes whichever link was there.
pub fn reconcile_service_account_scope(
    links: &mut Vec<(Uuid, bool)>,
    scope_id: Uuid,
    enabled: bool,
) {
    if enabled {
        if let Some((_, optional)) = links.iter_mut().find(|(id, _)| *id == scope_id) {
            *optional = false;
        } else {
            links.push((scope_id, false));
        }
    } else {
        links.retain(|(id, _)| *id != scope_id);
    }
}
