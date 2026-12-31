//! Keycloak-compatible realm routes: an application configured for Keycloak
//! works against Hekatekey by changing only the host.
//!
//! A Keycloak **realm** is a Hekatekey **organization**, named by its slug
//! (`PUT /organizations/current/slug`). Everything under
//! `/realms/{realm}` is served by the same handlers as the plain routes, in
//! a *realm scope* ([`current`]) that changes four things and nothing
//! else:
//!
//! - the issuer is `{base}/realms/{realm}`, where `base` is an accepted
//!   realm `frontendUrl` or else the deployment issuer (so `iss`, the
//!   discovery document, the `iss` authorization response parameter, the
//!   hosted pages' URLs and every endpoint URL are under that prefix), and a token
//!   is accepted under the realm that issued it only — the issuer check every
//!   verification already makes;
//! - the realm's organization is the only one in play: a client, code,
//!   refresh token or grant of another organization is refused
//!   ([`other_realm`]), and an authorization request signs in to the realm's
//!   organization;
//! - the standard endpoints have Keycloak's paths ([`public_path`]), and
//!   tokens carry Keycloak's claim shapes ([`claims`]);
//! - a client is named by its Keycloak `clientId`, in what it sends and in
//!   what it gets ([`client_ids`]).
//!
//! Keycloak's paths map to Hekatekey's routes like this:
//!
//! | Keycloak (`/realms/{realm}…`)                 | Hekatekey                              |
//! |-----------------------------------------------|---------------------------------------|
//! | (the realm itself)                            | realm public information ([`oidc`])   |
//! | `/.well-known/openid-configuration`           | `/.well-known/openid-configuration`   |
//! | `/.well-known/oauth-authorization-server`     | `/.well-known/oauth-authorization-server` |
//! | `/protocol/openid-connect/auth`               | `/oauth/authorize`                    |
//! | `/protocol/openid-connect/token`              | `/oauth/token`                        |
//! | `/protocol/openid-connect/token/introspect`   | `/oauth/introspect`                   |
//! | `/protocol/openid-connect/userinfo`           | `/oauth/userinfo`                     |
//! | `/protocol/openid-connect/certs`              | `/.well-known/jwks.json`              |
//! | `/protocol/openid-connect/logout`             | `/oauth/logout` (with a `refresh_token` and no `id_token_hint`: `/oauth/revoke`, like Keycloak's back-channel logout) |
//! | `/protocol/openid-connect/revoke`             | `/oauth/revoke`                       |
//! | `/protocol/openid-connect/auth/device`        | `/oauth/device_authorization`         |
//! | `/protocol/openid-connect/ext/ciba/auth`      | `/oauth/bc-authorize`                 |
//! | `/protocol/openid-connect/ext/par/request`    | `/oauth/par`                          |
//!
//! The hosted pages and the other OAuth routes an interaction passes
//! through (`/login`, `/consent`, `/oauth/authorize/resume`, `/ui/…`, …)
//! are served under the realm prefix with their own paths.

pub mod account;
mod account_console;
pub mod admin;
mod broker_token;
pub mod claims;
pub(crate) mod client_ids;
pub mod login_status;
pub(crate) mod mail;
pub mod oidc;
pub mod uma;

// [`admin`]: the Keycloak Admin REST API under `/admin/realms`, and the
// `admin-cli` token endpoint of the `master` realm.

use std::sync::Arc;

use axum::http::StatusCode;
use uuid::Uuid;

use hekatekey_identity::browser_headers::BrowserHeaders;
use hekatekey_identity::keycloak_storage::KeycloakStore;
use hekatekey_identity::languages::Languages;
use hekatekey_identity::storage::Storage;

use crate::ApiError;

tokio::task_local! {
    static REALM: Realm;
}

/// The realm a request came in under.
#[derive(Clone, Debug)]
pub struct Realm {
    /// The realm name: the organization's slug, as in the URL.
    pub name: String,
    pub org_id: Uuid,
    /// The organization's configured default access-token audience
    /// (`TokenConfig::audience()`).
    pub(crate) default_audience: String,
    /// `{frontend}/realms/{name}`, before a custom default audience.
    pub issuer: String,
    /// The API scopes of the organization's catalog.
    pub(crate) api_scopes: hekatekey_identity::client::ScopeSet,
    pub(crate) security_headers: BrowserHeaders,
    pub(crate) languages: Languages,
    /// Authenticator AMR references copied at load. Empty keeps the
    /// session's own `amr`.
    pub(crate) amr_references: Vec<hekatekey_identity::keycloak_import::AmrReference>,
    /// Whether this realm allows email lookup when resolving usernames.
    pub(crate) login_with_email_allowed: bool,
    /// The stores, for the claims the realm adds to tokens.
    pub(crate) storage: Arc<Storage>,
}

/// The realm name as one canonical URL path segment.
pub(crate) fn realm_path_segment(name: &str) -> String {
    let mut url = url::Url::parse("https://realm.invalid/").expect("the URL base is valid");
    url.path_segments_mut()
        .expect("the URL base accepts path segments")
        .push(name);
    url.path().trim_start_matches('/').to_string()
}

impl Realm {
    pub(crate) fn keycloak(&self) -> &dyn KeycloakStore {
        stores(&self.storage)
    }

    /// The realm named `name`, organization `org_id`'s, and its issuer;
    /// `None` while the organization has no issuer.
    pub(crate) async fn load(
        state: &crate::HekatekeyState,
        name: &str,
        org_id: Uuid,
    ) -> Result<Option<(Realm, String)>, ApiError> {
        let settings = state.org_settings(org_id).await?;
        let Some(deployment) = settings.issuer.as_deref() else {
            return Ok(None);
        };
        let mut realm = Realm {
            name: name.to_string(),
            org_id,
            default_audience: String::new(),
            issuer: String::new(),
            api_scopes: settings.scope_catalog.scopes().clone(),
            security_headers: settings.security_headers.clone(),
            languages: settings.languages.clone(),
            amr_references: settings.amr_references.clone(),
            login_with_email_allowed: settings.login_with_email_allowed,
            storage: state.storage.clone(),
        };
        let issuer = realm.issuer_under(&issuer_base(state, org_id, deployment).await?);
        realm.issuer = issuer.clone();
        realm.default_audience = crate::auth::token_routes::TokenConfig::new(&issuer)
            .with_settings(settings.tokens.clone())
            .audience();
        Ok(Some((realm, issuer)))
    }

    /// The realm's issuer under `issuer`, which is the deployment issuer or
    /// an accepted `frontendUrl`.
    pub fn issuer_under(&self, issuer: &str) -> String {
        format!(
            "{}/realms/{}",
            issuer.trim_end_matches('/'),
            realm_path_segment(&self.name)
        )
    }

    /// The Admin REST base URL this realm's admin-api audience mapper writes.
    pub fn admin_api_audience(&self) -> String {
        hekatekey_identity::protocol_mapper::admin_api_audience(&self.issuer, &self.name)
    }
}

/// The issuer base for `org_id`. An accepted realm `frontendUrl` replaces
/// the deployment issuer. Blank, or a stored value that is not https or
/// loopback http without userinfo, query, or fragment, keeps `deployment`.
async fn issuer_base(
    state: &crate::HekatekeyState,
    org_id: Uuid,
    deployment: &str,
) -> Result<String, ApiError> {
    let document = state
        .keycloak()
        .realm_document(org_id)
        .await
        .map_err(|e| crate::internal_error("realm frontend URL", e))?;
    let attributes = document
        .get("attributes")
        .and_then(serde_json::Value::as_object);
    Ok(hekatekey_identity::keycloak_realm::frontend_url(attributes)
        .ok()
        .flatten()
        .unwrap_or_else(|| deployment.to_string()))
}

/// The Keycloak storage. Only code reached through a Keycloak route calls
/// this, and those routes are mounted only when the backend has it.
pub(crate) fn stores(storage: &Storage) -> &dyn KeycloakStore {
    storage
        .keycloak
        .as_deref()
        .expect("a Keycloak route is mounted without Keycloak storage")
}

/// The realm the current request came in under, if any.
pub fn current() -> Option<Realm> {
    REALM.try_with(Realm::clone).ok()
}

/// Run `future` in `realm`'s scope.
pub(crate) async fn scoped<F: std::future::Future>(realm: Realm, future: F) -> F::Output {
    REALM.scope(realm, future).await
}

/// The refusal for a client, code, token or grant of another organization
/// than the realm's.
pub(crate) fn other_realm() -> ApiError {
    ApiError::new(
        StatusCode::BAD_REQUEST,
        "this client, code or token belongs to another realm",
    )
}

/// Keycloak's path (under the realm) for each Hekatekey route it renames.
const RENAMED: &[(&str, &str)] = &[
    ("/oauth/authorize", "/protocol/openid-connect/auth"),
    ("/oauth/token", "/protocol/openid-connect/token"),
    (
        "/oauth/introspect",
        "/protocol/openid-connect/token/introspect",
    ),
    ("/oauth/userinfo", "/protocol/openid-connect/userinfo"),
    ("/.well-known/jwks.json", "/protocol/openid-connect/certs"),
    ("/oauth/logout", "/protocol/openid-connect/logout"),
    ("/oauth/revoke", "/protocol/openid-connect/revoke"),
    (
        "/oauth/device_authorization",
        "/protocol/openid-connect/auth/device",
    ),
    (
        "/oauth/bc-authorize",
        "/protocol/openid-connect/ext/ciba/auth",
    ),
    ("/oauth/par", "/protocol/openid-connect/ext/par/request"),
    // Served there with Keycloak's own protocol ([`login_status`]).
    (
        "/oauth/check_session",
        "/protocol/openid-connect/login-status-iframe.html",
    ),
];

/// Keycloak's path for each Hekatekey route it renames with everything
/// under it: RFC 7591 registration and RFC 7592 management of
/// `…/{client_id}` (`RealmsResource.java:170`,
/// `OIDCClientRegistrationProvider`).
const RENAMED_TREES: &[(&str, &str)] =
    &[("/oauth/register", "/clients-registrations/openid-connect")];

/// `path` with its `from` prefix replaced by `to`, when `path` is `from`
/// or under it.
fn rebase(path: &str, from: &str, to: &str) -> Option<String> {
    let rest = path.strip_prefix(from)?;
    (rest.is_empty() || rest.starts_with('/')).then(|| format!("{to}{rest}"))
}

/// The routes served under a realm with their own path: the metadata, and
/// what an interaction passes through.
const KEPT_PREFIXES: &[&str] = &[
    "/.well-known/openid-configuration",
    "/.well-known/oauth-authorization-server",
    "/oauth/",
    "/login",
    "/consent",
    "/device",
    "/approve/",
    "/interaction/",
    "/ui/",
];

/// `path` (a Hekatekey route) as published: Keycloak's path under a realm
/// route, else itself.
pub(crate) fn public_path(path: &str) -> std::borrow::Cow<'_, str> {
    if current().is_none() {
        return path.into();
    }
    if let Some(renamed) = RENAMED_TREES
        .iter()
        .find_map(|(hekatekey, keycloak)| rebase(path, hekatekey, keycloak))
    {
        return renamed.into();
    }
    RENAMED
        .iter()
        .find(|(hekatekey, _)| *hekatekey == path)
        .map_or(path, |(_, keycloak)| keycloak)
        .into()
}

/// The Hekatekey route a path under a realm (`/protocol/…`, starting with
/// `/`) is served by, `None` for no route.
pub(crate) fn route_for(path: &str) -> Option<std::borrow::Cow<'_, str>> {
    if let Some((hekatekey, _)) = RENAMED.iter().find(|(_, keycloak)| *keycloak == path) {
        return Some((*hekatekey).into());
    }
    if let Some(route) = RENAMED_TREES
        .iter()
        .find_map(|(hekatekey, keycloak)| rebase(path, keycloak, hekatekey))
    {
        return Some(route.into());
    }
    // A Hekatekey path that Keycloak renames is only served by its Keycloak
    // name, so the realm has one URL per endpoint.
    if RENAMED.iter().any(|(hekatekey, _)| *hekatekey == path)
        || RENAMED_TREES
            .iter()
            .any(|(hekatekey, _)| rebase(path, hekatekey, "").is_some())
    {
        return None;
    }
    KEPT_PREFIXES
        .iter()
        .any(|prefix| path == prefix.trim_end_matches('/') || path.starts_with(prefix))
        .then_some(path.into())
}

pub use oidc::wrap;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keycloak_paths_map_to_hekatekey_routes_and_back() {
        assert_eq!(
            route_for("/protocol/openid-connect/token").as_deref(),
            Some("/oauth/token")
        );
        assert_eq!(
            route_for("/protocol/openid-connect/token/introspect").as_deref(),
            Some("/oauth/introspect")
        );
        assert_eq!(
            route_for("/protocol/openid-connect/certs").as_deref(),
            Some("/.well-known/jwks.json")
        );
        assert_eq!(route_for("/login").as_deref(), Some("/login"));
        assert_eq!(
            route_for("/oauth/authorize/resume").as_deref(),
            Some("/oauth/authorize/resume")
        );
        assert_eq!(
            route_for("/oauth/token").as_deref(),
            None,
            "one URL per endpoint"
        );
        assert_eq!(
            route_for("/clients-registrations/openid-connect").as_deref(),
            Some("/oauth/register")
        );
        assert_eq!(
            route_for("/clients-registrations/openid-connect/wsc_1").as_deref(),
            Some("/oauth/register/wsc_1")
        );
        assert_eq!(route_for("/oauth/register").as_deref(), None);
        assert_eq!(route_for("/oauth/register/wsc_1").as_deref(), None);
        assert_eq!(route_for("/auth/me").as_deref(), None);
        assert_eq!(route_for("/admin/organizations").as_deref(), None);
        assert_eq!(
            public_path("/oauth/token"),
            "/oauth/token",
            "outside a realm"
        );
    }

    #[tokio::test]
    async fn inside_a_realm_the_endpoints_have_keycloaks_paths() {
        let realm = Realm {
            name: "acme".into(),
            org_id: Uuid::nil(),
            default_audience: "https://id.example.test/realms/acme".into(),
            issuer: "https://id.example.test/realms/acme".into(),
            api_scopes: Default::default(),
            security_headers: Default::default(),
            languages: Default::default(),
            amr_references: Vec::new(),
            login_with_email_allowed: true,
            storage: Arc::new(hekatekey_postgres::storage(
                sqlx::PgPool::connect_lazy("postgres://localhost/unused").unwrap(),
            )),
        };
        assert_eq!(
            realm.issuer_under("https://id.example.test/"),
            "https://id.example.test/realms/acme"
        );
        scoped(realm, async {
            assert_eq!(
                public_path("/oauth/token"),
                "/protocol/openid-connect/token"
            );
            assert_eq!(
                public_path("/oauth/check_session"),
                "/protocol/openid-connect/login-status-iframe.html"
            );
            assert_eq!(
                public_path("/oauth/register/wsc_1"),
                "/clients-registrations/openid-connect/wsc_1"
            );
            assert_eq!(public_path("/oauth/registered"), "/oauth/registered");
            assert_eq!(current().unwrap().name, "acme");
        })
        .await;
        assert!(current().is_none());
    }
}
