//! `/admin/realms/{realm}/clients`: the organization's OAuth clients as
//! Keycloak ClientRepresentations, with its SAML clients
//! ([`super::saml_clients`]) among them.
//!
//! Every client has a Hekatekey id (`wsc_…`, derived from the realm and the
//! `clientId` as the importer derives it) and its Keycloak `clientId`,
//! unique in the realm and kept in `hekatekey_keycloak_clients`; the realm
//! routes accept that `clientId` wherever a `client_id` goes. A client made
//! outside this API without a Keycloak `clientId` shows its Hekatekey id.
//! `id` is a UUID derived from the Hekatekey id. Flows map to grant types: `standardFlowEnabled` is
//! `authorization_code` (+ `refresh_token`), `serviceAccountsEnabled` is
//! `client_credentials`. The implicit flow and direct access grants
//! (OAuth 2.1 removes both) are refused. A secret is kept sealed under the
//! key-encryption key, so `GET .../client-secret` can show it as Keycloak
//! does.
//!
//! What a representation sets goes where the server reads it: most
//! attributes to the client's metadata
//! ([`hekatekey_identity::keycloak_client`]), and `consentRequired`,
//! `webOrigins` and the PKCE method to its provider policy. Reading a client
//! takes them back from there. The parts without a place (`rootUrl`,
//! `description`, other attributes, ...) are stored as they are and returned.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::collections::HashMap;

use crate::oauth::resources::ClientPolicy;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_admin_roles::{realm_management_client_id, AdminRole};
use hekatekey_identity::keycloak_client::{
    apply_attributes, attributes_of, post_logout_uris, set_grant, PKCE_METHOD,
    POST_LOGOUT_REDIRECT_URIS,
};
use hekatekey_identity::keycloak_import::hekatekey_client_id;
use hekatekey_identity::keycloak_realm::{self, client_lifetimes};
use hekatekey_identity::keycloak_storage::MapperContainer;
use hekatekey_identity::oauth_client::{
    generate_client_secret, ClientSource, NewOAuthClient, OAuthClient, TokenEndpointAuthMethod,
};
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use hekatekey_identity::saml::keycloak::is_saml;
use hekatekey_identity::session_lifetimes::{ClientLifetimes, SessionLifetimes};
use hekatekey_identity::storage::StoredClientPolicy;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::permissions::check_not_built_in;
use super::{
    created, db, log_without_effect, mappers, object, page, saml_clients, scopes, service_accounts,
    without_effect, Admin, KcError, KcResult, Realm,
};
use crate::auth::login_hardening::ClientContext;
use crate::auth::token_routes::TokenSettings;
use crate::clients::registration::{audit, current_secret, issue_given_secret, prepare_metadata};
use crate::saml::sign_in::client_id as saml_client_id;
use crate::{HekatekeyState, Principal};

/// The namespace of client representation ids.
const CLIENT_NAMESPACE: Uuid = Uuid::from_u128(0x6b9f_1d3e_8a4c_4f0e_9d2b_7c5a_3e1f_0a01);

/// Keys of a ClientRepresentation kept as they are.
const EXTRA_KEYS: &[&str] = &[
    "description",
    "rootUrl",
    "baseUrl",
    "adminUrl",
    "webOrigins",
    "frontchannelLogout",
    "alwaysDisplayInConsole",
    "fullScopeAllowed",
    "surrogateAuthRequired",
];

const GRANT_CODE: &str = "authorization_code";
const GRANT_PASSWORD: &str = "password";
const GRANT_REFRESH: &str = "refresh_token";
const GRANT_CLIENT_CREDENTIALS: &str = "client_credentials";

/// The representation id of a client.
pub(super) fn client_uuid(client_id: &str) -> Uuid {
    Uuid::new_v5(&CLIENT_NAMESPACE, client_id.as_bytes())
}

/// The organization's clients, `realm-management` among them.
pub(super) async fn org_clients(
    state: &HekatekeyState,
    realm: &Realm,
) -> KcResult<Vec<OAuthClient>> {
    let clients = state.oauth.store.list(realm.org_id).await?;
    let built_in = realm_management_client_id(realm.org_id);
    if clients.iter().any(|c| c.client_id == built_in) {
        return Ok(clients);
    }
    state
        .keycloak()
        .seed_realm_management(realm.org_id)
        .await
        .map_err(db("creating the realm-management client"))?;
    Ok(state.oauth.store.list(realm.org_id).await?)
}

/// Hekatekey client id to Keycloak `clientId`, for the realm's clients of
/// either protocol.
pub(super) struct ClientIds(HashMap<String, String>);

impl ClientIds {
    pub(super) async fn load(state: &HekatekeyState, realm: &Realm) -> KcResult<Self> {
        let mut ids = state.keycloak().keycloak_client_ids(realm.org_id).await?;
        for sp in saml_clients::all(state, realm).await? {
            ids.insert(saml_client_id(sp.id), sp.entity_id);
        }
        Ok(Self(ids))
    }

    /// The `clientId` of `client` (its Hekatekey id when it has none).
    pub(super) fn of<'a>(&'a self, client_id: &'a str) -> &'a str {
        self.0
            .get(client_id)
            .map(String::as_str)
            .unwrap_or(client_id)
    }
}

/// The client of either protocol whose representation id is `raw`: what may
/// have roles.
pub(super) async fn any_client_by_uuid(
    state: &HekatekeyState,
    realm: &Realm,
    raw: &str,
) -> KcResult<OAuthClient> {
    match saml_clients::find(state, realm, raw).await? {
        Some(sp) => Ok(saml_clients::as_client(&sp)),
        None => client_by_uuid(state, realm, raw).await,
    }
}

/// The OAuth client whose representation id is `raw`.
pub(super) async fn client_by_uuid(
    state: &HekatekeyState,
    realm: &Realm,
    raw: &str,
) -> KcResult<OAuthClient> {
    let not_found = || KcError::not_found("Could not find client");
    let id = Uuid::parse_str(raw).map_err(|_| not_found())?;
    org_clients(state, realm)
        .await?
        .into_iter()
        .find(|c| client_uuid(&c.client_id) == id)
        .ok_or_else(not_found)
}

/// The client whose representation id is `raw`, to change or to see the
/// secret of ([`Admin::check_client`]).
pub(super) async fn client_to_change(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    raw: &str,
) -> KcResult<OAuthClient> {
    let client = client_by_uuid(state, realm, raw).await?;
    check_not_built_in(realm, Some(&client.client_id))?;
    admin.check_client(state, realm, &client).await?;
    Ok(client)
}

/// The representation, with the secret when Hekatekey can show it and the
/// caller may manage the client.
async fn full(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client: &OAuthClient,
    keycloak_id: &str,
) -> KcResult<Value> {
    // A lifetime set when the deployment allowed longer is capped by it.
    let mut policy = policy(state, &client.client_id).await?;
    let settings = state.org_settings(realm.org_id).await?;
    let longest = settings.tokens.longest_access_token_ttl;
    policy.lifetimes = policy.lifetimes.in_force(longest);
    let mut value = representation(
        client,
        keycloak_id,
        &extras(state, &client.client_id).await?,
        &policy,
    );
    if client.auth_method().uses_secret()
        && !state.is_sealed()
        && admin.holds(&[AdminRole::ManageClients])
        && admin.check_client(state, realm, client).await.is_ok()
    {
        if let Ok(Some(secret)) = current_secret(state, client).await {
            value["secret"] = Value::String(secret);
        }
    }
    let tokens = state
        .keycloak()
        .token_configuration(realm.org_id, &client.client_id)
        .await?;
    let names = |optional: bool| -> Vec<&str> {
        tokens
            .scopes
            .iter()
            .filter(|s| s.optional == optional)
            .map(|s| s.name.as_str())
            .collect()
    };
    value["fullScopeAllowed"] = json!(!tokens.restricted);
    value["defaultClientScopes"] = json!(names(false));
    value["optionalClientScopes"] = json!(names(true));
    mappers::show(&mut value, &tokens.mappers);
    Ok(value)
}

/// The `defaultClientScopes` and `optionalClientScopes` a representation
/// gives, as `(scope_id, optional)`; `None` when it gives neither. One list
/// alone empties the other, and a scope in both is a default one
/// (`RepresentationToModel.updateClientScopes`).
async fn given_scopes(
    state: &HekatekeyState,
    realm: &Realm,
    body: &Map<String, Value>,
) -> KcResult<Option<Vec<(Uuid, bool)>>> {
    let scopes = scopes::all(state, realm).await?;
    let mut links: Vec<(Uuid, bool)> = Vec::new();
    let mut given = false;
    for (key, optional) in [
        ("defaultClientScopes", false),
        ("optionalClientScopes", true),
    ] {
        let Some(names) = body.get(key).filter(|names| !names.is_null()) else {
            continue;
        };
        given = true;
        for name in names.as_array().into_iter().flatten() {
            let scope = scopes
                .iter()
                .find(|s| Some(s.name.as_str()) == name.as_str())
                .ok_or_else(|| {
                    KcError::bad_request(format!("{key}: the realm has no client scope {name}"))
                })?;
            if !links.iter().any(|(id, _)| *id == scope.scope_id) {
                links.push((scope.scope_id, optional));
            }
        }
    }
    Ok(given.then_some(links))
}

/// Whether two lists of scope assignments are the same.
fn same_links(a: &[(Uuid, bool)], b: &[(Uuid, bool)]) -> bool {
    a.len() == b.len() && a.iter().all(|link| b.contains(link))
}

/// Store the scopes and protocol mappers a representation gives. A client
/// that just got its service account gets the scope of that name too
/// (`ClientManager.enableServiceAccount`).
async fn store_token_settings(
    state: &HekatekeyState,
    realm: &Realm,
    client_id: &str,
    scopes: Option<Vec<(Uuid, bool)>>,
    protocol_mappers: Option<Vec<ProtocolMapper>>,
    service_account_enabled: bool,
) -> KcResult<()> {
    let store = state.keycloak();
    let links = match scopes {
        Some(links) => {
            store.set_client_scope_links(client_id, &links).await?;
            links
        }
        // A client's scopes are the realm's of when it was created.
        None => store.client_scope_links(realm.org_id, client_id).await?,
    };
    if service_account_enabled {
        let scopes = scopes::all(state, realm).await?;
        if let Some(scope) = scopes.iter().find(|s| s.name == "service_account") {
            if !links.iter().any(|(id, _)| *id == scope.scope_id) {
                store
                    .set_client_scope_link(client_id, scope.scope_id, false)
                    .await?;
            }
        }
    }
    if let Some(protocol_mappers) = protocol_mappers {
        store
            .replace_protocol_mappers(
                realm.org_id,
                &MapperContainer::Client(client_id.to_string()),
                &protocol_mappers,
            )
            .await?;
    }
    Ok(())
}

pub(super) async fn extras(
    state: &HekatekeyState,
    client_id: &str,
) -> KcResult<Map<String, Value>> {
    let stored = state
        .keycloak()
        .client_extras(client_id)
        .await
        .map_err(db("reading client extras"))?;
    Ok(match stored {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    })
}

async fn store_extras(
    state: &HekatekeyState,
    client_id: &str,
    extras: Map<String, Value>,
) -> KcResult<()> {
    state
        .keycloak()
        .set_client_extras(client_id, &Value::Object(extras))
        .await
        .map_err(db("storing client extras"))
}

async fn policy(state: &HekatekeyState, client_id: &str) -> KcResult<StoredClientPolicy> {
    Ok(state.provider.oidc.client_policy(client_id).await?)
}

/// The origins `webOrigins` names besides the redirect URIs' own (`+`),
/// which are always allowed.
fn origins(value: &Value) -> Result<Vec<String>, String> {
    let mut origins = Vec::new();
    for raw in value.as_array().into_iter().flatten() {
        let raw = raw.as_str().unwrap_or_default();
        if raw == "+" || raw.is_empty() {
            continue;
        }
        let origin = raw.trim_end_matches('/').to_ascii_lowercase();
        if origin.contains('*') || !crate::oauth::resources::is_origin(&origin) {
            return Err(format!(
                "webOrigins: {raw:?} is not an origin (scheme://host[:port], https unless \
                 loopback; no wildcard)"
            ));
        }
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Ok(origins)
}

/// The algorithms responses to a client are signed with.
const RESPONSE_ALGORITHMS: [&str; 3] = [
    "id_token_signed_response_alg",
    "userinfo_signed_response_alg",
    "authorization_signed_response_alg",
];

fn authenticator(method: TokenEndpointAuthMethod) -> &'static str {
    match method {
        TokenEndpointAuthMethod::PrivateKeyJwt => "client-jwt",
        TokenEndpointAuthMethod::ClientSecretJwt => "client-secret-jwt",
        TokenEndpointAuthMethod::TlsClientAuth
        | TokenEndpointAuthMethod::SelfSignedTlsClientAuth => "client-x509",
        _ => "client-secret",
    }
}

/// Every attribute of a client: the stored ones under what its metadata and
/// policy say.
fn attributes(
    metadata: &Map<String, Value>,
    extras: &Map<String, Value>,
    policy: &StoredClientPolicy,
) -> Map<String, Value> {
    let mut all = extras
        .get("attributes")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    // `+` follows the redirect URIs: kept while it says what is in force.
    let list = |name: &str| -> Vec<&str> {
        metadata
            .get(name)
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect()
    };
    let written = all.remove(POST_LOGOUT_REDIRECT_URIS).filter(|raw| {
        post_logout_uris(raw.as_str(), &list("redirect_uris")) == list("post_logout_redirect_uris")
    });
    all.extend(attributes_of(metadata));
    if let Some(written) = written {
        all.insert(POST_LOGOUT_REDIRECT_URIS.into(), written);
    }
    // A public client needs PKCE whatever its attributes say.
    if metadata.get("token_endpoint_auth_method") != Some(&json!("none")) {
        if policy.require_pkce {
            all.insert(PKCE_METHOD.into(), "S256".into());
        } else {
            all.remove(PKCE_METHOD);
        }
    }
    all.extend(keycloak_realm::client_lifetime_attributes(
        &policy.lifetimes,
    ));
    all
}

fn frontchannel_logout(metadata: &Map<String, Value>, extras: &Map<String, Value>) -> bool {
    flag(extras, "frontchannelLogout")
        .unwrap_or_else(|| metadata.contains_key("frontchannel_logout_uri"))
}

/// A ClientRepresentation.
pub(super) fn representation(
    client: &OAuthClient,
    keycloak_id: &str,
    extras: &Map<String, Value>,
    policy: &StoredClientPolicy,
) -> Value {
    let metadata = client.metadata.to_json();
    let grants = client.metadata.grant_types();
    let method = client.auth_method();
    let list = |name: &str| {
        metadata
            .get(name)
            .cloned()
            .unwrap_or_else(|| Value::Array(vec![]))
    };
    let attributes = attributes(&metadata, extras, policy);
    // As written (with `+`) while it still says what is in force.
    let web_origins = extras
        .get("webOrigins")
        .filter(|raw| origins(raw).is_ok_and(|o| o == policy.web_origins))
        .cloned()
        .unwrap_or_else(|| json!(policy.web_origins));
    let mut value = json!({
        "id": client_uuid(&client.client_id),
        "clientId": keycloak_id,
        "enabled": client.enabled,
        "protocol": "openid-connect",
        "publicClient": method == TokenEndpointAuthMethod::None,
        "bearerOnly": false,
        "clientAuthenticatorType": authenticator(method),
        "redirectUris": list("redirect_uris"),
        "webOrigins": web_origins,
        "standardFlowEnabled": grants.iter().any(|g| g == GRANT_CODE),
        "implicitFlowEnabled": false,
        "directAccessGrantsEnabled": grants.iter().any(|g| g == GRANT_PASSWORD),
        "serviceAccountsEnabled": grants.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS),
        "consentRequired": !policy.first_party,
        "frontchannelLogout": frontchannel_logout(&metadata, extras),
        "alwaysDisplayInConsole": extras.get("alwaysDisplayInConsole").cloned().unwrap_or(Value::Bool(false)),
        "surrogateAuthRequired": extras.get("surrogateAuthRequired").cloned().unwrap_or(Value::Bool(false)),
        "nodeReRegistrationTimeout": -1,
        "notBefore": 0,
        "attributes": attributes,
        "access": { "view": true, "configure": true, "manage": true }
    });
    if let Some(name) = metadata.get("client_name") {
        value["name"] = name.clone();
    }
    for key in ["description", "rootUrl", "baseUrl", "adminUrl"] {
        if let Some(v) = extras.get(key) {
            value[key] = v.clone();
        }
    }
    value
}

fn flag(body: &Map<String, Value>, name: &str) -> Option<bool> {
    body.get(name).and_then(Value::as_bool)
}

/// What a client is made of, across the places it is stored.
struct Parts {
    metadata: Map<String, Value>,
    extras: Map<String, Value>,
    policy: StoredClientPolicy,
}

impl Parts {
    /// A client before its first representation: no consent page and no
    /// demand for PKCE until asked for, as in Keycloak. Under a FAPI profile
    /// the user consents to each request.
    fn new(fapi: bool) -> Self {
        Parts {
            metadata: Map::new(),
            extras: Map::new(),
            policy: StoredClientPolicy {
                first_party: !fapi,
                require_pkce: false,
                ..StoredClientPolicy::default()
            },
        }
    }
}

/// The strictest FAPI profile of the organization and the client.
fn fapi_profile(
    settings: &crate::settings::EffectiveSettings,
    policy: &StoredClientPolicy,
) -> crate::fapi::FapiProfile {
    settings.fapi_profile.max(
        ClientPolicy::from(policy.clone())
            .fapi_profile
            .unwrap_or_default(),
    )
}

/// Whether `admin` may change a client's policy from `current` to `wanted`,
/// and whether that policy holds together.
fn check_policy(
    admin: &Admin,
    current: &StoredClientPolicy,
    wanted: &StoredClientPolicy,
    fapi: bool,
    tokens: &TokenSettings,
) -> KcResult<()> {
    if wanted == current {
        return Ok(());
    }
    // Members of other organizations use a client open to all: its policy is
    // the platform's. So is skipping the consent FAPI asks for each time.
    let skips_consent = fapi && wanted.first_party && !current.first_party;
    if !admin.operator && (current.all_organizations || skips_consent) {
        return Err(KcError::forbidden());
    }
    check_session_limits(&current.lifetimes, &wanted.lifetimes, &tokens.sessions)?;
    let problems = ClientPolicy::from(wanted.clone()).problems(&current.lifetimes, tokens);
    if !problems.is_empty() {
        return Err(KcError::bad_request(problems.join("; ")));
    }
    Ok(())
}

/// A client's sessions are within the realm's, in the words of Keycloak's
/// `DefaultClientValidationProvider`.
fn check_session_limits(
    current: &ClientLifetimes,
    wanted: &ClientLifetimes,
    sessions: &SessionLifetimes,
) -> KcResult<()> {
    let remembers = sessions.remembers(true);
    let longest = sessions.session(remembers);
    let over = |current: Option<i64>, wanted: Option<i64>, most: chrono::Duration| {
        wanted != current && wanted.is_some_and(|seconds| seconds > most.num_seconds())
    };
    if over(
        current.session_idle_seconds,
        wanted.session_idle_seconds,
        longest.idle.unwrap_or(longest.max),
    ) {
        return Err(KcError::bad_request(if remembers {
            "Client session idle timeout cannot exceed realm SSO session idle timeout and \
             RememberMe idle timeout."
        } else {
            "Client session idle timeout cannot exceed realm SSO session idle timeout."
        }));
    }
    if over(
        current.session_max_seconds,
        wanted.session_max_seconds,
        longest.max,
    ) {
        return Err(KcError::bad_request(if remembers {
            "Client session max lifespan cannot exceed realm SSO session max lifespan and \
             RememberMe Max span."
        } else {
            "Client session max lifespan cannot exceed realm SSO session max lifespan."
        }));
    }
    Ok(())
}

/// A field Keycloak does not have is refused, as there.
fn check_fields(body: &Map<String, Value>) -> KcResult<()> {
    match keycloak_realm::client_unknown(body).first() {
        None => Ok(()),
        Some(field) => Err(KcError::bad_request(format!(
            "Unrecognized field {field:?} (class ClientRepresentation)"
        ))),
    }
}

/// The client a representation asks for, over `base` (the current one on an
/// update: Keycloak changes only the fields given).
fn apply(body: &Map<String, Value>, base: Parts) -> KcResult<Parts> {
    let Parts {
        metadata: base,
        mut extras,
        mut policy,
    } = base;
    let mut attributes = attributes(&base, &extras, &policy);
    let uses_frontchannel =
        flag(body, "frontchannelLogout").unwrap_or_else(|| frontchannel_logout(&base, &extras));
    if let Some(protocol) = body.get("protocol").and_then(Value::as_str) {
        if protocol != "openid-connect" {
            return Err(KcError::not_implemented(format!(
                "protocol {protocol:?} is not supported here: a client is openid-connect or \
                 saml, and stays what it was created as"
            )));
        }
    }
    if flag(body, "implicitFlowEnabled") == Some(true) {
        return Err(KcError::bad_request(
            "the implicit flow is not supported (OAuth 2.1 removes it)",
        ));
    }
    if flag(body, "bearerOnly") == Some(true) {
        return Err(KcError::not_implemented(
            "bearer-only clients are not supported: register the API as a resource instead",
        ));
    }
    let mut metadata = base;
    let current_grants: Vec<String> = metadata
        .get("grant_types")
        .and_then(Value::as_array)
        .map(|g| {
            g.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_else(|| vec![GRANT_CODE.to_string(), GRANT_REFRESH.to_string()]);
    let standard = flag(body, "standardFlowEnabled")
        .unwrap_or_else(|| current_grants.iter().any(|g| g == GRANT_CODE));
    let direct = flag(body, "directAccessGrantsEnabled")
        .unwrap_or_else(|| current_grants.iter().any(|g| g == GRANT_PASSWORD));
    let service = flag(body, "serviceAccountsEnabled")
        .unwrap_or_else(|| current_grants.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS));
    if standard != current_grants.iter().any(|g| g == GRANT_CODE)
        || direct != current_grants.iter().any(|g| g == GRANT_PASSWORD)
        || !metadata.contains_key("grant_types")
    {
        metadata.insert("grant_types".into(), json!(current_grants));
        set_grant(&mut metadata, GRANT_CODE, standard);
        set_grant(&mut metadata, GRANT_PASSWORD, direct);
        set_grant(&mut metadata, GRANT_REFRESH, standard || direct);
    }
    set_grant(&mut metadata, GRANT_CLIENT_CREDENTIALS, service);
    if !standard {
        metadata.insert("response_types".into(), json!([]));
    } else if metadata
        .get("response_types")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty)
    {
        metadata.insert("response_types".into(), json!(["code"]));
    }
    if let Some(name) = body.get("name") {
        match name.as_str().filter(|n| !n.is_empty()) {
            Some(n) => metadata.insert("client_name".into(), n.into()),
            None => metadata.remove("client_name"),
        };
    }
    if let Some(uris) = body.get("redirectUris") {
        metadata.insert("redirect_uris".into(), uris.clone());
    }
    let kind = body.get("clientAuthenticatorType").and_then(Value::as_str);
    let current_method = metadata
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .unwrap_or("client_secret_basic")
        .to_string();
    let was_public = current_method == "none";
    let public = flag(body, "publicClient").unwrap_or(was_public);
    // The authenticator of a public client says nothing: Keycloak shows one
    // all the same, and it comes back in an update.
    let method = match kind {
        _ if public => "none".to_string(),
        // The same authenticator: basic or post, and the kind of
        // certificate, stay as they are.
        Some(kind)
            if TokenEndpointAuthMethod::parse(&current_method).is_some_and(|m| {
                m != TokenEndpointAuthMethod::None && authenticator(m) == kind
            }) =>
        {
            current_method
        }
        Some("client-jwt") => "private_key_jwt".to_string(),
        Some("client-secret-jwt") => "client_secret_jwt".to_string(),
        Some("client-x509") => "tls_client_auth".to_string(),
        Some("client-secret") => "client_secret_basic".to_string(),
        Some(other) => {
            return Err(KcError::bad_request(format!(
                "clientAuthenticatorType: {other:?} is not supported"
            )))
        }
        None if was_public => "client_secret_basic".to_string(),
        None => current_method,
    };
    if public && service {
        return Err(KcError::bad_request(
            "a public client cannot have service accounts enabled",
        ));
    }
    metadata.insert("token_endpoint_auth_method".into(), method.into());

    // Keycloak's attributes are strings; a null or an empty one is removed.
    for (name, value) in body
        .get("attributes")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
    {
        match value {
            Value::Null => attributes.remove(name),
            Value::String(s) if s.trim().is_empty() => attributes.remove(name),
            Value::String(s) => attributes.insert(name.clone(), Value::String(s.clone())),
            other => attributes.insert(name.clone(), Value::String(other.to_string())),
        };
    }
    apply_attributes(&attributes, uses_frontchannel, &mut metadata)
        .map_err(KcError::bad_request)?;
    if metadata.get("grant_types") == Some(&json!([])) {
        return Err(KcError::bad_request(
            "a client needs a flow: the standard flow, direct access grants, service accounts, \
             device or CIBA",
        ));
    }

    let pkce_given = body
        .get("attributes")
        .and_then(Value::as_object)
        .is_some_and(|a| a.contains_key(PKCE_METHOD));
    // A client that becomes confidential keeps PKCE unless told otherwise.
    let (lifetimes, problems) = client_lifetimes(&attributes);
    if !problems.is_empty() {
        return Err(KcError::bad_request(problems.join("; ")));
    }
    policy.lifetimes = lifetimes;
    policy.require_pkce = public
        || attributes.get(PKCE_METHOD) == Some(&json!("S256"))
        || (was_public && policy.require_pkce && !pkce_given);
    if let Some(required) = flag(body, "consentRequired") {
        policy.first_party = !required;
    }
    if let Some(raw) = body.get("webOrigins") {
        policy.web_origins = origins(raw).map_err(KcError::bad_request)?;
    }

    for key in EXTRA_KEYS {
        match body.get(*key) {
            Some(Value::Null) => {
                extras.remove(*key);
            }
            Some(value) if *key == "fullScopeAllowed" && !value.is_boolean() => {
                return Err(KcError::bad_request("fullScopeAllowed is true or false"));
            }
            Some(value) => {
                extras.insert((*key).to_string(), value.clone());
            }
            None => {}
        }
    }
    // Only what has no other home, and a `+` that follows the redirect URIs.
    let in_force = attributes_of(&metadata);
    attributes.retain(|name, value| match name.as_str() {
        POST_LOGOUT_REDIRECT_URIS => value.as_str().is_some_and(|v| v.contains('+')),
        PKCE_METHOD => public,
        name if keycloak_realm::is_client_lifetime(name) => false,
        _ => !in_force.contains_key(name),
    });
    extras.insert("attributes".into(), Value::Object(attributes));
    Ok(Parts {
        metadata,
        extras,
        policy,
    })
}

fn valid_client_id(raw: &str) -> bool {
    (1..=255).contains(&raw.len())
        && raw
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~:".contains(c))
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct ClientQuery {
    client_id: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    search: Option<bool>,
    first: Option<i64>,
    max: Option<i64>,
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(q): Query<ClientQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    // `query-clients` alone may ask, and sees none.
    if !admin.sees_clients() {
        return Ok(Json(json!([])));
    }
    let clients = org_clients(&state, &realm).await?;
    scopes::all(&state, &realm).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    let asked_for = |client_id: &str| match q.client_id.as_deref() {
        None => true,
        Some(wanted) if q.search.unwrap_or(false) => {
            client_id.to_lowercase().contains(&wanted.to_lowercase())
        }
        Some(wanted) => client_id == wanted,
    };
    let mut out = Vec::new();
    for client in &clients {
        let keycloak_id = ids.of(&client.client_id);
        if asked_for(keycloak_id) {
            out.push(full(&state, &admin, &realm, client, keycloak_id).await?);
        }
    }
    for sp in saml_clients::all(&state, &realm).await? {
        if asked_for(&sp.entity_id) {
            out.push(saml_clients::representation(&sp));
        }
    }
    Ok(Json(Value::Array(page(out, q.first, q.max))))
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    if let Some(sp) = saml_clients::find(&state, &realm, &id).await? {
        return Ok(Json(saml_clients::representation(&sp)).into_response());
    }
    let client = client_by_uuid(&state, &realm, &id).await?;
    scopes::all(&state, &realm).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    let shown = full(&state, &admin, &realm, &client, ids.of(&client.client_id)).await?;
    let inert = shown.as_object().map(keycloak_realm::client_without_effect);
    let response = Json(shown).into_response();
    Ok(without_effect(response, &inert.unwrap_or_default()))
}

pub(super) fn actor(admin: &Admin) -> Option<Uuid> {
    match &admin.principal {
        Principal::User { user_id, .. } => Some(*user_id),
        _ => None,
    }
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    check_fields(&body)?;
    if is_saml(&body) {
        let id = saml_clients::create(&state, &admin, &context, &realm, &body).await?;
        let path = format!("/admin/realms/{}/clients/{id}", realm.name);
        return Ok(created(&state, &path).await);
    }
    let keycloak_id = body
        .get("clientId")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .ok_or_else(|| KcError::bad_request("clientId is required"))?
        .to_string();
    if !valid_client_id(&keycloak_id) {
        return Err(KcError::bad_request(
            "clientId: 1 to 255 characters of letters, digits and - . _ ~ :",
        ));
    }
    let exists = || KcError::conflict(format!("Client {keycloak_id} already exists"));
    let client_id = hekatekey_client_id(&realm.name, &keycloak_id);
    if state
        .keycloak()
        .hekatekey_client_id(realm.org_id, &keycloak_id)
        .await?
        .is_some()
        || state.oauth.store.get(&client_id).await?.is_some()
        || state
            .saml
            .store
            .get_service_provider_by_entity_id(realm.org_id, &keycloak_id)
            .await?
            .is_some()
    {
        return Err(exists());
    }
    let protocol_mappers = mappers::given(&body)?;
    admin.check_mappers(&[], protocol_mappers.as_deref().unwrap_or_default())?;
    let client_scopes = given_scopes(&state, &realm, &body).await?;
    if let Some(wanted) = &client_scopes {
        let defaults = state.keycloak().realm_default_scopes(realm.org_id).await?;
        admin.check_token_settings(!same_links(&defaults, wanted))?;
    }
    admin.check_token_settings(flag(&body, "fullScopeAllowed") == Some(false))?;
    let settings = state.org_settings(realm.org_id).await?;
    let Parts {
        metadata: wanted,
        mut extras,
        policy,
    } = {
        let base = Parts::new(settings.fapi_profile.is_fapi());
        let before = base.policy.clone();
        let parts = apply(&body, base)?;
        check_policy(
            &admin,
            &before,
            &parts.policy,
            settings.fapi_profile.is_fapi(),
            &settings.tokens,
        )?;
        parts
    };
    // A client that asks for consent starts without the full scope
    // (`RepresentationToModel.createClient`).
    if !extras.contains_key("fullScopeAllowed") && flag(&body, "consentRequired") == Some(true) {
        extras.insert("fullScopeAllowed".into(), Value::Bool(false));
    }
    let metadata = prepare_metadata(
        &state,
        &settings,
        &crate::clients::administrator_policy(&settings),
        &wanted,
    )
    .await
    .map_err(|reply| KcError::raw(reply.into_response()))?;
    let secret = if metadata.auth_method().uses_secret() {
        let plaintext = body
            .get("secret")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(generate_client_secret);
        Some(
            issue_given_secret(
                &state,
                &client_id,
                true,
                settings.clients.secret_ttl,
                plaintext,
            )
            .await
            .map_err(|reply| KcError::raw(reply.into_response()))?,
        )
    } else {
        None
    };
    service_accounts::check(&state, &realm, &keycloak_id, &metadata).await?;
    let client = state
        .oauth
        .store
        .create(NewOAuthClient {
            client_id: client_id.clone(),
            org_id: realm.org_id,
            metadata,
            source: ClientSource::Admin,
            secret_hash: secret.as_ref().map(|s| s.hash.clone()),
            sealed_secret: secret.as_ref().and_then(|s| s.sealed.clone()),
            secret_expires_at: secret.as_ref().and_then(|s| s.expires_at),
            registration_token_hash: None,
            created_by: actor(&admin),
        })
        .await
        .map_err(|e| match e.status_code() {
            409 => exists(),
            _ => KcError::internal("creating a client", e),
        })?;
    let finished = async {
        if !state
            .keycloak()
            .set_keycloak_client_id(realm.org_id, &keycloak_id, &client.client_id)
            .await?
        {
            // Created concurrently under the same clientId.
            return Err(exists());
        }
        state
            .provider
            .oidc
            .set_client_policy(&client.client_id, &policy, actor(&admin))
            .await?;
        service_accounts::ensure(&state, &client).await?;
        if flag(&body, "enabled") == Some(false) {
            state
                .oauth
                .store
                .set_enabled(&client.client_id, false)
                .await?;
        }
        store_extras(&state, &client.client_id, extras).await?;
        store_token_settings(
            &state,
            &realm,
            &client.client_id,
            client_scopes,
            protocol_mappers,
            service_accounts::is_enabled(&client.metadata),
        )
        .await
    }
    .await;
    if let Err(e) = finished {
        // Half a client must not stay behind.
        state.oauth.store.delete(&client.client_id).await?;
        return Err(e);
    }
    audit(
        &state,
        AuditEventType::ClientCreated,
        Some(realm.org_id),
        actor(&admin),
        &context,
        &client.client_id,
        "keycloak-admin",
    )
    .await;
    let path = format!(
        "/admin/realms/{}/clients/{}",
        realm.name,
        client_uuid(&client.client_id)
    );
    let inert = keycloak_realm::client_without_effect(&body);
    log_without_effect("client", &keycloak_id, &inert);
    Ok(without_effect(created(&state, &path).await, &inert))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = object(body)?;
    check_fields(&body)?;
    if let Some(sp) = saml_clients::find(&state, &realm, &id).await? {
        saml_clients::update(&state, &admin, &context, &realm, &sp, &body).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let client = client_to_change(&state, &admin, &realm, &id).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    if let Some(wanted) = body.get("clientId").and_then(Value::as_str) {
        if wanted != ids.of(&client.client_id) {
            return Err(KcError::not_implemented(
                "a client's clientId cannot change: create a new client",
            ));
        }
    }
    let enabled = flag(&body, "enabled").unwrap_or(client.enabled);
    let protocol_mappers = mappers::given(&body)?;
    if let Some(wanted) = &protocol_mappers {
        let current = state
            .keycloak()
            .protocol_mappers(
                realm.org_id,
                &MapperContainer::Client(client.client_id.clone()),
            )
            .await?;
        admin.check_mappers(&current, wanted)?;
    }
    let client_scopes = given_scopes(&state, &realm, &body).await?;
    if let Some(wanted) = &client_scopes {
        let current = state
            .keycloak()
            .client_scope_links(realm.org_id, &client.client_id)
            .await?;
        admin.check_token_settings(!same_links(&current, wanted))?;
    }
    let current_policy = policy(&state, &client.client_id).await?;
    let Parts {
        metadata: wanted,
        extras,
        policy,
    } = apply(
        &body,
        Parts {
            metadata: client.metadata.to_json(),
            extras: extras(&state, &client.client_id).await?,
            policy: current_policy.clone(),
        },
    )?;
    // What is stored is read in one place, for tokens and for this.
    if let Some(wanted) = body.get("fullScopeAllowed") {
        let current = state
            .keycloak()
            .token_configuration(realm.org_id, &client.client_id)
            .await?;
        admin.check_token_settings(current.restricted != (wanted == &json!(false)))?;
    }
    let mut settings = (*state.org_settings(realm.org_id).await?).clone();
    settings.fapi_profile = fapi_profile(&settings, &current_policy);
    check_policy(
        &admin,
        &current_policy,
        &policy,
        settings.fapi_profile.is_fapi(),
        &settings.tokens,
    )?;
    let mut wanted = wanted;
    if settings.fapi_profile.is_fapi() {
        // Registered before the profile applied: responses are signed with
        // one FAPI allows (`fapi_signing_algorithm`), so it is not kept.
        let before = client.metadata.to_json();
        for member in RESPONSE_ALGORITHMS {
            let kept = wanted
                .get(member)
                .filter(|alg| before.get(member) == Some(alg));
            if kept
                .and_then(Value::as_str)
                .is_some_and(|alg| !crate::fapi::is_fapi_algorithm_name(alg))
            {
                wanted.remove(member);
            }
        }
    }
    let metadata = prepare_metadata(
        &state,
        &settings,
        &crate::clients::administrator_policy(&settings),
        &wanted,
    )
    .await
    .map_err(|reply| KcError::raw(reply.into_response()))?;
    let wants_secret = metadata.auth_method().uses_secret();
    let given = body
        .get("secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.starts_with("**"));
    // A signed-JWT check reads the secret itself, which a client made
    // elsewhere may have only as a hash.
    let unreadable = metadata.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt
        && given.is_none()
        && current_secret(&state, &client)
            .await
            .map_err(|reply| KcError::raw(reply.into_response()))?
            .is_none();
    if wants_secret && (!client.has_secret || given.is_some() || unreadable) {
        let plaintext = given
            .map(str::to_string)
            .unwrap_or_else(generate_client_secret);
        let same = match given {
            Some(given) => current_secret(&state, &client)
                .await
                .map_err(|reply| KcError::raw(reply.into_response()))?
                .is_some_and(|current| current == given),
            None => false,
        };
        if !same {
            set_secret(&state, &client.client_id, &settings, plaintext).await?;
        }
    }
    service_accounts::check(&state, &realm, ids.of(&client.client_id), &metadata).await?;
    let updated = state
        .oauth
        .store
        .update_metadata(&client.client_id, &metadata)
        .await?;
    service_accounts::ensure(&state, &updated).await?;
    if policy != current_policy {
        state
            .provider
            .oidc
            .set_client_policy(&client.client_id, &policy, actor(&admin))
            .await?;
    }
    store_extras(&state, &client.client_id, extras).await?;
    if enabled != client.enabled {
        state
            .oauth
            .store
            .set_enabled(&client.client_id, enabled)
            .await?;
    }
    store_token_settings(
        &state,
        &realm,
        &client.client_id,
        client_scopes,
        protocol_mappers,
        service_accounts::is_enabled(&updated.metadata)
            && !service_accounts::is_enabled(&client.metadata),
    )
    .await?;
    // Last: the client no longer authenticates with it.
    if !wants_secret && client.has_secret {
        state
            .oauth
            .store
            .set_secret(&client.client_id, None, None)
            .await?;
    }
    audit(
        &state,
        AuditEventType::ClientUpdated,
        Some(realm.org_id),
        actor(&admin),
        &context,
        &client.client_id,
        "keycloak-admin",
    )
    .await;
    let inert = keycloak_realm::client_without_effect(&body);
    log_without_effect("client", ids.of(&client.client_id), &inert);
    let response = StatusCode::NO_CONTENT.into_response();
    Ok(without_effect(response, &inert))
}

async fn set_secret(
    state: &HekatekeyState,
    client_id: &str,
    settings: &crate::settings::EffectiveSettings,
    plaintext: String,
) -> KcResult<String> {
    let secret = issue_given_secret(
        state,
        client_id,
        true,
        settings.clients.secret_ttl,
        plaintext,
    )
    .await
    .map_err(|reply| KcError::raw(reply.into_response()))?;
    state
        .oauth
        .store
        .set_secret(
            client_id,
            Some((&secret.hash, secret.sealed.as_ref())),
            secret.expires_at,
        )
        .await?;
    Ok(secret.plaintext)
}

pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    if let Some(sp) = saml_clients::find(&state, &realm, &id).await? {
        saml_clients::delete(&state, &admin, &context, &realm, &sp).await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let client = client_to_change(&state, &admin, &realm, &id).await?;
    {
        if state
            .agents
            .find_by_client(&client.client_id)
            .await?
            .is_some()
        {
            return Err(KcError::bad_request(
                "this client belongs to an agent: disable the agent instead",
            ));
        }
    }
    state.oauth.store.delete(&client.client_id).await?;
    crate::oauth::resources::forget_client(&state, &client.client_id).await;
    audit(
        &state,
        AuditEventType::ClientDeleted,
        Some(realm.org_id),
        actor(&admin),
        &context,
        &client.client_id,
        "keycloak-admin",
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// The client whose secret is asked for. A SAML client has none.
async fn with_secret(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    raw: &str,
) -> KcResult<OAuthClient> {
    if saml_clients::find(state, realm, raw).await?.is_some() {
        return Err(KcError::bad_request(
            "a SAML client signs with its key and has no secret",
        ));
    }
    client_to_change(state, admin, realm, raw).await
}

/// `GET /clients/{id}/client-secret`: the current secret, when the client
/// has one Hekatekey can show (it keeps it sealed).
pub(super) async fn get_secret(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = with_secret(&state, &admin, &realm, &id).await?;
    if !client.auth_method().uses_secret() {
        return Err(KcError::bad_request(
            "this client does not authenticate with a secret",
        ));
    }
    let value = current_secret(&state, &client)
        .await
        .map_err(|reply| KcError::raw(reply.into_response()))?;
    Ok(Json(match value {
        Some(value) => json!({ "type": "secret", "value": value }),
        None => json!({ "type": "secret" }),
    }))
}

/// `POST /clients/{id}/client-secret`: a new secret; the old one stops
/// working at once.
pub(super) async fn regenerate_secret(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = with_secret(&state, &admin, &realm, &id).await?;
    if !client.auth_method().uses_secret() {
        return Err(KcError::bad_request(
            "this client does not authenticate with a secret",
        ));
    }
    let settings = state.org_settings(realm.org_id).await?;
    let value = set_secret(
        &state,
        &client.client_id,
        &settings,
        generate_client_secret(),
    )
    .await?;
    audit(
        &state,
        AuditEventType::ClientSecretRotated,
        Some(realm.org_id),
        actor(&admin),
        &context,
        &client.client_id,
        "keycloak-admin",
    )
    .await;
    Ok(Json(json!({ "type": "secret", "value": value })))
}

/// `GET /clients/{id}/service-account-user`: the user the client acts as
/// with `client_credentials` ([`super::service_accounts`]).
pub(super) async fn service_account_user(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_by_uuid(&state, &realm, &id).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    let account = service_accounts::ensure(&state, &client)
        .await?
        .ok_or_else(|| {
            KcError::bad_request(format!(
                "Service account not enabled for the client '{}'",
                ids.of(&client.client_id)
            ))
        })?;
    Ok(Json(service_accounts::representation(&account, &ids)))
}
