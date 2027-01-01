//! A ClientRepresentation and the OpenID Connect client it means.
//!
//! What it sets goes where the server reads it: most attributes to the
//! client's metadata ([`crate::keycloak_client`]), and `consentRequired`,
//! `webOrigins` and the PKCE method to its provider policy. Reading a client
//! takes them back from there. The parts without a place (`rootUrl`,
//! `description`, other attributes, ...) are stored as they are and returned.

use std::collections::HashMap;

use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{flag, mapper, Refusal};
use crate::keycloak_admin_roles::{BROKER, REALM_MANAGEMENT};
use crate::keycloak_client::{
    apply_attributes, attributes_of, post_logout_uris, set_grant, stray_grant_switch, PKCE_METHOD,
    POST_LOGOUT_REDIRECT_URIS,
};
use crate::keycloak_realm::{self, client_lifetimes};
use crate::keycloak_storage::{ClientScopeRow, TokenConfiguration};
use crate::oauth_client::{
    OAuthClient, TokenEndpointAuthMethod, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS,
    GRANT_PASSWORD, GRANT_REFRESH_TOKEN,
};
use crate::parameterized_scope;
use crate::session_lifetimes::{ClientLifetimes, SessionLifetimes};
use crate::storage::StoredClientPolicy;
use crate::web_origin::is_origin;

/// The namespace of client representation ids.
const CLIENT_NAMESPACE: Uuid = Uuid::from_u128(0x6b9f_1d3e_8a4c_4f0e_9d2b_7c5a_3e1f_0a01);

/// Keycloak `Constants.REALM_CLIENT`. Computed on read, never stored.
const REALM_CLIENT: &str = "realm_client";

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
    "notBefore",
];

/// The client's `notBefore`, in epoch seconds. Missing, `0`, and anything
/// outside `1..=i32::MAX` are no clock.
pub fn not_before_seconds(extras: &Map<String, Value>) -> i64 {
    extras
        .get("notBefore")
        .and_then(Value::as_i64)
        .filter(|seconds| (1..=i64::from(i32::MAX)).contains(seconds))
        .unwrap_or(0)
}

/// Whether a token from `issued_at` (epoch seconds) is older than
/// `not_before`. The same second is accepted, as in Keycloak
/// (`TokenManager.NotBeforeCheck`).
pub fn issued_before(not_before: i64, issued_at: i64) -> bool {
    not_before > 0 && issued_at < not_before
}

/// The representation id of a client.
pub fn client_uuid(client_id: &str) -> Uuid {
    Uuid::new_v5(&CLIENT_NAMESPACE, client_id.as_bytes())
}

/// Canonical origin (`scheme://host[:port]`) of a redirect URI, if valid.
fn redirect_origin_of(uri: &str) -> Option<String> {
    let parsed = url::Url::parse(uri).ok()?;
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let host = parsed.host_str()?;
    let default_port = if scheme == "https" { 443 } else { 80 };
    let origin = match parsed.port() {
        Some(port) if port != default_port => format!("{scheme}://{host}:{port}"),
        _ => format!("{scheme}://{host}"),
    }
    .to_ascii_lowercase();
    is_origin(&origin).then_some(origin)
}

/// The stored `webOrigins`: explicit origins, and `+` when it is written.
/// `+` is Keycloak's include-redirects sentinel. It is kept so a later
/// token expands the redirect URIs only then.
fn origins(value: &Value) -> Result<Vec<String>, String> {
    let mut origins = Vec::new();
    for raw in value.as_array().into_iter().flatten() {
        let raw = raw.as_str().unwrap_or_default();
        if raw.is_empty() {
            continue;
        }
        if raw == "+" {
            if !origins.iter().any(|origin| origin == "+") {
                origins.push("+".to_string());
            }
            continue;
        }
        let origin = raw.trim_end_matches('/').to_ascii_lowercase();
        if origin.contains('*') || !is_origin(&origin) {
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
    // A padded `true` for a grant that is off has no home in `grant_types`.
    // Leaving it here makes the next update trim it on.
    all.retain(|name, value| !stray_grant_switch(name, value, metadata));
    all
}

/// Keycloak `ModelToRepresentation.isRealmClient` for a normal realm: only
/// `realm-management` and `broker`. There is no admin realm, so a client id
/// ending in `-realm` is not one.
fn is_realm_client(client_id: &str) -> bool {
    client_id == REALM_MANAGEMENT || client_id == BROKER
}

fn frontchannel_logout(metadata: &Map<String, Value>, extras: &Map<String, Value>) -> bool {
    flag(extras, "frontchannelLogout")
        .unwrap_or_else(|| metadata.contains_key("frontchannel_logout_uri"))
}

/// A ClientRepresentation, but for what its tokens are made from
/// ([`show_token_settings`]).
pub fn representation(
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
    let mut attributes = attributes(&metadata, extras, policy);
    // `String.valueOf(boolean)`: always present, and it replaces a stored value.
    attributes.insert(
        REALM_CLIENT.into(),
        is_realm_client(keycloak_id).to_string().into(),
    );
    // As written (with `+` or explicit redirect-URI origins kept by realm
    // import) while it still matches the extra origins in force on the policy.
    let redirect_origins: Vec<String> = metadata
        .get("redirect_uris")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(redirect_origin_of)
        .collect();
    let web_origins = extras
        .get("webOrigins")
        .filter(|raw| {
            origins(raw).is_ok_and(|o| {
                o == policy.web_origins
                    || o.iter()
                        .filter(|origin| !redirect_origins.contains(origin))
                        .cloned()
                        .collect::<Vec<_>>()
                        == policy.web_origins
            })
        })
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
        "standardFlowEnabled": grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE),
        "implicitFlowEnabled": false,
        "directAccessGrantsEnabled": grants.iter().any(|g| g == GRANT_PASSWORD),
        "serviceAccountsEnabled": grants.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS),
        "consentRequired": !policy.first_party,
        "frontchannelLogout": frontchannel_logout(&metadata, extras),
        "alwaysDisplayInConsole": extras.get("alwaysDisplayInConsole").cloned().unwrap_or(Value::Bool(false)),
        "surrogateAuthRequired": extras.get("surrogateAuthRequired").cloned().unwrap_or(Value::Bool(false)),
        "nodeReRegistrationTimeout": -1,
        "notBefore": not_before_seconds(extras),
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

/// Add to a representation what the client's tokens are made from.
pub fn show_token_settings(representation: &mut Value, tokens: &TokenConfiguration) {
    let names = |optional: bool| -> Vec<&str> {
        let scopes = tokens.scopes.iter().filter(|s| s.optional == optional);
        scopes.map(|s| s.name.as_str()).collect()
    };
    representation["fullScopeAllowed"] = json!(!tokens.restricted);
    representation["defaultClientScopes"] = json!(names(false));
    representation["optionalClientScopes"] = json!(names(true));
    mapper::show(representation, &tokens.mappers);
}

/// The `defaultClientScopes` and `optionalClientScopes` a representation
/// gives, among those of the realm, as `(scope_id, optional)`; `None` when it
/// gives neither. One list alone empties the other, and a scope in both is a
/// default one (`RepresentationToModel.updateClientScopes`).
pub fn given_scopes(
    body: &Map<String, Value>,
    realm: &[ClientScopeRow],
) -> Result<Option<Vec<(Uuid, bool)>>, Refusal> {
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
            let scope = realm
                .iter()
                .find(|s| Some(s.name.as_str()) == name.as_str())
                .ok_or_else(|| {
                    Refusal::invalid(format!("{key}: the realm has no client scope {name}"))
                })?;
            let protocol = super::scope::protocol_of(scope);
            if protocol != crate::protocol_mapper::OPENID_CONNECT {
                return Err(Refusal::invalid(format!(
                    "{key}: client scope {name} has protocol {protocol:?}, expected {:?}",
                    crate::protocol_mapper::OPENID_CONNECT
                )));
            }
            if !optional && parameterized_scope::stored(scope) {
                return Err(Refusal::invalid(
                    "Can't assign a Parameterized Scope to a Client as a Default Scope",
                ));
            }
            if !links.iter().any(|(id, _)| *id == scope.scope_id) {
                links.push((scope.scope_id, optional));
            }
        }
    }
    Ok(given.then_some(links))
}

/// What a client is made of, across the places it is stored.
#[derive(Clone, Debug)]
pub struct ClientParts {
    /// Its OAuth client metadata.
    pub metadata: Map<String, Value>,
    /// What has no other place, kept as written.
    pub extras: Map<String, Value>,
    pub policy: StoredClientPolicy,
}

impl ClientParts {
    /// A client before its first representation: no consent page and no
    /// demand for PKCE until asked for, as in Keycloak. Under a FAPI profile
    /// the user consents to each request.
    pub fn new(fapi: bool) -> Self {
        ClientParts {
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

/// The client a representation creates. One that asks for consent starts
/// without the full scope (`RepresentationToModel.createClient`).
pub fn create(body: &Map<String, Value>, base: ClientParts) -> Result<ClientParts, Refusal> {
    let mut parts = apply(body, base)?;
    if flag(body, "consentRequired") == Some(true) {
        let full = parts.extras.entry("fullScopeAllowed");
        full.or_insert(Value::Bool(false));
    }
    Ok(parts)
}

/// A client's sessions are within the realm's, in the words of Keycloak's
/// `DefaultClientValidationProvider`.
pub fn check_session_limits(
    current: &ClientLifetimes,
    wanted: &ClientLifetimes,
    sessions: &SessionLifetimes,
) -> Result<(), Refusal> {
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
        return Err(Refusal::invalid(if remembers {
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
        return Err(Refusal::invalid(if remembers {
            "Client session max lifespan cannot exceed realm SSO session max lifespan and \
             RememberMe Max span."
        } else {
            "Client session max lifespan cannot exceed realm SSO session max lifespan."
        }));
    }
    Ok(())
}

/// The client a representation asks for, over `base` (the current one on an
/// update: Keycloak changes only the fields given).
pub fn apply(body: &Map<String, Value>, base: ClientParts) -> Result<ClientParts, Refusal> {
    let ClientParts {
        metadata: base,
        extras,
        mut policy,
    } = base;
    let mut attributes = attributes(&base, &extras, &policy);
    // Keycloak skips this key on write. A value already stored is dropped too.
    attributes.remove(REALM_CLIENT);
    let uses_frontchannel =
        flag(body, "frontchannelLogout").unwrap_or_else(|| frontchannel_logout(&base, &extras));
    if let Some(protocol) = body.get("protocol").and_then(Value::as_str) {
        if protocol != "openid-connect" {
            return Err(Refusal::unsupported(format!(
                "protocol {protocol:?} is not supported here: a client is openid-connect or \
                 saml, and stays what it was created as"
            )));
        }
    }
    if flag(body, "implicitFlowEnabled") == Some(true) {
        return Err(Refusal::invalid(
            "the implicit flow is not supported (OAuth 2.1 removes it)",
        ));
    }
    if flag(body, "bearerOnly") == Some(true) {
        return Err(Refusal::unsupported(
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
        .unwrap_or_else(|| {
            vec![
                GRANT_AUTHORIZATION_CODE.to_string(),
                GRANT_REFRESH_TOKEN.to_string(),
            ]
        });
    let standard = flag(body, "standardFlowEnabled")
        .unwrap_or_else(|| current_grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE));
    let direct = flag(body, "directAccessGrantsEnabled")
        .unwrap_or_else(|| current_grants.iter().any(|g| g == GRANT_PASSWORD));
    let service = flag(body, "serviceAccountsEnabled")
        .unwrap_or_else(|| current_grants.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS));
    if standard != current_grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE)
        || direct != current_grants.iter().any(|g| g == GRANT_PASSWORD)
        || !metadata.contains_key("grant_types")
    {
        metadata.insert("grant_types".into(), json!(current_grants));
        set_grant(&mut metadata, GRANT_AUTHORIZATION_CODE, standard);
        set_grant(&mut metadata, GRANT_PASSWORD, direct);
        set_grant(&mut metadata, GRANT_REFRESH_TOKEN, standard || direct);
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
    if let Some(root) = nonempty_str(body.get("rootUrl")) {
        safe_root(root).map_err(Refusal::invalid)?;
    }
    if let Some(uris) = body.get("redirectUris") {
        let root = requested_root(body, &extras);
        metadata.insert(
            "redirect_uris".into(),
            resolve_redirect_uris(root, uris).map_err(Refusal::invalid)?,
        );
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
            return Err(Refusal::invalid(format!(
                "clientAuthenticatorType: {other:?} is not supported"
            )))
        }
        None if was_public => "client_secret_basic".to_string(),
        None => current_method,
    };
    if public && service {
        return Err(Refusal::invalid(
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
        if name == REALM_CLIENT {
            continue;
        }
        match value {
            Value::Null => attributes.remove(name),
            Value::String(s) if s.trim().is_empty() => attributes.remove(name),
            Value::String(s) => attributes.insert(name.clone(), Value::String(s.clone())),
            other => attributes.insert(name.clone(), Value::String(other.to_string())),
        };
    }
    let saved_jwt_idp = metadata.get("jwt_authorization_grant_idp").cloned();
    let saved_jwt_aud = metadata.get("jwt_authorization_grant_audience").cloned();
    apply_attributes(&attributes, uses_frontchannel, &mut metadata).map_err(Refusal::invalid)?;
    let incoming_attrs = body.get("attributes").and_then(Value::as_object);
    if !incoming_attrs.is_some_and(|a| a.contains_key("oauth2.jwt.authorization.grant.idp")) {
        match saved_jwt_idp {
            Some(raw) => {
                metadata.insert("jwt_authorization_grant_idp".into(), raw);
            }
            None => {
                metadata.remove("jwt_authorization_grant_idp");
            }
        }
    }
    if !incoming_attrs.is_some_and(|a| a.contains_key("oauth2.jwt.authorization.grant.audience")) {
        match saved_jwt_aud {
            Some(raw) => {
                metadata.insert("jwt_authorization_grant_audience".into(), raw);
            }
            None => {
                metadata.remove("jwt_authorization_grant_audience");
            }
        }
    }
    if metadata.get("grant_types") == Some(&json!([])) {
        return Err(Refusal::invalid(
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
        return Err(Refusal::invalid(problems.join("; ")));
    }
    policy.lifetimes = lifetimes;
    policy.require_pkce = public
        || attributes.get(PKCE_METHOD) == Some(&json!("S256"))
        || (was_public && policy.require_pkce && !pkce_given);
    if let Some(required) = flag(body, "consentRequired") {
        policy.first_party = !required;
    }
    if let Some(raw) = body.get("webOrigins") {
        policy.web_origins = origins(raw).map_err(Refusal::invalid)?;
    }

    if (body.get("fullScopeAllowed")).is_some_and(|full| !full.is_null() && !full.is_boolean()) {
        return Err(Refusal::invalid("fullScopeAllowed is true or false"));
    }
    let mut extras = kept_fields(body, attributes, &metadata, extras);
    // `0` and `null` remove the key, so a later read is 0. An omitted field
    // stays. A value outside `0..=i32::MAX` is the same refusal as a realm.
    normalize_not_before(body, &mut extras)?;
    Ok(ClientParts {
        metadata,
        extras,
        policy,
    })
}

/// Store `notBefore` as a positive `i32` of epoch seconds, or drop it.
fn normalize_not_before(
    body: &Map<String, Value>,
    extras: &mut Map<String, Value>,
) -> Result<(), Refusal> {
    match body.get("notBefore") {
        None => Ok(()),
        Some(Value::Null) => {
            extras.remove("notBefore");
            Ok(())
        }
        Some(value) => {
            let seconds = value
                .as_i64()
                .filter(|seconds| (0..=i64::from(i32::MAX)).contains(seconds));
            let Some(seconds) = seconds else {
                return Err(Refusal::invalid(
                    "notBefore: seconds since the epoch, or 0 for no limit",
                ));
            };
            if seconds == 0 {
                extras.remove("notBefore");
            } else {
                extras.insert("notBefore".into(), json!(seconds));
            }
            Ok(())
        }
    }
}

/// `rootUrl` from this update, or the one already stored when the update
/// leaves it out. An empty value clears it.
fn requested_root<'a>(
    body: &'a Map<String, Value>,
    extras: &'a Map<String, Value>,
) -> Option<&'a str> {
    if body.contains_key("rootUrl") {
        nonempty_str(body.get("rootUrl"))
    } else {
        nonempty_str(extras.get("rootUrl"))
    }
}

fn nonempty_str(value: Option<&Value>) -> Option<&str> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Redirect URIs as stored. One that starts with a single `/` is joined to
/// `rootUrl`. Keycloak resolves that at request time; here the absolute URI
/// is what authorization matches. `//host` is not a path. A relative URI
/// needs an https root, or http on a loopback host.
fn resolve_redirect_uris(root: Option<&str>, uris: &Value) -> Result<Value, String> {
    let list = uris
        .as_array()
        .ok_or_else(|| "redirectUris must be a list".to_string())?;
    let mut resolved = Vec::with_capacity(list.len());
    for uri in list {
        let raw = uri
            .as_str()
            .ok_or_else(|| "redirectUris must be strings".to_string())?
            .trim();
        resolved.push(resolve_redirect_uri(root, raw)?);
    }
    Ok(json!(resolved))
}

fn resolve_redirect_uri(root: Option<&str>, raw: &str) -> Result<String, String> {
    if raw.starts_with('/') && !raw.starts_with("//") {
        let root = root.ok_or_else(|| format!("{raw:?} is relative and rootUrl is not set"))?;
        let base = safe_root(root)?;
        return Ok(format!("{base}{raw}"));
    }
    Ok(raw.to_string())
}

/// An absolute https origin, or http on a loopback host, with no userinfo,
/// query or fragment. A trailing slash on the path is dropped so `/callback`
/// joins once.
fn safe_root(raw: &str) -> Result<String, String> {
    let url =
        url::Url::parse(raw).map_err(|_| "rootUrl must be a valid absolute URL".to_string())?;
    if url.fragment().is_some() {
        return Err("rootUrl must not contain a fragment".into());
    }
    if url.query().is_some() {
        return Err("rootUrl must not contain a query".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("rootUrl must not contain userinfo".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "rootUrl must be an http or https URL with a host".to_string())?;
    let loopback = match url.host() {
        Some(url::Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
        Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
        None => false,
    };
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        "http" => {
            return Err("rootUrl must use https (http only on a loopback host)".into());
        }
        _ => return Err("rootUrl must be an http or https URL".into()),
    }
    let port = match (url.scheme(), url.port()) {
        ("https", None | Some(443)) | ("http", None | Some(80)) => String::new(),
        (_, Some(port)) => format!(":{port}"),
        _ => String::new(),
    };
    let path = url.path().trim_end_matches('/');
    Ok(format!("{}://{host}{port}{path}", url.scheme()))
}

/// The fields of `body`, over the ones `kept` before, and those of its
/// `attributes` that `metadata` has no place for.
pub(crate) fn kept_fields(
    body: &Map<String, Value>,
    mut attributes: Map<String, Value>,
    metadata: &Map<String, Value>,
    mut kept: Map<String, Value>,
) -> Map<String, Value> {
    for key in EXTRA_KEYS {
        match body.get(*key) {
            Some(Value::Null) => {
                kept.remove(*key);
            }
            Some(value) => {
                kept.insert((*key).to_string(), value.clone());
            }
            None => {}
        }
    }
    let public = metadata.get("token_endpoint_auth_method") == Some(&json!("none"));
    // Only what has no other home, and a `+` that follows the redirect URIs.
    let in_force = attributes_of(metadata);
    attributes.retain(|name, value| match name.as_str() {
        POST_LOGOUT_REDIRECT_URIS => value.as_str().is_some_and(|v| v.contains('+')),
        PKCE_METHOD => public,
        name if keycloak_realm::is_client_lifetime(name) => false,
        name if stray_grant_switch(name, value, metadata) => false,
        _ => !in_force.contains_key(name),
    });
    kept.insert("attributes".into(), Value::Object(attributes));
    kept
}

/// What a representation asks about Authorization Services.
#[derive(Clone, Debug, PartialEq)]
pub struct AuthorizationServices {
    pub enabled: Option<bool>,
    /// Settings to import, on creation.
    pub settings: Option<Value>,
}

/// Read what `body` asks, `current` saying whether the client is a resource
/// server. One is confidential and has a service account, which is what its
/// Protection API tokens are for: switched on with it, as in Keycloak.
pub fn authorization_services(
    body: &mut Map<String, Value>,
    current: bool,
) -> Result<AuthorizationServices, Refusal> {
    let enabled = match body.get("authorizationServicesEnabled") {
        Some(value) if !value.is_null() && !value.is_boolean() => {
            return Err(Refusal::invalid(
                "authorizationServicesEnabled must be a boolean",
            ))
        }
        _ => flag(body, "authorizationServicesEnabled"),
    };
    let settings = (body.get("authorizationSettings"))
        .filter(|settings| settings.as_object().is_some_and(|s| !s.is_empty()))
        .cloned();
    if enabled.unwrap_or(current) {
        if flag(body, "publicClient") == Some(true) || flag(body, "bearerOnly") == Some(true) {
            return Err(Refusal::invalid(
                "Only confidential clients are allowed to set authorization settings",
            ));
        }
        if flag(body, "serviceAccountsEnabled") == Some(false) {
            return Err(Refusal::invalid(
                "a client with authorization services needs its service account: \
                 serviceAccountsEnabled cannot be false",
            ));
        }
        body.insert("serviceAccountsEnabled".into(), json!(true));
    }
    Ok(AuthorizationServices { enabled, settings })
}

/// Why [`is_valid_client_id`] refused `clientId`.
pub const CLIENT_ID_REFUSAL: &str =
    "clientId: 1 to 255 safe URI characters (letters, digits, - . _ ~ : / without \
     traversal, query, fragment or percent-encoding)";

/// Validate a Keycloak `clientId`.
///
/// Accepts traditional identifiers, URNs (`urn:example:client`), and safe
/// `http`/`https` URL client identifiers (`https://app.example.com/auth`) up to
/// 255 bytes while failing closed on whitespace, control characters, query
/// strings (`?`), fragments (`#`), percent-encoding (`%`), userinfo (`@`),
/// leading slashes, consecutive slashes outside `scheme://`, non-http(s) URL
/// schemes, and dot-segment path traversal (`.` / `..`).
pub fn is_valid_client_id(raw: &str) -> bool {
    if !(1..=255).contains(&raw.len()) {
        return false;
    }
    if raw.starts_with('/') {
        return false;
    }
    if !raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || "-._~:/".contains(c))
    {
        return false;
    }
    if raw.contains("..") {
        return false;
    }
    if let Some((scheme, rest)) = raw.split_once("://") {
        if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")) {
            return false;
        }
        if rest.is_empty() || rest.contains("//") {
            return false;
        }
        if rest.split('/').any(|seg| seg == "." || seg == "..") {
            return false;
        }
        let Ok(parsed) = url::Url::parse(raw) else {
            return false;
        };
        if !matches!(parsed.scheme(), "http" | "https")
            || parsed.host_str().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
        {
            return false;
        }
        return true;
    }
    if raw.contains("//") {
        return false;
    }
    !raw.split('/').any(|seg| seg == "." || seg == "..")
}

const UNTERMINATED_ESCAPE: &str = "Invalid search query: unterminated escape sequence";

/// Keycloak `SearchQueryUtils.getFields`: the `q` parameter of `GET /clients`.
///
/// Pairs are `name:value`, separated by spaces. Quotes wrap a name or a value
/// that contains a space. A backslash escapes a quote or another backslash;
/// a backslash at the end is refused. A token with no colon is skipped. When
/// a name is repeated, the last value wins.
pub fn attribute_query(query: &str) -> Result<HashMap<String, String>, &'static str> {
    let chars: Vec<char> = query.trim().chars().collect();
    let mut fields = HashMap::new();
    let mut i = 0;
    while i < chars.len() {
        let (name, next) = read_search_token(&chars, i, true)?;
        i = next;
        if i >= chars.len() || chars[i] == ' ' {
            i += 1;
            continue;
        }
        i += 1;
        let (value, next) = read_search_token(&chars, i, false)?;
        i = next + 1;
        fields.insert(name, value);
    }
    Ok(fields)
}

/// One name or value, as `SearchQueryUtils.getFields` reads it.
///
/// `stop_at_colon` is the name: the loop ends on `:`. A value does not.
fn read_search_token(
    chars: &[char],
    mut i: usize,
    stop_at_colon: bool,
) -> Result<(String, usize), &'static str> {
    let mut in_quotes = false;
    let mut internal = false;
    let mut token = String::new();
    while i < chars.len() && !(stop_at_colon && chars[i] == ':') {
        if chars[i] == '\\' {
            if i + 1 >= chars.len() {
                return Err(UNTERMINATED_ESCAPE);
            }
            if chars[i + 1] == '"' {
                i += 1;
            } else if chars[i + 1] == '\\' {
                i += 2;
                continue;
            }
        } else if chars[i] == '"' {
            if !in_quotes && !token.is_empty() {
                internal = true;
            } else if internal {
                internal = false;
            } else {
                in_quotes = !in_quotes;
                i += 1;
                continue;
            }
        } else if chars[i] == ' ' && !in_quotes {
            break;
        }
        token.push(chars[i]);
        i += 1;
    }
    Ok((token, i))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn asked(body: Value, base: ClientParts) -> Result<ClientParts, Refusal> {
        apply(body.as_object().unwrap(), base)
    }

    #[test]
    fn a_representation_goes_where_the_server_reads_it() {
        let parts = asked(
            json!({
                "clientId": "app", "name": "App", "description": "Ours",
                "redirectUris": ["https://app.test/cb"], "webOrigins": ["+", "https://b.test"],
                "consentRequired": true, "serviceAccountsEnabled": true,
                "attributes": { PKCE_METHOD: "S256", "acme.owner": "ops", "gone": "" }
            }),
            ClientParts::new(false),
        )
        .unwrap();
        assert_eq!(parts.metadata["client_name"], "App");
        assert_eq!(
            parts.metadata["grant_types"],
            json!([
                GRANT_AUTHORIZATION_CODE,
                GRANT_REFRESH_TOKEN,
                GRANT_CLIENT_CREDENTIALS
            ])
        );
        assert!(!parts.policy.first_party && parts.policy.require_pkce);
        assert_eq!(parts.policy.web_origins, ["+", "https://b.test"]);
        assert_eq!(parts.extras["description"], "Ours");
        assert_eq!(parts.extras["attributes"], json!({ "acme.owner": "ops" }));
        // What is left out stays.
        let again = asked(json!({ "name": "" }), parts.clone()).unwrap();
        assert!(!again.metadata.contains_key("client_name"));
        assert_eq!((again.extras, again.policy), (parts.extras, parts.policy));
    }

    #[test]
    fn a_padded_true_grant_stays_off_when_the_update_omits_it() {
        let mut base = ClientParts::new(false);
        base.metadata.insert(
            "grant_types".into(),
            json!(["authorization_code", "refresh_token"]),
        );
        base.extras.insert(
            "attributes".into(),
            json!({
                "oidc.ciba.grant.enabled": " true ",
                "oauth2.device.authorization.grant.enabled": " true ",
                "standard.token.exchange.enabled": " TRUE ",
                "oauth2.jwt.authorization.grant.enabled": "true",
                "acme.note": "keep",
            }),
        );
        let parts = asked(json!({ "name": "Renamed" }), base).unwrap();
        assert_eq!(parts.metadata["client_name"], "Renamed");
        assert_eq!(
            parts.metadata["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(parts.extras["attributes"], json!({ "acme.note": "keep" }));

        // The Admin API still trims a value this request sends.
        let turned = asked(
            json!({ "attributes": { "oidc.ciba.grant.enabled": " true " } }),
            parts,
        )
        .unwrap();
        let grants = turned.metadata["grant_types"].as_array().unwrap();
        assert!(
            grants
                .iter()
                .any(|grant| grant == "urn:openid:params:grant-type:ciba"),
            "an Admin value of padded true still registers CIBA"
        );
        assert!(
            !grants
                .iter()
                .any(|grant| grant == "urn:ietf:params:oauth:grant-type:device_code"),
            "the device grant stays off"
        );
    }

    #[test]
    fn realm_client_is_not_stored() {
        let written = asked(
            json!({ "attributes": { "realm_client": "true", "acme.note": "kept" } }),
            ClientParts::new(false),
        )
        .unwrap();
        let attrs = written.extras["attributes"].as_object().unwrap();
        assert!(attrs.get("realm_client").is_none());
        assert_eq!(attrs.get("acme.note").and_then(Value::as_str), Some("kept"));

        let mut base = ClientParts::new(false);
        base.extras.insert(
            "attributes".into(),
            json!({ "realm_client": "true", "acme.note": "kept" }),
        );
        let cleared = asked(json!({ "description": "still" }), base).unwrap();
        let attrs = cleared.extras["attributes"].as_object().unwrap();
        assert!(attrs.get("realm_client").is_none());
        assert_eq!(attrs.get("acme.note").and_then(Value::as_str), Some("kept"));
        assert!(!is_realm_client("web"));
        assert!(is_realm_client("realm-management") && is_realm_client("broker"));
    }

    #[test]
    fn a_client_not_before_is_kept_until_cleared() {
        let set = asked(
            json!({ "notBefore": 1_700_000_000 }),
            ClientParts::new(false),
        )
        .unwrap();
        assert_eq!(set.extras["notBefore"].as_i64(), Some(1_700_000_000));
        let kept = asked(json!({ "description": "still" }), set.clone()).unwrap();
        assert_eq!(kept.extras["notBefore"].as_i64(), Some(1_700_000_000));
        let cleared = asked(json!({ "notBefore": 0 }), kept.clone()).unwrap();
        assert!(cleared.extras.get("notBefore").is_none());
        let gone = asked(json!({ "notBefore": null }), set).unwrap();
        assert!(gone.extras.get("notBefore").is_none());
        let message = "notBefore: seconds since the epoch, or 0 for no limit";
        let early = asked(json!({ "notBefore": -1 }), ClientParts::new(false)).unwrap_err();
        assert_eq!(early.message(), message);
        let huge = asked(
            json!({ "notBefore": i64::from(i32::MAX) + 1 }),
            ClientParts::new(false),
        )
        .unwrap_err();
        assert_eq!(huge.message(), message);
        assert!(!issued_before(1_700_000_000, 1_700_000_000));
        assert!(issued_before(1_700_000_000, 1_699_999_999));
    }

    #[test]
    fn a_relative_redirect_resolves_against_an_https_root() {
        let parts = asked(
            json!({
                "rootUrl": "https://app.example.test/",
                "redirectUris": ["/callback"],
                "attributes": {
                    "logoUri": "https://app.example.test/logo.png",
                    "policyUri": "https://app.example.test/privacy",
                    "tosUri": "https://app.example.test/terms",
                }
            }),
            ClientParts::new(false),
        )
        .unwrap();
        assert_eq!(
            parts.metadata["redirect_uris"],
            json!(["https://app.example.test/callback"])
        );
        assert_eq!(
            parts.metadata["logo_uri"],
            "https://app.example.test/logo.png"
        );
        assert_eq!(
            parts.metadata["policy_uri"],
            "https://app.example.test/privacy"
        );
        assert_eq!(parts.metadata["tos_uri"], "https://app.example.test/terms");
        assert_eq!(parts.extras["rootUrl"], "https://app.example.test/");

        let missing = asked(
            json!({ "rootUrl": "", "redirectUris": ["/callback"] }),
            ClientParts::new(false),
        );
        assert!(missing.is_err(), "a relative redirect without rootUrl");
        let http = asked(
            json!({
                "rootUrl": "http://evil.example",
                "redirectUris": ["/callback"],
            }),
            ClientParts::new(false),
        );
        assert!(http.is_err(), "a non-loopback http rootUrl");
        let script = asked(
            json!({
                "rootUrl": "javascript:alert(1)",
                "redirectUris": ["https://app.example.test/callback"],
            }),
            ClientParts::new(false),
        );
        assert!(
            script.is_err(),
            "an unsafe rootUrl beside an absolute redirect"
        );
    }

    #[test]
    fn a_resource_server_is_confidential_and_has_a_service_account() {
        let asked = |body: Value, current| {
            let mut body = body.as_object().unwrap().clone();
            let asked = authorization_services(&mut body, current);
            asked.map(|asked| (asked, body.contains_key("serviceAccountsEnabled")))
        };
        let on = json!({
            "authorizationServicesEnabled": true, "authorizationSettings": { "scopes": [] }
        });
        let (parts, account) = asked(on, false).unwrap();
        assert_eq!(parts.enabled, Some(true));
        assert_eq!(parts.settings, Some(json!({ "scopes": [] })));
        assert!(account);
        // Left out, it stays what it is.
        for current in [false, true] {
            let (parts, account) = asked(json!({ "authorizationSettings": {} }), current).unwrap();
            assert_eq!((parts.enabled, parts.settings), (None, None));
            assert_eq!(account, current);
        }
        let off = json!({ "authorizationServicesEnabled": false, "publicClient": true });
        assert!(asked(off, true).is_ok());
        for wrong in [
            json!({ "authorizationServicesEnabled": "yes" }),
            json!({ "publicClient": true }),
            json!({ "bearerOnly": true }),
            json!({ "serviceAccountsEnabled": false }),
        ] {
            assert!(asked(wrong.clone(), true).is_err(), "{wrong}");
        }
    }

    #[test]
    fn a_client_that_asks_for_consent_starts_without_the_full_scope() {
        for (body, full) in [
            (json!({}), None),
            (json!({ "consentRequired": true }), Some(false)),
            (
                json!({ "consentRequired": true, "fullScopeAllowed": true }),
                Some(true),
            ),
        ] {
            let parts = create(body.as_object().unwrap(), ClientParts::new(false)).unwrap();
            assert_eq!(flag(&parts.extras, "fullScopeAllowed"), full, "{body}");
        }
    }

    #[test]
    fn a_clients_scopes_are_the_realms() {
        let scope = |name: &str| ClientScopeRow {
            scope_id: Uuid::new_v4(),
            name: name.into(),
            representation: json!({}),
        };
        let realm = [scope("a"), scope("b")];
        let given = |body: Value| given_scopes(body.as_object().unwrap(), &realm);
        let (a, b) = (realm[0].scope_id, realm[1].scope_id);
        assert_eq!(given(json!({ "defaultClientScopes": null })), Ok(None));
        assert_eq!(
            given(json!({ "optionalClientScopes": [] })),
            Ok(Some(vec![]))
        );
        assert_eq!(
            given(json!({ "defaultClientScopes": ["a"], "optionalClientScopes": ["b", "a"] })),
            Ok(Some(vec![(a, false), (b, true)]))
        );
        assert!(given(json!({ "defaultClientScopes": ["c"] })).is_err());
        let mut parameterized = scope("p");
        parameterized.representation = json!({
            "attributes": {
                "is.parameterized.scope": "true",
                "parameterized.scope.type": "string"
            }
        });
        let realm = [scope("a"), parameterized];
        let given = |body: Value| given_scopes(body.as_object().unwrap(), &realm);
        assert!(given(json!({ "defaultClientScopes": ["p"] })).is_err());
        assert!(given(json!({ "optionalClientScopes": ["p"] })).is_ok());
    }

    #[test]
    fn what_a_client_cannot_be_is_refused() {
        for (body, supported) in [
            (json!({ "implicitFlowEnabled": true }), true),
            (json!({ "bearerOnly": true }), false),
            (json!({ "protocol": "docker-v2" }), false),
            (
                json!({ "publicClient": true, "serviceAccountsEnabled": true }),
                true,
            ),
            (json!({ "webOrigins": ["*"] }), true),
            (json!({ "clientAuthenticatorType": "mine" }), true),
            (json!({ "standardFlowEnabled": false }), true),
            (json!({ "fullScopeAllowed": "false" }), true),
        ] {
            let refused = asked(body.clone(), ClientParts::new(false)).unwrap_err();
            let invalid = matches!(refused, Refusal::Invalid(_));
            assert_eq!(invalid, supported, "{body}: {refused:?}");
        }
    }

    #[test]
    fn client_id_accepts_safe_urls_and_rejects_traversal_and_unsafe_chars() {
        for good in [
            "web",
            "acme-web_1.0~dev",
            "urn:example:client:v1",
            "https://app.example.com",
            "https://app.example.com/auth",
            "https://app.example.com:8443/clients/web",
            "http://localhost:3000/callback",
            "org/sub-client",
        ] {
            assert!(is_valid_client_id(good), "expected valid: {good}");
        }
        let too_long = "a".repeat(256);
        for bad in [
            "",
            " ",
            "has space",
            "ctrl\nchar",
            "/leading-slash",
            ".",
            "..",
            "a/../b",
            "a/./b",
            "a//b",
            "https://app.example.com/../admin",
            "https://app.example.com/./auth",
            "https://app.example.com//auth",
            "https://app.example.com/auth?x=1",
            "https://app.example.com/auth#frag",
            "https://app.example.com/%2e%2e/admin",
            "https://user:pass@app.example.com/auth",
            "javascript://alert(1)",
            "file:///etc/passwd",
            "https://",
            too_long.as_str(),
        ] {
            assert!(!is_valid_client_id(bad), "expected invalid: {bad}");
        }
    }

    #[test]
    fn an_attribute_query_is_keycloaks() {
        let parsed = |query| attribute_query(query).unwrap();
        let mut one = HashMap::new();
        one.insert("key1".into(), "val1".into());
        one.insert("key2".into(), "val 2".into());
        one.insert("key3".into(), "val3".into());
        assert_eq!(
            parsed("   key1:val1 nokey key2:\"val 2\" key3:val3   "),
            one
        );
        assert_eq!(
            parsed("   key1:val1   "),
            HashMap::from([("key1".into(), "val1".into())])
        );
        assert_eq!(
            parsed("   key1:\"val1\"   "),
            HashMap::from([("key1".into(), "val1".into())])
        );
        assert_eq!(
            parsed("key1:val=\"123456\""),
            HashMap::from([("key1".into(), "val=\"123456\"".into())])
        );
        assert_eq!(
            parsed("key1:\"val=\\\"12 34 56\\\"\""),
            HashMap::from([("key1".into(), "val=\"12 34 56\"".into())])
        );
        assert_eq!(
            parsed("   \"key 1\":val1"),
            HashMap::from([("key 1".into(), "val1".into())])
        );
        assert_eq!(
            parsed("\"key \\\"1\\\"\":val1"),
            HashMap::from([("key \"1\"".into(), "val1".into())])
        );
        assert_eq!(
            parsed("\"key \\\"1\\\"\":\"val \\\"1\\\"\""),
            HashMap::from([("key \"1\"".into(), "val \"1\"".into())])
        );
        assert_eq!(
            parsed("key\"1\":val1"),
            HashMap::from([("key\"1\"".into(), "val1".into())])
        );
        assert_eq!(
            parsed("k:val1"),
            HashMap::from([("k".into(), "val1".into())])
        );
        assert_eq!(
            parsed("key:val\\\\"),
            HashMap::from([("key".into(), "val".into())])
        );
        assert_eq!(
            parsed("key:\\\\"),
            HashMap::from([("key".into(), "".into())])
        );
        assert!(parsed("\"key \\\"1\\\"\"").is_empty());
        assert!(parsed("\"key \\\"").is_empty());
        assert!(parsed("key \"").is_empty());
        for query in ["key:val\\", "key\\", "key:\"val\\", "\\"] {
            assert_eq!(attribute_query(query), Err(UNTERMINATED_ESCAPE), "{query}");
        }
    }
}
