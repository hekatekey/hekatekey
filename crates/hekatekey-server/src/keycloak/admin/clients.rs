//! `/admin/realms/{realm}/clients`: the organization's OAuth clients as
//! Keycloak ClientRepresentations.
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
//! does; parts of the representation client metadata has no place for
//! (`webOrigins`, `rootUrl`, `description`, ...) are stored as they are and
//! returned.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use std::collections::HashMap;

use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_import::hekatekey_client_id;
use hekatekey_identity::oauth_client::{
    generate_client_secret, ClientSource, NewOAuthClient, OAuthClient, OAuthClientStore,
    TokenEndpointAuthMethod,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use hekatekey_postgres::keycloak_store;

use super::{created, db, object, page, Admin, KcError, KcResult, Realm};
use crate::auth::login_hardening::ClientContext;
use crate::clients::registration::{audit, current_secret, issue_given_secret, prepare_metadata};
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
    "attributes",
    "consentRequired",
    "frontchannelLogout",
    "alwaysDisplayInConsole",
    "fullScopeAllowed",
    "surrogateAuthRequired",
];

const GRANT_CODE: &str = "authorization_code";
const GRANT_REFRESH: &str = "refresh_token";
const GRANT_CLIENT_CREDENTIALS: &str = "client_credentials";

/// The representation id of a client.
pub(super) fn client_uuid(client_id: &str) -> Uuid {
    Uuid::new_v5(&CLIENT_NAMESPACE, client_id.as_bytes())
}

/// The organization's clients.
pub(super) async fn org_clients(
    state: &HekatekeyState,
    realm: &Realm,
) -> KcResult<Vec<OAuthClient>> {
    Ok(state.oauth.store.list(realm.org_id).await?)
}

/// Hekatekey client id to Keycloak `clientId`, for the realm's clients.
pub(super) struct ClientIds(HashMap<String, String>);

impl ClientIds {
    pub(super) async fn load(state: &HekatekeyState, realm: &Realm) -> KcResult<Self> {
        Ok(Self(
            keycloak_store::keycloak_client_ids(&state.pool, realm.org_id).await?,
        ))
    }

    /// The `clientId` of `client` (its Hekatekey id when it has none).
    pub(super) fn of<'a>(&'a self, client_id: &'a str) -> &'a str {
        self.0
            .get(client_id)
            .map(String::as_str)
            .unwrap_or(client_id)
    }
}

/// The client whose representation id is `raw`.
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

/// The representation, with the secret when Hekatekey can show it.
async fn full(state: &HekatekeyState, client: &OAuthClient, keycloak_id: &str) -> KcResult<Value> {
    let mut value = representation(
        client,
        keycloak_id,
        &extras(state, &client.client_id).await?,
    );
    if client.auth_method().uses_secret() && !state.is_sealed() {
        if let Ok(Some(secret)) = current_secret(state, client).await {
            value["secret"] = Value::String(secret);
        }
    }
    Ok(value)
}

async fn extras(state: &HekatekeyState, client_id: &str) -> KcResult<Map<String, Value>> {
    let row: Option<(Value,)> =
        sqlx::query_as("SELECT extras FROM hekatekey_keycloak_client_extras WHERE client_id = $1")
            .bind(client_id)
            .fetch_optional(&state.pool)
            .await
            .map_err(db("reading client extras"))?;
    Ok(match row {
        Some((Value::Object(map),)) => map,
        _ => Map::new(),
    })
}

async fn store_extras(
    state: &HekatekeyState,
    client_id: &str,
    body: &Map<String, Value>,
    mut current: Map<String, Value>,
) -> KcResult<()> {
    for key in EXTRA_KEYS {
        if let Some(value) = body.get(*key) {
            if *key == "attributes" {
                // Keycloak's client attributes are strings; a null removes one.
                let mut merged = current
                    .get("attributes")
                    .and_then(Value::as_object)
                    .cloned()
                    .unwrap_or_default();
                for (name, v) in value.as_object().into_iter().flatten() {
                    match v {
                        Value::Null => {
                            merged.remove(name);
                        }
                        Value::String(s) => {
                            merged.insert(name.clone(), Value::String(s.clone()));
                        }
                        other => {
                            merged.insert(name.clone(), Value::String(other.to_string()));
                        }
                    }
                }
                // Kept in client metadata, not here.
                merged.remove("post.logout.redirect.uris");
                current.insert("attributes".into(), Value::Object(merged));
                continue;
            }
            if value.is_null() {
                current.remove(*key);
            } else {
                current.insert((*key).to_string(), value.clone());
            }
        }
    }
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_client_extras (client_id, extras) VALUES ($1, $2) \
         ON CONFLICT (client_id) DO UPDATE SET extras = EXCLUDED.extras",
    )
    .bind(client_id)
    .bind(Value::Object(current))
    .execute(&state.pool)
    .await
    .map_err(db("storing client extras"))?;
    Ok(())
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

/// A ClientRepresentation.
pub(super) fn representation(
    client: &OAuthClient,
    keycloak_id: &str,
    extras: &Map<String, Value>,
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
    let mut attributes = extras
        .get("attributes")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    if let Some(uris) = metadata
        .get("post_logout_redirect_uris")
        .and_then(Value::as_array)
    {
        let joined: Vec<&str> = uris.iter().filter_map(Value::as_str).collect();
        attributes.insert("post.logout.redirect.uris".into(), joined.join("##").into());
    }
    let mut value = json!({
        "id": client_uuid(&client.client_id),
        "clientId": keycloak_id,
        "enabled": true,
        "protocol": "openid-connect",
        "publicClient": method == TokenEndpointAuthMethod::None,
        "bearerOnly": false,
        "clientAuthenticatorType": authenticator(method),
        "redirectUris": list("redirect_uris"),
        "webOrigins": extras.get("webOrigins").cloned().unwrap_or_else(|| json!([])),
        "standardFlowEnabled": grants.iter().any(|g| g == GRANT_CODE),
        "implicitFlowEnabled": false,
        "directAccessGrantsEnabled": false,
        "serviceAccountsEnabled": grants.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS),
        "consentRequired": extras.get("consentRequired").cloned().unwrap_or(Value::Bool(false)),
        "frontchannelLogout": extras.get("frontchannelLogout").cloned().unwrap_or(Value::Bool(false)),
        "fullScopeAllowed": extras.get("fullScopeAllowed").cloned().unwrap_or(Value::Bool(true)),
        "alwaysDisplayInConsole": extras.get("alwaysDisplayInConsole").cloned().unwrap_or(Value::Bool(false)),
        "surrogateAuthRequired": extras.get("surrogateAuthRequired").cloned().unwrap_or(Value::Bool(false)),
        "nodeReRegistrationTimeout": -1,
        "notBefore": 0,
        "attributes": attributes,
        "defaultClientScopes": [],
        "optionalClientScopes": [],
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

/// The client metadata a representation asks for, over `base` (the current
/// metadata on an update: Keycloak changes only the fields given).
fn metadata_from(
    body: &Map<String, Value>,
    base: Map<String, Value>,
) -> KcResult<Map<String, Value>> {
    if let Some(protocol) = body.get("protocol").and_then(Value::as_str) {
        if protocol != "openid-connect" {
            return Err(KcError::not_implemented(format!(
                "protocol {protocol:?} is not supported: Hekatekey is an OpenID Provider"
            )));
        }
    }
    if flag(body, "implicitFlowEnabled") == Some(true) {
        return Err(KcError::bad_request(
            "the implicit flow is not supported (OAuth 2.1 removes it)",
        ));
    }
    if flag(body, "directAccessGrantsEnabled") == Some(true) {
        return Err(KcError::bad_request(
            "direct access grants (the password grant) are not offered to clients: OAuth 2.1 \
             removes them",
        ));
    }
    if flag(body, "bearerOnly") == Some(true) {
        return Err(KcError::not_implemented(
            "bearer-only clients are not supported: register the API as a resource instead",
        ));
    }
    if flag(body, "enabled") == Some(false) {
        return Err(KcError::not_implemented(
            "a client cannot be disabled: delete it, or remove its grants",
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
    let service = flag(body, "serviceAccountsEnabled")
        .unwrap_or_else(|| current_grants.iter().any(|g| g == GRANT_CLIENT_CREDENTIALS));
    let mut grants = Vec::new();
    if standard {
        grants.push(GRANT_CODE);
        grants.push(GRANT_REFRESH);
    }
    if service {
        grants.push(GRANT_CLIENT_CREDENTIALS);
    }
    if grants.is_empty() {
        return Err(KcError::bad_request(
            "a client needs the standard flow or service accounts enabled",
        ));
    }
    metadata.insert("grant_types".into(), json!(grants));
    if standard {
        metadata.insert("response_types".into(), json!(["code"]));
    } else {
        metadata.insert("response_types".into(), json!([]));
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
    if !standard {
        metadata.remove("redirect_uris");
    }
    let public = flag(body, "publicClient");
    let kind = body.get("clientAuthenticatorType").and_then(Value::as_str);
    let current_method = metadata
        .get("token_endpoint_auth_method")
        .and_then(Value::as_str)
        .unwrap_or("client_secret_basic")
        .to_string();
    let method = match (public, kind) {
        (Some(true), _) => "none".to_string(),
        (_, Some("client-jwt")) => "private_key_jwt".to_string(),
        (_, Some("client-secret-jwt")) => "client_secret_jwt".to_string(),
        (_, Some("client-x509")) => "tls_client_auth".to_string(),
        (_, Some("client-secret")) => "client_secret_basic".to_string(),
        (Some(false), None) if current_method == "none" => "client_secret_basic".to_string(),
        _ => current_method,
    };
    if method == "none" && service {
        return Err(KcError::bad_request(
            "a public client cannot have service accounts enabled",
        ));
    }
    metadata.insert("token_endpoint_auth_method".into(), method.into());
    if let Some(attributes) = body.get("attributes").and_then(Value::as_object) {
        if let Some(uris) = attributes
            .get("post.logout.redirect.uris")
            .and_then(Value::as_str)
        {
            let uris: Vec<&str> = uris
                .split("##")
                .map(str::trim)
                .filter(|u| !u.is_empty() && *u != "+")
                .collect();
            if uris.is_empty() {
                metadata.remove("post_logout_redirect_uris");
            } else {
                metadata.insert("post_logout_redirect_uris".into(), json!(uris));
            }
        }
    }
    Ok(metadata)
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
    let mut clients = org_clients(&state, &realm).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    if let Some(wanted) = q.client_id.as_deref() {
        if q.search.unwrap_or(false) {
            let wanted = wanted.to_lowercase();
            clients.retain(|c| ids.of(&c.client_id).to_lowercase().contains(&wanted));
        } else {
            clients.retain(|c| ids.of(&c.client_id) == wanted);
        }
    }
    let mut out = Vec::new();
    for client in &clients {
        out.push(full(&state, client, ids.of(&client.client_id)).await?);
    }
    Ok(Json(Value::Array(page(out, q.first, q.max))))
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_by_uuid(&state, &realm, &id).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    Ok(Json(
        full(&state, &client, ids.of(&client.client_id)).await?,
    ))
}

fn actor(admin: &Admin) -> Option<Uuid> {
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
    if keycloak_store::hekatekey_client_id(&state.pool, realm.org_id, &keycloak_id)
        .await?
        .is_some()
        || state.oauth.store.get(&client_id).await?.is_some()
    {
        return Err(exists());
    }
    let wanted = metadata_from(&body, Map::new())?;
    let settings = state.org_settings(realm.org_id).await?;
    let metadata = prepare_metadata(&state, &settings, &wanted)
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
    if !keycloak_store::set_keycloak_client_id(
        &state.pool,
        realm.org_id,
        &keycloak_id,
        &client.client_id,
    )
    .await?
    {
        // Created concurrently under the same clientId.
        state.oauth.store.delete(&client.client_id).await?;
        return Err(exists());
    }
    store_extras(&state, &client.client_id, &body, Map::new()).await?;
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
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/clients/{}",
            realm.name,
            client_uuid(&client.client_id)
        ),
    )
    .await)
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_by_uuid(&state, &realm, &id).await?;
    let body = object(body)?;
    let ids = ClientIds::load(&state, &realm).await?;
    if let Some(wanted) = body.get("clientId").and_then(Value::as_str) {
        if wanted != ids.of(&client.client_id) {
            return Err(KcError::not_implemented(
                "a client's clientId cannot change: create a new client",
            ));
        }
    }
    let wanted = metadata_from(&body, client.metadata.to_json())?;
    let settings = state.org_settings(realm.org_id).await?;
    let metadata = prepare_metadata(&state, &settings, &wanted)
        .await
        .map_err(|reply| KcError::raw(reply.into_response()))?;
    let wants_secret = metadata.auth_method().uses_secret();
    let given = body
        .get("secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.starts_with("**"));
    if wants_secret && (!client.has_secret || given.is_some()) {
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
    } else if !wants_secret && client.has_secret {
        state
            .oauth
            .store
            .set_secret(&client.client_id, None, None)
            .await?;
    }
    state
        .oauth
        .store
        .update_metadata(&client.client_id, &metadata)
        .await?;
    store_extras(
        &state,
        &client.client_id,
        &body,
        extras(&state, &client.client_id).await?,
    )
    .await?;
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
    Ok(StatusCode::NO_CONTENT)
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
    let client = client_by_uuid(&state, &realm, &id).await?;
    {
        use hekatekey_identity::agent::AgentStore as _;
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

/// `GET /clients/{id}/client-secret`: the current secret, when the client
/// has one Hekatekey can show (it keeps it sealed).
pub(super) async fn get_secret(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_by_uuid(&state, &realm, &id).await?;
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
    let client = client_by_uuid(&state, &realm, &id).await?;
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

/// `GET /clients/{id}/service-account-user`: the identity a client acts as
/// with `client_credentials`. Hekatekey has no user behind it, so this is a
/// read-only representation; its id is derived from the client.
pub(super) async fn service_account_user(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_by_uuid(&state, &realm, &id).await?;
    if !client
        .metadata
        .grant_types()
        .iter()
        .any(|g| g == GRANT_CLIENT_CREDENTIALS)
    {
        return Err(KcError::bad_request(
            "Service account not enabled for the client",
        ));
    }
    let ids = ClientIds::load(&state, &realm).await?;
    let keycloak_id = ids.of(&client.client_id);
    let user_id = Uuid::new_v5(
        &CLIENT_NAMESPACE,
        format!("service-account:{}", client.client_id).as_bytes(),
    );
    Ok(Json(json!({
        "id": user_id,
        "username": format!("service-account-{}", keycloak_id.to_lowercase()),
        "enabled": true,
        "emailVerified": false,
        "serviceAccountClientId": keycloak_id,
        "createdTimestamp": client.created_at.timestamp_millis(),
        "totp": false,
        "disableableCredentialTypes": [],
        "requiredActions": [],
        "notBefore": 0
    })))
}
