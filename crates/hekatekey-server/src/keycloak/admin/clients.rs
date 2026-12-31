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
use hekatekey_identity::client_scope;
use hekatekey_identity::keycloak_admin_roles::{
    account_role_composites, account_role_id, broker_client_id, built_in_client_id,
    built_in_client_ids, realm_management_client_id, AdminRole, ACCOUNT, ACCOUNT_ROLES, BROKER,
    REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_import::{hekatekey_client_id, BUILT_IN_CLIENTS};
use hekatekey_identity::keycloak_realm;
use hekatekey_identity::keycloak_representation::client::{
    self, apply, attribute_query, authorization_services, check_session_limits, client_uuid,
    given_scopes, is_valid_client_id, representation, show_token_settings, ClientParts,
    CLIENT_ID_REFUSAL,
};
use hekatekey_identity::keycloak_representation::{flag, mapper};
use hekatekey_identity::keycloak_storage::{KeycloakRole, MapperContainer};
use hekatekey_identity::oauth_client::{
    generate_client_id, generate_client_secret, generate_registration_access_token, ClientMetadata,
    ClientSource, NewOAuthClient, OAuthClient, TokenEndpointAuthMethod,
};
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use hekatekey_identity::saml::keycloak::is_saml;
use hekatekey_identity::storage::StoredClientPolicy;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use tracing::Instrument;
use uuid::Uuid;

use super::permissions::check_not_built_in;
use super::roles::check_default_role;
use super::{
    authz, created, db, log_without_effect, page, saml_clients, scopes, service_accounts, typed,
    without_effect, Admin, KcError, KcResult, Kind, Realm,
};
use crate::auth::login_hardening::ClientContext;
use crate::auth::token_routes::TokenSettings;
use crate::clients::registration::{audit, current_secret, issue_given_secret, prepare_metadata};
use crate::saml::sign_in::client_id as saml_client_id;
use crate::{HekatekeyState, Principal};

async fn seed_stock_client(state: &HekatekeyState, org_id: Uuid, name: &str) -> KcResult<()> {
    let client_id = built_in_client_id(org_id, name);
    if state.oauth.store.get(&client_id).await?.is_none() {
        let (grant_types, response_types) = if name == "admin-cli" {
            (vec!["password"], Vec::new())
        } else {
            (vec!["authorization_code", "refresh_token"], vec!["code"])
        };
        let metadata = ClientMetadata::from_json(&json!({
            "client_name": format!("${{client_{name}}}"),
            "grant_types": grant_types,
            "response_types": response_types,
            "token_endpoint_auth_method": "none"
        }))
        .map_err(|e| KcError::internal("the built-in client metadata", e.description))?;
        let made = state
            .oauth
            .store
            .create(NewOAuthClient {
                client_id: client_id.clone(),
                org_id,
                metadata,
                source: ClientSource::Admin,
                secret_hash: None,
                sealed_secret: None,
                secret_expires_at: None,
                registration_token_hash: None,
                created_by: None,
            })
            .await;
        if let Err(e) = made {
            let raced = state.oauth.store.get(&client_id).await?;
            if raced.is_none_or(|c| c.org_id != Some(org_id)) {
                return Err(db("creating a built-in client")(e));
            }
        }
    }
    if !state
        .keycloak()
        .set_keycloak_client_id(org_id, name, &client_id)
        .await?
        && state
            .keycloak()
            .hekatekey_client_id(org_id, name)
            .await?
            .as_deref()
            != Some(client_id.as_str())
    {
        return Err(KcError::conflict(format!(
            "another client already has the built-in clientId {name}"
        )));
    }
    if name != ACCOUNT {
        return Ok(());
    }
    for role_name in ACCOUNT_ROLES {
        let role = KeycloakRole {
            role_id: account_role_id(org_id, role_name),
            client_id: Some(client_id.clone()),
            name: role_name.to_string(),
            description: Some(format!("${{role_{role_name}}}")),
            attributes: json!({}),
        };
        state.keycloak().create_role(org_id, &role).await?;
    }
    for parent in ACCOUNT_ROLES {
        for child in account_role_composites(parent) {
            state
                .keycloak()
                .add_composite(
                    account_role_id(org_id, parent),
                    account_role_id(org_id, child),
                )
                .await?;
        }
    }
    Ok(())
}

/// The organization's clients, the built-in ones among them.
pub(super) async fn org_clients(
    state: &HekatekeyState,
    realm: &Realm,
) -> KcResult<Vec<OAuthClient>> {
    let org_id = realm.org_id;
    let clients = state.oauth.store.list(org_id).await?;
    let missing = |id: String| !clients.iter().any(|c| c.client_id == id);
    let management = missing(realm_management_client_id(org_id));
    let broker_missing = missing(broker_client_id(org_id));
    // A client an administrator made may have the name, or a concurrent
    // `seed_broker` may have created it right after `list` ran above.
    let broker_named = if broker_missing {
        state.keycloak().hekatekey_client_id(org_id, BROKER).await?
    } else {
        None
    };
    let broker = broker_missing && broker_named.is_none();
    let stale_broker = broker_named
        .as_deref()
        .is_some_and(|id| !clients.iter().any(|c| c.client_id == id));
    if management {
        let seeded = state.keycloak().seed_realm_management(org_id).await;
        seeded.map_err(db("creating the realm-management client"))?;
    }
    if broker {
        let seeded = state.keycloak().seed_broker(org_id).await;
        seeded.map_err(db("creating the broker client"))?;
    }
    let mut seeded = management || broker || stale_broker;
    for name in BUILT_IN_CLIENTS {
        if matches!(name, REALM_MANAGEMENT | BROKER) {
            continue;
        }
        let id = built_in_client_id(org_id, name);
        if missing(id) {
            let named = state.keycloak().hekatekey_client_id(org_id, name).await?;
            if named.is_none() {
                seed_stock_client(state, org_id, name).await?;
                seeded = true;
            } else if named
                .as_deref()
                .is_some_and(|nid| !clients.iter().any(|c| c.client_id == nid))
            {
                seeded = true;
            }
        }
    }
    if !seeded {
        return Ok(clients);
    }
    Ok(state.oauth.store.list(org_id).await?)
}

/// Hekatekey client id to Keycloak `clientId`, for the realm's clients of
/// either protocol.
#[derive(Default)]
pub(super) struct ClientIds(HashMap<String, String>);

impl ClientIds {
    pub(super) async fn load(state: &HekatekeyState, realm: &Realm) -> KcResult<Self> {
        let mut ids = state.keycloak().keycloak_client_ids(realm.org_id).await?;
        for sp in saml_clients::all(state, realm).await? {
            ids.insert(saml_client_id(sp.id), sp.entity_id);
        }
        Ok(Self(ids))
    }

    /// The Hekatekey client id of the client whose `clientId` is `keycloak`.
    pub(super) fn hekatekey<'a>(&'a self, keycloak: &'a str) -> &'a str {
        let mut ids = self.0.iter();
        let found = ids.find(|(_, own)| *own == keycloak);
        found.map_or(keycloak, |(id, _)| id)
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
    if !admin.operator && policy(state, &client.client_id).await?.all_organizations {
        return Err(KcError::forbidden());
    }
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
    if matches!(keycloak_id, BROKER | REALM_MANAGEMENT)
        && built_in_client_id(realm.org_id, keycloak_id) == client.client_id
    {
        value["bearerOnly"] = json!(true);
    }
    if client.auth_method().uses_secret()
        && !state.is_sealed()
        && admin.holds(&[AdminRole::ManageClients])
        && (admin.operator || !policy.all_organizations)
        && admin.check_client(state, realm, client).await.is_ok()
    {
        if let Ok(Some(secret)) = current_secret(state, client).await {
            value["secret"] = Value::String(secret);
        }
    }
    if authz::is_enabled(state, &client.client_id).await? {
        value["authorizationServicesEnabled"] = json!(true);
    }
    let tokens = state
        .keycloak()
        .token_configuration(realm.org_id, &client.client_id)
        .await?;
    show_token_settings(&mut value, &tokens);
    Ok(value)
}

/// Whether two lists of scope assignments are the same.
fn same_links(a: &[(Uuid, bool)], b: &[(Uuid, bool)]) -> bool {
    a.len() == b.len() && a.iter().all(|link| b.contains(link))
}

/// Store the scopes and protocol mappers a representation gives. While the
/// service account is on, `service_account` is a default scope of the
/// client; turning the account off removes that link
/// (`ClientManager.updateClientServiceAccount`).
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
    let known = scopes::all(state, realm).await?;
    if let Some(scope) = known.iter().find(|s| s.name == "service_account") {
        let mut next = links.clone();
        client_scope::reconcile_service_account_scope(
            &mut next,
            scope.scope_id,
            service_account_enabled,
        );
        if !same_links(&links, &next) {
            if service_account_enabled {
                store
                    .set_client_scope_link(client_id, scope.scope_id, false)
                    .await?;
            } else {
                store
                    .remove_client_scope_link(client_id, scope.scope_id, false)
                    .await?;
                store
                    .remove_client_scope_link(client_id, scope.scope_id, true)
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

pub(super) async fn policy(
    state: &HekatekeyState,
    client_id: &str,
) -> KcResult<StoredClientPolicy> {
    Ok(state.provider.oidc.client_policy(client_id).await?)
}

/// The algorithms responses to a client are signed with.
const RESPONSE_ALGORITHMS: [&str; 4] = [
    "id_token_signed_response_alg",
    "access_token_signed_response_alg",
    "userinfo_signed_response_alg",
    "authorization_signed_response_alg",
];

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
pub(super) fn check_policy(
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

/// A field Keycloak does not have is refused, as there.
fn check_fields(body: &Map<String, Value>) -> KcResult<()> {
    if let Some(field) = keycloak_realm::client_unknown(body).first() {
        return Err(KcError::bad_request(format!(
            "Unrecognized field {field:?} (class ClientRepresentation)"
        )));
    }
    if let Some(raw) = body
        .get("attributes")
        .and_then(|attrs| attrs.get(hekatekey_identity::oidc::ACR_LOA_MAP_ATTRIBUTE))
        .and_then(Value::as_str)
    {
        hekatekey_identity::oidc::AcrLoaMap::parse(raw).map_err(KcError::bad_request)?;
    }
    Ok(())
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct ClientQuery {
    client_id: Option<String>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    search: Option<bool>,
    /// `name:value` pairs. Present, it wins over `clientId` and `search`.
    q: Option<String>,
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
    // Keycloak: a present `q` wins over clientId and search.
    let fields = match q.q.as_deref() {
        Some(raw) => Some(attribute_query(raw).map_err(KcError::bad_request)?),
        None => None,
    };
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
        match &fields {
            None if !asked_for(keycloak_id) => {}
            None => out.push(full(&state, &admin, &realm, client, keycloak_id).await?),
            Some(wanted) => {
                let shown = full(&state, &admin, &realm, client, keycloak_id).await?;
                if attribute_match(&shown, wanted) {
                    out.push(shown);
                }
            }
        }
    }
    for sp in saml_clients::all(&state, &realm).await? {
        let shown = saml_clients::representation(&sp);
        let keep = match &fields {
            Some(wanted) => attribute_match(&shown, wanted),
            None => asked_for(&sp.entity_id),
        };
        if keep {
            out.push(shown);
        }
    }
    Ok(Json(Value::Array(page(out, q.first, q.max))))
}

/// Every `name:value` equals the string in the representation's attributes.
fn attribute_match(shown: &Value, fields: &HashMap<String, String>) -> bool {
    let attributes = shown.get("attributes").and_then(Value::as_object);
    fields.iter().all(|(name, wanted)| {
        attributes
            .and_then(|map| map.get(name))
            .and_then(Value::as_str)
            == Some(wanted.as_str())
    })
}

/// The realm's clients as an export has them, but the one every realm has.
pub(super) async fn export(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
) -> KcResult<Vec<Value>> {
    let ids = ClientIds::load(state, realm).await?;
    scopes::all(state, realm).await?;
    let built_in = built_in_client_ids(realm.org_id);
    let mut out = Vec::new();
    for client in org_clients(state, realm).await? {
        if built_in.contains(&client.client_id) {
            continue;
        }
        let mut shown = full(state, admin, realm, &client, ids.of(&client.client_id)).await?;
        if let Some(settings) =
            authz::export_settings(state, admin, realm, &client.client_id).await?
        {
            shown["authorizationSettings"] = settings;
        }
        out.push(shown);
    }
    let saml = saml_clients::all(state, realm).await?;
    out.extend(saml.iter().map(saml_clients::representation));
    Ok(out)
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
    // To its end, even if whoever asked goes away: a client is made with all
    // that was asked for, or not at all.
    let made = make(state, admin, context, realm, body).in_current_span();
    tokio::spawn(made)
        .await
        .map_err(|e| KcError::internal("creating a client", e))?
}

async fn make(
    state: HekatekeyState,
    admin: Admin,
    context: ClientContext,
    realm: String,
    body: Value,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let body = typed(Kind::Client, body)?;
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
    let mut body = body;
    let authorization = authorization_services(&mut body, false)?;
    let body = body;
    if authorization.enabled == Some(true)
        && !admin.holds(&[AdminRole::ManageAuthorization, AdminRole::ManageClients])
    {
        return Err(KcError::forbidden());
    }
    if !is_valid_client_id(&keycloak_id) {
        return Err(KcError::bad_request(CLIENT_ID_REFUSAL));
    }
    let exists = || KcError::conflict(format!("Client {keycloak_id} already exists"));
    if BUILT_IN_CLIENTS.contains(&keycloak_id.as_str()) {
        return Err(exists());
    }
    let unaliased_same = match state.oauth.store.get(&keycloak_id).await? {
        Some(other) if other.org_id == Some(realm.org_id) => state
            .keycloak()
            .keycloak_client_id(realm.org_id, &other.client_id)
            .await?
            .is_none(),
        _ => false,
    };
    if state
        .keycloak()
        .hekatekey_client_id(realm.org_id, &keycloak_id)
        .await?
        .is_some()
        || unaliased_same
        || state
            .saml
            .store
            .get_service_provider_by_entity_id(realm.org_id, &keycloak_id)
            .await?
            .is_some()
    {
        return Err(exists());
    }
    let deterministic = hekatekey_client_id(&realm.name, &keycloak_id);
    // If an earlier client originally created under this `clientId` was since
    // renamed to another alias, keep its internal id untouched and mint a
    // fresh internal id so the freed `clientId` can be reclaimed cleanly.
    let client_id = if state.oauth.store.get(&deterministic).await?.is_some() {
        generate_client_id()
    } else {
        deterministic
    };
    let protocol_mappers = mapper::given(&body)?;
    admin.check_mappers(&[], protocol_mappers.as_deref().unwrap_or_default())?;
    let all_scopes = scopes::all(&state, &realm).await?;
    let client_scopes = given_scopes(&body, &all_scopes)?;
    if let Some(wanted) = &client_scopes {
        let oidc_ids: std::collections::HashSet<Uuid> = all_scopes
            .iter()
            .filter(|s| {
                hekatekey_identity::keycloak_representation::scope::protocol_of(s)
                    == hekatekey_identity::protocol_mapper::OPENID_CONNECT
            })
            .map(|s| s.scope_id)
            .collect();
        let defaults: Vec<(Uuid, bool)> = state
            .keycloak()
            .realm_default_scopes(realm.org_id)
            .await?
            .into_iter()
            .filter(|(id, _)| oidc_ids.contains(id))
            .collect();
        admin.check_token_settings(!same_links(&defaults, wanted))?;
    }
    admin.check_token_settings(flag(&body, "fullScopeAllowed") == Some(false))?;
    let settings = state.org_settings(realm.org_id).await?;
    let ClientParts {
        metadata: wanted,
        mut extras,
        policy,
    } = {
        let base = ClientParts::new(settings.fapi_profile.is_fapi());
        let before = base.policy.clone();
        let parts = client::create(&body, base)?;
        check_policy(
            &admin,
            &before,
            &parts.policy,
            settings.fapi_profile.is_fapi(),
            &settings.tokens,
        )?;
        parts
    };
    let mut wanted = wanted;
    absorb_rotated_secret(&mut wanted).await?;
    let metadata = prepare_metadata(
        &state,
        &settings,
        &crate::clients::administrator_policy(&settings),
        &wanted,
    )
    .await
    .map_err(|reply| KcError::raw(reply.into_response()))?;
    if admin.is_limited()
        && metadata
            .scope
            .as_deref()
            .unwrap_or_default()
            .split(' ')
            .any(crate::clients::is_administrative_scope)
    {
        return Err(KcError::forbidden());
    }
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
    // `generateSecret` writes the time. A representation that already set it
    // wins, because Keycloak applies attributes after the secret.
    if secret.is_some() && !body_supplies_secret(&body) {
        stamp_generated_secret(&mut extras, &body);
    }
    service_accounts::check_name(&keycloak_id)?;
    service_accounts::check(&state, &realm, &keycloak_id, None, &metadata).await?;
    if service_accounts::is_enabled(&metadata) {
        check_default_role(&state, &admin, &realm).await?;
    }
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
        .await?;
        if authorization.enabled == Some(true) {
            let settings = authorization.settings.as_ref();
            authz::turn_on(&state, &admin, &realm, &client, settings).await?;
        }
        Ok(())
    }
    .await;
    if let Err(e) = finished {
        // Half a client must not stay behind.
        state.oauth.store.delete(&client.client_id).await?;
        state.oauth.verified_secrets.remove(&client.client_id);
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
    let mut inert = keycloak_realm::client_without_effect(&body);
    if authorization.enabled == Some(true) {
        inert.retain(|field| field != "authorizationSettings");
    }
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
    let body = typed(Kind::Client, body)?;
    check_fields(&body)?;
    if let Some(sp) = saml_clients::find(&state, &realm, &id).await? {
        saml_clients::update(&state, &admin, &context, &realm, &sp, &body).await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let client = client_to_change(&state, &admin, &realm, &id).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    let current_keycloak_id = ids.of(&client.client_id).to_string();
    let mut renamed_to: Option<String> = None;
    if let Some(raw_wanted) = body.get("clientId").and_then(Value::as_str) {
        let wanted = raw_wanted.trim();
        if wanted != current_keycloak_id {
            if !is_valid_client_id(wanted) {
                return Err(KcError::bad_request(
                    "clientId: 1 to 255 safe URI characters (letters, digits, - . _ ~ : / \
                     without traversal, query, fragment or percent-encoding)",
                ));
            }
            service_accounts::check_name(wanted)?;
            let exists = || KcError::conflict(format!("Client {wanted} already exists"));
            if BUILT_IN_CLIENTS.contains(&wanted) {
                return Err(exists());
            }
            let taken_kc = state
                .keycloak()
                .hekatekey_client_id(realm.org_id, wanted)
                .await?
                .is_some_and(|other| other != client.client_id);
            let taken_oauth = state.oauth.store.get(wanted).await?.is_some_and(|other| {
                other.org_id == Some(realm.org_id)
                    && other.client_id != client.client_id
                    && ids.of(&other.client_id) == wanted
            });
            let taken_saml = state
                .saml
                .store
                .get_service_provider_by_entity_id(realm.org_id, wanted)
                .await?
                .is_some();
            if taken_kc || taken_oauth || taken_saml {
                return Err(exists());
            }
            renamed_to = Some(wanted.to_string());
        }
    }
    let effective_keycloak_id = renamed_to.as_deref().unwrap_or(&current_keycloak_id);
    let enabled = flag(&body, "enabled").unwrap_or(client.enabled);
    let had_authorization = authz::is_enabled(&state, &client.client_id).await?;
    let mut body = body;
    let authorization = authorization_services(&mut body, had_authorization)?;
    let body = body;
    let protocol_mappers = mapper::given(&body)?;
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
    let client_scopes = given_scopes(&body, &scopes::all(&state, &realm).await?)?;
    if let Some(wanted) = &client_scopes {
        let current = state
            .keycloak()
            .client_scope_links(realm.org_id, &client.client_id)
            .await?;
        admin.check_token_settings(!same_links(&current, wanted))?;
    }
    let current_policy = policy(&state, &client.client_id).await?;
    let ClientParts {
        metadata: wanted,
        mut extras,
        policy,
    } = apply(
        &body,
        ClientParts {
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
    if settings.tokens.pqc_only {
        // Under strict PQC-only mode, a stored classical signed-response
        // algorithm is not kept.
        let before = client.metadata.to_json();
        for member in RESPONSE_ALGORITHMS {
            let kept = wanted
                .get(member)
                .filter(|alg| before.get(member) == Some(alg));
            if kept.and_then(Value::as_str).is_some_and(|alg| {
                hekatekey_identity::signing_key::SigningAlgorithm::parse_selectable(alg).is_none()
            }) {
                wanted.remove(member);
            }
        }
    }
    absorb_rotated_secret(&mut wanted).await?;
    let metadata = prepare_metadata(
        &state,
        &settings,
        &crate::clients::administrator_policy(&settings),
        &wanted,
    )
    .await
    .map_err(|reply| KcError::raw(reply.into_response()))?;
    if admin.is_limited()
        && metadata
            .scope
            .as_deref()
            .unwrap_or_default()
            .split(' ')
            .any(crate::clients::is_administrative_scope)
    {
        return Err(KcError::forbidden());
    }
    // Before anything is written.
    service_accounts::check(
        &state,
        &realm,
        effective_keycloak_id,
        Some(&client.client_id),
        &metadata,
    )
    .await?;
    if service_accounts::is_enabled(&metadata) && !service_accounts::is_enabled(&client.metadata) {
        check_default_role(&state, &admin, &realm).await?;
    }
    // Atomically claim the new clientId BEFORE rotating or mutating secrets
    // so a concurrent rename collision aborts cleanly with 409 Conflict
    // without touching the existing client secret.
    if let Some(new_id) = &renamed_to {
        if !state
            .keycloak()
            .set_keycloak_client_id(realm.org_id, new_id, &client.client_id)
            .await?
        {
            return Err(KcError::conflict(format!("Client {new_id} already exists")));
        }
    }
    let wants_secret = metadata.auth_method().uses_secret();
    let given = body
        .get("secret")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty() && !s.starts_with("**"));
    let mut minted = false;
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
            minted = given.is_none();
            set_secret(&state, &client.client_id, &settings, plaintext).await?;
        }
    }
    if minted {
        stamp_generated_secret(&mut extras, &body);
    }
    // Keycloak drops it when the field is not given; here only when told to,
    // like every other field of an update. Off with the metadata, which may be
    // what does not allow it.
    let wanted = authorization.enabled.filter(|w| *w != had_authorization);
    if wanted == Some(false) {
        authz::turn_off(&state, &admin, &realm, &client, &metadata).await?;
    }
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
        service_accounts::is_enabled(&updated.metadata),
    )
    .await?;
    if wanted == Some(true) {
        authz::turn_on(&state, &admin, &realm, &updated, None).await?;
    }
    // Last: the client no longer authenticates with it.
    if !wants_secret && client.has_secret {
        state
            .oauth
            .store
            .set_secret(&client.client_id, None, None)
            .await?;
        state.oauth.verified_secrets.remove(&client.client_id);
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
    log_without_effect("client", effective_keycloak_id, &inert);
    let response = StatusCode::NO_CONTENT.into_response();
    Ok(without_effect(response, &inert))
}

/// Replace `secret_rotated_plaintext` with its Argon2id hash. A mask leaves
/// the stored hash alone. The plaintext is not a metadata member.
pub(super) async fn absorb_rotated_secret(metadata: &mut Map<String, Value>) -> KcResult<()> {
    let Some(plain) = metadata.remove("secret_rotated_plaintext") else {
        return Ok(());
    };
    let Some(plain) = plain.as_str().filter(|secret| !secret.is_empty()) else {
        metadata.remove("secret_rotated_hash");
        return Ok(());
    };
    let hash = crate::auth::argon2_pool::hash_client_secret(plain.to_string())
        .await
        .map_err(|e| KcError::internal("hashing the rotated client secret", e))?;
    metadata.insert("secret_rotated_hash".into(), Value::String(hash));
    Ok(())
}

/// Keycloak `ClientSecretConstants.CLIENT_SECRET_CREATION_TIME`.
const CLIENT_SECRET_CREATION_TIME: &str = "client.secret.creation.time";

fn body_supplies_secret(body: &Map<String, Value>) -> bool {
    body.get("secret")
        .and_then(Value::as_str)
        .is_some_and(|secret| !secret.is_empty())
}

/// The representation set `client.secret.creation.time` to a value Keycloak
/// would store. Empty and null are removed, so `generateSecret`'s time stays.
fn representation_sets_creation_time(body: &Map<String, Value>) -> bool {
    match body
        .get("attributes")
        .and_then(Value::as_object)
        .and_then(|attributes| attributes.get(CLIENT_SECRET_CREATION_TIME))
    {
        Some(Value::String(value)) => !value.trim().is_empty(),
        Some(Value::Null) | None => false,
        Some(_) => true,
    }
}

/// `generateSecret` writes the time first. A time in this representation
/// overwrites it; a time only stored from before does not survive a new secret.
fn stamp_generated_secret(extras: &mut Map<String, Value>, body: &Map<String, Value>) {
    if representation_sets_creation_time(body) {
        return;
    }
    stamp_secret_creation_time(extras, true);
}

/// Unix seconds, the string `KeycloakModelUtils.generateSecret` stores.
fn stamp_secret_creation_time(extras: &mut Map<String, Value>, overwrite: bool) {
    let now = Value::String(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0)
            .to_string(),
    );
    let Some(Value::Object(attributes)) = extras.get_mut("attributes") else {
        let mut attributes = Map::new();
        attributes.insert(CLIENT_SECRET_CREATION_TIME.into(), now);
        extras.insert("attributes".into(), Value::Object(attributes));
        return;
    };
    // A representation's attributes run after `generateSecret`, so a time
    // already written from this body stays. Regeneration has no such body.
    if overwrite || !attributes.contains_key(CLIENT_SECRET_CREATION_TIME) {
        attributes.insert(CLIENT_SECRET_CREATION_TIME.into(), now);
    }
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
    state.oauth.verified_secrets.remove(client_id);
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
    state.oauth.verified_secrets.remove(&client.client_id);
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

/// `POST /clients/{id}/registration-access-token`: a new registration
/// access token. The previous one stops reading the client
/// (`ClientResource.regenerateRegistrationAccessToken`).
pub(super) async fn registration_access_token(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let client = client_to_change(&state, &admin, &realm, &id).await?;
    let token = generate_registration_access_token();
    state
        .oauth
        .store
        .set_registration_token(&client.client_id, &crate::clients::token_hash(&token))
        .await?;
    scopes::all(&state, &realm).await?;
    let ids = ClientIds::load(&state, &realm).await?;
    let mut shown = full(&state, &admin, &realm, &client, ids.of(&client.client_id)).await?;
    shown["registrationAccessToken"] = Value::String(token);
    Ok(Json(shown))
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
    let mut stored = extras(&state, &client.client_id).await?;
    stamp_secret_creation_time(&mut stored, true);
    store_extras(&state, &client.client_id, stored).await?;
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

/// The mask a client read shows for `client.secret.rotated`. The rotated
/// secret is stored only as an Argon2id hash, so this route does not return
/// the plaintext Keycloak would.
const ROTATED_SECRET_MASK: &str = "**********";

fn stores_rotated_secret(client: &OAuthClient) -> bool {
    client
        .metadata
        .secret_rotated_hash
        .as_deref()
        .is_some_and(|hash| !hash.is_empty())
}

/// `GET /clients/{id}/client-secret/rotated`. No rotated hash is Keycloak's
/// not-found. A stored hash is the mask, including when the secret is expired.
pub(super) async fn get_rotated_secret(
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
    if !stores_rotated_secret(&client) {
        return Err(KcError::not_found("Client does not have a rotated secret"));
    }
    Ok(Json(
        json!({ "type": "secret", "value": ROTATED_SECRET_MASK }),
    ))
}

/// `DELETE /clients/{id}/client-secret/rotated`: drop the hash and both
/// times, so the old secret cannot authenticate again. The same answer when
/// there was nothing to drop.
pub(super) async fn delete_rotated_secret(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let client = with_secret(&state, &admin, &realm, &id).await?;
    if !client.auth_method().uses_secret() {
        return Err(KcError::bad_request(
            "this client does not authenticate with a secret",
        ));
    }
    let mut metadata = client.metadata.clone();
    metadata.secret_rotated_hash = None;
    metadata.secret_rotated_creation_time = None;
    metadata.secret_rotated_expiration_time = None;
    state
        .oauth
        .store
        .update_metadata(&client.client_id, &metadata)
        .await?;
    Ok(StatusCode::NO_CONTENT)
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
