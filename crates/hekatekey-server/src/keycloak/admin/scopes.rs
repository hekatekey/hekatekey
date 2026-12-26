//! `/admin/realms/{realm}/client-scopes`, the realm's
//! `default-default-client-scopes` and `default-optional-client-scopes`,
//! and each client's `default-client-scopes` and `optional-client-scopes`
//! (Keycloak `RealmAdminResource.java:230-369`, `ClientScopesResource.java`,
//! `ClientScopeResource.java`, `ClientResource.java:418-530`).
//!
//! A realm starts with Keycloak's built-in OpenID Connect scopes and the
//! same defaults (`OIDCLoginProtocolFactory.createDefaultClientScopesImpl`);
//! a client starts with the realm's default and optional scopes. A scope
//! acts on tokens through its protocol mappers ([`super::mappers`]) and its
//! name ([`crate::keycloak::claims`]).

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::client_scope;
use hekatekey_identity::keycloak_storage::{ClientScopeRow, KeycloakStore, MapperContainer};
use hekatekey_identity::protocol_mapper::{ProtocolMapper, OPENID_CONNECT};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, org_clients};
use super::{created, mappers, object, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

/// Give the realm its built-in scopes and mappers, the first time.
pub(crate) async fn seed(
    store: &dyn KeycloakStore,
    org_id: Uuid,
) -> Result<(), hekatekey_core::Error> {
    store
        .seed_client_scopes(org_id, &client_scope::builtins())
        .await
}

/// The realm's client scopes (seeding the built-in ones the first time).
pub(super) async fn all(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<ClientScopeRow>> {
    seed(state.keycloak(), realm.org_id).await?;
    Ok(state.keycloak().client_scopes(realm.org_id).await?)
}

pub(super) async fn find(
    state: &HekatekeyState,
    realm: &Realm,
    raw: &str,
) -> KcResult<ClientScopeRow> {
    let not_found = || KcError::not_found("Could not find client scope");
    let id = Uuid::parse_str(raw).map_err(|_| not_found())?;
    all(state, realm)
        .await?
        .into_iter()
        .find(|s| s.scope_id == id)
        .ok_or_else(not_found)
}

/// A full ClientScopeRepresentation.
fn representation(scope: &ClientScopeRow, protocol_mappers: &[ProtocolMapper]) -> Value {
    let mut value = match &scope.representation {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    value.insert("id".into(), json!(scope.scope_id));
    value.insert("name".into(), json!(scope.name));
    let mut value = Value::Object(value);
    mappers::show(&mut value, protocol_mappers);
    value
}

/// The summary Keycloak lists among a realm's or client's scopes.
fn summary(scope: &ClientScopeRow, with_description: bool) -> Value {
    let mut value = json!({ "id": scope.scope_id, "name": scope.name });
    if let Some(protocol) = scope.representation.get("protocol") {
        value["protocol"] = protocol.clone();
    }
    if with_description {
        if let Some(description) = scope.representation.get("description") {
            value["description"] = description.clone();
        }
        let parameterized = scope
            .representation
            .pointer("/attributes/is.parameterized.scope")
            .and_then(Value::as_str)
            == Some("true");
        value["attributes"] = json!({ "is.parameterized.scope": parameterized.to_string() });
    }
    value
}

/// The stored part of a representation, its name and the mappers it gives.
fn parse(body: Value) -> KcResult<(String, Value, Option<Vec<ProtocolMapper>>)> {
    let mut body = object(body)?;
    let given = mappers::given(OPENID_CONNECT, &body)?;
    body.remove("protocolMappers");
    let (name, representation) = client_scope::parse(body).map_err(KcError::bad_request)?;
    Ok((name, representation, given))
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let scopes = all(&state, &realm).await?;
    let mappers = state.keycloak().all_protocol_mappers(realm.org_id).await?;
    let of = |scope: &ClientScopeRow| {
        mappers
            .get(&MapperContainer::Scope(scope.scope_id))
            .map(Vec::as_slice)
            .unwrap_or_default()
    };
    Ok(Json(Value::Array(
        scopes.iter().map(|s| representation(s, of(s))).collect(),
    )))
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let (name, representation, mappers) = parse(body)?;
    let mappers = mappers.unwrap_or_default();
    admin.check_mappers(&[], &mappers)?;
    all(&state, &realm).await?;
    let scope = ClientScopeRow {
        scope_id: Uuid::now_v7(),
        name,
        representation,
    };
    if !state
        .keycloak()
        .create_client_scope(realm.org_id, &scope, &mappers)
        .await?
    {
        return Err(KcError::conflict(format!(
            "Client Scope {} already exists",
            scope.name
        )));
    }
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::ClientScopeCreated,
            None,
            json!({ "scopeId": scope.scope_id, "name": scope.name }),
        )
        .await;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/client-scopes/{}",
            realm.name, scope.scope_id
        ),
    )
    .await)
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let scope = find(&state, &realm, &id).await?;
    let mappers = state
        .keycloak()
        .protocol_mappers(realm.org_id, &MapperContainer::Scope(scope.scope_id))
        .await?;
    Ok(Json(representation(&scope, &mappers)))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = find(&state, &realm, &id).await?;
    let (name, representation, mappers) = parse(body)?;
    if let Some(wanted) = &mappers {
        let present = state
            .keycloak()
            .protocol_mappers(realm.org_id, &MapperContainer::Scope(current.scope_id))
            .await?;
        admin.check_mappers(&present, wanted)?;
    }
    let scope = ClientScopeRow {
        scope_id: current.scope_id,
        name,
        representation,
    };
    if !state
        .keycloak()
        .update_client_scope(realm.org_id, &scope)
        .await?
    {
        return Err(KcError::conflict(format!(
            "Client Scope {} already exists",
            scope.name
        )));
    }
    // Keycloak ignores the list here; taking it is what the caller meant.
    if let Some(mappers) = mappers {
        state
            .keycloak()
            .replace_protocol_mappers(
                realm.org_id,
                &MapperContainer::Scope(scope.scope_id),
                &mappers,
            )
            .await?;
    }
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::ClientScopeUpdated,
            None,
            json!({ "scopeId": scope.scope_id, "name": scope.name }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Delete a client scope: refused while a client has it (Keycloak's
/// `ModelException` from `RealmModel.removeClientScope`) and for the realm's
/// last one (`ClientScopeResource.java:195-211`).
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let scope = find(&state, &realm, &id).await?;
    if all(&state, &realm).await?.len() <= 1 {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "You are not allowed to delete all the client scopes.",
        ));
    }
    if state.keycloak().client_scope_in_use(scope.scope_id).await? {
        return Err(KcError::bad_request(
            "Cannot remove client scope, it is currently in use",
        ));
    }
    state
        .keycloak()
        .delete_client_scope(realm.org_id, scope.scope_id)
        .await?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::ClientScopeDeleted,
            None,
            json!({ "scopeId": scope.scope_id, "name": scope.name }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

// ── the realm's default and optional scopes ──────────────────────────────

async fn realm_defaults(state: &HekatekeyState, realm: &Realm, optional: bool) -> KcResult<Value> {
    let scopes = all(state, realm).await?;
    let defaults = state.keycloak().realm_default_scopes(realm.org_id).await?;
    Ok(Value::Array(
        scopes
            .iter()
            .filter(|s| defaults.contains(&(s.scope_id, optional)))
            .map(|s| summary(s, false))
            .collect(),
    ))
}

async fn set_realm_default(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    optional: bool,
) -> KcResult<StatusCode> {
    let realm = admin.realm(state, realm).await?;
    admin.check_token_settings(true)?;
    let scope = find_or_404(state, &realm, id).await?;
    settle_clients(state, &realm).await?;
    state
        .keycloak()
        .set_realm_default_scope(realm.org_id, scope.scope_id, optional)
        .await?;
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::ClientScopeAssigned,
            None,
            json!({ "scopeId": scope.scope_id, "optional": optional }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_realm_default(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    id: &str,
    optional: bool,
) -> KcResult<StatusCode> {
    let realm = admin.realm(state, realm).await?;
    admin.check_token_settings(true)?;
    let scope = find_or_404(state, &realm, id).await?;
    settle_clients(state, &realm).await?;
    state
        .keycloak()
        .remove_realm_default_scope(realm.org_id, scope.scope_id, optional)
        .await?;
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::ClientScopeUnassigned,
            None,
            json!({ "scopeId": scope.scope_id, "optional": optional }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Give every client of the realm its scopes before the realm's defaults
/// change: a client has the defaults of the time it was created, and a
/// client's scopes are only written the first time they are read.
async fn settle_clients(state: &HekatekeyState, realm: &Realm) -> KcResult<()> {
    for client in org_clients(state, realm).await? {
        state
            .keycloak()
            .client_scope_links(realm.org_id, &client.client_id)
            .await?;
    }
    Ok(())
}

/// The scope, or Keycloak's `Client scope not found` 404.
async fn find_or_404(state: &HekatekeyState, realm: &Realm, id: &str) -> KcResult<ClientScopeRow> {
    find(state, realm, id)
        .await
        .map_err(|_| KcError::not_found("Client scope not found"))
}

pub(super) async fn default_defaults(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(realm_defaults(&state, &realm, false).await?))
}

pub(super) async fn default_optionals(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(realm_defaults(&state, &realm, true).await?))
}

pub(super) async fn add_default_default(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    set_realm_default(&state, &admin, &realm, &id, false).await
}

pub(super) async fn remove_default_default(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    remove_realm_default(&state, &admin, &realm, &id, false).await
}

pub(super) async fn add_default_optional(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    set_realm_default(&state, &admin, &realm, &id, true).await
}

pub(super) async fn remove_default_optional(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    remove_realm_default(&state, &admin, &realm, &id, true).await
}

// ── a client's default and optional scopes ───────────────────────────────

async fn client_scopes(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    client: &str,
    optional: bool,
) -> KcResult<Value> {
    let realm = admin.realm(state, realm).await?;
    let client = client_by_uuid(state, &realm, client).await?;
    let scopes = all(state, &realm).await?;
    let links = state
        .keycloak()
        .client_scope_links(realm.org_id, &client.client_id)
        .await?;
    Ok(Value::Array(
        scopes
            .iter()
            .filter(|s| links.contains(&(s.scope_id, optional)))
            .map(|s| summary(s, true))
            .collect(),
    ))
}

async fn link(
    state: &HekatekeyState,
    admin: &Admin,
    (realm, client, scope): (String, String, String),
    add: bool,
    optional: bool,
) -> KcResult<StatusCode> {
    let realm = admin.realm(state, &realm).await?;
    admin.check_token_settings(true)?;
    let client = client_by_uuid(state, &realm, &client).await?;
    let scope = find_or_404(state, &realm, &scope).await?;
    // The client's current scopes (the realm's, the first time).
    state
        .keycloak()
        .client_scope_links(realm.org_id, &client.client_id)
        .await?;
    if add {
        state
            .keycloak()
            .set_client_scope_link(&client.client_id, scope.scope_id, optional)
            .await?;
    } else {
        state
            .keycloak()
            .remove_client_scope_link(&client.client_id, scope.scope_id, optional)
            .await?;
    }
    admin
        .audit(
            state,
            realm.org_id,
            if add {
                AuditEventType::ClientScopeAssigned
            } else {
                AuditEventType::ClientScopeUnassigned
            },
            None,
            json!({
                "scopeId": scope.scope_id,
                "optional": optional,
                "clientId": client.client_id,
            }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}

pub(super) async fn client_defaults(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, client)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    Ok(Json(
        client_scopes(&state, &admin, &realm, &client, false).await?,
    ))
}

pub(super) async fn client_optionals(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, client)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    Ok(Json(
        client_scopes(&state, &admin, &realm, &client, true).await?,
    ))
}

pub(super) async fn add_client_default(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    link(&state, &admin, path, true, false).await
}

pub(super) async fn remove_client_default(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    link(&state, &admin, path, false, false).await
}

pub(super) async fn add_client_optional(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    link(&state, &admin, path, true, true).await
}

pub(super) async fn remove_client_optional(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(path): Path<(String, String, String)>,
) -> KcResult<StatusCode> {
    link(&state, &admin, path, false, true).await
}
