//! `/admin/realms/{realm}/client-scopes`, the realm's
//! `default-default-client-scopes` and `default-optional-client-scopes`,
//! and each client's `default-client-scopes` and `optional-client-scopes`
//! (Keycloak `RealmAdminResource.java:230-369`, `ClientScopesResource.java`,
//! `ClientScopeResource.java`, `ClientResource.java:418-530`).
//!
//! A realm starts with Keycloak's built-in OpenID Connect scopes and the
//! same defaults (`OIDCLoginProtocolFactory.createDefaultClientScopesImpl`);
//! a client starts with the realm's default and optional scopes. The
//! representations are kept as written; the scopes' protocol mappers are
//! not modelled here.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_storage::{BuiltinScope, ClientScopeRow};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, org_clients};
use super::{created, object, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

const OPENID_CONNECT: &str = "openid-connect";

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
fn builtins() -> Vec<BuiltinScope> {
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

/// The realm's client scopes (seeding the built-in ones the first time).
pub(super) async fn all(state: &HekatekeyState, realm: &Realm) -> KcResult<Vec<ClientScopeRow>> {
    state
        .keycloak()
        .seed_client_scopes(realm.org_id, &builtins())
        .await?;
    Ok(state.keycloak().client_scopes(realm.org_id).await?)
}

async fn find(state: &HekatekeyState, realm: &Realm, raw: &str) -> KcResult<ClientScopeRow> {
    let not_found = || KcError::not_found("Could not find client scope");
    let id = Uuid::parse_str(raw).map_err(|_| not_found())?;
    all(state, realm)
        .await?
        .into_iter()
        .find(|s| s.scope_id == id)
        .ok_or_else(not_found)
}

/// A full ClientScopeRepresentation.
fn representation(scope: &ClientScopeRow) -> Value {
    let mut value = match &scope.representation {
        Value::Object(map) => map.clone(),
        _ => Map::new(),
    };
    value.insert("id".into(), json!(scope.scope_id));
    value.insert("name".into(), json!(scope.name));
    Value::Object(value)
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

/// `ClientScopeResource.scopeNamePattern`: printable ASCII except space,
/// `"` and `\`.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// The stored part of a representation, and its name.
fn parse(body: Value) -> KcResult<(String, Value)> {
    let mut body = object(body)?;
    let name = match body.remove("name") {
        Some(Value::String(name)) => name,
        _ => return Err(KcError::bad_request("name is required")),
    };
    if !valid_name(&name) {
        return Err(KcError::bad_request(format!(
            "Unexpected name \"{name}\" for ClientScope"
        )));
    }
    body.remove("id");
    Ok((name, Value::Object(body)))
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(Value::Array(
        all(&state, &realm)
            .await?
            .iter()
            .map(representation)
            .collect(),
    )))
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let (name, representation) = parse(body)?;
    all(&state, &realm).await?;
    let scope = ClientScopeRow {
        scope_id: Uuid::now_v7(),
        name,
        representation,
    };
    if !state
        .keycloak()
        .create_client_scope(realm.org_id, &scope)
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
    Ok(Json(representation(&find(&state, &realm, &id).await?)))
}

pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let current = find(&state, &realm, &id).await?;
    let (name, representation) = parse(body)?;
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
