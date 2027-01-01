//! `/admin/realms/{realm}/client-scopes`, the realm's
//! `default-default-client-scopes` and `default-optional-client-scopes`,
//! and each client's `default-client-scopes`, `optional-client-scopes`
//! and `available-client-scopes`
//! (Keycloak `RealmAdminResource.java:230-369`, `ClientScopesResource.java`,
//! `ClientScopeResource.java`, `ClientResource.java:418-530`).
//!
//! A realm starts with Keycloak's built-in OpenID Connect scopes and the
//! same defaults (`OIDCLoginProtocolFactory.createDefaultClientScopesImpl`);
//! a client starts with the realm's default and optional scopes. A scope
//! acts on tokens through its protocol mappers ([`super::mappers`]) and its
//! name ([`crate::keycloak::claims`]).

use std::collections::HashMap;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::client_scope;
use hekatekey_identity::keycloak_representation::scope::{
    parse, protocol_of, representation, summary,
};
use hekatekey_identity::keycloak_storage::{ClientScopeRow, KeycloakStore, MapperContainer};
use hekatekey_identity::parameterized_scope;
use hekatekey_identity::protocol_mapper::{ProtocolMapper, OPENID_CONNECT};
use hekatekey_identity::saml::keycloak as saml_rules;
use hekatekey_identity::saml::models::{AssertionAttributes, UpdateSamlServiceProvider};
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, client_to_change, org_clients};
use super::roles::closure;
use super::scope_mappings::directly_mapped;
use super::{created, object, saml_clients, Admin, KcError, KcResult, Realm};
use crate::saml::sign_in::client_id as saml_client_id;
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

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let scopes = all(&state, &realm).await?;
    let mappers = state.keycloak().all_protocol_mappers(realm.org_id).await?;
    Ok(Json(Value::Array(
        scopes.iter().map(|s| shown(s, &mappers)).collect(),
    )))
}

/// `scope` with its own of the realm's `mappers`.
fn shown(scope: &ClientScopeRow, mappers: &HashMap<MapperContainer, Vec<ProtocolMapper>>) -> Value {
    let own = mappers.get(&MapperContainer::Scope(scope.scope_id));
    representation(scope, own.map(Vec::as_slice).unwrap_or_default())
}

pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let (name, representation, mappers) = parse(object(body)?)?;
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
    let (name, representation, mappers) = parse(object(body)?)?;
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
    if protocol_of(&scope) != protocol_of(&current) {
        return Err(KcError::bad_request(
            "a client scope's protocol cannot be changed",
        ));
    }
    if scope != current {
        check_change(&state, &admin, &realm, &current).await?;
    }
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

/// Refuse to change or delete `scope` when what tokens say hangs on it: a
/// client or the realm's defaults have it, or it has mappers or roles. Those
/// take what adding them takes ([`Admin::check_token_settings`],
/// [`Admin::check_grants`]).
async fn check_change(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    scope: &ClientScopeRow,
) -> KcResult<()> {
    let store = state.keycloak();
    let (org_id, id) = (realm.org_id, scope.scope_id);
    let container = MapperContainer::Scope(id);
    let roles = directly_mapped(state, org_id, &container).await?;
    let ids: Vec<Uuid> = roles.into_iter().collect();
    admin.check_grants(realm, &closure(state, org_id, &ids).await?)?;
    let matters = !ids.is_empty()
        || store.client_scope_in_use(id).await?
        || !store.protocol_mappers(org_id, &container).await?.is_empty()
        || store
            .realm_default_scopes(org_id)
            .await?
            .iter()
            .any(|(default, _)| *default == id);
    admin.check_token_settings(matters)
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
    if protocol_of(&scope) == saml_rules::PROTOCOL {
        let saml_sps = saml_clients::all(&state, &realm).await?;
        let in_use_by_saml = saml_sps.iter().any(|sp| {
            sp.settings.default_client_scopes.contains(&scope.name)
                || sp.settings.optional_client_scopes.contains(&scope.name)
                || (scope.name == saml_rules::ROLE_LIST_SCOPE
                    && sp.settings.attributes == AssertionAttributes::Roles)
        });
        if in_use_by_saml {
            return Err(KcError::bad_request(
                "Cannot remove client scope, it is currently in use",
            ));
        }
    }
    check_change(&state, &admin, &realm, &scope).await?;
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

/// Put the realm's client scopes in `out`, its representation.
pub(super) async fn export(state: &HekatekeyState, realm: &Realm, out: &mut Value) -> KcResult<()> {
    let scopes = all(state, realm).await?;
    let defaults = state.keycloak().realm_default_scopes(realm.org_id).await?;
    let names = |optional: bool| -> Value {
        let scopes = scopes.iter();
        let kept = scopes.filter(|scope| defaults.contains(&(scope.scope_id, optional)));
        kept.map(|scope| json!(scope.name)).collect()
    };
    out["defaultDefaultClientScopes"] = names(false);
    out["defaultOptionalClientScopes"] = names(true);
    let mappers = state.keycloak().all_protocol_mappers(realm.org_id).await?;
    out["clientScopes"] = scopes.iter().map(|s| shown(s, &mappers)).collect();
    Ok(())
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
    if !optional && parameterized_scope::stored(&scope) {
        return Err(KcError::bad_request(
            "Can't assign a Parameterized Scope to a Client as a Default Scope",
        ));
    }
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
    let scopes = all(state, &realm).await?;
    if let Some(sp) = saml_clients::find(state, &realm, client).await? {
        let names = if optional {
            &sp.settings.optional_client_scopes
        } else {
            &sp.settings.default_client_scopes
        };
        let has_role_list = !optional && sp.settings.attributes == AssertionAttributes::Roles;
        return Ok(Value::Array(
            scopes
                .iter()
                .filter(|s| {
                    protocol_of(s) == saml_rules::PROTOCOL
                        && (names.contains(&s.name)
                            || (has_role_list && s.name == saml_rules::ROLE_LIST_SCOPE))
                })
                .map(|s| summary(s, true))
                .collect(),
        ));
    }
    let client = client_by_uuid(state, &realm, client).await?;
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
    if let Some(sp) = saml_clients::find(state, &realm, &client).await? {
        admin
            .check_client(state, &realm, &saml_clients::as_client(&sp))
            .await?;
        let scope = find_or_404(state, &realm, &scope).await?;
        if protocol_of(&scope) != saml_rules::PROTOCOL {
            return Err(KcError::bad_request(
                "only saml client scopes can be assigned to a SAML client",
            ));
        }
        let mut settings = sp.settings.clone();
        if !optional && scope.name == saml_rules::ROLE_LIST_SCOPE {
            settings.attributes = if add {
                AssertionAttributes::Roles
            } else {
                AssertionAttributes::None
            };
        } else {
            let target_list = if optional {
                &mut settings.optional_client_scopes
            } else {
                &mut settings.default_client_scopes
            };
            if add {
                if !target_list.contains(&scope.name) {
                    target_list.push(scope.name.clone());
                }
                let other_list = if optional {
                    &mut settings.default_client_scopes
                } else {
                    &mut settings.optional_client_scopes
                };
                other_list.retain(|n| n != &scope.name);
            } else {
                target_list.retain(|n| n != &scope.name);
            }
        }
        let update = UpdateSamlServiceProvider {
            entity_id: sp.entity_id.clone(),
            acs_url: sp.acs_url.clone(),
            slo_url: sp.slo_url.clone(),
            sp_x509_cert_pem: sp.sp_x509_cert_pem.clone(),
            sign_response: sp.sign_response,
            sign_assertion: sp.sign_assertion,
            name_id_format: sp.name_id_format.clone(),
            enabled: sp.enabled,
            settings,
        };
        state
            .saml
            .store
            .update_service_provider(realm.org_id, sp.id, &update)
            .await?
            .ok_or_else(|| KcError::not_found("Could not find client"))?;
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
                    "clientId": saml_client_id(sp.id),
                }),
            )
            .await;
        return Ok(StatusCode::NO_CONTENT);
    }
    let client = client_to_change(state, admin, &realm, &client).await?;
    let scope = find_or_404(state, &realm, &scope).await?;
    if add && protocol_of(&scope) != OPENID_CONNECT {
        return Err(KcError::bad_request(
            "only openid-connect client scopes can be assigned to an OpenID Connect client",
        ));
    }
    if add && !optional && parameterized_scope::stored(&scope) {
        return Err(KcError::bad_request(
            "Can't assign a Parameterized Scope to a Client as a Default Scope",
        ));
    }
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

/// Every client scope of the realm, assigned or not
/// (`ClientResource.getAvailableClientScopes`).
pub(super) async fn client_available(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, client)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    client_by_uuid(&state, &realm, &client).await?;
    let scopes = all(&state, &realm).await?;
    Ok(Json(Value::Array(
        scopes.iter().map(|scope| summary(scope, true)).collect(),
    )))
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
