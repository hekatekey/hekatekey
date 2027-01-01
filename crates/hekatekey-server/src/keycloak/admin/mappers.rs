//! `…/clients/{id}/protocol-mappers` and
//! `…/client-scopes/{id}/protocol-mappers`: the mappers that decide what
//! tokens say (`ProtocolMappersResource.java`).
//!
//! A mapper is checked before it is stored
//! ([`ProtocolMapper::parse`]): one that would have
//! no effect, or that writes a claim the server relies on, is a `400`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_representation::{
    client::client_uuid, mapper, scope as scope_repr,
};
use hekatekey_identity::keycloak_storage::{MapperContainer, MapperWrite};
use hekatekey_identity::protocol_mapper::{too_many, ProtocolMapper, OPENID_CONNECT};
use hekatekey_identity::saml::keycloak as saml_rules;
use hekatekey_identity::saml::models::{
    SamlProtocolMapper, SamlServiceProvider, UpdateSamlServiceProvider,
};
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, client_to_change};
use super::{created, saml_clients, scopes, Admin, KcError, KcResult, Realm};
use crate::saml::sign_in::client_id as saml_client_id;
use crate::HekatekeyState;

/// What an audit event says of a client or scope whose mappers changed.
const MAPPERS: &str = "protocolMappers";

fn taken() -> KcError {
    mapper::taken().into()
}

/// Which of the two paths a request came by.
#[derive(Clone, Copy)]
pub(super) enum On {
    Client,
    Scope,
}

/// The scope or client a path names (also reused by `scope_mappings`).
pub(super) struct Target {
    pub realm: Realm,
    pub container: MapperContainer,
    /// Its path under the realm.
    path: String,
    /// The container's protocol (`"openid-connect"` or `"saml"`).
    protocol: String,
}

pub(super) async fn target(
    state: &HekatekeyState,
    admin: &Admin,
    on: On,
    change: bool,
    realm: &str,
    id: &str,
) -> KcResult<Target> {
    let realm = admin.realm(state, realm).await?;
    admin.check_token_settings(change)?;
    let (container, path, protocol) = match on {
        On::Client => {
            let client = if change {
                client_to_change(state, admin, &realm, id).await?
            } else {
                client_by_uuid(state, &realm, id).await?
            };
            let path = format!("clients/{}", client_uuid(&client.client_id));
            (
                MapperContainer::Client(client.client_id),
                path,
                OPENID_CONNECT.to_string(),
            )
        }
        On::Scope => {
            let scope = scopes::find(state, &realm, id).await?;
            let path = format!("client-scopes/{}", scope.scope_id);
            let protocol = scope_repr::protocol_of(&scope).to_string();
            (MapperContainer::Scope(scope.scope_id), path, protocol)
        }
    };
    Ok(Target {
        realm,
        container,
        path,
        protocol,
    })
}

impl Target {
    /// Record that `changed`, a part of the client or scope, was written.
    pub(super) async fn audit(&self, state: &HekatekeyState, admin: &Admin, changed: &str) {
        let (event, metadata) = match &self.container {
            MapperContainer::Client(client_id) => (
                AuditEventType::ClientUpdated,
                json!({ "clientId": client_id, "changed": changed }),
            ),
            MapperContainer::Scope(scope_id) => (
                AuditEventType::ClientScopeUpdated,
                json!({ "scopeId": scope_id, "changed": changed }),
            ),
        };
        admin
            .audit(state, self.realm.org_id, event, None, metadata)
            .await;
    }
}

/// The backing container for `/protocol-mappers` routes, supporting OIDC
/// clients, client scopes, and SAML clients.
enum MapperTarget {
    Oidc(Target),
    Saml {
        realm: Realm,
        sp: Box<SamlServiceProvider>,
        path: String,
    },
}

async fn mapper_target(
    state: &HekatekeyState,
    admin: &Admin,
    on: On,
    change: bool,
    realm_name: &str,
    id: &str,
) -> KcResult<MapperTarget> {
    if matches!(on, On::Client) {
        let realm = admin.realm(state, realm_name).await?;
        if let Some(sp) = saml_clients::find(state, &realm, id).await? {
            admin.check_token_settings(change)?;
            if change {
                admin
                    .check_client(state, &realm, &saml_clients::as_client(&sp))
                    .await?;
            }
            let path = format!("clients/{}", client_uuid(&saml_client_id(sp.id)));
            return Ok(MapperTarget::Saml {
                realm,
                sp: Box::new(sp),
                path,
            });
        }
    }
    Ok(MapperTarget::Oidc(
        target(state, admin, on, change, realm_name, id).await?,
    ))
}

fn saml_update_with_mappers(
    sp: &SamlServiceProvider,
    mappers: Vec<SamlProtocolMapper>,
) -> UpdateSamlServiceProvider {
    let mut settings = sp.settings.clone();
    settings.protocol_mappers = mappers;
    UpdateSamlServiceProvider {
        entity_id: sp.entity_id.clone(),
        acs_url: sp.acs_url.clone(),
        slo_url: sp.slo_url.clone(),
        sp_x509_cert_pem: sp.sp_x509_cert_pem.clone(),
        sign_response: sp.sign_response,
        sign_assertion: sp.sign_assertion,
        name_id_format: sp.name_id_format.clone(),
        enabled: sp.enabled,
        settings,
    }
}

impl MapperTarget {
    fn realm(&self) -> &Realm {
        match self {
            Self::Oidc(t) => &t.realm,
            Self::Saml { realm, .. } => realm,
        }
    }

    fn path(&self) -> &str {
        match self {
            Self::Oidc(t) => &t.path,
            Self::Saml { path, .. } => path,
        }
    }

    async fn audit(&self, state: &HekatekeyState, admin: &Admin, changed: &str) {
        match self {
            Self::Oidc(t) => t.audit(state, admin, changed).await,
            Self::Saml { realm, sp, .. } => {
                admin
                    .audit(
                        state,
                        realm.org_id,
                        AuditEventType::SamlClientUpdated,
                        None,
                        json!({ "clientId": saml_client_id(sp.id), "changed": changed }),
                    )
                    .await;
            }
        }
    }
}

fn written(outcome: MapperWrite) -> KcResult<()> {
    match outcome {
        MapperWrite::Written => Ok(()),
        MapperWrite::NameTaken => Err(taken()),
        MapperWrite::TooMany => Err(KcError::bad_request(too_many())),
        MapperWrite::Missing => Err(model_not_found()),
    }
}

fn model_not_found() -> KcError {
    KcError::not_found("Model not found")
}

fn list(mappers: &[ProtocolMapper]) -> Json<Value> {
    Json(Value::Array(
        mappers.iter().map(mapper::representation).collect(),
    ))
}

async fn models(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
) -> KcResult<Json<Value>> {
    let target = mapper_target(&state, &admin, on, false, &realm, &id).await?;
    match &target {
        MapperTarget::Oidc(t) => {
            let mappers = state
                .keycloak()
                .protocol_mappers(t.realm.org_id, &t.container)
                .await?;
            Ok(list(&mappers))
        }
        MapperTarget::Saml { sp, .. } => Ok(Json(Value::Array(
            sp.settings
                .protocol_mappers
                .iter()
                .map(saml_rules::mapper_representation)
                .collect(),
        ))),
    }
}

async fn by_protocol(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, protocol): (String, String, String),
) -> KcResult<Json<Value>> {
    let target = mapper_target(&state, &admin, on, false, &realm, &id).await?;
    match &target {
        MapperTarget::Oidc(t) => {
            let mut mappers = state
                .keycloak()
                .protocol_mappers(t.realm.org_id, &t.container)
                .await?;
            mappers.retain(|m| m.protocol == protocol);
            Ok(list(&mappers))
        }
        MapperTarget::Saml { sp, .. } => {
            if protocol != saml_rules::PROTOCOL {
                return Ok(Json(Value::Array(Vec::new())));
            }
            Ok(Json(Value::Array(
                sp.settings
                    .protocol_mappers
                    .iter()
                    .map(saml_rules::mapper_representation)
                    .collect(),
            )))
        }
    }
}

async fn create(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
    body: Value,
) -> KcResult<Response> {
    let target = mapper_target(&state, &admin, on, true, &realm, &id).await?;
    let mapper_id = match &target {
        MapperTarget::Oidc(t) => {
            let mapper = if t.protocol == saml_rules::PROTOCOL {
                saml_rules::to_protocol_mapper(
                    saml_rules::parse_mapper(&body, None).map_err(KcError::bad_request)?,
                )
            } else {
                ProtocolMapper::parse(&body).map_err(KcError::bad_request)?
            };
            let added = state
                .keycloak()
                .add_protocol_mappers(t.realm.org_id, &t.container, std::slice::from_ref(&mapper))
                .await?;
            written(added)?;
            mapper.id
        }
        MapperTarget::Saml { realm, sp, .. } => {
            let mapper = saml_rules::parse_mapper(&body, None).map_err(KcError::bad_request)?;
            let mut mappers = sp.settings.protocol_mappers.clone();
            if mappers
                .iter()
                .any(|existing| existing.name == mapper.name || existing.id == mapper.id)
            {
                return Err(taken());
            }
            if mappers.len() >= saml_rules::MAX_SAML_MAPPERS {
                return Err(KcError::bad_request(too_many()));
            }
            let id = mapper.id;
            mappers.push(mapper);
            let updated = saml_update_with_mappers(sp, mappers);
            state
                .saml
                .store
                .update_service_provider(realm.org_id, sp.id, &updated)
                .await?
                .ok_or_else(|| KcError::not_found("Could not find client"))?;
            id
        }
    };
    target.audit(&state, &admin, MAPPERS).await;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/{}/protocol-mappers/models/{mapper_id}",
            target.realm().name,
            target.path()
        ),
    )
    .await)
}

async fn create_all(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
    body: Value,
) -> KcResult<StatusCode> {
    let target = mapper_target(&state, &admin, on, true, &realm, &id).await?;
    match &target {
        MapperTarget::Oidc(t) => {
            let parsed: Vec<ProtocolMapper> = if t.protocol == saml_rules::PROTOCOL {
                saml_rules::parse_mappers(&body)
                    .map_err(KcError::bad_request)?
                    .into_iter()
                    .map(saml_rules::to_protocol_mapper)
                    .collect()
            } else {
                mapper::parse_all(&body)?
            };
            let added = state
                .keycloak()
                .add_protocol_mappers(t.realm.org_id, &t.container, &parsed)
                .await?;
            written(added)?;
        }
        MapperTarget::Saml { realm, sp, .. } => {
            let items = body
                .as_array()
                .ok_or_else(|| KcError::bad_request("expected a list of protocol mappers"))?;
            let mut mappers = sp.settings.protocol_mappers.clone();
            if mappers.len().saturating_add(items.len()) > saml_rules::MAX_SAML_MAPPERS {
                return Err(KcError::bad_request(too_many()));
            }
            for item in items {
                let parsed = saml_rules::parse_mapper(item, None).map_err(KcError::bad_request)?;
                if mappers
                    .iter()
                    .any(|existing| existing.name == parsed.name || existing.id == parsed.id)
                {
                    return Err(taken());
                }
                mappers.push(parsed);
            }
            let updated = saml_update_with_mappers(sp, mappers);
            state
                .saml
                .store
                .update_service_provider(realm.org_id, sp.id, &updated)
                .await?
                .ok_or_else(|| KcError::not_found("Could not find client"))?;
        }
    }
    target.audit(&state, &admin, MAPPERS).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn get(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, mapper_id): (String, String, String),
) -> KcResult<Json<Value>> {
    let target = mapper_target(&state, &admin, on, false, &realm, &id).await?;
    let wanted_id = Uuid::parse_str(&mapper_id).map_err(|_| model_not_found())?;
    match &target {
        MapperTarget::Oidc(t) => {
            let found = state
                .keycloak()
                .protocol_mappers(t.realm.org_id, &t.container)
                .await?
                .into_iter()
                .find(|m| m.id == wanted_id)
                .ok_or_else(model_not_found)?;
            Ok(Json(mapper::representation(&found)))
        }
        MapperTarget::Saml { sp, .. } => {
            let found = sp
                .settings
                .protocol_mappers
                .iter()
                .find(|m| m.id == wanted_id)
                .ok_or_else(model_not_found)?;
            Ok(Json(saml_rules::mapper_representation(found)))
        }
    }
}

async fn update(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, mapper_id): (String, String, String),
    body: Value,
) -> KcResult<StatusCode> {
    let target = mapper_target(&state, &admin, on, true, &realm, &id).await?;
    let wanted_id = Uuid::parse_str(&mapper_id).map_err(|_| model_not_found())?;
    if let Some(given) = body.get("id").and_then(Value::as_str) {
        if Uuid::parse_str(given).ok() != Some(wanted_id) {
            return Err(KcError::bad_request(
                "Protocol mapper id does not match path id",
            ));
        }
    }
    match &target {
        MapperTarget::Oidc(t) => {
            let current = state
                .keycloak()
                .protocol_mappers(t.realm.org_id, &t.container)
                .await?
                .into_iter()
                .find(|m| m.id == wanted_id)
                .ok_or_else(model_not_found)?;
            let wanted = if t.protocol == saml_rules::PROTOCOL {
                saml_rules::to_protocol_mapper(
                    saml_rules::parse_mapper(&body, Some(current.id))
                        .map_err(KcError::bad_request)?,
                )
            } else {
                ProtocolMapper {
                    id: current.id,
                    ..ProtocolMapper::parse(&body).map_err(KcError::bad_request)?
                }
            };
            let updated = state
                .keycloak()
                .update_protocol_mapper(t.realm.org_id, &t.container, &wanted)
                .await?;
            written(updated)?;
        }
        MapperTarget::Saml { realm, sp, .. } => {
            let mut mappers = sp.settings.protocol_mappers.clone();
            let pos = mappers
                .iter()
                .position(|m| m.id == wanted_id)
                .ok_or_else(model_not_found)?;
            let parsed =
                saml_rules::parse_mapper(&body, Some(wanted_id)).map_err(KcError::bad_request)?;
            if mappers
                .iter()
                .enumerate()
                .any(|(idx, existing)| idx != pos && existing.name == parsed.name)
            {
                return Err(taken());
            }
            mappers[pos] = parsed;
            let updated = saml_update_with_mappers(sp, mappers);
            state
                .saml
                .store
                .update_service_provider(realm.org_id, sp.id, &updated)
                .await?
                .ok_or_else(|| KcError::not_found("Could not find client"))?;
        }
    }
    target.audit(&state, &admin, MAPPERS).await;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, mapper_id): (String, String, String),
) -> KcResult<StatusCode> {
    let target = mapper_target(&state, &admin, on, true, &realm, &id).await?;
    let wanted_id = Uuid::parse_str(&mapper_id).map_err(|_| model_not_found())?;
    match &target {
        MapperTarget::Oidc(t) => {
            let exists = state
                .keycloak()
                .protocol_mappers(t.realm.org_id, &t.container)
                .await?
                .iter()
                .any(|m| m.id == wanted_id);
            if !exists {
                return Err(model_not_found());
            }
            state
                .keycloak()
                .delete_protocol_mapper(t.realm.org_id, &t.container, wanted_id)
                .await?;
        }
        MapperTarget::Saml { realm, sp, .. } => {
            let mut mappers = sp.settings.protocol_mappers.clone();
            let before = mappers.len();
            mappers.retain(|m| m.id != wanted_id);
            if mappers.len() == before {
                return Err(model_not_found());
            }
            let updated = saml_update_with_mappers(sp, mappers);
            state
                .saml
                .store
                .update_service_provider(realm.org_id, sp.id, &updated)
                .await?
                .ok_or_else(|| KcError::not_found("Could not find client"))?;
        }
    }
    target.audit(&state, &admin, MAPPERS).await;
    Ok(StatusCode::NO_CONTENT)
}

/// The handlers of one of the two containers.
macro_rules! handlers {
    ($module:ident, $on:expr) => {
        pub(super) mod $module {
            use super::*;

            pub(in crate::keycloak::admin) async fn models(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): Path<(String, String)>,
            ) -> KcResult<Json<Value>> {
                super::models(state, admin, $on, path).await
            }

            pub(in crate::keycloak::admin) async fn by_protocol(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): Path<(String, String, String)>,
            ) -> KcResult<Json<Value>> {
                super::by_protocol(state, admin, $on, path).await
            }

            pub(in crate::keycloak::admin) async fn create(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): Path<(String, String)>,
                Json(body): Json<Value>,
            ) -> KcResult<Response> {
                super::create(state, admin, $on, path, body).await
            }

            pub(in crate::keycloak::admin) async fn create_all(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): Path<(String, String)>,
                Json(body): Json<Value>,
            ) -> KcResult<StatusCode> {
                super::create_all(state, admin, $on, path, body).await
            }

            pub(in crate::keycloak::admin) async fn get(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): Path<(String, String, String)>,
            ) -> KcResult<Json<Value>> {
                super::get(state, admin, $on, path).await
            }

            pub(in crate::keycloak::admin) async fn update(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): Path<(String, String, String)>,
                Json(body): Json<Value>,
            ) -> KcResult<StatusCode> {
                super::update(state, admin, $on, path, body).await
            }

            pub(in crate::keycloak::admin) async fn delete(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): Path<(String, String, String)>,
            ) -> KcResult<StatusCode> {
                super::delete(state, admin, $on, path).await
            }
        }
    };
}

handlers!(of_client, On::Client);
handlers!(of_scope, On::Scope);
