//! `…/clients/{id}/protocol-mappers` and
//! `…/client-scopes/{id}/protocol-mappers`: the mappers that decide what
//! tokens say (`ProtocolMappersResource.java`), and the `protocolMappers`
//! of a client's or scope's representation.
//!
//! A mapper is checked before it is stored
//! ([`ProtocolMapper::parse`]): one that would have
//! no effect, or that writes a claim the server relies on, is a `400`.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::keycloak_storage::{MapperContainer, MapperWrite};
use hekatekey_identity::protocol_mapper::{check_count, ProtocolMapper, OPENID_CONNECT};
use hekatekey_identity::saml::keycloak as saml;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{client_by_uuid, client_to_change, client_uuid};
use super::{created, saml_clients, scopes, Admin, KcError, KcResult, Realm};
use crate::HekatekeyState;

/// The ProtocolMapperRepresentation of `mapper`.
pub(super) fn representation(mapper: &ProtocolMapper) -> Value {
    json!(mapper.effective())
}

fn taken() -> KcError {
    KcError::conflict("Protocol mapper exists with same name")
}

/// The mappers of a list of representations, no two of one name.
fn parse_all(protocol: &str, body: &Value) -> KcResult<Vec<ProtocolMapper>> {
    let items = body
        .as_array()
        .ok_or_else(|| KcError::bad_request("the protocol mappers must be a list"))?;
    check_count(items.len()).map_err(KcError::bad_request)?;
    let mut mappers: Vec<ProtocolMapper> = Vec::new();
    for item in items {
        let mapper = ProtocolMapper::parse(protocol, item).map_err(KcError::bad_request)?;
        if mappers
            .iter()
            .any(|m| m.name == mapper.name && m.protocol == mapper.protocol)
        {
            return Err(taken());
        }
        mappers.push(mapper);
    }
    Ok(mappers)
}

/// The `protocolMappers` a client's or scope's representation gives.
pub(super) fn given(
    protocol: &str,
    body: &Map<String, Value>,
) -> KcResult<Option<Vec<ProtocolMapper>>> {
    match body.get("protocolMappers") {
        None | Some(Value::Null) => Ok(None),
        Some(mappers) => parse_all(protocol, mappers).map(Some),
    }
}

/// Put `mappers` in a representation, which leaves them out when there are
/// none (`ModelToRepresentation`).
pub(super) fn show(representation: &mut Value, mappers: &[ProtocolMapper]) {
    if let Some(object) = representation.as_object_mut() {
        object.remove("protocolMappers");
        if !mappers.is_empty() {
            let all = mappers.iter().map(self::representation).collect();
            object.insert("protocolMappers".into(), Value::Array(all));
        }
    }
}

/// Which of the two paths a request came by.
#[derive(Clone, Copy)]
enum On {
    Client,
    Scope,
}

/// The scope or client a path names.
struct Target {
    realm: Realm,
    container: MapperContainer,
    protocol: &'static str,
    /// Its path under the realm.
    path: String,
}

async fn target(
    state: &HekatekeyState,
    admin: &Admin,
    on: On,
    change: bool,
    realm: &str,
    id: &str,
) -> KcResult<Target> {
    let realm = admin.realm(state, realm).await?;
    admin.check_token_settings(change)?;
    let mut protocol = OPENID_CONNECT;
    let (container, path) = match on {
        On::Client => {
            let client = if let Some(sp) = saml_clients::find(state, &realm, id).await? {
                protocol = saml::PROTOCOL;
                let client = saml_clients::as_client(&sp);
                if change {
                    admin.check_client(state, &realm, &client).await?;
                }
                client
            } else if change {
                client_to_change(state, admin, &realm, id).await?
            } else {
                client_by_uuid(state, &realm, id).await?
            };
            let path = format!("clients/{}", client_uuid(&client.client_id));
            (MapperContainer::Client(client.client_id), path)
        }
        On::Scope => {
            let scope = scopes::find(state, &realm, id).await?;
            let path = format!("client-scopes/{}", scope.scope_id);
            (MapperContainer::Scope(scope.scope_id), path)
        }
    };
    Ok(Target {
        realm,
        container,
        protocol,
        path,
    })
}

impl Target {
    async fn mappers(&self, state: &HekatekeyState) -> KcResult<Vec<ProtocolMapper>> {
        Ok(state
            .keycloak()
            .protocol_mappers(self.realm.org_id, &self.container)
            .await?)
    }

    async fn mapper(&self, state: &HekatekeyState, id: &str) -> KcResult<ProtocolMapper> {
        let id = Uuid::parse_str(id).map_err(|_| model_not_found())?;
        self.mappers(state)
            .await?
            .into_iter()
            .find(|m| m.id == id)
            .ok_or_else(model_not_found)
    }

    async fn add(&self, state: &HekatekeyState, mappers: &[ProtocolMapper]) -> KcResult<()> {
        let present = self.mappers(state).await?.len();
        check_count(present + mappers.len()).map_err(KcError::bad_request)?;
        let added = state
            .keycloak()
            .add_protocol_mappers(self.realm.org_id, &self.container, mappers)
            .await?;
        added.then_some(()).ok_or_else(taken)
    }
}

fn model_not_found() -> KcError {
    KcError::not_found("Model not found")
}

fn list(mappers: &[ProtocolMapper]) -> Json<Value> {
    Json(Value::Array(mappers.iter().map(representation).collect()))
}

async fn models(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
) -> KcResult<Json<Value>> {
    let target = target(&state, &admin, on, false, &realm, &id).await?;
    Ok(list(&target.mappers(&state).await?))
}

async fn by_protocol(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, protocol): (String, String, String),
) -> KcResult<Json<Value>> {
    let target = target(&state, &admin, on, false, &realm, &id).await?;
    let mut mappers = target.mappers(&state).await?;
    mappers.retain(|m| m.protocol == protocol);
    Ok(list(&mappers))
}

async fn create(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
    body: Value,
) -> KcResult<Response> {
    let target = target(&state, &admin, on, true, &realm, &id).await?;
    let mapper = ProtocolMapper::parse(target.protocol, &body).map_err(KcError::bad_request)?;
    target.add(&state, std::slice::from_ref(&mapper)).await?;
    Ok(created(
        &state,
        &format!(
            "/admin/realms/{}/{}/protocol-mappers/models/{}",
            target.realm.name, target.path, mapper.id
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
    let target = target(&state, &admin, on, true, &realm, &id).await?;
    target
        .add(&state, &parse_all(target.protocol, &body)?)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn get(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, mapper): (String, String, String),
) -> KcResult<Json<Value>> {
    let target = target(&state, &admin, on, false, &realm, &id).await?;
    Ok(Json(representation(&target.mapper(&state, &mapper).await?)))
}

async fn update(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, mapper): (String, String, String),
    body: Value,
) -> KcResult<StatusCode> {
    let target = target(&state, &admin, on, true, &realm, &id).await?;
    let current = target.mapper(&state, &mapper).await?;
    if let Some(given) = body.get("id").and_then(Value::as_str) {
        if Uuid::parse_str(given).ok() != Some(current.id) {
            return Err(KcError::bad_request(
                "Protocol mapper id does not match path id",
            ));
        }
    }
    let wanted = ProtocolMapper {
        id: current.id,
        ..ProtocolMapper::parse(target.protocol, &body).map_err(KcError::bad_request)?
    };
    match state
        .keycloak()
        .update_protocol_mapper(target.realm.org_id, &target.container, &wanted)
        .await?
    {
        MapperWrite::Written => Ok(StatusCode::NO_CONTENT),
        MapperWrite::NameTaken => Err(taken()),
        MapperWrite::Missing => Err(model_not_found()),
    }
}

async fn delete(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id, mapper): (String, String, String),
) -> KcResult<StatusCode> {
    let target = target(&state, &admin, on, true, &realm, &id).await?;
    let mapper = target.mapper(&state, &mapper).await?;
    state
        .keycloak()
        .delete_protocol_mapper(target.realm.org_id, &target.container, mapper.id)
        .await?;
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
