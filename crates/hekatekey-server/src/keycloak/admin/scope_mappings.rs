//! `…/clients/{id}/scope-mappings` and `…/client-scopes/{id}/scope-mappings`:
//! the roles a client without the full scope may have in its tokens, and
//! the roles a client scope is for (`ScopeMappedResource.java`,
//! `ScopeMappedClientResource.java`).

use std::collections::HashSet;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use hekatekey_identity::keycloak_admin_roles::AdminRole::ManageClients;
use hekatekey_identity::keycloak_storage::{MapperContainer, ScopeMappings};
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::any_client_by_uuid;
use super::mappers::{target, On, Target};
use super::roles::{
    brief, by_id, by_name, client_mappings, closure, container_roles, render, split, AnyRole,
    Container,
};
use super::{Admin, KcError, KcResult};
use crate::HekatekeyState;

/// The mappings of a client or client scope, and the container of roles a
/// path asks about.
struct Mapped {
    target: Target,
    container: Container,
    /// The ids of the roles mapped directly.
    direct: HashSet<Uuid>,
}

async fn mapped(
    state: &HekatekeyState,
    admin: &Admin,
    on: On,
    change: bool,
    (realm, id): (&str, &str),
    client: Option<&str>,
) -> KcResult<Mapped> {
    let target = target(state, admin, on, change, realm, id).await?;
    let container = match client {
        None => Container::Realm,
        Some(raw) => Container::Client(Box::new(
            any_client_by_uuid(state, &target.realm, raw).await?,
        )),
    };
    let direct = directly_mapped(state, target.realm.org_id, &target.container).await?;
    Ok(Mapped {
        target,
        container,
        direct,
    })
}

impl Mapped {
    async fn roles(&self, state: &HekatekeyState) -> KcResult<Vec<AnyRole>> {
        container_roles(state, &self.target.realm, &self.container).await
    }

    fn has(&self, role: &AnyRole) -> bool {
        self.direct.contains(&role.id(self.target.realm.org_id))
    }

    async fn show(
        &self,
        state: &HekatekeyState,
        roles: &[AnyRole],
        briefly: bool,
    ) -> KcResult<Json<Value>> {
        let shown = render(state, &self.target.realm, roles).await?;
        Ok(Json(Value::Array(match briefly {
            true => shown.into_iter().map(brief).collect(),
            false => shown,
        })))
    }

    /// Every role in the scope (`ScopeContainerModel.hasScope`): those
    /// mapped and what they contain; `None` is all.
    async fn in_scope(&self, state: &HekatekeyState) -> KcResult<Option<HashSet<Uuid>>> {
        let org_id = self.target.realm.org_id;
        match &self.target.container {
            MapperContainer::Client(client_id) => client_scope(state, org_id, client_id).await,
            MapperContainer::Scope(_) => {
                let ids: Vec<Uuid> = self.direct.iter().copied().collect();
                closure(state, org_id, &ids).await.map(Some)
            }
        }
    }
}

/// The ids of the roles mapped directly to `container`'s scope.
pub(super) async fn directly_mapped(
    state: &HekatekeyState,
    org_id: Uuid,
    container: &MapperContainer,
) -> KcResult<HashSet<Uuid>> {
    let found = state.keycloak().scope_mappings(org_id, container).await?;
    let membership = found.membership.into_iter();
    Ok(membership
        .map(|role| AnyRole::BuiltIn(role).id(org_id))
        .chain(found.roles)
        .collect())
}

/// The roles in the scope of client `client_id` (`ClientModel.hasScope`):
/// its own and those mapped to it, with what they contain; `None`, all of
/// them, when it has the full scope.
pub(super) async fn client_scope(
    state: &HekatekeyState,
    org_id: Uuid,
    client_id: &str,
) -> KcResult<Option<HashSet<Uuid>>> {
    let tokens = state
        .keycloak()
        .token_configuration(org_id, client_id)
        .await?;
    if !tokens.restricted {
        return Ok(None);
    }
    let container = MapperContainer::Client(client_id.to_string());
    let mapped = directly_mapped(state, org_id, &container).await?;
    let own = state.keycloak().roles(org_id, Some(client_id)).await?;
    let own = own.into_iter().map(|role| role.role_id);
    let ids: Vec<Uuid> = mapped.into_iter().chain(own).collect();
    closure(state, org_id, &ids).await.map(Some)
}

async fn all(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
) -> KcResult<Json<Value>> {
    let mapped = mapped(&state, &admin, on, false, (&realm, &id), None).await?;
    let realm = &mapped.target.realm;
    let mut answer = json!({});
    let mut of_realm = mapped.roles(&state).await?;
    of_realm.retain(|role| mapped.has(role));
    if !of_realm.is_empty() {
        let shown = render(&state, realm, &of_realm).await?;
        answer["realmMappings"] = shown.into_iter().map(brief).collect();
    }
    let mut stored = state.keycloak().all_roles(realm.org_id).await?;
    stored.retain(|role| role.client_id.is_some() && mapped.direct.contains(&role.role_id));
    let mut of_clients = client_mappings(&state, realm, &stored).await?;
    for client in of_clients.values_mut() {
        if let Some(Value::Array(roles)) = client.get_mut("mappings") {
            *roles = std::mem::take(roles).into_iter().map(brief).collect();
        }
    }
    if !of_clients.is_empty() {
        answer["clientMappings"] = json!(of_clients);
    }
    Ok(Json(answer))
}

async fn direct(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
    client: Option<String>,
) -> KcResult<Json<Value>> {
    let mapped = mapped(&state, &admin, on, false, (&realm, &id), client.as_deref()).await?;
    let mut roles = mapped.roles(&state).await?;
    roles.retain(|role| mapped.has(role));
    mapped.show(&state, &roles, true).await
}

/// The roles the caller could still map.
async fn available(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
    client: Option<String>,
) -> KcResult<Json<Value>> {
    let mapped = mapped(&state, &admin, on, false, (&realm, &id), client.as_deref()).await?;
    let mut roles = mapped.roles(&state).await?;
    roles.retain(|role| admin.holds(&[ManageClients]) && !mapped.has(role));
    mapped.show(&state, &roles, true).await
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Briefly {
    #[serde(default = "yes")]
    brief_representation: bool,
}

fn yes() -> bool {
    true
}

async fn composite(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
    client: Option<String>,
    query: Briefly,
) -> KcResult<Json<Value>> {
    let mapped = mapped(&state, &admin, on, false, (&realm, &id), client.as_deref()).await?;
    let mut roles = mapped.roles(&state).await?;
    if let Some(in_scope) = mapped.in_scope(&state).await? {
        let org_id = mapped.target.realm.org_id;
        roles.retain(|role| in_scope.contains(&role.id(org_id)));
    }
    mapped
        .show(&state, &roles, query.brief_representation)
        .await
}

/// Add, or remove, the roles the body names: by id among the realm's, by
/// name among a client's. Removing without a body removes them all.
async fn change(
    state: HekatekeyState,
    admin: Admin,
    on: On,
    (realm, id): (String, String),
    client: Option<String>,
    body: Bytes,
    add: bool,
) -> KcResult<StatusCode> {
    let mapped = mapped(&state, &admin, on, true, (&realm, &id), client.as_deref()).await?;
    let realm = &mapped.target.realm;
    let named: Option<Vec<Value>> = match body.iter().all(u8::is_ascii_whitespace) {
        true => None,
        false => serde_json::from_slice(&body)
            .map_err(|_| KcError::bad_request("the body is an array of roles"))?,
    };
    let roles = match named {
        Some(named) => {
            let not_found = |_| KcError::not_found("Role not found");
            let mut roles = Vec::new();
            for role in &named {
                let field = |name: &str| role.get(name).and_then(Value::as_str).unwrap_or("");
                roles.push(
                    match &mapped.container {
                        Container::Realm => by_id(&state, realm, field("id")).await,
                        container => by_name(&state, realm, container, field("name")).await,
                    }
                    .map_err(not_found)?,
                );
            }
            roles
        }
        None if add => return Err(KcError::bad_request("the body is an array of roles")),
        None => {
            let mut roles = mapped.roles(&state).await?;
            roles.retain(|role| mapped.has(role));
            roles
        }
    };
    // An admin role in the scope of a client lets its service account
    // administer with it.
    let ids: Vec<Uuid> = roles.iter().map(|role| role.id(realm.org_id)).collect();
    admin.check_grants(realm, &closure(&state, realm.org_id, &ids).await?)?;
    let (membership, stored) = split(roles);
    let mappings = ScopeMappings {
        roles: stored.into_iter().map(|role| role.role_id).collect(),
        membership,
    };
    state
        .keycloak()
        .change_scope_mappings(realm.org_id, &mapped.target.container, &mappings, add)
        .await?;
    mapped.target.audit(&state, &admin, "scopeMappings").await;
    Ok(StatusCode::NO_CONTENT)
}

/// The handlers of one of the two containers, for realm roles and for a
/// client's.
macro_rules! handlers {
    ($module:ident, $on:expr) => {
        pub(super) mod $module {
            use super::*;

            type OfRealm = Path<(String, String)>;
            type OfClient = Path<(String, String, String)>;

            pub(in crate::keycloak::admin) async fn all(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): OfRealm,
            ) -> KcResult<Json<Value>> {
                super::all(state, admin, $on, path).await
            }

            pub(in crate::keycloak::admin) async fn realm(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): OfRealm,
            ) -> KcResult<Json<Value>> {
                super::direct(state, admin, $on, path, None).await
            }

            pub(in crate::keycloak::admin) async fn client(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path((realm, id, client)): OfClient,
            ) -> KcResult<Json<Value>> {
                super::direct(state, admin, $on, (realm, id), Some(client)).await
            }

            pub(in crate::keycloak::admin) async fn realm_available(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): OfRealm,
            ) -> KcResult<Json<Value>> {
                super::available(state, admin, $on, path, None).await
            }

            pub(in crate::keycloak::admin) async fn client_available(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path((realm, id, client)): OfClient,
            ) -> KcResult<Json<Value>> {
                super::available(state, admin, $on, (realm, id), Some(client)).await
            }

            pub(in crate::keycloak::admin) async fn realm_composite(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): OfRealm,
                Query(query): Query<Briefly>,
            ) -> KcResult<Json<Value>> {
                super::composite(state, admin, $on, path, None, query).await
            }

            pub(in crate::keycloak::admin) async fn client_composite(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path((realm, id, client)): OfClient,
                Query(query): Query<Briefly>,
            ) -> KcResult<Json<Value>> {
                super::composite(state, admin, $on, (realm, id), Some(client), query).await
            }

            pub(in crate::keycloak::admin) async fn add_realm(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): OfRealm,
                body: Bytes,
            ) -> KcResult<StatusCode> {
                super::change(state, admin, $on, path, None, body, true).await
            }

            pub(in crate::keycloak::admin) async fn remove_realm(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path(path): OfRealm,
                body: Bytes,
            ) -> KcResult<StatusCode> {
                super::change(state, admin, $on, path, None, body, false).await
            }

            pub(in crate::keycloak::admin) async fn add_client(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path((realm, id, client)): OfClient,
                body: Bytes,
            ) -> KcResult<StatusCode> {
                super::change(state, admin, $on, (realm, id), Some(client), body, true).await
            }

            pub(in crate::keycloak::admin) async fn remove_client(
                State(state): State<HekatekeyState>,
                admin: Admin,
                Path((realm, id, client)): OfClient,
                body: Bytes,
            ) -> KcResult<StatusCode> {
                super::change(state, admin, $on, (realm, id), Some(client), body, false).await
            }
        }
    };
}

handlers!(of_client, On::Client);
handlers!(of_scope, On::Scope);
