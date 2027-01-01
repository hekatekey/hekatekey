//! `POST /partialImport` and `POST /partial-export`: items of a realm that
//! is there, in and out of it (Keycloak's `PartialImportManager` and
//! `ExportUtils.exportRealm`).
//!
//! An import is written in one transaction, or not at all. An item takes the
//! place of the one of its name only with `ifResourceExists` `OVERWRITE`,
//! which deletes that one first, as Keycloak does: whoever held a role that
//! is replaced, or was in a group that is, no longer does. An account that
//! is not of this realm alone is never replaced.
//!
//! Both are for who administers the whole realm: a file reaches everything
//! the single routes tell apart.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use axum::extract::{Path, Query, Request, State};
use axum::Json;
use hekatekey_identity::audit::AuditEventType as Event;
use hekatekey_identity::keycloak_admin_roles::built_in_client_ids;
use hekatekey_identity::keycloak_contents::partial::{
    Action, Item, Known, KnownClient, KnownProtocol, KnownUser, Partial, ResourceType,
};
use hekatekey_identity::keycloak_contents::LeftOut;
use hekatekey_identity::keycloak_import::{ImportPlan, ImportRun, ImportSummary, PartialRun};
use hekatekey_identity::keycloak_representation::client::client_uuid;
use hekatekey_identity::keycloak_representation::identity_provider::MASKED_SECRET;
use hekatekey_identity::keycloak_storage::{MapperContainer, RoleHolder};
use hekatekey_identity::security_event::InitiatingEntity;
use serde::Deserialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::clients::{actor, ClientIds};
use super::{
    clients, components, contents, groups, identity_providers, idp_mappers, object, organizations,
    profile, realms, roles, saml_clients, scopes, service_accounts, users, Admin, KcError,
    KcResult, Realm,
};
use crate::settings::EffectiveSettings;
use crate::ssf::events::LeavingMember;
use crate::HekatekeyState;

// ── import ───────────────────────────────────────────────────────────────

/// `POST /admin/realms/{realm}/partialImport`.
pub(super) async fn import(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    request: Request,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    // Before a body of that size is read, or anything is queried.
    admin.check_everything()?;
    contents::totp_seeds(&state)?;
    let body = object(realms::whole_realm(&state, request).await?)?;
    // Adding or replacing identity providers changes who vouches for the
    // realm's owners and admins; check before preparing any provider metadata.
    let touches_providers = body
        .get("identityProviders")
        .and_then(Value::as_array)
        .is_some_and(|providers| !providers.is_empty())
        || body
            .get("identityProviderMappers")
            .and_then(Value::as_array)
            .is_some_and(|mappers| !mappers.is_empty());
    let touches_federated_links =
        body.get("users")
            .and_then(Value::as_array)
            .is_some_and(|users| {
                users.iter().any(|u| {
                    u.get("federatedIdentities")
                        .and_then(Value::as_array)
                        .is_some_and(|links| !links.is_empty())
                })
            });
    let touches_authz = body
        .get("clients")
        .and_then(Value::as_array)
        .is_some_and(|clients| {
            clients.iter().any(|c| {
                c.get("authorizationServicesEnabled")
                    .and_then(Value::as_bool)
                    == Some(true)
                    || c.get("authorizationSettings").is_some_and(|v| !v.is_null())
            })
        });
    let touches_saml_clients =
        body.get("clients")
            .and_then(Value::as_array)
            .is_some_and(|clients| {
                clients.iter().any(|c| {
                    c.get("protocol").and_then(Value::as_str)
                        == Some(hekatekey_identity::saml::keycloak::PROTOCOL)
                })
            });
    let touches_organizations = body
        .get("organizations")
        .and_then(Value::as_array)
        .is_some_and(|orgs| !orgs.is_empty());
    if touches_providers
        || touches_federated_links
        || touches_authz
        || touches_saml_clients
        || touches_organizations
    {
        admin.check_vouching()?;
    }
    if touches_federated_links {
        if let crate::Principal::User { session_id, .. } = &admin.principal {
            if crate::auth::federated::is_restricted_session(&state, *session_id).await? {
                return Err(KcError::new(
                    axum::http::StatusCode::FORBIDDEN,
                    "changing federated identities requires a direct sign-in",
                ));
            }
        }
    }
    let settings = state.org_settings(realm.org_id).await?;
    let known = known(&state, &realm).await?;
    let place = (realm.org_id, realm.name.as_str());
    let read = contents::partial_plan(&state, &admin, place, &settings, &body, &known).await?;
    if !read.0.identity_providers.is_empty()
        || !read.0.saml_identity_providers.is_empty()
        || !read.0.identity_provider_mappers.is_empty()
        || !read.0.saml_clients.is_empty()
        || !read.1.replaced.saml_clients.is_empty()
        || !read.1.replaced.providers.is_empty()
        || !read.1.replaced_mapper_ids.is_empty()
        || !read.1.contents.organizations.is_empty()
        || !read.1.replaced_organizations.is_empty()
        || read.0.clients.iter().any(|c| c.authorization.is_some())
        || read
            .0
            .users
            .iter()
            .any(|u| !u.federated_identities.is_empty())
    {
        admin.check_vouching()?;
    }
    check_replaced_clients(&state, &admin, &realm, &read.1.replaced.clients).await?;
    check_replaced_saml_clients(&state, &admin, &realm, &read.1.replaced.saml_clients).await?;
    // Once begun it goes on, told and all, when the caller does not wait.
    let written = tokio::spawn(write(state, admin, realm, settings, known, read));
    let answer = written
        .await
        .map_err(|e| KcError::internal("importing into a realm", e))??;
    Ok(Json(answer))
}

/// Refuse to overwrite a client the caller could not change on its own:
/// one whose scopes, service account or agent exceed the caller, or one
/// open to all organizations when the caller is not a platform operator.
async fn check_replaced_clients(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    clients: &[String],
) -> KcResult<()> {
    for client_id in clients {
        let Some(client) = state.oauth.store.get(client_id).await? else {
            continue;
        };
        if client.org_id != Some(realm.org_id) {
            continue;
        }
        admin.check_client(state, realm, &client).await?;
        if !admin.operator {
            let policy = state.provider.oidc.client_policy(&client.client_id).await?;
            if policy.all_organizations {
                return Err(KcError::forbidden());
            }
        }
    }
    Ok(())
}

async fn check_replaced_saml_clients(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    saml_ids: &[Uuid],
) -> KcResult<()> {
    for &sp_id in saml_ids {
        let Some(sp) = state
            .saml
            .store
            .get_service_provider(realm.org_id, sp_id)
            .await?
        else {
            continue;
        };
        admin
            .check_client(state, realm, &saml_clients::as_client(&sp))
            .await?;
    }
    Ok(())
}

/// What the realm has already.
async fn known(state: &HekatekeyState, realm: &Realm) -> KcResult<Known> {
    let ids = ClientIds::load(state, realm).await?;
    let accounts = service_accounts::all(state, realm).await?;
    let accounts: HashMap<&str, Uuid> = accounts
        .iter()
        .map(|account| (account.client_id.as_str(), account.user_id))
        .collect();
    let built_in = built_in_client_ids(realm.org_id);
    let mut clients = BTreeMap::new();
    for client in state.oauth.store.list(realm.org_id).await? {
        if built_in.contains(&client.client_id) {
            continue;
        }
        let known = KnownClient {
            id: client_uuid(&client.client_id),
            service_account: accounts.get(client.client_id.as_str()).copied(),
            protocol: KnownProtocol::OpenId(client.client_id.clone()),
        };
        clients.insert(ids.of(&client.client_id).to_string(), known);
    }
    for sp in saml_clients::all(state, realm).await? {
        let known = KnownClient {
            id: client_uuid(&saml_clients::as_client(&sp).client_id),
            service_account: None,
            protocol: KnownProtocol::Saml(sp.id),
        };
        clients.insert(sp.entity_id, known);
    }
    let roles = roles::all_named(state, realm, &ids).await?;
    let groups = groups::group_paths(state, realm.org_id).await?.into_iter();
    let users = users::all_records(state, realm.org_id).await?;
    let users = users.iter().map(|record| KnownUser {
        id: record.user_id,
        username: record.user_name(),
        email: users::email(record),
    });
    let scopes = scopes::all(state, realm).await?.into_iter();
    let provider_mappers = idp_mappers::all(state, realm.org_id)
        .await?
        .into_iter()
        .filter_map(|mapper| {
            let alias = mapper
                .get("identityProviderAlias")?
                .as_str()?
                .to_lowercase();
            let name = mapper.get("name")?.as_str()?.to_string();
            let id = mapper.get("id")?.as_str()?.to_string();
            Some(((alias, name), id))
        })
        .collect();
    Ok(Known {
        scopes: scopes.map(|scope| scope.name).collect(),
        clients,
        roles,
        groups: groups.map(|(path, group)| (path, group.group_id)).collect(),
        users: users.collect(),
        providers: identity_providers::by_alias(state, realm.org_id).await?,
        organizations: organizations::known(state, realm).await?,
        provider_mappers,
    })
}

/// Write the plan and tell it; the answer. What is written is an answer of
/// success, whatever fails after.
async fn write(
    state: HekatekeyState,
    admin: Admin,
    realm: Realm,
    settings: Arc<EffectiveSettings>,
    known: Known,
    (plan, partial): (ImportPlan, Partial),
) -> KcResult<Value> {
    let org_id = realm.org_id;
    // While they can still be read.
    let mut leaving = Vec::new();
    for user in &partial.replaced.users {
        leaving.push(LeavingMember::read(&state, *user, org_id).await);
    }
    let run = ImportRun {
        partial: Some(PartialRun {
            org_id,
            actor: actor(&admin),
            limited: admin.is_limited(),
            operator: admin.operator,
            replaced: partial.replaced,
        }),
        ..ImportRun::new(contents::totp_seeds(&state)?)
    };
    let mut summary = contents::write(&state, &settings, &plan, run).await?;
    idp_mappers::apply_imported(
        &state,
        org_id,
        &partial.replaced_mapper_ids,
        &plan.identity_provider_mappers,
    )
    .await?;

    for client in &plan.clients {
        if client.authorization.is_some() {
            if let Err(e) =
                crate::keycloak::uma::grant_protection(&state, org_id, &client.client_id).await
            {
                tracing::error!(
                    %org_id,
                    client_id = %client.client_id,
                    error = %e,
                    "keycloak admin: granting uma_protection on partially imported client"
                );
            }
        }
    }

    if !partial.contents.organizations.is_empty() || !partial.replaced_organizations.is_empty() {
        let written_orgs = organizations::apply_imported(
            &state,
            org_id,
            &partial.contents.organizations,
            &partial.replaced_organizations,
            &summary,
        )
        .await?;
        for (name, id) in written_orgs {
            summary
                .written
                .insert((ResourceType::Organization, name), id);
        }
    }

    for member in leaving {
        let reason = "Replaced by an import of an administrator";
        let by = InitiatingEntity::Admin;
        member.removed(&state, by, reason).await;
    }
    let ids = match ClientIds::load(&state, &realm).await {
        Ok(ids) => ids,
        Err(e) => {
            tracing::error!(%org_id, error = e.message(), "keycloak admin: naming the clients of an import");
            ClientIds::default()
        }
    };
    let results: Vec<(&Item, Option<Uuid>)> = partial
        .items
        .iter()
        .map(|item| (item, id_of(item, &known, &summary)))
        .collect();
    for (item, id) in &results {
        tell(&state, &admin, &realm, &ids, item, *id).await;
    }
    let count = |action| results.iter().filter(|(i, _)| i.action == action).count();
    let counts = json!({
        "overwritten": count(Action::Overwritten),
        "added": count(Action::Added),
        "skipped": count(Action::Skipped),
    });
    tell_all(
        &state,
        &admin,
        &realm,
        &counts,
        &summary,
        &partial.contents.left_out,
    )
    .await;
    let mut answer = counts;
    answer["results"] = results
        .iter()
        .map(|(item, id)| {
            json!({
                "action": item.action.as_str(),
                "resourceType": item.resource.as_str(),
                "resourceName": item.name,
                "id": id,
            })
        })
        .collect();
    Ok(answer)
}

/// The id an answer gives `item`: a client role has its client's, as in
/// Keycloak.
fn id_of(item: &Item, known: &Known, summary: &ImportSummary) -> Option<Uuid> {
    let written = |kind, name: String| summary.written.get(&(kind, name)).copied();
    if item.resource == ResourceType::IdentityProviderMapper {
        return item.existing;
    }
    if let Some(client) = &item.client {
        return written(ResourceType::Client, client.clone())
            .or_else(|| known.clients.get(client).map(|client| client.id));
    }
    if item.action == Action::Skipped {
        return item.existing;
    }
    let name = match item.resource {
        ResourceType::Group => format!("/{}", item.name),
        ResourceType::IdentityProvider => item.name.to_ascii_lowercase(),
        _ => item.name.clone(),
    };
    written(item.resource, name)
}

/// The admin event of one item.
async fn tell(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    ids: &ClientIds,
    item: &Item,
    id: Option<Uuid>,
) {
    let (added, updated) = match item.resource {
        ResourceType::Client => (Event::ClientCreated, Event::ClientUpdated),
        ResourceType::RealmRole | ResourceType::ClientRole => {
            (Event::RoleCreated, Event::RoleUpdated)
        }
        ResourceType::IdentityProvider | ResourceType::IdentityProviderMapper => (
            Event::IdentityProviderCreated,
            Event::IdentityProviderUpdated,
        ),
        ResourceType::Group => (Event::ScimGroupCreated, Event::ScimGroupUpdated),
        ResourceType::User => (Event::ScimUserCreated, Event::ScimUserUpdated),
        ResourceType::Organization => (Event::OrganizationUpdated, Event::OrganizationUpdated),
    };
    let event = match item.action {
        Action::Skipped => return,
        Action::Added => added,
        Action::Overwritten => updated,
    };
    let mut told = json!({ "source": "partialImport" });
    let mut target = None;
    match item.resource {
        ResourceType::Client => told["clientId"] = json!(ids.hekatekey(&item.name)),
        ResourceType::RealmRole => told["role"] = json!(item.name),
        ResourceType::ClientRole => {
            let client = item.client.as_deref().unwrap_or_default();
            told["clientId"] = json!(ids.hekatekey(client));
            told["role"] = json!(item.name.strip_prefix(&format!("{client}-->")));
        }
        ResourceType::IdentityProvider => {
            told["alias"] = json!(item.name);
            told["providerId"] = json!(id);
        }
        ResourceType::IdentityProviderMapper => {
            told["alias"] = json!(item.client);
            told["mapper"] = json!(item.name);
        }
        ResourceType::Group => told["groupId"] = json!(id),
        ResourceType::User => target = id,
        ResourceType::Organization => {
            told["organization"] = json!(item.name);
            told["organizationId"] = json!(id);
        }
    }
    admin.audit(state, realm.org_id, event, target, told).await;
}

/// What the import did as a whole, and what of the file it left out: the
/// answer has no place for that.
async fn tell_all(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    counts: &Value,
    summary: &ImportSummary,
    left_out: &LeftOut,
) {
    let left_out = left_out.told();
    let told = json!({
        "changes": ["partialImport"],
        "partialImport": counts,
        "adminGrants": summary.admin_grants,
        "leftOut": left_out,
    });
    let event = Event::OrganizationUpdated;
    admin.audit(state, realm.org_id, event, None, told).await;
    if !left_out.is_empty() {
        tracing::warn!(
            realm = realm.name,
            ?left_out,
            "keycloak admin: left out of a partial import"
        );
    }
}

// ── export ───────────────────────────────────────────────────────────────

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct ExportQuery {
    #[serde(default, deserialize_with = "super::lenient_bool")]
    export_clients: Option<bool>,
    #[serde(default, deserialize_with = "super::lenient_bool")]
    export_groups_and_roles: Option<bool>,
}

/// `POST /admin/realms/{realm}/partial-export`: the realm without its users
/// and without secrets. `POST /admin/realms` takes it back; what it does not
/// take (a directory) it says.
pub(super) async fn export(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(query): Query<ExportQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_everything()?;
    let with_clients = query.export_clients == Some(true);
    let with_roles = query.export_groups_and_roles == Some(true);
    let mut out = realms::shown(&state, &realm).await?;
    out["keycloakVersion"] = json!(super::COMPATIBLE_VERSION);
    scopes::export(&state, &realm, &mut out).await?;
    out["identityProviders"] = json!(identity_providers::all(&state, realm.org_id).await?);
    let mappers = idp_mappers::all(&state, realm.org_id).await?;
    if !mappers.is_empty() {
        out["identityProviderMappers"] = Value::Array(mappers);
    }
    let mut components = components::export(&state, &realm).await?;
    components.extend(profile::export(&state, &realm).await?);
    out["components"] = Value::Object(components);
    if with_clients {
        let mut shown = clients::export(&state, &admin, &realm).await?;
        // `StripSecretsUtils`: whoever sees the file does not see them.
        for client in &mut shown {
            if client.get("secret").is_some() {
                client["secret"] = json!(MASKED_SECRET);
            }
        }
        out["clients"] = json!(shown);
    }
    let holders = Holders::load(&state, &realm).await?;
    holders
        .scope_mappings(&state, &realm, with_clients, &mut out)
        .await?;
    if with_roles {
        out["roles"] = holders.roles(&state, with_clients).await?;
        out["groups"] = holders.groups(&state).await?;
    }
    if with_clients {
        out["users"] = holders.service_accounts(&state, &realm, with_roles).await?;
    }
    if admin.check_vouching().is_ok() {
        let exported_orgs = organizations::export(&state, &realm).await?;
        if !exported_orgs.is_empty() {
            out["organizations"] = json!(exported_orgs);
        }
    }
    Ok(Json(out))
}

/// The roles of a realm and who has them.
struct Holders {
    org_id: Uuid,
    ids: ClientIds,
    groups: Vec<(String, hekatekey_identity::group::Group)>,
}

impl Holders {
    async fn load(state: &HekatekeyState, realm: &Realm) -> KcResult<Self> {
        Ok(Self {
            org_id: realm.org_id,
            ids: ClientIds::load(state, realm).await?,
            groups: groups::group_paths(state, realm.org_id).await?,
        })
    }

    /// `(realm roles, client roles)` by name, of `(client, name)` pairs.
    fn split<'a>(
        &self,
        roles: impl Iterator<Item = (Option<&'a String>, &'a String)>,
    ) -> (Vec<String>, BTreeMap<String, Vec<String>>) {
        let mut realm = BTreeSet::new();
        let mut clients: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (client, name) in roles {
            match client {
                None => {
                    realm.insert(name.clone());
                }
                Some(client) => {
                    let client = self.ids.of(client).to_string();
                    clients.entry(client).or_default().insert(name.clone());
                }
            }
        }
        let clients = clients.into_iter();
        let clients = clients.map(|(client, names)| (client, names.into_iter().collect()));
        (realm.into_iter().collect(), clients.collect())
    }

    async fn held(
        &self,
        state: &HekatekeyState,
        holder: RoleHolder,
    ) -> KcResult<(Vec<String>, BTreeMap<String, Vec<String>>)> {
        let held = state.keycloak().held_roles(self.org_id, holder).await?;
        Ok(self.split(
            held.iter()
                .map(|role| (role.client_id.as_ref(), &role.name)),
        ))
    }

    /// A RolesRepresentation, without the roles every realm has: Hekatekey's
    /// membership roles and those of the built-in clients.
    async fn roles(&self, state: &HekatekeyState, with_clients: bool) -> KcResult<Value> {
        let store = state.keycloak();
        let all = store.all_roles(self.org_id).await?;
        let by_id: HashMap<Uuid, _> = all.iter().map(|role| (role.role_id, role)).collect();
        let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
        for (parent, child) in store.composite_edges(self.org_id).await? {
            children.entry(parent).or_default().push(child);
        }
        let built_in = built_in_client_ids(self.org_id);
        let mut realm = Vec::new();
        let mut clients: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for role in &all {
            let client = role.client_id.as_ref();
            if client.is_some_and(|c| built_in.contains(c)) || (client.is_some() && !with_clients) {
                continue;
            }
            let mut shown = json!({
                "id": role.role_id,
                "name": role.name,
                "composite": false,
                "clientRole": client.is_some(),
                "attributes": role.attributes,
            });
            if let Some(description) = &role.description {
                shown["description"] = json!(description);
            }
            if let Some(children) = children.get(&role.role_id) {
                let children = children.iter().filter_map(|id| by_id.get(id));
                let (realm, clients) =
                    self.split(children.map(|child| (child.client_id.as_ref(), &child.name)));
                shown["composite"] = json!(true);
                let mut composites = json!({});
                if !realm.is_empty() {
                    composites["realm"] = json!(realm);
                }
                if !clients.is_empty() {
                    composites["client"] = json!(clients);
                }
                shown["composites"] = composites;
            }
            match client {
                None => realm.push(shown),
                Some(client) => clients
                    .entry(self.ids.of(client).to_string())
                    .or_default()
                    .push(shown),
            }
        }
        let mut roles = json!({ "realm": realm });
        if with_clients {
            roles["client"] = json!(clients);
        }
        Ok(roles)
    }

    /// The roles in the scope of the client scopes, and `with_clients` of the
    /// clients, put in `out`.
    async fn scope_mappings(
        &self,
        state: &HekatekeyState,
        realm: &Realm,
        with_clients: bool,
        out: &mut Value,
    ) -> KcResult<()> {
        let store = state.keycloak();
        let all = store.all_roles(self.org_id).await?;
        let by_id: HashMap<Uuid, _> = all.iter().map(|role| (role.role_id, role)).collect();
        let scopes = scopes::all(state, realm).await?.into_iter();
        let mut containers: Vec<(&str, String, MapperContainer)> = scopes
            .map(|scope| {
                let container = MapperContainer::Scope(scope.scope_id);
                ("clientScope", scope.name, container)
            })
            .collect();
        if with_clients {
            let built_in = built_in_client_ids(self.org_id);
            for client in clients::org_clients(state, realm).await? {
                if !built_in.contains(&client.client_id) {
                    let name = self.ids.of(&client.client_id).to_string();
                    let container = MapperContainer::Client(client.client_id);
                    containers.push(("client", name, container));
                }
            }
        }
        let mut of_realm = Vec::new();
        let mut of_clients: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for (kind, name, container) in containers {
            let mapped = store.scope_mappings(self.org_id, &container).await?;
            let stored = mapped.roles.iter().filter_map(|id| by_id.get(id));
            let (mut roles, clients) =
                self.split(stored.map(|role| (role.client_id.as_ref(), &role.name)));
            let membership = mapped.membership.iter();
            roles.extend(membership.map(|role| role.as_str().to_string()));
            if !roles.is_empty() {
                of_realm.push(json!({ kind: name, "roles": roles }));
            }
            for (owner, roles) in clients {
                let of_owner = of_clients.entry(owner).or_default();
                of_owner.push(json!({ kind: name, "roles": roles }));
            }
        }
        if !of_realm.is_empty() {
            out["scopeMappings"] = json!(of_realm);
        }
        if !of_clients.is_empty() {
            out["clientScopeMappings"] = json!(of_clients);
        }
        Ok(())
    }

    /// The groups at the top, with those under them.
    async fn groups(&self, state: &HekatekeyState) -> KcResult<Value> {
        let attributes = state.keycloak().group_attributes(self.org_id).await?;
        let descriptions = state.keycloak().group_descriptions(self.org_id).await?;
        let mut shown: BTreeMap<&str, Value> = BTreeMap::new();
        for (path, group) in &self.groups {
            let (realm, clients) = self.held(state, RoleHolder::Group(group.group_id)).await?;
            let own = attributes.get(&group.group_id).cloned();
            let mut entry = json!({
                "id": group.group_id,
                "name": group.name,
                "path": path,
                "attributes": own.unwrap_or_else(|| json!({})),
                "realmRoles": realm,
                "clientRoles": clients,
                "subGroups": [],
            });
            if let Some(description) = descriptions.get(&group.group_id) {
                entry["description"] = json!(description);
            }
            shown.insert(path, entry);
        }
        // The deepest first: each has all of its own by then.
        let mut top = Vec::new();
        while let Some((path, group)) = shown.pop_last() {
            let parent = path.strip_suffix(&format!("/{}", group["name"].as_str().unwrap_or("")));
            let parent = parent.and_then(|parent| shown.get_mut(parent));
            match parent.and_then(|parent| parent["subGroups"].as_array_mut()) {
                Some(siblings) => siblings.insert(0, group),
                None => top.insert(0, group),
            }
        }
        Ok(json!(top))
    }

    /// The users that are the service accounts of clients: no others are in
    /// a partial export.
    async fn service_accounts(
        &self,
        state: &HekatekeyState,
        realm: &Realm,
        with_groups: bool,
    ) -> KcResult<Value> {
        let mut out = Vec::new();
        for account in service_accounts::all(state, realm).await? {
            let mut shown = service_accounts::representation(&account, &self.ids);
            let holder = RoleHolder::ServiceAccount(account.user_id);
            let (realm_roles, client_roles) = self.held(state, holder).await?;
            shown["realmRoles"] = json!(realm_roles);
            shown["clientRoles"] = json!(client_roles);
            if with_groups {
                let of = state
                    .keycloak()
                    .service_account_groups(account.user_id)
                    .await?;
                let paths = self.groups.iter();
                let paths = paths.filter(|(_, group)| of.contains(&group.group_id));
                shown["groups"] = paths.map(|(path, _)| json!(path)).collect();
            }
            out.push(shown);
        }
        Ok(json!(out))
    }
}
