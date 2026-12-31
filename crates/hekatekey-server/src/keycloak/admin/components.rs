//! Components: LDAP directories and their mappers
//! (`ComponentResource.java`), with what Keycloak offers for them
//! (`UserStorageProviderResource.java`, `TestLdapConnectionResource.java`).
//!
//! Adding a directory, or changing one, takes a full administrator: whoever
//! answers for it can sign in as its users. The bind password is sealed,
//! shown as `**********`, and asked for again when the directory's address
//! or bind DN changes, so that it is never sent somewhere else. An email is
//! an account's in every organization, so only a platform operator has a
//! directory's emails trusted (`trustEmail`).

use std::collections::HashMap;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::ldap::component::{
    is_component_id, Component, BIND_CREDENTIAL, LDAP, STORAGE_PROVIDER,
};
use hekatekey_identity::ldap::config::{
    default_mappers, same_destination, Directory, Tls, TRUST_EMAIL,
};
use hekatekey_identity::ldap::store::{DirectoryStore, Link, Seen, StoredComponent, SyncKind};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStoreError, UserWrite};
use serde_json::{json, Map, Value};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{created, object, Admin, KcError, KcResult, Realm};
use crate::auth::login_hardening::ClientContext;
use crate::ldap::member::{self, Counts, MemberError};
use crate::ldap::{secret_label, sync};
use crate::HekatekeyState;
use hekatekey_identity::keycloak_representation::identity_provider::MASKED_SECRET;

fn store(state: &HekatekeyState) -> KcResult<&dyn DirectoryStore> {
    let store = state.storage.directories.as_deref();
    store.ok_or_else(|| KcError::not_implemented("this storage has no LDAP directories"))
}

fn not_found() -> KcError {
    KcError::not_found("Could not find component")
}

/// A component as a client writes it, its bind password apart.
fn parse(body: Value, org_id: Uuid) -> KcResult<(Component, Option<Zeroizing<String>>)> {
    let body = object(body)?;
    let text = |key: &str| {
        let value = body.get(key).and_then(Value::as_str).map(str::trim);
        value.filter(|value| !value.is_empty()).map(str::to_string)
    };
    let mut component = Component {
        id: text("id").unwrap_or_default(),
        name: text("name").unwrap_or_default(),
        provider_id: text("providerId").unwrap_or_default(),
        provider_type: text("providerType").unwrap_or_default(),
        parent_id: text("parentId").filter(|parent| *parent != org_id.to_string()),
        sub_type: text("subType"),
        config: Default::default(),
    };
    let settings = match body.get("config") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(settings)) => settings.clone(),
        Some(_) => return Err(KcError::bad_request("config must be an object")),
    };
    for (key, value) in settings {
        let values: Option<Vec<String>> = match value {
            Value::Null => continue,
            Value::String(value) => Some(vec![value]),
            Value::Array(values) => values
                .into_iter()
                .filter(|value| !value.is_null())
                .map(|value| value.as_str().map(str::to_string))
                .collect(),
            _ => None,
        };
        let values = values.ok_or_else(|| {
            KcError::bad_request(format!("config.{key} must be a list of strings"))
        })?;
        component.config.insert(key, values);
    }
    let password = component
        .config
        .remove(BIND_CREDENTIAL)
        .and_then(|values| values.into_iter().next())
        .filter(|password| !password.is_empty())
        .map(Zeroizing::new);
    if component.name.len() > 255 || !component.is_bounded() {
        return Err(KcError::bad_request("the component is too large"));
    }
    Ok((component, password))
}

fn representation(stored: &StoredComponent, org_id: Uuid) -> Value {
    let component = &stored.component;
    let mut config = json!(component.config);
    if stored.secret.is_some() {
        config[BIND_CREDENTIAL] = json!([MASKED_SECRET]);
    }
    let mut value = json!({
        "id": component.id,
        "name": component.name,
        "providerId": component.provider_id,
        "providerType": component.provider_type,
        "parentId": component.parent_id.clone().unwrap_or_else(|| org_id.to_string()),
        "config": config,
    });
    if let Some(sub_type) = &component.sub_type {
        value["subType"] = json!(sub_type);
    }
    value
}

/// The realm's components as an export has them: by the type of their
/// provider, each with its own under it.
pub(super) async fn export(state: &HekatekeyState, realm: &Realm) -> KcResult<Map<String, Value>> {
    let mut out = Map::new();
    let Some(store) = &state.storage.directories else {
        return Ok(out);
    };
    let all = store.components(realm.org_id).await?;
    add_exported(&mut out, &all, None, realm.org_id);
    Ok(out)
}

fn add_exported(
    out: &mut Map<String, Value>,
    all: &[StoredComponent],
    parent: Option<&str>,
    org_id: Uuid,
) {
    let own = |stored: &&StoredComponent| stored.component.parent_id.as_deref() == parent;
    for stored in all.iter().filter(own) {
        let mut shown = representation(stored, org_id);
        if let Some(shown) = shown.as_object_mut() {
            shown.remove("parentId");
            shown.remove("providerType");
            let mut under = Map::new();
            if parent.is_none() {
                add_exported(&mut under, all, Some(&stored.component.id), org_id);
            }
            shown.insert("subComponents".into(), Value::Object(under));
        }
        let kind = stored.component.provider_type.clone();
        let of_kind = out.entry(kind).or_insert_with(|| json!([]));
        if let Some(of_kind) = of_kind.as_array_mut() {
            of_kind.push(shown);
        }
    }
}

/// The directory `component` would be with `mappers`, or why not. A stored
/// password does not have to be opened for that.
fn check(
    state: &HekatekeyState,
    org_id: Uuid,
    component: &Component,
    mappers: &[Component],
    has_password: bool,
) -> KcResult<Directory> {
    let placeholder = has_password.then(|| Zeroizing::new("password".to_string()));
    let directory = Directory::new(
        org_id,
        Uuid::nil(),
        component,
        mappers,
        placeholder.as_ref(),
    )
    .map_err(KcError::bad_request)?;
    let servers = &directory.connection.servers;
    if servers.iter().any(|server| server.tls == Tls::None)
        && !state.outbound.allows_plaintext_ldap()
    {
        return Err(KcError::bad_request(
            "Unencrypted LDAP is not allowed on this server: use ldaps:// or StartTLS",
        ));
    }
    Ok(directory)
}

fn plain(components: &[StoredComponent]) -> Vec<Component> {
    let components = components.iter();
    components.map(|stored| stored.component.clone()).collect()
}

fn seal(
    state: &HekatekeyState,
    org_id: Uuid,
    component: &Component,
    password: &Zeroizing<String>,
) -> KcResult<Option<hekatekey_identity::signing_key::SealedPrivateKey>> {
    let label = secret_label(org_id, &component.id);
    let sealed = state.tokens.seal_secret(&label, password.as_bytes());
    sealed.map(Some).map_err(|e| {
        tracing::error!(error = %e, "sealing a bind password failed");
        KcError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "secrets cannot be stored while the server is sealed",
        )
    })
}

fn details(component: &Component) -> Value {
    json!({
        "componentId": component.id,
        "name": component.name,
        "providerId": component.provider_id,
    })
}

/// `GET /components`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(query): Query<HashMap<String, String>>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let Some(store) = &state.storage.directories else {
        return Ok(Json(json!([])));
    };
    let all = store.components(realm.org_id).await?;
    let wanted = |key: &str, value: &str| query.get(key).is_none_or(|wanted| wanted == value);
    let top = realm.org_id.to_string();
    let found: Vec<Value> = all
        .iter()
        .filter(|stored| {
            let component = &stored.component;
            wanted("name", &component.name)
                && wanted("type", &component.provider_type)
                && wanted("parent", component.parent_id.as_deref().unwrap_or(&top))
        })
        .map(|stored| representation(stored, realm.org_id))
        .collect();
    Ok(Json(json!(found)))
}

/// Settings of a directory that say when it is read, not who answers for
/// it, nor who its users are and what they get.
const SCHEDULE: [&str; 8] = [
    "batchSizeForSync",
    "changedSyncPeriod",
    "connectionPooling",
    "connectionTimeout",
    "fullSyncPeriod",
    "pagination",
    "priority",
    "readTimeout",
];

/// Whether `before` and `after` have the same configuration apart from
/// [`SCHEDULE`] and `but`, and no new bind password was supplied.
fn same_without_schedule(
    before: &Component,
    after: &Component,
    new_password: bool,
    but: &str,
) -> bool {
    let of = |component: &Component| {
        let mut config = component.config.clone();
        config.retain(|key, _| key != but && !SCHEDULE.contains(&key.as_str()));
        config
    };
    !new_password && of(before) == of(after)
}

/// A directory signs in whoever it vouches for. So a caller with less than
/// the whole realm may not add one, and only an owner or admin changes more
/// than [`SCHEDULE`], as with identity providers.
fn check_trust(
    admin: &Admin,
    before: Option<&Component>,
    after: &Component,
    new_password: bool,
) -> KcResult<()> {
    let same = |but: &str| {
        before.is_some_and(|before| same_without_schedule(before, after, new_password, but))
    };
    if before.is_some_and(Component::is_directory) && same("") {
        return Ok(());
    }
    if before.is_some_and(Component::is_directory) {
        admin.check_vouching()?;
    }
    admin.check_everything()?;
    // One that was trusted can be turned off, otherwise as it was.
    let turned_off = crate::ldap::is_disabled(after) && same("enabled");
    if after.is_directory() && !turned_off {
        check_email_trust(admin, after)?;
    }
    Ok(())
}

/// Who may decide what `directory` says of its users, and who says it.
fn check_email_trust(admin: &Admin, directory: &Component) -> KcResult<()> {
    if directory.flag(TRUST_EMAIL) && !admin.operator {
        return Err(KcError::new(
            StatusCode::FORBIDDEN,
            "only a platform operator can have a directory's emails trusted, or change a \
             directory that has: turn off trustEmail first",
        ));
    }
    Ok(())
}

/// `POST /components`.
pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    let store = store(&state)?;
    let org_id = realm.org_id;
    let (mut component, password) = parse(body, org_id)?;
    check_trust(&admin, None, &component, password.is_some())?;
    if component.id.is_empty() {
        component.id = Uuid::new_v4().to_string();
    } else if !is_component_id(&component.id) || component.id == org_id.to_string() {
        return Err(KcError::bad_request("the component's id is not valid"));
    }
    if component.name.is_empty() {
        component.name = component.provider_id.clone();
    }
    let existing = store.components(org_id).await?;
    let stored = |component: Component, secret| StoredComponent {
        component,
        secret,
        revision: Uuid::new_v4(),
    };
    let new = if component.is_directory() && component.provider_id == LDAP {
        if component.parent_id.is_some() {
            return Err(KcError::bad_request("a directory's parent is the realm"));
        }
        if password.as_deref().is_some_and(|p| p == MASKED_SECRET) {
            return Err(KcError::bad_request("Bind credential is required"));
        }
        let mut mappers = default_mappers(&component);
        for mapper in &mut mappers {
            mapper.id = Uuid::new_v4().to_string();
        }
        check(&state, org_id, &component, &mappers, password.is_some())?;
        let secret = match &password {
            Some(password) => seal(&state, org_id, &component, password)?,
            None => None,
        };
        let mappers = mappers.into_iter().map(|mapper| stored(mapper, None));
        let mut new = vec![stored(component.clone(), secret)];
        new.extend(mappers);
        new
    } else if component.is_mapper() {
        let parent = component.parent_id.as_deref().unwrap_or_default();
        let parent = existing
            .iter()
            .find(|stored| stored.component.is_directory() && stored.component.id == parent)
            .ok_or_else(|| KcError::bad_request("the mapper's directory does not exist"))?;
        admin.check_vouching()?;
        check_email_trust(&admin, &parent.component)?;
        check_linked_users(&state, &admin, &realm, &parent.component.id).await?;
        let mut mappers = plain(&existing);
        mappers.push(component.clone());
        check(
            &state,
            org_id,
            &parent.component,
            &mappers,
            parent.secret.is_some(),
        )?;
        vec![stored(component.clone(), None)]
    } else {
        return Err(KcError::bad_request(format!(
            "components of type {:?} with provider {:?} are not supported: only LDAP \
             directories and their mappers",
            component.provider_type, component.provider_id
        )));
    };
    if !store.create_components(org_id, &new).await? {
        return Err(KcError::conflict("a component with this id exists"));
    }
    let created_event = AuditEventType::ComponentCreated;
    let details = details(&component);
    admin
        .audit(&state, org_id, created_event, None, details)
        .await;
    let path = format!("/admin/realms/{}/components/{}", realm.name, component.id);
    Ok(created(&state, &path).await)
}

async fn find(
    state: &HekatekeyState,
    org_id: Uuid,
    id: &str,
) -> KcResult<(StoredComponent, Vec<StoredComponent>)> {
    let all = store(state)?.components(org_id).await?;
    let found = all.iter().find(|stored| stored.component.id == id);
    Ok((found.cloned().ok_or_else(not_found)?, all))
}

async fn find_directory(
    state: &HekatekeyState,
    org_id: Uuid,
    id: &str,
) -> KcResult<StoredComponent> {
    let (stored, _) = find(state, org_id, id).await?;
    Some(stored)
        .filter(|stored| stored.component.is_directory())
        .ok_or_else(not_found)
}

/// `GET /components/{id}`.
pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let (stored, _) = find(&state, realm.org_id, &id).await?;
    Ok(Json(representation(&stored, realm.org_id)))
}

/// `PUT /components/{id}`: its settings become those of the body.
pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    let org_id = realm.org_id;
    let (stored, all) = find(&state, org_id, &id).await?;
    let (mut next, password) = parse(body, org_id)?;
    let password = password.filter(|password| password.as_str() != MASKED_SECRET);
    let old = &stored.component;
    let same = |new: &str, old: &str| new.is_empty() || new == old;
    if !same(&next.id, &id)
        || !same(&next.provider_id, &old.provider_id)
        || !same(&next.provider_type, &old.provider_type)
        || next.parent_id.is_some() && next.parent_id != old.parent_id
    {
        return Err(KcError::bad_request(
            "a component's id, provider and parent cannot change",
        ));
    }
    next.id.clone_from(&id);
    next.provider_id.clone_from(&old.provider_id);
    next.provider_type.clone_from(&old.provider_type);
    next.parent_id.clone_from(&old.parent_id);
    check_trust(&admin, Some(old), &next, password.is_some())?;
    if next.name.is_empty() {
        next.name.clone_from(&old.name);
    }
    let mut mappers = plain(&all);
    let mut secret = None;
    let mut renamed = Vec::new();
    if old.is_directory() {
        let anonymous = next.get("authType") == Some("none");
        secret = match &password {
            _ if anonymous => None,
            Some(password) => seal(&state, org_id, &next, password)?,
            None if stored.secret.is_none() => None,
            None if same_destination(old, &next) => stored.secret.clone(),
            None => {
                return Err(KcError::bad_request(
                    "Enter the bind credential again: the connection URL, the bind DN or \
                     StartTLS changed",
                ))
            }
        };
        renamed = rename_username(old, &next, &all);
        for new in &renamed {
            for mapper in mappers.iter_mut().filter(|m| m.id == new.component.id) {
                mapper.clone_from(&new.component);
            }
        }
        let directory = check(&state, org_id, &next, &mappers, secret.is_some())?;
        // Its members are told by this attribute: under another, each would
        // be someone else, or nobody.
        let before = check(&state, org_id, old, &plain(&all), stored.secret.is_some());
        let another = before.is_ok_and(|before| before.uuid_attribute != directory.uuid_attribute);
        if another && store(&state)?.count_links(org_id, &id).await? > 0 {
            return Err(KcError::bad_request(
                "The UUID LDAP attribute cannot change while there are imported users: \
                 remove them first",
            ));
        }
    } else {
        for mapper in mappers.iter_mut().filter(|mapper| mapper.id == id) {
            mapper.clone_from(&next);
        }
        let parent = old.parent_id.as_deref().unwrap_or_default();
        let (parent, _) = find(&state, org_id, parent).await?;
        admin.check_vouching()?;
        check_email_trust(&admin, &parent.component)?;
        check_linked_users(&state, &admin, &realm, &parent.component.id).await?;
        let has_password = parent.secret.is_some();
        check(&state, org_id, &parent.component, &mappers, has_password)?;
    }
    let disabled =
        old.is_directory() && crate::ldap::is_disabled(&next) && !crate::ldap::is_disabled(old);
    if old.is_directory()
        && (!same_without_schedule(old, &next, password.is_some(), "") || disabled)
    {
        check_linked_users(&state, &admin, &realm, &id).await?;
    }
    let details = details(&next);
    let mut changes = vec![(
        stored.revision,
        StoredComponent {
            component: next,
            secret,
            revision: Uuid::new_v4(),
        },
    )];
    changes.extend(renamed.into_iter().map(|new| {
        let old = new.revision;
        let revision = Uuid::new_v4();
        (old, StoredComponent { revision, ..new })
    }));
    if !store(&state)?.update_components(org_id, &changes).await? {
        return Err(changed_meanwhile());
    }
    let event = AuditEventType::ComponentUpdated;
    admin.audit(&state, org_id, event, None, details).await;
    if disabled {
        // Nobody can say any more whether its users still stand.
        for link in links(&state, org_id, &id).await? {
            member::sign_out(&state, &link).await?;
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

fn changed_meanwhile() -> KcError {
    KcError::conflict("the component was changed meanwhile; read it and try again")
}

/// The directory's user name mappers when `usernameLDAPAttribute` changes
/// (`LDAPStorageProviderFactory.onUpdate`).
fn rename_username(
    old: &Component,
    new: &Component,
    all: &[StoredComponent],
) -> Vec<StoredComponent> {
    let key = "usernameLDAPAttribute";
    let (Some(before), Some(after)) = (old.get(key), new.get(key)) else {
        return Vec::new();
    };
    if before == after {
        return Vec::new();
    }
    let mine = all.iter().filter(|stored| {
        let mapper = &stored.component;
        mapper.parent_id.as_deref() == Some(&old.id)
            && mapper.get("user.model.attribute") == Some("username")
            && mapper.get("ldap.attribute") == Some(before)
    });
    mine.map(|stored| {
        let mut stored = stored.clone();
        stored.component.set("ldap.attribute", after);
        stored
    })
    .collect()
}

/// Every member of the directory.
async fn links(state: &HekatekeyState, org_id: Uuid, id: &str) -> KcResult<Vec<Link>> {
    let any = Utc::now() + Duration::days(1);
    let limit = i32::MAX.unsigned_abs();
    let store = store(state)?;
    let links = store.unseen(org_id, id, Seen::Checked, any, None, limit);
    Ok(links.await?)
}

/// Refuse directory actions when any linked member exceeds the caller's
/// authority (for instance an owner or platform administrator).
async fn check_linked_users(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    id: &str,
) -> KcResult<()> {
    for link in links(state, realm.org_id, id).await? {
        match admin
            .check_user(state, realm, RoleHolder::User(link.user_id))
            .await
        {
            Ok(()) => {}
            Err(refused) if refused.status() == StatusCode::NOT_FOUND => {}
            Err(refused) => return Err(refused),
        }
    }
    Ok(())
}

/// Delete the directory's members, except owners, who are signed out: an
/// organization is never left without one by its directory.
async fn remove_members(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    client: ClientContext,
    id: &str,
) -> KcResult<()> {
    check_linked_users(state, admin, realm, id).await?;
    let ctx = admin.scim(state, realm, client).await?;
    for link in links(state, realm.org_id, id).await? {
        let user = link.user_id.to_string();
        match crate::scim::service::delete_user(&ctx, &user, None).await {
            Ok(_) => {}
            Err(e) if e.status == 404 => {}
            Err(e)
                if e.status == 403
                    && !admin.operator
                    && admin.acting_as != hekatekey_identity::role::Role::Owner =>
            {
                return Err(KcError::forbidden());
            }
            Err(e) if e.status < 500 => member::sign_out(state, &link).await?,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// `DELETE /components/{id}`: a directory goes with its mappers and the
/// members imported from it.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_everything()?;
    let org_id = realm.org_id;
    let (stored, _) = find(&state, org_id, &id).await?;
    if stored.component.is_directory() {
        admin.check_vouching()?;
        check_linked_users(&state, &admin, &realm, &id).await?;
        // No longer signed in with, before its members go one by one.
        let mut closed = stored.clone();
        closed.component.set("enabled", "false");
        closed.revision = Uuid::new_v4();
        let changes = [(stored.revision, closed)];
        if !store(&state)?.update_components(org_id, &changes).await? {
            return Err(changed_meanwhile());
        }
        remove_members(&state, &admin, &realm, client, &id).await?;
    } else if let Some(parent) = &stored.component.parent_id {
        let (parent, _) = find(&state, org_id, parent).await?;
        admin.check_vouching()?;
        check_email_trust(&admin, &parent.component)?;
        check_linked_users(&state, &admin, &realm, &parent.component.id).await?;
    }
    if !store(&state)?.delete_component(org_id, &id).await? {
        return Err(not_found());
    }
    let event = AuditEventType::ComponentDeleted;
    let details = details(&stored.component);
    admin.audit(&state, org_id, event, None, details).await;
    Ok(StatusCode::NO_CONTENT)
}

fn directory_error(error: &hekatekey_identity::ldap::client::DirectoryError) -> KcError {
    KcError::bad_request(error.code())
}

/// `POST /testLDAPConnection`: whether a directory can be reached, or bound
/// to, with settings that are not stored yet.
pub(super) async fn test_connection(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_everything()?;
    let body = object(body)?;
    let text = |key: &str| body.get(key).and_then(Value::as_str).unwrap_or_default();
    let authenticate = match text("action") {
        "testConnection" => false,
        "testAuthentication" => true,
        other => return Err(KcError::bad_request(format!("Unknown action: {other}"))),
    };
    let mut component = Component {
        id: "test".into(),
        name: "test".into(),
        provider_id: LDAP.into(),
        provider_type: STORAGE_PROVIDER.into(),
        ..Component::default()
    };
    for key in [
        "connectionUrl",
        "bindDn",
        "startTls",
        "connectionTimeout",
        "authType",
    ] {
        component.set(key, text(key));
    }
    // Only the connection is tried.
    component.set("editMode", "READ_ONLY");
    component.set("usersDn", "dc=test");
    if !authenticate {
        component.set("authType", "none");
    }
    let mut password = Some(text(BIND_CREDENTIAL))
        .filter(|password| !password.is_empty())
        .map(|password| Zeroizing::new(password.to_string()));
    if authenticate && password.as_deref().is_some_and(|p| p == MASKED_SECRET) {
        let stored = find_directory(&state, realm.org_id, text("componentId")).await?;
        if !same_destination(&stored.component, &component) {
            return Err(KcError::bad_request(
                "Enter the bind credential again: the connection URL, the bind DN or \
                 StartTLS changed",
            ));
        }
        password = crate::ldap::bind_password(&state, realm.org_id, &stored)?;
    }
    check(&state, realm.org_id, &component, &[], password.is_some())?;
    let directory = Directory::new(
        realm.org_id,
        Uuid::new_v4(),
        &component,
        &[],
        password.as_ref(),
    )
    .map_err(KcError::bad_request)?;
    let tested = state.ldap.test(&directory, authenticate).await;
    tested.map_err(|e| {
        tracing::info!(org_id = %realm.org_id, error = %e, "a directory's test failed");
        directory_error(&e)
    })?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /user-storage/{id}/name`.
pub(super) async fn storage_name(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let stored = find_directory(&state, realm.org_id, &id).await?;
    Ok(Json(json!({ "id": id, "name": stored.component.name })))
}

fn failure(error: MemberError) -> KcError {
    match error {
        MemberError::Storage(e @ Error::Internal(_)) => KcError::internal("a directory", e),
        MemberError::Storage(e) => e.into(),
        error => KcError::new(StatusCode::BAD_GATEWAY, error.to_string()),
    }
}

async fn finish(
    run: impl std::future::Future<Output = Result<sync::Outcome, MemberError>> + Send + 'static,
) -> KcResult<Option<Counts>> {
    // It goes on when the caller does not wait for it.
    let outcome = tokio::spawn(run)
        .await
        .map_err(|e| KcError::internal("synchronizing a directory", e))?
        .map_err(failure)?;
    Ok(match outcome {
        sync::Outcome::Done(counts) => Some(counts),
        sync::Outcome::Busy => None,
    })
}

fn result(counts: Option<Counts>) -> Value {
    let (ignored, counts) = (counts.is_none(), counts.unwrap_or_default());
    let status = if ignored {
        "Synchronization ignored as it's already in progress".to_string()
    } else {
        let failed = match counts.failed {
            0 => String::new(),
            n => format!(", {n} users failed sync! See server log for more details"),
        };
        let held = match counts.held {
            None => String::new(),
            Some(n) => format!(
                ", {n} users are gone from the directory: too many at once, so none was \
                 suspended until an administrator confirms it"
            ),
        };
        format!(
            "{} imported users, {} updated users, {} removed users{failed}{held}",
            counts.added, counts.updated, counts.removed
        )
    };
    json!({
        "ignored": ignored,
        "added": counts.added,
        "updated": counts.updated,
        "removed": counts.removed,
        "failed": counts.failed,
        "status": status,
    })
}

/// `POST /user-storage/{id}/sync?action=`.
pub(super) async fn synchronize(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let org_id = realm.org_id;
    let stored = find_directory(&state, org_id, &id).await?;
    let kind = match query.get("action").map(String::as_str) {
        None | Some("") => return Err(KcError::bad_request("Missing action")),
        Some("triggerFullSync") => SyncKind::Full,
        Some("triggerChangedUsersSync") => SyncKind::Changed,
        Some(other) => return Err(KcError::bad_request(format!("Unknown action: {other}"))),
    };
    let task = sync::Task::Asked(kind);
    let run = {
        let state = state.clone();
        async move { sync::run(&state, org_id, &id, task).await }
    };
    let counts = finish(run).await?;
    let result = result(counts);
    let mut details = details(&stored.component);
    details["result"] = result["status"].clone();
    let event = AuditEventType::DirectorySynchronized;
    admin.audit(&state, org_id, event, None, details).await;
    Ok(Json(result))
}

/// `POST /user-storage/{id}/remove-imported-users`.
pub(super) async fn remove_imported(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client: ClientContext,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    admin.check_everything()?;
    find_directory(&state, realm.org_id, &id).await?;
    remove_members(&state, &admin, &realm, client, &id).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /user-storage/{id}/unlink-users`: they stay, as members of the
/// organization's own. Without a password here they need one to sign in.
pub(super) async fn unlink(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    admin.check_everything()?;
    let stored = find_directory(&state, realm.org_id, &id).await?;
    check_linked_users(&state, &admin, &realm, &id).await?;
    for link in links(&state, realm.org_id, &id).await? {
        member::sign_out(&state, &link).await?;
    }
    store(&state)?.unlink_all(realm.org_id, &id).await?;
    let mut details = details(&stored.component);
    details["unlinked"] = json!(true);
    let event = AuditEventType::ComponentUpdated;
    admin
        .audit(&state, realm.org_id, event, None, details)
        .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /user-storage/{parent}/mappers/{id}/sync?direction=`: read the
/// mapper's groups or roles.
pub(super) async fn synchronize_mapper(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, parent, id)): Path<(String, String, String)>,
    Query(query): Query<HashMap<String, String>>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let org_id = realm.org_id;
    match query.get("direction").map(String::as_str) {
        Some("fedToKeycloak") => {}
        Some("keycloakToFed") => {
            return Err(KcError::not_implemented(
                "groups and roles are never written to a directory",
            ))
        }
        _ => return Err(KcError::bad_request("Unknown direction")),
    }
    find_directory(&state, org_id, &parent).await?;
    let (mapper, _) = find(&state, org_id, &id).await?;
    if mapper.component.parent_id.as_deref() != Some(&parent) {
        return Err(not_found());
    }
    let run = {
        let (state, parent, id) = (state.clone(), parent.clone(), id.clone());
        async move { sync::run_mapper(&state, org_id, &parent, &id).await }
    };
    let result = result(finish(run).await?);
    let mut details = json!({ "componentId": parent, "mapperId": id });
    details["result"] = result["status"].clone();
    let event = AuditEventType::DirectorySynchronized;
    admin.audit(&state, org_id, event, None, details).await;
    Ok(Json(result))
}

/// `GET /user-storage/{id}/status`: how current what is known of the
/// directory's members is. Not Keycloak's.
pub(super) async fn status(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    find_directory(&state, realm.org_id, &id).await?;
    let store = store(&state)?;
    let sync = store.sync_state(realm.org_id, &id).await?;
    let sync = sync.ok_or_else(not_found)?;
    let members = store.count_links(realm.org_id, &id).await?;
    let gone = store.count_gone(realm.org_id, &id, DateTime::UNIX_EPOCH);
    let gone = gone.await?;
    let run = |last: Option<DateTime<Utc>>, failed: Option<DateTime<Utc>>| {
        let millis = |at: Option<DateTime<Utc>>| at.map(|at| at.timestamp_millis());
        json!({ "lastSuccess": millis(last), "lastFailure": millis(failed) })
    };
    let mut check = run(sync.check, sync.check_failed);
    check["ageSeconds"] = json!(sync.check_age().num_seconds());
    Ok(Json(json!({
        "id": id,
        "members": members,
        "goneMembers": gone,
        "heldRemovals": sync.held.unwrap_or(0),
        "check": check,
        "refresh": run(sync.refresh, sync.refresh_failed),
        "fullSync": run(sync.full, sync.full_failed),
        "changedUsersSync": run(sync.changed, sync.changed_failed),
    })))
}

/// `POST /user-storage/{id}/confirm-removals`: suspend the missing members
/// the last check left alone for being too many. Not Keycloak's.
pub(super) async fn confirm_removals(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_vouching()?;
    admin.check_everything()?;
    let org_id = realm.org_id;
    let stored = find_directory(&state, org_id, &id).await?;
    check_linked_users(&state, &admin, &realm, &id).await?;
    let sync = store(&state)?.sync_state(org_id, &id).await?;
    if sync.is_none_or(|sync| sync.held.is_none()) {
        return Err(KcError::conflict("there are no removals to confirm"));
    }
    let run = {
        let state = state.clone();
        async move { sync::run(&state, org_id, &id, sync::Task::Confirm).await }
    };
    let result = result(finish(run).await?);
    let mut details = details(&stored.component);
    details["confirmedRemovals"] = json!(true);
    details["result"] = result["status"].clone();
    let event = AuditEventType::DirectorySynchronized;
    admin.audit(&state, org_id, event, None, details).await;
    Ok(Json(result))
}

/// `POST /user-storage/{id}/members/{user}/release-name`: rename a member
/// the directory no longer has, so that an entry with their name can come in
/// as somebody else. Not Keycloak's.
pub(super) async fn release_name(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, user)): Path<(String, String, Uuid)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_everything()?;
    let org_id = realm.org_id;
    let link = store(&state)?.link_of(org_id, user).await?;
    let link = link.filter(|link| link.component_id == id);
    let link = link.ok_or_else(|| KcError::not_found("User not found"))?;
    if link.gone_since.is_none() {
        return Err(KcError::conflict("the directory still has this user"));
    }
    admin
        .check_user(&state, &realm, RoleHolder::User(user))
        .await?;
    let scim = &state.storage.scim;
    let current = scim.get_user(org_id, "", user).await?;
    let current = current.ok_or_else(|| KcError::not_found("User not found"))?;
    let name = format!("former-{user}");
    let document = current.provisioned.as_ref().map(|p| p.document.clone());
    let mut document = document.unwrap_or_default();
    document.remove("emails");
    let write = UserWrite {
        user_name_key: user_name_key(&name)
            .ok_or_else(|| KcError::internal("releasing a name", "not a user name"))?,
        user_name: name,
        document,
        domain: "ldap".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(None),
        account_display_name: None,
        allow_existing_account: true,
        acting_as: admin.acting_as,
        required_actions: Vec::new(),
    };
    let written = scim.update_user(org_id, user, current.revision, &write);
    written.await.map_err(|e| match e {
        ScimStoreError::RevisionMismatch => {
            KcError::conflict("the user was changed meanwhile; try again")
        }
        e => KcError::internal("releasing a name", e),
    })?;
    admin
        .audit(
            &state,
            org_id,
            AuditEventType::DirectoryNameReleased,
            Some(user),
            json!({ "componentId": id, "username": current.user_name() }),
        )
        .await;
    Ok(StatusCode::NO_CONTENT)
}
