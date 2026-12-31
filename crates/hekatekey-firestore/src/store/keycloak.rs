//! Keycloak realms, client names, client scopes, roles, composites, role
//! mappings, service accounts, and realm settings.
//!
//! Realm 1:1 settings (`realm_document`, `user_profile_config`, `mail_server`
//! with its sealed password, and `client_scopes_seeded`) live in
//! [`REALM_SETTINGS`] with zero secondary indexes, fail-closed inclusion
//! projections, and `$set`/`$unset` partial updates only.
//!
//! Client Keycloak metadata (`keycloak_client_id`, `extras`,
//! `client_scopes_initialized`) lives on [`OAUTH_CLIENTS`]; client names share
//! `Unique { kind: "client_name" }` with OAuth client ids and SAML SP entity
//! ids.
//!
//! Unbounded sets (`client_scopes`, `realm_default_scopes`,
//! `client_scope_links`, `keycloak_roles`, `keycloak_role_composites`,
//! `keycloak_role_mappings`, `service_accounts`, `service_account_groups`)
//! live in their own collections. Every write to roles, composites, mappings,
//! or service accounts bumps `authz_rev` via [`authorization_changed`], and
//! reads that decide authorization run inside [`of_one_moment!`].

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use futures_util::future::try_join;
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::keycloak_admin_roles::{
    broker_client_id, realm_management_client_id, AdminRole, BROKER, READ_TOKEN, REALM_MANAGEMENT,
};
use hekatekey_identity::keycloak_contents::NewScope;
use hekatekey_identity::keycloak_default_roles::{
    default_role_id, default_role_names, description, CONTAINED, DEFAULT_ROLE_DESCRIPTION,
    OFFLINE_ACCESS,
};
use hekatekey_identity::keycloak_storage::{
    BuiltinScope, ClientRefreshPolicy, ClientScopeRow, CredentialDates, KeycloakRealm,
    KeycloakRole, KeycloakSession, KeycloakStore, MapperContainer, MapperWrite,
    RealmDocumentMutator, RealmMailServer, RoleClaims, RoleHolder, ScopeMappings, ServiceAccount,
    SessionPage, SessionQuery, TokenConfiguration,
};
use hekatekey_identity::oauth_client::{ClientMetadata, ClientSource, NewOAuthClient};
use hekatekey_identity::protocol_mapper::{ProtocolMapper, Subject};
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::saml::name_id::persistent_attribute;
use hekatekey_identity::session::SessionRule;
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::oauth_client::{create_client, name_value};
use super::org::{authorization_changed, email_value, member_id};
use super::signing_key::{sealed_document, sealed_from};
use super::{
    in_live_org, is_live_in, keycloak_sessions, keycloak_tokens, of_one_moment, require_org,
    CLIENT_SCOPES, CLIENT_SCOPE_LINKS, CREDENTIALS, GROUPS, GROUP_MEMBERS, KEYCLOAK_ROLES,
    KEYCLOAK_ROLE_COMPOSITES, KEYCLOAK_ROLE_MAPPINGS, MEMBERSHIPS, MFA, OAUTH_CLIENTS,
    OAUTH_CLIENT_POLICIES, ORGANIZATIONS, PLATFORM_ADMINS, REALM_DEFAULT_SCOPES, REALM_SETTINGS,
    REFRESH_FAMILIES, SAML_SERVICE_PROVIDERS, SCOPE_MAPPINGS, SERVICE_ACCOUNTS,
    SERVICE_ACCOUNT_GROUPS, USERS, USER_ATTRIBUTES, USER_NOT_BEFORE,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::{hashed, Unique};
use crate::value::{json, now, uuid, uuids, Fields, IN};
use crate::work::{Job, Pending};

/// Collection owned by the SCIM store (`scim_users`), read here for account
/// ownership queries.
const SCIM_USERS_COLLECTION: &str = "scim_users";

const DELETED_BATCH: i64 = 30;

/// Clients given a scope by one transaction, with two writes each.
const LINKED_BATCH: usize = 150;

/// Claim a value this transaction found free. When another has taken it since,
/// the transaction runs again and finds the owner.
async fn claim_or_race(unique: &Unique<'_>, tx: &mut Tx, owner: &str) -> Result<(), TxError> {
    if unique.try_claim(tx, owner).await? {
        Ok(())
    } else {
        Err(TxError::Raced)
    }
}

/// Advance `authz_rev` when the organization is still present; ignores only
/// `NotFound` (e.g. during [`Job::Organization`]) and propagates every driver
/// or write-conflict error.
async fn authorization_changed_if_live(tx: &mut Tx, org_id: Uuid) -> Result<(), TxError> {
    match authorization_changed(tx, org_id).await {
        Ok(()) => Ok(()),
        Err(TxError::Answer(e)) if e.is_not_found() => Ok(()),
        Err(e) => Err(e),
    }
}

/// Fail-closed inclusion projections for [`REALM_SETTINGS`]. Non-secret reads
/// never fetch `mail_server`.
fn realm_document_projection() -> Document {
    doc! { "_id": 1, "realm_document": 1 }
}

fn user_profile_projection() -> Document {
    doc! { "_id": 1, "user_profile_config": 1 }
}

fn mail_server_projection() -> Document {
    doc! { "_id": 1, "mail_server": 1 }
}

fn scopes_seeded_projection() -> Document {
    doc! { "_id": 1, "client_scopes_seeded": 1, "client_scope_mappers_seeded": 1 }
}

/// What [`scopes_seeded`] reads as both.
fn all_scopes_seeded() -> Document {
    doc! { "client_scopes_seeded": true, "client_scope_mappers_seeded": true }
}

/// Whether a realm got the built-in client scopes, and their mappers.
fn scopes_seeded(settings: Option<&Document>) -> Result<(bool, bool), Error> {
    let Some(settings) = settings else {
        return Ok((false, false));
    };
    let is = |name| Ok::<_, Error>(settings.opt(name, Bson::as_bool)? == Some(true));
    Ok((
        is("client_scopes_seeded")?,
        is("client_scope_mappers_seeded")?,
    ))
}

fn id_only_projection() -> Document {
    doc! { "_id": 1 }
}

pub(super) fn scope_name_value<'a>(org_and_name: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "client_scope",
        value: org_and_name,
    }
}

fn service_account_client_value<'a>(client_id: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "service_account_client",
        value: client_id,
    }
}

fn service_account_username_value<'a>(org_and_username: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "service_account_username",
        value: org_and_username,
    }
}

/// Claim or release a role's unique name. Realm roles and client roles use
/// distinct prefixes (`"realm"` vs `"client"`) so no client id can collide
/// with a realm role.
async fn role_name_owner(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: Option<&str>,
    name: &str,
) -> Result<Option<String>, TxError> {
    let org = org_id.to_string();
    match client_id {
        None => {
            Unique {
                kind: "keycloak_role",
                value: &[&org, "realm", name],
            }
            .owner_in(tx)
            .await
        }
        Some(client) => {
            Unique {
                kind: "keycloak_role",
                value: &[&org, "client", client, name],
            }
            .owner_in(tx)
            .await
        }
    }
}

async fn claim_role_name(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: Option<&str>,
    name: &str,
    role_id: Uuid,
) -> Result<(), TxError> {
    let (org, owner) = (org_id.to_string(), role_id.to_string());
    match client_id {
        None => {
            claim_or_race(
                &Unique {
                    kind: "keycloak_role",
                    value: &[&org, "realm", name],
                },
                tx,
                &owner,
            )
            .await
        }
        Some(client) => {
            claim_or_race(
                &Unique {
                    kind: "keycloak_role",
                    value: &[&org, "client", client, name],
                },
                tx,
                &owner,
            )
            .await
        }
    }
}

async fn release_role_name(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: Option<&str>,
    name: &str,
    role_id: Uuid,
) -> Result<(), TxError> {
    let (org, owner) = (org_id.to_string(), role_id.to_string());
    match client_id {
        None => {
            Unique {
                kind: "keycloak_role",
                value: &[&org, "realm", name],
            }
            .release(tx, &owner)
            .await
        }
        Some(client) => {
            Unique {
                kind: "keycloak_role",
                value: &[&org, "client", client, name],
            }
            .release(tx, &owner)
            .await
        }
    }
}

fn default_scope(org_id: Uuid, scope_id: Uuid, optional: bool) -> Document {
    doc! {
        "_id": default_scope_id(org_id, scope_id),
        "org_id": uuid(org_id),
        "scope_id": uuid(scope_id),
        "optional": optional,
    }
}

fn default_scope_id(org_id: Uuid, scope_id: Uuid) -> String {
    format!("{org_id}:{scope_id}")
}

fn client_scope_link_id(client_id: &str, scope_id: Uuid) -> String {
    format!("{}:{scope_id}", hashed(&[client_id]))
}

fn client_scope_link(org_id: Uuid, client_id: &str, scope_id: Uuid, optional: bool) -> Document {
    doc! {
        "_id": client_scope_link_id(client_id, scope_id),
        "org_id": uuid(org_id),
        "client_id": client_id,
        "scope_id": uuid(scope_id),
        "optional": optional,
    }
}

fn composite_id(parent: Uuid, child: Uuid) -> String {
    format!("{parent}:{child}")
}

fn holder_parts(holder: RoleHolder) -> (&'static str, &'static str, Uuid) {
    match holder {
        RoleHolder::User(id) => ("u", "user", id),
        RoleHolder::ServiceAccount(id) => ("s", "service_account", id),
        RoleHolder::Group(id) => ("g", "group", id),
    }
}

fn role_mapping_id(holder: RoleHolder, role_id: Uuid) -> String {
    let (prefix, _, id) = holder_parts(holder);
    format!("{prefix}:{id}:{role_id}")
}

fn service_account_group_id(user_id: Uuid, group_id: Uuid) -> String {
    format!("{user_id}:{group_id}")
}

pub(super) fn no_client(client_id: &str) -> Error {
    Error::not_found("Client", client_id)
}

pub(super) fn no_scope(scope_id: Uuid) -> Error {
    Error::not_found("ClientScope", scope_id.to_string())
}

fn scope_from(document: &Document) -> Result<ClientScopeRow, Error> {
    Ok(ClientScopeRow {
        scope_id: document.uuid("_id")?,
        name: document.text("name")?,
        representation: document.json("representation")?,
    })
}

fn role_from(document: &Document) -> Result<KeycloakRole, Error> {
    Ok(KeycloakRole {
        role_id: document.uuid("_id")?,
        client_id: document.opt_text("client_id")?,
        name: document.text("name")?,
        description: document.opt_text("description")?,
        attributes: document.json("attributes")?,
    })
}

fn service_account_from(document: &Document) -> Result<ServiceAccount, Error> {
    Ok(ServiceAccount {
        user_id: document.uuid("_id")?,
        client_id: document.text("client_id")?,
        username: document.text("username")?,
        enabled: document.flag("enabled")?,
        first_name: document.opt_text("first_name")?,
        last_name: document.opt_text("last_name")?,
        attributes: document.json("attributes")?,
        created_at: document.at("created_at")?,
    })
}

fn realm_from(document: &Document) -> Result<KeycloakRealm, Error> {
    Ok(KeycloakRealm {
        org_id: document.uuid("_id")?,
        name: document.text("name")?,
        slug: document.opt_text("slug")?,
        suspended: document.opt_at("suspended_at")?.is_some(),
        tokens_not_before: document.opt_at("tokens_not_before")?,
    })
}

fn mail_server_from(document: &Document) -> Result<Option<RealmMailServer>, Error> {
    let Some(mail) = document.opt("mail_server", |v| v.as_document().cloned())? else {
        return Ok(None);
    };
    let fields: Map<String, Value> = mail.json("fields")?;
    let password = mail
        .opt("password", |v| v.as_document().cloned())?
        .as_ref()
        .map(sealed_from)
        .transpose()?;
    Ok(Some(RealmMailServer { fields, password }))
}

/// Apply a partial `$set` / `$unset` update to [`REALM_SETTINGS`] inside `tx`,
/// inserting the document if absent without overwriting sibling fields.
pub(super) async fn add_composite_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    parent: Uuid,
    child: Uuid,
) -> Result<(), TxError> {
    let id = composite_id(parent, child);
    tx.put(
        KEYCLOAK_ROLE_COMPOSITES,
        &id,
        doc! {
            "_id": &id,
            "org_id": uuid(org_id),
            "parent_id": uuid(parent),
            "child_id": uuid(child),
        },
    )
    .await
}

pub(super) async fn update_realm_settings(
    tx: &mut Tx,
    org_id: Uuid,
    set: Document,
    unset: Option<Document>,
) -> Result<(), TxError> {
    let mut set = set;
    set.insert("updated_at", micros(now()));
    let existing = tx
        .find(REALM_SETTINGS, doc! { "_id": uuid(org_id) })
        .await?
        .is_some();
    if existing {
        let mut update = doc! { "$set": set };
        if let Some(unset) = unset {
            update.insert("$unset", unset);
        }
        tx.update(REALM_SETTINGS, uuid(org_id), update).await?;
    } else if unset.is_none() {
        let mut document = set;
        document.insert("_id", uuid(org_id));
        tx.insert_missing(REALM_SETTINGS, document).await?;
    }
    Ok(())
}

pub(super) async fn set_realm_mail_server_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    mail: Option<&RealmMailServer>,
) -> Result<(), TxError> {
    match mail {
        Some(mail) => {
            let fields = json(&Value::Object(mail.fields.clone()))?;
            let password = mail
                .password
                .as_ref()
                .map(sealed_document)
                .map(bson::Bson::Document)
                .unwrap_or(bson::Bson::Null);
            update_realm_settings(
                tx,
                org_id,
                doc! { "mail_server": { "fields": fields, "password": password } },
                None,
            )
            .await
        }
        None => update_realm_settings(tx, org_id, doc! {}, Some(doc! { "mail_server": "" })).await,
    }
}

/// Seed `realm-management` and its built-in admin roles inside `tx`, returning
/// the map of role name -> role id.
pub(super) async fn seed_realm_management_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
) -> Result<BTreeMap<&'static str, Uuid>, TxError> {
    let client_id = realm_management_client_id(org_id);
    let empty_attrs = json(&Value::Object(Map::new()))?;
    ensure_roles_client(tx, org_id, &client_id, REALM_MANAGEMENT).await?;
    let at = micros(now());
    let mut ids: BTreeMap<&'static str, Uuid> = BTreeMap::new();
    let mut present = HashSet::with_capacity(AdminRole::ALL.len());
    for role in AdminRole::ALL {
        let role_id = role.id(org_id);
        if tx
            .find(KEYCLOAK_ROLES, doc! { "_id": uuid(role_id) })
            .await?
            .is_some()
        {
            present.insert(role_id);
            ids.insert(role.name(), role_id);
        } else if let Some(owner) =
            role_name_owner(tx, org_id, Some(&client_id), role.name()).await?
        {
            let existing_id = Uuid::parse_str(&owner)
                .map_err(|_| Error::Database("the owner of a unique keycloak_role".into()))?;
            present.insert(existing_id);
            ids.insert(role.name(), existing_id);
        } else {
            claim_role_name(tx, org_id, Some(&client_id), role.name(), role_id).await?;
            tx.insert_missing(
                KEYCLOAK_ROLES,
                doc! {
                    "_id": uuid(role_id),
                    "org_id": uuid(org_id),
                    "client_id": &client_id,
                    "name": role.name(),
                    "description": format!("${{role_{}}}", role.name()),
                    "attributes": &empty_attrs,
                    "instance_id": uuid(Uuid::new_v4()),
                    "created_at": at,
                },
            )
            .await?;
            present.insert(role_id);
            ids.insert(role.name(), role_id);
        }
    }
    for role in AdminRole::ALL {
        let role_id = role.id(org_id);
        if !present.contains(&role_id) {
            continue;
        }
        for child in role.composites() {
            let child_id = child.id(org_id);
            if !present.contains(&child_id) {
                continue;
            }
            let id = composite_id(role_id, child_id);
            tx.put(
                KEYCLOAK_ROLE_COMPOSITES,
                &id,
                doc! {
                    "_id": &id,
                    "org_id": uuid(org_id),
                    "parent_id": uuid(role_id),
                    "child_id": uuid(child_id),
                },
            )
            .await?;
        }
    }
    Ok(ids)
}

/// Look up the Hekatekey `client_id` for a Keycloak `clientId` inside `tx`.
pub(super) async fn hekatekey_client_id_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    keycloak_client_id: &str,
) -> Result<Option<String>, TxError> {
    let org = org_id.to_string();
    let val = [org.as_str(), keycloak_client_id];
    let Some(owner) = name_value(&val).owner_in(tx).await? else {
        return Ok(None);
    };
    let own = doc! { "_id": &owner, "org_id": uuid(org_id) };
    let Some(client) = tx.find(OAUTH_CLIENTS, own).await? else {
        return Ok(None);
    };
    // The name may also be the id of a client that Keycloak's API never named.
    let named = client.opt_text("keycloak_client_id")?;
    Ok((named.as_deref() == Some(keycloak_client_id)).then_some(owner))
}

/// Bind `keycloak_client_id` to `client_id` inside `tx`. Returns `false` if
/// another client in `org_id` (including a SAML SP or unaliased OAuth client)
/// already holds that name.
pub(super) async fn set_keycloak_client_id_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    keycloak_client_id: &str,
    client_id: &str,
) -> Result<bool, TxError> {
    let Some(client) = tx
        .find(
            OAUTH_CLIENTS,
            doc! { "_id": client_id, "org_id": uuid(org_id) },
        )
        .await?
    else {
        return Ok(false);
    };
    let old = client.opt_text("keycloak_client_id")?;
    if old.as_deref() == Some(keycloak_client_id) {
        return Ok(true);
    }
    let org = org_id.to_string();
    let new_val = [org.as_str(), keycloak_client_id];
    let new_name = name_value(&new_val);
    match new_name.owner_in(tx).await? {
        Some(owner) if owner != client_id => return Ok(false),
        Some(_) => {}
        None => {
            if !new_name.try_claim(tx, client_id).await? {
                return Ok(false);
            }
        }
    }
    let previous = old.as_deref().unwrap_or(client_id);
    if previous != keycloak_client_id {
        let old_val = [org.as_str(), previous];
        let old_name = name_value(&old_val);
        if old_name.owner_in(tx).await?.as_deref() == Some(client_id) {
            old_name.release(tx, client_id).await?;
        }
    }
    tx.update(
        OAUTH_CLIENTS,
        client_id,
        doc! { "$set": { "keycloak_client_id": keycloak_client_id } },
    )
    .await?;
    Ok(true)
}

/// Upsert a Keycloak role inside `tx`, returning its `role_id`.
pub(super) async fn upsert_role_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: Option<&str>,
    name: &str,
    description: Option<&str>,
    attributes: &Value,
) -> Result<Uuid, TxError> {
    let encoded_attrs = json(attributes)?;
    if let Some(owner) = role_name_owner(tx, org_id, client_id, name).await? {
        let role_id = Uuid::parse_str(&owner)
            .map_err(|_| Error::Database("the owner of a unique keycloak_role".into()))?;
        tx.update(
            KEYCLOAK_ROLES,
            uuid(role_id),
            doc! { "$set": { "description": description, "attributes": &encoded_attrs } },
        )
        .await?;
        return Ok(role_id);
    }
    let role_id = Uuid::now_v7();
    claim_role_name(tx, org_id, client_id, name, role_id).await?;
    tx.insert_missing(
        KEYCLOAK_ROLES,
        doc! {
            "_id": uuid(role_id),
            "org_id": uuid(org_id),
            "client_id": client_id,
            "name": name,
            "description": description,
            "attributes": &encoded_attrs,
            "instance_id": uuid(Uuid::new_v4()),
            "created_at": micros(now()),
        },
    )
    .await?;
    Ok(role_id)
}

/// Replace all composite children of `parent_id` inside `tx`.
pub(super) async fn replace_role_composites_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    parent_id: Uuid,
    children: &[Uuid],
) -> Result<(), TxError> {
    tx.delete(
        KEYCLOAK_ROLE_COMPOSITES,
        doc! { "org_id": uuid(org_id), "parent_id": uuid(parent_id) },
    )
    .await?;
    for &child_id in children {
        if child_id == parent_id {
            continue;
        }
        let id = composite_id(parent_id, child_id);
        tx.put(
            KEYCLOAK_ROLE_COMPOSITES,
            &id,
            doc! {
                "_id": &id,
                "org_id": uuid(org_id),
                "parent_id": uuid(parent_id),
                "child_id": uuid(child_id),
            },
        )
        .await?;
    }
    Ok(())
}

/// Add a role mapping inside `tx` (idempotent).
pub(super) async fn put_role_mapping_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    holder: RoleHolder,
    role_id: Uuid,
) -> Result<(), TxError> {
    let (_, kind, holder_id) = holder_parts(holder);
    let id = role_mapping_id(holder, role_id);
    tx.put(
        KEYCLOAK_ROLE_MAPPINGS,
        &id,
        doc! {
            "_id": &id,
            "org_id": uuid(org_id),
            "holder_kind": kind,
            "holder_id": uuid(holder_id),
            "role_id": uuid(role_id),
        },
    )
    .await
}

/// Find the service account of `client_id` inside `tx`.
pub(super) async fn service_account_of_client_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<Option<ServiceAccount>, TxError> {
    let val = [client_id];
    let Some(owner) = service_account_client_value(&val).owner_in(tx).await? else {
        return Ok(None);
    };
    let user_id = Uuid::parse_str(&owner)
        .map_err(|_| Error::Database("the owner of a unique service_account_client".into()))?;
    let Some(doc) = tx
        .find(
            SERVICE_ACCOUNTS,
            doc! { "_id": uuid(user_id), "org_id": uuid(org_id) },
        )
        .await?
    else {
        return Ok(None);
    };
    Ok(Some(service_account_from(&doc)?))
}

/// The service account called `username` in `org_id`.
pub(super) async fn service_account_by_username_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    username: &str,
) -> Result<Option<Uuid>, TxError> {
    let org = org_id.to_string();
    let val = [org.as_str(), username];
    let owner = service_account_username_value(&val).owner_in(tx).await?;
    Ok(owner.and_then(|owner| Uuid::parse_str(&owner).ok()))
}

/// Create a service account inside `tx`.
pub(super) async fn create_service_account_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    account: &ServiceAccount,
) -> Result<(), TxError> {
    let attributes = json(&account.attributes)?;
    let owner = account.user_id.to_string();
    let org = org_id.to_string();
    claim_or_race(
        &service_account_client_value(&[account.client_id.as_str()]),
        tx,
        &owner,
    )
    .await?;
    claim_or_race(
        &service_account_username_value(&[org.as_str(), account.username.as_str()]),
        tx,
        &owner,
    )
    .await?;
    tx.insert_missing(
        SERVICE_ACCOUNTS,
        doc! {
            "_id": uuid(account.user_id),
            "org_id": uuid(org_id),
            "client_id": &account.client_id,
            "username": &account.username,
            "enabled": account.enabled,
            "first_name": &account.first_name,
            "last_name": &account.last_name,
            "attributes": &attributes,
            "instance_id": uuid(Uuid::new_v4()),
            "created_at": micros(account.created_at),
        },
    )
    .await
}

/// Update a service account inside `tx`.
pub(super) async fn update_service_account_in_tx(
    tx: &mut Tx,
    account: &ServiceAccount,
) -> Result<(), TxError> {
    let attributes = json(&account.attributes)?;
    tx.update(
        SERVICE_ACCOUNTS,
        uuid(account.user_id),
        doc! {
            "$set": {
                "enabled": account.enabled,
                "first_name": &account.first_name,
                "last_name": &account.last_name,
                "attributes": &attributes,
            }
        },
    )
    .await?;
    Ok(())
}

/// Add a service account to a group inside `tx`.
pub(super) async fn add_service_account_group_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    group_id: Uuid,
) -> Result<(), TxError> {
    let id = service_account_group_id(user_id, group_id);
    tx.put(
        SERVICE_ACCOUNT_GROUPS,
        &id,
        doc! {
            "_id": &id,
            "org_id": uuid(org_id),
            "user_id": uuid(user_id),
            "group_id": uuid(group_id),
        },
    )
    .await
}

/// Delete a role by `role_id` inside `tx`, returning `true` if deleted.
pub(super) async fn delete_role_by_id_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    role_id: Uuid,
) -> Result<bool, TxError> {
    let Some(role) = tx
        .find(
            KEYCLOAK_ROLES,
            doc! { "_id": uuid(role_id), "org_id": uuid(org_id) },
        )
        .await?
    else {
        return Ok(false);
    };
    delete_role_in(tx, org_id, &role).await?;
    Ok(true)
}

/// Write the client scopes of a new realm, which gets no built-in ones.
/// Returns their ids by name.
pub(super) async fn write_realm_scopes_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    scopes: &[NewScope],
) -> Result<HashMap<String, Uuid>, TxError> {
    update_realm_settings(tx, org_id, all_scopes_seeded(), None).await?;
    let mut ids = HashMap::new();
    for scope in scopes {
        tx.part();
        let scope_id = Uuid::now_v7();
        insert_scope_in(tx, org_id, scope_id, &scope.name, &scope.representation).await?;
        let container = MapperContainer::Scope(scope_id);
        keycloak_tokens::insert_missing_mappers(tx, org_id, &container, &scope.mappers).await?;
        if let Some(optional) = scope.optional {
            let default = default_scope(org_id, scope_id, optional);
            tx.insert_missing(REALM_DEFAULT_SCOPES, default).await?;
        }
        ids.insert(scope.name.clone(), scope_id);
    }
    Ok(ids)
}

/// Create a client scope whose name is free.
async fn insert_scope_in(
    tx: &mut Tx,
    org_id: Uuid,
    scope_id: Uuid,
    name: &str,
    representation: &Value,
) -> Result<(), TxError> {
    let org = org_id.to_string();
    let value = [org.as_str(), name];
    claim_or_race(&scope_name_value(&value), tx, &scope_id.to_string()).await?;
    let scope = doc! {
        "_id": uuid(scope_id),
        "org_id": uuid(org_id),
        "name": name,
        "representation": json(representation)?,
        "instance_id": uuid(Uuid::new_v4()),
        "created_at": micros(now()),
    };
    tx.insert_missing(CLIENT_SCOPES, scope).await
}

/// Create the client scope `scope_id`, or replace its representation.
pub(super) async fn put_scope_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    scope_id: Uuid,
    name: &str,
    representation: &Value,
) -> Result<(), TxError> {
    let changed = doc! { "$set": { "representation": json(representation)? } };
    if tx.update(CLIENT_SCOPES, uuid(scope_id), changed).await? {
        return Ok(());
    }
    insert_scope_in(tx, org_id, scope_id, name, representation).await
}

/// The realm's client scopes, by name.
pub(super) async fn scope_ids_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
) -> Result<HashMap<String, Uuid>, TxError> {
    let scopes = tx
        .list(CLIENT_SCOPES, doc! { "org_id": uuid(org_id) })
        .await?;
    let ids = scopes
        .iter()
        .map(|scope| Ok((scope.text("name")?, scope.uuid("_id")?)));
    Ok(ids.collect::<Result<_, Error>>()?)
}

/// Give the realm the built-in client scopes, or those it has their mappers,
/// unless it was done.
pub(super) async fn seed_client_scopes_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    builtins: &[BuiltinScope],
) -> Result<(), TxError> {
    let own = doc! { "_id": uuid(org_id) };
    let settings = tx
        .list_projected(REALM_SETTINGS, own, scopes_seeded_projection())
        .await?;
    let (scopes, mappers) = scopes_seeded(settings.first())?;
    if mappers {
        return Ok(());
    }
    update_realm_settings(tx, org_id, all_scopes_seeded(), None).await?;
    let org = org_id.to_string();
    for scope in builtins {
        let value = [org.as_str(), scope.name];
        let owner = scope_name_value(&value).owner_in(tx).await?;
        let scope_id = match owner {
            // The realm got its scopes before they had mappers.
            Some(owner) if scopes => Uuid::parse_str(&owner)
                .map_err(|_| Error::Database("the owner of a unique client_scope".into()))?,
            None if !scopes => {
                let scope_id = Uuid::now_v7();
                insert_scope_in(tx, org_id, scope_id, scope.name, &scope.representation).await?;
                if let Some(optional) = scope.optional {
                    let default = default_scope(org_id, scope_id, optional);
                    let id = default_scope_id(org_id, scope_id);
                    tx.put(REALM_DEFAULT_SCOPES, &id, default).await?;
                }
                scope_id
            }
            _ => continue,
        };
        let container = MapperContainer::Scope(scope_id);
        keycloak_tokens::insert_missing_mappers(tx, org_id, &container, &scope.mappers).await?;
    }
    Ok(())
}

/// As [`FirestoreKeycloakStore::link_service_accounts`], within a plan. Before the
/// part that seeds the realm: one stopped halfway starts again.
pub(super) async fn link_service_accounts_in_tx(tx: &mut Tx, org_id: Uuid) -> Result<(), TxError> {
    let own = doc! { "_id": uuid(org_id) };
    let settings = tx
        .list_projected(REALM_SETTINGS, own, scopes_seeded_projection())
        .await?;
    if scopes_seeded(settings.first())? != (true, false) {
        return Ok(());
    }
    let clients = tx
        .list(OAUTH_CLIENTS, doc! { "org_id": uuid(org_id) })
        .await?;
    for client_id in with_service_account(&clients)? {
        tx.part();
        link_service_account_scope(tx, org_id, &[client_id]).await?;
    }
    Ok(())
}

/// The clients that got their scopes already and have a service account.
fn with_service_account(clients: &[Document]) -> Result<Vec<String>, Error> {
    let mut ids = Vec::new();
    for client in clients {
        if keycloak_tokens::has_own_scopes(client)? && keycloak_tokens::has_service_account(client)?
        {
            ids.push(client.text("_id")?);
        }
    }
    Ok(ids)
}

async fn link_service_account_scope(
    tx: &mut Tx,
    org_id: Uuid,
    client_ids: &[String],
) -> Result<(), TxError> {
    let org = org_id.to_string();
    let name = [org.as_str(), keycloak_tokens::SERVICE_ACCOUNT_SCOPE];
    let Some(owner) = scope_name_value(&name).owner_in(tx).await? else {
        return Ok(());
    };
    let scope_id = Uuid::parse_str(&owner)
        .map_err(|_| Error::Database("the owner of a unique client_scope".into()))?;
    if !tx.touch(CLIENT_SCOPES, uuid(scope_id)).await? {
        return Ok(());
    }
    for client_id in client_ids {
        let id = client_scope_link_id(client_id, scope_id);
        let linked = tx.find(CLIENT_SCOPE_LINKS, doc! { "_id": &id }).await?;
        // A client deleted since is not given one.
        if linked.is_none() && tx.touch(OAUTH_CLIENTS, client_id.as_str()).await? {
            let link = client_scope_link(org_id, client_id, scope_id, false);
            tx.insert_missing(CLIENT_SCOPE_LINKS, link).await?;
        }
    }
    Ok(())
}

/// What the scopes of a client, or of the realm's new clients, are to be:
/// written in two steps, so that no client has a scope as it was with what it
/// gets, nor one it loses as it is to be.
pub(super) struct ScopeLinks {
    collection: &'static str,
    /// Which documents are those of the client or realm.
    own: Document,
    wanted: Vec<Document>,
}

impl ScopeLinks {
    pub(super) fn of_client(org_id: Uuid, client_id: &str, scopes: &[(Uuid, bool)]) -> Self {
        let scopes = scopes.iter();
        Self {
            collection: CLIENT_SCOPE_LINKS,
            own: doc! { "org_id": uuid(org_id), "client_id": client_id },
            wanted: scopes
                .map(|&(id, optional)| client_scope_link(org_id, client_id, id, optional))
                .collect(),
        }
    }

    pub(super) fn of_realm(org_id: Uuid, scopes: &[(Uuid, bool)]) -> Self {
        let scopes = scopes.iter();
        Self {
            collection: REALM_DEFAULT_SCOPES,
            own: doc! { "org_id": uuid(org_id) },
            wanted: scopes
                .map(|&(id, optional)| default_scope(org_id, id, optional))
                .collect(),
        }
    }

    /// Take away what is not wanted, and make optional what is to be.
    pub(super) async fn narrow(&self, tx: &mut Tx) -> Result<(), TxError> {
        for present in tx.list(self.collection, self.own.clone()).await? {
            let id = present.text("_id")?;
            let wanted = self
                .wanted
                .iter()
                .find(|w| w.get("_id") == present.get("_id"));
            match wanted {
                None => {
                    tx.delete(self.collection, doc! { "_id": &id }).await?;
                }
                Some(wanted) if wanted.flag("optional")? && !present.flag("optional")? => {
                    tx.put(self.collection, &id, wanted.clone()).await?;
                }
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// Add the rest, once the scopes are as they are to be.
    pub(super) async fn complete(&self, tx: &mut Tx) -> Result<(), TxError> {
        for wanted in &self.wanted {
            let id = wanted.text("_id")?;
            let present = tx.find(self.collection, doc! { "_id": &id }).await?;
            let present = present.map(|link| link.flag("optional")).transpose()?;
            if present != Some(wanted.flag("optional")?) {
                tx.put(self.collection, &id, wanted.clone()).await?;
            }
        }
        Ok(())
    }
}

/// Mark a client as having scopes of its own, whichever they are.
pub(super) async fn has_own_scopes_in_tx(tx: &mut Tx, client_id: &str) -> Result<(), TxError> {
    let own = doc! { "$set": { "client_scopes_initialized": true } };
    tx.update(OAUTH_CLIENTS, client_id, own).await?;
    Ok(())
}

/// Take away the roles in `parent_id` that are not in `children`.
pub(super) async fn narrow_role_composites_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    parent_id: Uuid,
    children: &[Uuid],
) -> Result<(), TxError> {
    let own = doc! { "org_id": uuid(org_id), "parent_id": uuid(parent_id) };
    for composite in tx.list(KEYCLOAK_ROLE_COMPOSITES, own).await? {
        if !children.contains(&composite.uuid("child_id")?) {
            let id = composite.text("_id")?;
            tx.delete(KEYCLOAK_ROLE_COMPOSITES, doc! { "_id": id })
                .await?;
        }
    }
    Ok(())
}

/// Delete a role document and its unique key, composites, and role mappings
/// inside `tx`.
async fn delete_role_in(tx: &mut Tx, org_id: Uuid, role: &Document) -> Result<(), TxError> {
    let role_id = role.uuid("_id")?;
    let client_id = role.opt_text("client_id")?;
    let name = role.text("name")?;
    release_role_name(tx, org_id, client_id.as_deref(), &name, role_id).await?;
    tx.delete(KEYCLOAK_ROLES, doc! { "_id": uuid(role_id) })
        .await?;
    tx.delete(
        KEYCLOAK_ROLE_COMPOSITES,
        doc! { "parent_id": uuid(role_id) },
    )
    .await?;
    tx.delete(KEYCLOAK_ROLE_COMPOSITES, doc! { "child_id": uuid(role_id) })
        .await?;
    tx.delete(
        KEYCLOAK_ROLE_MAPPINGS,
        doc! { "org_id": uuid(org_id), "role_id": uuid(role_id) },
    )
    .await?;
    tx.delete(
        SCOPE_MAPPINGS,
        doc! { "org_id": uuid(org_id), "role_id": uuid(role_id) },
    )
    .await?;
    Ok(())
}

/// Delete a service account document and its unique keys, group memberships,
/// and role mappings inside `tx`.
async fn delete_service_account_in(
    tx: &mut Tx,
    org_id: Uuid,
    account: &Document,
) -> Result<(), TxError> {
    let user_id = account.uuid("_id")?;
    let client_id = account.text("client_id")?;
    let username = account.text("username")?;
    let (org, owner) = (org_id.to_string(), user_id.to_string());
    service_account_client_value(&[&client_id])
        .release(tx, &owner)
        .await?;
    service_account_username_value(&[&org, &username])
        .release(tx, &owner)
        .await?;
    tx.delete(SERVICE_ACCOUNTS, doc! { "_id": uuid(user_id) })
        .await?;
    tx.delete(
        SERVICE_ACCOUNT_GROUPS,
        doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) },
    )
    .await?;
    tx.delete(
        KEYCLOAK_ROLE_MAPPINGS,
        doc! {
            "org_id": uuid(org_id),
            "holder_kind": "service_account",
            "holder_id": uuid(user_id),
        },
    )
    .await?;
    Ok(())
}

/// Delete a client's service account, if it has one, bumping `authz_rev` when
/// the organization still exists. Returns whether one was deleted.
pub(crate) async fn delete_client_service_account(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<bool, TxError> {
    let Some(owner) = service_account_client_value(&[client_id])
        .owner_in(tx)
        .await?
    else {
        return Ok(false);
    };
    let user_id = Uuid::parse_str(&owner)
        .map_err(|_| Error::Database("the owner of a unique service_account_client".into()))?;
    let Some(account) = tx
        .find(
            SERVICE_ACCOUNTS,
            doc! { "_id": uuid(user_id), "org_id": uuid(org_id) },
        )
        .await?
    else {
        return Ok(false);
    };
    delete_service_account_in(tx, org_id, &account).await?;
    authorization_changed_if_live(tx, org_id).await?;
    Ok(true)
}

/// Delete every role belonging to `client_id` (OAuth client id or
/// `"saml:<sp_id>"`) inside `tx`. Returns whether any role was deleted.
pub(crate) async fn delete_client_roles(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<bool, TxError> {
    let roles = tx
        .list(
            KEYCLOAK_ROLES,
            doc! { "org_id": uuid(org_id), "client_id": client_id },
        )
        .await?;
    if roles.is_empty() {
        return Ok(false);
    }
    for role in &roles {
        delete_role_in(tx, org_id, role).await?;
    }
    authorization_changed_if_live(tx, org_id).await?;
    Ok(true)
}

/// Delete all Keycloak records owned by an OAuth client inside the transaction
/// that deletes the client.
pub(crate) async fn delete_client_data(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<(), TxError> {
    delete_client_service_account(tx, org_id, client_id).await?;
    tx.delete(
        CLIENT_SCOPE_LINKS,
        doc! { "org_id": uuid(org_id), "client_id": client_id },
    )
    .await?;
    let container = MapperContainer::Client(client_id.to_string());
    keycloak_tokens::delete_of(tx, org_id, &container).await?;
    delete_client_roles(tx, org_id, client_id).await?;
    Ok(())
}

/// Delete client scopes, roles, and service accounts of a deleted organization
/// while releasing their `unique` documents, for [`Job::Organization`].
pub(crate) async fn delete_org_keycloak(
    db: &Db,
    org_id: Uuid,
    work: &Pending,
) -> Result<(), Error> {
    // 1. Client scopes.
    loop {
        let batch: Vec<Document> = db
            .collection::<Document>(CLIENT_SCOPES)
            .find(doc! { "org_id": uuid(org_id) })
            .projection(id_only_projection())
            .limit(DELETED_BATCH)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        if batch.is_empty() {
            break;
        }
        let ids: Vec<Uuid> = batch
            .iter()
            .map(|doc| doc.uuid("_id"))
            .collect::<Result<_, _>>()?;
        transaction!(db, |tx| {
            work.require(tx).await?;
            let org = org_id.to_string();
            for scope_id in &ids {
                if let Some(scope) = tx
                    .find(CLIENT_SCOPES, doc! { "_id": uuid(*scope_id) })
                    .await?
                {
                    let name = scope.text("name")?;
                    scope_name_value(&[&org, &name])
                        .release(tx, &scope_id.to_string())
                        .await?;
                    tx.delete(CLIENT_SCOPES, doc! { "_id": uuid(*scope_id) })
                        .await?;
                }
            }
            Ok(())
        })?;
    }
    // 2. Roles (child composites and mappings are swept in bounded batches by
    // `Job::Organization`).
    loop {
        let batch: Vec<Document> = db
            .collection::<Document>(KEYCLOAK_ROLES)
            .find(doc! { "org_id": uuid(org_id) })
            .projection(id_only_projection())
            .limit(DELETED_BATCH)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        if batch.is_empty() {
            break;
        }
        let ids: Vec<Uuid> = batch
            .iter()
            .map(|doc| doc.uuid("_id"))
            .collect::<Result<_, _>>()?;
        transaction!(db, |tx| {
            work.require(tx).await?;
            for role_id in &ids {
                if let Some(role) = tx
                    .find(KEYCLOAK_ROLES, doc! { "_id": uuid(*role_id) })
                    .await?
                {
                    let client_id = role.opt_text("client_id")?;
                    let name = role.text("name")?;
                    release_role_name(tx, org_id, client_id.as_deref(), &name, *role_id).await?;
                    tx.delete(KEYCLOAK_ROLES, doc! { "_id": uuid(*role_id) })
                        .await?;
                }
            }
            Ok(())
        })?;
    }
    // 3. Service accounts (child group links and role mappings are swept in
    // bounded batches by `Job::Organization`).
    loop {
        let batch: Vec<Document> = db
            .collection::<Document>(SERVICE_ACCOUNTS)
            .find(doc! { "org_id": uuid(org_id) })
            .projection(id_only_projection())
            .limit(DELETED_BATCH)
            .await
            .map_err(db_error)?
            .try_collect()
            .await
            .map_err(db_error)?;
        if batch.is_empty() {
            break;
        }
        let ids: Vec<Uuid> = batch
            .iter()
            .map(|doc| doc.uuid("_id"))
            .collect::<Result<_, _>>()?;
        transaction!(db, |tx| {
            work.require(tx).await?;
            let org = org_id.to_string();
            for user_id in &ids {
                if let Some(account) = tx
                    .find(SERVICE_ACCOUNTS, doc! { "_id": uuid(*user_id) })
                    .await?
                {
                    let client_id = account.text("client_id")?;
                    let username = account.text("username")?;
                    let owner = user_id.to_string();
                    service_account_client_value(&[client_id.as_str()])
                        .release(tx, &owner)
                        .await?;
                    service_account_username_value(&[org.as_str(), username.as_str()])
                        .release(tx, &owner)
                        .await?;
                    tx.delete(SERVICE_ACCOUNTS, doc! { "_id": uuid(*user_id) })
                        .await?;
                }
            }
            Ok(())
        })?;
    }
    Ok(())
}

/// Ensure the bearer-only client used to hold built-in realm roles exists in
/// `org_id` and carries Keycloak client name `name`.
async fn ensure_roles_client(
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
    name: &str,
) -> Result<(), TxError> {
    let org = org_id.to_string();
    match tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await? {
        Some(existing) => {
            if existing.uuid("org_id")? != org_id {
                return Err(no_client(client_id).into());
            }
        }
        None => {
            let metadata = ClientMetadata::from_json(&json!({
                "client_name": format!("${{client_{name}}}"),
                "grant_types": [],
                "response_types": [],
                "token_endpoint_auth_method": "client_secret_basic"
            }))
            .map_err(|e| Error::Internal(format!("the {name} client: {}", e.description)))?;
            let new = NewOAuthClient {
                client_id: client_id.to_string(),
                org_id,
                metadata,
                source: ClientSource::Admin,
                secret_hash: None,
                sealed_secret: None,
                secret_expires_at: None,
                registration_token_hash: None,
                created_by: None,
            };
            create_client(tx, &new).await?;
        }
    }
    let client = tx
        .find(OAUTH_CLIENTS, doc! { "_id": client_id })
        .await?
        .ok_or_else(|| no_client(client_id))?;
    let old_name = client.opt_text("keycloak_client_id")?;
    if old_name.as_deref() != Some(name) {
        let value = [org.as_str(), name];
        match name_value(&value).owner_in(tx).await? {
            Some(owner) if owner != client_id => {
                // Another client already owns this name (matches ON CONFLICT DO NOTHING);
                // never record `keycloak_client_id` without holding the Unique entry.
                return Ok(());
            }
            Some(_) => {}
            None => {
                claim_or_race(&name_value(&value), tx, client_id).await?;
            }
        }
        let previous = old_name.as_deref().unwrap_or(client_id);
        if previous != name {
            let old_val = [org.as_str(), previous];
            let prev_name = name_value(&old_val);
            if prev_name.owner_in(tx).await?.as_deref() == Some(client_id) {
                prev_name.release(tx, client_id).await?;
            }
        }
        tx.update(
            OAUTH_CLIENTS,
            client_id,
            doc! { "$set": { "keycloak_client_id": name } },
        )
        .await?;
    }
    Ok(())
}

/// Whether a member or a service account holds the realm's default role: it
/// does unless it was taken from it.
fn holds_default_role(holder: &Document) -> bool {
    holder.get_bool("default_role").unwrap_or(true)
}

/// Create the realm role `name` with `role_id`; the caller found its name
/// free.
async fn insert_realm_role(
    tx: &mut Tx,
    org_id: Uuid,
    role_id: Uuid,
    name: &str,
    description: &str,
) -> Result<(), TxError> {
    claim_role_name(tx, org_id, None, name, role_id).await?;
    tx.insert_missing(
        KEYCLOAK_ROLES,
        doc! {
            "_id": uuid(role_id),
            "org_id": uuid(org_id),
            "client_id": Bson::Null,
            "name": name,
            "description": description,
            "attributes": json(&Value::Object(Map::new()))?,
            "instance_id": uuid(Uuid::new_v4()),
            "created_at": micros(now()),
        },
    )
    .await?;
    Ok(())
}

/// Give the realm its default role, unless it has it.
pub(super) async fn seed_default_roles_in(tx: &mut Tx, org_id: Uuid) -> Result<(), TxError> {
    let id = default_role_id(org_id);
    let own = doc! { "_id": uuid(id) };
    if tx.find(KEYCLOAK_ROLES, own).await?.is_some() {
        return Ok(());
    }
    authorization_changed(tx, org_id).await?;
    let org = tx
        .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
        .await?
        .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))?;
    let realm = org.opt_text("slug")?.unwrap_or_else(|| org_id.to_string());
    let role_of = |owner: String| {
        Uuid::parse_str(&owner)
            .map_err(|_| Error::Database("the owner of a unique keycloak_role".into()))
    };
    let mut contained = Vec::with_capacity(CONTAINED.len());
    let mut offline = None;
    for name in CONTAINED {
        let role_id = match role_name_owner(tx, org_id, None, name).await? {
            Some(owner) => {
                let role_id = role_of(owner)?;
                // One an administrator made before, and that gives more, is
                // not everyone's.
                let more = doc! { "org_id": uuid(org_id), "parent_id": uuid(role_id) };
                if tx.find(KEYCLOAK_ROLE_COMPOSITES, more).await?.is_none() {
                    contained.push(role_id);
                }
                role_id
            }
            None => {
                let role_id = Uuid::now_v7();
                insert_realm_role(tx, org_id, role_id, name, &description(name)).await?;
                contained.push(role_id);
                role_id
            }
        };
        if name == OFFLINE_ACCESS {
            offline = Some(role_id);
        }
    }
    for name in default_role_names(&realm) {
        if role_name_owner(tx, org_id, None, &name).await?.is_none() {
            insert_realm_role(tx, org_id, id, &name, DEFAULT_ROLE_DESCRIPTION).await?;
            break;
        }
    }
    for child in contained {
        let edge = composite_id(id, child);
        tx.put(
            KEYCLOAK_ROLE_COMPOSITES,
            &edge,
            doc! {
                "_id": &edge,
                "org_id": uuid(org_id),
                "parent_id": uuid(id),
                "child_id": uuid(child),
            },
        )
        .await?;
    }
    let org = org_id.to_string();
    let scope = [org.as_str(), OFFLINE_ACCESS];
    let scope = scope_name_value(&scope).owner_in(tx).await?;
    if let (Some(scope), Some(role_id)) = (scope, offline) {
        let scope = Uuid::parse_str(&scope)
            .map_err(|_| Error::Database("the owner of a unique client_scope".into()))?;
        keycloak_tokens::map_first_role(tx, org_id, scope, role_id).await?;
    }
    Ok(())
}

/// Expand the role ids held by `user_id` (a member or a service account) in
/// `org_id`, inside a snapshot transaction guarded by [`of_one_moment!`].
pub(super) async fn expand_roles_in(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<KeycloakRole>, TxError> {
    let org_b = uuid(org_id);
    let user_b = uuid(user_id);
    // 0. Confirm holder liveness: a deleted user, membership, or service
    // account must stop granting roles immediately, before async cleanup jobs.
    let member = tx
        .find(MEMBERSHIPS, doc! { "_id": member_id(org_id, user_id) })
        .await?;
    let is_live_member =
        member.is_some() && tx.find(USERS, doc! { "_id": &user_b }).await?.is_some();
    let account = tx
        .find(SERVICE_ACCOUNTS, doc! { "_id": &user_b, "org_id": &org_b })
        .await?;
    let is_live_sa = match &account {
        Some(sa) => {
            let cid = sa.text("client_id")?;
            tx.find(OAUTH_CLIENTS, doc! { "_id": cid, "org_id": &org_b })
                .await?
                .is_some()
        }
        None => false,
    };
    if !is_live_member && !is_live_sa {
        return Ok(Vec::new());
    }
    // 1. Direct groups (member or service account).
    let mut all_groups = HashSet::new();
    if is_live_member {
        let member_groups = tx
            .list(GROUP_MEMBERS, doc! { "org_id": &org_b, "user_id": &user_b })
            .await?;
        for doc in &member_groups {
            all_groups.insert(doc.uuid("group_id")?);
        }
    }
    if is_live_sa {
        let sa_groups = tx
            .list(
                SERVICE_ACCOUNT_GROUPS,
                doc! { "org_id": &org_b, "user_id": &user_b },
            )
            .await?;
        for doc in &sa_groups {
            all_groups.insert(doc.uuid("group_id")?);
        }
    }
    // 2. Intersect with live groups and walk ancestor groups (cycle-safe).
    if !all_groups.is_empty() {
        let org_groups = tx.list(GROUPS, doc! { "org_id": &org_b }).await?;
        let mut parents: HashMap<Uuid, Option<Uuid>> = HashMap::with_capacity(org_groups.len());
        for group in &org_groups {
            parents.insert(group.uuid("_id")?, group.opt_uuid("parent_group_id")?);
        }
        all_groups.retain(|gid| parents.contains_key(gid));
        let mut stack: Vec<Uuid> = all_groups.iter().copied().collect();
        while let Some(gid) = stack.pop() {
            if let Some(Some(parent)) = parents.get(&gid) {
                if parents.contains_key(parent) && all_groups.insert(*parent) {
                    stack.push(*parent);
                }
            }
        }
    }
    // 3. Direct role mappings (live holder + live groups).
    let mut held = HashSet::new();
    for (holder, live) in [(&member, is_live_member), (&account, is_live_sa)] {
        if holder.as_ref().filter(|_| live).map(holds_default_role) == Some(true) {
            held.insert(default_role_id(org_id));
        }
    }
    let mut kinds = Vec::with_capacity(2);
    if is_live_member {
        kinds.push("user");
    }
    if is_live_sa {
        kinds.push("service_account");
    }
    let direct_user = tx
        .list(
            KEYCLOAK_ROLE_MAPPINGS,
            doc! {
                "org_id": &org_b,
                "holder_id": &user_b,
                "holder_kind": { "$in": kinds },
            },
        )
        .await?;
    for mapping in &direct_user {
        held.insert(mapping.uuid("role_id")?);
    }
    if !all_groups.is_empty() {
        let group_ids: Vec<Uuid> = all_groups.into_iter().collect();
        for chunk in group_ids.chunks(IN) {
            let group_mappings = tx
                .list(
                    KEYCLOAK_ROLE_MAPPINGS,
                    doc! {
                        "org_id": &org_b,
                        "holder_kind": "group",
                        "holder_id": { "$in": uuids(chunk.iter().copied()) },
                    },
                )
                .await?;
            for mapping in &group_mappings {
                held.insert(mapping.uuid("role_id")?);
            }
        }
    }
    if held.is_empty() {
        return Ok(Vec::new());
    }
    let held = with_contained(tx, org_id, held).await?;
    let role_ids: Vec<Uuid> = held.into_iter().collect();
    roles_in(tx, org_id, &role_ids).await
}

/// `roles` with those they contain, however deep (cycle-safe).
pub(super) async fn with_contained(
    tx: &mut Tx,
    org_id: Uuid,
    mut roles: HashSet<Uuid>,
) -> Result<HashSet<Uuid>, TxError> {
    let edges = tx
        .list(KEYCLOAK_ROLE_COMPOSITES, doc! { "org_id": uuid(org_id) })
        .await?;
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for edge in &edges {
        children
            .entry(edge.uuid("parent_id")?)
            .or_default()
            .push(edge.uuid("child_id")?);
    }
    let mut stack: Vec<Uuid> = roles.iter().copied().collect();
    while let Some(parent) = stack.pop() {
        for &child in children.get(&parent).into_iter().flatten() {
            if roles.insert(child) {
                stack.push(child);
            }
        }
    }
    Ok(roles)
}

/// The roles among `role_ids` that `org_id` has.
pub(super) async fn roles_in(
    tx: &mut Tx,
    org_id: Uuid,
    role_ids: &[Uuid],
) -> Result<Vec<KeycloakRole>, TxError> {
    let mut roles = Vec::with_capacity(role_ids.len());
    for chunk in role_ids.chunks(IN) {
        let docs = tx
            .list(
                KEYCLOAK_ROLES,
                doc! {
                    "_id": { "$in": uuids(chunk.iter().copied()) },
                    "org_id": uuid(org_id),
                },
            )
            .await?;
        for doc in &docs {
            roles.push(role_from(doc)?);
        }
    }
    Ok(roles)
}

/// `roles` by their names, and those of clients by their client's in Keycloak.
pub(super) async fn named_claims(
    tx: &mut Tx,
    org_id: Uuid,
    roles: Vec<KeycloakRole>,
) -> Result<RoleClaims, TxError> {
    let mut oauth_ids = Vec::new();
    let mut saml_ids = Vec::new();
    for role in &roles {
        if let Some(cid) = &role.client_id {
            if let Some(sp_id) = cid
                .strip_prefix("saml:")
                .and_then(|rest| Uuid::parse_str(rest).ok())
            {
                saml_ids.push(sp_id);
            } else {
                oauth_ids.push(cid.clone());
            }
        }
    }
    oauth_ids.sort();
    oauth_ids.dedup();
    saml_ids.sort();
    saml_ids.dedup();

    let mut client_names: HashMap<String, String> = HashMap::new();
    for chunk in oauth_ids.chunks(IN) {
        let docs = tx
            .list(
                OAUTH_CLIENTS,
                doc! { "_id": { "$in": chunk }, "org_id": uuid(org_id) },
            )
            .await?;
        for doc in &docs {
            // Missing `enabled` is on. A disabled client is not a container.
            let enabled = doc
                .get("enabled")
                .and_then(bson::Bson::as_bool)
                .unwrap_or(true);
            if !enabled {
                continue;
            }
            let id = doc.text("_id")?;
            let name = doc
                .opt_text("keycloak_client_id")?
                .unwrap_or_else(|| id.clone());
            client_names.insert(id, name);
        }
    }
    for chunk in saml_ids.chunks(IN) {
        let docs = tx
            .list(
                SAML_SERVICE_PROVIDERS,
                doc! {
                    "_id": { "$in": uuids(chunk.iter().copied()) },
                    "org_id": uuid(org_id),
                },
            )
            .await?;
        for doc in &docs {
            let sp_id = doc.uuid("_id")?;
            client_names.insert(format!("saml:{sp_id}"), doc.text("entity_id")?);
        }
    }
    let mut realm_set = BTreeSet::new();
    let mut client_sets: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for role in roles {
        match role.client_id {
            None => {
                realm_set.insert(role.name);
            }
            Some(cid) => {
                // `RoleResolveUtil.addToToken` skips a missing or disabled
                // OAuth client. A SAML provider stays; it is not that client.
                let display = if cid.starts_with("saml:") {
                    client_names.get(&cid).cloned().unwrap_or(cid)
                } else {
                    let Some(name) = client_names.get(&cid).cloned() else {
                        continue;
                    };
                    name
                };
                client_sets.entry(display).or_default().insert(role.name);
            }
        }
    }
    Ok(RoleClaims {
        realm: realm_set.into_iter().collect(),
        clients: client_sets
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect(),
    })
}

#[derive(Clone, Debug)]
pub struct FirestoreKeycloakStore {
    db: Db,
}

impl FirestoreKeycloakStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// Give the clients that got their scopes before `service_account` had
    /// mappers, and have a service account, that scope.
    async fn link_service_accounts(&self, org_id: Uuid) -> Result<(), Error> {
        let own = doc! { "org_id": uuid(org_id) };
        let clients = self.db.list(OAUTH_CLIENTS, own).await?;
        for part in with_service_account(&clients)?.chunks(LINKED_BATCH) {
            transaction!(&self.db, |tx| {
                link_service_account_scope(tx, org_id, part).await
            })?;
        }
        Ok(())
    }

    async fn org_is_live(&self, org_id: Uuid) -> Result<bool, Error> {
        let found = self
            .db
            .authorizing_read_projected(ORGANIZATIONS, uuid(org_id), id_only_projection())
            .await?;
        Ok(found.is_some())
    }
}

#[async_trait]
impl KeycloakStore for FirestoreKeycloakStore {
    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn hekatekey_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
    ) -> Result<Option<String>, Error> {
        let org = org_id.to_string();
        let value = [org.as_str(), keycloak_client_id];
        let found = name_value(&value)
            .find_named(&self.db, OAUTH_CLIENTS, |doc| {
                Ok(doc.uuid("org_id")? == org_id
                    && doc.opt_text("keycloak_client_id")?.as_deref() == Some(keycloak_client_id))
            })
            .await?;
        let found = in_live_org(&self.db, found).await?;
        found.map(|doc| doc.text("_id")).transpose()
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn keycloak_client_ids(&self, org_id: Uuid) -> Result<HashMap<String, String>, Error> {
        let (live, docs) = try_join(
            self.org_is_live(org_id),
            self.db.list_projected(
                OAUTH_CLIENTS,
                doc! { "org_id": uuid(org_id) },
                doc! { "_id": 1, "keycloak_client_id": 1 },
            ),
        )
        .await?;
        if !live {
            return Ok(HashMap::new());
        }
        let mut map = HashMap::new();
        for doc in &docs {
            if let Some(kc_id) = doc.opt_text("keycloak_client_id")? {
                map.insert(doc.text("_id")?, kc_id);
            }
        }
        Ok(map)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn set_keycloak_client_id(
        &self,
        org_id: Uuid,
        keycloak_client_id: &str,
        client_id: &str,
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
            {
                return Err(no_client(client_id).into());
            }
            let Some(client) = tx
                .find(
                    OAUTH_CLIENTS,
                    doc! { "_id": client_id, "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Err(no_client(client_id).into());
            };
            let old = client.opt_text("keycloak_client_id")?;
            if old.as_deref() == Some(keycloak_client_id) {
                return Ok(true);
            }
            let org = org_id.to_string();
            let new_val = [org.as_str(), keycloak_client_id];
            let new_name = name_value(&new_val);
            if let Some(owner) = new_name.owner_in(tx).await? {
                if owner != client_id {
                    return Ok(false);
                }
            } else {
                claim_or_race(&new_name, tx, client_id).await?;
            }
            let previous = old.as_deref().unwrap_or(client_id);
            if previous != keycloak_client_id {
                let old_val = [org.as_str(), previous];
                let old_name = name_value(&old_val);
                if old_name.owner_in(tx).await?.as_deref() == Some(client_id) {
                    old_name.release(tx, client_id).await?;
                }
            }
            tx.update(
                OAUTH_CLIENTS,
                client_id,
                doc! { "$set": { "keycloak_client_id": keycloak_client_id } },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn role_claims(&self, org_id: Uuid, user_id: Uuid) -> Result<RoleClaims, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            let roles = expand_roles_in(tx, org_id, user_id).await?;
            named_claims(tx, org_id, roles).await
        })?;
        Ok(found.unwrap_or_default())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn effective_roles(&self, org_id: Uuid, user_id: Uuid) -> Result<HashSet<Uuid>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            expand_roles_in(tx, org_id, user_id).await
        })?;
        Ok(found
            .unwrap_or_default()
            .into_iter()
            .map(|r| r.role_id)
            .collect())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn keycloak_client_id(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Option<String>, Error> {
        let client = self
            .db
            .authorizing_read_projected(
                OAUTH_CLIENTS,
                client_id,
                doc! { "_id": 1, "org_id": 1, "keycloak_client_id": 1 },
            )
            .await?;
        let Some(client) = in_live_org(&self.db, client).await? else {
            return Ok(None);
        };
        if client.uuid("org_id")? != org_id {
            return Ok(None);
        }
        client.opt_text("keycloak_client_id")
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn group_paths(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            keycloak_tokens::groups_in(tx, org_id, user_id).await
        })?;
        let groups = found.unwrap_or_default().into_iter();
        Ok(groups.map(|group| group.path).collect())
    }

    #[tracing::instrument(skip(self))]
    async fn client_origin_sources(
        &self,
        client_id: &str,
    ) -> Result<(Vec<String>, Vec<String>), Error> {
        let (client, policy) = try_join(
            self.db.authorizing_read_projected(
                OAUTH_CLIENTS,
                client_id,
                doc! { "_id": 1, "org_id": 1, "metadata": 1 },
            ),
            self.db.authorizing_read_projected(
                OAUTH_CLIENT_POLICIES,
                client_id,
                doc! { "_id": 1, "web_origins": 1 },
            ),
        )
        .await?;
        let Some(client) = in_live_org(&self.db, client).await? else {
            return Ok((Vec::new(), Vec::new()));
        };
        let metadata: Value = client.json("metadata")?;
        let redirects: Vec<String> = metadata
            .get("redirect_uris")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_default();
        let web_origins = match policy {
            Some(policy) => policy
                .opt("web_origins", |value| {
                    value
                        .as_array()?
                        .iter()
                        .map(|s| s.as_str().map(str::to_string))
                        .collect::<Option<Vec<_>>>()
                })?
                .unwrap_or_default(),
            None => Vec::new(),
        };
        Ok((redirects, web_origins))
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn realm_document(&self, org_id: Uuid) -> Result<Value, Error> {
        let (live, settings) = try_join(
            self.org_is_live(org_id),
            self.db.read_projected(
                REALM_SETTINGS,
                doc! { "_id": uuid(org_id) },
                realm_document_projection(),
            ),
        )
        .await?;
        let Some(settings) = settings.filter(|_| live) else {
            return Ok(Value::Object(Map::new()));
        };
        Ok(settings
            .opt_json("realm_document")?
            .unwrap_or_else(|| Value::Object(Map::new())))
    }

    #[tracing::instrument(skip(self, document), fields(%org_id))]
    async fn set_realm_document(&self, org_id: Uuid, document: &Value) -> Result<(), Error> {
        let encoded = json(document)?;
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            update_realm_settings(tx, org_id, doc! { "realm_document": &encoded }, None).await
        })
    }

    #[tracing::instrument(skip(self, mutate), fields(%org_id))]
    async fn update_realm_document(
        &self,
        org_id: Uuid,
        mutate: RealmDocumentMutator<'_>,
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            let mut document = match tx
                .find(REALM_SETTINGS, doc! { "_id": uuid(org_id) })
                .await?
            {
                Some(settings) => settings
                    .opt_json("realm_document")?
                    .unwrap_or_else(|| Value::Object(Map::new())),
                None => Value::Object(Map::new()),
            };
            mutate(&mut document)?;
            let encoded = json(&document)?;
            update_realm_settings(tx, org_id, doc! { "realm_document": &encoded }, None).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn realm_mail_server(&self, org_id: Uuid) -> Result<Option<RealmMailServer>, Error> {
        let settings = self
            .db
            .authorizing_read_projected(REALM_SETTINGS, uuid(org_id), mail_server_projection())
            .await?;
        let Some(settings) = settings else {
            return Ok(None);
        };
        if !self.org_is_live(org_id).await? {
            return Ok(None);
        }
        mail_server_from(&settings)
    }

    #[tracing::instrument(skip(self, server), fields(%org_id))]
    async fn set_realm_mail_server(
        &self,
        org_id: Uuid,
        server: Option<&RealmMailServer>,
    ) -> Result<(), Error> {
        let encoded = match server {
            Some(server) => Some(doc! {
                "fields": json(&server.fields)?,
                "password": server.password.as_ref().map(sealed_document),
            }),
            None => None,
        };
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            match &encoded {
                Some(mail) => {
                    update_realm_settings(tx, org_id, doc! { "mail_server": mail.clone() }, None)
                        .await
                }
                None => {
                    update_realm_settings(tx, org_id, doc! {}, Some(doc! { "mail_server": "" }))
                        .await
                }
            }
        })
    }

    #[tracing::instrument(skip(self, builtins), fields(%org_id))]
    async fn seed_client_scopes(
        &self,
        org_id: Uuid,
        builtins: &[BuiltinScope],
    ) -> Result<(), Error> {
        let settings = self
            .db
            .read_projected(
                REALM_SETTINGS,
                doc! { "_id": uuid(org_id) },
                scopes_seeded_projection(),
            )
            .await?;
        match scopes_seeded(settings.as_ref())? {
            (_, true) => return Ok(()),
            // Before the realm counts as seeded: one stopped halfway starts
            // again.
            (true, false) => self.link_service_accounts(org_id).await?,
            (false, false) => {}
        }
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            seed_client_scopes_in_tx(tx, org_id, builtins).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn client_scopes(&self, org_id: Uuid) -> Result<Vec<ClientScopeRow>, Error> {
        let (live, docs) = try_join(
            self.org_is_live(org_id),
            self.db.list(CLIENT_SCOPES, doc! { "org_id": uuid(org_id) }),
        )
        .await?;
        if !live {
            return Ok(Vec::new());
        }
        let mut scopes: Vec<ClientScopeRow> =
            docs.iter().map(scope_from).collect::<Result<_, _>>()?;
        scopes.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(scopes)
    }

    #[tracing::instrument(skip(self, scope, mappers), fields(%org_id, scope_id = %scope.scope_id))]
    async fn create_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
        mappers: &[ProtocolMapper],
    ) -> Result<bool, Error> {
        let rep = json(&scope.representation)?;
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            let org = org_id.to_string();
            let val = [org.as_str(), scope.name.as_str()];
            let unique = scope_name_value(&val);
            if unique.owner_in(tx).await?.is_some()
                || tx
                    .find(CLIENT_SCOPES, doc! { "_id": uuid(scope.scope_id) })
                    .await?
                    .is_some()
            {
                return Ok(false);
            }
            claim_or_race(&unique, tx, &scope.scope_id.to_string()).await?;
            tx.insert_missing(
                CLIENT_SCOPES,
                doc! {
                    "_id": uuid(scope.scope_id),
                    "org_id": uuid(org_id),
                    "name": &scope.name,
                    "representation": &rep,
                    "instance_id": uuid(Uuid::new_v4()),
                    "created_at": micros(now()),
                },
            )
            .await?;
            let container = MapperContainer::Scope(scope.scope_id);
            keycloak_tokens::insert_missing_mappers(tx, org_id, &container, mappers).await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, scope), fields(%org_id, scope_id = %scope.scope_id))]
    async fn update_client_scope(
        &self,
        org_id: Uuid,
        scope: &ClientScopeRow,
    ) -> Result<bool, Error> {
        let rep = json(&scope.representation)?;
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            let org = org_id.to_string();
            let owner = scope.scope_id.to_string();
            let Some(found) = tx
                .find(
                    CLIENT_SCOPES,
                    doc! { "_id": uuid(scope.scope_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                let val = [org.as_str(), scope.name.as_str()];
                let taken = scope_name_value(&val)
                    .owner_in(tx)
                    .await?
                    .is_some_and(|other| other != owner);
                return Ok(!taken);
            };
            let old_name = found.text("name")?;
            if old_name != scope.name {
                let new_val = [org.as_str(), scope.name.as_str()];
                let new_unique = scope_name_value(&new_val);
                if new_unique.owner_in(tx).await?.is_some() {
                    return Ok(false);
                }
                claim_or_race(&new_unique, tx, &owner).await?;
                let old_val = [org.as_str(), old_name.as_str()];
                scope_name_value(&old_val).release(tx, &owner).await?;
            }
            tx.update(
                CLIENT_SCOPES,
                uuid(scope.scope_id),
                doc! { "$set": { "name": &scope.name, "representation": &rep } },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self), fields(%scope_id))]
    async fn client_scope_in_use(&self, scope_id: Uuid) -> Result<bool, Error> {
        let scope = self
            .db
            .authorizing_read(CLIENT_SCOPES, uuid(scope_id))
            .await?;
        if in_live_org(&self.db, scope).await?.is_none() {
            return Ok(false);
        }
        Ok(self
            .db
            .read_projected(
                CLIENT_SCOPE_LINKS,
                doc! { "scope_id": uuid(scope_id) },
                id_only_projection(),
            )
            .await?
            .is_some())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %scope_id))]
    async fn delete_client_scope(&self, org_id: Uuid, scope_id: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(found) = tx
                .find(
                    CLIENT_SCOPES,
                    doc! { "_id": uuid(scope_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(());
            };
            authorization_changed_if_live(tx, org_id).await?;
            let org = org_id.to_string();
            let name = found.text("name")?;
            scope_name_value(&[&org, &name])
                .release(tx, &scope_id.to_string())
                .await?;
            tx.delete(CLIENT_SCOPES, doc! { "_id": uuid(scope_id) })
                .await?;
            tx.delete(REALM_DEFAULT_SCOPES, doc! { "scope_id": uuid(scope_id) })
                .await?;
            tx.delete(CLIENT_SCOPE_LINKS, doc! { "scope_id": uuid(scope_id) })
                .await?;
            keycloak_tokens::delete_of(tx, org_id, &MapperContainer::Scope(scope_id)).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn realm_default_scopes(&self, org_id: Uuid) -> Result<Vec<(Uuid, bool)>, Error> {
        let (live, docs) = try_join(
            self.org_is_live(org_id),
            self.db
                .list(REALM_DEFAULT_SCOPES, doc! { "org_id": uuid(org_id) }),
        )
        .await?;
        if !live {
            return Ok(Vec::new());
        }
        docs.iter()
            .map(|doc| Ok((doc.uuid("scope_id")?, doc.flag("optional")?)))
            .collect()
    }

    #[tracing::instrument(skip(self), fields(%org_id, %scope_id))]
    async fn set_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
            {
                return Err(no_scope(scope_id).into());
            }
            if tx
                .find(
                    CLIENT_SCOPES,
                    doc! { "_id": uuid(scope_id), "org_id": uuid(org_id) },
                )
                .await?
                .is_none()
                || !tx.touch(CLIENT_SCOPES, uuid(scope_id)).await?
            {
                return Err(no_scope(scope_id).into());
            }
            let id = default_scope_id(org_id, scope_id);
            tx.put(
                REALM_DEFAULT_SCOPES,
                &id,
                doc! {
                    "_id": &id,
                    "org_id": uuid(org_id),
                    "scope_id": uuid(scope_id),
                    "optional": optional,
                },
            )
            .await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %scope_id))]
    async fn remove_realm_default_scope(
        &self,
        org_id: Uuid,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        let id = default_scope_id(org_id, scope_id);
        self.db
            .collection::<Document>(REALM_DEFAULT_SCOPES)
            .delete_one(doc! { "_id": &id, "optional": optional })
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn client_scope_links(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<Vec<(Uuid, bool)>, Error> {
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
            {
                return Ok(Vec::new());
            }
            let Some(client) = tx
                .find(
                    OAUTH_CLIENTS,
                    doc! { "_id": client_id, "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(Vec::new());
            };
            if !keycloak_tokens::has_own_scopes(&client)? {
                tx.update(
                    OAUTH_CLIENTS,
                    client_id,
                    doc! { "$set": { "client_scopes_initialized": true } },
                )
                .await?;
                for (scope_id, optional) in
                    keycloak_tokens::first_links(tx, org_id, Some(&client)).await?
                {
                    let id = client_scope_link_id(client_id, scope_id);
                    if tx
                        .find(CLIENT_SCOPE_LINKS, doc! { "_id": &id })
                        .await?
                        .is_none()
                    {
                        let link = client_scope_link(org_id, client_id, scope_id, optional);
                        tx.insert_missing(CLIENT_SCOPE_LINKS, link).await?;
                    }
                }
            }
            let links = tx
                .list(
                    CLIENT_SCOPE_LINKS,
                    doc! { "org_id": uuid(org_id), "client_id": client_id },
                )
                .await?;
            let out: Result<Vec<_>, Error> = links
                .iter()
                .map(|doc| Ok((doc.uuid("scope_id")?, doc.flag("optional")?)))
                .collect();
            Ok(out?)
        })
    }

    #[tracing::instrument(skip(self), fields(%scope_id))]
    async fn set_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(client) = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await? else {
                return Err(no_client(client_id).into());
            };
            if !is_live_in(tx, &client).await? || !tx.touch(OAUTH_CLIENTS, client_id).await? {
                return Err(no_client(client_id).into());
            }
            let org_id = client.uuid("org_id")?;
            if tx
                .find(
                    CLIENT_SCOPES,
                    doc! { "_id": uuid(scope_id), "org_id": uuid(org_id) },
                )
                .await?
                .is_none()
                || !tx.touch(CLIENT_SCOPES, uuid(scope_id)).await?
            {
                return Err(no_scope(scope_id).into());
            }
            authorization_changed(tx, org_id).await?;
            let id = client_scope_link_id(client_id, scope_id);
            let link = client_scope_link(org_id, client_id, scope_id, optional);
            tx.put(CLIENT_SCOPE_LINKS, &id, link).await
        })
    }

    #[tracing::instrument(skip(self, links))]
    async fn set_client_scope_links(
        &self,
        client_id: &str,
        links: &[(Uuid, bool)],
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(client) = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await? else {
                return Err(no_client(client_id).into());
            };
            if !is_live_in(tx, &client).await? {
                return Err(no_client(client_id).into());
            }
            let org_id = client.uuid("org_id")?;
            authorization_changed(tx, org_id).await?;
            tx.update(
                OAUTH_CLIENTS,
                client_id,
                doc! {
                    "$set": { "client_scopes_initialized": true },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await?;
            tx.delete(
                CLIENT_SCOPE_LINKS,
                doc! { "org_id": uuid(org_id), "client_id": client_id },
            )
            .await?;
            for &(scope_id, optional) in links {
                // One deleted since, or another organization's, is left out.
                let own = doc! { "_id": uuid(scope_id), "org_id": uuid(org_id) };
                if tx.find(CLIENT_SCOPES, own).await?.is_some()
                    && tx.touch(CLIENT_SCOPES, uuid(scope_id)).await?
                {
                    let id = client_scope_link_id(client_id, scope_id);
                    let link = client_scope_link(org_id, client_id, scope_id, optional);
                    tx.put(CLIENT_SCOPE_LINKS, &id, link).await?;
                }
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%scope_id))]
    async fn remove_client_scope_link(
        &self,
        client_id: &str,
        scope_id: Uuid,
        optional: bool,
    ) -> Result<(), Error> {
        let id = client_scope_link_id(client_id, scope_id);
        transaction!(&self.db, |tx| {
            let linked = doc! { "_id": &id, "optional": optional };
            if let Some(link) = tx.find_and_delete(CLIENT_SCOPE_LINKS, linked).await? {
                authorization_changed_if_live(tx, link.uuid("org_id")?).await?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn all_protocol_mappers(
        &self,
        org_id: Uuid,
    ) -> Result<HashMap<MapperContainer, Vec<ProtocolMapper>>, Error> {
        keycloak_tokens::all_mappers(&self.db, org_id).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<Vec<ProtocolMapper>, Error> {
        keycloak_tokens::mappers(&self.db, org_id, container).await
    }

    #[tracing::instrument(skip(self, mappers), fields(%org_id))]
    async fn add_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<MapperWrite, Error> {
        keycloak_tokens::add_mappers(&self.db, org_id, container, mappers).await
    }

    #[tracing::instrument(skip(self, mapper), fields(%org_id, mapper_id = %mapper.id))]
    async fn update_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper: &ProtocolMapper,
    ) -> Result<MapperWrite, Error> {
        keycloak_tokens::update_mapper(&self.db, org_id, container, mapper).await
    }

    #[tracing::instrument(skip(self), fields(%org_id, %mapper_id))]
    async fn delete_protocol_mapper(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mapper_id: Uuid,
    ) -> Result<bool, Error> {
        keycloak_tokens::delete_mapper(&self.db, org_id, container, mapper_id).await
    }

    #[tracing::instrument(skip(self, mappers), fields(%org_id))]
    async fn replace_protocol_mappers(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappers: &[ProtocolMapper],
    ) -> Result<(), Error> {
        keycloak_tokens::replace_mappers(&self.db, org_id, container, mappers).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
    ) -> Result<ScopeMappings, Error> {
        keycloak_tokens::scope_mappings(&self.db, org_id, container).await
    }

    #[tracing::instrument(skip(self, mappings), fields(%org_id))]
    async fn change_scope_mappings(
        &self,
        org_id: Uuid,
        container: &MapperContainer,
        mappings: &ScopeMappings,
        add: bool,
    ) -> Result<(), Error> {
        keycloak_tokens::change_scope_mappings(&self.db, org_id, container, mappings, add).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn token_configuration(
        &self,
        org_id: Uuid,
        client_id: &str,
    ) -> Result<TokenConfiguration, Error> {
        keycloak_tokens::token_configuration(&self.db, org_id, client_id).await
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn token_subject(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<(Subject, RoleClaims)>, Error> {
        keycloak_tokens::token_subject(&self.db, org_id, user_id).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn user_profile_config(&self, org_id: Uuid) -> Result<Option<Value>, Error> {
        let (live, settings) = try_join(
            self.org_is_live(org_id),
            self.db.read_projected(
                REALM_SETTINGS,
                doc! { "_id": uuid(org_id) },
                user_profile_projection(),
            ),
        )
        .await?;
        let Some(settings) = settings.filter(|_| live) else {
            return Ok(None);
        };
        settings.opt_json("user_profile_config")
    }

    #[tracing::instrument(skip(self, config), fields(%org_id))]
    async fn set_user_profile_config(&self, org_id: Uuid, config: &Value) -> Result<(), Error> {
        let encoded = json(config)?;
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            update_realm_settings(tx, org_id, doc! { "user_profile_config": &encoded }, None).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn roles(
        &self,
        org_id: Uuid,
        client_id: Option<&str>,
    ) -> Result<Vec<KeycloakRole>, Error> {
        let filter = match client_id {
            Some(cid) => doc! { "org_id": uuid(org_id), "client_id": cid },
            None => doc! { "org_id": uuid(org_id), "client_id": null },
        };
        let found = of_one_moment!(&self.db, org_id, |tx| {
            tx.list(KEYCLOAK_ROLES, filter.clone()).await
        })?;
        let mut roles: Vec<KeycloakRole> = found
            .unwrap_or_default()
            .iter()
            .map(role_from)
            .collect::<Result<_, _>>()?;
        roles.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(roles)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn all_roles(&self, org_id: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            tx.list(KEYCLOAK_ROLES, doc! { "org_id": uuid(org_id) })
                .await
        })?;
        found.unwrap_or_default().iter().map(role_from).collect()
    }

    #[tracing::instrument(skip(self, role), fields(%org_id, role_id = %role.role_id))]
    async fn create_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        let attributes = json(&role.attributes)?;
        transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            if let Some(client_id) = &role.client_id {
                let is_oauth = tx
                    .find(
                        OAUTH_CLIENTS,
                        doc! { "_id": client_id, "org_id": uuid(org_id) },
                    )
                    .await?
                    .is_some();
                if is_oauth {
                    if !tx.touch(OAUTH_CLIENTS, client_id.as_str()).await? {
                        return Err(no_client(client_id).into());
                    }
                } else if let Some(sp_id) = client_id
                    .strip_prefix("saml:")
                    .and_then(|rest| Uuid::parse_str(rest).ok())
                {
                    let is_saml = tx
                        .find(
                            SAML_SERVICE_PROVIDERS,
                            doc! { "_id": uuid(sp_id), "org_id": uuid(org_id) },
                        )
                        .await?
                        .is_some();
                    if !is_saml || !tx.touch(SAML_SERVICE_PROVIDERS, uuid(sp_id)).await? {
                        return Err(no_client(client_id).into());
                    }
                } else {
                    return Err(no_client(client_id).into());
                }
            }
            if role_name_owner(tx, org_id, role.client_id.as_deref(), &role.name)
                .await?
                .is_some()
                || tx
                    .find(KEYCLOAK_ROLES, doc! { "_id": uuid(role.role_id) })
                    .await?
                    .is_some()
            {
                return Ok(false);
            }
            claim_role_name(
                tx,
                org_id,
                role.client_id.as_deref(),
                &role.name,
                role.role_id,
            )
            .await?;
            tx.insert_missing(
                KEYCLOAK_ROLES,
                doc! {
                    "_id": uuid(role.role_id),
                    "org_id": uuid(org_id),
                    "client_id": &role.client_id,
                    "name": &role.name,
                    "description": &role.description,
                    "attributes": &attributes,
                    "instance_id": uuid(Uuid::new_v4()),
                    "created_at": micros(now()),
                },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, role), fields(%org_id, role_id = %role.role_id))]
    async fn update_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        let attributes = json(&role.attributes)?;
        transaction!(&self.db, |tx| {
            let Some(found) = tx
                .find(
                    KEYCLOAK_ROLES,
                    doc! { "_id": uuid(role.role_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(true);
            };
            authorization_changed(tx, org_id).await?;
            let old_name = found.text("name")?;
            let client_id = found.opt_text("client_id")?;
            if old_name != role.name {
                if role_name_owner(tx, org_id, client_id.as_deref(), &role.name)
                    .await?
                    .is_some()
                {
                    return Ok(false);
                }
                claim_role_name(tx, org_id, client_id.as_deref(), &role.name, role.role_id).await?;
                release_role_name(tx, org_id, client_id.as_deref(), &old_name, role.role_id)
                    .await?;
            }
            tx.update(
                KEYCLOAK_ROLES,
                uuid(role.role_id),
                doc! {
                    "$set": {
                        "name": &role.name,
                        "description": &role.description,
                        "attributes": &attributes,
                    }
                },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %role_id))]
    async fn delete_role(&self, org_id: Uuid, role_id: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(role) = tx
                .find(
                    KEYCLOAK_ROLES,
                    doc! { "_id": uuid(role_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(());
            };
            authorization_changed(tx, org_id).await?;
            delete_role_in(tx, org_id, &role).await
        })
    }

    #[tracing::instrument(skip(self, role_ids))]
    async fn roles_with_composites(&self, role_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        if role_ids.is_empty() {
            return Ok(HashSet::new());
        }
        let mut parents = HashSet::new();
        for chunk in role_ids.chunks(IN) {
            let docs = self
                .db
                .list_projected(
                    KEYCLOAK_ROLE_COMPOSITES,
                    doc! { "parent_id": { "$in": uuids(chunk.iter().copied()) } },
                    doc! { "_id": 0, "parent_id": 1 },
                )
                .await?;
            for doc in &docs {
                parents.insert(doc.uuid("parent_id")?);
            }
        }
        Ok(parents)
    }

    #[tracing::instrument(skip(self), fields(%parent))]
    async fn composite_children(&self, parent: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        let Some(role_doc) = self
            .db
            .authorizing_read_projected(
                KEYCLOAK_ROLES,
                uuid(parent),
                doc! { "_id": 1, "org_id": 1 },
            )
            .await?
        else {
            return Ok(Vec::new());
        };
        let org_id = role_doc.uuid("org_id")?;
        let found = of_one_moment!(&self.db, org_id, |tx| {
            let edges = tx
                .list(
                    KEYCLOAK_ROLE_COMPOSITES,
                    doc! { "org_id": uuid(org_id), "parent_id": uuid(parent) },
                )
                .await?;
            let child_ids: Vec<Uuid> = edges
                .iter()
                .map(|edge| edge.uuid("child_id"))
                .collect::<Result<_, _>>()?;
            let mut roles = Vec::with_capacity(child_ids.len());
            for chunk in child_ids.chunks(IN) {
                let docs = tx
                    .list(
                        KEYCLOAK_ROLES,
                        doc! {
                            "_id": { "$in": uuids(chunk.iter().copied()) },
                            "org_id": uuid(org_id),
                        },
                    )
                    .await?;
                for doc in &docs {
                    roles.push(role_from(doc)?);
                }
            }
            roles.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(roles)
        })?;
        Ok(found.unwrap_or_default())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn composite_edges(&self, org_id: Uuid) -> Result<Vec<(Uuid, Uuid)>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            tx.list(KEYCLOAK_ROLE_COMPOSITES, doc! { "org_id": uuid(org_id) })
                .await
        })?;
        found
            .unwrap_or_default()
            .iter()
            .map(|edge| Ok((edge.uuid("parent_id")?, edge.uuid("child_id")?)))
            .collect()
    }

    #[tracing::instrument(skip(self), fields(%parent, %child))]
    async fn add_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let (Some(parent_doc), Some(child_doc)) = (
                tx.find(KEYCLOAK_ROLES, doc! { "_id": uuid(parent) })
                    .await?,
                tx.find(KEYCLOAK_ROLES, doc! { "_id": uuid(child) }).await?,
            ) else {
                return Err(Error::not_found("Role", format!("{parent}/{child}")).into());
            };
            let org_id = parent_doc.uuid("org_id")?;
            if child_doc.uuid("org_id")? != org_id {
                return Err(Error::not_found("Role", format!("{parent}/{child}")).into());
            }
            authorization_changed(tx, org_id).await?;
            let id = composite_id(parent, child);
            tx.put(
                KEYCLOAK_ROLE_COMPOSITES,
                &id,
                doc! {
                    "_id": &id,
                    "org_id": uuid(org_id),
                    "parent_id": uuid(parent),
                    "child_id": uuid(child),
                },
            )
            .await
        })
    }

    #[tracing::instrument(skip(self), fields(%parent, %child))]
    async fn remove_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        let id = composite_id(parent, child);
        transaction!(&self.db, |tx| {
            let Some(edge) = tx
                .find(KEYCLOAK_ROLE_COMPOSITES, doc! { "_id": &id })
                .await?
            else {
                return Ok(());
            };
            let org_id = edge.uuid("org_id")?;
            authorization_changed_if_live(tx, org_id).await?;
            tx.delete(KEYCLOAK_ROLE_COMPOSITES, doc! { "_id": &id })
                .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn held_roles(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
    ) -> Result<Vec<KeycloakRole>, Error> {
        let (_, kind, holder_id) = holder_parts(holder);
        let found = of_one_moment!(&self.db, org_id, |tx| {
            let live = match holder {
                RoleHolder::User(uid) => {
                    let member = tx
                        .find(MEMBERSHIPS, doc! { "_id": member_id(org_id, uid) })
                        .await?;
                    match tx.find(USERS, doc! { "_id": uuid(uid) }).await? {
                        Some(_) => member,
                        None => None,
                    }
                }
                RoleHolder::ServiceAccount(uid) => {
                    tx.find(
                        SERVICE_ACCOUNTS,
                        doc! { "_id": uuid(uid), "org_id": uuid(org_id) },
                    )
                    .await?
                }
                RoleHolder::Group(gid) => {
                    tx.find(GROUPS, doc! { "_id": uuid(gid), "org_id": uuid(org_id) })
                        .await?
                }
            };
            let Some(live) = live else {
                return Ok(Vec::new());
            };
            let mappings = tx
                .list(
                    KEYCLOAK_ROLE_MAPPINGS,
                    doc! {
                        "org_id": uuid(org_id),
                        "holder_kind": kind,
                        "holder_id": uuid(holder_id),
                    },
                )
                .await?;
            let mut role_ids: HashSet<Uuid> = mappings
                .iter()
                .map(|m| m.uuid("role_id"))
                .collect::<Result<_, _>>()?;
            if !matches!(holder, RoleHolder::Group(_)) && holds_default_role(&live) {
                role_ids.insert(default_role_id(org_id));
            }
            let role_ids: Vec<Uuid> = role_ids.into_iter().collect();
            let mut roles = Vec::with_capacity(role_ids.len());
            for chunk in role_ids.chunks(IN) {
                let docs = tx
                    .list(
                        KEYCLOAK_ROLES,
                        doc! {
                            "_id": { "$in": uuids(chunk.iter().copied()) },
                            "org_id": uuid(org_id),
                        },
                    )
                    .await?;
                for doc in &docs {
                    roles.push(role_from(doc)?);
                }
            }
            roles.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(roles)
        })?;
        Ok(found.unwrap_or_default())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %role_id, mapped))]
    async fn set_role_mapping(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
        role_id: Uuid,
        mapped: bool,
    ) -> Result<(), Error> {
        let (_, kind, holder_id) = holder_parts(holder);
        let id = role_mapping_id(holder, role_id);
        transaction!(&self.db, |tx| {
            let role_exists = tx
                .find(
                    KEYCLOAK_ROLES,
                    doc! { "_id": uuid(role_id), "org_id": uuid(org_id) },
                )
                .await?
                .is_some();
            let holder_exists = match holder {
                RoleHolder::User(uid) => tx
                    .find(MEMBERSHIPS, doc! { "_id": member_id(org_id, uid) })
                    .await?
                    .is_some(),
                RoleHolder::ServiceAccount(uid) => tx
                    .find(
                        SERVICE_ACCOUNTS,
                        doc! { "_id": uuid(uid), "org_id": uuid(org_id) },
                    )
                    .await?
                    .is_some(),
                RoleHolder::Group(gid) => tx
                    .find(GROUPS, doc! { "_id": uuid(gid), "org_id": uuid(org_id) })
                    .await?
                    .is_some(),
            };
            let org_exists = tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_some();
            if !(org_exists && role_exists && holder_exists) {
                return if mapped {
                    Err(Error::not_found("RoleMapping", format!("{holder_id}/{role_id}")).into())
                } else {
                    Ok(())
                };
            }
            authorization_changed(tx, org_id).await?;
            if role_id == default_role_id(org_id) {
                let set = doc! { "$set": { "default_role": mapped } };
                match holder {
                    RoleHolder::User(uid) => {
                        tx.update(MEMBERSHIPS, member_id(org_id, uid), set).await?;
                    }
                    RoleHolder::ServiceAccount(uid) => {
                        tx.update(SERVICE_ACCOUNTS, uuid(uid), set).await?;
                    }
                    RoleHolder::Group(_) => {}
                }
            }
            if mapped {
                tx.put(
                    KEYCLOAK_ROLE_MAPPINGS,
                    &id,
                    doc! {
                        "_id": &id,
                        "org_id": uuid(org_id),
                        "holder_kind": kind,
                        "holder_id": uuid(holder_id),
                        "role_id": uuid(role_id),
                    },
                )
                .await?;
            } else {
                tx.delete(
                    KEYCLOAK_ROLE_MAPPINGS,
                    doc! { "_id": &id, "org_id": uuid(org_id) },
                )
                .await?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %role_id))]
    async fn role_members(&self, org_id: Uuid, role_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            let mut members = BTreeSet::new();
            let mapped = tx
                .list(
                    KEYCLOAK_ROLE_MAPPINGS,
                    doc! {
                        "org_id": uuid(org_id),
                        "role_id": uuid(role_id),
                        "holder_kind": { "$in": ["user", "service_account"] },
                    },
                )
                .await?;
            for mapping in &mapped {
                members.insert(mapping.uuid("holder_id")?);
            }
            let own = doc! { "_id": uuid(role_id), "org_id": uuid(org_id) };
            if role_id == default_role_id(org_id) && tx.find(KEYCLOAK_ROLES, own).await?.is_some() {
                for (collection, id) in [(MEMBERSHIPS, "user_id"), (SERVICE_ACCOUNTS, "_id")] {
                    let holders = tx.list(collection, doc! { "org_id": uuid(org_id) }).await?;
                    for holder in holders.iter().filter(|holder| holds_default_role(holder)) {
                        members.insert(holder.uuid(id)?);
                    }
                }
            }
            Ok(members)
        })?;
        Ok(found.unwrap_or_default().into_iter().collect())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn realm(&self, org_id: Uuid) -> Result<Option<KeycloakRealm>, Error> {
        let found: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        found.as_ref().map(realm_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn realms(&self) -> Result<Vec<KeycloakRealm>, Error> {
        let docs = self.db.list(ORGANIZATIONS, doc! {}).await?;
        let mut with_created: Vec<(chrono::DateTime<chrono::Utc>, KeycloakRealm)> = docs
            .iter()
            .map(|doc| Ok((doc.at("created_at")?, realm_from(doc)?)))
            .collect::<Result<_, Error>>()?;
        with_created.sort_by_key(|(created_at, realm)| (*created_at, realm.org_id));
        Ok(with_created.into_iter().map(|(_, realm)| realm).collect())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn owned_accounts(&self, org_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let (live, docs) = try_join(
            self.org_is_live(org_id),
            self.db.list_projected(
                SCIM_USERS_COLLECTION,
                doc! { "org_id": uuid(org_id), "owns_account": true },
                doc! { "_id": 0, "user_id": 1 },
            ),
        )
        .await?;
        if !live {
            return Ok(Vec::new());
        }
        docs.iter().map(|doc| doc.uuid("user_id")).collect()
    }

    #[tracing::instrument(skip(self, user_ids))]
    async fn delete_orphaned_accounts(&self, user_ids: &[Uuid]) -> Result<(), Error> {
        let mut unique_ids = HashSet::new();
        for &user_id in user_ids {
            if !unique_ids.insert(user_id) {
                continue;
            }
            let work = transaction!(&self.db, |tx| {
                let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                    return Ok(None);
                };
                // Conflict with concurrent `add_member` or `grant_platform_admin`.
                tx.touch(USERS, uuid(user_id)).await?;
                if tx
                    .find(MEMBERSHIPS, doc! { "user_id": uuid(user_id) })
                    .await?
                    .is_some()
                    || tx
                        .find(PLATFORM_ADMINS, doc! { "_id": uuid(user_id) })
                        .await?
                        .is_some()
                {
                    return Ok(None);
                }
                if let Some(email) = user.opt_text("email")? {
                    let normalized = email.to_lowercase();
                    email_value(&[&normalized])
                        .release(tx, &user_id.to_string())
                        .await?;
                }
                if let Some(phone) = user.opt_text("verified_phone_number")? {
                    super::oidc::verified_phone_value(&[&phone])
                        .release(tx, &user_id.to_string())
                        .await?;
                }
                tx.delete(USERS, doc! { "_id": uuid(user_id) }).await?;
                Ok(Some(Job::Account(user_id).leave(tx).await?))
            })?;
            if let Some(work) = work {
                work.start(&self.db).await;
            }
        }
        Ok(())
    }

    #[tracing::instrument(skip(self, user_ids))]
    async fn emails_verified(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, bool>, Error> {
        if user_ids.is_empty() {
            return Ok(HashMap::new());
        }
        let mut out = HashMap::new();
        for chunk in user_ids.chunks(IN) {
            let docs = self
                .db
                .list_projected(
                    USERS,
                    doc! { "_id": { "$in": uuids(chunk.iter().copied()) } },
                    doc! { "_id": 1, "email_verified": 1 },
                )
                .await?;
            for doc in &docs {
                let verified = doc
                    .opt("email_verified", bson::Bson::as_bool)?
                    .unwrap_or(false);
                out.insert(doc.uuid("_id")?, verified);
            }
        }
        Ok(out)
    }

    #[tracing::instrument(skip(self, user_ids), fields(%org_id))]
    async fn user_attributes(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Value>, Error> {
        if user_ids.is_empty() || !self.org_is_live(org_id).await? {
            return Ok(HashMap::new());
        }
        let mut out = HashMap::new();
        for chunk in user_ids.chunks(IN) {
            let ids: Vec<String> = chunk.iter().map(|uid| member_id(org_id, *uid)).collect();
            let docs = self
                .db
                .list(USER_ATTRIBUTES, doc! { "_id": { "$in": ids } })
                .await?;
            for doc in &docs {
                out.insert(doc.uuid("user_id")?, doc.json("attributes")?);
            }
        }
        Ok(out)
    }

    #[tracing::instrument(skip(self, attributes), fields(%org_id, %user_id))]
    async fn set_user_attributes(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error> {
        let id = member_id(org_id, user_id);
        let prefix = persistent_attribute("");
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            if !tx.touch(MEMBERSHIPS, id.as_str()).await? {
                return Err(Error::not_found("Membership", format!("{org_id}/{user_id}")).into());
            }
            let mut merged = attributes.as_object().cloned().unwrap_or_default();
            if let Some(existing) = tx.find(USER_ATTRIBUTES, doc! { "_id": &id }).await? {
                let old: Map<String, Value> = existing.json("attributes")?;
                for (key, value) in old {
                    if key.starts_with(&prefix) && !merged.contains_key(&key) {
                        merged.insert(key, value);
                    }
                }
            }
            let encoded = json(&Value::Object(merged))?;
            tx.put(
                USER_ATTRIBUTES,
                &id,
                doc! {
                    "_id": &id,
                    "org_id": uuid(org_id),
                    "user_id": uuid(user_id),
                    "attributes": encoded,
                },
            )
            .await
        })
    }

    #[tracing::instrument(skip(self, user_ids), fields(%org_id))]
    async fn user_not_before(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, Error> {
        if user_ids.is_empty() || !self.org_is_live(org_id).await? {
            return Ok(HashMap::new());
        }
        let mut out = HashMap::new();
        for chunk in user_ids.chunks(IN) {
            let ids: Vec<String> = chunk.iter().map(|uid| member_id(org_id, *uid)).collect();
            let docs = self
                .db
                .list(USER_NOT_BEFORE, doc! { "_id": { "$in": ids } })
                .await?;
            for doc in &docs {
                out.insert(doc.uuid("user_id")?, doc.int("not_before")?);
            }
        }
        Ok(out)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, not_before))]
    async fn set_user_not_before(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        not_before: i64,
    ) -> Result<(), Error> {
        let Some(seconds) = i32::try_from(not_before)
            .ok()
            .filter(|seconds| *seconds >= 0)
        else {
            return Err(Error::bad_request(
                "notBefore: seconds since the epoch, or 0 for no limit",
            ));
        };
        let id = member_id(org_id, user_id);
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            if !tx.touch(MEMBERSHIPS, id.as_str()).await? {
                return Err(Error::not_found("Membership", format!("{org_id}/{user_id}")).into());
            }
            if seconds == 0 {
                tx.delete(USER_NOT_BEFORE, doc! { "_id": &id }).await?;
            } else {
                tx.put(
                    USER_NOT_BEFORE,
                    &id,
                    doc! {
                        "_id": &id,
                        "org_id": uuid(org_id),
                        "user_id": uuid(user_id),
                        "not_before": Bson::Int64(i64::from(seconds)),
                    },
                )
                .await?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn credential_dates(&self, user_id: Uuid) -> Result<CredentialDates, Error> {
        let (user, cred, mfa): (Option<Document>, Option<Document>, Option<Document>) = tokio::try_join!(
            self.db
                .authorizing_read_projected(USERS, uuid(user_id), id_only_projection()),
            self.db.authorizing_read_projected(
                CREDENTIALS,
                uuid(user_id),
                doc! { "_id": 1, "password_hash": 1, "set_at": 1 },
            ),
            self.db.authorizing_read_projected(
                MFA,
                uuid(user_id),
                doc! { "_id": 1, "org_id": 1, "confirmed_at": 1 },
            ),
        )?;
        if user.is_none() {
            return Ok(CredentialDates::default());
        }
        let password = match cred {
            Some(doc) => match (doc.opt_text("password_hash")?, doc.opt_at("set_at")?) {
                (Some(hash), Some(set_at)) => Some((hash, set_at)),
                _ => None,
            },
            None => None,
        };
        let totp_confirmed_at = mfa
            .map(|doc| doc.opt_at("confirmed_at"))
            .transpose()?
            .flatten();
        Ok(CredentialDates {
            password,
            totp_confirmed_at,
        })
    }

    #[tracing::instrument(skip(self, name), fields(%org_id, %group_id))]
    async fn rename_group(&self, org_id: Uuid, group_id: Uuid, name: &str) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(group) = tx
                .find(
                    GROUPS,
                    doc! { "_id": uuid(group_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(());
            };
            authorization_changed(tx, org_id).await?;
            let update = if group.get("scim_revision").is_some() {
                doc! {
                    "$set": { "name": name, "scim_updated_at": micros(now()) },
                    "$inc": { "scim_revision": 1_i64 },
                }
            } else {
                doc! { "$set": { "name": name } }
            };
            tx.update(GROUPS, uuid(group_id), update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id, ?parent_group_id))]
    async fn move_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        parent_group_id: Option<Uuid>,
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let docs = tx.list(GROUPS, doc! { "org_id": uuid(org_id) }).await?;
            let mut parents = HashMap::with_capacity(docs.len());
            let mut has_scim_rev = false;
            for doc in &docs {
                let id = doc.uuid("_id")?;
                if id == group_id {
                    has_scim_rev = doc.get("scim_revision").is_some();
                }
                parents.insert(id, doc.opt_uuid("parent_group_id")?);
            }
            if !parents.contains_key(&group_id) {
                return Err(Error::not_found("Group", group_id.to_string()).into());
            }
            if let Some(parent) = parent_group_id {
                if !parents.contains_key(&parent) {
                    return Err(Error::not_found("Group", parent.to_string()).into());
                }
                let mut cursor = Some(parent);
                let mut steps = 0usize;
                while let Some(id) = cursor {
                    if id == group_id {
                        return Err(Error::bad_request(
                            "a group cannot be moved under itself or one of its sub-groups",
                        )
                        .into());
                    }
                    steps += 1;
                    if steps > parents.len() {
                        break;
                    }
                    cursor = parents.get(&id).copied().flatten();
                }
            }
            authorization_changed(tx, org_id).await?;
            let update = if has_scim_rev {
                doc! {
                    "$set": {
                        "parent_group_id": parent_group_id.map(uuid),
                        "scim_updated_at": micros(now()),
                    },
                    "$inc": { "scim_revision": 1_i64 },
                }
            } else {
                doc! { "$set": { "parent_group_id": parent_group_id.map(uuid) } }
            };
            tx.update(GROUPS, uuid(group_id), update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn group_attributes(&self, org_id: Uuid) -> Result<HashMap<Uuid, Value>, Error> {
        let (live, docs) = try_join(
            self.org_is_live(org_id),
            self.db.list_projected(
                GROUPS,
                doc! { "org_id": uuid(org_id) },
                doc! { "_id": 1, "attributes": 1 },
            ),
        )
        .await?;
        if !live {
            return Ok(HashMap::new());
        }
        let mut out = HashMap::new();
        for doc in &docs {
            if let Some(attributes) = doc.opt_json("attributes")? {
                out.insert(doc.uuid("_id")?, attributes);
            }
        }
        Ok(out)
    }

    #[tracing::instrument(skip(self, attributes), fields(%org_id, %group_id))]
    async fn set_group_attributes(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error> {
        let encoded = json(attributes)?;
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || tx
                    .find(
                        GROUPS,
                        doc! { "_id": uuid(group_id), "org_id": uuid(org_id) },
                    )
                    .await?
                    .is_none()
            {
                return Ok(());
            }
            tx.update(
                GROUPS,
                uuid(group_id),
                doc! { "$set": { "attributes": &encoded } },
            )
            .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn group_descriptions(&self, org_id: Uuid) -> Result<HashMap<Uuid, String>, Error> {
        let (live, docs) = try_join(
            self.org_is_live(org_id),
            self.db.list_projected(
                GROUPS,
                doc! { "org_id": uuid(org_id) },
                doc! { "_id": 1, "description": 1 },
            ),
        )
        .await?;
        if !live {
            return Ok(HashMap::new());
        }
        let mut out = HashMap::new();
        for doc in &docs {
            if let Some(description) = doc.opt_text("description")? {
                if !description.is_empty() {
                    out.insert(doc.uuid("_id")?, description);
                }
            }
        }
        Ok(out)
    }

    #[tracing::instrument(skip(self, description), fields(%org_id, %group_id))]
    async fn set_group_description(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        description: Option<&str>,
    ) -> Result<(), Error> {
        let description = description.filter(|d| !d.is_empty());
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || tx
                    .find(
                        GROUPS,
                        doc! { "_id": uuid(group_id), "org_id": uuid(org_id) },
                    )
                    .await?
                    .is_none()
            {
                return Ok(());
            }
            let update = match description {
                Some(text) => doc! { "$set": { "description": text } },
                None => doc! { "$unset": { "description": "" } },
            };
            tx.update(GROUPS, uuid(group_id), update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self))]
    async fn client_extras(&self, client_id: &str) -> Result<Option<Value>, Error> {
        let found = self
            .db
            .authorizing_read_projected(
                OAUTH_CLIENTS,
                client_id,
                doc! { "_id": 1, "org_id": 1, "extras": 1 },
            )
            .await?;
        let Some(found) = in_live_org(&self.db, found).await? else {
            return Ok(None);
        };
        found.opt_json("extras")
    }

    #[tracing::instrument(skip(self, extras))]
    async fn set_client_extras(&self, client_id: &str, extras: &Value) -> Result<(), Error> {
        let encoded = json(extras)?;
        transaction!(&self.db, |tx| {
            let Some(client) = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await? else {
                return Err(no_client(client_id).into());
            };
            if !is_live_in(tx, &client).await? {
                return Err(no_client(client_id).into());
            }
            // `fullScopeAllowed` is one of them.
            authorization_changed(tx, client.uuid("org_id")?).await?;
            tx.update(
                OAUTH_CLIENTS,
                client_id,
                doc! { "$set": { "extras": &encoded } },
            )
            .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn seed_realm_management(&self, org_id: Uuid) -> Result<(), Error> {
        let client_id = realm_management_client_id(org_id);
        let empty_attrs = json(&Value::Object(Map::new()))?;
        transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            ensure_roles_client(tx, org_id, &client_id, REALM_MANAGEMENT).await?;
            let at = micros(now());
            let mut present = HashSet::with_capacity(AdminRole::ALL.len());
            for role in AdminRole::ALL {
                let role_id = role.id(org_id);
                if tx
                    .find(KEYCLOAK_ROLES, doc! { "_id": uuid(role_id) })
                    .await?
                    .is_some()
                {
                    present.insert(role_id);
                } else if role_name_owner(tx, org_id, Some(&client_id), role.name())
                    .await?
                    .is_none()
                {
                    claim_role_name(tx, org_id, Some(&client_id), role.name(), role_id).await?;
                    tx.insert_missing(
                        KEYCLOAK_ROLES,
                        doc! {
                            "_id": uuid(role_id),
                            "org_id": uuid(org_id),
                            "client_id": &client_id,
                            "name": role.name(),
                            "description": format!("${{role_{}}}", role.name()),
                            "attributes": &empty_attrs,
                            "instance_id": uuid(Uuid::new_v4()),
                            "created_at": at,
                        },
                    )
                    .await?;
                    present.insert(role_id);
                }
            }
            for role in AdminRole::ALL {
                let role_id = role.id(org_id);
                if !present.contains(&role_id) {
                    continue;
                }
                for child in role.composites() {
                    let child_id = child.id(org_id);
                    if !present.contains(&child_id) {
                        continue;
                    }
                    let id = composite_id(role_id, child_id);
                    tx.put(
                        KEYCLOAK_ROLE_COMPOSITES,
                        &id,
                        doc! {
                            "_id": &id,
                            "org_id": uuid(org_id),
                            "parent_id": uuid(role_id),
                            "child_id": uuid(child_id),
                        },
                    )
                    .await?;
                }
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn seed_default_roles(&self, org_id: Uuid) -> Result<(), Error> {
        let known = self
            .db
            .authorizing_read_projected(
                KEYCLOAK_ROLES,
                uuid(default_role_id(org_id)),
                id_only_projection(),
            )
            .await?;
        if known.is_some() {
            return Ok(());
        }
        transaction!(&self.db, |tx| { seed_default_roles_in(tx, org_id).await })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn seed_broker(&self, org_id: Uuid) -> Result<Uuid, Error> {
        let candidate_role_id = Uuid::now_v7();
        let empty_attrs = json(&Value::Object(Map::new()))?;
        transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            let org = org_id.to_string();
            let broker_val = [org.as_str(), BROKER];
            let existing_client = match name_value(&broker_val).owner_in(tx).await? {
                Some(owner) => match tx
                    .find(
                        OAUTH_CLIENTS,
                        doc! { "_id": &owner, "org_id": uuid(org_id) },
                    )
                    .await?
                {
                    Some(doc) if doc.opt_text("keycloak_client_id")?.as_deref() == Some(BROKER) => {
                        Some(owner)
                    }
                    _ => None,
                },
                None => None,
            };
            let client_id = match existing_client {
                Some(client_id) => client_id,
                None => {
                    let client_id = broker_client_id(org_id);
                    ensure_roles_client(tx, org_id, &client_id, BROKER).await?;
                    client_id
                }
            };
            if let Some(owner) = role_name_owner(tx, org_id, Some(&client_id), READ_TOKEN).await? {
                let role_id = Uuid::parse_str(&owner)
                    .map_err(|_| Error::Database("the owner of a unique keycloak_role".into()))?;
                return Ok(role_id);
            }
            claim_role_name(tx, org_id, Some(&client_id), READ_TOKEN, candidate_role_id).await?;
            tx.insert_missing(
                KEYCLOAK_ROLES,
                doc! {
                    "_id": uuid(candidate_role_id),
                    "org_id": uuid(org_id),
                    "client_id": &client_id,
                    "name": READ_TOKEN,
                    "description": format!("${{role_{READ_TOKEN}}}"),
                    "attributes": &empty_attrs,
                    "instance_id": uuid(Uuid::new_v4()),
                    "created_at": micros(now()),
                },
            )
            .await?;
            Ok(candidate_role_id)
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn service_accounts(&self, org_id: Uuid) -> Result<Vec<ServiceAccount>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            tx.list(SERVICE_ACCOUNTS, doc! { "org_id": uuid(org_id) })
                .await
        })?;
        let mut accounts: Vec<ServiceAccount> = found
            .unwrap_or_default()
            .iter()
            .map(service_account_from)
            .collect::<Result<_, _>>()?;
        accounts.sort_by(|a, b| a.username.cmp(&b.username));
        Ok(accounts)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn service_account(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<ServiceAccount>, Error> {
        let (live, doc): (bool, Option<Document>) = try_join(
            self.org_is_live(org_id),
            self.db.authorizing_read(SERVICE_ACCOUNTS, uuid(user_id)),
        )
        .await?;
        let Some(doc) = doc.filter(|_| live) else {
            return Ok(None);
        };
        if doc.uuid("org_id")? != org_id {
            return Ok(None);
        }
        service_account_from(&doc).map(Some)
    }

    #[tracing::instrument(skip(self))]
    async fn client_service_account(
        &self,
        client_id: &str,
    ) -> Result<Option<ServiceAccount>, Error> {
        let val = [client_id];
        let found = service_account_client_value(&val)
            .find(&self.db, SERVICE_ACCOUNTS, |doc| {
                Ok(doc.text("client_id")? == client_id)
            })
            .await?;
        let found = in_live_org(&self.db, found).await?;
        found.as_ref().map(service_account_from).transpose()
    }

    #[tracing::instrument(skip(self, account), fields(%org_id, user_id = %account.user_id))]
    async fn create_service_account(
        &self,
        org_id: Uuid,
        account: &ServiceAccount,
    ) -> Result<bool, Error> {
        let attributes = json(&account.attributes)?;
        transaction!(&self.db, |tx| {
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || tx
                    .find(
                        OAUTH_CLIENTS,
                        doc! { "_id": &account.client_id, "org_id": uuid(org_id) },
                    )
                    .await?
                    .is_none()
                || !tx.touch(OAUTH_CLIENTS, account.client_id.as_str()).await?
            {
                return Err(no_client(&account.client_id).into());
            }
            let client_val = [account.client_id.as_str()];
            let client_unique = service_account_client_value(&client_val);
            if client_unique.owner_in(tx).await?.is_some() {
                // ON CONFLICT (client_id) DO NOTHING -> existing stays, return true.
                return Ok(true);
            }
            let org = org_id.to_string();
            let username_val = [org.as_str(), account.username.as_str()];
            let username_unique = service_account_username_value(&username_val);
            if username_unique.owner_in(tx).await?.is_some()
                || tx
                    .find(SERVICE_ACCOUNTS, doc! { "_id": uuid(account.user_id) })
                    .await?
                    .is_some()
            {
                return Ok(false);
            }
            authorization_changed(tx, org_id).await?;
            let owner = account.user_id.to_string();
            claim_or_race(&client_unique, tx, &owner).await?;
            claim_or_race(&username_unique, tx, &owner).await?;
            tx.insert_missing(
                SERVICE_ACCOUNTS,
                doc! {
                    "_id": uuid(account.user_id),
                    "org_id": uuid(org_id),
                    "client_id": &account.client_id,
                    "username": &account.username,
                    "enabled": account.enabled,
                    "first_name": &account.first_name,
                    "last_name": &account.last_name,
                    "attributes": &attributes,
                    "instance_id": uuid(Uuid::new_v4()),
                    "created_at": micros(account.created_at),
                },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, account), fields(user_id = %account.user_id))]
    async fn update_service_account(&self, account: &ServiceAccount) -> Result<(), Error> {
        let attributes = json(&account.attributes)?;
        transaction!(&self.db, |tx| {
            let Some(found) = tx
                .find(SERVICE_ACCOUNTS, doc! { "_id": uuid(account.user_id) })
                .await?
            else {
                return Ok(());
            };
            let org_id = found.uuid("org_id")?;
            let old_username = found.text("username")?;
            authorization_changed(tx, org_id).await?;
            if old_username != account.username {
                let org = org_id.to_string();
                let owner = account.user_id.to_string();
                let new_val = [org.as_str(), account.username.as_str()];
                let new_unique = service_account_username_value(&new_val);
                if let Some(existing) = new_unique.owner_in(tx).await? {
                    if existing != owner {
                        return Err(Error::Conflict(format!(
                            "User {} already exists",
                            account.username
                        ))
                        .into());
                    }
                } else {
                    claim_or_race(&new_unique, tx, &owner).await?;
                }
                let old_val = [org.as_str(), old_username.as_str()];
                let old_unique = service_account_username_value(&old_val);
                if old_unique.owner_in(tx).await?.as_deref() == Some(owner.as_str()) {
                    old_unique.release(tx, &owner).await?;
                }
            }
            tx.update(
                SERVICE_ACCOUNTS,
                uuid(account.user_id),
                doc! {
                    "$set": {
                        "username": &account.username,
                        "enabled": account.enabled,
                        "first_name": &account.first_name,
                        "last_name": &account.last_name,
                        "attributes": &attributes,
                    }
                },
            )
            .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn delete_service_account(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(account) = tx
                .find(
                    SERVICE_ACCOUNTS,
                    doc! { "_id": uuid(user_id), "org_id": uuid(org_id) },
                )
                .await?
            else {
                return Ok(());
            };
            authorization_changed(tx, org_id).await?;
            delete_service_account_in(tx, org_id, &account).await
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn service_account_groups(&self, user_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let Some(sa) = self
            .db
            .authorizing_read_projected(
                SERVICE_ACCOUNTS,
                uuid(user_id),
                doc! { "_id": 1, "org_id": 1 },
            )
            .await?
        else {
            return Ok(Vec::new());
        };
        let org_id = sa.uuid("org_id")?;
        let found = of_one_moment!(&self.db, org_id, |tx| {
            if tx
                .find(
                    SERVICE_ACCOUNTS,
                    doc! { "_id": uuid(user_id), "org_id": uuid(org_id) },
                )
                .await?
                .is_none()
            {
                return Ok(Vec::new());
            }
            let links = tx
                .list(
                    SERVICE_ACCOUNT_GROUPS,
                    doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) },
                )
                .await?;
            let group_ids: Vec<Uuid> = links
                .iter()
                .map(|doc| doc.uuid("group_id"))
                .collect::<Result<_, _>>()?;
            let mut live_groups = Vec::with_capacity(group_ids.len());
            for chunk in group_ids.chunks(IN) {
                let docs = tx
                    .list(
                        GROUPS,
                        doc! {
                            "_id": { "$in": uuids(chunk.iter().copied()) },
                            "org_id": uuid(org_id),
                        },
                    )
                    .await?;
                for doc in &docs {
                    live_groups.push(doc.uuid("_id")?);
                }
            }
            Ok(live_groups)
        })?;
        Ok(found.unwrap_or_default())
    }

    #[tracing::instrument(skip(self), fields(%user_id, %group_id, member))]
    async fn set_service_account_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
        member: bool,
    ) -> Result<(), Error> {
        let id = service_account_group_id(user_id, group_id);
        transaction!(&self.db, |tx| {
            if !member {
                if let Some(found) = tx.find(SERVICE_ACCOUNT_GROUPS, doc! { "_id": &id }).await? {
                    let org_id = found.uuid("org_id")?;
                    authorization_changed_if_live(tx, org_id).await?;
                    tx.delete(SERVICE_ACCOUNT_GROUPS, doc! { "_id": &id })
                        .await?;
                }
                return Ok(());
            }
            let Some(sa) = tx
                .find(SERVICE_ACCOUNTS, doc! { "_id": uuid(user_id) })
                .await?
            else {
                return Err(Error::not_found("Group", group_id.to_string()).into());
            };
            let org_id = sa.uuid("org_id")?;
            if tx
                .find(
                    GROUPS,
                    doc! { "_id": uuid(group_id), "org_id": uuid(org_id) },
                )
                .await?
                .is_none()
            {
                return Err(Error::not_found("Group", group_id.to_string()).into());
            }
            authorization_changed(tx, org_id).await?;
            tx.put(
                SERVICE_ACCOUNT_GROUPS,
                &id,
                doc! {
                    "_id": &id,
                    "org_id": uuid(org_id),
                    "user_id": uuid(user_id),
                    "group_id": uuid(group_id),
                },
            )
            .await
        })
    }

    #[tracing::instrument(skip(self, query, rule))]
    async fn online_sessions(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
        page: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error> {
        keycloak_sessions::online_sessions(&self.db, query, rule, page).await
    }

    #[tracing::instrument(skip(self, query, rule))]
    async fn online_session_counts(
        &self,
        query: &SessionQuery<'_>,
        rule: &SessionRule,
    ) -> Result<HashMap<String, u64>, Error> {
        keycloak_sessions::online_session_counts(&self.db, query, rule).await
    }

    #[tracing::instrument(skip(self, query))]
    async fn offline_clients(
        &self,
        query: &SessionQuery<'_>,
    ) -> Result<Vec<(String, ClientLifetimes)>, Error> {
        keycloak_sessions::offline_clients(&self.db, query).await
    }

    #[tracing::instrument(skip(self, query, policies))]
    async fn offline_sessions(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
        page: SessionPage,
    ) -> Result<Vec<KeycloakSession>, Error> {
        keycloak_sessions::offline_sessions(&self.db, query, policies, page).await
    }

    #[tracing::instrument(skip(self, query, policies))]
    async fn offline_session_counts(
        &self,
        query: &SessionQuery<'_>,
        policies: &[ClientRefreshPolicy],
    ) -> Result<HashMap<String, u64>, Error> {
        keycloak_sessions::offline_session_counts(&self.db, query, policies).await
    }

    #[tracing::instrument(skip(self))]
    async fn revoke_client_offline_families(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        client_id: &str,
    ) -> Result<u64, Error> {
        let mut cursor = self
            .db
            .collection::<Document>(REFRESH_FAMILIES)
            .find(doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) })
            .projection(doc! { "_id": 1, "client_id": 1, "offline": 1, "revoked_at": 1 })
            .await
            .map_err(db_error)?;
        let at = now();
        let mut revoked = 0_u64;
        let mut batch = Vec::with_capacity(IN);
        while let Some(doc) = cursor.try_next().await.map_err(db_error)? {
            let matches_client = doc.get_str("client_id").ok() == Some(client_id);
            let is_offline = doc.get_bool("offline").unwrap_or(false);
            let is_live = doc
                .get("revoked_at")
                .is_none_or(|v| matches!(v, bson::Bson::Null));
            if !matches_client || !is_offline || !is_live {
                continue;
            }
            batch.push(doc.uuid("_id")?);
            if batch.len() >= IN {
                let updated = self
                    .db
                    .collection::<Document>(REFRESH_FAMILIES)
                    .update_many(
                        doc! {
                            "_id": { "$in": uuids(batch.iter().copied()) },
                            "revoked_at": null,
                        },
                        doc! {
                            "$set": {
                                "revoked_at": micros(at),
                                "revoked_reason": FamilyRevocationReason::Revoked.as_str(),
                            },
                            "$inc": { "rev": 1_i64 },
                        },
                    )
                    .await
                    .map_err(db_error)?;
                revoked += updated.modified_count;
                batch.clear();
            }
        }
        if !batch.is_empty() {
            let updated = self
                .db
                .collection::<Document>(REFRESH_FAMILIES)
                .update_many(
                    doc! {
                        "_id": { "$in": uuids(batch.iter().copied()) },
                        "revoked_at": null,
                    },
                    doc! {
                        "$set": {
                            "revoked_at": micros(at),
                            "revoked_reason": FamilyRevocationReason::Revoked.as_str(),
                        },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await
                .map_err(db_error)?;
            revoked += updated.modified_count;
        }
        Ok(revoked)
    }
}
