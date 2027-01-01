//! Keycloak realm documents, realm SMTP credentials and user-profile config.
//!
//! Each concern has its own item so replacing one cannot erase another. Realm
//! document mutations use optimistic revisions; SMTP fields and their sealed
//! password always change in the same write.

mod accounts;
mod builtins;
mod defaults;
mod port;
mod realms;
mod scopes;
mod sessions;
mod subjects;

pub(crate) use accounts::{delete_client_service_account, snapshot_client_service_account};
pub(crate) use subjects::{user_attributes_key, user_not_before_key};

use std::collections::HashSet;

use hekatekey_core::Error;
use hekatekey_identity::authorization_services::Target;
use hekatekey_identity::keycloak_storage::{
    KeycloakRole, RealmDocumentMutator, RealmMailServer, RoleHolder,
};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::group::group_key;
use super::oauth_client::client_key;
use super::signing_key::{sealed_from, with_sealed};
use super::{
    from_json, get_array, in_live_org, live, lost_race, member_key, now, org_is_live, org_key,
    org_pk, query_org, to_json, MAX_RACES,
};
use crate::item::{Item, REVISION};
use crate::key::Key;
use crate::tx::{backoff, Expr, Tx};
use crate::unique::Unique;

store! {
    /// Keycloak-compatible storage.
    DynamoKeycloakStore
}

pub(crate) fn realm_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#REALM")
}

fn mail_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#MAIL")
}

fn profile_key(org_id: Uuid) -> Key {
    Key::new(org_pk(org_id), "KC#PROFILE")
}

impl DynamoKeycloakStore {
    pub async fn realm_document(&self, org_id: Uuid) -> Result<Value, Error> {
        let item = in_live_org(&self.table, self.table.get(realm_key(org_id)).await?).await?;
        match item {
            Some(item) => item.json("document"),
            None => Ok(Value::Object(Map::new())),
        }
    }

    pub async fn set_realm_document(&self, org_id: Uuid, document: &Value) -> Result<(), Error> {
        let item = Item::new(realm_key(org_id), "keycloak_realm")
            .with("org_id", org_id)
            .with("document", document);
        let mut tx = Tx::new();
        tx.put(&self.table, item, None);
        tx.check(&self.table, org_key(org_id), Expr::live());
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist"))
    }

    pub async fn update_realm_document(
        &self,
        org_id: Uuid,
        mutate: RealmDocumentMutator<'_>,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let [org, current] =
                get_array(&self.table, [org_key(org_id), realm_key(org_id)]).await?;
            if live(org)?.is_none() {
                return Err(Error::not_found("Organization", org_id.to_string()));
            }
            let (mut document, revision, unchanged) = match current {
                Some(item) => {
                    let revision = item.revision()?;
                    (
                        item.json("document")?,
                        revision + 1,
                        Expr::at_revision(revision),
                    )
                }
                None => (Value::Object(Map::new()), 1, Expr::absent()),
            };
            mutate(&mut document)?;
            let item = Item::new(realm_key(org_id), "keycloak_realm")
                .with(REVISION, revision)
                .with("org_id", org_id)
                .with("document", &document);
            let mut tx = Tx::new();
            let put = tx.put(&self.table, item, Some(unchanged));
            tx.check(&self.table, org_key(org_id), Expr::live());
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("the organization does not exist")),
            }
        }
        Err(lost_race("Keycloak realm document"))
    }

    pub async fn realm_mail_server(&self, org_id: Uuid) -> Result<Option<RealmMailServer>, Error> {
        let item = in_live_org(&self.table, self.table.get(mail_key(org_id)).await?).await?;
        let Some(item) = item else { return Ok(None) };
        let password = item
            .opt_str("sealed_kek_id")?
            .map(|_| sealed_from(&item))
            .transpose()?;
        Ok(Some(RealmMailServer {
            fields: from_json(&item, "fields")?,
            password,
        }))
    }

    pub async fn set_realm_mail_server(
        &self,
        org_id: Uuid,
        server: Option<&RealmMailServer>,
    ) -> Result<(), Error> {
        let mut tx = Tx::new();
        match server {
            Some(server) => {
                let item = Item::new(mail_key(org_id), "keycloak_mail_server")
                    .with("org_id", org_id)
                    .with("fields", &to_json(&server.fields)?);
                let item = match &server.password {
                    Some(password) => with_sealed(item, password),
                    None => item,
                };
                tx.put(&self.table, item, None);
            }
            None => {
                tx.delete(&self.table, mail_key(org_id), None);
            }
        }
        tx.check(&self.table, org_key(org_id), Expr::live());
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist"))
    }

    pub async fn user_profile_config(&self, org_id: Uuid) -> Result<Option<Value>, Error> {
        let item = in_live_org(&self.table, self.table.get(profile_key(org_id)).await?).await?;
        item.map(|item| item.json("config")).transpose()
    }

    pub async fn set_user_profile_config(&self, org_id: Uuid, config: &Value) -> Result<(), Error> {
        let item = Item::new(profile_key(org_id), "keycloak_user_profile")
            .with("org_id", org_id)
            .with("config", config);
        let mut tx = Tx::new();
        tx.put(&self.table, item, None);
        tx.check(&self.table, org_key(org_id), Expr::live());
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist"))
    }
}

fn role_key(org_id: Uuid, role_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("KC#ROLE#{role_id}"))
}

fn role_pointer_key(role_id: Uuid) -> Key {
    Key::meta(format!("KCROLE#{role_id}"))
}

fn composite_key(org_id: Uuid, parent: Uuid, child: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("KC#COMP#{parent}#{child}"))
}

fn holder_parts(holder: RoleHolder) -> (&'static str, Uuid) {
    match holder {
        RoleHolder::User(user_id) => ("user", user_id),
        RoleHolder::ServiceAccount(user_id) => ("service_account", user_id),
        RoleHolder::Group(group_id) => ("group", group_id),
    }
}

fn holder_prefix(holder: RoleHolder) -> String {
    let (kind, holder_id) = holder_parts(holder);
    format!("KC#HOLD#{kind}#{holder_id}#ROLE#")
}

fn role_mapping_key(org_id: Uuid, holder: RoleHolder, role_id: Uuid) -> Key {
    Key::new(
        org_pk(org_id),
        format!("{}{role_id}", holder_prefix(holder)),
    )
}

fn holder_key(org_id: Uuid, holder: RoleHolder) -> Option<Key> {
    match holder {
        RoleHolder::User(user_id) => Some(member_key(org_id, user_id)),
        RoleHolder::Group(group_id) => Some(group_key(org_id, group_id)),
        RoleHolder::ServiceAccount(user_id) => Some(service_account_key(org_id, user_id)),
    }
}

fn service_account_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("KC#SERVICE#{user_id}"))
}

fn entity_tag(item: &Item) -> Result<String, Error> {
    if let Some(instance_id) = item.opt_uuid("instance_id")? {
        return Ok(format!("i:{instance_id}"));
    }
    Ok(match item.opt_time("created_at")? {
        Some(created_at) => format!("c:{}", created_at.timestamp_micros()),
        None => format!("v:{}", item.revision()?),
    })
}

impl DynamoKeycloakStore {
    pub(crate) async fn authorization_target_tag(
        &self,
        org_id: Uuid,
        target: &Target,
    ) -> Result<Option<String>, Error> {
        if !org_is_live(&self.table, org_id).await? {
            return Ok(None);
        }
        match target {
            Target::MembershipRole(role) => Ok(Some(format!("m:{}", role.as_str()))),
            Target::Role(role_id) => {
                let item = self.table.get(role_key(org_id, *role_id)).await?;
                item.as_ref().map(entity_tag).transpose()
            }
            Target::Client(client_id) => {
                let Some(item) = self.table.get(client_key(client_id)).await? else {
                    return Ok(None);
                };
                if item.opt_uuid("org_id")? != Some(org_id) {
                    return Ok(None);
                }
                Ok(Some(entity_tag(&item)?))
            }
            Target::User(user_id) => {
                if let Some(member) = self.table.get(member_key(org_id, *user_id)).await? {
                    let invited_at = member.time("invited_at")?;
                    return Ok(Some(format!("m:{}", invited_at.timestamp_micros())));
                }
                let item = self
                    .table
                    .get(service_account_key(org_id, *user_id))
                    .await?;
                item.as_ref().map(entity_tag).transpose()
            }
            Target::Group(group_id) => {
                let item = self.table.get(group_key(org_id, *group_id)).await?;
                item.as_ref().map(entity_tag).transpose()
            }
            Target::ClientScope(scope_id) => {
                let item = self.table.get(scopes::scope_key(org_id, *scope_id)).await?;
                item.as_ref().map(entity_tag).transpose()
            }
        }
    }
}

pub(crate) fn user_role_mapping_prefix(user_id: Uuid) -> String {
    holder_prefix(RoleHolder::User(user_id))
}

fn role_item(org_id: Uuid, role: &KeycloakRole) -> Item {
    Item::new(role_key(org_id, role.role_id), "keycloak_role")
        .with("org_id", org_id)
        .with("role_id", role.role_id)
        .with_opt("client_id", role.client_id.as_deref())
        .with("name", role.name.as_str())
        .with_opt("description", role.description.as_deref())
        .with("attributes", &role.attributes)
        .with("created_at", now())
}

fn role_from(item: &Item) -> Result<KeycloakRole, Error> {
    Ok(KeycloakRole {
        role_id: item.uuid("role_id")?,
        client_id: item.opt_str("client_id")?.map(str::to_string),
        name: item.str("name")?.to_string(),
        description: item.opt_str("description")?.map(str::to_string),
        attributes: item.json("attributes")?,
    })
}

fn no_role(role_id: Uuid) -> Error {
    Error::not_found("Role", role_id.to_string())
}

impl DynamoKeycloakStore {
    async fn role_item_by_id(&self, role_id: Uuid) -> Result<Option<(Uuid, Item)>, Error> {
        let Some(pointer) = self.table.get(role_pointer_key(role_id)).await? else {
            return Ok(None);
        };
        let org_id = pointer.uuid("org_id")?;
        let item = in_live_org(
            &self.table,
            self.table.get(role_key(org_id, role_id)).await?,
        )
        .await?;
        Ok(item.map(|item| (org_id, item)))
    }

    async fn role_by_id(&self, role_id: Uuid) -> Result<Option<(Uuid, KeycloakRole)>, Error> {
        let Some((org_id, item)) = self.role_item_by_id(role_id).await? else {
            return Ok(None);
        };
        Ok(Some((org_id, role_from(&item)?)))
    }

    pub async fn roles(
        &self,
        org_id: Uuid,
        client_id: Option<&str>,
    ) -> Result<Vec<KeycloakRole>, Error> {
        let items = query_org(&self.table, org_id, "KC#ROLE#").await?;
        let mut roles = Vec::new();
        for item in items {
            if item.opt_str("client_id")? == client_id {
                roles.push(role_from(&item)?);
            }
        }
        roles.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.role_id.cmp(&b.role_id)));
        Ok(roles)
    }

    pub async fn all_roles(&self, org_id: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        let items = query_org(&self.table, org_id, "KC#ROLE#").await?;
        let mut roles = items.iter().map(role_from).collect::<Result<Vec<_>, _>>()?;
        roles.sort_by(|a, b| {
            (&a.client_id, &a.name, &a.role_id).cmp(&(&b.client_id, &b.name, &b.role_id))
        });
        Ok(roles)
    }

    pub async fn create_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        if let Some(client_id) = &role.client_id {
            if let Some(sp_id) = client_id
                .strip_prefix("saml:")
                .and_then(|rest| Uuid::parse_str(rest).ok())
            {
                let sp = self
                    .table
                    .get(super::saml::saml_sp_key(org_id, sp_id))
                    .await?;
                if sp.is_none() {
                    return Err(Error::not_found("Client", client_id.clone()));
                }
            } else {
                let client = self.table.get(client_key(client_id)).await?;
                if client.is_none_or(|item| item.opt_uuid("org_id").ok().flatten() != Some(org_id))
                {
                    return Err(Error::not_found("Client", client_id.clone()));
                }
            }
        }
        let owner = role.role_id.to_string();
        let org = org_id.to_string();
        let client = role.client_id.as_deref().unwrap_or("");
        let unique = Unique {
            kind: "KC_ROLE_NAME",
            value: &[org.as_str(), client, role.name.as_str()],
        };
        let mut tx = Tx::new();
        let role_put = tx.put(&self.table, role_item(org_id, role), Some(Expr::absent()));
        let name = unique.claim(&self.table, &mut tx, &owner);
        let pointer = tx.put(
            &self.table,
            Item::new(role_pointer_key(role.role_id), "keycloak_role_pointer")
                .with("org_id", org_id),
            Some(Expr::absent()),
        );
        tx.check(&self.table, org_key(org_id), Expr::live());
        match self.table.commit(tx).await {
            Ok(()) => Ok(true),
            Err(e) if e.failed_at(role_put) || e.failed_at(name) || e.failed_at(pointer) => {
                Ok(false)
            }
            Err(e) => Err(e.unexpected("the organization does not exist")),
        }
    }

    pub async fn update_role(&self, org_id: Uuid, role: &KeycloakRole) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let current = in_live_org(
                &self.table,
                self.table.get(role_key(org_id, role.role_id)).await?,
            )
            .await?;
            let Some(current) = current else {
                return Ok(false);
            };
            let previous = role_from(&current)?;
            let mut next = role.clone();
            next.client_id = previous.client_id.clone();
            let revision = current.revision()?;
            let mut item = role_item(org_id, &next);
            item = item.with(REVISION, revision + 1);
            if let Some(created_at) = current.opt_time("created_at")? {
                item = item.with("created_at", created_at);
            }
            let owner = role.role_id.to_string();
            let org = org_id.to_string();
            let client = previous.client_id.as_deref().unwrap_or("");
            let old_unique = Unique {
                kind: "KC_ROLE_NAME",
                value: &[org.as_str(), client, previous.name.as_str()],
            };
            let new_unique = Unique {
                kind: "KC_ROLE_NAME",
                value: &[org.as_str(), client, next.name.as_str()],
            };
            let mut tx = Tx::new();
            let put = tx.put(&self.table, item, Some(Expr::at_revision(revision)));
            let mut claim = None;
            if previous.name != next.name {
                claim = Some(new_unique.claim(&self.table, &mut tx, &owner));
                old_unique.release(&self.table, &mut tx, &owner);
            }
            tx.check(&self.table, org_key(org_id), Expr::live());
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if claim.is_some_and(|index| e.failed_at(index)) => return Ok(false),
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("update Keycloak role")),
            }
        }
        Err(lost_race("Keycloak role"))
    }

    /// Snapshot every item that [`Self::delete_role`] deletes so a rolled-back
    /// partial import can restore the role, its alias sentinel, composites,
    /// holder mappings, and scope mappings verbatim.
    pub(crate) async fn snapshot_role(
        &self,
        org_id: Uuid,
        role_id: Uuid,
    ) -> Result<Vec<Item>, Error> {
        let Some(current) = self.table.get(role_key(org_id, role_id)).await? else {
            return Ok(Vec::new());
        };
        let role = role_from(&current)?;
        let org = org_id.to_string();
        let client = role.client_id.as_deref().unwrap_or("");
        let unique = Unique {
            kind: "KC_ROLE_NAME",
            value: &[org.as_str(), client, role.name.as_str()],
        };
        let mut items = vec![current];
        let keys = [role_pointer_key(role_id), unique.key()];
        items.extend(self.table.get_many(&keys).await?.into_iter().flatten());
        for comp in query_org(&self.table, org_id, "KC#COMP#").await? {
            if comp.uuid("parent_id")? == role_id || comp.uuid("child_id")? == role_id {
                items.push(comp);
            }
        }
        for hold in query_org(&self.table, org_id, "KC#HOLD#").await? {
            if hold.uuid("role_id")? == role_id {
                items.push(hold);
            }
        }
        for sm in query_org(&self.table, org_id, "KC#SCOPEMAP#").await? {
            if sm.opt_uuid("role_id")? == Some(role_id) {
                items.push(sm);
            }
        }
        Ok(items)
    }

    pub async fn delete_role(&self, org_id: Uuid, role_id: Uuid) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let current = in_live_org(
                &self.table,
                self.table.get(role_key(org_id, role_id)).await?,
            )
            .await?;
            let Some(current) = current else {
                return Ok(());
            };
            let role = role_from(&current)?;
            let edges = self.composite_edges(org_id).await?;
            let edges: Vec<_> = edges
                .into_iter()
                .filter(|(parent, child)| *parent == role_id || *child == role_id)
                .collect();
            let mut mappings = Vec::new();
            for item in query_org(&self.table, org_id, "KC#HOLD#").await? {
                if item.uuid("role_id")? == role_id {
                    mappings.push(item);
                }
            }
            for item in query_org(&self.table, org_id, "KC#SCOPEMAP#").await? {
                if item.opt_uuid("role_id")? == Some(role_id) {
                    mappings.push(item);
                }
            }
            if edges.len() + mappings.len() > 90 {
                return Err(Error::Database(
                    "Keycloak role has too many composites or mappings for one deletion; remove them first"
                        .to_string(),
                ));
            }
            let owner = role_id.to_string();
            let org = org_id.to_string();
            let client = role.client_id.as_deref().unwrap_or("");
            let unique = Unique {
                kind: "KC_ROLE_NAME",
                value: &[org.as_str(), client, role.name.as_str()],
            };
            let mut tx = Tx::new();
            let deleted = tx.delete(
                &self.table,
                role_key(org_id, role_id),
                Some(Expr::at_revision(current.revision()?)),
            );
            unique.release(&self.table, &mut tx, &owner);
            tx.delete(&self.table, role_pointer_key(role_id), None);
            for (parent, child) in edges {
                tx.delete(&self.table, composite_key(org_id, parent, child), None);
            }
            for mapping in mappings {
                tx.delete(&self.table, mapping.key()?, None);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(deleted) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("delete Keycloak role")),
            }
        }
        Err(lost_race("delete Keycloak role"))
    }

    pub async fn roles_with_composites(&self, role_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        let mut found = HashSet::new();
        for role_id in role_ids {
            if !self.composite_children(*role_id).await?.is_empty() {
                found.insert(*role_id);
            }
        }
        Ok(found)
    }

    pub async fn composite_children(&self, parent: Uuid) -> Result<Vec<KeycloakRole>, Error> {
        let Some((org_id, _)) = self.role_by_id(parent).await? else {
            return Ok(Vec::new());
        };
        let items = query_org(&self.table, org_id, &format!("KC#COMP#{parent}#")).await?;
        let mut roles = Vec::new();
        for item in items {
            let child = item.uuid("child_id")?;
            if let Some((child_org, role)) = self.role_by_id(child).await? {
                if child_org == org_id {
                    roles.push(role);
                }
            }
        }
        roles.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.role_id.cmp(&b.role_id)));
        Ok(roles)
    }

    pub async fn composite_edges(&self, org_id: Uuid) -> Result<Vec<(Uuid, Uuid)>, Error> {
        let items = query_org(&self.table, org_id, "KC#COMP#").await?;
        let mut edges = items
            .iter()
            .map(|item| Ok((item.uuid("parent_id")?, item.uuid("child_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        edges.sort_unstable();
        Ok(edges)
    }

    async fn change_composite(&self, parent: Uuid, child: Uuid, add: bool) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let Some((org_id, parent_item)) = self.role_item_by_id(parent).await? else {
                return Err(no_role(parent));
            };
            let Some((child_org, child_item)) = self.role_item_by_id(child).await? else {
                return Err(no_role(child));
            };
            if child_org != org_id {
                return Err(no_role(child));
            }
            let existing = self.table.get(composite_key(org_id, parent, child)).await?;
            if add == existing.is_some() {
                return Ok(());
            }
            let bump = Expr::new("SET v = v + :one").value(":one", 1);
            let mut tx = Tx::new();
            if add {
                tx.put(
                    &self.table,
                    Item::new(composite_key(org_id, parent, child), "keycloak_composite")
                        .with("org_id", org_id)
                        .with("parent_id", parent)
                        .with("child_id", child),
                    Some(Expr::absent()),
                );
            } else {
                tx.delete(&self.table, composite_key(org_id, parent, child), None);
            }
            let parent_change = tx.update(
                &self.table,
                role_key(org_id, parent),
                bump.clone(),
                Some(Expr::at_revision(parent_item.revision()?)),
            );
            let child_change = tx.update(
                &self.table,
                role_key(org_id, child),
                bump,
                Some(Expr::at_revision(child_item.revision()?)),
            );
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e)
                    if e.failed_at(0)
                        || e.failed_at(parent_change)
                        || e.failed_at(child_change) =>
                {
                    backoff(attempt).await
                }
                Err(e) => return Err(e.unexpected("change Keycloak composite")),
            }
        }
        Err(lost_race("Keycloak composite"))
    }

    pub async fn add_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        self.change_composite(parent, child, true).await
    }

    pub async fn remove_composite(&self, parent: Uuid, child: Uuid) -> Result<(), Error> {
        self.change_composite(parent, child, false).await
    }

    pub async fn held_roles(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
    ) -> Result<Vec<KeycloakRole>, Error> {
        let Some(holder_key) = holder_key(org_id, holder) else {
            return Ok(Vec::new());
        };
        let Some(holder_item) = live(self.table.get(holder_key).await?)? else {
            return Ok(Vec::new());
        };
        let mappings = query_org(&self.table, org_id, &holder_prefix(holder)).await?;
        let mut roles = Vec::new();
        for mapping in mappings {
            let role_id = mapping.uuid("role_id")?;
            let role = in_live_org(
                &self.table,
                self.table.get(role_key(org_id, role_id)).await?,
            )
            .await?;
            if let Some(role) = role {
                roles.push(role_from(&role)?);
            }
        }
        if !matches!(holder, RoleHolder::Group(_))
            && holder_item.opt_bool("default_role")?.unwrap_or(true)
        {
            let default_id = hekatekey_identity::keycloak_default_roles::default_role_id(org_id);
            if let Some(role) = in_live_org(
                &self.table,
                self.table.get(role_key(org_id, default_id)).await?,
            )
            .await?
            {
                roles.push(role_from(&role)?);
            }
        }
        roles.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.role_id.cmp(&b.role_id)));
        roles.dedup_by_key(|role| role.role_id);
        Ok(roles)
    }

    pub async fn set_role_mapping(
        &self,
        org_id: Uuid,
        holder: RoleHolder,
        role_id: Uuid,
        mapped: bool,
    ) -> Result<(), Error> {
        let missing = || {
            let (_, holder_id) = holder_parts(holder);
            Error::not_found("RoleMapping", format!("{holder_id}/{role_id}"))
        };
        let Some(holder_key) = holder_key(org_id, holder) else {
            return if mapped { Err(missing()) } else { Ok(()) };
        };
        let (org, role, holder_item) = tokio::try_join!(
            self.table.get(org_key(org_id)),
            self.table.get(role_key(org_id, role_id)),
            self.table.get(holder_key.clone()),
        )?;
        if live(org)?.is_none() || live(role)?.is_none() || live(holder_item)?.is_none() {
            return if mapped { Err(missing()) } else { Ok(()) };
        }

        let mapping_key = role_mapping_key(org_id, holder, role_id);
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        let bump = || Expr::new("SET v = v + :one").value(":one", 1);
        tx.update(
            &self.table,
            role_key(org_id, role_id),
            bump(),
            Some(Expr::live()),
        );
        let default_id = hekatekey_identity::keycloak_default_roles::default_role_id(org_id);
        let holder_change = if role_id == default_id && !matches!(holder, RoleHolder::Group(_)) {
            Expr::new("SET v = v + :one, default_role = :mapped")
                .value(":one", 1)
                .value(":mapped", mapped)
        } else {
            bump()
        };
        tx.update(&self.table, holder_key, holder_change, Some(Expr::live()));
        if mapped {
            let (kind, holder_id) = holder_parts(holder);
            let item = Item::new(mapping_key, "keycloak_role_mapping")
                .with("org_id", org_id)
                .with("holder_kind", kind)
                .with("holder_id", holder_id)
                .with("role_id", role_id);
            tx.put(&self.table, item, None);
        } else {
            tx.delete(&self.table, mapping_key, None);
        }
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(crate::TxError::Condition(_)) if !mapped => Ok(()),
            Err(crate::TxError::Condition(_)) => Err(missing()),
            Err(e) => Err(e.unexpected("change Keycloak role mapping")),
        }
    }

    pub async fn role_members(&self, org_id: Uuid, role_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let items = query_org(&self.table, org_id, "KC#HOLD#").await?;
        let mut members = Vec::new();
        for item in items {
            if item.uuid("role_id")? == role_id
                && matches!(item.str("holder_kind")?, "user" | "service_account")
            {
                members.push(item.uuid("holder_id")?);
            }
        }
        if role_id == hekatekey_identity::keycloak_default_roles::default_role_id(org_id)
            && in_live_org(
                &self.table,
                self.table.get(role_key(org_id, role_id)).await?,
            )
            .await?
            .is_some()
        {
            for item in query_org(&self.table, org_id, "MEMBER#").await? {
                if item.opt_bool("default_role")?.unwrap_or(true) {
                    members.push(item.uuid("user_id")?);
                }
            }
            for item in query_org(&self.table, org_id, "KC#SERVICE#").await? {
                if item.opt_bool("default_role")?.unwrap_or(true) {
                    members.push(item.uuid("user_id")?);
                }
            }
        }
        members.sort_unstable();
        members.dedup();
        Ok(members)
    }
}
