use std::collections::{HashMap, HashSet};

use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{RoleClaims, RoleHolder};
use hekatekey_identity::oidc::UserProfile;
use hekatekey_identity::protocol_mapper::{GroupMembership, Subject};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::super::oauth_client::client_key;
use super::super::{
    in_live_org, live, member_key, opt_from_json, org_key, org_pk, query_org, user_key, MAX_RACES,
};
use super::DynamoKeycloakStore;
use crate::item::{Item, REVISION};
use crate::key::Key;
use crate::tx::{backoff, Expr, Tx};

const PERSISTENT_NAME_ID: &str = "saml.persistent.name.id.for.";

pub(crate) fn user_attributes_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("KC#USER_ATTR#{user_id}"))
}

fn scim_user_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SCIMUSER#{user_id}"))
}

pub(crate) fn user_not_before_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("KC#USER_NOT_BEFORE#{user_id}"))
}

fn object_attributes(item: &Item) -> Result<Map<String, Value>, Error> {
    Ok(item
        .opt_json("attributes")?
        .and_then(|value| value.as_object().cloned())
        .unwrap_or_default())
}

fn into_object(value: Value) -> Map<String, Value> {
    value.as_object().cloned().unwrap_or_default()
}

impl DynamoKeycloakStore {
    pub async fn user_attributes(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, Value>, Error> {
        if live(self.table.get(org_key(org_id)).await?)?.is_none() {
            return Ok(HashMap::new());
        }
        let keys: Vec<_> = user_ids
            .iter()
            .map(|user_id| user_attributes_key(org_id, *user_id))
            .collect();
        let mut attributes = HashMap::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            attributes.insert(item.uuid("user_id")?, item.json("attributes")?);
        }
        Ok(attributes)
    }

    pub async fn set_user_attributes(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error> {
        let Some(next) = attributes.as_object() else {
            return Err(Error::bad_request("user attributes must be a JSON object"));
        };
        for attempt in 0..MAX_RACES {
            let Some(member) = live(self.table.get(member_key(org_id, user_id)).await?)? else {
                return Err(Error::not_found("Membership", user_id.to_string()));
            };
            let current = self.table.get(user_attributes_key(org_id, user_id)).await?;
            let mut merged = next.clone();
            if let Some(current) = &current {
                for (name, value) in object_attributes(current)? {
                    if name.starts_with(PERSISTENT_NAME_ID) && !merged.contains_key(&name) {
                        merged.insert(name, value);
                    }
                }
            }
            let (revision, condition) = match &current {
                Some(item) => (item.revision()? + 1, Expr::at_revision(item.revision()?)),
                None => (1, Expr::absent()),
            };
            let item = Item::new(
                user_attributes_key(org_id, user_id),
                "keycloak_user_attributes",
            )
            .with(REVISION, revision)
            .with("org_id", org_id)
            .with("user_id", user_id)
            .with("attributes", &Value::Object(merged));
            let mut tx = Tx::new();
            let changed = tx.put(&self.table, item, Some(condition));
            tx.update(
                &self.table,
                member_key(org_id, user_id),
                super::scopes::bump(),
                Some(Expr::at_revision(member.revision()?)),
            );
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("set Keycloak user attributes")),
            }
        }
        Err(super::lost_race("Keycloak user attributes"))
    }

    pub async fn user_not_before(
        &self,
        org_id: Uuid,
        user_ids: &[Uuid],
    ) -> Result<HashMap<Uuid, i64>, Error> {
        if user_ids.is_empty() || live(self.table.get(org_key(org_id)).await?)?.is_none() {
            return Ok(HashMap::new());
        }
        let keys: Vec<_> = user_ids
            .iter()
            .map(|user_id| user_not_before_key(org_id, *user_id))
            .collect();
        let mut clocks = HashMap::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            clocks.insert(item.uuid("user_id")?, item.int("not_before")?);
        }
        Ok(clocks)
    }

    pub async fn set_user_not_before(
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
        if live(self.table.get(member_key(org_id, user_id)).await?)?.is_none() {
            return Err(Error::not_found("Membership", user_id.to_string()));
        }
        let key = user_not_before_key(org_id, user_id);
        let mut tx = Tx::new();
        let member = super::super::org::tie_to_member(&self.table, &mut tx, org_id, user_id);
        if seconds == 0 {
            tx.delete(&self.table, key, None);
        } else {
            let item = Item::new(key, "keycloak_user_not_before")
                .with("org_id", org_id)
                .with("user_id", user_id)
                .with("not_before", i64::from(seconds));
            tx.put(&self.table, item, None);
        }
        self.table.commit(tx).await.map_err(|e| {
            if e.failed_at(member) {
                Error::not_found("Membership", user_id.to_string())
            } else {
                e.unexpected("set a user's notBefore")
            }
        })
    }

    async fn subject_groups(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        service_account: bool,
    ) -> Result<Vec<GroupMembership>, Error> {
        let direct = if service_account {
            self.service_account_groups(user_id).await?
        } else {
            query_org(&self.table, org_id, &format!("UG#{user_id}#"))
                .await?
                .iter()
                .map(|item| item.uuid("group_id"))
                .collect::<Result<Vec<_>, _>>()?
        };
        let items = query_org(&self.table, org_id, "GROUP#").await?;
        let mut by_id = HashMap::new();
        for item in items {
            if let Some(item) = live(Some(item))? {
                by_id.insert(item.uuid("group_id")?, item);
            }
        }
        let mut found = Vec::new();
        for group_id in direct {
            let Some(group) = by_id.get(&group_id) else {
                continue;
            };
            let mut names = Vec::new();
            let mut attributes = Vec::new();
            let mut visited = HashSet::new();
            let mut current = Some(group_id);
            while let Some(id) = current {
                if !visited.insert(id) {
                    break;
                }
                let Some(group) = by_id.get(&id) else {
                    break;
                };
                names.push(group.str("name")?.to_string());
                attributes.push(object_attributes(group)?);
                current = group.opt_uuid("parent_group_id")?;
            }
            names.reverse();
            found.push(GroupMembership {
                name: group.str("name")?.to_string(),
                path: format!("/{}", names.join("/")),
                attributes,
            });
        }
        found.sort_by(|a, b| a.path.cmp(&b.path));
        Ok(found)
    }

    pub async fn group_paths(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<String>, Error> {
        let service_account = self.service_account(org_id, user_id).await?.is_some();
        Ok(self
            .subject_groups(org_id, user_id, service_account)
            .await?
            .into_iter()
            .map(|group| group.path)
            .collect())
    }

    pub async fn effective_roles(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<HashSet<Uuid>, Error> {
        let account = self.service_account(org_id, user_id).await?;
        let member = live(self.table.get(member_key(org_id, user_id)).await?)?.is_some()
            && live(self.table.get(user_key(user_id)).await?)?.is_some();
        let account = match account {
            Some(account) => {
                let client = in_live_org(
                    &self.table,
                    self.table.get(client_key(&account.client_id)).await?,
                )
                .await?;
                let client_ok = client
                    .as_ref()
                    .is_some_and(|client| client.opt_uuid("org_id").ok().flatten() == Some(org_id));
                if !client_ok {
                    return Ok(HashSet::new());
                }
                Some(account)
            }
            None => None,
        };
        if account.is_none() && !member {
            return Ok(HashSet::new());
        }

        let holder = if account.is_some() {
            RoleHolder::ServiceAccount(user_id)
        } else {
            RoleHolder::User(user_id)
        };
        let mut held: HashSet<Uuid> = self
            .held_roles(org_id, holder)
            .await?
            .into_iter()
            .map(|role| role.role_id)
            .collect();
        let mut groups = if account.is_some() {
            self.service_account_groups(user_id).await?
        } else {
            query_org(&self.table, org_id, &format!("UG#{user_id}#"))
                .await?
                .iter()
                .map(|item| item.uuid("group_id"))
                .collect::<Result<Vec<_>, _>>()?
        };
        let group_items = query_org(&self.table, org_id, "GROUP#").await?;
        let mut parents = HashMap::new();
        for item in group_items {
            if let Some(item) = live(Some(item))? {
                parents.insert(item.uuid("group_id")?, item.opt_uuid("parent_group_id")?);
            }
        }
        let mut queue = groups.clone();
        while let Some(group_id) = queue.pop() {
            if let Some(Some(parent)) = parents.get(&group_id) {
                if !groups.contains(parent) {
                    groups.push(*parent);
                    queue.push(*parent);
                }
            }
        }
        for group_id in groups {
            held.extend(
                self.held_roles(org_id, RoleHolder::Group(group_id))
                    .await?
                    .into_iter()
                    .map(|role| role.role_id),
            );
        }
        let edges = self.composite_edges(org_id).await?;
        let mut queue: Vec<_> = held.iter().copied().collect();
        while let Some(parent) = queue.pop() {
            for (_, child) in edges.iter().filter(|(candidate, _)| *candidate == parent) {
                if held.insert(*child) {
                    queue.push(*child);
                }
            }
        }
        let live_roles: HashSet<Uuid> = self
            .all_roles(org_id)
            .await?
            .into_iter()
            .map(|role| role.role_id)
            .collect();
        Ok(held.intersection(&live_roles).copied().collect())
    }

    pub async fn role_claims(&self, org_id: Uuid, user_id: Uuid) -> Result<RoleClaims, Error> {
        let held = self.effective_roles(org_id, user_id).await?;
        let mut client_names = self.keycloak_client_ids(org_id).await?;
        let enabled = self.enabled_client_ids(org_id).await?;
        let all = self.all_roles(org_id).await?;
        let has_saml_role = all.iter().any(|r| {
            held.contains(&r.role_id)
                && r.client_id
                    .as_deref()
                    .is_some_and(|c| c.starts_with("saml:"))
        });
        if has_saml_role {
            for item in query_org(&self.table, org_id, "SAMLSP#").await? {
                let sp_id = item.uuid("client_id")?;
                let entity_id = item.str("entity_id")?.to_string();
                client_names.insert(format!("saml:{sp_id}"), entity_id);
            }
        }
        let mut claims = RoleClaims::default();
        for role in all {
            if !held.contains(&role.role_id) {
                continue;
            }
            match role.client_id {
                None => claims.realm.push(role.name),
                Some(client_id) => {
                    if !client_id.starts_with("saml:") && !enabled.contains(&client_id) {
                        continue;
                    }
                    let name = client_names.get(&client_id).unwrap_or(&client_id);
                    claims
                        .clients
                        .entry(name.clone())
                        .or_default()
                        .push(role.name);
                }
            }
        }
        claims.realm.sort();
        claims.realm.dedup();
        for names in claims.clients.values_mut() {
            names.sort();
            names.dedup();
        }
        Ok(claims)
    }

    pub async fn token_subject(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<(Subject, RoleClaims)>, Error> {
        let Some(org) = live(self.table.get(org_key(org_id)).await?)? else {
            return Ok(None);
        };
        let account = self.service_account(org_id, user_id).await?;
        let (mut subject, service_account) = match account {
            Some(account) => (
                Subject {
                    username: Some(account.username),
                    profile: UserProfile {
                        given_name: account.first_name,
                        family_name: account.last_name,
                        ..UserProfile::default()
                    },
                    created_at: Some(account.created_at.timestamp_millis()),
                    attributes: into_object(account.attributes),
                    ..Subject::default()
                },
                true,
            ),
            None => {
                let member = live(self.table.get(member_key(org_id, user_id)).await?)?;
                let user = live(self.table.get(user_key(user_id)).await?)?;
                let (Some(_), Some(user)) = (member, user) else {
                    return Ok(None);
                };
                let attributes = self
                    .table
                    .get(user_attributes_key(org_id, user_id))
                    .await?
                    .map(|item| item.json("attributes"))
                    .transpose()?
                    .map(into_object)
                    .unwrap_or_default();
                let scim = self.table.get(scim_user_key(org_id, user_id)).await?;
                let scim_user_name = scim
                    .as_ref()
                    .map(|item| item.opt_str("user_name"))
                    .transpose()?
                    .flatten()
                    .map(str::to_string);
                let scim_doc = scim
                    .as_ref()
                    .map(|item| item.opt_json("document"))
                    .transpose()?
                    .flatten();
                let scim_given = scim_doc
                    .as_ref()
                    .and_then(|doc| doc.pointer("/name/givenName"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let scim_family = scim_doc
                    .as_ref()
                    .and_then(|doc| doc.pointer("/name/familyName"))
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let email = user.opt_str("email")?.map(str::to_string);
                let email_verified = user.opt_bool("email_verified")?.unwrap_or(false);
                let updated_at = user.opt_time("updated_at")?;
                let mut profile: UserProfile = opt_from_json(&user, "profile")?.unwrap_or_default();
                profile.name = user.opt_str("display_name")?.map(str::to_string);
                profile.email_verified = email.is_some().then_some(email_verified);
                profile.email = email.clone();
                if updated_at.is_some() {
                    profile.updated_at = updated_at;
                }
                let username = scim_user_name.or(email);
                if profile.preferred_username.is_none() {
                    profile.preferred_username = username.clone();
                }
                if scim_given.is_some() {
                    profile.given_name = scim_given;
                }
                if scim_family.is_some() {
                    profile.family_name = scim_family;
                }
                (
                    Subject {
                        username,
                        profile,
                        created_at: Some(user.time("created_at")?.timestamp_millis()),
                        attributes,
                        ..Subject::default()
                    },
                    false,
                )
            }
        };
        subject.id = user_id.to_string();
        subject.groups = self
            .subject_groups(org_id, user_id, service_account)
            .await?;
        let alias = org
            .opt_str("slug")?
            .map(str::to_string)
            .unwrap_or_else(|| org_id.to_string());
        subject.organization = Some((alias, org_id));
        let roles = self.role_claims(org_id, user_id).await?;
        Ok(Some((subject, roles)))
    }
}
