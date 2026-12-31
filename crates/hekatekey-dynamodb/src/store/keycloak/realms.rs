use std::collections::HashMap;

use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{CredentialDates, KeycloakRealm};
use hekatekey_identity::oauth_client::ClientMetadata;
use serde_json::Value;
use uuid::Uuid;

use super::super::credential::credential_key;
use super::super::group::group_key;
use super::super::mfa::mfa_key;
use super::super::oauth_client::{client_key, policy_key};
use super::super::{
    from_json, in_live_org, live, lost_race, opt_from_json, org_key, query_org, user_key, MAX_RACES,
};
use super::DynamoKeycloakStore;
use crate::item::Item;
use crate::tx::{backoff, Expr, Tx};

fn realm_from(item: &Item) -> Result<KeycloakRealm, Error> {
    Ok(KeycloakRealm {
        org_id: item.uuid("org_id")?,
        name: item.str("name")?.to_string(),
        slug: item.opt_str("slug")?.map(str::to_string),
        suspended: item.opt_time("suspended_at")?.is_some(),
        tokens_not_before: item.opt_time("tokens_not_before")?,
    })
}

impl DynamoKeycloakStore {
    pub async fn realm(&self, org_id: Uuid) -> Result<Option<KeycloakRealm>, Error> {
        let item = live(self.table.get(org_key(org_id)).await?)?;
        item.as_ref().map(realm_from).transpose()
    }

    pub async fn realms(&self) -> Result<Vec<KeycloakRealm>, Error> {
        let pointers = self.table.query("ORGANIZATIONS", "").await?;
        let keys = pointers
            .iter()
            .map(|item| Ok(org_key(item.uuid("org_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let mut realms = Vec::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            if let Some(item) = live(Some(item))? {
                realms.push((item.time("created_at")?, realm_from(&item)?));
            }
        }
        realms.sort_by_key(|(created_at, realm)| (*created_at, realm.org_id));
        Ok(realms.into_iter().map(|(_, realm)| realm).collect())
    }

    pub async fn owned_accounts(&self, org_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let items = query_org(&self.table, org_id, "SCIMUSER#").await?;
        let mut accounts = Vec::new();
        for item in items {
            if item.flag("owns_account")? {
                accounts.push(item.uuid("user_id")?);
            }
        }
        accounts.sort_unstable();
        Ok(accounts)
    }

    pub async fn emails_verified(&self, user_ids: &[Uuid]) -> Result<HashMap<Uuid, bool>, Error> {
        let keys = user_ids.iter().map(|id| user_key(*id)).collect::<Vec<_>>();
        let mut verified = HashMap::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            verified.insert(
                item.uuid("user_id")?,
                item.opt_bool("email_verified")?.unwrap_or(false),
            );
        }
        Ok(verified)
    }

    pub async fn client_origin_sources(
        &self,
        client_id: &str,
    ) -> Result<(Vec<String>, Vec<String>), Error> {
        let client = in_live_org(&self.table, self.table.get(client_key(client_id)).await?).await?;
        let Some(client) = client else {
            return Ok((Vec::new(), Vec::new()));
        };
        let metadata: ClientMetadata = from_json(&client, "metadata")?;
        let web_origins: Vec<String> = self
            .table
            .get(policy_key(client_id))
            .await?
            .and_then(|item| opt_from_json(&item, "web_origins").transpose())
            .transpose()?
            .unwrap_or_default();
        Ok((metadata.redirect_uris, web_origins))
    }

    pub async fn credential_dates(&self, user_id: Uuid) -> Result<CredentialDates, Error> {
        if self.table.get(user_key(user_id)).await?.is_none() {
            return Ok(CredentialDates::default());
        }
        let credential = self.table.get(credential_key(user_id)).await?;
        let password = match credential {
            Some(item) => match (item.opt_str("password_hash")?, item.opt_time("set_at")?) {
                (Some(hash), Some(at)) => Some((hash.to_string(), at)),
                _ => None,
            },
            None => None,
        };
        let totp_confirmed_at = self
            .table
            .get(mfa_key(user_id))
            .await?
            .map(|item| item.opt_time("confirmed_at"))
            .transpose()?
            .flatten();
        Ok(CredentialDates {
            password,
            totp_confirmed_at,
        })
    }

    pub async fn rename_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        name: &str,
    ) -> Result<(), Error> {
        let update = Expr::new("SET #name = :name, v = v + :one")
            .name("#name", "name")
            .value(":name", name)
            .value(":one", 1);
        let mut tx = Tx::new();
        tx.update(
            &self.table,
            group_key(org_id, group_id),
            update,
            Some(Expr::live()),
        );
        match self.table.commit(tx).await {
            Ok(()) | Err(crate::TxError::Condition(_)) => Ok(()),
            Err(e) => Err(e.unexpected("rename Keycloak group")),
        }
    }

    pub async fn move_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        parent_group_id: Option<Uuid>,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let items = query_org(&self.table, org_id, "GROUP#").await?;
            let mut parents: HashMap<Uuid, Option<Uuid>> = HashMap::new();
            let mut revisions: HashMap<Uuid, i64> = HashMap::new();
            for item in items {
                let Some(item) = live(Some(item))? else {
                    continue;
                };
                let id = item.uuid("group_id")?;
                parents.insert(id, item.opt_uuid("parent_group_id")?);
                revisions.insert(id, item.revision()?);
            }
            if !parents.contains_key(&group_id) {
                return Err(Error::not_found("Group", group_id.to_string()));
            }
            if let Some(parent) = parent_group_id {
                if !parents.contains_key(&parent) {
                    return Err(Error::not_found("Group", parent.to_string()));
                }
                let mut cursor = Some(parent);
                let mut steps = 0usize;
                while let Some(id) = cursor {
                    if id == group_id {
                        return Err(Error::bad_request(
                            "a group cannot be moved under itself or one of its sub-groups",
                        ));
                    }
                    steps += 1;
                    if steps > parents.len() {
                        break;
                    }
                    cursor = parents.get(&id).copied().flatten();
                }
            }
            let mut tx = Tx::new();
            tx.check(&self.table, org_key(org_id), Expr::live());
            let unchanged = |rev: i64| {
                Expr::new("v = :v AND attribute_not_exists(deleted_at)").value(":v", rev)
            };
            let update = match parent_group_id {
                Some(parent) => Expr::new("SET parent_group_id = :parent, v = v + :one")
                    .value(":parent", parent)
                    .value(":one", 1),
                None => Expr::new("REMOVE parent_group_id SET v = v + :one").value(":one", 1),
            };
            tx.update(
                &self.table,
                group_key(org_id, group_id),
                update,
                Some(unchanged(revisions[&group_id])),
            );
            if let Some(parent) = parent_group_id {
                let bump = Expr::new("SET v = v + :one").value(":one", 1);
                tx.update(
                    &self.table,
                    group_key(org_id, parent),
                    bump,
                    Some(unchanged(revisions[&parent])),
                );
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(crate::TxError::Condition(_)) => {
                    backoff(attempt).await;
                    continue;
                }
                Err(e) => return Err(e.unexpected("move Keycloak group")),
            }
        }
        Err(lost_race("group"))
    }

    pub async fn group_attributes(&self, org_id: Uuid) -> Result<HashMap<Uuid, Value>, Error> {
        let items = query_org(&self.table, org_id, "GROUP#").await?;
        let mut attributes = HashMap::new();
        for item in items {
            let Some(item) = live(Some(item))? else {
                continue;
            };
            if let Some(value) = item.opt_json("attributes")? {
                attributes.insert(item.uuid("group_id")?, value);
            }
        }
        Ok(attributes)
    }

    pub async fn set_group_attributes(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        attributes: &Value,
    ) -> Result<(), Error> {
        if !attributes.is_object() {
            return Err(Error::bad_request("group attributes must be a JSON object"));
        }
        let update = Expr::new("SET attributes = :attributes, v = v + :one")
            .value(":attributes", attributes)
            .value(":one", 1);
        let mut tx = Tx::new();
        let changed = tx.update(
            &self.table,
            group_key(org_id, group_id),
            update,
            Some(Expr::live()),
        );
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(e) if e.failed_at(changed) => Ok(()),
            Err(e) => Err(e.unexpected("set Keycloak group attributes")),
        }
    }

    pub async fn group_descriptions(&self, org_id: Uuid) -> Result<HashMap<Uuid, String>, Error> {
        let items = query_org(&self.table, org_id, "GROUP#").await?;
        let mut descriptions = HashMap::new();
        for item in items {
            let Some(item) = live(Some(item))? else {
                continue;
            };
            if let Some(value) = item.opt_str("description")? {
                if !value.is_empty() {
                    descriptions.insert(item.uuid("group_id")?, value.to_string());
                }
            }
        }
        Ok(descriptions)
    }

    pub async fn set_group_description(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        description: Option<&str>,
    ) -> Result<(), Error> {
        let description = description.filter(|d| !d.is_empty());
        let update = match description {
            Some(text) => Expr::new("SET description = :description, v = v + :one")
                .value(":description", text)
                .value(":one", 1),
            None => Expr::new("REMOVE description SET v = v + :one").value(":one", 1),
        };
        let mut tx = Tx::new();
        let changed = tx.update(
            &self.table,
            group_key(org_id, group_id),
            update,
            Some(Expr::live()),
        );
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(e) if e.failed_at(changed) => Ok(()),
            Err(e) => Err(e.unexpected("set Keycloak group description")),
        }
    }
}
