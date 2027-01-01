use hekatekey_core::Error;
use hekatekey_identity::keycloak_storage::{RoleHolder, ServiceAccount};
use uuid::Uuid;

use super::super::group::group_key;
use super::super::oauth_client::client_key;
use super::super::{in_live_org, lost_race, org_key, org_pk, query_org, MAX_RACES};
use super::{service_account_key, DynamoKeycloakStore};
use crate::item::{Item, REVISION};
use crate::key::{hashed, Key};
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::unique::Unique;

fn service_account_client_key(org_id: Uuid, client_id: &str) -> Key {
    Key::new(
        org_pk(org_id),
        format!("KC#SERVICE_CLIENT#{}", hashed(&[client_id])),
    )
}

fn service_account_pointer_key(user_id: Uuid) -> Key {
    Key::meta(format!("KCSERVICE#{user_id}"))
}

pub(super) fn service_account_group_prefix(user_id: Uuid) -> String {
    format!("KC#SERVICE_GROUP#{user_id}#")
}

fn service_account_group_key(org_id: Uuid, user_id: Uuid, group_id: Uuid) -> Key {
    Key::new(
        org_pk(org_id),
        format!("{}{group_id}", service_account_group_prefix(user_id)),
    )
}

fn client_unique<'a>(value: &'a [&'a str; 1]) -> Unique<'a> {
    Unique {
        kind: "KC_SERVICE_CLIENT",
        value,
    }
}

fn username_unique<'a>(value: &'a [&'a str; 2]) -> Unique<'a> {
    Unique {
        kind: "KC_SERVICE_USERNAME",
        value,
    }
}

fn account_item(org_id: Uuid, account: &ServiceAccount) -> Item {
    Item::new(
        service_account_key(org_id, account.user_id),
        "keycloak_service_account",
    )
    .with("org_id", org_id)
    .with("user_id", account.user_id)
    .with("client_id", account.client_id.as_str())
    .with("username", account.username.as_str())
    .with("enabled", account.enabled)
    .with_opt("first_name", account.first_name.as_deref())
    .with_opt("last_name", account.last_name.as_deref())
    .with("attributes", &account.attributes)
    .with("created_at", account.created_at)
    .with("instance_id", Uuid::now_v7())
}

fn account_from(item: &Item) -> Result<ServiceAccount, Error> {
    Ok(ServiceAccount {
        user_id: item.uuid("user_id")?,
        client_id: item.str("client_id")?.to_string(),
        username: item.str("username")?.to_string(),
        enabled: item.flag("enabled")?,
        first_name: item.opt_str("first_name")?.map(str::to_string),
        last_name: item.opt_str("last_name")?.map(str::to_string),
        attributes: item.json("attributes")?,
        created_at: item.time("created_at")?,
    })
}

fn no_client(client_id: &str) -> Error {
    Error::not_found("Client", client_id.to_string())
}

impl DynamoKeycloakStore {
    pub async fn service_accounts(&self, org_id: Uuid) -> Result<Vec<ServiceAccount>, Error> {
        let items = query_org(&self.table, org_id, "KC#SERVICE#").await?;
        let mut accounts = items
            .iter()
            .map(account_from)
            .collect::<Result<Vec<_>, _>>()?;
        accounts.sort_by(|a, b| {
            a.username
                .cmp(&b.username)
                .then_with(|| a.user_id.cmp(&b.user_id))
        });
        Ok(accounts)
    }

    pub async fn service_account(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Option<ServiceAccount>, Error> {
        let item = in_live_org(
            &self.table,
            self.table.get(service_account_key(org_id, user_id)).await?,
        )
        .await?;
        item.as_ref().map(account_from).transpose()
    }

    pub async fn client_service_account(
        &self,
        client_id: &str,
    ) -> Result<Option<ServiceAccount>, Error> {
        let value = [client_id];
        let unique = client_unique(&value);
        let Some(owner) = unique.owner(&self.table).await? else {
            return Ok(None);
        };
        let user_id = Uuid::parse_str(&owner)
            .map_err(|_| Error::Database("malformed Keycloak service-account owner".into()))?;
        let Some(pointer) = self.table.get(service_account_pointer_key(user_id)).await? else {
            return Ok(None);
        };
        let org_id = pointer.uuid("org_id")?;
        let account = self.service_account(org_id, user_id).await?;
        Ok(account.filter(|account| account.client_id == client_id))
    }

    pub async fn create_service_account(
        &self,
        org_id: Uuid,
        account: &ServiceAccount,
    ) -> Result<bool, Error> {
        for attempt in 0..MAX_RACES {
            let value = [account.client_id.as_str()];
            let client_name = client_unique(&value);
            if client_name.owner(&self.table).await?.is_some() {
                return Ok(true);
            }
            let client = in_live_org(
                &self.table,
                self.table.get(client_key(&account.client_id)).await?,
            )
            .await?;
            if client
                .as_ref()
                .is_none_or(|item| item.opt_uuid("org_id").ok().flatten() != Some(org_id))
            {
                return Err(no_client(&account.client_id));
            }
            let client = client.expect("client checked above");
            let owner = account.user_id.to_string();
            let org = org_id.to_string();
            let username_value = [org.as_str(), account.username.as_str()];
            let username = username_unique(&username_value);
            let mut tx = Tx::new();
            let changed = tx.update(
                &self.table,
                client_key(&account.client_id),
                super::scopes::bump(),
                Some(Expr::at_revision(client.revision()?)),
            );
            let account_put = tx.put(
                &self.table,
                account_item(org_id, account),
                Some(Expr::absent()),
            );
            let client_claim = client_name.claim(&self.table, &mut tx, &owner);
            let username_claim = username.claim(&self.table, &mut tx, &owner);
            tx.put(
                &self.table,
                Item::new(
                    service_account_client_key(org_id, &account.client_id),
                    "keycloak_service_account_client",
                )
                .with("user_id", account.user_id),
                Some(Expr::absent()),
            );
            tx.put(
                &self.table,
                Item::new(
                    service_account_pointer_key(account.user_id),
                    "keycloak_service_account_pointer",
                )
                .with("org_id", org_id),
                Some(Expr::absent()),
            );
            tx.check(&self.table, org_key(org_id), Expr::live());
            match self.table.commit(tx).await {
                Ok(()) => return Ok(true),
                Err(e) if e.failed_at(client_claim) => return Ok(true),
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(e) if e.failed_at(account_put) || e.failed_at(username_claim) => {
                    return Ok(false)
                }
                Err(e) => return Err(e.unexpected("create Keycloak service account")),
            }
        }
        Err(lost_race("Keycloak service account"))
    }

    pub async fn update_service_account(&self, account: &ServiceAccount) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let Some(pointer) = self
                .table
                .get(service_account_pointer_key(account.user_id))
                .await?
            else {
                return Ok(());
            };
            let org_id = pointer.uuid("org_id")?;
            let current = in_live_org(
                &self.table,
                self.table
                    .get(service_account_key(org_id, account.user_id))
                    .await?,
            )
            .await?;
            let Some(current) = current else {
                return Ok(());
            };
            let revision = current.revision()?;
            let old_username = current.str("username")?;
            let mut item = account_item(org_id, account).with(REVISION, revision + 1);
            if let Some(instance_id) = current.opt_uuid("instance_id")? {
                item = item.with("instance_id", instance_id);
            }
            if let Some(default_role) = current.opt_bool("default_role")? {
                item = item.with("default_role", default_role);
            }
            let org = org_id.to_string();
            let owner = account.user_id.to_string();
            let new_username_value = [org.as_str(), account.username.as_str()];
            let old_username_value = [org.as_str(), old_username];
            let mut tx = Tx::new();
            let changed = tx.put(&self.table, item, Some(Expr::at_revision(revision)));
            let username_claim = if old_username != account.username {
                let claim =
                    username_unique(&new_username_value).claim(&self.table, &mut tx, &owner);
                username_unique(&old_username_value).release(&self.table, &mut tx, &owner);
                Some(claim)
            } else {
                None
            };
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if username_claim.is_some_and(|idx| e.failed_at(idx)) => {
                    return Err(Error::Conflict(format!(
                        "User {} already exists",
                        account.username
                    )))
                }
                Err(e) if e.failed_at(changed) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("update Keycloak service account")),
            }
        }
        Err(lost_race("Keycloak service account"))
    }

    pub async fn delete_service_account(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let current = in_live_org(
                &self.table,
                self.table.get(service_account_key(org_id, user_id)).await?,
            )
            .await?;
            let Some(current) = current else {
                return Ok(());
            };
            let account = account_from(&current)?;
            let mappings = query_org(
                &self.table,
                org_id,
                &super::holder_prefix(RoleHolder::ServiceAccount(user_id)),
            )
            .await?;
            let groups =
                query_org(&self.table, org_id, &service_account_group_prefix(user_id)).await?;
            if mappings.len() + groups.len() + 7 > MAX_ACTIONS {
                return Err(Error::Database(
                    "too many Keycloak service-account mappings for one deletion".into(),
                ));
            }
            let owner = user_id.to_string();
            let client_value = [account.client_id.as_str()];
            let client_name = client_unique(&client_value);
            let org = org_id.to_string();
            let username_value = [org.as_str(), account.username.as_str()];
            let username = username_unique(&username_value);
            let mut tx = Tx::new();
            let deleted = tx.delete(
                &self.table,
                service_account_key(org_id, user_id),
                Some(Expr::at_revision(current.revision()?)),
            );
            client_name.release(&self.table, &mut tx, &owner);
            username.release(&self.table, &mut tx, &owner);
            tx.delete(
                &self.table,
                service_account_client_key(org_id, &account.client_id),
                None,
            );
            tx.delete(&self.table, service_account_pointer_key(user_id), None);
            for mapping in mappings {
                tx.delete(&self.table, mapping.key()?, None);
            }
            for group in groups {
                tx.delete(&self.table, group.key()?, None);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(deleted) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("delete Keycloak service account")),
            }
        }
        Err(lost_race("delete Keycloak service account"))
    }
}

/// Snapshot every service-account item that [`delete_client_service_account`]
/// removes so an import rollback can restore them verbatim.
pub(crate) async fn snapshot_client_service_account(
    table: &Table,
    org_id: Uuid,
    client_id: &str,
) -> Result<Vec<Item>, Error> {
    let client_value = [client_id];
    let client_name = client_unique(&client_value);
    let Some(owner) = client_name.owner(table).await? else {
        return Ok(Vec::new());
    };
    let user_id = Uuid::parse_str(&owner)
        .map_err(|_| Error::Database("malformed Keycloak service-account owner".into()))?;
    let Some(current) = table.get(service_account_key(org_id, user_id)).await? else {
        return Ok(Vec::new());
    };
    let account = account_from(&current)?;
    let org = org_id.to_string();
    let username_value = [org.as_str(), account.username.as_str()];
    let username = username_unique(&username_value);
    let mut items = vec![current];
    let keys = [
        client_name.key(),
        username.key(),
        service_account_client_key(org_id, client_id),
        service_account_pointer_key(user_id),
    ];
    items.extend(table.get_many(&keys).await?.into_iter().flatten());
    items.extend(
        query_org(
            table,
            org_id,
            &super::holder_prefix(RoleHolder::ServiceAccount(user_id)),
        )
        .await?,
    );
    items.extend(query_org(table, org_id, &service_account_group_prefix(user_id)).await?);
    Ok(items)
}

pub(crate) async fn delete_client_service_account(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    client_id: &str,
) -> Result<(), Error> {
    let client_value = [client_id];
    let client_name = client_unique(&client_value);
    let Some(owner) = client_name.owner(table).await? else {
        return Ok(());
    };
    let user_id = Uuid::parse_str(&owner)
        .map_err(|_| Error::Database("malformed Keycloak service-account owner".into()))?;
    let Some(current) = table.get(service_account_key(org_id, user_id)).await? else {
        return Ok(());
    };
    let account = account_from(&current)?;
    let mappings = query_org(
        table,
        org_id,
        &super::holder_prefix(RoleHolder::ServiceAccount(user_id)),
    )
    .await?;
    let groups = query_org(table, org_id, &service_account_group_prefix(user_id)).await?;
    if tx.len() + mappings.len() + groups.len() + 5 > MAX_ACTIONS {
        return Err(Error::bad_request(
            "too many Keycloak service-account mappings for one deletion",
        ));
    }
    let org = org_id.to_string();
    let username_value = [org.as_str(), account.username.as_str()];
    let username = username_unique(&username_value);
    tx.delete(
        table,
        service_account_key(org_id, user_id),
        Some(Expr::at_revision(current.revision()?)),
    );
    client_name.release(table, tx, &owner);
    username.release(table, tx, &owner);
    tx.delete(table, service_account_client_key(org_id, client_id), None);
    tx.delete(table, service_account_pointer_key(user_id), None);
    for mapping in mappings {
        tx.delete(table, mapping.key()?, None);
    }
    for group in groups {
        tx.delete(table, group.key()?, None);
    }
    Ok(())
}

impl DynamoKeycloakStore {
    pub async fn service_account_groups(&self, user_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let Some(pointer) = self.table.get(service_account_pointer_key(user_id)).await? else {
            return Ok(Vec::new());
        };
        let org_id = pointer.uuid("org_id")?;
        let items = query_org(&self.table, org_id, &service_account_group_prefix(user_id)).await?;
        let mut groups = items
            .iter()
            .map(|item| item.uuid("group_id"))
            .collect::<Result<Vec<_>, _>>()?;
        groups.sort_unstable();
        groups.dedup();
        Ok(groups)
    }

    pub async fn set_service_account_group(
        &self,
        user_id: Uuid,
        group_id: Uuid,
        member: bool,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let Some(pointer) = self.table.get(service_account_pointer_key(user_id)).await? else {
                return if member {
                    Err(Error::not_found("ServiceAccount", user_id.to_string()))
                } else {
                    Ok(())
                };
            };
            let org_id = pointer.uuid("org_id")?;
            let account = in_live_org(
                &self.table,
                self.table.get(service_account_key(org_id, user_id)).await?,
            )
            .await?;
            let group = in_live_org(
                &self.table,
                self.table.get(group_key(org_id, group_id)).await?,
            )
            .await?;
            let (Some(account), Some(group)) = (account, group) else {
                return if member {
                    Err(Error::not_found(
                        "ServiceAccountGroup",
                        format!("{user_id}/{group_id}"),
                    ))
                } else {
                    Ok(())
                };
            };
            let mut tx = Tx::new();
            tx.update(
                &self.table,
                service_account_key(org_id, user_id),
                super::scopes::bump(),
                Some(Expr::at_revision(account.revision()?)),
            );
            tx.update(
                &self.table,
                group_key(org_id, group_id),
                super::scopes::bump(),
                Some(Expr::at_revision(group.revision()?)),
            );
            let key = service_account_group_key(org_id, user_id, group_id);
            if member {
                let item = Item::new(key, "keycloak_service_account_group")
                    .with("org_id", org_id)
                    .with("user_id", user_id)
                    .with("group_id", group_id);
                tx.put(&self.table, item, None);
            } else {
                tx.delete(&self.table, key, None);
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(crate::TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("change Keycloak service-account group")),
            }
        }
        Err(lost_race("Keycloak service-account group"))
    }
}
