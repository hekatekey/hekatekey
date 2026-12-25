//! API keys. The item is found by client id alone, as the token endpoint
//! needs; the organization lists its own through pointers.

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::client::{Client, ClientStore, ScopeSet};
use uuid::Uuid;

use super::{in_live_org, now, org_key, org_pk, query_org};
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// API keys (service accounts).
    DynamoClientStore
}

pub(crate) fn api_key(client_id: Uuid) -> Key {
    Key::meta(format!("APIKEY#{client_id}"))
}

fn client_from(item: &Item) -> Result<Client, Error> {
    Ok(Client {
        client_id: item.uuid("client_id")?,
        org_id: item.uuid("org_id")?,
        name: item.str("name")?.to_string(),
        created_at: item.time("created_at")?,
        secret_rotated_at: item.time("secret_rotated_at")?,
        revoked_at: item.opt_time("revoked_at")?,
        scopes: ScopeSet::from_stored(&item.strings("scopes")?),
    })
}

fn no_client(client_id: Uuid) -> Error {
    Error::not_found("Client", client_id.to_string())
}

/// The item is a key of the organization `:org`.
const OWNED: &str = "attribute_exists(pk) AND org_id = :org";

impl DynamoClientStore {
    async fn find(&self, org_id: Uuid, client_id: Uuid) -> Result<Item, Error> {
        let item = in_live_org(&self.table, self.table.get(api_key(client_id)).await?).await?;
        match item {
            Some(item) if item.uuid("org_id")? == org_id => Ok(item),
            _ => Err(no_client(client_id)),
        }
    }
}

#[async_trait]
impl ClientStore for DynamoClientStore {
    async fn create_client(
        &self,
        org_id: Uuid,
        name: &str,
        secret_hash: &str,
        scopes: ScopeSet,
    ) -> Result<Client, Error> {
        let client_id = Uuid::now_v7();
        let at = now();
        let item = Item::new(api_key(client_id), "api_key")
            .with("client_id", client_id)
            .with("org_id", org_id)
            .with("name", name)
            .with("secret_hash", secret_hash)
            .with("scopes", &scopes.to_stored()[..])
            .with("dpop_bound", false)
            .with("created_at", at)
            .with("secret_rotated_at", at);
        let client = client_from(&item)?;
        let pointer = Key::new(org_pk(org_id), format!("APIKEY#{client_id}"));
        let pointer = Item::new(pointer, "org_api_key").with("client_id", client_id);
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, pointer, None);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization does not exist"))?;
        Ok(client)
    }

    async fn get_client(&self, org_id: Uuid, client_id: Uuid) -> Result<Client, Error> {
        client_from(&self.find(org_id, client_id).await?)
    }

    async fn get_client_secret_hash(&self, org_id: Uuid, client_id: Uuid) -> Result<String, Error> {
        let item = self.find(org_id, client_id).await?;
        if item.opt_time("revoked_at")?.is_some() {
            return Err(no_client(client_id));
        }
        Ok(item.str("secret_hash")?.to_string())
    }

    async fn rotate_client_secret(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        new_secret_hash: &str,
    ) -> Result<(), Error> {
        let rotated = Expr::new("SET secret_hash = :hash, secret_rotated_at = :now")
            .value(":hash", new_secret_hash)
            .value(":now", now());
        let usable = Expr::new(format!("{OWNED} AND attribute_not_exists(revoked_at)"))
            .value(":org", org_id);
        self.table
            .update(api_key(client_id), rotated, Some(usable))
            .await?
            .map(|_| ())
            .ok_or_else(|| no_client(client_id))
    }

    async fn revoke_client(&self, org_id: Uuid, client_id: Uuid) -> Result<(), Error> {
        let revoked =
            Expr::new("SET revoked_at = if_not_exists(revoked_at, :now)").value(":now", now());
        let owned = Expr::new(OWNED).value(":org", org_id);
        self.table
            .update(api_key(client_id), revoked, Some(owned))
            .await?
            .map(|_| ())
            .ok_or_else(|| no_client(client_id))
    }

    async fn list_clients(&self, org_id: Uuid) -> Result<Vec<Client>, Error> {
        let keys = query_org(&self.table, org_id, "APIKEY#")
            .await?
            .iter()
            .map(|p| Ok(api_key(p.uuid("client_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let items = self.table.get_many(&keys).await?;
        let mut clients = items
            .iter()
            .flatten()
            .map(client_from)
            .collect::<Result<Vec<_>, _>>()?;
        clients.sort_by_key(|c| (c.created_at, c.client_id));
        Ok(clients)
    }
}
