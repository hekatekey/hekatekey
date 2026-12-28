//! API keys.

use async_trait::async_trait;
use bson::{doc, Document};
use hekatekey_core::Error;
use hekatekey_identity::client::{Client, ClientStore, ScopeSet};
use uuid::Uuid;

use super::org::no_org;
use super::{in_live_org, CLIENTS, ORGANIZATIONS};
use crate::db::{micros, Db};
use crate::transaction;
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreClientStore {
    db: Db,
}

fn client_from(document: &Document) -> Result<Client, Error> {
    Ok(Client {
        client_id: document.uuid("_id")?,
        org_id: document.uuid("org_id")?,
        name: document.text("name")?,
        created_at: document.at("created_at")?,
        secret_rotated_at: document.at("secret_rotated_at")?,
        revoked_at: document.opt_at("revoked_at")?,
        scopes: ScopeSet::from_stored(&document.texts("scopes")?),
    })
}

fn no_client(client_id: Uuid) -> Error {
    Error::not_found("Client", client_id.to_string())
}

/// The key, if it is one of the organization's and not revoked.
fn usable(org_id: Uuid, client_id: Uuid) -> Document {
    doc! { "_id": uuid(client_id), "org_id": uuid(org_id), "revoked_at": null }
}

impl FirestoreClientStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn find(&self, org_id: Uuid, client_id: Uuid) -> Result<Document, Error> {
        let found = self.db.authorizing_read(CLIENTS, uuid(client_id)).await?;
        match in_live_org(&self.db, found).await? {
            Some(client) if client.uuid("org_id")? == org_id => Ok(client),
            _ => Err(no_client(client_id)),
        }
    }
}

#[async_trait]
impl ClientStore for FirestoreClientStore {
    #[tracing::instrument(skip(self, name, secret_hash), fields(%org_id))]
    async fn create_client(
        &self,
        org_id: Uuid,
        name: &str,
        secret_hash: &str,
        scopes: ScopeSet,
    ) -> Result<Client, Error> {
        let at = micros(now());
        let document = doc! {
            "_id": uuid(Uuid::now_v7()),
            "org_id": uuid(org_id),
            "name": name,
            "secret_hash": secret_hash,
            "scopes": scopes.to_stored(),
            "created_at": at,
            "secret_rotated_at": at,
            "revoked_at": null,
        };
        let client = client_from(&document)?;
        transaction!(&self.db, |tx| {
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(no_org(org_id).into());
            }
            tx.insert_missing(CLIENTS, document.clone()).await
        })?;
        Ok(client)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %client_id))]
    async fn get_client(&self, org_id: Uuid, client_id: Uuid) -> Result<Client, Error> {
        client_from(&self.find(org_id, client_id).await?)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %client_id))]
    async fn get_client_secret_hash(&self, org_id: Uuid, client_id: Uuid) -> Result<String, Error> {
        let client = self.find(org_id, client_id).await?;
        if client.opt_at("revoked_at")?.is_some() {
            return Err(no_client(client_id));
        }
        client.text("secret_hash")
    }

    #[tracing::instrument(skip(self, new_secret_hash), fields(%org_id, %client_id))]
    async fn rotate_client_secret(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        new_secret_hash: &str,
    ) -> Result<(), Error> {
        let rotated = doc! {
            "$set": {
                "secret_hash": new_secret_hash,
                "secret_rotated_at": micros(now()),
            }
        };
        transaction!(&self.db, |tx| {
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(no_client(client_id).into());
            }
            if tx
                .update_all(CLIENTS, usable(org_id, client_id), rotated.clone())
                .await?
                == 0
            {
                return Err(no_client(client_id).into());
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %client_id))]
    async fn revoke_client(&self, org_id: Uuid, client_id: Uuid) -> Result<(), Error> {
        let revoked = doc! { "$set": { "revoked_at": micros(now()) } };
        transaction!(&self.db, |tx| {
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(no_client(client_id).into());
            }
            if tx
                .update_all(CLIENTS, usable(org_id, client_id), revoked.clone())
                .await?
                == 0
                && tx
                    .find(
                        CLIENTS,
                        doc! { "_id": uuid(client_id), "org_id": uuid(org_id) },
                    )
                    .await?
                    .is_none()
            {
                return Err(no_client(client_id).into());
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_clients(&self, org_id: Uuid) -> Result<Vec<Client>, Error> {
        let found = self.db.list(CLIENTS, doc! { "org_id": uuid(org_id) });
        let clients: Result<Vec<_>, _> = found.await?.iter().map(client_from).collect();
        let mut clients = clients?;
        clients.sort_by_key(|client| (client.created_at, client.client_id));
        Ok(clients)
    }
}
