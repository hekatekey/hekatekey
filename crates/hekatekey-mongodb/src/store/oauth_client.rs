//! OAuth clients. The secret is a document of its own, so that no read of the
//! client can return it. The client says whether it has one.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::future::try_join;
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClient, OAuthClientStore,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::storage::OAuthClientStorage;
use mongodb::bson::{doc, Document};
use mongodb::options::ReturnDocument;
use uuid::Uuid;

use super::{in_live_org, require_org, AGENTS, OAUTH_CLIENTS, OAUTH_CLIENT_SECRETS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::Unique;
use crate::value::{bytes, now, uuid, Fields};
use crate::work::Pending;

const DYNAMIC: &str = "dynamic";

/// How many clients are looked for at once, and how many of them one
/// transaction deletes, with everything they have.
const FOUND: i64 = 500;
const DELETED: usize = 50;

#[derive(Clone, Debug)]
pub struct MongoOAuthClientStore {
    db: Db,
}

fn client_from(document: &Document) -> Result<OAuthClient, Error> {
    Ok(OAuthClient {
        client_id: document.text("_id")?,
        org_id: Some(document.uuid("org_id")?),
        metadata: serde_json::from_str(&document.text("metadata")?)
            .map_err(|_| Error::Database("the metadata of an OAuth client".into()))?,
        source: match document.text("source")?.as_str() {
            DYNAMIC => ClientSource::Dynamic,
            "metadata_document" => ClientSource::MetadataDocument,
            _ => ClientSource::Admin,
        },
        enabled: document.flag("enabled")?,
        created_at: document.at("created_at")?,
        updated_at: document.at("updated_at")?,
        has_secret: document.flag("has_secret")?,
        secret_expires_at: document.opt_at("secret_expires_at")?,
        last_used_at: document.opt_at("last_used_at")?,
    })
}

/// As text: a member of the metadata may have any name, and `$` and `.` mean
/// something in the name of a field.
fn metadata_text(metadata: &ClientMetadata) -> Result<String, Error> {
    serde_json::to_string(metadata).map_err(|e| Error::Internal(format!("client metadata: {e}")))
}

fn secret_document(client_id: &str, hash: &str, sealed: Option<&SealedPrivateKey>) -> Document {
    let sealed = sealed.map(|sealed| {
        doc! {
            "kek_id": &sealed.kek_id,
            "wrapped_dek": bytes(&sealed.wrapped_dek),
            "dek_nonce": bytes(&sealed.dek_nonce),
            "ciphertext": bytes(&sealed.ciphertext),
            "nonce": bytes(&sealed.nonce),
        }
    });
    doc! { "_id": client_id, "secret_hash": hash, "sealed": sealed }
}

fn sealed_from(document: &Document) -> Result<SealedPrivateKey, Error> {
    Ok(SealedPrivateKey {
        kek_id: document.text("kek_id")?,
        wrapped_dek: document.bytes("wrapped_dek")?,
        dek_nonce: document.bytes("dek_nonce")?,
        ciphertext: document.bytes("ciphertext")?,
        nonce: document.bytes("nonce")?,
    })
}

pub(crate) fn no_client(client_id: &str) -> Error {
    Error::not_found("OAuth client", client_id)
}

/// The names of the clients of an organization, whatever their protocol.
fn name_value<'a>(org_and_name: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "client_name",
        value: org_and_name,
    }
}

fn registration_value<'a>(token_hash: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "registration_token",
        value: token_hash,
    }
}

fn token_taken() -> Error {
    Error::Database("the registration token is taken".into())
}

/// Delete a client with its credentials and its agent; with `unused_since`,
/// only if it was last used before. Returns whether it did. Every other write
/// to any of these also writes to the client, and so conflicts with this.
async fn delete_client(
    tx: &mut Tx,
    client_id: &str,
    unused_since: Option<DateTime<Utc>>,
) -> Result<bool, TxError> {
    let own = doc! { "_id": client_id };
    let Some(client) = tx.find(OAUTH_CLIENTS, own.clone()).await? else {
        return Ok(false);
    };
    if let Some(since) = unused_since {
        if client.at("idle_since")? >= since {
            return Ok(false);
        }
    }
    let org = client.uuid("org_id")?.to_string();
    name_value(&[&org, client_id])
        .release(tx, client_id)
        .await?;
    if let Some(token) = client.opt_text("registration_token_hash")? {
        registration_value(&[&token]).release(tx, client_id).await?;
    }
    for collection in [OAUTH_CLIENT_SECRETS, AGENTS, OAUTH_CLIENTS] {
        tx.delete(collection, own.clone()).await?;
    }
    Ok(true)
}

/// Up to [`FOUND`] ids of clients with `filter`.
async fn ids(db: &Db, filter: Document) -> Result<Vec<String>, Error> {
    let clients = db.collection::<Document>(OAUTH_CLIENTS);
    let found = clients.find(filter).projection(doc! { "_id": 1 });
    let found: Vec<Document> = found
        .limit(FOUND)
        .await
        .map_err(db_error)?
        .try_collect()
        .await
        .map_err(db_error)?;
    found.iter().map(|client| client.text("_id")).collect()
}

/// Delete the clients of a deleted organization, for the job `work`.
pub(crate) async fn delete_clients(db: &Db, org_id: Uuid, work: &Pending) -> Result<(), Error> {
    loop {
        let found = ids(db, doc! { "org_id": uuid(org_id) }).await?;
        if found.is_empty() {
            return Ok(());
        }
        for clients in found.chunks(DELETED) {
            transaction!(db, |tx| {
                work.require(tx).await?;
                for client_id in clients {
                    delete_client(tx, client_id, None).await?;
                }
                Ok(())
            })?;
        }
    }
}

impl MongoOAuthClientStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn find(&self, client_id: &str) -> Result<Option<Document>, Error> {
        let found = self.db.authorizing_read(OAUTH_CLIENTS, client_id).await?;
        in_live_org(&self.db, found).await
    }

    /// The client and its secret.
    async fn with_secret(
        &self,
        client_id: &str,
    ) -> Result<Option<(Document, Option<Document>)>, Error> {
        let (client, secret) = try_join(
            self.find(client_id),
            self.db.authorizing_read(OAUTH_CLIENT_SECRETS, client_id),
        )
        .await?;
        Ok(client.map(|client| (client, secret)))
    }

    async fn secret(&self, client_id: &str) -> Result<Option<Document>, Error> {
        let found = self.with_secret(client_id).await?;
        Ok(found.and_then(|(_, secret)| secret))
    }

    async fn set(&self, client_id: &str, changed: Document) -> Result<OAuthClient, Error> {
        if self.find(client_id).await?.is_none() {
            return Err(no_client(client_id));
        }
        let mut changed = changed;
        changed.insert("updated_at", micros(now()));
        let updated = self
            .db
            .collection::<Document>(OAUTH_CLIENTS)
            .find_one_and_update(doc! { "_id": client_id }, doc! { "$set": changed })
            .return_document(ReturnDocument::After)
            .await
            .map_err(db_error)?;
        client_from(&updated.ok_or_else(|| no_client(client_id))?)
    }
}

#[async_trait]
impl OAuthClientStore for MongoOAuthClientStore {
    #[tracing::instrument(skip_all, fields(org_id = %new.org_id))]
    async fn create(&self, new: NewOAuthClient) -> Result<OAuthClient, Error> {
        let client_id = new.client_id.as_str();
        let at = micros(now());
        let token = new.registration_token_hash.as_deref();
        let expiry = new.secret_expires_at.filter(|_| new.secret_hash.is_some());
        let document = doc! {
            "_id": client_id,
            "org_id": uuid(new.org_id),
            "metadata": metadata_text(&new.metadata)?,
            "source": match new.source {
                ClientSource::Admin => "admin",
                ClientSource::Dynamic => DYNAMIC,
                ClientSource::MetadataDocument => "metadata_document",
            },
            "enabled": true,
            "created_by": new.created_by.map(uuid),
            "created_at": at,
            "updated_at": at,
            "last_used_at": null,
            // When it was last used, or else created.
            "idle_since": at,
            "has_secret": new.secret_hash.is_some(),
            "secret_expires_at": expiry.map(micros),
            "registration_token_hash": token,
        };
        let client = client_from(&document)?;
        let taken = || Error::Database("the client id is taken".into());
        let org = new.org_id.to_string();
        transaction!(&self.db, |tx| {
            // One created while the organization is being deleted goes with
            // the second pass of that deletion.
            require_org(tx, new.org_id).await?;
            tx.insert_new(OAUTH_CLIENTS, document.clone(), taken)
                .await?;
            let name = [org.as_str(), client_id];
            name_value(&name).claim(tx, client_id, taken).await?;
            if let Some(token) = token {
                let token = [token];
                let token = registration_value(&token);
                token.claim(tx, client_id, token_taken).await?;
            }
            if let Some(hash) = &new.secret_hash {
                let secret = secret_document(client_id, hash, new.sealed_secret.as_ref());
                tx.put(OAUTH_CLIENT_SECRETS, client_id, secret).await?;
            }
            Ok(())
        })?;
        Ok(client)
    }

    #[tracing::instrument(skip(self))]
    async fn get(&self, client_id: &str) -> Result<Option<OAuthClient>, Error> {
        let found = self.find(client_id).await?;
        found.as_ref().map(client_from).transpose()
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn get_in_org(&self, org_id: Uuid, client_id: &str) -> Result<OAuthClient, Error> {
        match self.get(client_id).await? {
            Some(client) if client.org_id == Some(org_id) => Ok(client),
            _ => Err(no_client(client_id)),
        }
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list(&self, org_id: Uuid) -> Result<Vec<OAuthClient>, Error> {
        let found = self.db.list(OAUTH_CLIENTS, doc! { "org_id": uuid(org_id) });
        let clients: Result<Vec<_>, _> = found.await?.iter().map(client_from).collect();
        let mut clients = clients?;
        clients.sort_by(|a, b| (a.created_at, &a.client_id).cmp(&(b.created_at, &b.client_id)));
        Ok(clients)
    }

    #[tracing::instrument(skip(self, metadata))]
    async fn update_metadata(
        &self,
        client_id: &str,
        metadata: &ClientMetadata,
    ) -> Result<OAuthClient, Error> {
        let changed = doc! { "metadata": metadata_text(metadata)? };
        self.set(client_id, changed).await
    }

    #[tracing::instrument(skip(self))]
    async fn set_enabled(&self, client_id: &str, enabled: bool) -> Result<(), Error> {
        self.set(client_id, doc! { "enabled": enabled }).await?;
        Ok(())
    }

    #[tracing::instrument(skip(self, secret, expires_at))]
    async fn set_secret(
        &self,
        client_id: &str,
        secret: Option<(&str, Option<&SealedPrivateKey>)>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), Error> {
        let expiry = expires_at.filter(|_| secret.is_some());
        let changed = doc! { "$set": {
            "has_secret": secret.is_some(),
            "secret_expires_at": expiry.map(micros),
        } };
        transaction!(&self.db, |tx| {
            let found = tx.update(OAUTH_CLIENTS, client_id, changed.clone()).await?;
            match secret {
                Some(_) if !found => return Err(no_client(client_id).into()),
                Some((hash, sealed)) => {
                    let secret = secret_document(client_id, hash, sealed);
                    tx.put(OAUTH_CLIENT_SECRETS, client_id, secret).await?;
                }
                None => {
                    tx.delete(OAUTH_CLIENT_SECRETS, doc! { "_id": client_id })
                        .await?;
                }
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self))]
    async fn secret_hash(&self, client_id: &str) -> Result<Option<String>, Error> {
        let secret = self.secret(client_id).await?;
        secret.map(|secret| secret.text("secret_hash")).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn sealed_secret(&self, client_id: &str) -> Result<Option<SealedPrivateKey>, Error> {
        let Some(secret) = self.secret(client_id).await? else {
            return Ok(None);
        };
        let sealed = secret.opt("sealed", |sealed| sealed.as_document().cloned())?;
        sealed.as_ref().map(sealed_from).transpose()
    }

    #[tracing::instrument(skip(self, token_hash))]
    async fn set_registration_token(&self, client_id: &str, token_hash: &str) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let client = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await?;
            let client = client.ok_or_else(|| no_client(client_id))?;
            let old = client.opt_text("registration_token_hash")?;
            if old.as_deref() == Some(token_hash) {
                return Ok(());
            }
            if let Some(old) = &old {
                registration_value(&[old]).release(tx, client_id).await?;
            }
            let new = [token_hash];
            let new = registration_value(&new);
            new.claim(tx, client_id, token_taken).await?;
            let changed = doc! { "$set": { "registration_token_hash": token_hash } };
            tx.update(OAUTH_CLIENTS, client_id, changed).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip_all)]
    async fn find_by_registration_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<OAuthClient>, Error> {
        let value = [token_hash];
        let has_it = |client: &Document| {
            let token = client.opt_text("registration_token_hash")?;
            Ok(token.as_deref() == Some(token_hash))
        };
        let value = registration_value(&value);
        let found = value.find_named(&self.db, OAUTH_CLIENTS, has_it);
        let found = in_live_org(&self.db, found.await?).await?;
        found.as_ref().map(client_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn delete(&self, client_id: &str) -> Result<bool, Error> {
        if self.find(client_id).await?.is_none() {
            return Ok(false);
        }
        transaction!(&self.db, |tx| { delete_client(tx, client_id, None).await })
    }

    /// At most once a minute per client: this runs on every token request.
    #[tracing::instrument(skip(self))]
    async fn touch(&self, client_id: &str) -> Result<(), Error> {
        let at = now();
        let stale = micros(at - Duration::minutes(1));
        let unused = doc! {
            "_id": client_id,
            "$or": [{ "last_used_at": null }, { "last_used_at": { "$lt": stale } }],
        };
        let used = doc! { "$set": { "last_used_at": micros(at), "idle_since": micros(at) } };
        self.db
            .collection::<Document>(OAUTH_CLIENTS)
            .update_one(unused, used)
            .await
            .map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn purge_abandoned(&self, unused_since: DateTime<Utc>) -> Result<u64, Error> {
        let abandoned = doc! {
            "source": DYNAMIC,
            "idle_since": { "$lt": micros(unused_since) },
        };
        let mut purged = 0;
        loop {
            // One that is not deleted was used, and is not found again.
            let found = ids(&self.db, abandoned.clone()).await?;
            if found.is_empty() {
                return Ok(purged);
            }
            for clients in found.chunks(DELETED) {
                purged += transaction!(&self.db, |tx| {
                    let mut deleted = 0;
                    for client_id in clients {
                        let gone = delete_client(tx, client_id, Some(unused_since)).await?;
                        deleted += u64::from(gone);
                    }
                    Ok(deleted)
                })?;
            }
        }
    }
}

#[async_trait]
impl OAuthClientStorage for MongoOAuthClientStore {
    #[tracing::instrument(skip(self))]
    async fn get_with_secret_hash(
        &self,
        client_id: &str,
    ) -> Result<Option<(OAuthClient, Option<String>)>, Error> {
        let Some((client, secret)) = self.with_secret(client_id).await? else {
            return Ok(None);
        };
        let hash = secret
            .map(|secret| secret.text("secret_hash"))
            .transpose()?;
        Ok(Some((client_from(&client)?, hash)))
    }
}
