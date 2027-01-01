//! OAuth clients. The secret is a document of its own, so that no read of the
//! client can return it. The client says whether it has one.

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Duration, Utc};
use futures_util::future::try_join;
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::NEEDS_CONFIDENTIAL;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClient, OAuthClientStore,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::storage::OAuthClientStorage;
use uuid::Uuid;

use super::authorization_services;
use super::keycloak;
use super::oidc::redirect_origins_of;
use super::org::{authorization_changed, no_org};
use super::signing_key::{sealed_document, sealed_from};
use super::{
    in_live_org, AGENTS, AUTHZ_SERVERS, EPHEMERAL, KEPT, OAUTH_CLIENTS, OAUTH_CLIENT_POLICIES,
    OAUTH_CLIENT_SECRETS, ORGANIZATIONS,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::{hashed, Unique};
use crate::value::{date, json, now, uuid, Fields};
use crate::work::Pending;

const DYNAMIC: &str = "dynamic";

/// How many clients are looked for at once, and how many of them one
/// transaction deletes, with everything they have.
const FOUND: i64 = 500;
const DELETED: usize = 20;

#[derive(Clone, Debug)]
pub struct FirestoreOAuthClientStore {
    db: Db,
}

fn client_from(document: &Document) -> Result<OAuthClient, Error> {
    Ok(OAuthClient {
        client_id: document.text("_id")?,
        org_id: Some(document.uuid("org_id")?),
        metadata: document.json("metadata")?,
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

pub(super) fn secret_document(
    client_id: &str,
    hash: &str,
    sealed: Option<&SealedPrivateKey>,
    secret_rev: i64,
) -> Document {
    let sealed = sealed.map(sealed_document);
    doc! { "_id": client_id, "secret_hash": hash, "sealed": sealed, "secret_rev": secret_rev }
}

pub(crate) fn no_client(client_id: &str) -> Error {
    Error::not_found("OAuth client", client_id)
}

/// The names of the clients of an organization, whatever their protocol.
pub(super) fn name_value<'a>(org_and_name: &'a [&'a str]) -> Unique<'a> {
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

/// Key in [`EPHEMERAL`] recording that `client_id` was deleted, so a racing or
/// delayed `set_client_policy` cannot store it as a standalone policy.
pub(crate) fn deleted_client_key(client_id: &str) -> String {
    format!("deleted_client:{}", hashed(&[client_id]))
}

/// Delete a client with its credentials and its agent; with `unused_since`,
/// only if it was last used before. Returns whether it did and any follow-up
/// cleanup job for its authorization server. Every other write to any of these
/// also writes to the client, and so conflicts with this.
pub(super) async fn delete_client(
    tx: &mut Tx,
    client_id: &str,
    unused_since: Option<DateTime<Utc>>,
) -> Result<(bool, Option<Pending>), TxError> {
    let own = doc! { "_id": client_id };
    let Some(client) = tx.find(OAUTH_CLIENTS, own.clone()).await? else {
        return Ok((false, None));
    };
    if let Some(since) = unused_since {
        if client.at("idle_since")? >= since {
            return Ok((false, None));
        }
    }
    let org_id = client.uuid("org_id")?;
    match authorization_changed(tx, org_id).await {
        Ok(()) => {}
        Err(TxError::Answer(e)) if e.is_not_found() => {}
        Err(e) => return Err(e),
    }
    let org = org_id.to_string();
    let current_name = client
        .opt_text("keycloak_client_id")?
        .unwrap_or_else(|| client_id.to_string());
    if name_value(&[&org, &current_name])
        .owner_in(tx)
        .await?
        .as_deref()
        == Some(client_id)
    {
        name_value(&[&org, &current_name])
            .release(tx, client_id)
            .await?;
    }
    if current_name != client_id
        && name_value(&[&org, client_id])
            .owner_in(tx)
            .await?
            .as_deref()
            == Some(client_id)
    {
        name_value(&[&org, client_id])
            .release(tx, client_id)
            .await?;
    }
    if let Some(token) = client.opt_text("registration_token_hash")? {
        registration_value(&[&token]).release(tx, client_id).await?;
    }
    keycloak::delete_client_data(tx, org_id, client_id).await?;
    let authz_job = authorization_services::delete_for_client(tx, client_id).await?;
    for collection in [
        OAUTH_CLIENT_SECRETS,
        OAUTH_CLIENT_POLICIES,
        AGENTS,
        OAUTH_CLIENTS,
    ] {
        tx.delete(collection, own.clone()).await?;
    }
    let tombstone = deleted_client_key(client_id);
    tx.put(
        EPHEMERAL,
        &tombstone,
        doc! {
            "_id": &tombstone,
            "kind": "deleted_client",
            "ttl": date(now() + KEPT),
        },
    )
    .await?;
    Ok((true, authz_job))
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
            let jobs = transaction!(db, |tx| {
                work.require(tx).await?;
                let mut jobs = Vec::new();
                for client_id in clients {
                    if let (_, Some(job)) = delete_client(tx, client_id, None).await? {
                        jobs.push(job);
                    }
                }
                Ok(jobs)
            })?;
            for job in jobs {
                // Boxed: this function is itself called from `Pending::run`.
                Box::pin(job.start(db)).await;
            }
        }
    }
}

/// [`OAuthClientStore::create`], in a transaction.
pub(super) async fn create_client(
    tx: &mut Tx,
    new: &NewOAuthClient,
) -> Result<OAuthClient, TxError> {
    let client_id = new.client_id.as_str();
    let at = micros(now());
    let token = new.registration_token_hash.as_deref();
    let expiry = new.secret_expires_at.filter(|_| new.secret_hash.is_some());
    let document = doc! {
        "_id": client_id,
        "org_id": uuid(new.org_id),
        "instance_id": uuid(Uuid::new_v4()),
        "metadata": json(&new.metadata)?,
        "redirect_origins": redirect_origins_of(&new.metadata.redirect_uris),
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
        "secret_rev": if new.secret_hash.is_some() { 1_i64 } else { 0_i64 },
        "registration_token_hash": token,
    };
    let client = client_from(&document)?;
    let taken = || Error::Database("the client id is taken".into());
    let tombstone = deleted_client_key(client_id);
    let was_deleted = tx
        .find(EPHEMERAL, doc! { "_id": &tombstone })
        .await?
        .is_some();
    if !tx.touch(ORGANIZATIONS, uuid(new.org_id)).await? {
        return Err(no_org(new.org_id).into());
    }
    tx.insert_new(OAUTH_CLIENTS, document, taken).await?;
    if was_deleted {
        tx.put(
            EPHEMERAL,
            &tombstone,
            doc! {
                "_id": &tombstone,
                "kind": "active_client",
                "ttl": date(now() + KEPT),
            },
        )
        .await?;
    }
    let org = new.org_id.to_string();
    name_value(&[&org, client_id])
        .claim(tx, client_id, taken)
        .await?;
    if let Some(token) = token {
        registration_value(&[token])
            .claim(tx, client_id, token_taken)
            .await?;
    }
    if let Some(hash) = &new.secret_hash {
        let secret = secret_document(client_id, hash, new.sealed_secret.as_ref(), 1);
        tx.put(OAUTH_CLIENT_SECRETS, client_id, secret).await?;
    }
    Ok(client)
}

impl FirestoreOAuthClientStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn find(&self, client_id: &str) -> Result<Option<Document>, Error> {
        let found = self.db.authorizing_read(OAUTH_CLIENTS, client_id).await?;
        in_live_org(&self.db, found).await
    }

    /// The client and its secret, guaranteed tear-free and linearizable via
    /// matching `secret_rev` across both documents.
    async fn with_secret(
        &self,
        client_id: &str,
    ) -> Result<Option<(Document, Option<Document>)>, Error> {
        for attempt in 1..=8_u32 {
            let (client, secret): (Option<Document>, Option<Document>) = try_join(
                self.find(client_id),
                self.db.authorizing_read(OAUTH_CLIENT_SECRETS, client_id),
            )
            .await?;
            let Some(client) = client else {
                return Ok(None);
            };
            if !client.flag("has_secret")? {
                return Ok(Some((client, None)));
            }
            if let Some(secret) = secret {
                let client_rev = client.opt("secret_rev", Bson::as_i64)?;
                let secret_rev = secret.opt("secret_rev", Bson::as_i64)?;
                if client_rev == secret_rev {
                    return Ok(Some((client, Some(secret))));
                }
            }
            if attempt < 8 {
                crate::tx::backoff(attempt).await;
            }
        }
        Err(Error::Database(
            "the client secret changed at every attempt to read it".into(),
        ))
    }

    async fn secret(&self, client_id: &str) -> Result<Option<Document>, Error> {
        let found = self.with_secret(client_id).await?;
        Ok(found.and_then(|(_, secret)| secret))
    }

    async fn set(&self, client_id: &str, changed: Document) -> Result<OAuthClient, Error> {
        let mut changed = changed;
        changed.insert("updated_at", micros(now()));
        transaction!(&self.db, |tx| {
            let Some(client) = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await? else {
                return Err(no_client(client_id).into());
            };
            let org_id = client.uuid("org_id")?;
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(no_client(client_id).into());
            }
            tx.update(OAUTH_CLIENTS, client_id, doc! { "$set": changed.clone() })
                .await?;
            let updated = tx
                .find(OAUTH_CLIENTS, doc! { "_id": client_id })
                .await?
                .ok_or_else(|| no_client(client_id))?;
            Ok(client_from(&updated)?)
        })
    }
}

#[async_trait]
impl OAuthClientStore for FirestoreOAuthClientStore {
    #[tracing::instrument(skip_all, fields(org_id = %new.org_id))]
    async fn create(&self, new: NewOAuthClient) -> Result<OAuthClient, Error> {
        transaction!(&self.db, |tx| { create_client(tx, &new).await })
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
        let encoded = json(metadata)?;
        let redirect_origins = redirect_origins_of(&metadata.redirect_uris);
        let can_be_resource_server = metadata.can_be_resource_server();
        let keeps_service_account = metadata
            .grant_types()
            .iter()
            .any(|grant| grant == "client_credentials");
        if keeps_service_account && can_be_resource_server {
            return self
                .set(
                    client_id,
                    doc! { "metadata": encoded, "redirect_origins": redirect_origins },
                )
                .await;
        }
        transaction!(&self.db, |tx| {
            let Some(mut client) = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await? else {
                return Err(no_client(client_id).into());
            };
            let org_id = client.uuid("org_id")?;
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(no_client(client_id).into());
            }
            if !can_be_resource_server
                && tx
                    .find(AUTHZ_SERVERS, doc! { "_id": client_id })
                    .await?
                    .is_some()
            {
                return Err(Error::bad_request(NEEDS_CONFIDENTIAL).into());
            }
            let updated_at = micros(now());
            tx.update(
                OAUTH_CLIENTS,
                client_id,
                doc! {
                    "$set": {
                        "metadata": &encoded,
                        "redirect_origins": &redirect_origins,
                        "updated_at": updated_at,
                    }
                },
            )
            .await?;
            if !keeps_service_account {
                keycloak::delete_client_service_account(tx, org_id, client_id).await?;
            }
            client.insert("metadata", &encoded);
            client.insert("redirect_origins", &redirect_origins);
            client.insert("updated_at", updated_at);
            Ok(client_from(&client)?)
        })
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
        transaction!(&self.db, |tx| {
            let client = tx.find(OAUTH_CLIENTS, doc! { "_id": client_id }).await?;
            match (client, secret) {
                (None, Some(_)) => return Err(no_client(client_id).into()),
                (None, None) => {
                    tx.delete(OAUTH_CLIENT_SECRETS, doc! { "_id": client_id })
                        .await?;
                    return Ok(());
                }
                (Some(client), secret) => {
                    let org_id = client.uuid("org_id")?;
                    if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                        return if secret.is_some() {
                            Err(no_client(client_id).into())
                        } else {
                            Ok(())
                        };
                    }
                    let next_rev = client.opt("secret_rev", Bson::as_i64)?.unwrap_or(0) + 1;
                    let changed = doc! { "$set": {
                        "has_secret": secret.is_some(),
                        "secret_expires_at": expiry.map(micros),
                        "secret_rev": next_rev,
                    } };
                    tx.update(OAUTH_CLIENTS, client_id, changed).await?;
                    match secret {
                        Some((hash, sealed)) => {
                            let doc = secret_document(client_id, hash, sealed, next_rev);
                            tx.put(OAUTH_CLIENT_SECRETS, client_id, doc).await?;
                        }
                        None => {
                            tx.delete(OAUTH_CLIENT_SECRETS, doc! { "_id": client_id })
                                .await?;
                        }
                    }
                    Ok(())
                }
            }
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
            let org_id = client.uuid("org_id")?;
            if !tx.touch(ORGANIZATIONS, uuid(org_id)).await? {
                return Err(no_client(client_id).into());
            }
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
        let (deleted, job) =
            transaction!(&self.db, |tx| { delete_client(tx, client_id, None).await })?;
        if let Some(job) = job {
            job.start(&self.db).await;
        }
        Ok(deleted)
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
                let (deleted, jobs) = transaction!(&self.db, |tx| {
                    let mut deleted = 0;
                    let mut jobs = Vec::new();
                    for client_id in clients {
                        let (gone, job) = delete_client(tx, client_id, Some(unused_since)).await?;
                        deleted += u64::from(gone);
                        if let Some(job) = job {
                            jobs.push(job);
                        }
                    }
                    Ok((deleted, jobs))
                })?;
                purged += deleted;
                for job in jobs {
                    job.start(&self.db).await;
                }
            }
        }
    }
}

#[async_trait]
impl OAuthClientStorage for FirestoreOAuthClientStore {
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
