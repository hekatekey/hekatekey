//! Authorization codes, consent and resource servers.

use async_trait::async_trait;
use bson::{doc, Document};
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::authorization::{
    union_scopes, AuthorizationCode, AuthorizationCodeStore, CodeRedemption, ConsentGrant,
    ConsentStore, IssuedFromCode, ResourceServer, ResourceStore,
};
use uuid::Uuid;

use super::{
    find_live, in_live_org, purge, read_live, require_account, require_org, AUTHORIZATION_CODES,
    CONSENTS, KEPT, RESOURCES,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::hashed;
use crate::value::{date, json, now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreAuthorizationStore {
    db: Db,
}

impl FirestoreAuthorizationStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn code_from(document: &Document) -> Result<AuthorizationCode, Error> {
    // The fields are authoritative for lifetime and use.
    Ok(AuthorizationCode {
        expires_at: document.at("expires_at")?,
        consumed_at: document.opt_at("consumed_at")?,
        ..document.json("grant_data")?
    })
}

fn issued_from(document: &Document) -> Result<IssuedFromCode, Error> {
    Ok(IssuedFromCode {
        family_id: document.opt_uuid("family_id")?,
        access_token_jti: document.opt_uuid("access_token_jti")?,
        access_token_expires_at: document.opt_at("access_token_expires_at")?,
    })
}

#[async_trait]
impl AuthorizationCodeStore for FirestoreAuthorizationStore {
    #[tracing::instrument(skip_all, fields(client_id = %code.client_id))]
    async fn create_code(&self, code: &AuthorizationCode) -> Result<(), Error> {
        let document = doc! {
            "_id": &code.code_hash,
            "org_id": uuid(code.org_id),
            "user_id": uuid(code.user_id),
            "client_id": &code.client_id,
            "grant_data": json(code)?,
            "created_at": micros(now()),
            "expires_at": micros(code.expires_at),
            "consumed_at": null,
            "replayed_at": null,
            "ttl": date(code.expires_at + KEPT),
        };
        let taken = || Error::Database("the code is taken".into());
        transaction!(&self.db, |tx| {
            require_account(tx, code.org_id, code.user_id).await?;
            tx.insert_new(AUTHORIZATION_CODES, document.clone(), taken)
                .await
        })
    }

    /// Both outcomes write to the code, as [`Self::record_issued`] does. So of
    /// two at once one runs again, and sees what the other wrote.
    #[tracing::instrument(skip_all)]
    async fn redeem_code(
        &self,
        code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<CodeRedemption, Error> {
        transaction!(&self.db, |tx| {
            let Some(found) = find_live(tx, AUTHORIZATION_CODES, code_hash).await? else {
                return Ok(CodeRedemption::Unknown);
            };
            let mut code = code_from(&found)?;
            if code.consumed_at.is_some() {
                let first = found.opt_at("replayed_at")?.unwrap_or(now);
                let replayed = doc! {
                    "$set": { "replayed_at": micros(first) },
                    "$inc": { "rev": 1_i64 },
                };
                tx.update(AUTHORIZATION_CODES, code_hash, replayed).await?;
                let issued = issued_from(&found)?;
                return Ok(CodeRedemption::AlreadyUsed { code, issued });
            }
            let used = doc! { "$set": { "consumed_at": micros(now) } };
            tx.update(AUTHORIZATION_CODES, code_hash, used).await?;
            code.consumed_at = Some(crate::value::stored(now));
            Ok(CodeRedemption::Redeemed(code))
        })
    }

    #[tracing::instrument(skip_all)]
    async fn record_issued(&self, code_hash: &str, issued: &IssuedFromCode) -> Result<bool, Error> {
        let recorded = doc! {
            "$set": {
                "family_id": issued.family_id.map(uuid),
                "access_token_jti": issued.access_token_jti.map(uuid),
                "access_token_expires_at": issued.access_token_expires_at.map(micros),
            },
            "$inc": { "rev": 1_i64 },
        };
        transaction!(&self.db, |tx| {
            let own = doc! { "_id": code_hash };
            let Some(found) = tx.find(AUTHORIZATION_CODES, own).await? else {
                return Ok(false);
            };
            tx.update(AUTHORIZATION_CODES, code_hash, recorded.clone())
                .await?;
            Ok(found.opt_at("replayed_at")?.is_some())
        })
    }

    #[tracing::instrument(skip(self))]
    async fn purge_codes(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        purge(&self.db, AUTHORIZATION_CODES, before).await
    }
}

fn consent_id(user_id: Uuid, org_id: Uuid, client_id: &str) -> String {
    format!("{user_id}:{org_id}:{}", hashed(&[client_id]))
}

fn consent_from(document: &Document) -> Result<ConsentGrant, Error> {
    Ok(ConsentGrant {
        user_id: document.uuid("user_id")?,
        client_id: document.text("client_id")?,
        org_id: document.uuid("org_id")?,
        scopes: document.texts("scopes")?,
        granted_at: document.at("granted_at")?,
        updated_at: document.at("updated_at")?,
    })
}

pub(super) async fn grant_consent_in_tx(
    tx: &mut Tx,
    user_id: Uuid,
    client_id: &str,
    org_id: Uuid,
    scopes: &[String],
) -> Result<(), TxError> {
    let id = consent_id(user_id, org_id, client_id);
    let found = tx.find(CONSENTS, doc! { "_id": &id }).await?;
    let current = found.as_ref().map(consent_from).transpose()?;
    let at = now();
    let (previous, granted_at) = match current {
        Some(grant) => (grant.scopes, grant.granted_at),
        None => (Vec::new(), at),
    };
    let document = doc! {
        "_id": &id,
        "user_id": uuid(user_id),
        "client_id": client_id,
        "org_id": uuid(org_id),
        "scopes": union_scopes(&previous, scopes),
        "granted_at": micros(granted_at),
        "updated_at": micros(at),
    };
    tx.put(CONSENTS, &id, document).await
}

#[async_trait]
impl ConsentStore for FirestoreAuthorizationStore {
    #[tracing::instrument(skip(self))]
    async fn get_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<Option<ConsentGrant>, Error> {
        let id = consent_id(user_id, org_id, client_id);
        let found = read_live(&self.db, CONSENTS, &id).await?;
        found.as_ref().map(consent_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn grant_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
        scopes: &[String],
    ) -> Result<ConsentGrant, Error> {
        let id = consent_id(user_id, org_id, client_id);
        transaction!(&self.db, |tx| {
            require_account(tx, org_id, user_id).await?;
            let found = tx.find(CONSENTS, doc! { "_id": &id }).await?;
            let current = found.as_ref().map(consent_from).transpose()?;
            let at = now();
            let (previous, granted_at) = match current {
                Some(grant) => (grant.scopes, grant.granted_at),
                None => (Vec::new(), at),
            };
            let document = doc! {
                "_id": &id,
                "user_id": uuid(user_id),
                "client_id": client_id,
                "org_id": uuid(org_id),
                "scopes": union_scopes(&previous, scopes),
                "granted_at": micros(granted_at),
                "updated_at": micros(at),
            };
            let grant = consent_from(&document)?;
            tx.put(CONSENTS, &id, document).await?;
            Ok(grant)
        })
    }

    #[tracing::instrument(skip(self))]
    async fn revoke_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<(), Error> {
        let own = doc! { "_id": consent_id(user_id, org_id, client_id) };
        let consents = self.db.collection::<Document>(CONSENTS);
        consents.delete_one(own).await.map_err(db_error)?;
        Ok(())
    }

    #[tracing::instrument(skip(self))]
    async fn list_consents(&self, user_id: Uuid) -> Result<Vec<ConsentGrant>, Error> {
        let found = self.db.list(CONSENTS, doc! { "user_id": uuid(user_id) });
        let grants: Result<Vec<_>, _> = found.await?.iter().map(consent_from).collect();
        let mut grants = grants?;
        grants.sort_by_key(|grant| grant.granted_at);
        Ok(grants)
    }
}

/// The scope first: an organization, or none.
fn resource_id(resource: &str, org_id: Option<Uuid>) -> String {
    let scope = org_id.map_or_else(|| "global".to_string(), |org_id| org_id.to_string());
    format!("{scope}:{}", hashed(&[resource]))
}

fn resource_from(document: &Document) -> Result<ResourceServer, Error> {
    Ok(ResourceServer {
        resource: document.text("resource")?,
        org_id: document.opt_uuid("org_id")?,
        name: document.text("name")?,
        created_at: document.at("created_at")?,
    })
}

/// [`ResourceStore::create_resource`], in a transaction.
pub(super) async fn create_resource(
    tx: &mut Tx,
    resource: &ResourceServer,
) -> Result<ResourceServer, TxError> {
    let document = doc! {
        "_id": resource_id(&resource.resource, resource.org_id),
        "resource": &resource.resource,
        "org_id": resource.org_id.map(uuid),
        "name": &resource.name,
        "created_at": micros(resource.created_at),
    };
    let created = resource_from(&document)?;
    let taken = || Error::invalid("resource", "this resource is already registered");
    if let Some(org_id) = resource.org_id {
        require_org(tx, org_id).await?;
    }
    tx.insert_new(RESOURCES, document, taken).await?;
    Ok(created)
}

#[async_trait]
impl ResourceStore for FirestoreAuthorizationStore {
    #[tracing::instrument(skip(self))]
    async fn find_resource(
        &self,
        resource: &str,
        org_id: Option<Uuid>,
    ) -> Result<Option<ResourceServer>, Error> {
        // The organization's own registration wins over a global one.
        if org_id.is_some() {
            let own = doc! { "_id": resource_id(resource, org_id) };
            let own = self.db.read(RESOURCES, own).await?;
            if let Some(own) = in_live_org(&self.db, own).await? {
                return resource_from(&own).map(Some);
            }
        }
        let global = doc! { "_id": resource_id(resource, None) };
        let global = self.db.read(RESOURCES, global).await?;
        global.as_ref().map(resource_from).transpose()
    }

    #[tracing::instrument(skip(self, resource), fields(resource = %resource.resource))]
    async fn create_resource(&self, resource: &ResourceServer) -> Result<ResourceServer, Error> {
        transaction!(&self.db, |tx| { create_resource(tx, resource).await })
    }

    #[tracing::instrument(skip(self))]
    async fn list_resources(&self, org_id: Option<Uuid>) -> Result<Vec<ResourceServer>, Error> {
        let found = self.db.list(RESOURCES, doc! { "org_id": org_id.map(uuid) });
        let resources: Result<Vec<_>, _> = found.await?.iter().map(resource_from).collect();
        let mut resources = resources?;
        resources.sort_by(|a, b| (a.created_at, &a.resource).cmp(&(b.created_at, &b.resource)));
        Ok(resources)
    }

    #[tracing::instrument(skip(self))]
    async fn delete_resource(&self, resource: &str, org_id: Option<Uuid>) -> Result<(), Error> {
        let own = doc! { "_id": resource_id(resource, org_id) };
        let resources = self.db.collection::<Document>(RESOURCES);
        let deleted = resources.delete_one(own).await.map_err(db_error)?;
        if deleted.deleted_count == 0 {
            return Err(Error::not_found("resource", resource.to_string()));
        }
        Ok(())
    }
}
