//! SAML: identity providers, service providers, the requests and assertions
//! that are used once, and the identifiers a service provider knows a member
//! by. The keys are in [`super::saml_key`].
//!
//! `SamlStorage` is complete with who is signed in to a service provider, which
//! comes with the sessions.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::keycloak_admin_roles::{BROKER, REALM_MANAGEMENT};
use hekatekey_identity::saml::models::{
    MetadataUpdate, NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord,
    SamlIdentityProvider, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::name_id::persistent_attribute;
use hekatekey_identity::saml::store::{
    SamlNameIdStore, SamlProviderStore, SamlRequestStore, SamlServiceProviderStore,
};
use mongodb::bson::{doc, Document};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::broker::{after, alias_taken, alias_value};
use super::keycloak;
use super::oauth_client::name_value;
use super::org::{member_id, no_member};
use super::{
    in_live_org, purge, require_account, require_org, KEPT, MEMBERSHIPS, ORGANIZATIONS,
    SAML_ASSERTIONS, SAML_IDENTITY_PROVIDERS, SAML_REQUESTS, SAML_SERVICE_PROVIDERS,
    USER_ATTRIBUTES,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::{hashed, Unique};
use crate::value::{date, json, now, uuid, Fields};
use crate::work::{Job, Pending};

#[derive(Clone, Debug)]
pub struct MongoSamlStore {
    pub(super) db: Db,
}

impl MongoSamlStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// The document `id`, if it is of the organization.
    async fn of_org(
        &self,
        collection: &str,
        org_id: Uuid,
        id: Uuid,
    ) -> Result<Option<Document>, Error> {
        let found: Option<Document> = self.db.authorizing_read(collection, uuid(id)).await?;
        let Some(found) = found else { return Ok(None) };
        if found.uuid("org_id")? != org_id {
            return Ok(None);
        }
        in_live_org(&self.db, Some(found)).await
    }
}

fn url_name_value<'a>(org_and_name: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "saml_url_name",
        value: org_and_name,
    }
}

async fn find_of_org(
    tx: &mut Tx,
    collection: &str,
    org_id: Uuid,
    id: Uuid,
) -> Result<Option<Document>, TxError> {
    let own = doc! { "_id": uuid(id), "org_id": uuid(org_id) };
    tx.find(collection, own).await
}

// Identity providers.

fn provider_from(document: &Document) -> Result<SamlIdentityProvider, Error> {
    Ok(SamlIdentityProvider {
        id: document.uuid("_id")?,
        org_id: document.uuid("org_id")?,
        alias: document.text("alias")?,
        display_name: document.text("display_name")?,
        entity_id: document.text("entity_id")?,
        sso_url: document.text("sso_url")?,
        x509_certs_pem: document.texts("x509_certs_pem")?,
        name_id_format: document.text("name_id_format")?,
        want_assertions_signed: document.flag("want_assertions_signed")?,
        enabled: document.flag("enabled")?,
        jit_provisioning: document.flag("jit_provisioning")?,
        settings: document.json("settings")?,
        metadata_valid_until: document.opt_at("metadata_valid_until")?,
        metadata_signed: document.flag("metadata_signed")?,
        created_at: document.at("created_at")?,
        updated_at: document.at("updated_at")?,
    })
}

/// Delete a provider. Its links end with it. Returns their epoch.
async fn delete_provider(tx: &mut Tx, org_id: Uuid, id: Uuid) -> Result<Option<Uuid>, TxError> {
    let found = find_of_org(tx, SAML_IDENTITY_PROVIDERS, org_id, id).await?;
    let Some(found) = found else { return Ok(None) };
    let (org, alias) = (org_id.to_string(), found.text("alias")?.to_lowercase());
    alias_value(&[&org, &alias])
        .release(tx, &id.to_string())
        .await?;
    tx.delete(SAML_IDENTITY_PROVIDERS, doc! { "_id": uuid(id) })
        .await?;
    Ok(Some(found.uuid("epoch")?))
}

impl MongoSamlStore {
    /// Set `fields` of `provider`, unless it changed since it was read.
    async fn set_provider(
        &self,
        provider: &SamlIdentityProvider,
        fields: Document,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let own = doc! { "_id": uuid(provider.id), "org_id": uuid(provider.org_id) };
        let epoch = Uuid::new_v4();
        let changed = transaction!(&self.db, |tx| {
            let Some(mut found) = tx.find(SAML_IDENTITY_PROVIDERS, own.clone()).await? else {
                return Ok(None);
            };
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(provider.org_id) })
                .await?
                .is_none()
            {
                return Ok(None);
            }
            let changed = found.at("updated_at")?;
            if changed != provider.updated_at {
                return Ok(None);
            }
            let mut fields = fields.clone();
            fields.insert("updated_at", micros(after(changed)));
            // Another entity id is another provider's subjects.
            let entity_id = fields.get("entity_id");
            let ended = if entity_id.is_some_and(|new| Some(new) != found.get("entity_id")) {
                fields.insert("epoch", uuid(epoch));
                Some(Job::Links(found.uuid("epoch")?).leave(tx).await?)
            } else {
                None
            };
            found.extend(fields.clone());
            let set = doc! { "$set": fields };
            tx.update(SAML_IDENTITY_PROVIDERS, uuid(provider.id), set)
                .await?;
            Ok(Some((provider_from(&found)?, ended)))
        })?;
        let Some((changed, ended)) = changed else {
            return Ok(None);
        };
        if let Some(ended) = ended {
            ended.start(&self.db).await;
        }
        Ok(Some(changed))
    }
}

#[async_trait]
impl SamlProviderStore for MongoSamlStore {
    #[tracing::instrument(skip_all, fields(org_id = %input.org_id, alias = %input.alias))]
    async fn create_provider(
        &self,
        input: &NewSamlIdentityProvider,
    ) -> Result<SamlIdentityProvider, Error> {
        let (id, at) = (Uuid::now_v7(), micros(now()));
        let document = doc! {
            "_id": uuid(id),
            "org_id": uuid(input.org_id),
            "alias": &input.alias,
            "epoch": uuid(Uuid::new_v4()),
            "display_name": &input.display_name,
            "entity_id": &input.entity_id,
            "sso_url": &input.sso_url,
            "x509_certs_pem": &input.x509_certs_pem,
            "name_id_format": &input.name_id_format,
            "want_assertions_signed": input.want_assertions_signed,
            "enabled": input.enabled,
            "jit_provisioning": input.jit_provisioning,
            "settings": json(&input.settings)?,
            "metadata_valid_until": input.metadata_valid_until.map(micros),
            "metadata_refresh_at": input.metadata_refresh_at.map(micros),
            "metadata_signed": input.metadata_signed,
            "created_at": at,
            "updated_at": at,
        };
        let provider = provider_from(&document)?;
        let (org, alias) = (input.org_id.to_string(), input.alias.to_lowercase());
        transaction!(&self.db, |tx| {
            require_org(tx, input.org_id).await?;
            alias_value(&[&org, &alias])
                .claim(tx, &id.to_string(), || alias_taken(&input.alias))
                .await?;
            tx.insert_missing(SAML_IDENTITY_PROVIDERS, document.clone())
                .await
        })?;
        Ok(provider)
    }

    #[tracing::instrument(skip(self))]
    async fn get_provider(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let found = self.of_org(SAML_IDENTITY_PROVIDERS, org_id, provider_id);
        found.await?.as_ref().map(provider_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn get_provider_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let (org, alias) = (org_id.to_string(), alias.to_lowercase());
        let found = alias_value(&[&org, &alias])
            .find(&self.db, SAML_IDENTITY_PROVIDERS, |provider| {
                let same = provider.text("alias")?.to_lowercase() == alias;
                Ok(same && provider.uuid("org_id")? == org_id)
            })
            .await?;
        let found = in_live_org(&self.db, found).await?;
        found.as_ref().map(provider_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn list_providers(&self, org_id: Uuid) -> Result<Vec<SamlIdentityProvider>, Error> {
        let of_org = doc! { "org_id": uuid(org_id) };
        let found = self.db.list(SAML_IDENTITY_PROVIDERS, of_org).await?;
        let providers: Result<Vec<_>, _> = found.iter().map(provider_from).collect();
        let mut providers = providers?;
        providers.sort_by_key(|provider| std::cmp::Reverse((provider.created_at, provider.id)));
        Ok(providers)
    }

    #[tracing::instrument(skip_all, fields(provider_id = %provider.id))]
    async fn update_provider(
        &self,
        provider: &SamlIdentityProvider,
        input: &UpdateSamlIdentityProvider,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let fields = doc! {
            "display_name": &input.display_name,
            "entity_id": &input.entity_id,
            "sso_url": &input.sso_url,
            "x509_certs_pem": &input.x509_certs_pem,
            "name_id_format": &input.name_id_format,
            "want_assertions_signed": input.want_assertions_signed,
            "enabled": input.enabled,
            "jit_provisioning": input.jit_provisioning,
            "settings": json(&input.settings)?,
            "metadata_valid_until": input.metadata_valid_until.map(micros),
            "metadata_refresh_at": input.metadata_refresh_at.map(micros),
            "metadata_signed": input.metadata_signed,
        };
        self.set_provider(provider, fields).await
    }

    #[tracing::instrument(skip(self))]
    async fn delete_provider(&self, org_id: Uuid, provider_id: Uuid) -> Result<bool, Error> {
        let ended = transaction!(&self.db, |tx| {
            match delete_provider(tx, org_id, provider_id).await? {
                Some(epoch) => Ok(Some(Job::Links(epoch).leave(tx).await?)),
                None => Ok(None),
            }
        })?;
        let Some(ended) = ended else { return Ok(false) };
        ended.start(&self.db).await;
        Ok(true)
    }

    #[tracing::instrument(skip(self))]
    async fn claim_metadata_refresh(
        &self,
        provider_id: Uuid,
        now: DateTime<Utc>,
        next: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let due = doc! {
            "_id": uuid(provider_id),
            "metadata_refresh_at": { "$lte": micros(now) },
        };
        let claimed = doc! { "$set": { "metadata_refresh_at": micros(next) } };
        let providers = self.db.collection::<Document>(SAML_IDENTITY_PROVIDERS);
        let claimed = providers.update_one(due, claimed).await;
        Ok(claimed.map_err(db_error)?.matched_count == 1)
    }

    #[tracing::instrument(skip_all, fields(provider_id = %provider.id))]
    async fn update_metadata(
        &self,
        provider: &SamlIdentityProvider,
        update: &MetadataUpdate,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let fields = doc! {
            "sso_url": &update.sso_url,
            "x509_certs_pem": &update.x509_certs_pem,
            "metadata_valid_until": update.valid_until.map(micros),
            "metadata_refresh_at": micros(update.refresh_at),
            "metadata_signed": update.signed,
        };
        self.set_provider(provider, fields).await
    }
}

// Service providers.

fn service_provider_from(document: &Document) -> Result<SamlServiceProvider, Error> {
    Ok(SamlServiceProvider {
        id: document.uuid("_id")?,
        org_id: document.uuid("org_id")?,
        entity_id: document.text("entity_id")?,
        acs_url: document.text("acs_url")?,
        slo_url: document.opt_text("slo_url")?,
        sp_x509_cert_pem: document.opt_text("sp_x509_cert_pem")?,
        sign_response: document.flag("sign_response")?,
        sign_assertion: document.flag("sign_assertion")?,
        name_id_format: document.text("name_id_format")?,
        enabled: document.flag("enabled")?,
        settings: document.json("settings")?,
        created_at: document.at("created_at")?,
        updated_at: document.at("updated_at")?,
    })
}

/// Give the client the names `new` instead of `old`: its entity id, one name
/// among all clients of the organization, and that in its URL.
async fn rename(
    tx: &mut Tx,
    org_id: Uuid,
    id: Uuid,
    old: Option<&SamlServiceProvider>,
    new: Option<&SamlServiceProvider>,
) -> Result<(), TxError> {
    let (org, owner) = (org_id.to_string(), id.to_string());
    let [old_id, new_id] = [old, new].map(|sp| sp.map(|sp| sp.entity_id.as_str()));
    if old_id != new_id {
        if let Some(old) = old_id {
            name_value(&[&org, old]).release(tx, &owner).await?;
        }
        if let Some(new) = new_id {
            let taken = || Error::bad_request(format!("already exists: a client called {new}"));
            // The built-in clients may not have been needed yet.
            if [BROKER, REALM_MANAGEMENT].contains(&new) {
                return Err(taken().into());
            }
            name_value(&[&org, new]).claim(tx, &owner, taken).await?;
        }
    }
    let url_name = |sp: Option<&SamlServiceProvider>| {
        sp.and_then(|sp| sp.settings.idp_initiated_url_name.clone())
    };
    let (old, new) = (url_name(old), url_name(new));
    if old != new {
        if let Some(old) = old {
            url_name_value(&[&org, &old]).release(tx, &owner).await?;
        }
        if let Some(new) = new {
            let taken =
                || Error::bad_request(format!("already exists: a client with the URL name {new}"));
            let value = [org.as_str(), new.as_str()];
            url_name_value(&value).claim(tx, &owner, taken).await?;
        }
    }
    Ok(())
}

async fn delete_service_provider(tx: &mut Tx, org_id: Uuid, id: Uuid) -> Result<bool, TxError> {
    let found = find_of_org(tx, SAML_SERVICE_PROVIDERS, org_id, id).await?;
    let Some(found) = found else { return Ok(false) };
    let old = service_provider_from(&found)?;
    rename(tx, org_id, id, Some(&old), None).await?;
    keycloak::delete_client_roles(tx, org_id, &format!("saml:{id}")).await?;
    tx.delete(SAML_SERVICE_PROVIDERS, doc! { "_id": uuid(id) })
        .await?;
    Ok(true)
}

#[async_trait]
impl SamlServiceProviderStore for MongoSamlStore {
    #[tracing::instrument(skip_all, fields(org_id = %input.org_id, entity_id = %input.entity_id))]
    async fn create_service_provider(
        &self,
        input: &NewSamlServiceProvider,
    ) -> Result<SamlServiceProvider, Error> {
        let (id, at) = (Uuid::now_v7(), micros(now()));
        let document = doc! {
            "_id": uuid(id),
            "org_id": uuid(input.org_id),
            "entity_id": &input.entity_id,
            "acs_url": &input.acs_url,
            "slo_url": &input.slo_url,
            "sp_x509_cert_pem": &input.sp_x509_cert_pem,
            "sign_response": input.sign_response,
            "sign_assertion": input.sign_assertion,
            "name_id_format": &input.name_id_format,
            "enabled": input.enabled,
            "settings": json(&input.settings)?,
            "created_at": at,
            "updated_at": at,
        };
        let created = service_provider_from(&document)?;
        transaction!(&self.db, |tx| {
            require_org(tx, input.org_id).await?;
            rename(tx, input.org_id, id, None, Some(&created)).await?;
            tx.insert_missing(SAML_SERVICE_PROVIDERS, document.clone())
                .await
        })?;
        Ok(created)
    }

    #[tracing::instrument(skip(self))]
    async fn get_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let found = self.of_org(SAML_SERVICE_PROVIDERS, org_id, client_id);
        found.await?.as_ref().map(service_provider_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn get_service_provider_by_entity_id(
        &self,
        org_id: Uuid,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let org = org_id.to_string();
        let owner = name_value(&[&org, entity_id]).owner(&self.db).await?;
        // That of an OAuth client is not an id of ours.
        let Some(Ok(id)) = owner.map(|owner| Uuid::parse_str(&owner)) else {
            return Ok(None);
        };
        let found = self.get_service_provider(org_id, id).await?;
        Ok(found.filter(|sp| sp.entity_id == entity_id))
    }

    #[tracing::instrument(skip(self))]
    async fn get_service_provider_by_url_name(
        &self,
        org_id: Uuid,
        url_name: &str,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let org = org_id.to_string();
        let found = url_name_value(&[&org, url_name])
            .find(&self.db, SAML_SERVICE_PROVIDERS, |found| {
                let sp = service_provider_from(found)?;
                let name = sp.settings.idp_initiated_url_name.as_deref();
                Ok(sp.org_id == org_id && name == Some(url_name))
            })
            .await?;
        let found = in_live_org(&self.db, found).await?;
        found.as_ref().map(service_provider_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn list_service_providers(
        &self,
        org_id: Uuid,
    ) -> Result<Vec<SamlServiceProvider>, Error> {
        let of_org = doc! { "org_id": uuid(org_id) };
        let found = self.db.list(SAML_SERVICE_PROVIDERS, of_org).await?;
        let clients: Result<Vec<_>, _> = found.iter().map(service_provider_from).collect();
        let mut clients = clients?;
        clients.sort_by_key(|sp| std::cmp::Reverse((sp.created_at, sp.id)));
        Ok(clients)
    }

    #[tracing::instrument(skip(self, input))]
    async fn update_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        input: &UpdateSamlServiceProvider,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let fields = doc! {
            "entity_id": &input.entity_id,
            "acs_url": &input.acs_url,
            "slo_url": &input.slo_url,
            "sp_x509_cert_pem": &input.sp_x509_cert_pem,
            "sign_response": input.sign_response,
            "sign_assertion": input.sign_assertion,
            "name_id_format": &input.name_id_format,
            "enabled": input.enabled,
            "settings": json(&input.settings)?,
            "updated_at": micros(now()),
        };
        transaction!(&self.db, |tx| {
            let found = find_of_org(tx, SAML_SERVICE_PROVIDERS, org_id, client_id).await?;
            let Some(mut found) = found else {
                return Ok(None);
            };
            let old = service_provider_from(&found)?;
            found.extend(fields.clone());
            let new = service_provider_from(&found)?;
            rename(tx, org_id, client_id, Some(&old), Some(&new)).await?;
            // `rev`: also when nothing changes, it conflicts with a deletion.
            let set = doc! { "$set": fields.clone(), "$inc": { "rev": 1_i64 } };
            tx.update(SAML_SERVICE_PROVIDERS, uuid(client_id), set)
                .await?;
            Ok(Some(new))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn delete_service_provider(&self, org_id: Uuid, client_id: Uuid) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            delete_service_provider(tx, org_id, client_id).await
        })
    }
}

/// Delete the providers and clients of a deleted organization, for the job
/// `work`.
pub(crate) async fn delete_saml(db: &Db, org_id: Uuid, work: &Pending) -> Result<(), Error> {
    const DELETED: i64 = 50;
    for collection in [SAML_IDENTITY_PROVIDERS, SAML_SERVICE_PROVIDERS] {
        loop {
            let found = db.collection::<Document>(collection);
            let found = found.find(doc! { "org_id": uuid(org_id) }).limit(DELETED);
            let found = found.projection(doc! { "_id": 1 }).await;
            let found: Vec<Document> = found
                .map_err(db_error)?
                .try_collect()
                .await
                .map_err(db_error)?;
            if found.is_empty() {
                break;
            }
            let ids: Result<Vec<_>, _> = found.iter().map(|found| found.uuid("_id")).collect();
            let ids = ids?;
            transaction!(db, |tx| {
                work.require(tx).await?;
                for id in &ids {
                    if collection == SAML_IDENTITY_PROVIDERS {
                        delete_provider(tx, org_id, *id).await?;
                    } else {
                        delete_service_provider(tx, org_id, *id).await?;
                    }
                }
                Ok(())
            })?;
        }
    }
    Ok(())
}

// Requests and assertions. They go with their `ttl`, and mean nothing without
// their provider.

fn request_from(document: &Document) -> Result<SamlAuthRequestRecord, Error> {
    Ok(SamlAuthRequestRecord {
        request_id: document.text("_id")?,
        org_id: document.uuid("org_id")?,
        provider_id: document.uuid("provider_id")?,
        relay_state: document.opt_text("relay_state")?,
        interaction_id: document.opt_uuid("interaction_id")?,
        authenticated_since: document.opt_at("authenticated_since")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        consumed_at: document.opt_at("consumed_at")?,
    })
}

/// Whether the provider is there, with its organization.
async fn has_provider(tx: &mut Tx, org_id: Uuid, provider_id: Uuid) -> Result<bool, TxError> {
    let provider = find_of_org(tx, SAML_IDENTITY_PROVIDERS, org_id, provider_id).await?;
    let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    Ok(provider.is_some() && org.is_some())
}

fn no_provider(provider_id: Uuid) -> Error {
    Error::not_found("SAML identity provider", provider_id.to_string())
}

#[async_trait]
impl SamlRequestStore for MongoSamlStore {
    #[tracing::instrument(skip_all, fields(provider_id = %record.provider_id))]
    async fn store_auth_request(&self, record: &SamlAuthRequestRecord) -> Result<(), Error> {
        let document = doc! {
            "_id": &record.request_id,
            "org_id": uuid(record.org_id),
            "provider_id": uuid(record.provider_id),
            "relay_state": &record.relay_state,
            "interaction_id": record.interaction_id.map(uuid),
            "authenticated_since": record.authenticated_since.map(micros),
            "created_at": micros(record.created_at),
            "expires_at": micros(record.expires_at),
            "consumed_at": null,
            "ttl": date(record.expires_at + KEPT),
        };
        let taken = || Error::bad_request("already exists: a SAML request with this id");
        transaction!(&self.db, |tx| {
            if !has_provider(tx, record.org_id, record.provider_id).await? {
                return Err(no_provider(record.provider_id).into());
            }
            tx.insert_new(SAML_REQUESTS, document.clone(), taken).await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn consume_auth_request(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        request_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SamlAuthRequestRecord>, Error> {
        transaction!(&self.db, |tx| {
            let found = tx.find(SAML_REQUESTS, doc! { "_id": request_id }).await?;
            let Some(found) = found else { return Ok(None) };
            let mut request = request_from(&found)?;
            let is_theirs = request.org_id == org_id && request.provider_id == provider_id;
            if !is_theirs || request.consumed_at.is_some() || request.expires_at <= now {
                return Ok(None);
            }
            if !has_provider(tx, org_id, provider_id).await? {
                return Ok(None);
            }
            let consumed = doc! { "$set": { "consumed_at": micros(now) } };
            tx.update(SAML_REQUESTS, request_id, consumed).await?;
            request.consumed_at = Some(crate::value::stored(now));
            Ok(Some(request))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn record_assertion_id(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        assertion_id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let id = format!("{provider_id}:{}", hashed(&[assertion_id]));
        let at = now();
        let document = doc! {
            "_id": &id,
            "expires_at": micros(expires_at),
            "ttl": date(expires_at + KEPT),
        };
        transaction!(&self.db, |tx| {
            if !has_provider(tx, org_id, provider_id).await? {
                return Err(no_provider(provider_id).into());
            }
            if let Some(seen) = tx.find(SAML_ASSERTIONS, doc! { "_id": &id }).await? {
                if seen.at("expires_at")? > at {
                    return Ok(false);
                }
            }
            tx.put(SAML_ASSERTIONS, &id, document.clone()).await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired_requests(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let requests = purge(&self.db, SAML_REQUESTS, now).await?;
        Ok(requests + purge(&self.db, SAML_ASSERTIONS, now).await?)
    }
}

/// The first value of an attribute.
fn first<'a>(attributes: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    attributes.get(name)?.get(0)?.as_str()
}

#[async_trait]
impl SamlNameIdStore for MongoSamlStore {
    #[tracing::instrument(skip(self, candidate))]
    async fn persistent_name_id(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        entity_id: &str,
        candidate: &str,
    ) -> Result<String, Error> {
        let id = member_id(org_id, user_id);
        let own = persistent_attribute(entity_id);
        let of_every_client = persistent_attribute("*");
        transaction!(&self.db, |tx| {
            require_account(tx, org_id, user_id).await?;
            if tx.find(MEMBERSHIPS, doc! { "_id": &id }).await?.is_none() {
                return Err(no_member(org_id, user_id).into());
            }
            let found = tx.find(USER_ATTRIBUTES, doc! { "_id": &id }).await?;
            let mut attributes: Map<String, Value> = match &found {
                Some(found) => found.json("attributes")?,
                None => Map::new(),
            };
            let known = first(&attributes, &own).or(first(&attributes, &of_every_client));
            if let Some(known) = known {
                return Ok(known.to_string());
            }
            // They go with the membership, which this conflicts with the end of.
            if !tx.touch(MEMBERSHIPS, id.as_str()).await? {
                return Err(no_member(org_id, user_id).into());
            }
            attributes.insert(own.clone(), json!([candidate]));
            let document = doc! {
                "_id": &id,
                "org_id": uuid(org_id),
                "user_id": uuid(user_id),
                "attributes": json(&attributes)?,
            };
            tx.put(USER_ATTRIBUTES, &id, document).await?;
            Ok(candidate.to_string())
        })
    }
}
