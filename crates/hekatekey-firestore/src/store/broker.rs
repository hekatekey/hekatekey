//! OpenID Connect and OAuth 2.0 identity providers, sign-ins under way at them,
//! the accounts linked to a provider of either protocol, and the tokens kept.
//!
//! A provider has the `epoch` of its subjects. A link is named after that epoch
//! and its subject, and is one only while the provider has the epoch. So when a
//! provider becomes another, or goes, all of its links end in that write,
//! however many there are and whoever is adding one. A [`Job`] deletes them.
//!
//! A token is a field of its link, with the `token_epoch` of the provider that
//! issued it, which ends the tokens and not the links.

use async_trait::async_trait;
use bson::{doc, Bson, Document};
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::broker::{
    BrokerAuthState, BrokerStateStore, BrokerTokenStore, FederatedIdentityLink,
    FederatedIdentityStore, IdentityProvider, IdentityProviderStore, NewBrokerAuthState,
    NewIdentityProvider, ProviderPreset, ProviderVersion, RenamedLink, StoredBrokerToken,
    UpdateIdentityProvider, UpdatedIdentityProvider,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use uuid::Uuid;

use super::org::{member_id, no_member};
use super::signing_key::{sealed_document, sealed_from};
use super::{
    find_live, in_live_org, is_live_in, live, purge, require_org, BROKER_LINKS, BROKER_STATES,
    IDENTITY_PROVIDERS, KEPT, MEMBERSHIPS, ORGANIZATIONS, SAML_IDENTITY_PROVIDERS, SAML_LINKS,
    USERS,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::{hashed, Unique};
use crate::value::{date, json, now, stored, uuid, Fields};
use crate::work::{Job, Pending};

/// The aliases of an organization's identity providers, whatever their
/// protocol, in lowercase.
pub(super) fn alias_value<'a>(org_and_alias: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "provider_alias",
        value: org_and_alias,
    }
}

pub(super) fn alias_taken(alias: &str) -> Error {
    Error::bad_request(format!(
        "already exists: an identity provider with the alias {alias}"
    ))
}

/// Later than the change before, whatever the clocks.
pub(super) fn after(changed: DateTime<Utc>) -> DateTime<Utc> {
    now().max(changed + Duration::microseconds(1))
}

fn default_value<'a>(org: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "default_provider",
        value: org,
    }
}

// Providers.

#[derive(Clone, Debug)]
pub struct FirestoreIdentityProviderStore {
    db: Db,
}

impl FirestoreIdentityProviderStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    async fn listed(&self, filter: Document) -> Result<Vec<IdentityProvider>, Error> {
        let found = self.db.list(IDENTITY_PROVIDERS, filter).await?;
        let providers: Result<Vec<_>, _> = found.iter().map(provider_from).collect();
        let mut providers = providers?;
        providers.sort_by(|a, b| a.alias.cmp(&b.alias));
        Ok(providers)
    }
}

fn provider_from(document: &Document) -> Result<IdentityProvider, Error> {
    let preset = document.text("provider_preset")?;
    let secret = document.opt("client_secret", |sealed| sealed.as_document().cloned())?;
    Ok(IdentityProvider {
        id: document.uuid("_id")?,
        org_id: document.uuid("org_id")?,
        alias: document.text("alias")?,
        display_name: document.text("display_name")?,
        provider_preset: ProviderPreset::parse(&preset).ok_or_else(|| {
            Error::Internal(format!(
                "unknown identity provider preset in storage: {preset:?}"
            ))
        })?,
        issuer_url: document.text("issuer_url")?,
        authorization_endpoint: document.text("authorization_endpoint")?,
        token_endpoint: document.text("token_endpoint")?,
        jwks_uri: document.opt_text("jwks_uri")?,
        userinfo_endpoint: document.opt_text("userinfo_endpoint")?,
        client_id: document.text("client_id")?,
        encrypted_client_secret: secret.as_ref().map(sealed_from).transpose()?,
        scopes: document.texts("scopes")?,
        enabled: document.flag("enabled")?,
        jit_provisioning: document.flag("jit_provisioning")?,
        link_by_verified_email: document.flag("link_by_verified_email")?,
        settings: document.json("settings")?,
        created_at: document.at("created_at")?,
        updated_at: document.at("updated_at")?,
    })
}

/// What an update replaces.
fn fields_of(update: &UpdateIdentityProvider) -> Result<Document, Error> {
    Ok(doc! {
        "display_name": &update.display_name,
        "provider_preset": update.provider_preset.as_str(),
        "issuer_url": &update.issuer_url,
        "authorization_endpoint": &update.authorization_endpoint,
        "token_endpoint": &update.token_endpoint,
        "jwks_uri": &update.jwks_uri,
        "userinfo_endpoint": &update.userinfo_endpoint,
        "client_id": &update.client_id,
        "client_secret": update.encrypted_client_secret.as_ref().map(sealed_document),
        "scopes": &update.scopes,
        "enabled": update.enabled,
        "jit_provisioning": update.jit_provisioning,
        "link_by_verified_email": update.link_by_verified_email,
        "settings": json(&update.settings)?,
    })
}

/// The provider an organization calls `alias`, inside a transaction.
async fn by_alias(tx: &mut Tx, org_id: Uuid, alias: &str) -> Result<Option<Document>, TxError> {
    let (org, alias) = (org_id.to_string(), alias.to_lowercase());
    let owner = alias_value(&[&org, &alias]).owner_in(tx).await?;
    let Some(Ok(id)) = owner.map(|owner| Uuid::parse_str(&owner)) else {
        return Ok(None);
    };
    tx.find(IDENTITY_PROVIDERS, doc! { "_id": uuid(id) }).await
}

async fn claim_default(tx: &mut Tx, org_id: Uuid, id: Uuid) -> Result<(), TxError> {
    let taken =
        || Error::bad_request("another identity provider is the default one of this organization");
    let org = org_id.to_string();
    default_value(&[&org])
        .claim(tx, &id.to_string(), taken)
        .await
}

async fn release_default(tx: &mut Tx, org_id: Uuid, id: Uuid) -> Result<(), TxError> {
    let org = org_id.to_string();
    default_value(&[&org]).release(tx, &id.to_string()).await
}

/// Insert an identity provider inside an existing transaction.
pub(super) async fn insert_provider_in_tx(
    tx: &mut Tx,
    provider: &NewIdentityProvider,
) -> Result<IdentityProvider, TxError> {
    let (id, org_id, alias) = (provider.id, provider.org_id, provider.alias.clone());
    let is_default = provider.settings.default_provider;
    let at = micros(now());
    let mut document = doc! {
        "_id": uuid(id),
        "org_id": uuid(org_id),
        "alias": &alias,
        "epoch": uuid(Uuid::new_v4()),
        "token_epoch": uuid(Uuid::new_v4()),
        "created_at": at,
        "updated_at": at,
    };
    document.extend(fields_of(&provider.clone().into())?);
    let created = provider_from(&document)?;
    let (org, lower) = (org_id.to_string(), alias.to_lowercase());
    require_org(tx, org_id).await?;
    alias_value(&[&org, &lower])
        .claim(tx, &id.to_string(), || alias_taken(&alias))
        .await?;
    if is_default {
        claim_default(tx, org_id, id).await?;
    }
    let taken = || Error::bad_request("already exists: an identity provider with this id");
    tx.insert_new(IDENTITY_PROVIDERS, document, taken).await?;
    Ok(created)
}

/// Delete an OIDC/OAuth identity provider inside `tx` if it belongs to
/// `org_id`, returning its former subject epoch.
pub(super) async fn delete_provider_by_id_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
    id: Uuid,
) -> Result<Option<Uuid>, TxError> {
    let Some(found) = tx
        .find(
            IDENTITY_PROVIDERS,
            doc! { "_id": uuid(id), "org_id": uuid(org_id) },
        )
        .await?
    else {
        return Ok(None);
    };
    let epoch = found.uuid("epoch")?;
    delete_provider(tx, &found).await?;
    Ok(Some(epoch))
}

/// Delete a provider as its document has it. Its links end with it.
async fn delete_provider(tx: &mut Tx, found: &Document) -> Result<(), TxError> {
    let provider = provider_from(found)?;
    let (org, alias) = (provider.org_id.to_string(), provider.alias.to_lowercase());
    alias_value(&[&org, &alias])
        .release(tx, &provider.id.to_string())
        .await?;
    if provider.settings.default_provider {
        release_default(tx, provider.org_id, provider.id).await?;
    }
    tx.delete(IDENTITY_PROVIDERS, doc! { "_id": uuid(provider.id) })
        .await?;
    Ok(())
}

/// Delete the providers of a deleted organization, for the job `work`.
pub(crate) async fn delete_providers(db: &Db, org_id: Uuid, work: &Pending) -> Result<(), Error> {
    const DELETED: i64 = 50;
    loop {
        let providers = db.collection::<Document>(IDENTITY_PROVIDERS);
        let found = providers
            .find(doc! { "org_id": uuid(org_id) })
            .limit(DELETED);
        let found = found.projection(doc! { "_id": 1 }).await;
        let found = found.map_err(db_error)?.try_collect::<Vec<_>>().await;
        let found = found.map_err(db_error)?;
        if found.is_empty() {
            return Ok(());
        }
        transaction!(db, |tx| {
            work.require(tx).await?;
            for provider in &found {
                let own = doc! { "_id": provider.get("_id") };
                if let Some(provider) = tx.find(IDENTITY_PROVIDERS, own).await? {
                    delete_provider(tx, &provider).await?;
                }
            }
            Ok(())
        })?;
    }
}

#[async_trait]
impl IdentityProviderStore for FirestoreIdentityProviderStore {
    #[tracing::instrument(skip_all, fields(org_id = %provider.org_id, alias = %provider.alias))]
    async fn create(&self, provider: NewIdentityProvider) -> Result<IdentityProvider, Error> {
        let (id, org_id, alias) = (provider.id, provider.org_id, provider.alias.clone());
        let is_default = provider.settings.default_provider;
        let at = micros(now());
        let mut document = doc! {
            "_id": uuid(id),
            "org_id": uuid(org_id),
            "alias": &alias,
            "epoch": uuid(Uuid::new_v4()),
            "token_epoch": uuid(Uuid::new_v4()),
            "created_at": at,
            "updated_at": at,
        };
        document.extend(fields_of(&provider.into())?);
        let created = provider_from(&document)?;
        let (org, lower) = (org_id.to_string(), alias.to_lowercase());
        transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            alias_value(&[&org, &lower])
                .claim(tx, &id.to_string(), || alias_taken(&alias))
                .await?;
            if is_default {
                claim_default(tx, org_id, id).await?;
            }
            let taken = || Error::bad_request("already exists: an identity provider with this id");
            tx.insert_new(IDENTITY_PROVIDERS, document.clone(), taken)
                .await
        })?;
        Ok(created)
    }

    #[tracing::instrument(skip(self))]
    async fn get_by_id(&self, id: Uuid) -> Result<Option<IdentityProvider>, Error> {
        let found = self.db.authorizing_read(IDENTITY_PROVIDERS, uuid(id));
        let found = in_live_org(&self.db, found.await?).await?;
        found.as_ref().map(provider_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn get_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<IdentityProvider>, Error> {
        let (org, alias) = (org_id.to_string(), alias.to_lowercase());
        let found = alias_value(&[&org, &alias])
            .find(&self.db, IDENTITY_PROVIDERS, |provider| {
                let same = provider.text("alias")?.to_lowercase() == alias;
                Ok(same && provider.uuid("org_id")? == org_id)
            })
            .await?;
        let found = in_live_org(&self.db, found).await?;
        found.as_ref().map(provider_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn list(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error> {
        self.listed(doc! { "org_id": uuid(org_id) }).await
    }

    #[tracing::instrument(skip(self))]
    async fn list_enabled(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error> {
        self.listed(doc! { "org_id": uuid(org_id), "enabled": true })
            .await
    }

    #[tracing::instrument(skip(self, update))]
    async fn update(
        &self,
        org_id: Uuid,
        alias: &str,
        update: UpdateIdentityProvider,
    ) -> Result<UpdatedIdentityProvider, Error> {
        let fields = fields_of(&update)?;
        let (epoch, token_epoch) = (Uuid::new_v4(), Uuid::new_v4());
        let (updated, ended) = transaction!(&self.db, |tx| {
            require_org(tx, org_id).await?;
            let Some(mut found) = by_alias(tx, org_id, alias).await? else {
                return Err(Error::not_found("identity_provider", alias).into());
            };
            let before = provider_from(&found)?;
            let mut fields = fields.clone();
            fields.insert("updated_at", micros(after(before.updated_at)));
            let (mut links_dropped, mut ended) = (0, Vec::new());
            if !before.keeps_subjects(&update) {
                let old = found.uuid("epoch")?;
                links_dropped = tx.count(BROKER_LINKS, doc! { "epoch": uuid(old) }).await?;
                ended.push(Job::Links(old).leave(tx).await?);
                fields.insert("epoch", uuid(epoch));
            }
            if !before.keeps_tokens(&update) {
                let old = found.uuid("token_epoch")?;
                ended.push(Job::Tokens(old).leave(tx).await?);
                fields.insert("token_epoch", uuid(token_epoch));
            }
            match (
                before.settings.default_provider,
                update.settings.default_provider,
            ) {
                (false, true) => claim_default(tx, org_id, before.id).await?,
                (true, false) => release_default(tx, org_id, before.id).await?,
                _ => {}
            }
            found.extend(fields.clone());
            let set = doc! { "$set": fields };
            tx.update(IDENTITY_PROVIDERS, uuid(before.id), set).await?;
            let updated = UpdatedIdentityProvider {
                provider: provider_from(&found)?,
                links_dropped,
            };
            Ok((updated, ended))
        })?;
        for ended in ended {
            ended.start(&self.db).await;
        }
        Ok(updated)
    }

    #[tracing::instrument(skip(self))]
    async fn delete(&self, org_id: Uuid, alias: &str) -> Result<bool, Error> {
        let ended = transaction!(&self.db, |tx| {
            match by_alias(tx, org_id, alias).await? {
                Some(found) => {
                    delete_provider(tx, &found).await?;
                    Ok(Some(Job::Links(found.uuid("epoch")?).leave(tx).await?))
                }
                None => Ok(None),
            }
        })?;
        let Some(ended) = ended else { return Ok(false) };
        ended.start(&self.db).await;
        Ok(true)
    }
}

// Sign-ins under way.

#[derive(Clone, Debug)]
pub struct FirestoreBrokerStateStore {
    db: Db,
}

impl FirestoreBrokerStateStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn state_from(document: &Document) -> Result<BrokerAuthState, Error> {
    Ok(BrokerAuthState {
        state_hash: document.text("_id")?,
        org_id: document.uuid("org_id")?,
        provider_id: document.uuid("provider_id")?,
        provider_alias: document.text("provider_alias")?,
        nonce: document.text("nonce")?,
        code_verifier: document.text("code_verifier")?,
        redirect_uri: document.text("redirect_uri")?,
        interaction_id: document.opt_uuid("interaction_id")?,
        return_to: document.opt_text("return_to")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        consumed_at: document.opt_at("consumed_at")?,
    })
}

/// Whether the provider is there, with its organization.
async fn has_provider(tx: &mut Tx, org_id: Uuid, provider_id: Uuid) -> Result<bool, TxError> {
    let own = doc! { "_id": uuid(provider_id), "org_id": uuid(org_id) };
    let provider = tx.find(IDENTITY_PROVIDERS, own).await?;
    let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    Ok(provider.is_some() && org.is_some())
}

#[async_trait]
impl BrokerStateStore for FirestoreBrokerStateStore {
    #[tracing::instrument(skip_all, fields(provider_id = %state.provider_id))]
    async fn create(&self, state: NewBrokerAuthState) -> Result<BrokerAuthState, Error> {
        let document = doc! {
            "_id": &state.state_hash,
            "org_id": uuid(state.org_id),
            "provider_id": uuid(state.provider_id),
            "provider_alias": &state.provider_alias,
            "nonce": &state.nonce,
            "code_verifier": &state.code_verifier,
            "redirect_uri": &state.redirect_uri,
            "interaction_id": state.interaction_id.map(uuid),
            "return_to": &state.return_to,
            "created_at": micros(now()),
            "expires_at": micros(state.expires_at),
            "consumed_at": null,
            "ttl": date(state.expires_at + KEPT),
        };
        let created = state_from(&document)?;
        let taken = || Error::Database("the state is taken".into());
        transaction!(&self.db, |tx| {
            if !has_provider(tx, state.org_id, state.provider_id).await? {
                let id = state.provider_id.to_string();
                return Err(Error::not_found("identity_provider", id).into());
            }
            tx.insert_new(BROKER_STATES, document.clone(), taken).await
        })?;
        Ok(created)
    }

    #[tracing::instrument(skip_all)]
    async fn consume(
        &self,
        state_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<BrokerAuthState>, Error> {
        transaction!(&self.db, |tx| {
            let found = tx.find(BROKER_STATES, doc! { "_id": state_hash }).await?;
            let Some(found) = found else { return Ok(None) };
            let mut state = state_from(&found)?;
            if state.consumed_at.is_some()
                || state.expires_at <= now
                || !has_provider(tx, state.org_id, state.provider_id).await?
            {
                return Ok(None);
            }
            let consumed = doc! { "$set": { "consumed_at": micros(now) } };
            tx.update(BROKER_STATES, state_hash, consumed).await?;
            state.consumed_at = Some(stored(now));
            Ok(Some(state))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        purge(&self.db, BROKER_STATES, before).await
    }
}

// Links.

/// Links to the providers of one protocol.
#[derive(Clone, Debug)]
pub struct FirestoreBrokerIdentityStore {
    db: Db,
    links: &'static str,
    providers: &'static str,
}

pub(crate) fn link_name(epoch: Uuid, subject: &str) -> String {
    format!("{epoch}:{}", hashed(&[subject]))
}

fn link_from(document: &Document) -> Result<FederatedIdentityLink, Error> {
    Ok(FederatedIdentityLink {
        id: document.uuid("link_id")?,
        account_id: document.uuid("user_id")?,
        org_id: document.uuid("org_id")?,
        provider_id: document.uuid("provider_id")?,
        external_subject: document.text("external_subject")?,
        external_email: document.opt_text("external_email")?,
        linked_at: document.at("linked_at")?,
    })
}

/// The provider, unless it changed since it was read. Touches the provider so
/// that any concurrent update or deletion conflicts with this transaction,
/// even when it keeps `epoch`.
async fn as_read(
    tx: &mut Tx,
    providers: &str,
    version: ProviderVersion,
) -> Result<Option<Document>, TxError> {
    let found = tx.find(providers, doc! { "_id": uuid(version.id) }).await?;
    let Some(found) = found else { return Ok(None) };
    if found.at("updated_at")? != stored(version.updated_at) {
        return Ok(None);
    }
    let org_id = found.uuid("org_id")?;
    if tx
        .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
        .await?
        .is_none()
    {
        return Ok(None);
    }
    tx.touch(providers, uuid(version.id)).await?;
    Ok(Some(found))
}

impl FirestoreBrokerIdentityStore {
    /// Links to OpenID Connect and OAuth 2.0 providers.
    pub fn new(db: Db) -> Self {
        Self {
            db,
            links: BROKER_LINKS,
            providers: IDENTITY_PROVIDERS,
        }
    }

    /// Links to SAML providers.
    pub fn saml(db: Db) -> Self {
        Self {
            db,
            links: SAML_LINKS,
            providers: SAML_IDENTITY_PROVIDERS,
        }
    }
}

#[async_trait]
impl FederatedIdentityStore for FirestoreBrokerIdentityStore {
    #[tracing::instrument(skip(self, external_subject))]
    async fn find_by_subject(
        &self,
        provider_id: Uuid,
        external_subject: &str,
    ) -> Result<Option<FederatedIdentityLink>, Error> {
        let provider = self.db.authorizing_read(self.providers, uuid(provider_id));
        let provider: Option<Document> = provider.await?;
        let Some(provider) = provider else {
            return Ok(None);
        };
        let name = link_name(provider.uuid("epoch")?, external_subject);
        let found = self.db.authorizing_read(self.links, name).await?;
        let found = live(&self.db, found).await?;
        found.as_ref().map(link_from).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn list_for_account(
        &self,
        org_id: Uuid,
        account_id: Uuid,
    ) -> Result<Vec<FederatedIdentityLink>, Error> {
        let of_member = doc! { "org_id": uuid(org_id), "user_id": uuid(account_id) };
        let (found, providers) = transaction!(&self.db, |tx| {
            let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
            let user = tx.find(USERS, doc! { "_id": uuid(account_id) }).await?;
            if org.is_none() || user.is_none() {
                return Ok((Vec::new(), Vec::new()));
            }
            let found = tx.list(self.links, of_member.clone()).await?;
            if found.is_empty() {
                return Ok((found, Vec::new()));
            }
            let ids: Result<Vec<_>, _> = found.iter().map(|l| l.uuid("provider_id")).collect();
            let providers = tx.list_by_id(self.providers, &ids?).await?;
            Ok((found, providers))
        })?;
        let mut links = Vec::new();
        for link in &found {
            if providers.iter().any(|p| {
                p.get("_id") == link.get("provider_id")
                    && p.get("epoch").is_some()
                    && p.get("epoch") == link.get("epoch")
            }) {
                links.push(link_from(link)?);
            }
        }
        links.sort_by_key(|link| (link.linked_at, link.id));
        Ok(links)
    }

    #[tracing::instrument(skip(self, external_subject, external_email))]
    async fn link(
        &self,
        account_id: Uuid,
        org_id: Uuid,
        provider: ProviderVersion,
        external_subject: &str,
        external_email: Option<&str>,
    ) -> Result<Option<FederatedIdentityLink>, Error> {
        let (id, at) = (Uuid::now_v7(), micros(now()));
        transaction!(&self.db, |tx| {
            // `as_read` touches the provider so this conflicts with any
            // concurrent update or deletion of it.
            let Some(provider) = as_read(tx, self.providers, provider).await? else {
                return Ok(None);
            };
            if provider.uuid("org_id")? != org_id {
                return Ok(None);
            }
            let epoch = provider.uuid("epoch")?;
            let name = link_name(epoch, external_subject);
            if let Some(mut found) = find_live(tx, self.links, &name).await? {
                if let Some(email) = external_email {
                    found.insert("external_email", email);
                }
                // Conflicts with its end.
                let seen = doc! {
                    "$set": { "external_email": found.get("external_email") },
                    "$inc": { "rev": 1_i64 },
                };
                tx.update(self.links, name.as_str(), seen).await?;
                return Ok(Some(link_from(&found)?));
            }
            // Conflicts with the end of the membership, which deletes it.
            if tx
                .find(USERS, doc! { "_id": uuid(account_id) })
                .await?
                .is_none()
                || !tx.touch(MEMBERSHIPS, member_id(org_id, account_id)).await?
            {
                return Err(no_member(org_id, account_id).into());
            }
            let document = doc! {
                "_id": &name,
                "link_id": uuid(id),
                "user_id": uuid(account_id),
                "org_id": uuid(org_id),
                "provider_id": provider.get("_id"),
                "epoch": uuid(epoch),
                "external_subject": external_subject,
                "external_email": external_email,
                "linked_at": at,
            };
            let link = link_from(&document)?;
            // One left by a deleted account.
            tx.delete(self.links, doc! { "_id": &name }).await?;
            tx.insert_missing(self.links, document).await?;
            Ok(Some(link))
        })
    }

    #[tracing::instrument(skip_all, fields(provider_id = %provider.id))]
    async fn rename_subject(
        &self,
        provider: ProviderVersion,
        from: &str,
        to: &str,
    ) -> Result<Option<RenamedLink>, Error> {
        if from == to {
            return Ok(None);
        }
        transaction!(&self.db, |tx| {
            let Some(provider) = as_read(tx, self.providers, provider).await? else {
                return Ok(None);
            };
            let epoch = provider.uuid("epoch")?;
            let old = link_name(epoch, from);
            let Some(mut link) = find_live(tx, self.links, &old).await? else {
                return Ok(None);
            };
            let account_id = link.uuid("user_id")?;
            tx.delete(self.links, doc! { "_id": old }).await?;
            let name = link_name(epoch, to);
            let removed = find_live(tx, self.links, &name).await?.is_some();
            if !removed {
                tx.delete(self.links, doc! { "_id": &name }).await?;
                // The same link, with its id and its token.
                link.insert("_id", name);
                link.insert("external_subject", to);
                tx.insert_missing(self.links, link).await?;
            }
            Ok(Some(RenamedLink {
                account_id,
                removed,
            }))
        })
    }

    #[tracing::instrument(skip(self))]
    async fn unlink(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<bool, Error> {
        let theirs = doc! {
            "org_id": uuid(org_id),
            "user_id": uuid(account_id),
            "provider_id": uuid(provider_id),
        };
        transaction!(&self.db, |tx| {
            let provider = doc! { "_id": uuid(provider_id) };
            let provider = tx.find(self.providers, provider).await?;
            let links = tx.list(self.links, theirs.clone()).await?;
            tx.delete(self.links, theirs.clone()).await?;
            let epoch = provider.as_ref().and_then(|p| p.get("epoch"));
            Ok(epoch.is_some() && links.iter().any(|link| link.get("epoch") == epoch))
        })
    }
}

// Tokens.

#[derive(Clone, Debug)]
pub struct FirestoreBrokerTokenStore {
    db: Db,
}

fn token_of(link: &Document) -> Result<Option<Document>, Error> {
    link.opt("token", |token| token.as_document().cloned())
}

/// Whether the provider still has the link, and the token on it.
fn keeps(provider: &Document, link: &Document, token: &Document) -> bool {
    let same = |one: Option<&Bson>, other: Option<&Bson>| one.is_some() && one == other;
    same(provider.get("epoch"), link.get("epoch"))
        && same(provider.get("token_epoch"), token.get("epoch"))
}

fn new_token(epoch: Uuid, sealed: &SealedPrivateKey) -> Document {
    doc! {
        "epoch": uuid(epoch),
        "revision": uuid(Uuid::new_v4()),
        "refreshing_until": null,
        "refresh_failed_until": null,
        "sealed": sealed_document(sealed),
        "updated_at": micros(now()),
    }
}

impl FirestoreBrokerTokenStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// Change the token on a link with `change`, if it still is `revision` and
    /// `change` gives anything. Returns whether it did.
    async fn change(
        &self,
        link_id: Uuid,
        revision: Uuid,
        change: impl Fn(&Document) -> Result<Option<Document>, Error> + Send + Sync,
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let link = tx.find(BROKER_LINKS, doc! { "link_id": uuid(link_id) });
            let Some(link) = link.await? else {
                return Ok(false);
            };
            if !is_live_in(tx, &link).await? {
                return Ok(false);
            }
            let Some(token) = token_of(&link)? else {
                return Ok(false);
            };
            let provider = doc! { "_id": link.get("provider_id") };
            let provider = tx.find(IDENTITY_PROVIDERS, provider).await?;
            let kept = provider.is_some_and(|provider| keeps(&provider, &link, &token));
            if !kept || token.uuid("revision")? != revision {
                return Ok(false);
            }
            let Some(token) = change(&token)? else {
                return Ok(false);
            };
            let set = doc! { "$set": { "token": token } };
            tx.update(BROKER_LINKS, link.text("_id")?, set).await
        })
    }
}

#[async_trait]
impl BrokerTokenStore for FirestoreBrokerTokenStore {
    #[tracing::instrument(skip(self, sealed))]
    async fn put(
        &self,
        provider: ProviderVersion,
        link_id: Uuid,
        sealed: &SealedPrivateKey,
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let Some(found) = as_read(tx, IDENTITY_PROVIDERS, provider).await? else {
                return Ok(false);
            };
            if !provider_from(&found)?.settings.store_tokens {
                return Ok(false);
            }
            let link = doc! { "link_id": uuid(link_id), "epoch": found.get("epoch") };
            let Some(link) = tx.find(BROKER_LINKS, link).await? else {
                return Ok(false);
            };
            if !is_live_in(tx, &link).await? {
                return Ok(false);
            }
            let token = new_token(found.uuid("token_epoch")?, sealed);
            let set = doc! { "$set": { "token": token } };
            tx.update(BROKER_LINKS, link.text("_id")?, set).await
        })
    }

    #[tracing::instrument(skip(self))]
    async fn get(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<StoredBrokerToken>, Error> {
        let theirs = doc! {
            "org_id": uuid(org_id),
            "user_id": uuid(account_id),
            "provider_id": uuid(provider_id),
        };
        let provider = self
            .db
            .authorizing_read(IDENTITY_PROVIDERS, uuid(provider_id));
        let provider: Option<Document> = provider.await?;
        let Some(provider) = in_live_org(&self.db, provider).await? else {
            return Ok(None);
        };
        if provider.uuid("org_id")? != org_id {
            return Ok(None);
        }
        let mut newest: Option<(DateTime<Utc>, Document, Document)> = None;
        for found in self.db.list(BROKER_LINKS, theirs).await? {
            // Again, by name: this gives a token away.
            let name = found.text("_id")?;
            let link: Option<Document> = self.db.authorizing_read(BROKER_LINKS, name).await?;
            let Some(link) = live(&self.db, link).await? else {
                continue;
            };
            if link.uuid("org_id")? != org_id
                || link.uuid("user_id")? != account_id
                || link.uuid("provider_id")? != provider_id
            {
                continue;
            }
            let Some(token) = token_of(&link)? else {
                continue;
            };
            let at = token.at("updated_at")?;
            let newer = newest.as_ref().is_none_or(|(newest, ..)| at > *newest);
            if newer && keeps(&provider, &link, &token) {
                newest = Some((at, link, token));
            }
        }
        let Some((_, link, token)) = newest else {
            return Ok(None);
        };
        let sealed = token.opt("sealed", |sealed| sealed.as_document().cloned())?;
        let sealed = sealed.ok_or_else(|| Error::Database("a token is incomplete".into()))?;
        Ok(Some(StoredBrokerToken {
            link_id: link.uuid("link_id")?,
            revision: token.uuid("revision")?,
            refresh_failed_until: token.opt_at("refresh_failed_until")?,
            sealed: sealed_from(&sealed)?,
        }))
    }

    #[tracing::instrument(skip(self, sealed))]
    async fn replace(
        &self,
        link_id: Uuid,
        revision: Uuid,
        sealed: &SealedPrivateKey,
    ) -> Result<bool, Error> {
        self.change(link_id, revision, |token| {
            Ok(Some(new_token(token.uuid("epoch")?, sealed)))
        })
        .await
    }

    #[tracing::instrument(skip(self))]
    async fn claim_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        now: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool, Error> {
        self.change(link_id, revision, |token| {
            for busy in ["refreshing_until", "refresh_failed_until"] {
                if token.opt_at(busy)?.is_some_and(|busy| busy > now) {
                    return Ok(None);
                }
            }
            let mut token = token.clone();
            token.insert("refreshing_until", micros(until));
            Ok(Some(token))
        })
        .await
    }

    #[tracing::instrument(skip(self))]
    async fn fail_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        until: DateTime<Utc>,
    ) -> Result<(), Error> {
        self.change(link_id, revision, |token| {
            let mut token = token.clone();
            token.insert("refreshing_until", Bson::Null);
            token.insert("refresh_failed_until", micros(until));
            Ok(Some(token))
        })
        .await
        .map(|_| ())
    }
}
