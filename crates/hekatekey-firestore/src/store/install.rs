//! What `hekatekey init` writes, in one transaction, and the sealed root key.

use std::collections::HashMap;

use async_trait::async_trait;
use bson::{doc, Document};
use hekatekey_core::Error;
use hekatekey_identity::install::{InitOutcome, Installation, Installer, Provisioning};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::seal::SealedRootKey;
use hekatekey_identity::storage::{SealStore, SettingsScope, StoredClientPolicy};
use uuid::Uuid;

use super::org::{create_member, create_org, member_id};
use super::provision::create_account;
use super::{
    authorization, oauth_client, settings, INSTALLATION, MEMBERSHIPS, OAUTH_CLIENT_POLICIES,
    ORGANIZATIONS, PLATFORM_ADMINS, SEAL, USERS,
};
use crate::db::{micros, Db};
use crate::tx::{Tx, TxError};
use crate::value::{bytes, json, now, uuid, Fields};
use crate::{schema, transaction};

#[derive(Clone, Debug)]
pub struct FirestoreInstaller {
    db: Db,
}

impl FirestoreInstaller {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[derive(Clone, Debug)]
pub struct FirestoreSealStore {
    db: Db,
}

impl FirestoreSealStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl SealStore for FirestoreSealStore {
    #[tracing::instrument(skip(self))]
    async fn get(&self) -> Result<Option<SealedRootKey>, Error> {
        let found = self.db.read(SEAL, doc! { "_id": SEAL }).await?;
        found.as_ref().map(sealed_from).transpose()
    }
}

fn sealed_from(document: &Document) -> Result<SealedRootKey, Error> {
    Ok(SealedRootKey {
        provider: document.text("provider")?,
        params: document.json("params")?,
        salt: document.bytes("salt")?,
        nonce: document.bytes("nonce")?,
        wrapped_key: document.bytes("wrapped_key")?,
        verifier: document.bytes("verifier")?,
    })
}

fn sealed_document(sealed: &SealedRootKey) -> Result<Document, Error> {
    Ok(doc! {
        "_id": SEAL,
        "provider": &sealed.provider,
        "params": json(&sealed.params)?,
        "salt": bytes(&sealed.salt),
        "nonce": bytes(&sealed.nonce),
        "wrapped_key": bytes(&sealed.wrapped_key),
        "verifier": bytes(&sealed.verifier),
        "created_at": micros(now()),
    })
}

fn policy_document(
    org_id: Uuid,
    client_id: &str,
    policy: &StoredClientPolicy,
) -> Result<Document, Error> {
    Ok(doc! {
        "_id": client_id,
        "org_id": uuid(org_id),
        "standalone": false,
        "first_party": policy.first_party,
        "require_pkce": policy.require_pkce,
        "all_organizations": policy.all_organizations,
        "headless_login_uri": &policy.headless_login_uri,
        "headless_origins": &policy.headless_origins,
        "fapi_profile": &policy.fapi_profile,
        "web_origins": &policy.web_origins,
        "lifetimes": json(&policy.lifetimes)?,
        "updated_at": micros(now()),
        "updated_by": null,
    })
}

#[async_trait]
impl Installer for FirestoreInstaller {
    #[tracing::instrument(skip(self))]
    async fn migrate(&self) -> Result<(), Error> {
        schema::migrate(&self.db).await
    }

    #[tracing::instrument(skip(self))]
    async fn is_initialized(&self) -> Result<bool, Error> {
        let marker = self.db.read(INSTALLATION, doc! { "_id": INSTALLATION });
        Ok(marker.await?.is_some())
    }

    #[tracing::instrument(skip_all)]
    async fn initialize(&self, install: Installation<'_>) -> Result<InitOutcome, Error> {
        let operator_id = Uuid::now_v7();
        let org_id = install.organization_id.unwrap_or_else(Uuid::now_v7);
        let accounts = &install.provisioning.accounts;
        let account_ids: Vec<_> = accounts.iter().map(|_| Uuid::now_v7()).collect();
        transaction!(&self.db, |tx| {
            let marker = doc! { "_id": INSTALLATION };
            if tx.find(INSTALLATION, marker).await?.is_some() {
                return Ok(InitOutcome::AlreadyInitialized);
            }
            if tx.find(USERS, doc! {}).await?.is_some() {
                return Err(Error::bad_request(
                    "this database already has accounts but was never initialized; \
                     initialize an empty database",
                )
                .into());
            }
            // First: of two at once, one runs again here and finds it.
            let marker = doc! {
                "_id": INSTALLATION,
                "initialized_at": micros(now()),
                "schema_version": schema::VERSION,
            };
            tx.insert_missing(INSTALLATION, marker).await?;

            let body: Result<(), TxError> = async {
                create_account(tx, operator_id, &install.operator).await?;
                create_org(tx, org_id, install.organization_name).await?;
                create_member(tx, org_id, operator_id, Role::Owner, MemberStatus::Active).await?;
                let admin = doc! { "_id": uuid(operator_id), "granted_at": micros(now()) };
                tx.insert_missing(PLATFORM_ADMINS, admin).await?;

                let mut users = HashMap::from([(install.operator.email, operator_id)]);
                for (account, id) in accounts.iter().zip(&account_ids) {
                    create_account(tx, *id, account).await?;
                    users.insert(account.email, *id);
                }
                provision(tx, &install.provisioning, &users).await?;
                settings::put(tx, SettingsScope::Global, &install.settings, None).await?;
                tx.insert_missing(SEAL, sealed_document(&install.seal)?)
                    .await?;
                Ok(())
            }
            .await;
            if let Err(err) = body {
                // Under concurrent `initialize` calls without snapshot reads, a
                // competing installer may have committed after our initial check
                // and caused a unique-claim conflict on the operator's email or
                // organization slug. Re-check the installation marker before
                // surfacing a validation error.
                if matches!(err, TxError::Answer(_)) && self.is_initialized().await? {
                    return Err(TxError::Raced);
                }
                return Err(err);
            }
            Ok(InitOutcome::Initialized {
                operator_id,
                org_id,
            })
        })
    }
}

/// The rest of the seed. `users`: its accounts, by email.
async fn provision(
    tx: &mut Tx,
    seed: &Provisioning<'_>,
    users: &HashMap<&str, Uuid>,
) -> Result<(), TxError> {
    for (org_id, name) in &seed.organizations {
        let same = doc! { "_id": uuid(*org_id) };
        if tx.find(ORGANIZATIONS, same).await?.is_some() {
            let twice = format!("organization id {org_id} is used twice");
            return Err(Error::bad_request(twice).into());
        }
        create_org(tx, *org_id, name).await?;
    }
    for (org_id, email, role) in &seed.memberships {
        let Some(user_id) = users.get(email) else {
            let unknown = format!("{email} is neither the operator nor a seeded account");
            return Err(Error::bad_request(unknown).into());
        };
        let same = doc! { "_id": member_id(*org_id, *user_id) };
        if tx.find(MEMBERSHIPS, same).await?.is_some() {
            let twice = format!("{email} is already a member of this organization");
            return Err(Error::bad_request(twice).into());
        }
        create_member(tx, *org_id, *user_id, *role, MemberStatus::Active).await?;
    }
    for resource in &seed.resources {
        authorization::create_resource(tx, resource).await?;
    }
    for (client, policy) in &seed.clients {
        oauth_client::create_client(tx, client).await?;
        let policy = policy_document(client.org_id, &client.client_id, policy)?;
        tx.put(OAUTH_CLIENT_POLICIES, &client.client_id, policy)
            .await?;
    }
    Ok(())
}
