//! Accounts linked to a subject of a trusted issuer of assertions. A link is
//! named after its organization, issuer and subject, and ends with the
//! membership.

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::storage::FederatedIdentityStore;
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use super::org::{member_id, no_member, MongoOrganizationStore};
use super::{find_live, read_live, FEDERATED_IDENTITIES, MEMBERSHIPS};
use crate::db::{micros, Db};
use crate::transaction;
use crate::unique::hashed;
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct MongoFederatedIdentityStore {
    db: Db,
}

impl MongoFederatedIdentityStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn name(org_id: Uuid, issuer: &str, subject: &str) -> String {
    format!("{org_id}:{}", hashed(&[issuer, subject]))
}

#[async_trait]
impl FederatedIdentityStore for MongoFederatedIdentityStore {
    #[tracing::instrument(skip(self, subject))]
    async fn find(&self, org_id: Uuid, issuer: &str, subject: &str) -> Result<Option<Uuid>, Error> {
        let name = name(org_id, issuer, subject);
        let found: Option<Document> = read_live(&self.db, FEDERATED_IDENTITIES, &name).await?;
        found.map(|link| link.uuid("user_id")).transpose()
    }

    #[tracing::instrument(skip(self, subject))]
    async fn link(
        &self,
        org_id: Uuid,
        issuer: &str,
        subject: &str,
        user_id: Uuid,
    ) -> Result<Uuid, Error> {
        let name = name(org_id, issuer, subject);
        let document = doc! {
            "_id": &name,
            "org_id": uuid(org_id),
            "user_id": uuid(user_id),
            "issuer": issuer,
            "subject": subject,
            "created_at": micros(now()),
        };
        transaction!(&self.db, |tx| {
            if let Some(found) = find_live(tx, FEDERATED_IDENTITIES, &name).await? {
                // Conflicts with its end.
                tx.touch(FEDERATED_IDENTITIES, name.as_str()).await?;
                return Ok(found.uuid("user_id")?);
            }
            // Conflicts with the end of the membership, which deletes it.
            if !tx.touch(MEMBERSHIPS, member_id(org_id, user_id)).await? {
                return Err(no_member(org_id, user_id).into());
            }
            // One left by a deleted account.
            tx.delete(FEDERATED_IDENTITIES, doc! { "_id": &name })
                .await?;
            tx.insert_missing(FEDERATED_IDENTITIES, document.clone())
                .await?;
            Ok(user_id)
        })
    }

    #[tracing::instrument(skip(self, email))]
    async fn member_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<Uuid>, Error> {
        let orgs = MongoOrganizationStore::new(self.db.clone());
        let user = match orgs.get_user_by_email(email).await {
            Ok(user) => user.user_id,
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => return Err(e),
        };
        match orgs.get_membership(org_id, user).await {
            Ok(member) => Ok((member.status == MemberStatus::Active).then_some(user)),
            Err(e) if e.is_not_found() => Ok(None),
            Err(e) => Err(e),
        }
    }
}
