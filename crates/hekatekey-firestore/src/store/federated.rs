//! Accounts linked to a subject of a trusted issuer of assertions. A link is
//! named after its organization, issuer and subject, and ends with the
//! membership.

use async_trait::async_trait;
use bson::{doc, Document};
use hekatekey_core::Error;
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::storage::FederatedIdentityStore;
use uuid::Uuid;

use super::org::{find_user_by_email, member_id, membership_from, no_member};
use super::{find_live, read_live, FEDERATED_IDENTITIES, MEMBERSHIPS, ORGANIZATIONS, USERS};
use crate::db::{micros, Db};
use crate::transaction;
use crate::unique::hashed;
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreFederatedIdentityStore {
    db: Db,
}

impl FirestoreFederatedIdentityStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn name(org_id: Uuid, issuer: &str, subject: &str) -> String {
    format!("{org_id}:{}", hashed(&[issuer, subject]))
}

#[async_trait]
impl FederatedIdentityStore for FirestoreFederatedIdentityStore {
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
            if tx
                .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                .await?
                .is_none()
                || tx
                    .find(USERS, doc! { "_id": uuid(user_id) })
                    .await?
                    .is_none()
                || !tx.touch(MEMBERSHIPS, member_id(org_id, user_id)).await?
            {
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
        let Some(user) = find_user_by_email(&self.db, email).await? else {
            return Ok(None);
        };
        if user.opt_at("disabled_at")?.is_some() {
            return Ok(None);
        }
        let user_id = user.uuid("_id")?;
        let (member, org): (Option<Document>, Option<Document>) = tokio::try_join!(
            self.db
                .authorizing_read(MEMBERSHIPS, member_id(org_id, user_id)),
            self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
        )?;
        let (Some(member), Some(_)) = (member, org) else {
            return Ok(None);
        };
        let active = membership_from(&member)?.status == MemberStatus::Active
            && member.opt_at("suspended_at")?.is_none();
        Ok(active.then_some(user_id))
    }
}
