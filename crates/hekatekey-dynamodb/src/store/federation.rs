use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::storage::{FederatedIdentityStore, SubjectSaltStore};
use uuid::Uuid;

use super::org::{membership_from, user_by_email};
use super::{get_array, live, member_key, org_key, org_pk, put_once, user_key, user_pk};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::tx::{Expr, Tx};

store! {
    /// Accounts linked to an external issuer.
    DynamoFederatedIdentityStore
}

fn link_key(org_id: Uuid, issuer: &str, subject: &str) -> Key {
    link_hash_key(org_id, &hashed(&[issuer, subject]))
}
pub(crate) fn link_hash_key(org_id: Uuid, subject_hash: &str) -> Key {
    Key::new(org_pk(org_id), format!("FEDERATED#{subject_hash}"))
}
/// Among the user's items: deleting an account deletes its links.
pub(crate) fn linked_key(user_id: Uuid, org_id: Uuid, subject_hash: &str) -> Key {
    Key::new(
        user_pk(user_id),
        format!("FEDERATED#{org_id}#{subject_hash}"),
    )
}

#[async_trait]
impl FederatedIdentityStore for DynamoFederatedIdentityStore {
    async fn find(&self, org_id: Uuid, issuer: &str, subject: &str) -> Result<Option<Uuid>, Error> {
        let keys = [link_key(org_id, issuer, subject), org_key(org_id)];
        let [link, org] = get_array(&self.table, keys).await?;
        let (Some(link), Some(_)) = (link, live(org)?) else {
            return Ok(None);
        };
        let user_id = link.uuid("user_id")?;
        let user = self.table.get(user_key(user_id)).await?;
        Ok(user.map(|_| user_id))
    }

    async fn link(
        &self,
        org_id: Uuid,
        issuer: &str,
        subject: &str,
        user_id: Uuid,
    ) -> Result<Uuid, Error> {
        let item = Item::new(link_key(org_id, issuer, subject), "federated_identity")
            .with("issuer", issuer)
            .with("subject", subject)
            .with("user_id", user_id);
        let hash = hashed(&[issuer, subject]);
        let linked = Item::new(
            linked_key(user_id, org_id, &hash),
            "user_federated_identity",
        )
        .with("org_id", org_id)
        .with("subject_hash", hash);
        let mut tx = Tx::new();
        tx.put(&self.table, linked, None);
        let put = tx.put(&self.table, item, Some(Expr::absent()));
        tx.check(&self.table, org_key(org_id), Expr::live());
        tx.check(&self.table, user_key(user_id), Expr::exists());
        let gone = "the organization or user does not exist";
        match self.table.commit(tx).await {
            Ok(()) => Ok(user_id),
            Err(e) if e.failed_at(put) => self
                .find(org_id, issuer, subject)
                .await?
                .ok_or_else(|| Error::Database(gone.to_string())),
            Err(e) => Err(e.unexpected(gone)),
        }
    }

    async fn member_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<Uuid>, Error> {
        let Some(user) = user_by_email(&self.table, email).await? else {
            return Ok(None);
        };
        let user_id = user.uuid("user_id")?;
        let keys = [member_key(org_id, user_id), org_key(org_id)];
        let [member, org] = get_array(&self.table, keys).await?;
        let (Some(member), Some(_)) = (member, live(org)?) else {
            return Ok(None);
        };
        let usable = membership_from(&member)?.status == MemberStatus::Active
            && member.opt_time("suspended_at")?.is_none()
            && user.opt_time("disabled_at")?.is_none();
        Ok(usable.then_some(user_id))
    }
}

store! {
    /// The pairwise subject salt.
    DynamoSubjectSaltStore
}

#[async_trait]
impl SubjectSaltStore for DynamoSubjectSaltStore {
    async fn get_or_create(&self, fresh: &[u8]) -> Result<Vec<u8>, Error> {
        let key = Key::new("DEPLOYMENT", "SALT");
        if let Some(item) = self.table.get(key.clone()).await? {
            return Ok(item.bytes("salt")?.to_vec());
        }
        let item = Item::new(key.clone(), "subject_salt").with("salt", fresh);
        if put_once(&self.table, item, Expr::absent()).await? {
            return Ok(fresh.to_vec());
        }
        let item = self.table.get(key).await?;
        let item = item.ok_or_else(|| Error::Database("the subject salt is gone".to_string()))?;
        Ok(item.bytes("salt")?.to_vec())
    }
}
