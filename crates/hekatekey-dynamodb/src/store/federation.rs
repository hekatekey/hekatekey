use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::role::MemberStatus;
use hekatekey_identity::storage::{FederatedIdentityStore, SubjectSaltStore};
use uuid::Uuid;

use super::org::{membership_from, tie_to_member, user_by_email};
use super::{get_array, live, member_key, org_key, org_pk, put_once};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::tx::{Expr, Tx};

store! {
    /// Accounts linked to an external issuer.
    DynamoFederatedIdentityStore
}

/// `link`: the hash of the issuer and the subject.
pub(crate) fn link_key(org_id: Uuid, link: &str) -> Key {
    Key::new(org_pk(org_id), format!("FEDERATED#{link}"))
}

#[async_trait]
impl FederatedIdentityStore for DynamoFederatedIdentityStore {
    async fn find(&self, org_id: Uuid, issuer: &str, subject: &str) -> Result<Option<Uuid>, Error> {
        let link = hashed(&[issuer, subject]);
        let keys = [link_key(org_id, &link), org_key(org_id)];
        let [link, org] = get_array(&self.table, keys).await?;
        match (link, live(org)?) {
            (Some(link), Some(_)) => link.uuid("user_id").map(Some),
            _ => Ok(None),
        }
    }

    async fn link(
        &self,
        org_id: Uuid,
        issuer: &str,
        subject: &str,
        user_id: Uuid,
    ) -> Result<Uuid, Error> {
        let link = hashed(&[issuer, subject]);
        let item = Item::new(link_key(org_id, &link), "federated_identity")
            .with("issuer", issuer)
            .with("subject", subject)
            .with("user_id", user_id);
        let mut tx = Tx::new();
        let put = tx.put(&self.table, item, Some(Expr::absent()));
        tx.check(&self.table, org_key(org_id), Expr::live());
        let member = tie_to_member(&self.table, &mut tx, org_id, user_id);
        let reverse = Key::new(org_pk(org_id), format!("UF#{user_id}#{link}"));
        let reverse = Item::new(reverse, "user_link").with("link_hash", link);
        tx.put(&self.table, reverse, None);
        let gone = "the organization does not exist";
        match self.table.commit(tx).await {
            Ok(()) => Ok(user_id),
            Err(e) if e.failed_at(put) => self
                .find(org_id, issuer, subject)
                .await?
                .ok_or_else(|| Error::Database(gone.to_string())),
            Err(e) if e.failed_at(member) => {
                Err(Error::not_found("Membership", user_id.to_string()))
            }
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
