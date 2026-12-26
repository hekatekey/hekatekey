use async_trait::async_trait;
use chrono::Duration;
use hekatekey_core::Error;
use hekatekey_identity::invitation::{Invitation, InvitationStore};
use hekatekey_identity::role::{normalize_role, Role};
use uuid::Uuid;

use super::{get_array, live, now, org_key, org_pk, query_org, user_key, user_pk};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{Expr, Tx};

store! {
    /// Invitations.
    DynamoInvitationStore
}

fn invitation_key(invitation_id: Uuid) -> Key {
    Key::meta(format!("INVITE#{invitation_id}"))
}
/// Among the inviter's items: deleting an account deletes its invitations.
fn inviter_key(invited_by: Uuid, invitation_id: Uuid) -> Key {
    Key::new(user_pk(invited_by), format!("INVITED#{invitation_id}"))
}
fn org_invitation_key(org_id: Uuid, invitation_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("INVITE#{invitation_id}"))
}
fn token_key(token_hash: &str) -> Key {
    Key::meta(format!("INVITETOKEN#{token_hash}"))
}

fn invitation_from(item: &Item) -> Result<Invitation, Error> {
    Ok(Invitation {
        invitation_id: item.uuid("invitation_id")?,
        org_id: item.uuid("org_id")?,
        email: item.str("email")?.to_string(),
        role: normalize_role(item.str("member_role")?),
        invited_by: item.uuid("invited_by")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        accepted_at: item.opt_time("accepted_at")?,
        revoked_at: item.opt_time("revoked_at")?,
    })
}

const OPEN: &str = "attribute_exists(pk) AND attribute_not_exists(accepted_at) \
                    AND attribute_not_exists(revoked_at)";

/// Mark an invitation accepted, on condition that it is still pending.
pub(crate) fn accept(invitation_id: Uuid) -> (Key, Expr, Expr) {
    (
        invitation_key(invitation_id),
        Expr::new("SET accepted_at = :now").value(":now", now()),
        Expr::new(format!("{OPEN} AND expires_at > :now")),
    )
}

/// Every key of these invitations.
pub(crate) async fn keys(table: &Table, invitations: &[Uuid]) -> Result<Vec<Key>, Error> {
    let own: Vec<Key> = invitations.iter().map(|id| invitation_key(*id)).collect();
    let mut keys = Vec::with_capacity(own.len() * 4);
    for item in table.get_many(&own).await?.into_iter().flatten() {
        let invitation = invitation_from(&item)?;
        let id = invitation.invitation_id;
        keys.push(token_key(item.str("token_hash")?));
        keys.push(org_invitation_key(invitation.org_id, id));
        keys.push(inviter_key(invitation.invited_by, id));
        keys.push(item.key()?);
    }
    Ok(keys)
}

#[async_trait]
impl InvitationStore for DynamoInvitationStore {
    async fn create_invitation(
        &self,
        org_id: Uuid,
        email: &str,
        role: Role,
        invited_by: Uuid,
        token_hash: &str,
        ttl: Duration,
    ) -> Result<Invitation, Error> {
        let invitation_id = Uuid::now_v7();
        let created_at = now();
        let item = Item::new(invitation_key(invitation_id), "invitation")
            .with("invitation_id", invitation_id)
            .with("org_id", org_id)
            .with("email", email)
            .with("member_role", role.as_str())
            .with("invited_by", invited_by)
            .with("token_hash", token_hash)
            .with("created_at", created_at)
            .with("expires_at", created_at + ttl);
        let invitation = invitation_from(&item)?;
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(org_id), Expr::live());
        tx.check(&self.table, user_key(invited_by), Expr::exists());
        tx.put(&self.table, item, Some(Expr::absent()));
        for key in [
            token_key(token_hash),
            org_invitation_key(org_id, invitation_id),
            inviter_key(invited_by, invitation_id),
        ] {
            let pointer = Item::new(key, "invitation_pointer").with("invitation_id", invitation_id);
            tx.put(&self.table, pointer, Some(Expr::absent()));
        }
        self.table.commit(tx).await.map_err(|e| {
            e.unexpected("the organization or inviter does not exist, or the token is taken")
        })?;
        Ok(invitation)
    }

    async fn get_invitation_by_token_hash(&self, token_hash: &str) -> Result<Invitation, Error> {
        let none = || Error::not_found("Invitation", "token".to_string());
        let pointer = self.table.get(token_key(token_hash)).await?;
        let key = invitation_key(pointer.ok_or_else(none)?.uuid("invitation_id")?);
        let invitation = invitation_from(&self.table.get(key).await?.ok_or_else(none)?)?;
        let keys = [org_key(invitation.org_id), user_key(invitation.invited_by)];
        let [org, inviter] = get_array(&self.table, keys).await?;
        live(org)?
            .and(inviter)
            .map(|_| invitation)
            .ok_or_else(none)
    }

    async fn list_open_invitations(&self, org_id: Uuid) -> Result<Vec<Invitation>, Error> {
        let pointers = query_org(&self.table, org_id, "INVITE#").await?;
        let keys = pointers
            .iter()
            .map(|p| Ok(invitation_key(p.uuid("invitation_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let mut open = Vec::new();
        for item in self.table.get_many(&keys).await?.into_iter().flatten() {
            let invitation = invitation_from(&item)?;
            if invitation.accepted_at.is_none() && invitation.revoked_at.is_none() {
                open.push(invitation);
            }
        }
        let inviters: Vec<Key> = open.iter().map(|i| user_key(i.invited_by)).collect();
        let mut inviters = self.table.get_many(&inviters).await?.into_iter();
        open.retain(|_| inviters.next().flatten().is_some());
        open.sort_by_key(|i| (i.created_at, i.invitation_id));
        Ok(open)
    }

    async fn revoke_invitation(&self, org_id: Uuid, invitation_id: Uuid) -> Result<(), Error> {
        let revoked = Expr::new("SET revoked_at = :now").value(":now", now());
        let open = Expr::new(format!("{OPEN} AND org_id = :org")).value(":org", org_id);
        self.table
            .update(invitation_key(invitation_id), revoked, Some(open))
            .await?
            .map(|_| ())
            .ok_or_else(|| Error::not_found("Invitation", invitation_id.to_string()))
    }

    async fn mark_invitation_accepted(&self, invitation_id: Uuid) -> Result<bool, Error> {
        let (key, accepted, pending) = accept(invitation_id);
        let updated = self.table.update(key, accepted, Some(pending)).await?;
        Ok(updated.is_some())
    }
}
