//! Invitations. The hash of the token, which never changes, is the `_id`.

use async_trait::async_trait;
use bson::{doc, Document};
use chrono::Duration;
use hekatekey_core::Error;
use hekatekey_identity::invitation::{Invitation, InvitationStore};
use hekatekey_identity::role::{normalize_role, Role};
use uuid::Uuid;

use super::org::{no_org, no_user};
use super::{INVITATIONS, ORGANIZATIONS, USERS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{now, uuid, Fields};

#[derive(Clone, Debug)]
pub struct FirestoreInvitationStore {
    db: Db,
}

fn invitation_from(document: &Document) -> Result<Invitation, Error> {
    Ok(Invitation {
        invitation_id: document.uuid("invitation_id")?,
        org_id: document.uuid("org_id")?,
        email: document.text("email")?,
        role: normalize_role(&document.text("role")?),
        invited_by: document.uuid("invited_by")?,
        created_at: document.at("created_at")?,
        expires_at: document.at("expires_at")?,
        accepted_at: document.opt_at("accepted_at")?,
        revoked_at: document.opt_at("revoked_at")?,
    })
}

/// The invitation, if it is still pending, and the update that accepts it.
fn acceptance(invitation_id: Uuid) -> (Document, Document) {
    let at = micros(now());
    let pending = doc! {
        "invitation_id": uuid(invitation_id),
        "accepted_at": null,
        "revoked_at": null,
        "expires_at": { "$gt": at },
    };
    (pending, doc! { "$set": { "accepted_at": at } })
}

/// Accept the invitation in `tx`. Returns whether it was still pending. What
/// it belongs to may have been deleted before it.
pub(crate) async fn accept(tx: &mut Tx, invitation: &Invitation) -> Result<bool, TxError> {
    for (collection, id) in [
        (ORGANIZATIONS, invitation.org_id),
        (USERS, invitation.invited_by),
    ] {
        if tx
            .find(collection, doc! { "_id": uuid(id) })
            .await?
            .is_none()
        {
            return Ok(false);
        }
    }
    let (pending, accepted) = acceptance(invitation.invitation_id);
    Ok(tx.update_all(INVITATIONS, pending, accepted).await? == 1)
}

impl FirestoreInvitationStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// Returns whether there was an invitation with `filter`.
    async fn update(&self, filter: Document, update: Document) -> Result<bool, Error> {
        let invitations = self.db.collection::<Document>(INVITATIONS);
        let updated = invitations.update_one(filter, update).await;
        Ok(updated.map_err(db_error)?.matched_count == 1)
    }
}

#[async_trait]
impl InvitationStore for FirestoreInvitationStore {
    #[tracing::instrument(skip(self, email, token_hash, ttl), fields(%org_id, role = role.as_str()))]
    async fn create_invitation(
        &self,
        org_id: Uuid,
        email: &str,
        role: Role,
        invited_by: Uuid,
        token_hash: &str,
        ttl: Duration,
    ) -> Result<Invitation, Error> {
        let created_at = now();
        let document = doc! {
            "_id": token_hash,
            "invitation_id": uuid(Uuid::now_v7()),
            "org_id": uuid(org_id),
            "email": email,
            "role": role.as_str(),
            "invited_by": uuid(invited_by),
            "created_at": micros(created_at),
            "expires_at": micros(created_at + ttl),
            "accepted_at": null,
            "revoked_at": null,
        };
        let invitation = invitation_from(&document)?;
        transaction!(&self.db, |tx| {
            // One created while either is being deleted goes with the second
            // pass of that deletion.
            let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) });
            if org.await?.is_none() {
                return Err(no_org(org_id).into());
            }
            let inviter = tx.find(USERS, doc! { "_id": uuid(invited_by) });
            if inviter.await?.is_none() {
                return Err(no_user(invited_by).into());
            }
            let taken = || Error::Database("the invitation token is taken".into());
            tx.insert_new(INVITATIONS, document.clone(), taken).await
        })?;
        Ok(invitation)
    }

    #[tracing::instrument(skip_all)]
    async fn get_invitation_by_token_hash(&self, token_hash: &str) -> Result<Invitation, Error> {
        let none = || Error::not_found("Invitation", "token".to_string());
        let found: Option<Document> = self.db.authorizing_read(INVITATIONS, token_hash).await?;
        let invitation = invitation_from(&found.ok_or_else(none)?)?;
        // Invitations go after their organization and who sent them, so all
        // have to be there.
        let (org, inviter): (Option<Document>, Option<Document>) = tokio::try_join!(
            self.db
                .authorizing_read(ORGANIZATIONS, uuid(invitation.org_id)),
            self.db.authorizing_read(USERS, uuid(invitation.invited_by)),
        )?;
        org.and(inviter).map(|_| invitation).ok_or_else(none)
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_open_invitations(&self, org_id: Uuid) -> Result<Vec<Invitation>, Error> {
        let open = doc! { "org_id": uuid(org_id), "accepted_at": null, "revoked_at": null };
        let found = self.db.list(INVITATIONS, open).await?;
        let open: Result<Vec<_>, _> = found.iter().map(invitation_from).collect();
        let mut open = open?;
        open.sort_by_key(|invitation| (invitation.created_at, invitation.invitation_id));
        Ok(open)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %invitation_id))]
    async fn revoke_invitation(&self, org_id: Uuid, invitation_id: Uuid) -> Result<(), Error> {
        let open = doc! {
            "invitation_id": uuid(invitation_id),
            "org_id": uuid(org_id),
            "accepted_at": null,
            "revoked_at": null,
        };
        let revoked = doc! { "$set": { "revoked_at": micros(now()) } };
        if self.update(open, revoked).await? {
            Ok(())
        } else {
            Err(Error::not_found("Invitation", invitation_id.to_string()))
        }
    }

    #[tracing::instrument(skip(self), fields(%invitation_id))]
    async fn mark_invitation_accepted(&self, invitation_id: Uuid) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let (pending, accepted) = acceptance(invitation_id);
            let Some(found) = tx.find(INVITATIONS, pending).await? else {
                return Ok(false);
            };
            for (collection, field) in [(ORGANIZATIONS, "org_id"), (USERS, "invited_by")] {
                if tx
                    .find(collection, doc! { "_id": uuid(found.uuid(field)?) })
                    .await?
                    .is_none()
                {
                    return Ok(false);
                }
            }
            tx.update(INVITATIONS, found.text("_id")?, accepted).await
        })
    }
}
