//! The last-owner rule ([`validate_owner_loss`]) in the transaction that ends
//! or lowers an ownership.
//!
//! It reads all owners and changes one. Of two such transactions only one
//! commits, because each goes through
//! [`authorization_changed`](super::org::authorization_changed); the other
//! runs again and sees who left. The state of an account is not part of it:
//! disabling one is not held by the rule, and enabling one only adds an owner.

use hekatekey_core::Error;
use hekatekey_identity::role::Role;
use hekatekey_identity::rules::{validate_owner_loss, MemberStanding};
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use super::org::{membership_from, no_member};
use super::{MEMBERSHIPS, USERS};
use crate::tx::{Tx, TxError};
use crate::value::{uuid, uuids, Fields};

/// The organization's owners, and `member` if they are one of its members.
async fn standings(
    tx: &mut Tx,
    org_id: Uuid,
    member: Uuid,
) -> Result<Vec<(Uuid, MemberStanding)>, TxError> {
    let wanted = doc! {
        "org_id": uuid(org_id),
        "$or": [{ "role": Role::Owner.as_str() }, { "user_id": uuid(member) }],
    };
    let members = tx.list(MEMBERSHIPS, wanted).await?;
    let ids: Result<Vec<_>, _> = members.iter().map(|m| m.uuid("user_id")).collect();
    let theirs = doc! { "_id": { "$in": uuids(ids?) } };
    let accounts = tx.list(USERS, theirs).await?;
    let read = |member: &Document| {
        let membership = membership_from(member)?;
        let mut disabled = false;
        for account in &accounts {
            if account.uuid("_id")? == membership.user_id {
                disabled = account.opt_at("disabled_at")?.is_some();
            }
        }
        let standing = MemberStanding {
            role: membership.role,
            status: membership.status,
            suspended: member.opt_at("suspended_at")?.is_some(),
            disabled,
        };
        Ok((membership.user_id, standing))
    };
    let standings: Result<Vec<_>, Error> = members.iter().map(read).collect();
    Ok(standings?)
}

/// `user_id` as the rules see them.
pub(crate) async fn standing(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<MemberStanding, TxError> {
    let members = standings(tx, org_id, user_id).await?;
    let found = members.into_iter().find(|(id, _)| *id == user_id);
    let (_, standing) = found.ok_or_else(|| no_member(org_id, user_id))?;
    Ok(standing)
}

/// The organization's active owners: those who can act, and those who are
/// suspended or disabled.
pub(crate) async fn active_owners_in_tx(
    tx: &mut Tx,
    org_id: Uuid,
) -> Result<(Vec<Uuid>, Vec<Uuid>), TxError> {
    let members = tx
        .list(
            MEMBERSHIPS,
            doc! { "org_id": uuid(org_id), "role": Role::Owner.as_str() },
        )
        .await?;
    let mut accounts = std::collections::HashMap::new();
    let user_ids: Vec<Uuid> = members
        .iter()
        .map(|m| m.uuid("user_id"))
        .collect::<Result<_, _>>()?;
    for batch in user_ids.chunks(30) {
        for acc in tx
            .list(
                USERS,
                doc! { "_id": { "$in": uuids(batch.iter().copied()) } },
            )
            .await?
        {
            accounts.insert(acc.uuid("_id")?, acc.opt_at("disabled_at")?.is_some());
        }
    }
    let mut usable = Vec::new();
    let mut others = Vec::new();
    for member in &members {
        let membership = membership_from(member)?;
        let Some(&disabled) = accounts.get(&membership.user_id) else {
            continue;
        };
        let standing = MemberStanding {
            role: membership.role,
            status: membership.status,
            suspended: member.opt_at("suspended_at")?.is_some(),
            disabled,
        };
        if standing.is_active_owner() {
            if standing.is_usable_owner() {
                usable.push(membership.user_id);
            } else {
                others.push(membership.user_id);
            }
        }
    }
    Ok((usable, others))
}

/// Refuse to let `user_id` become what `next` makes of them (`None`: no
/// longer a member) if the organization would be left without an owner. After
/// [`authorization_changed`](super::org::authorization_changed), which also
/// says whether there still is an organization.
pub(crate) async fn check_change(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    next: impl FnOnce(MemberStanding) -> Option<MemberStanding>,
) -> Result<(), TxError> {
    let mut others = standings(tx, org_id, user_id).await?;
    let at = others.iter().position(|(id, _)| *id == user_id);
    let (_, now) = others.swap_remove(at.ok_or_else(|| no_member(org_id, user_id))?);
    let others: Vec<MemberStanding> = others.into_iter().map(|(_, standing)| standing).collect();
    validate_owner_loss(now, next(now), &others).map_err(|refused| Error::from(refused).into())
}
