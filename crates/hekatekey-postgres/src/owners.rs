//! The last-owner rule ([`validate_owner_loss`]) in the transaction that
//! ends or lowers an ownership.
//!
//! It holds under the organization's lock ([`member_names::lock_org`]),
//! which every write of a role, and every write that ends a membership,
//! takes. Two writes do not follow the rule, and need no lock for it: a
//! platform operator disabling an account, and a directory suspending its
//! user. Running beside a change that does follow it, they leave what they
//! would have left coming after it.

use hekatekey_core::Error;
use hekatekey_identity::role::normalize_role;
use hekatekey_identity::rules::{validate_owner_loss, MemberStanding};
use sqlx::{Postgres, Row, Transaction};
use uuid::Uuid;

use crate::member_names;
use crate::store::status_from_str;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// The organization's owners, and `member` if they are one of its members.
async fn standings(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    member: Option<Uuid>,
) -> Result<Vec<(Uuid, MemberStanding)>, Error> {
    let rows = sqlx::query(
        "SELECT m.user_id, m.role, m.status, m.suspended_at IS NOT NULL AS suspended, \
                u.disabled_at IS NOT NULL AS disabled \
         FROM hekatekey_memberships m JOIN hekatekey_users u ON u.user_id = m.user_id \
         WHERE m.org_id = $1 AND (m.role = 'owner' OR m.user_id = $2)",
    )
    .bind(org_id)
    .bind(member)
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    rows.iter()
        .map(|row| {
            let role: String = row.try_get("role").map_err(db_err)?;
            let status: String = row.try_get("status").map_err(db_err)?;
            let standing = MemberStanding {
                role: normalize_role(&role),
                status: status_from_str(&status)?,
                suspended: row.try_get("suspended").map_err(db_err)?,
                disabled: row.try_get("disabled").map_err(db_err)?,
            };
            Ok((row.try_get("user_id").map_err(db_err)?, standing))
        })
        .collect()
}

/// `user_id` as the rules see them. The caller holds the organization's lock.
pub(crate) async fn standing(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Option<MemberStanding>, Error> {
    let members = standings(tx, org_id, Some(user_id)).await?;
    let found = members.into_iter().find(|(id, _)| *id == user_id);
    Ok(found.map(|(_, standing)| standing))
}

/// Refuse to let `user_id` become what `next` makes of them (`None`: no
/// longer a member) if the organization would be left without an owner.
/// Takes the organization's lock: call it before any other lock, or with
/// that one held. Someone who is no member passes.
pub(crate) async fn check_change(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    next: impl FnOnce(MemberStanding) -> Option<MemberStanding>,
) -> Result<(), Error> {
    member_names::lock_org(tx, org_id).await?;
    let mut others = standings(tx, org_id, Some(user_id)).await?;
    let Some(at) = others.iter().position(|(id, _)| *id == user_id) else {
        return Ok(());
    };
    let (_, now) = others.swap_remove(at);
    let others: Vec<MemberStanding> = others.into_iter().map(|(_, standing)| standing).collect();
    validate_owner_loss(now, next(now), &others).map_err(Into::into)
}

/// The organization's active owners: those who can act, and those who are
/// suspended or disabled.
pub(crate) async fn active_owners(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
) -> Result<(Vec<Uuid>, Vec<Uuid>), Error> {
    let owners = standings(tx, org_id, None).await?;
    let active = owners.iter().filter(|(_, owner)| owner.is_active_owner());
    let (usable, others): (Vec<_>, Vec<_>) = active.partition(|(_, owner)| owner.is_usable_owner());
    let ids = |owners: Vec<&(Uuid, MemberStanding)>| owners.iter().map(|(id, _)| *id).collect();
    Ok((ids(usable), ids(others)))
}
