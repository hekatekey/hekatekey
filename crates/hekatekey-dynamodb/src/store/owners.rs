//! The last-owner rule ([`validate_owner_loss`]) in the transaction that
//! ends or lowers an ownership.
//!
//! The rule reads all owners and changes one, so such a change also counts
//! itself on the organization (`owners_rev`), on condition that nobody did
//! since the owners were read: of two owners who leave at once, one starts
//! again and sees that the other left. The state of an account is not part of
//! it: disabling one is not held by the rule, and enabling one only adds an
//! owner. So a disabled owner's change counts too: the account may be enabled,
//! and another owner leave on the strength of it, before it is written.

use hekatekey_core::Error;
use hekatekey_identity::rules::{validate_owner_loss, MemberStanding};
use uuid::Uuid;

use super::org::{membership_from, no_member};
use super::session::same_mark;
use super::{get_array, live, lost_race, member_key, org_key, org_pk, user_key, MAX_RACES};
use crate::item::Item;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};
use crate::TxError;

pub(crate) fn standing(member: &Item, user: Option<&Item>) -> Result<MemberStanding, Error> {
    let membership = membership_from(member)?;
    let disabled = user.map(|user| user.opt_time("disabled_at")).transpose()?;
    Ok(MemberStanding {
        role: membership.role,
        status: membership.status,
        suspended: member.opt_time("suspended_at")?.is_some(),
        disabled: disabled.flatten().is_some(),
    })
}

/// A member about to change, and what must still hold when they do.
pub(crate) struct Change {
    pub member: Item,
    /// The member is as they were read. The membership's own action takes it.
    pub unchanged: Expr,
}

/// Refuse to let `user_id` become what `next` makes of them (`None`: no
/// longer a member) if the organization would be left without an owner.
/// `promoted` becomes an owner in the same transaction. When any condition
/// of `tx` fails, the caller starts again with this.
pub(crate) async fn check_change(
    table: &Table,
    tx: &mut Tx,
    (org_id, user_id): (Uuid, Uuid),
    promoted: Option<MemberStanding>,
    next: impl Fn(MemberStanding) -> Option<MemberStanding>,
) -> Result<Change, Error> {
    // The organization before its members: the count is never newer than
    // the owners it stands for.
    let org = live(table.get(org_key(org_id)).await?)?.ok_or_else(|| no_member(org_id, user_id))?;
    let keys = [member_key(org_id, user_id), user_key(user_id)];
    let [member, user] = get_array(table, keys).await?;
    let member = member.ok_or_else(|| no_member(org_id, user_id))?;
    let now = standing(&member, user.as_ref())?;
    let next = next(now);
    if now.owns_less_as(next.as_ref()) {
        let mut owners = Vec::new();
        for other in table.query(&org_pk(org_id), "MEMBER#").await? {
            if other.uuid("user_id")? != user_id && standing(&other, None)?.is_active_owner() {
                owners.push(other);
            }
        }
        let accounts = owners
            .iter()
            .map(|owner| Ok(user_key(owner.uuid("user_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let accounts = table.get_many(&accounts).await?;
        let mut others: Vec<MemberStanding> = owners
            .iter()
            .zip(&accounts)
            .map(|(owner, account)| standing(owner, account.as_ref()))
            .collect::<Result<_, _>>()?;
        others.extend(promoted);
        validate_owner_loss(now, next, &others)?;
        let count = Expr::new("ADD owners_rev :one").value(":one", 1);
        let read = match org.opt_int("owners_rev")? {
            Some(rev) => Expr::live()
                .and("owners_rev = :owners_rev")
                .value(":owners_rev", rev),
            None => Expr::live().and("attribute_not_exists(owners_rev)"),
        };
        tx.update(table, org_key(org_id), count, Some(read));
    }
    Ok(Change {
        unchanged: unchanged(&member)?,
        member,
    })
}

/// The membership's role, status and suspension are still those of `member`,
/// and no event ended its sign-ins since.
pub(crate) fn unchanged(member: &Item) -> Result<Expr, Error> {
    let suspended = match member.opt_time("suspended_at")? {
        Some(_) => "attribute_exists(suspended_at)",
        None => "attribute_not_exists(suspended_at)",
    };
    Ok(same_mark(Some(member))?
        .and("member_role = :was_role AND member_status = :was_status")
        .value(":was_role", member.str("member_role")?)
        .value(":was_status", member.str("member_status")?)
        .and(suspended))
}

/// Update a membership by [`check_change`]'s rule. The membership as it was.
pub(crate) async fn change_member(
    table: &Table,
    (org_id, user_id): (Uuid, Uuid),
    update: impl Fn(&Item) -> Result<Expr, Error>,
    next: impl Fn(MemberStanding) -> MemberStanding,
) -> Result<Item, Error> {
    for attempt in 0..MAX_RACES {
        let mut tx = Tx::new();
        let next = |now| Some(next(now));
        let change = check_change(table, &mut tx, (org_id, user_id), None, next).await?;
        let key = member_key(org_id, user_id);
        tx.update(table, key, update(&change.member)?, Some(change.unchanged));
        match table.commit(tx).await {
            Ok(()) => return Ok(change.member),
            Err(TxError::Condition(_)) => backoff(attempt).await,
            Err(e) => return Err(e.unexpected("change a member")),
        }
    }
    Err(lost_race("membership"))
}
