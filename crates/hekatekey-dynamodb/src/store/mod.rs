//! The `hekatekey-identity` storage traits.

use chrono::{DateTime, SubsecRound, Utc};
use hekatekey_core::Error;
use uuid::Uuid;

use crate::item::Item;
use crate::key::Key;
use crate::table::Table;

/// A store: a table, and the trait implementations next to it.
macro_rules! store {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Debug)]
        pub struct $name {
            table: $crate::Table,
        }
        impl $name {
            pub fn new(table: $crate::Table) -> Self {
                Self { table }
            }
        }
    };
}

mod admin;
mod audit;
mod credential;
pub(crate) mod group;
pub(crate) mod invitation;
mod lockout;
pub(crate) mod mfa;
mod mfa_challenge;
mod org;
mod password_reset;
mod provision;
mod rate_limit;
pub(crate) mod session;

pub use admin::DynamoAdminStore;
pub use audit::DynamoAuditStore;
pub use credential::DynamoCredentialStore;
pub use group::DynamoGroupStore;
pub use invitation::DynamoInvitationStore;
pub use lockout::DynamoLockoutStore;
pub use mfa::DynamoMfaStore;
pub use mfa_challenge::DynamoMfaChallengeStore;
pub use org::DynamoOrganizationStore;
pub use password_reset::DynamoPasswordResetStore;
pub use provision::DynamoProvisioner;
pub use rate_limit::DynamoRateLimitStore;
pub use session::DynamoSessionStore;

/// How many times a read-decide-write is tried when others keep changing
/// the item in between. Each round at least one of them succeeds.
pub(crate) const MAX_RACES: u32 = 100;

pub(crate) fn lost_race(what: &str) -> Error {
    Error::Database(format!("{what}: changed by others {MAX_RACES} times"))
}

/// Now, at the resolution that is stored: what a method returns must equal
/// what a later read returns.
pub(crate) fn now() -> DateTime<Utc> {
    Utc::now().trunc_subsecs(6)
}

/// A time as a sort key.
pub(crate) fn time_key(at: DateTime<Utc>) -> String {
    format!("{:020}", at.timestamp_micros().max(0))
}

pub(crate) fn org_pk(org_id: Uuid) -> String {
    format!("ORG#{org_id}")
}
pub(crate) fn user_pk(user_id: Uuid) -> String {
    format!("USER#{user_id}")
}
pub(crate) fn org_key(org_id: Uuid) -> Key {
    Key::meta(org_pk(org_id))
}
pub(crate) fn user_key(user_id: Uuid) -> Key {
    Key::meta(user_pk(user_id))
}
pub(crate) fn member_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("MEMBER#{user_id}"))
}
/// A membership's reverse, among the user's items.
pub(crate) fn user_org_key(user_id: Uuid, org_id: Uuid) -> Key {
    Key::new(user_pk(user_id), format!("ORG#{org_id}"))
}
/// What a user does in an organization: last sign-in, last seen, and the
/// epoch of their sessions there. Apart from the membership, because a
/// session needs none, and because removing and adding a member again must
/// not reset the epoch and so revive a revoked session.
pub(crate) fn activity_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("ACTIVITY#{user_id}"))
}

/// `item`, unless it is a tombstone.
pub(crate) fn live(item: Option<Item>) -> Result<Option<Item>, Error> {
    match item {
        Some(item) if item.opt_time("deleted_at")?.is_none() => Ok(Some(item)),
        _ => Ok(None),
    }
}

/// `N` items by key, in one round trip.
pub(crate) async fn get_array<const N: usize>(
    table: &Table,
    keys: [Key; N],
) -> Result<[Option<Item>; N], Error> {
    let found = table.get_many(&keys).await?;
    Ok(found.try_into().expect("one answer per key"))
}

/// An organization's items under `prefix`; none when it does not exist or
/// is being deleted.
pub(crate) async fn query_org(
    table: &Table,
    org_id: Uuid,
    prefix: &str,
) -> Result<Vec<Item>, Error> {
    let pk = org_pk(org_id);
    let (org, items) = tokio::try_join!(table.get(org_key(org_id)), table.query(&pk, prefix))?;
    Ok(match live(org)? {
        Some(_) => items,
        None => Vec::new(),
    })
}
