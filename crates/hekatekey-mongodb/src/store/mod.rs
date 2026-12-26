//! The storage traits of `hekatekey-identity`.

mod audit;
mod credential;
mod group;
mod invitation;
mod lockout;
mod mfa;
mod mfa_challenge;
pub(crate) mod org;
mod owners;
mod password_reset;
mod provision;
mod rate_limit;

use hekatekey_core::Error;
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use crate::db::Db;
use crate::tx::{Tx, TxError};
use crate::value::{uuid, Fields};

pub use audit::MongoAuditStore;
pub use credential::MongoCredentialStore;
pub use group::MongoGroupStore;
pub use invitation::MongoInvitationStore;
pub use lockout::MongoLockoutStore;
pub use mfa::MongoMfaStore;
pub use mfa_challenge::MongoMfaChallengeStore;
pub use org::MongoOrganizationStore;
pub use password_reset::MongoPasswordResetStore;
pub use provision::MongoProvisioner;
pub use rate_limit::MongoRateLimitStore;

/// Read what decides who may do what in an organization, with a block like that
/// of [`transaction!`](crate::transaction). All of it is from one moment, and
/// nothing of it had changed when the call began: every change writes
/// `authz_rev` ([`org::authorization_changed`]), which is read again after,
/// with `linearizable`. `None` when there is no such organization.
macro_rules! of_one_moment {
    ($db:expr, $org_id:expr, |$tx:ident| $body:block) => {
        async {
            let mut left = 5_u32;
            loop {
                let (before, value) = $crate::transaction!($db, |$tx| {
                    let before = $crate::store::revision_in($tx, $org_id).await?;
                    let value: ::std::result::Result<_, $crate::TxError> = async { $body }.await;
                    Ok((before, value?))
                })?;
                if $crate::store::revision($db, $org_id).await? == before {
                    break ::std::result::Result::<_, ::hekatekey_core::Error>::Ok(
                        before.map(|_| value),
                    );
                }
                left -= 1;
                if left == 0 {
                    break Err(::hekatekey_core::Error::Database(
                        "the organization changed at every attempt to read it".into(),
                    ));
                }
                $crate::tx::backoff(5 - left).await;
            }
        }
        .await
    };
}

fn authz_rev(org: Option<Document>) -> Result<Option<Uuid>, Error> {
    org.map(|org| org.uuid("authz_rev")).transpose()
}

pub(crate) async fn revision_in(tx: &mut Tx, org_id: Uuid) -> Result<Option<Uuid>, TxError> {
    let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    Ok(authz_rev(org)?)
}

pub(crate) async fn revision(db: &Db, org_id: Uuid) -> Result<Option<Uuid>, Error> {
    authz_rev(db.authorizing_read(ORGANIZATIONS, uuid(org_id)).await?)
}

pub(crate) use of_one_moment;

pub(crate) const ORGANIZATIONS: &str = "organizations";
pub(crate) const USERS: &str = "users";
pub(crate) const MEMBERSHIPS: &str = "memberships";
pub(crate) const GROUPS: &str = "groups";
pub(crate) const GROUP_MEMBERS: &str = "group_members";
pub(crate) const LOCKOUTS: &str = "login_lockouts";
pub(crate) const RATE_LIMITS: &str = "rate_limits";
pub(crate) const AUDIT_EVENTS: &str = "audit_events";
pub(crate) const CREDENTIALS: &str = "credentials";
pub(crate) const INVITATIONS: &str = "invitations";
pub(crate) const MFA: &str = "mfa";
pub(crate) const MFA_CHALLENGES: &str = "mfa_challenges";
pub(crate) const PASSWORD_RESETS: &str = "password_resets";
