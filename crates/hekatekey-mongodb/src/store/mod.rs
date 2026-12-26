//! The storage traits of `hekatekey-identity`.

mod audit;
mod group;
mod lockout;
pub(crate) mod org;
mod rate_limit;

pub use audit::MongoAuditStore;
pub use group::MongoGroupStore;
pub use lockout::MongoLockoutStore;
pub use org::MongoOrganizationStore;
pub use rate_limit::MongoRateLimitStore;

pub(crate) const ORGANIZATIONS: &str = "organizations";
pub(crate) const USERS: &str = "users";
pub(crate) const MEMBERSHIPS: &str = "memberships";
pub(crate) const GROUPS: &str = "groups";
pub(crate) const GROUP_MEMBERS: &str = "group_members";
pub(crate) const LOCKOUTS: &str = "login_lockouts";
pub(crate) const RATE_LIMITS: &str = "rate_limits";
pub(crate) const AUDIT_EVENTS: &str = "audit_events";
