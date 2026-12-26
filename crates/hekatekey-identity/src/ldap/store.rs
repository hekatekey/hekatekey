//! Storage of directories, the members imported from them, and which
//! instance synchronizes one.
//!
//! A backend may leave this port out
//! ([`crate::storage::Storage::directories`] is optional); its
//! organizations then have no directories.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use uuid::Uuid;

use super::component::Component;
use super::config::SyncPeriods;
use crate::scim::store::UserWrite;
use crate::signing_key::SealedPrivateKey;

/// How long a member stands before the directory is asked again whether it
/// still has them, enabled.
pub const CHECK_PERIOD: Duration = Duration::minutes(10);
/// The wait after a failed run, unless its period is shorter.
const RETRY: Duration = Duration::minutes(5);

#[derive(Debug, Clone, PartialEq)]
pub struct StoredComponent {
    pub component: Component,
    /// The sealed bind password; never part of the component.
    pub secret: Option<SealedPrivateKey>,
    /// New at every edit.
    pub revision: Uuid,
}

/// A member who comes from a directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub org_id: Uuid,
    pub component_id: String,
    /// The directory's stable identifier, what a member is matched by.
    pub external_id: String,
    pub user_id: Uuid,
    pub dn: String,
    /// Suspended because the directory has them no more, or disabled: only
    /// then is a suspension the directory's to lift.
    pub suspended: bool,
    /// Groups and roles that came from the directory, so that only those
    /// are ever taken away.
    pub groups: Vec<Uuid>,
    pub roles: Vec<Uuid>,
    /// When the directory last had them.
    pub checked_at: DateTime<Utc>,
}

#[derive(Debug, thiserror::Error)]
pub enum ImportError {
    /// Another member has the user name, or an account has it as email.
    #[error("the user name is another member's")]
    NameTaken,
    /// The entry is a member already.
    #[error("already imported")]
    AlreadyLinked,
    #[error(transparent)]
    Storage(#[from] Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncKind {
    Full,
    Changed,
    /// Only whether known members still stand.
    Check,
}

/// When a directory was last synchronized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncState {
    /// The storage's clock: instances do not have to agree on the time.
    pub now: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    /// When the last successful run of each kind started.
    pub full: Option<DateTime<Utc>>,
    pub changed: Option<DateTime<Utc>>,
    pub check: Option<DateTime<Utc>>,
    pub failed_at: Option<DateTime<Utc>>,
}

impl SyncState {
    /// What to run now, if anything. A full run does what the others do.
    pub fn due(&self, periods: &SyncPeriods) -> Option<SyncKind> {
        let of = |period: Option<std::time::Duration>| {
            period.and_then(|period| Duration::from_std(period).ok())
        };
        let due = |last: Option<DateTime<Utc>>, period: Option<Duration>| {
            period.is_some_and(|period| {
                let rested = |failed| self.now - failed >= period.min(RETRY);
                self.now - last.unwrap_or(self.created_at) >= period
                    && self.failed_at.is_none_or(rested)
            })
        };
        let changed = self.changed.max(self.full);
        if due(self.full, of(periods.full)) {
            Some(SyncKind::Full)
        } else if due(changed, of(periods.changed)) {
            Some(SyncKind::Changed)
        } else {
            due(self.check.max(self.full), Some(CHECK_PERIOD)).then_some(SyncKind::Check)
        }
    }

    /// Where a run for changes starts from, with some room for a directory
    /// whose clock is behind; `None` without an earlier run.
    pub fn since(&self) -> Option<DateTime<Utc>> {
        let last = self.changed.max(self.full)?;
        Some(last - Duration::minutes(5))
    }
}

/// Directories, their mappers and their members. Everything is one
/// organization's: ids are only unique inside it.
#[async_trait]
pub trait DirectoryStore: Send + Sync {
    /// The organization's components, by name.
    async fn components(&self, org_id: Uuid) -> Result<Vec<StoredComponent>, Error>;

    /// Store new components, all or none: `false` when an id is taken or a
    /// parent is not there.
    async fn create_components(
        &self,
        org_id: Uuid,
        components: &[StoredComponent],
    ) -> Result<bool, Error>;

    /// Replace a component that is still at revision `expected`; `false`
    /// when it is not. Its id, kind and parent stay.
    async fn update_component(
        &self,
        org_id: Uuid,
        expected: Uuid,
        component: &StoredComponent,
    ) -> Result<bool, Error>;

    /// Delete a component with its mappers and the links of its members,
    /// who stay. `false` when there is none.
    async fn delete_component(&self, org_id: Uuid, component_id: &str) -> Result<bool, Error>;

    /// Create an account for an entry, a member of the organization and
    /// linked to it, all or nothing. It is always a new account: one that
    /// has the email keeps it and the new one goes without.
    async fn import_user(&self, link: &Link, user: &UserWrite) -> Result<Uuid, ImportError>;

    /// The link of a member of `org_id`.
    async fn link_of(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<Link>, Error>;

    /// The organization whose directory an account comes from. There is at
    /// most one: an account is never linked to a second entry.
    async fn organization_of(&self, user_id: Uuid) -> Result<Option<Uuid>, Error>;

    /// The links of these entries.
    async fn links(
        &self,
        org_id: Uuid,
        component_id: &str,
        external_ids: &[String],
    ) -> Result<Vec<Link>, Error>;

    /// Up to `limit` members last checked before `before`, the longest ago
    /// first.
    async fn unchecked(
        &self,
        org_id: Uuid,
        component_id: &str,
        before: DateTime<Utc>,
        limit: u32,
    ) -> Result<Vec<Link>, Error>;

    /// How many members the directory has here.
    async fn count_links(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error>;

    /// Save what a link knows: DN, suspension, groups, roles, check.
    async fn update_link(&self, link: &Link) -> Result<(), Error>;

    /// Forget where the directory's members come from; they stay.
    async fn unlink_all(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error>;

    /// The directories of every organization that is not suspended.
    async fn directories(&self) -> Result<Vec<(Uuid, StoredComponent)>, Error>;

    async fn sync_state(
        &self,
        org_id: Uuid,
        component_id: &str,
    ) -> Result<Option<SyncState>, Error>;

    /// Take the directory's lease for `holder`, unless another holds it.
    async fn claim_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error>;

    /// Extend a lease; `false` when it is no longer the holder's.
    async fn renew_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error>;

    /// Give the lease back with what was done: a run of a kind and when it
    /// started, a failure, or (`None`) nothing.
    async fn release_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        holder: Uuid,
        outcome: Option<Result<(SyncKind, DateTime<Utc>), ()>>,
    ) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_directory_is_synchronized_when_a_period_has_passed() {
        let now = Utc::now();
        let ago = |minutes| now - Duration::minutes(minutes);
        let state = SyncState {
            now,
            created_at: ago(5),
            full: None,
            changed: None,
            check: None,
            failed_at: None,
        };
        let minutes = |full: Option<u64>, changed: Option<u64>| SyncPeriods {
            full: full.map(|n| std::time::Duration::from_secs(n * 60)),
            changed: changed.map(|n| std::time::Duration::from_secs(n * 60)),
        };
        let never = minutes(None, None);
        assert_eq!(state.due(&never), None);
        assert_eq!(state.due(&minutes(Some(5), None)), Some(SyncKind::Full));
        assert_eq!(state.due(&minutes(Some(6), None)), None);
        assert_eq!(state.due(&minutes(None, Some(5))), Some(SyncKind::Changed));
        assert_eq!(state.due(&minutes(Some(4), Some(1))), Some(SyncKind::Full));

        let checked_long_ago = SyncState {
            created_at: ago(500),
            check: Some(ago(10)),
            ..state
        };
        assert_eq!(checked_long_ago.due(&never), Some(SyncKind::Check));
        let read_in_full = SyncState {
            full: Some(ago(9)),
            ..checked_long_ago
        };
        assert_eq!(read_in_full.due(&never), None);
        assert_eq!(
            read_in_full.due(&minutes(None, Some(9))),
            Some(SyncKind::Changed)
        );
        assert_eq!(read_in_full.since(), Some(ago(14)));

        // After a failure it rests, but no longer than its own period.
        let failed = SyncState {
            failed_at: Some(ago(4)),
            ..checked_long_ago
        };
        assert_eq!(failed.due(&never), None);
        assert_eq!(failed.due(&minutes(Some(60), None)), None);
        assert_eq!(failed.due(&minutes(None, Some(1))), Some(SyncKind::Changed));
        assert_eq!(state.since(), None);
    }
}
