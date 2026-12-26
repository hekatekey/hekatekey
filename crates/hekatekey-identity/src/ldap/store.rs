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
use crate::group::Group;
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
    /// The directory has them no more, or disabled. An administrator's
    /// suspension is another reason, kept apart by the storage.
    pub suspended: bool,
    /// Since when the directory has them no more.
    pub gone_since: Option<DateTime<Utc>>,
    /// Groups and roles that came from the directory, so that only those
    /// are ever taken away.
    pub groups: Vec<Uuid>,
    pub roles: Vec<Uuid>,
    /// When the directory was last asked whether it has them.
    pub checked_at: DateTime<Utc>,
    /// When their names, groups and roles were last read from it.
    pub refreshed_at: DateTime<Utc>,
    /// Suspended, but their sessions may not have ended yet.
    pub sign_out_due: bool,
}

/// Which of a link's two times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    Checked,
    Refreshed,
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
    /// The known members' names, groups and roles.
    Refresh,
    /// Only whether known members still stand: nothing a mapper does, or
    /// fails to do, holds it up.
    Check,
}

/// Runs that exclude each other. A check never waits for the users to be
/// read, however long that takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Work {
    Check,
    Read,
}

impl SyncKind {
    pub fn work(self) -> Work {
        match self {
            SyncKind::Check => Work::Check,
            SyncKind::Full | SyncKind::Changed | SyncKind::Refresh => Work::Read,
        }
    }
}

/// How a run ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncOutcome {
    /// Nothing was to be done.
    Nothing,
    Done {
        kind: SyncKind,
        started: DateTime<Utc>,
        /// An administrator had confirmed that so many members are gone.
        confirmed: bool,
    },
    Failed {
        kind: SyncKind,
        /// Of a check: how many members it found gone and did not suspend,
        /// because they were too many ([`RemovalGuard`]).
        held: Option<u32>,
    },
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
    pub refresh: Option<DateTime<Utc>>,
    pub check: Option<DateTime<Utc>>,
    /// When a run of each kind failed, unless one succeeded since.
    pub full_failed: Option<DateTime<Utc>>,
    pub changed_failed: Option<DateTime<Utc>>,
    pub refresh_failed: Option<DateTime<Utc>>,
    pub check_failed: Option<DateTime<Utc>>,
    /// Members the last check found gone and left alone: see
    /// [`SyncOutcome::Failed`].
    pub held: Option<u32>,
    /// When an administrator last confirmed such a number.
    pub confirmed_at: Option<DateTime<Utc>>,
}

impl SyncState {
    fn is_due(
        &self,
        last: Option<DateTime<Utc>>,
        failed: Option<DateTime<Utc>>,
        period: Duration,
    ) -> bool {
        let rested = |failed| self.now - failed >= period.min(RETRY);
        self.now - last.unwrap_or(self.created_at) >= period && failed.is_none_or(rested)
    }

    /// Whether the known members are to be looked up now.
    pub fn check_is_due(&self) -> bool {
        self.is_due(self.check, self.check_failed, CHECK_PERIOD)
    }

    /// Whether users are to be read now, and which.
    pub fn read_due(&self, periods: &SyncPeriods) -> Option<SyncKind> {
        let due = |last, failed, period: Option<std::time::Duration>| {
            let period = period.and_then(|period| Duration::from_std(period).ok());
            period.is_some_and(|period| self.is_due(last, failed, period))
        };
        if due(self.full, self.full_failed, periods.full) {
            return Some(SyncKind::Full);
        }
        let refresh = self.refresh.max(self.full);
        if self.is_due(refresh, self.refresh_failed, CHECK_PERIOD) {
            return Some(SyncKind::Refresh);
        }
        // A full run reads what changed too.
        let changed = self.changed.max(self.full);
        due(changed, self.changed_failed, periods.changed).then_some(SyncKind::Changed)
    }

    /// Where a run for changes starts from, with some room for a directory
    /// whose clock is behind; `None` without an earlier run.
    pub fn since(&self) -> Option<DateTime<Utc>> {
        let last = self.changed.max(self.full)?;
        Some(last - Duration::minutes(5))
    }

    /// How long ago the members were last looked up with success, or the
    /// directory was added.
    pub fn check_age(&self) -> Duration {
        self.now - self.check.unwrap_or(self.created_at)
    }
}

/// How many members may disappear at once before nobody is suspended: more
/// likely than all of them leaving is that the directory's settings, or what
/// its bind account may read, changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemovalGuard {
    /// Fewer than this are always believed.
    pub minimum: u32,
    /// The share of the members looked at that may be missing.
    pub percent: u32,
}

impl RemovalGuard {
    pub fn holds(&self, missing: u64, looked_at: u64) -> bool {
        missing >= u64::from(self.minimum) && missing * 100 > looked_at * u64::from(self.percent)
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

    /// Replace components that are still at the revision given with each,
    /// all or none: `false` when one is not. Ids, kinds and parents stay.
    async fn update_components(
        &self,
        org_id: Uuid,
        changes: &[(Uuid, StoredComponent)],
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

    /// Up to `limit` members last `seen` before `before`, the longest ago
    /// first, from the one behind `after`.
    async fn unseen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        before: DateTime<Utc>,
        after: Option<&Link>,
        limit: u32,
    ) -> Result<Vec<Link>, Error>;

    /// How many members the directory has here.
    async fn count_links(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error>;

    /// Members the directory has no more since `since` or later.
    async fn count_gone(
        &self,
        org_id: Uuid,
        component_id: &str,
        since: DateTime<Utc>,
    ) -> Result<u64, Error>;

    /// Save a link's DN, groups, roles and times, which only go forward.
    /// Its suspension is only changed by the methods below. The link as it is
    /// then, if there is one.
    async fn update_link(&self, link: &Link) -> Result<Option<Link>, Error>;

    /// Only the time of these entries' links, if it goes forward.
    async fn mark_seen(
        &self,
        org_id: Uuid,
        component_id: &str,
        seen: Seen,
        external_ids: &[String],
        at: DateTime<Utc>,
    ) -> Result<(), Error>;

    /// Suspend a member because the directory has them disabled, or no more
    /// (`gone`), all or nothing. An administrator's suspension that is there
    /// already stays a reason of its own. Whether they were let in until now;
    /// then a sign-out is due. As of `read_at`, when the directory said so:
    /// `None` and nothing done if they were looked at later, or are no member.
    async fn suspend_linked(
        &self,
        link: &Link,
        gone: bool,
        read_at: DateTime<Utc>,
    ) -> Result<Option<bool>, Error>;

    /// The member's sessions ended.
    async fn signed_out(&self, link: &Link) -> Result<(), Error>;

    /// The directory has the member, enabled: lift its suspension. Whether
    /// they are let in from now on, which they are not while an
    /// administrator has them suspended. Nothing is done if they were looked
    /// at after `read_at`, when the directory said so.
    async fn restore_linked(&self, link: &Link, read_at: DateTime<Utc>) -> Result<bool, Error>;

    /// The first group `name` directly under `parent`, or a new one, which
    /// is then the mapper's; and whether it is new. Of concurrent calls, one
    /// creates it.
    async fn group_under(
        &self,
        org_id: Uuid,
        mapper_id: &str,
        parent: Option<Uuid>,
        name: &str,
    ) -> Result<(Group, bool), Error>;

    /// The groups [`Self::group_under`] created for a mapper.
    async fn groups_created(&self, org_id: Uuid, mapper_id: &str) -> Result<Vec<Uuid>, Error>;

    /// Forget where the directory's members come from; they stay.
    async fn unlink_all(&self, org_id: Uuid, component_id: &str) -> Result<u64, Error>;

    /// The directories of every organization that is not suspended.
    async fn directories(&self) -> Result<Vec<(Uuid, StoredComponent)>, Error>;

    async fn sync_state(
        &self,
        org_id: Uuid,
        component_id: &str,
    ) -> Result<Option<SyncState>, Error>;

    /// Take the directory's lease for `work` for `holder`, unless another
    /// holds it.
    async fn claim_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error>;

    /// Extend a lease; `false` when it is no longer the holder's.
    async fn renew_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        lease: Duration,
    ) -> Result<bool, Error>;

    /// Give the lease back with how the run ended.
    async fn release_sync(
        &self,
        org_id: Uuid,
        component_id: &str,
        work: Work,
        holder: Uuid,
        outcome: SyncOutcome,
    ) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ago(now: DateTime<Utc>, minutes: i64) -> Option<DateTime<Utc>> {
        Some(now - Duration::minutes(minutes))
    }

    fn minutes(full: Option<u64>, changed: Option<u64>) -> SyncPeriods {
        let period = |n: Option<u64>| n.map(|n| std::time::Duration::from_secs(n * 60));
        SyncPeriods {
            full: period(full),
            changed: period(changed),
        }
    }

    fn state(created: i64) -> SyncState {
        let now = Utc::now();
        SyncState {
            now,
            created_at: now - Duration::minutes(created),
            full: None,
            changed: None,
            refresh: Some(now),
            check: None,
            full_failed: None,
            changed_failed: None,
            refresh_failed: None,
            check_failed: None,
            held: None,
            confirmed_at: None,
        }
    }

    #[test]
    fn users_are_read_when_a_period_has_passed() {
        let new = state(5);
        assert_eq!(new.read_due(&minutes(None, None)), None);
        assert_eq!(new.since(), None);
        for (full, changed, due) in [
            (Some(5), None, Some(SyncKind::Full)),
            (Some(6), None, None),
            (None, Some(5), Some(SyncKind::Changed)),
            (Some(4), Some(1), Some(SyncKind::Full)),
        ] {
            assert_eq!(new.read_due(&minutes(full, changed)), due);
        }
        let read = SyncState {
            full: ago(new.now, 9),
            ..new
        };
        let due = read.read_due(&minutes(Some(60), Some(9)));
        assert_eq!(due, Some(SyncKind::Changed));
        assert_eq!(read.since(), ago(new.now, 14));
    }

    #[test]
    fn known_members_are_refreshed_between_full_runs() {
        let old = SyncState {
            refresh: None,
            ..state(500)
        };
        let due = |state: &SyncState| state.read_due(&minutes(Some(60), Some(1)));
        assert_eq!(due(&old), Some(SyncKind::Full));
        // A full run is one too.
        let full = SyncState {
            full: ago(old.now, 9),
            ..old
        };
        assert_eq!(due(&full), Some(SyncKind::Changed));
        let full = SyncState {
            full: ago(old.now, 10),
            ..old
        };
        assert_eq!(due(&full), Some(SyncKind::Refresh));
        let failed = SyncState {
            refresh_failed: ago(old.now, 1),
            ..full
        };
        assert_eq!(due(&failed), Some(SyncKind::Changed));
    }

    #[test]
    fn a_failure_of_one_kind_holds_up_no_other() {
        let old = state(500);
        assert!(old.check_is_due());
        assert!(!state(9).check_is_due());
        // What reads the users says nothing about who was looked up.
        let read = SyncState {
            full: Some(old.now),
            full_failed: Some(old.now),
            changed_failed: Some(old.now),
            ..old
        };
        assert!(read.check_is_due());

        let failed = SyncState {
            full_failed: ago(old.now, 4),
            check_failed: ago(old.now, 4),
            ..old
        };
        assert!(!failed.check_is_due());
        assert_eq!(failed.read_due(&minutes(Some(60), None)), None);
        let due = failed.read_due(&minutes(Some(60), Some(60)));
        assert_eq!(due, Some(SyncKind::Changed));
        // It rests no longer than its own period.
        let due = failed.read_due(&minutes(Some(1), None));
        assert_eq!(due, Some(SyncKind::Full));
        let rested = SyncState {
            check_failed: ago(old.now, 5),
            ..failed
        };
        assert!(rested.check_is_due());
    }

    #[test]
    fn many_members_do_not_disappear_at_once() {
        let guard = RemovalGuard {
            minimum: 10,
            percent: 25,
        };
        for (missing, looked_at, held) in [
            (9, 9, false),
            (10, 10, true),
            (10, 40, false),
            (11, 40, true),
            (0, 0, false),
        ] {
            assert_eq!(guard.holds(missing, looked_at), held, "{missing}");
        }
        let never = RemovalGuard {
            percent: 100,
            ..guard
        };
        assert!(!never.holds(50, 50));
    }

    #[test]
    fn a_few_may_leave_and_many_may_not() {
        let guard = RemovalGuard {
            minimum: 10,
            percent: 25,
        };
        for (missing, of, held) in [
            (0, 0, false),
            (9, 9, false),
            (10, 10, true),
            (10, 40, false),
            (11, 40, true),
            (250, 1000, false),
            (251, 1000, true),
        ] {
            assert_eq!(guard.holds(missing, of), held, "{missing} of {of}");
        }
        let never = RemovalGuard {
            minimum: 0,
            percent: 100,
        };
        assert!(!never.holds(1000, 1000));
    }
}
