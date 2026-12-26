//! Synchronizing directories: everyone, those changed since the last time,
//! or only whether the members already here still stand.
//!
//! Every process looks for directories that are due; a lease in the storage
//! lets one of them do each. The last kind runs for every directory, asked
//! for or not: an administrator who disables or deletes someone in the
//! directory ends their sessions here within minutes
//! ([`CHECK_PERIOD`]).

use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use futures_util::future::join_all;
use hekatekey_core::Error;
use hekatekey_identity::ldap::client::{DirectoryError, Entry};
use hekatekey_identity::ldap::config::Directory;
use hekatekey_identity::ldap::mapper::MapperKind;
use hekatekey_identity::ldap::store::{Link, StoredComponent, SyncKind, CHECK_PERIOD};
use uuid::Uuid;

use super::member::{self, Change, Counts, MemberError, Realm};
use crate::HekatekeyState;

/// How often a process looks for directories that are due.
const TICK: StdDuration = StdDuration::from_secs(30);
/// Renewed while a run goes on; a process that dies holds a directory this
/// long.
const LEASE_MINUTES: i64 = 5;
/// Entries applied between two renewals.
const PER_RENEWAL: usize = 100;
/// Members asked for in one search.
const BATCH: u32 = 50;
/// Directories synchronized at the same time by one process.
const AT_ONCE: usize = 4;

pub(crate) fn spawn(state: HekatekeyState) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(TICK).await;
            if let Err(error) = run_once(&state).await {
                tracing::error!(%error, "looking for directories to synchronize failed");
            }
        }
    })
}

/// Synchronize the directories that are due. Returns how many were.
pub(crate) async fn run_once(state: &HekatekeyState) -> Result<usize, Error> {
    let Some(store) = &state.storage.directories else {
        return Ok(0);
    };
    // Bind passwords cannot be opened.
    if state.is_sealed() {
        return Ok(0);
    }
    let mut due = Vec::new();
    for (org_id, stored) in store.directories().await? {
        if super::is_disabled(&stored.component) {
            continue;
        }
        let id = stored.component.id;
        match due_now(state, org_id, &id).await {
            Ok(Some(_)) => due.push((org_id, id)),
            Ok(None) => {}
            Err(error) => {
                tracing::error!(%org_id, component_id = id, %error, "a directory cannot be used");
            }
        }
    }
    let mut done = 0;
    for some in due.chunks(AT_ONCE) {
        let runs = some.iter().map(|(org_id, id)| async move {
            match run(state, *org_id, id, None).await {
                Ok(Outcome::Done(..)) => 1,
                Ok(Outcome::Busy) => 0,
                Err(error) => {
                    tracing::warn!(%org_id, component_id = id, %error, "synchronizing a directory failed");
                    0
                }
            }
        });
        done += join_all(runs).await.into_iter().sum::<usize>();
    }
    Ok(done)
}

/// The enabled directory with its mappers, as stored now.
async fn load(state: &HekatekeyState, org_id: Uuid, id: &str) -> Result<Option<Directory>, Error> {
    let components = member::store(state)?.components(org_id).await?;
    let is = |stored: &&StoredComponent| stored.component.id == id;
    let Some(stored) = components.iter().find(is) else {
        return Ok(None);
    };
    let directory = super::open(state, org_id, stored, &components)?.map_err(Error::Internal)?;
    Ok(Some(directory).filter(|directory| directory.enabled))
}

async fn due_now(
    state: &HekatekeyState,
    org_id: Uuid,
    id: &str,
) -> Result<Option<SyncKind>, Error> {
    let Some(directory) = load(state, org_id, id).await? else {
        return Ok(None);
    };
    let sync = member::store(state)?.sync_state(org_id, id).await?;
    Ok(sync.and_then(|sync| sync.due(&directory.sync)))
}

pub(crate) enum Outcome {
    Done(Counts),
    /// Disabled, no longer due, or another run is going on.
    Busy,
}

/// Synchronize one directory: as asked (`Some`), or what is due.
pub(crate) async fn run(
    state: &HekatekeyState,
    org_id: Uuid,
    id: &str,
    asked: Option<SyncKind>,
) -> Result<Outcome, MemberError> {
    let store = member::store(state)?;
    let lease = Lease {
        state,
        org_id,
        id,
        holder: Uuid::now_v7(),
    };
    if !lease.claim().await? {
        return Ok(Outcome::Busy);
    }
    // Read after the claim: another process may just have been here.
    let result: Result<Option<_>, MemberError> = async {
        let Some(directory) = load(state, org_id, id).await? else {
            return Ok(None);
        };
        let Some(sync) = store.sync_state(org_id, id).await? else {
            return Ok(None);
        };
        let Some(kind) = asked.or_else(|| sync.due(&directory.sync)) else {
            return Ok(None);
        };
        let since = match kind {
            SyncKind::Changed => sync.since(),
            _ => None,
        };
        // Without an earlier run, everything changed.
        let kind = match (kind, since) {
            (SyncKind::Changed, None) => SyncKind::Full,
            (kind, _) => kind,
        };
        let mut run = Run {
            lease: &lease,
            realm: Realm::load(state, org_id).await?,
            directory,
            counts: Counts::default(),
        };
        run.go(kind, since).await?;
        Ok(Some((kind, sync.now, run.counts)))
    }
    .await;
    let outcome = match &result {
        Ok(None) => None,
        Ok(Some((kind, started, _))) => Some(Ok((*kind, *started))),
        Err(_) => Some(Err(())),
    };
    store
        .release_sync(org_id, id, lease.holder, outcome)
        .await?;
    match result? {
        None => Ok(Outcome::Busy),
        Some((kind, _, counts)) => {
            tracing::info!(%org_id, component_id = id, ?kind, ?counts, "directory synchronized");
            Ok(Outcome::Done(counts))
        }
    }
}

struct Lease<'a> {
    state: &'a HekatekeyState,
    org_id: Uuid,
    id: &'a str,
    holder: Uuid,
}

impl Lease<'_> {
    async fn claim(&self) -> Result<bool, Error> {
        let lease = Duration::minutes(LEASE_MINUTES);
        member::store(self.state)?
            .claim_sync(self.org_id, self.id, self.holder, lease)
            .await
    }

    /// Go on only while it is ours: whoever has it now does the work.
    async fn renew(&self) -> Result<(), Error> {
        let lease = Duration::minutes(LEASE_MINUTES);
        let renewed = member::store(self.state)?
            .renew_sync(self.org_id, self.id, self.holder, lease)
            .await?;
        if renewed {
            Ok(())
        } else {
            Err(Error::Internal(
                "the synchronization was taken over".to_string(),
            ))
        }
    }
}

struct Run<'a> {
    lease: &'a Lease<'a>,
    directory: Directory,
    realm: Realm,
    counts: Counts,
}

impl Run<'_> {
    async fn go(
        &mut self,
        kind: SyncKind,
        since: Option<DateTime<Utc>>,
    ) -> Result<(), MemberError> {
        let state = self.lease.state;
        let started = Utc::now();
        if kind != SyncKind::Check {
            // Groups and roles first, so that nobody is put in one that is
            // about to be somewhere else.
            for mapper in &self.directory.mappers {
                if let MapperKind::Memberships(memberships) = &mapper.kind {
                    let (directory, realm) = (&self.directory, &mut self.realm);
                    member::sync_memberships(state, directory, realm, &mapper.id, memberships)
                        .await?;
                }
            }
            let search = self.directory.everyone(since);
            let mut pages = state.ldap.pages(&self.directory, &search).await?;
            while let Some(entries) = pages.next().await? {
                for some in entries.chunks(PER_RENEWAL) {
                    self.lease.renew().await?;
                    for entry in some {
                        self.apply(entry).await?;
                    }
                }
            }
        }
        // Whoever was not among them.
        let before = match kind {
            SyncKind::Full => started,
            _ => started - CHECK_PERIOD,
        };
        self.check(before).await
    }

    async fn apply(&mut self, entry: &Entry) -> Result<(), MemberError> {
        let state = self.lease.state;
        match member::apply(state, &self.directory, &mut self.realm, entry).await {
            Ok((Change::Imported, _)) => self.counts.added += 1,
            Ok((Change::Updated, _)) => self.counts.updated += 1,
            Ok((Change::None, _)) => {}
            Err(error) if error.is_of_the_entry() => {
                self.counts.failed += 1;
                tracing::warn!(
                    org_id = %self.directory.org_id, component_id = %self.directory.id, %error,
                    "a directory's entry was left out"
                );
            }
            Err(error) => return Err(error),
        }
        Ok(())
    }

    /// Ask for the members last seen before `before` by their identifier,
    /// and suspend those the directory does not have.
    async fn check(&mut self, before: DateTime<Utc>) -> Result<(), MemberError> {
        let state = self.lease.state;
        let store = member::store(state)?;
        let (org_id, id) = (self.directory.org_id, self.directory.id.clone());
        let mut readable = false;
        loop {
            let links = store.unchecked(org_id, &id, before, BATCH).await?;
            if links.is_empty() {
                return Ok(());
            }
            self.lease.renew().await?;
            // Nobody is there when the users DN itself is not, or may not
            // be read: that is a mistake in the settings, not a farewell.
            if !readable {
                let base = state
                    .ldap
                    .search(&self.directory, &self.directory.base())
                    .await?;
                if base.is_empty() {
                    return Err(DirectoryError::Result {
                        code: 32,
                        message: "the users DN cannot be read".into(),
                    }
                    .into());
                }
                readable = true;
            }
            let ids: Vec<&str> = links.iter().map(|link| link.external_id.as_str()).collect();
            let search = self.directory.identified(&ids);
            let entries = state.ldap.search(&self.directory, &search).await?;
            for link in links {
                let mut theirs = entries.iter().filter(|entry| {
                    self.directory.external_id(entry).as_ref() == Some(&link.external_id)
                });
                match (theirs.next(), theirs.next()) {
                    // What is no longer a user's entry is not theirs.
                    (Some(entry), None) if self.directory.user(entry).is_ok() => {
                        self.apply(entry).await?;
                        self.seen(&link).await?;
                    }
                    _ => self.gone(link).await?,
                }
            }
        }
    }

    /// An entry that could not be applied counts as checked all the same,
    /// or the same members would be asked for for ever.
    async fn seen(&self, link: &Link) -> Result<(), Error> {
        let store = member::store(self.lease.state)?;
        let ids = [link.external_id.clone()];
        let now = store.links(link.org_id, &link.component_id, &ids).await?;
        for mut link in now {
            link.checked_at = Utc::now();
            store.update_link(&link).await?;
        }
        Ok(())
    }

    async fn gone(&mut self, mut link: Link) -> Result<(), Error> {
        let state = self.lease.state;
        link.checked_at = Utc::now();
        // Not if an administrator let them in again meanwhile.
        if link.suspended && !member::stands(state, &link).await? {
            return member::store(state)?.update_link(&link).await;
        }
        self.counts.removed += 1;
        member::suspend(state, &mut link, "removed").await
    }
}
