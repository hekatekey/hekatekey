//! Synchronizing directories, in two kinds of runs that exclude only their
//! own ([`Work`]).
//!
//! A **check** asks whether the members already here still stand, for every
//! directory, asked for or not: an administrator who disables or deletes
//! someone in the directory ends their sessions here within minutes
//! ([`CHECK_PERIOD`]). It uses no mapper and imports nobody, so neither a
//! mapper that fails nor a long import holds it up. When too many members
//! are missing at once it suspends none of the missing ones and waits for an
//! administrator ([`RemovalGuard`]).
//!
//! The others **read**: every user, those changed since the last time, or
//! the known members' names, groups and roles.
//!
//! Every process looks for directories that are due, and a lease in the
//! storage lets one of them do each. Each run is a task of its own with a
//! time limit, and one organization has no more than a few: a directory that
//! is slow, or never ends, is only its own organization's problem.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration as StdDuration;

use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::audit::{AuditEventType, NewAuditEvent};
use hekatekey_identity::ldap::client::{DirectoryError, Entry};
use hekatekey_identity::ldap::config::Directory;
use hekatekey_identity::ldap::mapper::MapperKind;
use hekatekey_identity::ldap::store::{
    DirectoryStore, Link, Seen, StoredComponent, SyncKind, SyncOutcome, SyncState, Work,
    CHECK_PERIOD,
};
use serde_json::json;
use tokio::task::{Id, JoinError, JoinSet};
use tokio::time::Instant;
use uuid::Uuid;

use super::member::{self, Change, Counts, MemberError, Realm};
use crate::auth::login_hardening::record;
use crate::HekatekeyState;

/// How often a process looks for directories that are due.
const TICK: StdDuration = StdDuration::from_secs(30);
/// Renewed while a run goes on; a process that dies holds a directory this
/// long.
const LEASE_MINUTES: i64 = 5;
const RENEW_EVERY: StdDuration = StdDuration::from_secs(60);
/// Members asked for in one search.
const BATCH: u32 = 50;
/// Runs of a kind at the same time, in one process and for one organization.
const CHECKS_AT_ONCE: usize = 16;
const READS_AT_ONCE: usize = 8;
const PER_ORGANIZATION: usize = 2;
/// How long looking up, or refreshing, the known members may take; the rest
/// has its turn in the next run.
const MEMBERS_LIMIT: StdDuration = StdDuration::from_secs(5 * 60);
/// How long reading users may take.
const USERS_LIMIT: StdDuration = StdDuration::from_secs(60 * 60);
/// A run is given up, wherever it is, this long after its limit.
const GRACE: StdDuration = StdDuration::from_secs(5 * 60);
/// Mappers that get no answer, one after the other, before a run ends.
const UNANSWERED: u32 = 5;
/// Name conflicts recorded in the audit log by one run.
const REPORTED_CONFLICTS: u32 = 100;
/// Members gone within this time count as gone at once.
const AT_ONCE: Duration = Duration::hours(1);
/// Between two warnings that a directory's members are not being checked.
const WARN_EVERY: StdDuration = StdDuration::from_secs(60 * 60);

type Key = (Uuid, String, Work);

/// The runs of this process.
#[derive(Default)]
struct Worker {
    tasks: JoinSet<bool>,
    running: HashMap<Id, Key>,
    warned: HashMap<(Uuid, String), Instant>,
}

pub(crate) fn spawn(state: HekatekeyState) -> tokio::task::JoinHandle<()> {
    spawn_with_shutdown(state, std::future::pending())
}

pub(crate) fn spawn_with_shutdown<F>(
    state: HekatekeyState,
    shutdown: F,
) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        tokio::pin!(shutdown);
        let mut worker = Worker::default();
        let mut ticks = tokio::time::interval_at(Instant::now() + TICK, TICK);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!("directory sync worker shutting down");
                    break;
                }
                _ = ticks.tick() => {
                    if let Err(error) = worker.start_due(&state).await {
                        tracing::error!(%error, "looking for directories to synchronize failed");
                    }
                }
                Some(ended) = worker.tasks.join_next_with_id() => {
                    worker.ended(ended);
                }
            }
        }
        // Abort any in-flight runs rather than waiting for a long read (up to
        // USERS_LIMIT + GRACE). Each task holds a directory lease that is
        // renewed every RENEW_EVERY and expires after LEASE_MINUTES (5 min), so
        // another instance resumes the directory once the lease lapses.
        worker.tasks.abort_all();
        while let Some(ended) = worker.tasks.join_next_with_id().await {
            worker.ended(ended);
        }
    })
}

/// Do what is due now, as far as one process does it at once, and wait for
/// it. Returns how many runs succeeded.
pub(crate) async fn run_once(state: &HekatekeyState) -> Result<usize, Error> {
    let mut worker = Worker::default();
    worker.start_due(state).await?;
    let mut done = 0;
    while let Some(ended) = worker.tasks.join_next_with_id().await {
        done += usize::from(worker.ended(ended));
    }
    Ok(done)
}

struct Due {
    key: Key,
    /// When it was last tried; the longest ago comes first.
    last: Option<DateTime<Utc>>,
}

impl Worker {
    fn ended(&mut self, ended: Result<(Id, bool), JoinError>) -> bool {
        let (id, done) = ended.unwrap_or_else(|error| {
            if !error.is_cancelled() {
                tracing::error!(%error, "synchronizing a directory ended abnormally");
            }
            (error.id(), false)
        });
        self.running.remove(&id);
        done
    }

    async fn start_due(&mut self, state: &HekatekeyState) -> Result<(), Error> {
        for due in self.due(state).await? {
            let (org_id, id, work) = due.key.clone();
            let at_once = match work {
                Work::Check => CHECKS_AT_ONCE,
                Work::Read => READS_AT_ONCE,
            };
            let alike = || self.running.values().filter(|key| key.2 == work);
            if alike().count() >= at_once
                || alike().filter(|key| key.0 == org_id).count() >= PER_ORGANIZATION
                || self.running.values().any(|key| *key == due.key)
            {
                continue;
            }
            let state = state.clone();
            let task = self.tasks.spawn(async move {
                let outcome = run(&state, org_id, &id, Task::Due(work)).await;
                matches!(outcome, Ok(Outcome::Done(counts)) if counts.held.is_none())
            });
            self.running.insert(task.id(), due.key);
        }
        Ok(())
    }

    async fn due(&mut self, state: &HekatekeyState) -> Result<Vec<Due>, Error> {
        let Some(store) = &state.storage.directories else {
            return Ok(Vec::new());
        };
        // Bind passwords cannot be opened.
        if state.is_sealed() {
            return Ok(Vec::new());
        }
        let mut due = Vec::new();
        let mut checks = Vec::new();
        for (org_id, stored) in store.directories().await? {
            if super::is_disabled(&stored.component) {
                continue;
            }
            let id = stored.component.id;
            let Some(sync) = store.sync_state(org_id, &id).await? else {
                continue;
            };
            checks.push((
                sync.check.unwrap_or(sync.created_at),
                sync.check_age() >= CHECK_PERIOD * 3,
            ));
            self.warn_if_late(org_id, &id, &sync);
            let directory = match load(state, org_id, &id).await {
                Ok(Some(directory)) => directory,
                Ok(None) => continue,
                Err(error) => {
                    tracing::error!(%org_id, component_id = id, %error, "a directory cannot be used");
                    continue;
                }
            };
            if sync.check_is_due() {
                due.push(Due {
                    key: (org_id, id.clone(), Work::Check),
                    last: sync.check.max(sync.check_failed),
                });
            }
            if sync.read_due(&directory.sync).is_some() {
                let done = sync.full.max(sync.changed).max(sync.refresh);
                let failed = sync.full_failed.max(sync.changed_failed);
                due.push(Due {
                    key: (org_id, id, Work::Read),
                    last: done.max(failed).max(sync.refresh_failed),
                });
            }
        }
        state.metrics().set_directory_checks(&checks);
        due.sort_by_key(|due| due.last);
        Ok(due)
    }

    fn warn_if_late(&mut self, org_id: Uuid, id: &str, sync: &SyncState) {
        let key = (org_id, id.to_string());
        if sync.check_age() < CHECK_PERIOD * 3 {
            self.warned.remove(&key);
            return;
        }
        let now = Instant::now();
        let warned = self.warned.get(&key);
        if warned.is_none_or(|at| now - *at >= WARN_EVERY) {
            tracing::warn!(
                %org_id, component_id = id, last_check_minutes = sync.check_age().num_minutes(),
                held_removals = sync.held,
                "a directory's members were not checked for a while: who left still has access"
            );
            self.warned.insert(key, now);
        }
    }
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

#[derive(Debug)]
pub(crate) enum Outcome {
    Done(Counts),
    /// Disabled, no longer due, or another run is going on.
    Busy,
}

/// What to do with a directory.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Task {
    /// What is due.
    Due(Work),
    /// As an administrator asked.
    Asked(SyncKind),
    /// Look up those a run that read every user has not seen since.
    Unseen(DateTime<Utc>),
    /// Check, and suspend as many missing members as the last one held back.
    Confirm,
}

impl Task {
    fn work(self) -> Work {
        match self {
            Task::Due(work) => work,
            Task::Asked(kind) => kind.work(),
            Task::Unseen(_) | Task::Confirm => Work::Check,
        }
    }

    fn kind(self, sync: &SyncState, directory: &Directory) -> Option<SyncKind> {
        match self {
            Task::Due(Work::Check) => sync.check_is_due().then_some(SyncKind::Check),
            Task::Due(Work::Read) => sync.read_due(&directory.sync),
            Task::Asked(kind) => Some(kind),
            Task::Unseen(_) | Task::Confirm => Some(SyncKind::Check),
        }
    }
}

/// Synchronize one directory. Reading every user ends with a check of the
/// members that were not among them.
pub(crate) async fn run(
    state: &HekatekeyState,
    org_id: Uuid,
    id: &str,
    task: Task,
) -> Result<Outcome, MemberError> {
    let read_from = Utc::now();
    let (kind, mut counts) = match run_one(state, org_id, id, task).await? {
        Some(done) => done,
        None => return Ok(Outcome::Busy),
    };
    if kind == SyncKind::Full {
        // Busy: another check is about to notice them.
        if let Some((_, checked)) = run_one(state, org_id, id, Task::Unseen(read_from)).await? {
            counts.add(checked);
        }
    }
    Ok(Outcome::Done(counts))
}

async fn run_one(
    state: &HekatekeyState,
    org_id: Uuid,
    id: &str,
    task: Task,
) -> Result<Option<(SyncKind, Counts)>, MemberError> {
    let store = member::store(state)?;
    let mut lease = Lease::new(state, org_id, id, task.work());
    if !lease.claim().await? {
        return Ok(None);
    }
    // Read after the claim: another process may just have been here.
    let plan = async {
        let directory = load(state, org_id, id).await?;
        let sync = store.sync_state(org_id, id).await?;
        let known = directory.zip(sync);
        Ok::<_, Error>(known.and_then(|(directory, sync)| {
            let kind = task.kind(&sync, &directory)?;
            Some((directory, sync, kind))
        }))
    };
    let (directory, sync, kind) = match plan.await {
        Ok(Some(plan)) => plan,
        nothing => {
            lease.release(SyncOutcome::Nothing).await?;
            return nothing.map(|_| None).map_err(Into::into);
        }
    };
    let since = sync.since().filter(|_| kind == SyncKind::Changed);
    // Without an earlier run, everything changed.
    let kind = match kind {
        SyncKind::Changed if since.is_none() => SyncKind::Full,
        kind => kind,
    };
    let limit = match kind {
        SyncKind::Full | SyncKind::Changed => USERS_LIMIT,
        SyncKind::Refresh | SyncKind::Check => MEMBERS_LIMIT,
    };
    lease.until = Instant::now() + limit;
    let mut run = Run {
        lease: &lease,
        realm: Realm::new(org_id),
        directory,
        counts: Counts::default(),
        conflicts: 0,
        unanswered: 0,
    };
    let work = async {
        match kind {
            SyncKind::Check => run.check(task, &sync).await,
            SyncKind::Refresh => run.refresh().await,
            SyncKind::Full | SyncKind::Changed => run.read(since).await,
        }
    };
    let result = tokio::time::timeout(limit + GRACE, work)
        .await
        .unwrap_or(Err(MemberError::TimeLimit));
    let counts = run.counts;
    let outcome = match (&result, counts.held) {
        (Ok(()), None) => SyncOutcome::Done {
            kind,
            started: sync.now,
            confirmed: matches!(task, Task::Confirm),
        },
        // One that ended early says nothing new about them.
        (_, held) => SyncOutcome::Failed {
            kind,
            held: held.or(sync.held),
        },
    };
    lease.release(outcome).await?;
    if let (Some(held), None) = (counts.held, sync.held) {
        record(
            state,
            NewAuditEvent::new(AuditEventType::DirectoryRemovalsHeld)
                .org(org_id)
                .metadata(json!({ "componentId": id, "missing": held })),
        )
        .await;
    }
    let last_check_minutes = sync.check_age().num_minutes();
    match result {
        Ok(()) => {
            tracing::info!(%org_id, component_id = id, ?kind, ?counts, "directory synchronized");
            Ok(Some((kind, counts)))
        }
        Err(error) => {
            tracing::warn!(
                %org_id, component_id = id, ?kind, ?counts, last_check_minutes, %error,
                "synchronizing a directory failed"
            );
            Err(error)
        }
    }
}

/// Read one mapper's groups or roles, as no other run reads the directory.
pub(crate) async fn run_mapper(
    state: &HekatekeyState,
    org_id: Uuid,
    id: &str,
    mapper_id: &str,
) -> Result<Outcome, MemberError> {
    let lease = Lease::new(state, org_id, id, Work::Read);
    if !lease.claim().await? {
        return Ok(Outcome::Busy);
    }
    let result = async {
        let Some(directory) = load(state, org_id, id).await? else {
            return Ok(Outcome::Busy);
        };
        for mapper in &directory.mappers {
            if let MapperKind::Memberships(memberships) = &mapper.kind {
                if mapper.id == mapper_id {
                    let mut realm = Realm::new(org_id);
                    let read = member::sync_memberships(
                        &lease,
                        &directory,
                        &mut realm,
                        mapper,
                        memberships,
                    );
                    return read.await.map(Outcome::Done);
                }
            }
        }
        // Nothing of its own to read, as in Keycloak.
        Ok(Outcome::Done(Counts::default()))
    }
    .await;
    lease.release(SyncOutcome::Nothing).await?;
    result
}

/// The right to do one kind of work with a directory, for a time.
pub(super) struct Lease<'a> {
    pub(super) state: &'a HekatekeyState,
    org_id: Uuid,
    id: &'a str,
    work: Work,
    holder: Uuid,
    until: Instant,
    renewed: Mutex<Instant>,
}

impl<'a> Lease<'a> {
    fn new(state: &'a HekatekeyState, org_id: Uuid, id: &'a str, work: Work) -> Self {
        let now = Instant::now();
        Lease {
            state,
            org_id,
            id,
            work,
            holder: Uuid::now_v7(),
            until: now + USERS_LIMIT,
            renewed: Mutex::new(now),
        }
    }

    fn store(&self) -> Result<&dyn DirectoryStore, Error> {
        member::store(self.state)
    }

    async fn claim(&self) -> Result<bool, Error> {
        let lease = Duration::minutes(LEASE_MINUTES);
        self.store()?
            .claim_sync(self.org_id, self.id, self.work, self.holder, lease)
            .await
    }

    async fn release(&self, outcome: SyncOutcome) -> Result<(), Error> {
        self.store()?
            .release_sync(self.org_id, self.id, self.work, self.holder, outcome)
            .await
    }

    /// Whether to go on: there is time left, and the lease, renewed when it
    /// has to be, is still ours. Asked between any two pieces of work.
    pub(super) async fn go_on(&self) -> Result<(), MemberError> {
        let now = Instant::now();
        if now >= self.until {
            return Err(MemberError::TimeLimit);
        }
        let is_due = {
            let mut renewed = self.renewed.lock().expect("a lease's time");
            let is_due = now - *renewed >= RENEW_EVERY;
            if is_due {
                *renewed = now;
            }
            is_due
        };
        if is_due {
            let lease = Duration::minutes(LEASE_MINUTES);
            let renewed =
                self.store()?
                    .renew_sync(self.org_id, self.id, self.work, self.holder, lease);
            if !renewed.await? {
                let taken = "the synchronization was taken over".to_string();
                return Err(Error::Internal(taken).into());
            }
        }
        Ok(())
    }
}

struct Run<'a> {
    lease: &'a Lease<'a>,
    directory: Directory,
    realm: Realm,
    counts: Counts,
    conflicts: u32,
    /// Entries in a row whose mappers got no answer.
    unanswered: u32,
}

/// A member the directory did not return, and when it was asked.
type Missing = (Link, DateTime<Utc>);

impl Run<'_> {
    /// Import and update users: all, or those changed `since`.
    async fn read(&mut self, since: Option<DateTime<Utc>>) -> Result<(), MemberError> {
        let lease = self.lease;
        // Groups and roles first, so that nobody is put in one that is about
        // to be somewhere else.
        for mapper in &self.directory.mappers {
            let MapperKind::Memberships(memberships) = &mapper.kind else {
                continue;
            };
            let (directory, realm) = (&self.directory, &mut self.realm);
            let read = member::sync_memberships(lease, directory, realm, mapper, memberships).await;
            match read {
                Ok(_) => {}
                Err(error @ (MemberError::Storage(_) | MemberError::TimeLimit)) => {
                    return Err(error)
                }
                Err(error) => {
                    self.counts.failed += 1;
                    tracing::warn!(
                        org_id = %directory.org_id, component_id = %directory.id,
                        mapper = mapper.name, %error, "a mapper's groups were not read"
                    );
                }
            }
        }
        let search = self.directory.everyone(since);
        let mut read_at = Utc::now();
        let mut pages = lease.state.ldap.pages(&self.directory, &search).await?;
        while let Some(entries) = pages.next().await? {
            for entry in &entries {
                lease.go_on().await?;
                self.apply(entry, read_at).await?;
            }
            read_at = Utc::now();
        }
        Ok(())
    }

    /// Bring the known members up to date, those longest ago first. What is
    /// not done in time is the next run's.
    async fn refresh(&mut self) -> Result<(), MemberError> {
        let state = self.lease.state;
        let store = member::store(state)?;
        let (org_id, id) = (self.directory.org_id, self.directory.id.clone());
        let before = Utc::now() - CHECK_PERIOD / 2;
        loop {
            let links = store.unseen(org_id, &id, Seen::Refreshed, before, None, BATCH);
            let links = links.await?;
            if links.is_empty() {
                return Ok(());
            }
            let read_at = Utc::now();
            let entries = self.identified(&links).await?;
            for link in &links {
                match self.lease.go_on().await {
                    Err(MemberError::TimeLimit) => {
                        tracing::warn!(%org_id, component_id = id, "not every member was refreshed in time");
                        return Ok(());
                    }
                    other => other?,
                }
                // Gone, or several: the check's to deal with.
                if let Some([entry]) = entries.get(&link.external_id).map(Vec::as_slice) {
                    self.apply(entry, read_at).await?;
                }
                // Also one that could not be applied, or the same members
                // would be asked for for ever.
                let ids = [link.external_id.clone()];
                store
                    .mark_seen(org_id, &id, Seen::Refreshed, &ids, read_at)
                    .await?;
            }
        }
    }

    async fn apply(&mut self, entry: &Entry, read_at: DateTime<Utc>) -> Result<(), MemberError> {
        let lease = self.lease;
        let (directory, realm) = (&self.directory, &mut self.realm);
        let applied = member::apply(lease.state, directory, realm, entry, read_at, Some(lease));
        let error = match applied.await {
            Ok((change, _)) => {
                self.unanswered = 0;
                match change {
                    Change::Imported => self.counts.added += 1,
                    Change::Updated => self.counts.updated += 1,
                    Change::None => {}
                }
                return Ok(());
            }
            Err(error) if error.is_of_the_entry() => error,
            Err(error) => return Err(error),
        };
        self.counts.failed += 1;
        tracing::warn!(
            org_id = %directory.org_id, component_id = %directory.id, %error,
            "a directory's entry was left out"
        );
        if matches!(error, MemberError::NameTaken) && self.conflicts < REPORTED_CONFLICTS {
            self.conflicts += 1;
            member::report_name_taken(lease.state, directory, entry).await?;
        }
        self.unanswered = if error.is_unanswered() {
            self.unanswered + 1
        } else {
            0
        };
        if self.unanswered >= UNANSWERED {
            return Err(error);
        }
        Ok(())
    }

    /// The entries of these members by identifier.
    async fn identified(&self, links: &[Link]) -> Result<HashMap<String, Vec<Entry>>, MemberError> {
        let (ldap, directory) = (&self.lease.state.ldap, &self.directory);
        let ids: Vec<&str> = links.iter().map(|link| link.external_id.as_str()).collect();
        let mut found = HashMap::new();
        let mut file = |entries: Vec<Entry>| {
            for entry in entries {
                if let Some(id) = directory.external_id(&entry) {
                    found.entry(id).or_insert_with(Vec::new).push(entry);
                }
            }
        };
        match ldap.search(directory, &directory.identified(&ids)).await {
            Ok(entries) => file(entries),
            // Several have one of the identifiers: the others are told apart
            // from it by asking for one at a time.
            Err(DirectoryError::TooMany) => {
                for id in ids {
                    self.lease.go_on().await?;
                    let mut search = directory.identified(&[id]);
                    search.limit = 10;
                    file(ldap.search(directory, &search).await?);
                }
            }
            Err(error) => return Err(error.into()),
        }
        Ok(found)
    }

    /// Ask for the members by their identifier. Those the directory has
    /// disabled are suspended at once, and those it does not have at the
    /// end, unless they are too many.
    async fn check(&mut self, task: Task, sync: &SyncState) -> Result<(), MemberError> {
        let before = match task {
            Task::Unseen(since) => since,
            _ => Utc::now(),
        };
        let mut missing = Vec::new();
        let mut looked_at = 0;
        let result = self.look_up(before, &mut missing, &mut looked_at).await;
        // Whatever stopped it: what it found out so far holds.
        let store = member::store(self.lease.state)?;
        let (org_id, id) = (self.directory.org_id, self.directory.id.as_str());
        let since = (sync.now - AT_ONCE).max(sync.confirmed_at.unwrap_or_default());
        let lately = store.count_gone(org_id, id, since).await?;
        let known = if result.is_ok() {
            let all = store.count_links(org_id, id).await?;
            let gone = store.count_gone(org_id, id, DateTime::UNIX_EPOCH);
            all.saturating_sub(gone.await?)
        } else {
            looked_at
        };
        let count = missing.len() as u64;
        let allowed = match task {
            Task::Confirm => u64::from(sync.held.unwrap_or(0)),
            _ => 0,
        };
        let guard = &self.directory.removal_guard;
        if count > allowed && guard.holds(count + lately, known + lately) {
            self.counts.held = Some(u32::try_from(count).unwrap_or(u32::MAX));
            tracing::warn!(
                %org_id, component_id = id, missing = count, known,
                "many members are gone from a directory at once: none was suspended"
            );
        } else {
            for some in missing.chunks(BATCH as usize) {
                self.suspend_missing(some).await?;
            }
        }
        result
    }

    async fn look_up(
        &mut self,
        before: DateTime<Utc>,
        missing: &mut Vec<Missing>,
        looked_at: &mut u64,
    ) -> Result<(), MemberError> {
        let state = self.lease.state;
        let store = member::store(state)?;
        let (org_id, id) = (self.directory.org_id, self.directory.id.clone());
        let mut after: Option<Link> = None;
        let mut failure = None;
        loop {
            let links = store.unseen(org_id, &id, Seen::Checked, before, after.as_ref(), BATCH);
            let links = links.await?;
            let Some(last) = links.last() else {
                return failure.map_or(Ok(()), |error: Error| Err(error.into()));
            };
            self.lease.go_on().await?;
            if after.is_none() {
                self.can_be_read().await?;
            }
            after = Some(last.clone());
            let read_at = Utc::now();
            let entries = self.identified(&links).await?;
            let mut there = Vec::with_capacity(links.len());
            for link in links {
                let found = entries
                    .get(&link.external_id)
                    .map_or(&[][..], Vec::as_slice);
                let stopped = match found {
                    [] if link.gone_since.is_none() => {
                        *looked_at += 1;
                        missing.push((link, read_at));
                        continue;
                    }
                    [] => self.stop(&link, true, read_at).await,
                    [entry] => {
                        *looked_at += 1;
                        match self.directory.user(entry) {
                            Ok(user) if user.enabled => {
                                there.push(link.external_id);
                                continue;
                            }
                            Ok(_) => self.stop(&link, false, read_at).await,
                            // It is there; what is wrong with it may be the
                            // directory's settings.
                            Err(error) => {
                                self.unclear(&link, &error.to_string());
                                continue;
                            }
                        }
                    }
                    _ => {
                        *looked_at += 1;
                        self.unclear(&link, "several entries have the identifier");
                        continue;
                    }
                };
                // The others are looked up all the same.
                if let Err(error) = stopped {
                    self.counts.failed += 1;
                    failure.get_or_insert(error);
                }
            }
            store
                .mark_seen(org_id, &id, Seen::Checked, &there, read_at)
                .await?;
            // Read after that: nothing older suspends them any more.
            let suspended = store.links(org_id, &id, &there).await?;
            for link in suspended.iter().filter(|link| link.suspended) {
                match member::restore(state, link, read_at).await {
                    Ok(true) => self.counts.updated += 1,
                    Ok(false) => {}
                    Err(error) => {
                        self.counts.failed += 1;
                        failure.get_or_insert(error);
                    }
                }
            }
        }
    }

    /// Nobody is there when the users DN itself is not, or may not be read:
    /// that is a mistake in the settings, not a farewell.
    async fn can_be_read(&self) -> Result<(), MemberError> {
        let (ldap, directory) = (&self.lease.state.ldap, &self.directory);
        if ldap.search(directory, &directory.base()).await?.is_empty() {
            return Err(DirectoryError::Result {
                code: 32,
                message: "the users DN cannot be read".into(),
            }
            .into());
        }
        Ok(())
    }

    fn unclear(&mut self, link: &Link, why: &str) {
        self.counts.failed += 1;
        tracing::warn!(
            org_id = %link.org_id, component_id = link.component_id, user_id = %link.user_id, why,
            "a member's entry cannot be used"
        );
    }

    /// The directory had the member disabled at `read_at`, or not at all.
    /// Again for whom an administrator let in meanwhile.
    async fn stop(&mut self, link: &Link, gone: bool, read_at: DateTime<Utc>) -> Result<(), Error> {
        if member::suspend(self.lease.state, link, gone, read_at).await? {
            self.counts.removed += 1;
        }
        Ok(())
    }

    async fn suspend_missing(&mut self, missing: &[Missing]) -> Result<(), MemberError> {
        self.lease.go_on().await.or_else(|error| match error {
            // They were found in time.
            MemberError::TimeLimit => Ok(()),
            error => Err(error),
        })?;
        for (link, read_at) in missing {
            self.stop(link, true, *read_at).await?;
        }
        Ok(())
    }
}
