//! Sessions, and revoking many at once.
//!
//! A session remembers the epochs of its user, its organization and the two
//! together as they were just before it was created. Revoking all of any of
//! them moves one epoch, which every read of a session compares; stamping
//! `revoked_at` on each session afterwards is bookkeeping. A session created
//! while its epoch moves is born revoked. What ends an account's sign-ins in
//! progress and leaves its sessions moves no epoch: creating one requires the
//! account, the membership and the password to be as they were read. Nothing
//! is required of the organization, on which every sign-in would contend: it is
//! read again afterwards, and a session it no longer allows is taken back.

use std::collections::BTreeMap;

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::{stream, StreamExt, TryStreamExt};
use hekatekey_core::Error;
use hekatekey_identity::admin::{first_after, session_ref};
use hekatekey_identity::session::{NewSession, Session, SessionStore, SignInsEnded};
use uuid::Uuid;

use super::admin::standing;
use super::credential::{credential_key, set_at};
use super::{
    activity_key, get_array, live, lost_race, member_key, now, org_key, org_pk, user_key, user_pk,
    MAX_RACES,
};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, TxError};
use crate::work::{self, Job};

/// Sessions stamped at the same time by one walk.
const CONCURRENCY: usize = 16;

store! {
    /// Sessions.
    DynamoSessionStore
}

pub(crate) fn session_pk(session_id: Uuid) -> String {
    format!("SESSION#{session_id}")
}
pub(crate) fn session_key(session_id: Uuid) -> Key {
    Key::meta(session_pk(session_id))
}
pub(crate) fn user_session_key(user_id: Uuid, session_id: Uuid) -> Key {
    Key::new(user_pk(user_id), format!("SESSION#{session_id}"))
}
pub(crate) fn org_session_key(org_id: Uuid, user_id: Uuid, session_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SESSION#{user_id}#{session_id}"))
}

fn epoch(parent: Option<&Item>) -> Result<i64, Error> {
    Ok(match parent {
        Some(item) => item.opt_int("session_epoch")?.unwrap_or(0),
        None => 0,
    })
}

/// A session whose user or organization is gone is not found; one whose
/// epoch moved is revoked.
pub(crate) fn resolve(
    item: &Item,
    user: Option<Item>,
    org: Option<Item>,
    activity: Option<Item>,
) -> Result<Option<Session>, Error> {
    let (Some(user), Some(org)) = (user, live(org)?) else {
        return Ok(None);
    };
    let mut revoked_at = item.opt_time("revoked_at")?;
    for (parent, seen) in [
        (Some(&user), "user_epoch"),
        (Some(&org), "org_epoch"),
        (activity.as_ref(), "member_epoch"),
    ] {
        if revoked_at.is_none() && epoch(parent)? != item.int(seen)? {
            // An activity item that is gone has no time to give.
            revoked_at = Some(match parent {
                Some(parent) => parent.opt_time("epoch_at")?.unwrap_or_else(now),
                None => now(),
            });
        }
    }
    Ok(Some(Session {
        session_id: item.uuid("session_id")?,
        user_id: item.uuid("user_id")?,
        org_id: item.uuid("org_id")?,
        created_at: item.time("created_at")?,
        last_seen_at: item.time("last_seen_at")?,
        expires_at: item.time("expires_at")?,
        revoked_at,
        ip_address: item.opt_str("ip_address")?.map(str::to_string),
        user_agent: item.opt_str("user_agent")?.map(str::to_string),
        idle_expires_at: item.opt_time("idle_expires_at")?,
        remember_me: item.flag("remember_me")?,
        proved_at: item.time("proved_at")?,
        notes: match item.opt_json("notes")? {
            Some(value) => serde_json::from_value(value)
                .map_err(|e| Error::Internal(format!("session notes: {e}")))?,
            None => BTreeMap::new(),
        },
    }))
}

/// When an event is that ends sign-ins `item` has the mark of: now, but never
/// before the last one, whatever this server's clock says. And that one.
pub(super) fn next_event(
    item: Option<&Item>,
) -> Result<(DateTime<Utc>, Option<DateTime<Utc>>), Error> {
    let before = item.map(|item| item.opt_time("sign_ins_since"));
    let before = before.transpose()?.flatten();
    Ok((first_after(now(), before), before))
}

/// End the sign-ins in progress `at` has the mark of, part of a transaction
/// ([`SessionStore::end_sign_ins`]). `None` if the item does not exist. The
/// transaction fails if another event is first: try again.
pub(super) async fn end_sign_ins(
    table: &Table,
    tx: &mut Tx,
    at: Key,
) -> Result<Option<SignInsEnded>, Error> {
    let Some(mark) = table.get(at.clone()).await? else {
        return Ok(None);
    };
    let (ended_at, before) = next_event(Some(&mark))?;
    let ended = Expr::new("SET sign_ins_since = :now").value(":now", ended_at);
    let same = same_mark(Some(&mark))?.and("attribute_exists(pk)");
    tx.update(table, at, ended, Some(same));
    Ok(Some(SignInsEnded {
        at: ended_at,
        before,
    }))
}

/// `item`'s mark is still the one read.
pub(super) fn same_mark(item: Option<&Item>) -> Result<Expr, Error> {
    Ok(
        match item
            .map(|item| item.opt_time("sign_ins_since"))
            .transpose()?
            .flatten()
        {
            Some(since) => Expr::new("sign_ins_since = :since").value(":since", since),
            // Also true of an item that is not there.
            None => Expr::new("attribute_not_exists(sign_ins_since)"),
        },
    )
}

/// The sessions that exist among `ids`.
async fn load(table: &Table, ids: &[Uuid]) -> Result<Vec<Session>, Error> {
    let keys: Vec<Key> = ids.iter().map(|id| session_key(*id)).collect();
    let items: Vec<Item> = table.get_many(&keys).await?.into_iter().flatten().collect();
    let mut parents = Vec::with_capacity(items.len() * 3);
    for item in &items {
        let (user_id, org_id) = (item.uuid("user_id")?, item.uuid("org_id")?);
        parents.extend([
            user_key(user_id),
            org_key(org_id),
            activity_key(org_id, user_id),
        ]);
    }
    let mut parents = table.get_many(&parents).await?.into_iter();
    let mut next = || parents.next().flatten();
    let mut sessions = Vec::with_capacity(items.len());
    for item in &items {
        sessions.extend(resolve(item, next(), next(), next())?);
    }
    Ok(sessions)
}

/// The ids behind session pointers that have not expired.
fn unexpired(pointers: &[Item], now: DateTime<Utc>) -> Result<Vec<Uuid>, Error> {
    let mut ids = Vec::new();
    for pointer in pointers {
        if pointer.time("expires_at")? > now {
            ids.push(pointer.uuid("session_id")?);
        }
    }
    Ok(ids)
}

/// The open sessions behind `pk`'s pointers under `prefix`, newest first.
pub(crate) async fn list_active(
    table: &Table,
    pk: &str,
    prefix: &str,
) -> Result<Vec<Session>, Error> {
    let pointers = table.query(pk, prefix).await?;
    let now = now();
    let mut sessions = load(table, &unexpired(&pointers, now)?).await?;
    sessions.retain(|session| session.life().is_open(now));
    sessions.sort_by_key(|s| std::cmp::Reverse((s.created_at, s.session_id)));
    Ok(sessions)
}

/// Whose sessions to revoke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    User(Uuid),
    Org(Uuid),
    Member(Uuid, Uuid),
}

impl Scope {
    /// The item with the epoch, and the session attribute compared to it.
    fn gate(self) -> (Key, &'static str) {
        match self {
            Scope::User(user_id) => (user_key(user_id), "user_epoch"),
            Scope::Org(org_id) => (org_key(org_id), "org_epoch"),
            Scope::Member(org_id, user_id) => (activity_key(org_id, user_id), "member_epoch"),
        }
    }
    fn pointers(self) -> (String, String) {
        match self {
            Scope::User(user_id) => (user_pk(user_id), "SESSION#".to_string()),
            Scope::Org(org_id) => (org_pk(org_id), "SESSION#".to_string()),
            Scope::Member(org_id, user_id) => (org_pk(org_id), format!("SESSION#{user_id}#")),
        }
    }
}

/// Revoke every session in `scope`: at once by moving the epoch, then one by
/// one. Returns how many this call revoked. After an error the sessions may
/// already be revoked; calling again is safe.
pub(crate) async fn revoke_all(table: &Table, scope: Scope) -> Result<u64, Error> {
    let (key, _) = scope.gate();
    for attempt in 0..MAX_RACES {
        let item = table.get(key.clone()).await?;
        let same = same_mark(item.as_ref())?;
        let (condition, missing) = match scope {
            Scope::User(_) => (same.and(&Expr::exists().text), item.is_none()),
            Scope::Org(_) => (same.and(&Expr::live().text), live(item.clone())?.is_none()),
            // Created if absent: there may be sessions without a membership.
            Scope::Member(..) => (same, false),
        };
        if missing {
            return Ok(0);
        }
        let (at, _) = next_event(item.as_ref())?;
        let moved = Expr::new(
            "SET session_epoch = if_not_exists(session_epoch, :zero) + :one, epoch_at = :now, \
             sign_ins_since = :now",
        )
        .value(":zero", 0)
        .value(":one", 1)
        .value(":now", at);
        let mut tx = Tx::new();
        let gate = tx.update(table, key.clone(), moved, Some(condition));
        let work = work::enqueue(table, &mut tx, Job::RevokeSessions(scope));
        match table.commit(tx).await {
            Ok(()) => return work::finish(table, &work).await,
            // Another event was first.
            Err(e) if e.failed_at(gate) => backoff(attempt).await,
            Err(e) => return Err(e.unexpected("revoke sessions")),
        }
    }
    Err(lost_race("session"))
}

/// Stamp `revoked_at` on the sessions in `scope` older than its epoch.
/// Returns how many had none. Those created since are left alone.
pub(crate) async fn stamp_revoked(table: &Table, scope: Scope) -> Result<u64, Error> {
    let (gate, seen) = scope.gate();
    let (pk, prefix) = scope.pointers();
    let (gate, pointers) = tokio::try_join!(table.get(gate), table.query(&pk, &prefix))?;
    let (epoch, now) = (epoch(gate.as_ref())?, now());
    // As in PostgreSQL, "sign out everywhere" counts expired sessions too.
    let ids = match scope {
        Scope::User(_) => pointers
            .iter()
            .map(|p| p.uuid("session_id"))
            .collect::<Result<Vec<_>, _>>()?,
        _ => unexpired(&pointers, now)?,
    };
    stream::iter(ids.into_iter().map(|session_id| async move {
        let older = Expr::new(format!(
            "attribute_exists(pk) AND attribute_not_exists(revoked_at) AND {seen} < :epoch"
        ))
        .value(":epoch", epoch);
        let revoked = Expr::new("SET revoked_at = :now").value(":now", now);
        let updated = table
            .update(session_key(session_id), revoked, Some(older))
            .await?;
        let should_enqueue = if updated.is_some() {
            true
        } else {
            // If a previous pass already stamped `revoked_at` before failing to
            // enqueue logout work, retry idempotently without ever indexing a
            // live session created after `epoch`.
            table
                .get(session_key(session_id))
                .await?
                .is_some_and(|item| item.opt_time("revoked_at").ok().flatten().is_some())
        };
        if should_enqueue {
            super::logout::enqueue_ended_grants(table, session_id).await?;
            super::saml::enqueue_ended_participants(table, session_id).await?;
        }
        Ok::<u64, Error>(u64::from(updated.is_some()))
    }))
    .buffer_unordered(CONCURRENCY)
    .try_fold(0, |total, one| async move { Ok(total + one) })
    .await
}

fn sign_ins_since(item: Option<&Item>) -> Result<Option<DateTime<Utc>>, Error> {
    let since = item.map(|item| item.opt_time("sign_ins_since"));
    Ok(since.transpose()?.flatten())
}

fn no_session(session_id: Uuid) -> Error {
    Error::not_found("Session", session_ref(session_id).to_string())
}

#[async_trait]
impl SessionStore for DynamoSessionStore {
    async fn create_session(&self, new: NewSession<'_>) -> Result<Option<Session>, Error> {
        let (user_id, org_id, session_id) = (new.user_id, new.org_id, new.session_id);
        for attempt in 0..MAX_RACES {
            let keys = [
                member_key(org_id, user_id),
                user_key(user_id),
                org_key(org_id),
                activity_key(org_id, user_id),
                credential_key(user_id),
            ];
            let [member, user, org, activity, password] = get_array(&self.table, keys).await?;
            let read = [member.clone(), user.clone(), org.clone(), activity.clone()];
            let (_, access) = standing(read)?;
            let password_set_at = password.as_ref().map(set_at).transpose()?;
            if access.is_blocked() || !new.proof.holds(&access, password_set_at) {
                return Ok(None);
            }
            let created_at = now();
            let expires_at = created_at + new.limits.max;
            let garbage_at = expires_at + Duration::days(30);
            let idle_expires_at = new.limits.idle.map(|idle| created_at + idle);
            let item = Item::new(session_key(session_id), "session")
                .with("session_id", session_id)
                .with("user_id", user_id)
                .with("org_id", org_id)
                .with("created_at", created_at)
                .with("last_seen_at", created_at)
                .with("expires_at", expires_at)
                .with_opt("ip_address", new.ip_address)
                .with_opt("user_agent", new.user_agent)
                .with_opt("idle_expires_at", idle_expires_at)
                .with("remember_me", new.limits.remember_me)
                .with("proved_at", new.proof.proved_at(password_set_at))
                .with("user_epoch", epoch(user.as_ref())?)
                .with("org_epoch", epoch(org.as_ref())?)
                .with("member_epoch", epoch(activity.as_ref())?)
                .with_ttl(garbage_at);

            let mut tx = Tx::new();
            let own = tx.put(&self.table, item.clone(), Some(Expr::absent()));
            for key in [
                user_session_key(user_id, session_id),
                org_session_key(org_id, user_id, session_id),
            ] {
                let pointer = Item::new(key, "session_pointer")
                    .with("session_id", session_id)
                    .with("user_id", user_id)
                    .with("expires_at", expires_at)
                    .with_ttl(garbage_at);
                tx.put(&self.table, pointer, None);
            }
            let signed_in = Expr::new("SET t = :t, last_sign_in_at = :now, last_seen_at = :now")
                .value(":t", "activity")
                .value(":now", created_at);
            let key = activity_key(org_id, user_id);
            let same_activity = same_mark(activity.as_ref())?;
            tx.update(&self.table, key, signed_in, Some(same_activity));
            tx.check(&self.table, user_key(user_id), same_mark(user.as_ref())?);
            tx.check(
                &self.table,
                member_key(org_id, user_id),
                same_mark(member.as_ref())?,
            );
            let org_mark = sign_ins_since(org.as_ref())?;
            let same_password = match &password {
                Some(item) => Expr::new("set_at = :set_at").value(":set_at", set_at(item)?),
                None => Expr::absent(),
            };
            tx.check(&self.table, credential_key(user_id), same_password);

            let session = resolve(&item, user, org, activity)?.ok_or_else(|| {
                Error::Database("a session needs an existing user and organization".to_string())
            })?;
            match self.table.commit(tx).await {
                Ok(()) => {
                    // Suspended, deleted or marked not-before meanwhile,
                    // perhaps not any more: nobody has the session yet.
                    let org = live(self.table.get(org_key(org_id)).await?)?;
                    if let Some(org) = org {
                        let same_mark = sign_ins_since(Some(&org))? == org_mark;
                        let (_, after) = standing([None, None, Some(org), None])?;
                        if same_mark && !after.is_blocked() && !after.is_stale(new.proof.began_at) {
                            return Ok(Some(session));
                        }
                    }
                    self.revoke_session(session_id).await?;
                    return Ok(None);
                }
                Err(e) if e.failed_at(own) => return Err(e.unexpected("create session")),
                // Something changed since it was read: look again.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("create session")),
            }
        }
        Err(lost_race("session"))
    }

    async fn get_session(&self, session_id: Uuid) -> Result<Session, Error> {
        let found = load(&self.table, &[session_id]).await?.pop();
        found.ok_or_else(|| no_session(session_id))
    }

    async fn touch_session(&self, session_id: Uuid, idle: Option<Duration>) -> Result<(), Error> {
        let now = now();
        let seen = || Expr::new("SET last_seen_at = :now").value(":now", now);
        // The idle limit moves only while it has not passed.
        let used = match idle {
            Some(idle) => Expr::new("SET last_seen_at = :now, idle_expires_at = :idle")
                .value(":now", now)
                .value(":idle", now + idle),
            None => Expr::new("SET last_seen_at = :now REMOVE idle_expires_at").value(":now", now),
        };
        let live = Expr::new(
            "attribute_exists(pk) AND \
             (attribute_not_exists(idle_expires_at) OR idle_expires_at > :now)",
        );
        let key = session_key(session_id);
        let session = match self.table.update(key.clone(), used, Some(live)).await? {
            Some(session) => session,
            None => self
                .table
                .update(key, seen(), Some(Expr::exists()))
                .await?
                .ok_or_else(|| no_session(session_id))?,
        };
        // Only forward, and only where creating the session left an item.
        let later = Expr::new("last_seen_at < :now");
        let key = activity_key(session.uuid("org_id")?, session.uuid("user_id")?);
        self.table.update(key, seen(), Some(later)).await?;
        Ok(())
    }

    async fn revoke_session(&self, session_id: Uuid) -> Result<(), Error> {
        let revoked =
            Expr::new("SET revoked_at = if_not_exists(revoked_at, :now)").value(":now", now());
        self.table
            .update(session_key(session_id), revoked, Some(Expr::exists()))
            .await?
            .ok_or_else(|| no_session(session_id))?;
        super::logout::enqueue_ended_grants(&self.table, session_id).await?;
        super::saml::enqueue_ended_participants(&self.table, session_id).await?;
        Ok(())
    }

    async fn revoke_all_sessions_for_user(&self, user_id: Uuid) -> Result<u64, Error> {
        revoke_all(&self.table, Scope::User(user_id)).await
    }

    async fn end_sign_ins(
        &self,
        user_id: Uuid,
        org_id: Option<Uuid>,
    ) -> Result<SignInsEnded, Error> {
        let key = match org_id {
            Some(org_id) => member_key(org_id, user_id),
            None => user_key(user_id),
        };
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            let ended = end_sign_ins(&self.table, &mut tx, key.clone()).await?;
            let Some(ended) = ended else {
                return Ok(SignInsEnded {
                    at: now(),
                    before: None,
                });
            };
            match self.table.commit(tx).await {
                Ok(()) => return Ok(ended),
                // Another event was first.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("end sign-ins")),
            }
        }
        Err(lost_race("session"))
    }

    async fn set_session_notes(
        &self,
        session_id: Uuid,
        notes: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        let stored = serde_json::to_string(notes)
            .map_err(|e| Error::Internal(format!("session notes: {e}")))?;
        self.table
            .update(
                session_key(session_id),
                Expr::new("SET notes = :notes").value(":notes", stored),
                Some(Expr::exists()),
            )
            .await?
            .map(|_| ())
            .ok_or_else(|| no_session(session_id))
    }

    async fn list_active_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, Error> {
        list_active(&self.table, &user_pk(user_id), "SESSION#").await
    }
}
