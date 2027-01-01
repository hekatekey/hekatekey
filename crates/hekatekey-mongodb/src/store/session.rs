//! Sessions, epoch-based mass revocation, and sign-in proof checks.
//!
//! A session copies the revocation epochs of its user, its organization, and
//! their pair (`session_activity`) when created. Revoking every session in any
//! of those scopes increments the gate's `session_epoch` and `sign_ins_since`
//! in one transaction and leaves a [`Job::RevokeSessions`] work item; every
//! read of a session compares the three epochs, so revocation takes effect
//! immediately even before the stamping pass finishes.
//!
//! Creating a session touches the user, the membership (when present), and
//! `session_activity` inside its transaction — never `organizations`, so
//! sign-ins to an organization do not serialize on it. A post-commit
//! linearizable read of `organizations` revokes and hides the session if the
//! organization was suspended, deleted, or marked `sign_ins_since` /
//! `tokens_not_before` concurrently.

use std::collections::{BTreeMap, HashMap};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::admin::{first_after, session_ref, AccessState};
use hekatekey_identity::org_store::Membership;
use hekatekey_identity::session::{NewSession, Session, SessionStore, SignInsEnded};
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use super::org::{member_id, membership_from};
use super::{
    is_live_in, CREDENTIALS, LOGOUT_PARTICIPANTS, MEMBERSHIPS, ORGANIZATIONS, SESSIONS,
    SESSION_ACTIVITY, USERS,
};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::value::{date, json, now, uuid, uuids, Fields};
use crate::work::Job;

/// Sessions remain stored this long after expiry so late reads see them as
/// expired rather than missing until pruned.
const SESSION_RETENTION: Duration = Duration::days(30);

const CHUNK: usize = 30;

#[derive(Clone, Debug)]
pub struct MongoSessionStore {
    db: Db,
}

impl MongoSessionStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

/// Whose sessions a mass revocation covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RevokeScope {
    User(Uuid),
    Org(Uuid),
    Member(Uuid, Uuid),
}

pub(crate) fn no_session(session_id: Uuid) -> Error {
    Error::not_found("Session", session_ref(session_id).to_string())
}

fn opt_epoch(document: Option<&Document>) -> Result<i64, Error> {
    match document {
        Some(doc) => Ok(doc
            .opt("session_epoch", mongodb::bson::Bson::as_i64)?
            .unwrap_or(0)),
        None => Ok(0),
    }
}

/// Compute membership and [`AccessState`] from the four documents: membership,
/// user, organization, and activity. A missing organization hides any leftover
/// membership.
pub(crate) fn standing(
    member: Option<&Document>,
    user: Option<&Document>,
    org: Option<&Document>,
    activity: Option<&Document>,
) -> Result<(Option<Membership>, AccessState), Error> {
    let member = member.filter(|_| org.is_some() && user.is_some());
    let activity = activity.filter(|_| org.is_some() && user.is_some());
    let time = |doc: Option<&Document>, field: &str| match doc {
        Some(doc) => doc.opt_at(field),
        None => Ok(None),
    };
    let account_sign_ins_since = time(user, "sign_ins_since")?;
    let sign_ins_since = [
        time(member, "sign_ins_since")?,
        time(org, "sign_ins_since")?,
        time(activity, "sign_ins_since")?,
    ]
    .into_iter()
    .flatten()
    .max();
    let state = AccessState {
        user_disabled_at: time(user, "disabled_at")?,
        membership_suspended_at: time(member, "suspended_at")?,
        organization_suspended_at: time(org, "suspended_at")?,
        tokens_not_before: time(org, "tokens_not_before")?,
        account_sign_ins_since,
        sign_ins_since,
        read_at: first_after(now(), account_sign_ins_since.max(sign_ins_since)),
    };
    Ok((member.map(membership_from).transpose()?, state))
}

/// Resolve a stored session document against its parents. Returns `None` if
/// the user or organization is gone; marks `revoked_at` if any revocation
/// epoch moved.
pub(crate) fn resolve_session(
    document: &Document,
    user: Option<&Document>,
    org: Option<&Document>,
    activity: Option<&Document>,
) -> Result<Option<Session>, Error> {
    let (Some(user), Some(org)) = (user, org) else {
        return Ok(None);
    };
    let mut revoked_at = document.opt_at("revoked_at")?;
    for (parent, field) in [
        (Some(user), "user_epoch"),
        (Some(org), "org_epoch"),
        (activity, "member_epoch"),
    ] {
        if revoked_at.is_none() && opt_epoch(parent)? != document.int(field)? {
            revoked_at = Some(match parent {
                Some(parent) => parent.opt_at("epoch_at")?.unwrap_or_else(now),
                None => now(),
            });
        }
    }
    Ok(Some(Session {
        session_id: document.uuid("_id")?,
        user_id: document.uuid("user_id")?,
        org_id: document.uuid("org_id")?,
        created_at: document.at("created_at")?,
        last_seen_at: document.at("last_seen_at")?,
        expires_at: document.at("expires_at")?,
        revoked_at,
        ip_address: document.opt_text("ip_address")?,
        user_agent: document.opt_text("user_agent")?,
        idle_expires_at: document.opt_at("idle_expires_at")?,
        remember_me: document.flag("remember_me")?,
        proved_at: document.at("proved_at")?,
        notes: document.opt_json("notes")?.unwrap_or_default(),
    }))
}

/// Record that `user_id` left `org_id` so sign-ins begun before leaving do not
/// survive if they are added again. Called in the transaction that deletes the
/// membership, before deleting it.
pub(crate) async fn end_former_member_sign_ins(
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), TxError> {
    let id = member_id(org_id, user_id);
    let Some(member) = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await? else {
        return Ok(());
    };
    let member_since = member.opt_at("sign_ins_since")?;
    let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    let org_since = match &org {
        Some(doc) => doc.opt_at("sign_ins_since")?,
        None => None,
    };
    let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &id }).await?;
    let activity_since = match &activity {
        Some(doc) => doc.opt_at("sign_ins_since")?,
        None => None,
    };
    let at = first_after(now(), member_since.max(activity_since).max(org_since));
    if activity.is_some() {
        tx.update(
            SESSION_ACTIVITY,
            &id,
            doc! { "$set": { "sign_ins_since": micros(at) }, "$inc": { "rev": 1_i64 } },
        )
        .await?;
    } else {
        tx.insert_missing(
            SESSION_ACTIVITY,
            doc! {
                "_id": &id,
                "org_id": uuid(org_id),
                "user_id": uuid(user_id),
                "session_epoch": 0_i64,
                "family_epoch": 0_i64,
                "sign_ins_since": micros(at),
                "rev": 1_i64,
            },
        )
        .await?;
    }
    Ok(())
}

/// Revoke every session in `scope` by advancing the gate's `session_epoch` and
/// `sign_ins_since`, leaving a [`Job::RevokeSessions`] work item, and stamping
/// existing sessions immediately. Returns how many sessions were stamped.
pub(crate) async fn revoke_all(db: &Db, scope: RevokeScope) -> Result<u64, Error> {
    let moved = transaction!(db, |tx| {
        let existed = match scope {
            RevokeScope::User(user_id) => {
                let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                    return Ok(false);
                };
                let wall = now();
                let since = first_after(wall, user.opt_at("sign_ins_since")?);
                let next_epoch = opt_epoch(Some(&user))? + 1;
                tx.update(
                    USERS,
                    uuid(user_id),
                    doc! {
                        "$set": {
                            "session_epoch": next_epoch,
                            "epoch_at": micros(wall),
                            "sign_ins_since": micros(since),
                        },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
                true
            }
            RevokeScope::Org(org_id) => {
                let Some(org) = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await? else {
                    return Ok(false);
                };
                let wall = now();
                let since = first_after(wall, org.opt_at("sign_ins_since")?);
                let next_epoch = opt_epoch(Some(&org))? + 1;
                tx.update(
                    ORGANIZATIONS,
                    uuid(org_id),
                    doc! {
                        "$set": {
                            "session_epoch": next_epoch,
                            "epoch_at": micros(wall),
                            "sign_ins_since": micros(since),
                        },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
                true
            }
            RevokeScope::Member(org_id, user_id) => {
                let Some(org) = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await? else {
                    return Ok(false);
                };
                if !tx.touch(USERS, uuid(user_id)).await? {
                    return Ok(false);
                }
                let id = member_id(org_id, user_id);
                let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &id }).await?;
                let member = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await?;
                let before = activity
                    .as_ref()
                    .map(|d| d.opt_at("sign_ins_since"))
                    .transpose()?
                    .flatten()
                    .max(
                        member
                            .as_ref()
                            .map(|d| d.opt_at("sign_ins_since"))
                            .transpose()?
                            .flatten(),
                    )
                    .max(org.opt_at("sign_ins_since")?);
                let wall = now();
                let since = first_after(wall, before);
                let next_epoch = opt_epoch(activity.as_ref())? + 1;
                if member.is_some() {
                    tx.update(
                        MEMBERSHIPS,
                        &id,
                        doc! { "$set": { "sign_ins_since": micros(since) }, "$inc": { "rev": 1_i64 } },
                    )
                    .await?;
                }
                if activity.is_some() {
                    tx.update(
                        SESSION_ACTIVITY,
                        &id,
                        doc! {
                            "$set": {
                                "session_epoch": next_epoch,
                                "epoch_at": micros(wall),
                                "sign_ins_since": micros(since),
                            },
                            "$inc": { "rev": 1_i64 },
                        },
                    )
                    .await?;
                } else {
                    tx.insert_missing(
                        SESSION_ACTIVITY,
                        doc! {
                            "_id": &id,
                            "org_id": uuid(org_id),
                            "user_id": uuid(user_id),
                            "session_epoch": next_epoch,
                            "family_epoch": 0_i64,
                            "epoch_at": micros(wall),
                            "sign_ins_since": micros(since),
                            "rev": 1_i64,
                        },
                    )
                    .await?;
                }
                true
            }
        };
        if existed {
            Job::RevokeSessions(scope).leave_or_replace(tx).await?;
        }
        Ok(existed)
    })?;
    if !moved {
        return Ok(0);
    }
    stamp_revoked(db, scope).await
}

/// Load and resolve a session inside a transaction, returning `None` when the
/// session or its parent user/organization is gone.
pub(crate) async fn load_session_in_tx(
    tx: &mut Tx,
    session_id: Uuid,
) -> Result<Option<Session>, TxError> {
    let Some(doc) = tx.find(SESSIONS, doc! { "_id": uuid(session_id) }).await? else {
        return Ok(None);
    };
    let (user_id, org_id) = (doc.uuid("user_id")?, doc.uuid("org_id")?);
    let mem_id = member_id(org_id, user_id);
    let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
    let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &mem_id }).await?;
    Ok(resolve_session(
        &doc,
        user.as_ref(),
        org.as_ref(),
        activity.as_ref(),
    )?)
}

/// Stamp `revoked_at` on every unrevoked session in `scope` whose stored epoch
/// is older than the gate's current `session_epoch`. Returns how many sessions
/// were newly stamped.
pub(crate) async fn stamp_revoked(db: &Db, scope: RevokeScope) -> Result<u64, Error> {
    let at = now();
    let (gate_doc, seen_field, mut filter, open_only) = match scope {
        RevokeScope::User(user_id) => (
            db.authorizing_read(USERS, uuid(user_id)).await?,
            "user_epoch",
            doc! { "user_id": uuid(user_id), "revoked_at": null },
            // Matches PostgreSQL: "sign out everywhere" counts expired sessions too.
            false,
        ),
        RevokeScope::Org(org_id) => (
            db.authorizing_read(ORGANIZATIONS, uuid(org_id)).await?,
            "org_epoch",
            doc! { "org_id": uuid(org_id), "revoked_at": null },
            true,
        ),
        RevokeScope::Member(org_id, user_id) => (
            db.authorizing_read(SESSION_ACTIVITY, member_id(org_id, user_id))
                .await?,
            "member_epoch",
            doc! { "org_id": uuid(org_id), "user_id": uuid(user_id), "revoked_at": null },
            true,
        ),
    };
    let epoch = opt_epoch(gate_doc.as_ref())?;
    if epoch == 0 {
        return Ok(0);
    }
    let revoked_at = gate_doc
        .as_ref()
        .map(|doc| doc.opt_at("epoch_at"))
        .transpose()?
        .flatten()
        .unwrap_or(at);
    let open_at = at.min(revoked_at);
    filter.insert(seen_field, doc! { "$lt": epoch });
    if open_only {
        filter.insert("expires_at", doc! { "$gt": micros(open_at) });
    }
    let projection = if open_only {
        doc! { "_id": 1, "idle_expires_at": 1 }
    } else {
        doc! { "_id": 1 }
    };
    let mut cursor = db
        .collection::<Document>(SESSIONS)
        .find(filter)
        .projection(projection)
        .await
        .map_err(db_error)?;
    let mut stamped = 0_u64;
    let mut batch = Vec::with_capacity(CHUNK);
    while let Some(doc) = cursor.try_next().await.map_err(db_error)? {
        if open_only
            && doc
                .opt_at("idle_expires_at")?
                .is_some_and(|idle| idle <= open_at)
        {
            continue;
        }
        batch.push(doc.uuid("_id")?);
        if batch.len() >= CHUNK {
            stamped += stamp_batch(db, &batch, seen_field, epoch, revoked_at).await?;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        stamped += stamp_batch(db, &batch, seen_field, epoch, revoked_at).await?;
    }
    Ok(stamped)
}

async fn stamp_batch(
    db: &Db,
    ids: &[Uuid],
    seen_field: &str,
    epoch: i64,
    revoked_at: DateTime<Utc>,
) -> Result<u64, Error> {
    let ids = uuids(ids.iter().copied());
    transaction!(db, |tx| {
        let updated = tx
            .update_all(
                SESSIONS,
                doc! {
                    "_id": { "$in": ids.clone() },
                    "revoked_at": null,
                    seen_field: { "$lt": epoch },
                },
                doc! { "$set": { "revoked_at": micros(revoked_at) } },
            )
            .await?;
        tx.update_all(
            LOGOUT_PARTICIPANTS,
            doc! {
                "session_id": { "$in": ids.clone() },
                "ended": false,
            },
            doc! { "$set": { "ended": true } },
        )
        .await?;
        Ok(updated)
    })
}

/// Resolve a list of candidate session documents against their parents and
/// retain only open sessions, newest first.
async fn filter_open_sessions(db: &Db, docs: Vec<Document>) -> Result<Vec<Session>, Error> {
    if docs.is_empty() {
        return Ok(Vec::new());
    }
    let at = now();
    let mut user_ids = Vec::new();
    let mut org_ids = Vec::new();
    let mut activity_ids = Vec::new();
    for doc in &docs {
        let uid = doc.uuid("user_id")?;
        let oid = doc.uuid("org_id")?;
        user_ids.push(uid);
        org_ids.push(oid);
        activity_ids.push(member_id(oid, uid));
    }
    user_ids.sort();
    user_ids.dedup();
    org_ids.sort();
    org_ids.dedup();
    activity_ids.sort();
    activity_ids.dedup();

    let mut users = HashMap::new();
    for chunk in user_ids.chunks(CHUNK) {
        for doc in db
            .list(
                USERS,
                doc! { "_id": { "$in": uuids(chunk.iter().copied()) } },
            )
            .await?
        {
            users.insert(doc.uuid("_id")?, doc);
        }
    }
    let mut orgs = HashMap::new();
    for chunk in org_ids.chunks(CHUNK) {
        for doc in db
            .list(
                ORGANIZATIONS,
                doc! { "_id": { "$in": uuids(chunk.iter().copied()) } },
            )
            .await?
        {
            orgs.insert(doc.uuid("_id")?, doc);
        }
    }
    let mut activities = HashMap::new();
    for chunk in activity_ids.chunks(CHUNK) {
        for doc in db
            .list(SESSION_ACTIVITY, doc! { "_id": { "$in": chunk } })
            .await?
        {
            activities.insert(doc.text("_id")?, doc);
        }
    }

    let mut sessions = Vec::new();
    for doc in &docs {
        let uid = doc.uuid("user_id")?;
        let oid = doc.uuid("org_id")?;
        let act_key = member_id(oid, uid);
        if let Some(session) = resolve_session(
            doc,
            users.get(&uid),
            orgs.get(&oid),
            activities.get(&act_key),
        )? {
            if session.life().is_open(at) {
                sessions.push(session);
            }
        }
    }
    sessions.sort_by_key(|s| std::cmp::Reverse((s.created_at, s.session_id)));
    Ok(sessions)
}

/// Open sessions of `org_id` (optionally filtered to `user_id`), newest first.
pub(crate) async fn list_active_for_org(
    db: &Db,
    org_id: Uuid,
    user_id: Option<Uuid>,
) -> Result<Vec<Session>, Error> {
    let at = now();
    let mut filter = doc! {
        "org_id": uuid(org_id),
        "revoked_at": null,
        "expires_at": { "$gt": micros(at) },
    };
    if let Some(user_id) = user_id {
        filter.insert("user_id", uuid(user_id));
    }
    let docs = db.list(SESSIONS, filter).await?;
    filter_open_sessions(db, docs).await
}

#[async_trait]
impl SessionStore for MongoSessionStore {
    #[tracing::instrument(skip_all, fields(user_id = %new.user_id, org_id = %new.org_id))]
    async fn create_session(&self, new: NewSession<'_>) -> Result<Option<Session>, Error> {
        let (session_id, user_id, org_id) = (new.session_id, new.user_id, new.org_id);
        let mem_id = member_id(org_id, user_id);
        let created = transaction!(&self.db, |tx| {
            let user = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
            let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
            let member = tx.find(MEMBERSHIPS, doc! { "_id": &mem_id }).await?;
            let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &mem_id }).await?;
            let cred = tx.find(CREDENTIALS, doc! { "_id": uuid(user_id) }).await?;

            if user.is_none() || org.is_none() {
                return Ok(None);
            }
            let (_, access) = standing(
                member.as_ref(),
                user.as_ref(),
                org.as_ref(),
                activity.as_ref(),
            )?;
            let password_set_at = cred
                .as_ref()
                .map(|c| c.opt_at("set_at"))
                .transpose()?
                .flatten();
            if access.is_blocked() || !new.proof.holds(&access, password_set_at) {
                return Ok(None);
            }

            // Serialize against concurrent account, password, MFA, passkey,
            // membership, and member-revocation events without contending on
            // `organizations`.
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Ok(None);
            }
            if member.is_some() && !tx.touch(MEMBERSHIPS, mem_id.as_str()).await? {
                return Ok(None);
            }

            let created_at = now();
            let expires_at = created_at + new.limits.max;
            let idle_expires_at = new.limits.idle.map(|idle| created_at + idle);
            let proved_at = new.proof.proved_at(password_set_at);
            let user_epoch = opt_epoch(user.as_ref())?;
            let org_epoch = opt_epoch(org.as_ref())?;
            let member_epoch = opt_epoch(activity.as_ref())?;
            let org_mark = org
                .as_ref()
                .map(|o| o.opt_at("sign_ins_since"))
                .transpose()?
                .flatten();

            if let Some(existing) = &activity {
                let last_sign_in = existing
                    .opt_at("last_sign_in_at")?
                    .map_or(created_at, |prev| prev.max(created_at));
                let last_seen = existing
                    .opt_at("last_seen_at")?
                    .map_or(created_at, |prev| prev.max(created_at));
                tx.update(
                    SESSION_ACTIVITY,
                    &mem_id,
                    doc! {
                        "$set": {
                            "last_sign_in_at": micros(last_sign_in),
                            "last_seen_at": micros(last_seen),
                        },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
            } else {
                tx.insert_missing(
                    SESSION_ACTIVITY,
                    doc! {
                        "_id": &mem_id,
                        "org_id": uuid(org_id),
                        "user_id": uuid(user_id),
                        "session_epoch": 0_i64,
                        "family_epoch": 0_i64,
                        "last_sign_in_at": micros(created_at),
                        "last_seen_at": micros(created_at),
                        "rev": 1_i64,
                    },
                )
                .await?;
            }

            let session_doc = doc! {
                "_id": uuid(session_id),
                "user_id": uuid(user_id),
                "org_id": uuid(org_id),
                "created_at": micros(created_at),
                "last_seen_at": micros(created_at),
                "expires_at": micros(expires_at),
                "revoked_at": null,
                "ip_address": new.ip_address,
                "user_agent": new.user_agent,
                "idle_expires_at": idle_expires_at.map(micros),
                "remember_me": new.limits.remember_me,
                "proved_at": micros(proved_at),
                "user_epoch": user_epoch,
                "org_epoch": org_epoch,
                "member_epoch": member_epoch,
                "family_epoch": 0_i64,
                "offline_family_epoch": 0_i64,
                "ttl": date(expires_at + SESSION_RETENTION),
            };
            let taken = || Error::Database("the session id is taken".into());
            tx.insert_new(SESSIONS, session_doc.clone(), taken).await?;
            let session =
                resolve_session(&session_doc, user.as_ref(), org.as_ref(), activity.as_ref())?
                    .ok_or_else(|| Error::Database("session creation lost parent".into()))?;
            Ok(Some((session, org_mark, org_epoch)))
        })?;

        let Some((session, org_mark, org_epoch)) = created else {
            return Ok(None);
        };

        // Post-commit linearizable check of the organization: catches a
        // concurrent org suspension, deletion, revocation, or tokens_not_before
        // without serializing sign-ins on the organization document.
        let org_after: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        if let Some(org_after) = org_after {
            let same_mark = org_after.opt_at("sign_ins_since")? == org_mark;
            let same_epoch = opt_epoch(Some(&org_after))? == org_epoch;
            let (_, after) = standing(None, None, Some(&org_after), None)?;
            if same_mark && same_epoch && !after.is_blocked() && !after.is_stale(new.proof.began_at)
            {
                return Ok(Some(session));
            }
        }
        if let Err(err) = self.revoke_session(session_id).await {
            if !err.is_not_found() {
                return Err(err);
            }
        }
        Ok(None)
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn get_session(&self, session_id: Uuid) -> Result<Session, Error> {
        let Some(doc): Option<Document> =
            self.db.authorizing_read(SESSIONS, uuid(session_id)).await?
        else {
            return Err(no_session(session_id));
        };
        let (user_id, org_id) = (doc.uuid("user_id")?, doc.uuid("org_id")?);
        let mem_id = member_id(org_id, user_id);
        let (user, org, activity): (Option<Document>, Option<Document>, Option<Document>) = tokio::try_join!(
            self.db.authorizing_read(USERS, uuid(user_id)),
            self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
            self.db.authorizing_read(SESSION_ACTIVITY, mem_id.as_str()),
        )?;
        resolve_session(&doc, user.as_ref(), org.as_ref(), activity.as_ref())?
            .ok_or_else(|| no_session(session_id))
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn touch_session(&self, session_id: Uuid, idle: Option<Duration>) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(doc) = tx.find(SESSIONS, doc! { "_id": uuid(session_id) }).await? else {
                return Err(no_session(session_id).into());
            };
            if !is_live_in(tx, &doc).await? {
                return Err(no_session(session_id).into());
            }
            let at = now();
            let (user_id, org_id) = (doc.uuid("user_id")?, doc.uuid("org_id")?);
            let last_seen = doc.at("last_seen_at")?.max(at);
            let mut set = doc! { "last_seen_at": micros(last_seen) };
            // The idle limit only moves forward while it has not passed.
            let prev_idle = doc.opt_at("idle_expires_at")?;
            let expired_idle = prev_idle.is_some_and(|t| t <= at);
            if !expired_idle {
                let next_idle = match (prev_idle, idle.map(|d| last_seen + d)) {
                    (Some(prev), Some(next)) => Some(prev.max(next)),
                    (_, next) => next,
                };
                set.insert("idle_expires_at", next_idle.map(micros));
            }
            tx.update(SESSIONS, uuid(session_id), doc! { "$set": set })
                .await?;
            let mem_id = member_id(org_id, user_id);
            if let Some(activity) = tx.find(SESSION_ACTIVITY, doc! { "_id": &mem_id }).await? {
                if activity
                    .opt_at("last_seen_at")?
                    .is_none_or(|prev| prev < last_seen)
                {
                    tx.update(
                        SESSION_ACTIVITY,
                        &mem_id,
                        doc! { "$set": { "last_seen_at": micros(last_seen) } },
                    )
                    .await?;
                }
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn revoke_session(&self, session_id: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(doc) = tx.find(SESSIONS, doc! { "_id": uuid(session_id) }).await? else {
                return Err(no_session(session_id).into());
            };
            if !is_live_in(tx, &doc).await? {
                return Err(no_session(session_id).into());
            }
            // Keep the first revocation timestamp unchanged.
            if doc.opt_at("revoked_at")?.is_none() {
                tx.update(
                    SESSIONS,
                    uuid(session_id),
                    doc! { "$set": { "revoked_at": micros(now()) } },
                )
                .await?;
            }
            tx.update_all(
                LOGOUT_PARTICIPANTS,
                doc! { "session_id": uuid(session_id), "ended": false },
                doc! { "$set": { "ended": true } },
            )
            .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn revoke_all_sessions_for_user(&self, user_id: Uuid) -> Result<u64, Error> {
        revoke_all(&self.db, RevokeScope::User(user_id)).await
    }

    #[tracing::instrument(skip(self), fields(%user_id, ?org_id))]
    async fn end_sign_ins(
        &self,
        user_id: Uuid,
        org_id: Option<Uuid>,
    ) -> Result<SignInsEnded, Error> {
        transaction!(&self.db, |tx| {
            match org_id {
                None => {
                    let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                        return Ok(SignInsEnded {
                            at: now(),
                            before: None,
                        });
                    };
                    let before = user.opt_at("sign_ins_since")?;
                    let at = first_after(now(), before);
                    tx.update(
                        USERS,
                        uuid(user_id),
                        doc! { "$set": { "sign_ins_since": micros(at) }, "$inc": { "rev": 1_i64 } },
                    )
                    .await?;
                    Ok(SignInsEnded { at, before })
                }
                Some(org_id) => {
                    let id = member_id(org_id, user_id);
                    let Some(org) = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?
                    else {
                        return Ok(SignInsEnded {
                            at: now(),
                            before: None,
                        });
                    };
                    let Some(member) = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await? else {
                        return Ok(SignInsEnded {
                            at: now(),
                            before: None,
                        });
                    };
                    let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &id }).await?;
                    let member_since = member.opt_at("sign_ins_since")?;
                    let activity_since = activity
                        .as_ref()
                        .map(|d| d.opt_at("sign_ins_since"))
                        .transpose()?
                        .flatten();
                    let org_since = org.opt_at("sign_ins_since")?;
                    let before = member_since.max(activity_since).max(org_since);
                    let at = first_after(now(), before);
                    tx.update(
                        MEMBERSHIPS,
                        &id,
                        doc! { "$set": { "sign_ins_since": micros(at) }, "$inc": { "rev": 1_i64 } },
                    )
                    .await?;
                    Ok(SignInsEnded { at, before })
                }
            }
        })
    }

    #[tracing::instrument(skip(self, notes))]
    async fn set_session_notes(
        &self,
        session_id: Uuid,
        notes: &BTreeMap<String, String>,
    ) -> Result<(), Error> {
        let stored = json(notes)?;
        transaction!(&self.db, |tx| {
            let Some(_) = tx.find(SESSIONS, doc! { "_id": uuid(session_id) }).await? else {
                return Err(no_session(session_id).into());
            };
            let stored = stored.clone();
            tx.update(
                SESSIONS,
                uuid(session_id),
                doc! { "$set": { "notes": stored } },
            )
            .await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn list_active_sessions_for_user(&self, user_id: Uuid) -> Result<Vec<Session>, Error> {
        let at = now();
        let docs = self
            .db
            .list(
                SESSIONS,
                doc! {
                    "user_id": uuid(user_id),
                    "revoked_at": null,
                    "expires_at": { "$gt": micros(at) },
                },
            )
            .await?;
        filter_open_sessions(&self.db, docs).await
    }
}
