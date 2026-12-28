//! Refresh families, their rotating tokens, and the access-token denylist.
//!
//! Each family embeds its sender-constraint bindings (`dpop_jkt`,
//! `tls_x5t_s256`) so `inspect_bound` and `TokenBindingStore` require no extra
//! collection or round trip (`docs/mongodb-design.md` §2).
//!
//! Mass revocation (`revoke_families_for_session`, `revoke_families_for_client`,
//! `revoke_families_for_user`, `revoke_families_in_org`,
//! `revoke_offline_families`) advances an epoch counter on the gate document
//! (`sessions`, `client_family_epochs`, `users`, `organizations`, or
//! `session_activity`) and leaves a [`Job::RevokeFamilies`] sweep job, so every
//! read sees the revocation immediately even before stamping finishes.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::TryStreamExt;
use hekatekey_core::Error;
use hekatekey_identity::audit::NewAuditEvent;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::refresh::{
    evaluate_refresh, AccessTokenDenylist, FamilyRevocationReason, FamilyStatus, NewRefreshFamily,
    RefreshDecision, RefreshExchange, RefreshFamily, RefreshRejection, RefreshRule,
    RefreshTokenRecord, RefreshTokenStore,
};
use hekatekey_identity::storage::{InspectedRefreshToken, RefreshTokenStorage};
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use super::audit;
use super::org::member_id;
use super::session::resolve_session;
use super::{
    in_live_org, AUDIT_EVENTS, CLIENTS, CLIENT_FAMILY_EPOCHS, ORGANIZATIONS, REFRESH_FAMILIES,
    REFRESH_TOKENS, REVOKED_ACCESS_TOKENS, SESSIONS, SESSION_ACTIVITY, USERS,
};
use crate::db::{db_error, is_duplicate, micros, Db};
use crate::transaction;
use crate::tx::{Tx, TxError};
use crate::unique::hashed;
use crate::value::{date, json, now, uuid, uuids, Fields};
use crate::work::{Job, Pending};

const CHUNK: usize = 30;
const FAMILY_RETENTION: Duration = Duration::days(1);
const DENY_RETENTION: Duration = Duration::hours(1);

#[derive(Clone, Debug)]
pub struct MongoRefreshTokenStore {
    db: Db,
}

impl MongoRefreshTokenStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

/// Whose refresh families a mass revocation covers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum FamilyRevokeScope {
    /// Online families of a session (offline families stay).
    Session(Uuid),
    /// Offline families of a session (used by `LogoutStore::revoke_offline_families`).
    OfflineSession(Uuid),
    /// Every family issued to `client_id` (keyed by client_id string).
    Client(String),
    /// Families of a user (respecting `families_kept_session` on `USERS`).
    User(Uuid),
    /// Every family in an organization.
    Org(Uuid),
    /// Every family of a user within an organization.
    OrgMember(Uuid, Uuid),
}

fn family_epoch(gate: Option<&Document>) -> Result<i64, Error> {
    match gate {
        Some(doc) => Ok(doc
            .opt("family_epoch", mongodb::bson::Bson::as_i64)?
            .unwrap_or(0)),
        None => Ok(0),
    }
}

fn offline_family_epoch(session: &Document) -> Result<i64, Error> {
    Ok(session
        .opt("offline_family_epoch", mongodb::bson::Bson::as_i64)?
        .unwrap_or(0))
}

type Revocation = (DateTime<Utc>, FamilyRevocationReason);

fn revoked_by_epoch(gate: Option<&Document>, seen: i64) -> Result<Option<Revocation>, Error> {
    if family_epoch(gate)? == seen {
        return Ok(None);
    }
    let at = gate
        .map(|doc| doc.opt_at("families_revoked_at"))
        .transpose()?
        .flatten()
        .unwrap_or_else(now);
    let reason = gate
        .map(|doc| doc.opt_text("families_revoked_reason"))
        .transpose()?
        .flatten()
        .map_or(FamilyRevocationReason::Revoked, |r| {
            FamilyRevocationReason::parse(&r)
        });
    Ok(Some((at, reason)))
}

fn revoked_by_offline_epoch(session: &Document, seen: i64) -> Result<Option<Revocation>, Error> {
    if offline_family_epoch(session)? == seen {
        return Ok(None);
    }
    let at = session
        .opt_at("offline_families_revoked_at")?
        .unwrap_or_else(now);
    Ok(Some((at, FamilyRevocationReason::SessionEnded)))
}

fn revoked_with_user(
    user: Option<&Document>,
    family: &Document,
) -> Result<Option<Revocation>, Error> {
    let seen = family.int("user_family_epoch")?;
    if let Some(user) = user {
        let kept = user.opt_uuid("families_kept_session")? == Some(family.uuid("session_id")?);
        let kept_from = user
            .opt("families_kept_from", mongodb::bson::Bson::as_i64)?
            .unwrap_or(0);
        if kept && seen >= kept_from {
            return Ok(None);
        }
    }
    revoked_by_epoch(user, seen)
}

pub(super) fn family_from(document: &Document) -> Result<RefreshFamily, Error> {
    let reason = document.opt_text("revoked_reason")?;
    Ok(RefreshFamily {
        family_id: document.uuid("_id")?,
        org_id: document.uuid("org_id")?,
        user_id: document.uuid("user_id")?,
        session_id: document.uuid("session_id")?,
        client_id: document.text("client_id")?,
        offline: document.flag("offline")?,
        context: document.opt_json("context")?,
        scopes: ScopeSet::from_stored(&document.texts("scopes")?),
        created_at: document.at("created_at")?,
        absolute_expires_at: document.at("absolute_expires_at")?,
        revoked_at: document.opt_at("revoked_at")?,
        revoked_reason: reason.as_deref().map(FamilyRevocationReason::parse),
    })
}

pub(super) fn token_from(document: &Document) -> Result<RefreshTokenRecord, Error> {
    let created_at = document.at("created_at")?;
    Ok(RefreshTokenRecord {
        family_id: document.uuid("family_id")?,
        generation: i32::try_from(document.int("generation")?).unwrap_or(i32::MAX),
        created_at,
        renewed_at: document.opt_at("renewed_at")?.unwrap_or(created_at),
        idle_expires_at: document.at("idle_expires_at")?,
        used_at: document.opt_at("used_at")?,
    })
}

fn garbage_at(absolute_expires_at: DateTime<Utc>) -> DateTime<Utc> {
    absolute_expires_at + FAMILY_RETENTION
}

pub(super) fn resolve_family(
    family_doc: &Document,
    session_doc: Option<&Document>,
    user_doc: Option<&Document>,
    org_doc: Option<&Document>,
    activity_doc: Option<&Document>,
    client_epoch_doc: Option<&Document>,
) -> Result<Option<FamilyStatus>, Error> {
    let Some(session_doc) = session_doc else {
        return Ok(None);
    };
    let Some(session) = resolve_session(session_doc, user_doc, org_doc, activity_doc)? else {
        return Ok(None);
    };
    let mut family = family_from(family_doc)?;
    if family.revoked_at.is_none() {
        let mut gates = vec![
            revoked_by_epoch(client_epoch_doc, family_doc.int("client_family_epoch")?)?,
            revoked_with_user(user_doc, family_doc)?,
            revoked_by_epoch(org_doc, family_doc.int("org_family_epoch")?)?,
            revoked_by_epoch(activity_doc, family_doc.int("member_family_epoch")?)?,
        ];
        if family.offline {
            let seen = family_doc
                .opt("offline_family_epoch", mongodb::bson::Bson::as_i64)?
                .unwrap_or(0);
            gates.push(revoked_by_offline_epoch(session_doc, seen)?);
        } else {
            let seen = family_doc.int("session_family_epoch")?;
            gates.push(revoked_by_epoch(Some(session_doc), seen)?);
        }
        if let Some((at, reason)) = gates.into_iter().flatten().min_by_key(|(at, _)| *at) {
            family.revoked_at = Some(at);
            family.revoked_reason = Some(reason);
        }
    }
    Ok(Some(FamilyStatus {
        family,
        session: Some(session.life()),
    }))
}

pub(crate) struct LoadedFamily {
    pub(crate) doc: Document,
    pub(crate) status: FamilyStatus,
}

/// Resolve a refresh family against its 5 parent gates using `linearizable`
/// reads (without re-reading `REFRESH_FAMILIES` itself).
async fn resolve_gates_linearizable(
    db: &Db,
    family_doc: &Document,
) -> Result<Option<FamilyStatus>, Error> {
    let (org_id, user_id, session_id) = (
        family_doc.uuid("org_id")?,
        family_doc.uuid("user_id")?,
        family_doc.uuid("session_id")?,
    );
    let client_hash = hashed(&[&family_doc.text("client_id")?]);
    let mem_id = member_id(org_id, user_id);
    let (session_doc, user_doc, org_doc, activity_doc, client_epoch_doc) = tokio::try_join!(
        db.authorizing_read(SESSIONS, uuid(session_id)),
        db.authorizing_read(USERS, uuid(user_id)),
        db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
        db.authorizing_read(SESSION_ACTIVITY, mem_id.as_str()),
        db.authorizing_read(CLIENT_FAMILY_EPOCHS, client_hash.as_str()),
    )?;
    resolve_family(
        family_doc,
        session_doc.as_ref(),
        user_doc.as_ref(),
        org_doc.as_ref(),
        activity_doc.as_ref(),
        client_epoch_doc.as_ref(),
    )
}

/// Load a refresh family and all its parent gates with `linearizable` reads.
pub(crate) async fn load_family_linearizable(
    db: &Db,
    family_id: Uuid,
) -> Result<Option<LoadedFamily>, Error> {
    let Some(family_doc): Option<Document> = db
        .authorizing_read(REFRESH_FAMILIES, uuid(family_id))
        .await?
    else {
        return Ok(None);
    };
    let Some(status) = resolve_gates_linearizable(db, &family_doc).await? else {
        return Ok(None);
    };
    Ok(Some(LoadedFamily {
        doc: family_doc,
        status,
    }))
}

async fn load_family_in_tx(
    tx: &mut Tx,
    family_id: Uuid,
) -> Result<Option<LoadedFamily>, crate::TxError> {
    let Some(family_doc) = tx
        .find(REFRESH_FAMILIES, doc! { "_id": uuid(family_id) })
        .await?
    else {
        return Ok(None);
    };
    let (org_id, user_id, session_id) = (
        family_doc.uuid("org_id")?,
        family_doc.uuid("user_id")?,
        family_doc.uuid("session_id")?,
    );
    let client_hash = hashed(&[&family_doc.text("client_id")?]);
    let mem_id = member_id(org_id, user_id);
    let session_doc = tx.find(SESSIONS, doc! { "_id": uuid(session_id) }).await?;
    let user_doc = tx.find(USERS, doc! { "_id": uuid(user_id) }).await?;
    let org_doc = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
    let activity_doc = tx.find(SESSION_ACTIVITY, doc! { "_id": &mem_id }).await?;
    let client_epoch_doc = tx
        .find(CLIENT_FAMILY_EPOCHS, doc! { "_id": &client_hash })
        .await?;
    let Some(status) = resolve_family(
        &family_doc,
        session_doc.as_ref(),
        user_doc.as_ref(),
        org_doc.as_ref(),
        activity_doc.as_ref(),
        client_epoch_doc.as_ref(),
    )?
    else {
        return Ok(None);
    };
    Ok(Some(LoadedFamily {
        doc: family_doc,
        status,
    }))
}

/// Stamp `revoked_at` on refresh families in `scope` older than the gate epoch.
pub(crate) async fn stamp_revoked_families(
    db: &Db,
    scope: &FamilyRevokeScope,
) -> Result<u64, Error> {
    let (filter, seen_field, epoch, at, reason, kept) = match scope {
        FamilyRevokeScope::Session(session_id) => {
            let gate: Option<Document> = db.authorizing_read(SESSIONS, uuid(*session_id)).await?;
            let Some((at, reason)) = revoked_by_epoch(gate.as_ref(), 0)? else {
                return Ok(0);
            };
            (
                doc! { "session_id": uuid(*session_id), "revoked_at": null, "offline": false },
                "session_family_epoch",
                family_epoch(gate.as_ref())?,
                at,
                reason,
                None,
            )
        }
        FamilyRevokeScope::OfflineSession(session_id) => {
            let Some(gate): Option<Document> =
                db.authorizing_read(SESSIONS, uuid(*session_id)).await?
            else {
                return Ok(0);
            };
            let Some((at, reason)) = revoked_by_offline_epoch(&gate, 0)? else {
                return Ok(0);
            };
            (
                doc! { "session_id": uuid(*session_id), "revoked_at": null, "offline": true },
                "offline_family_epoch",
                offline_family_epoch(&gate)?,
                at,
                reason,
                None,
            )
        }
        FamilyRevokeScope::Client(client_id) => {
            let hash = hashed(&[client_id]);
            let gate: Option<Document> = db
                .authorizing_read(CLIENT_FAMILY_EPOCHS, hash.as_str())
                .await?;
            let Some((at, reason)) = revoked_by_epoch(gate.as_ref(), 0)? else {
                return Ok(0);
            };
            (
                doc! { "client_id": client_id, "revoked_at": null },
                "client_family_epoch",
                family_epoch(gate.as_ref())?,
                at,
                reason,
                None,
            )
        }
        FamilyRevokeScope::User(user_id) => {
            let Some(gate): Option<Document> = db.authorizing_read(USERS, uuid(*user_id)).await?
            else {
                return Ok(0);
            };
            let Some((at, reason)) = revoked_by_epoch(Some(&gate), 0)? else {
                return Ok(0);
            };
            let kept_session = gate.opt_uuid("families_kept_session")?;
            let kept_from = gate
                .opt("families_kept_from", mongodb::bson::Bson::as_i64)?
                .unwrap_or(0);
            (
                doc! { "user_id": uuid(*user_id), "revoked_at": null },
                "user_family_epoch",
                family_epoch(Some(&gate))?,
                at,
                reason,
                kept_session.map(|sid| (sid, kept_from)),
            )
        }
        FamilyRevokeScope::Org(org_id) => {
            let Some(gate): Option<Document> =
                db.authorizing_read(ORGANIZATIONS, uuid(*org_id)).await?
            else {
                return Ok(0);
            };
            let Some((at, reason)) = revoked_by_epoch(Some(&gate), 0)? else {
                return Ok(0);
            };
            (
                doc! { "org_id": uuid(*org_id), "revoked_at": null },
                "org_family_epoch",
                family_epoch(Some(&gate))?,
                at,
                reason,
                None,
            )
        }
        FamilyRevokeScope::OrgMember(org_id, user_id) => {
            let id = member_id(*org_id, *user_id);
            let Some(gate): Option<Document> =
                db.authorizing_read(SESSION_ACTIVITY, id.as_str()).await?
            else {
                return Ok(0);
            };
            let Some((at, reason)) = revoked_by_epoch(Some(&gate), 0)? else {
                return Ok(0);
            };
            (
                doc! { "org_id": uuid(*org_id), "user_id": uuid(*user_id), "revoked_at": null },
                "member_family_epoch",
                family_epoch(Some(&gate))?,
                at,
                reason,
                None,
            )
        }
    };
    let mut filter = filter;
    filter.insert(seen_field, doc! { "$lt": epoch });
    let projection = if kept.is_some() {
        doc! { "_id": 1, "session_id": 1, seen_field: 1 }
    } else {
        doc! { "_id": 1 }
    };
    let mut cursor = db
        .collection::<Document>(REFRESH_FAMILIES)
        .find(filter)
        .projection(projection)
        .await
        .map_err(db_error)?;
    let mut stamped = 0_u64;
    let mut batch = Vec::with_capacity(CHUNK);
    while let Some(doc) = cursor.try_next().await.map_err(db_error)? {
        if let Some((kept_session, kept_from)) = kept {
            if doc.uuid("session_id")? == kept_session && doc.int(seen_field)? >= kept_from {
                continue;
            }
        }
        batch.push(doc.uuid("_id")?);
        if batch.len() >= CHUNK {
            stamped += stamp_family_batch(db, &batch, seen_field, epoch, at, reason).await?;
            batch.clear();
        }
    }
    if !batch.is_empty() {
        stamped += stamp_family_batch(db, &batch, seen_field, epoch, at, reason).await?;
    }
    Ok(stamped)
}

async fn stamp_family_batch(
    db: &Db,
    ids: &[Uuid],
    seen_field: &str,
    epoch: i64,
    at: DateTime<Utc>,
    reason: FamilyRevocationReason,
) -> Result<u64, Error> {
    let updated = db
        .collection::<Document>(REFRESH_FAMILIES)
        .update_many(
            doc! {
                "_id": { "$in": uuids(ids.iter().copied()) },
                "revoked_at": null,
                seen_field: { "$lt": epoch },
            },
            doc! {
                "$set": {
                    "revoked_at": micros(at),
                    "revoked_reason": reason.as_str(),
                },
                "$inc": { "rev": 1_i64 },
            },
        )
        .await
        .map_err(db_error)?;
    Ok(updated.modified_count)
}

/// End every family of `client_id`, by its epoch: those of any number of
/// tokens in one write.
async fn end_client_families(
    tx: &mut Tx,
    client_id: &str,
    at: DateTime<Utc>,
    reason: FamilyRevocationReason,
) -> Result<(), TxError> {
    let id = hashed(&[client_id]);
    let found = tx.find(CLIENT_FAMILY_EPOCHS, doc! { "_id": &id }).await?;
    let ended = doc! {
        "family_epoch": family_epoch(found.as_ref())? + 1,
        "families_revoked_at": micros(at),
        "families_revoked_reason": reason.as_str(),
    };
    if found.is_some() {
        let ended = doc! { "$set": ended, "$inc": { "rev": 1_i64 } };
        tx.update(CLIENT_FAMILY_EPOCHS, &id, ended).await?;
        return Ok(());
    }
    let mut first = doc! { "_id": &id, "rev": 1_i64 };
    first.extend(ended);
    tx.insert_missing(CLIENT_FAMILY_EPOCHS, first).await
}

/// Revoke every family of `client_id` in the transaction that deletes it. The
/// job, for the caller to start, marks each family.
pub(super) async fn revoke_client_families_in_tx(
    tx: &mut Tx,
    client_id: &str,
) -> Result<Pending, TxError> {
    end_client_families(tx, client_id, now(), FamilyRevocationReason::Revoked).await?;
    let scope = FamilyRevokeScope::Client(client_id.to_string());
    Job::RevokeFamilies(scope).leave_or_replace(tx).await
}

/// Revoke every family in `scope` by advancing the gate epoch and stamping.
pub(crate) async fn revoke_families_in_scope(
    db: &Db,
    scope: FamilyRevokeScope,
    reason: FamilyRevocationReason,
) -> Result<u64, Error> {
    let moved = transaction!(db, |tx| {
        let at = now();
        let existed = match &scope {
            FamilyRevokeScope::Session(session_id) => {
                let Some(session) = tx.find(SESSIONS, doc! { "_id": uuid(*session_id) }).await?
                else {
                    return Ok(false);
                };
                let next_epoch = family_epoch(Some(&session))? + 1;
                tx.update(
                    SESSIONS,
                    uuid(*session_id),
                    doc! {
                        "$set": {
                            "family_epoch": next_epoch,
                            "families_revoked_at": micros(at),
                            "families_revoked_reason": reason.as_str(),
                        },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
                true
            }
            FamilyRevokeScope::OfflineSession(session_id) => {
                let Some(session) = tx.find(SESSIONS, doc! { "_id": uuid(*session_id) }).await?
                else {
                    return Ok(false);
                };
                let next_epoch = offline_family_epoch(&session)? + 1;
                tx.update(
                    SESSIONS,
                    uuid(*session_id),
                    doc! {
                        "$set": {
                            "offline_family_epoch": next_epoch,
                            "offline_families_revoked_at": micros(at),
                        },
                        "$inc": { "rev": 1_i64 },
                    },
                )
                .await?;
                true
            }
            FamilyRevokeScope::Client(client_id) => {
                end_client_families(tx, client_id, at, reason).await?;
                true
            }
            FamilyRevokeScope::User(_)
            | FamilyRevokeScope::Org(_)
            | FamilyRevokeScope::OrgMember(_, _) => {
                return Err(Error::Database(
                    "user and organization family revocations advance their own gate".into(),
                )
                .into());
            }
        };
        if existed {
            Job::RevokeFamilies(scope.clone())
                .leave_or_replace(tx)
                .await?;
        }
        Ok(existed)
    })?;
    if !moved {
        return Ok(0);
    }
    stamp_revoked_families(db, &scope).await
}

/// Deny `jti` until `expires_at`. Returns `true` when newly inserted (`false`
/// if already denied).
pub(crate) async fn deny_jti(
    db: &Db,
    jti: Uuid,
    org_id: Uuid,
    expires_at: DateTime<Utc>,
) -> Result<bool, Error> {
    let doc = doc! {
        "_id": uuid(jti),
        "org_id": uuid(org_id),
        "expires_at": micros(expires_at),
        "ttl": date(expires_at + DENY_RETENTION),
    };
    match db
        .collection::<Document>(REVOKED_ACCESS_TOKENS)
        .insert_one(doc)
        .await
    {
        Ok(_) => Ok(true),
        Err(e) if is_duplicate(&e) => Ok(false),
        Err(e) => Err(db_error(e)),
    }
}

impl MongoRefreshTokenStore {
    async fn use_token(
        &self,
        presented_hash: &str,
        next_hash: Option<&str>,
        rule: &RefreshRule,
        audit_event: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        // Prepared outside transaction! so retries reuse the same event_id.
        let audit_parts = audit_event.map(audit::new_event);
        let audit_id = audit_parts.as_ref().map(|(ev, _)| ev.event_id);
        let audit_doc = audit_parts.map(|(_, doc)| doc);
        let (outcome, rotated_doc) = transaction!(&self.db, |tx| {
            let Some(token_doc) = tx
                .find(REFRESH_TOKENS, doc! { "_id": presented_hash })
                .await?
            else {
                return Ok((RefreshExchange::Unknown, None));
            };
            let token = token_from(&token_doc)?;
            let Some(loaded) = load_family_in_tx(tx, token.family_id).await? else {
                return Ok((RefreshExchange::Unknown, None));
            };
            let FamilyStatus {
                mut family,
                session,
            } = loaded.status;
            // Serialize all concurrent rotations/revocations on this family.
            tx.touch(REFRESH_FAMILIES, uuid(family.family_id)).await?;
            let at = now();
            match evaluate_refresh(&family, &token, session.as_ref(), rule, at) {
                RefreshDecision::Rotate {
                    next_idle_expires_at,
                } => {
                    let generation = match next_hash {
                        None => {
                            tx.update(
                                REFRESH_TOKENS,
                                presented_hash,
                                doc! {
                                    "$set": {
                                        "idle_expires_at": micros(next_idle_expires_at),
                                        "renewed_at": micros(at),
                                    }
                                },
                            )
                            .await?;
                            token.generation
                        }
                        Some(next_hash) => {
                            let generation = token.generation + 1;
                            tx.update(
                                REFRESH_TOKENS,
                                presented_hash,
                                doc! { "$set": { "used_at": micros(at) } },
                            )
                            .await?;
                            let taken =
                                || Error::Database("the next refresh token is taken".into());
                            tx.insert_new(
                                REFRESH_TOKENS,
                                doc! {
                                    "_id": next_hash,
                                    "family_id": uuid(family.family_id),
                                    "org_id": uuid(family.org_id),
                                    "user_id": uuid(family.user_id),
                                    "generation": i64::from(generation),
                                    "created_at": micros(at),
                                    "renewed_at": micros(at),
                                    "idle_expires_at": micros(next_idle_expires_at),
                                    "used_at": null,
                                    "ttl": date(garbage_at(family.absolute_expires_at)),
                                },
                                taken,
                            )
                            .await?;
                            generation
                        }
                    };
                    if let Some(doc) = &audit_doc {
                        tx.insert_missing(AUDIT_EVENTS, doc.clone()).await?;
                    }
                    Ok((
                        RefreshExchange::Rotated {
                            family,
                            generation,
                            next_idle_expires_at,
                        },
                        Some(loaded.doc),
                    ))
                }
                RefreshDecision::Reject(rejection) => {
                    if let Some(reason) = rejection.revokes_family() {
                        if loaded.doc.opt_at("revoked_at")?.is_none() {
                            tx.update(
                                REFRESH_FAMILIES,
                                uuid(family.family_id),
                                doc! {
                                    "$set": {
                                        "revoked_at": micros(at),
                                        "revoked_reason": reason.as_str(),
                                    }
                                },
                            )
                            .await?;
                            family.revoked_at = Some(at);
                            family.revoked_reason = Some(reason);
                        }
                    }
                    Ok((RefreshExchange::Rejected { family, rejection }, None))
                }
            }
        })?;

        // Post-commit linearizable check of the 5 parent gates ONLY (without
        // re-reading REFRESH_FAMILIES.revoked_at, which was already serialized
        // via tx.touch): catches a concurrent revocation or deletion on
        // organizations, users, sessions, session_activity, or
        // client_family_epochs while preserving this winning rotation if a
        // later replay revokes the family after our commit.
        let (family, generation, next_idle_expires_at, family_doc) = match (outcome, rotated_doc) {
            (
                RefreshExchange::Rotated {
                    family,
                    generation,
                    next_idle_expires_at,
                },
                Some(family_doc),
            ) => (family, generation, next_idle_expires_at, family_doc),
            (other, _) => return Ok(other),
        };
        let Some(after) = resolve_gates_linearizable(&self.db, &family_doc).await? else {
            delete_audit_best_effort(&self.db, audit_id).await;
            return Ok(RefreshExchange::Unknown);
        };
        if after.family.revoked_at.is_some() {
            delete_audit_best_effort(&self.db, audit_id).await;
            return Ok(RefreshExchange::Rejected {
                family: after.family,
                rejection: RefreshRejection::FamilyRevoked,
            });
        }
        if !after.family.offline
            && after
                .session
                .as_ref()
                .is_none_or(|s| s.revoked_at.is_some())
        {
            delete_audit_best_effort(&self.db, audit_id).await;
            self.revoke_family(family.family_id, FamilyRevocationReason::SessionEnded)
                .await?;
            let mut revoked_family = after.family;
            revoked_family.revoked_at = Some(now());
            revoked_family.revoked_reason = Some(FamilyRevocationReason::SessionEnded);
            return Ok(RefreshExchange::Rejected {
                family: revoked_family,
                rejection: RefreshRejection::SessionEnded,
            });
        }
        Ok(RefreshExchange::Rotated {
            family,
            generation,
            next_idle_expires_at,
        })
    }
}

async fn delete_audit_best_effort(db: &Db, event_id: Option<Uuid>) {
    if let Some(id) = event_id {
        let _ = db
            .collection::<Document>(AUDIT_EVENTS)
            .delete_one(doc! { "_id": uuid(id) })
            .await;
    }
}

#[async_trait]
impl RefreshTokenStore for MongoRefreshTokenStore {
    #[tracing::instrument(skip(self, new, first_token_hash), fields(org_id = %new.org_id, user_id = %new.user_id))]
    async fn create_family(
        &self,
        new: NewRefreshFamily,
        first_token_hash: &str,
        first_idle_expires_at: DateTime<Utc>,
    ) -> Result<RefreshFamily, Error> {
        let family_id = Uuid::now_v7();
        let client_hash = hashed(&[&new.client_id]);
        let mem_id = member_id(new.org_id, new.user_id);
        let context = new.context.as_ref().map(json).transpose()?;
        let scopes = new.scopes.to_stored();
        let garbage = garbage_at(new.absolute_expires_at);
        let created = transaction!(&self.db, |tx| {
            let (Some(session), Some(user), Some(org)) = (
                tx.find(SESSIONS, doc! { "_id": uuid(new.session_id) })
                    .await?,
                tx.find(USERS, doc! { "_id": uuid(new.user_id) }).await?,
                tx.find(ORGANIZATIONS, doc! { "_id": uuid(new.org_id) })
                    .await?,
            ) else {
                return Err(Error::Database(
                    "a refresh family needs an existing session, user and organization".into(),
                )
                .into());
            };
            if session.uuid("org_id")? != new.org_id || session.uuid("user_id")? != new.user_id {
                return Err(Error::Database(
                    "the session does not belong to that user and organization".into(),
                )
                .into());
            }
            let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &mem_id }).await?;
            let client_epoch = tx
                .find(CLIENT_FAMILY_EPOCHS, doc! { "_id": &client_hash })
                .await?;
            let created_at = now();
            let family_doc = doc! {
                "_id": uuid(family_id),
                "org_id": uuid(new.org_id),
                "user_id": uuid(new.user_id),
                "session_id": uuid(new.session_id),
                "client_id": &new.client_id,
                "offline": new.offline,
                "context": &context,
                "scopes": &scopes,
                "created_at": micros(created_at),
                "absolute_expires_at": micros(new.absolute_expires_at),
                "revoked_at": null,
                "revoked_reason": null,
                "dpop_jkt": null,
                "tls_x5t_s256": null,
                "session_family_epoch": family_epoch(Some(&session))?,
                "offline_family_epoch": offline_family_epoch(&session)?,
                "client_family_epoch": family_epoch(client_epoch.as_ref())?,
                "user_family_epoch": family_epoch(Some(&user))?,
                "org_family_epoch": family_epoch(Some(&org))?,
                "member_family_epoch": family_epoch(activity.as_ref())?,
                "rev": 0_i64,
                "ttl": date(garbage),
            };
            let token_doc = doc! {
                "_id": first_token_hash,
                "family_id": uuid(family_id),
                "org_id": uuid(new.org_id),
                "user_id": uuid(new.user_id),
                "generation": 1_i64,
                "created_at": micros(created_at),
                "renewed_at": micros(created_at),
                "idle_expires_at": micros(first_idle_expires_at),
                "used_at": null,
                "ttl": date(garbage),
            };
            let taken = || Error::Database("the refresh token is taken".into());
            tx.insert_new(REFRESH_FAMILIES, family_doc.clone(), taken)
                .await?;
            tx.insert_new(REFRESH_TOKENS, token_doc, taken).await?;
            // Serialize with concurrent session deletion/revocation and keep the
            // session alive in TTL as long as any offline family needs it.
            let mut session_update = doc! { "$inc": { "rev": 1_i64 } };
            if let Ok(session_ttl) = session.get_datetime("ttl") {
                if session_ttl.timestamp_millis() < garbage.timestamp_millis() {
                    session_update.insert("$set", doc! { "ttl": date(garbage) });
                }
            }
            tx.update(SESSIONS, uuid(new.session_id), session_update)
                .await?;
            Ok(family_from(&family_doc)?)
        })?;
        // Post-commit linearizable parent check without touching organizations/users.
        if load_family_linearizable(&self.db, family_id)
            .await?
            .is_none()
        {
            return Err(Error::Database(
                "the organization, user or session is no longer available".into(),
            ));
        }
        Ok(created)
    }

    #[tracing::instrument(skip_all)]
    async fn exchange(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, Some(next_hash), rule, None)
            .await
    }

    #[tracing::instrument(skip_all)]
    async fn renew(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, None, rule, None).await
    }

    #[tracing::instrument(skip_all)]
    async fn inspect(
        &self,
        token_hash: &str,
    ) -> Result<Option<(FamilyStatus, RefreshTokenRecord)>, Error> {
        Ok(self
            .inspect_bound(token_hash)
            .await?
            .map(|inspected| (inspected.status, inspected.token)))
    }

    #[tracing::instrument(skip(self), fields(%family_id))]
    async fn family_status(&self, family_id: Uuid) -> Result<Option<FamilyStatus>, Error> {
        Ok(load_family_linearizable(&self.db, family_id)
            .await?
            .map(|loaded| loaded.status))
    }

    #[tracing::instrument(skip(self), fields(%family_id))]
    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<bool, Error> {
        transaction!(&self.db, |tx| {
            let Some(loaded) = load_family_in_tx(tx, family_id).await? else {
                return Ok(false);
            };
            if loaded.status.family.revoked_at.is_some() {
                return Ok(false);
            }
            tx.update(
                REFRESH_FAMILIES,
                uuid(family_id),
                doc! {
                    "$set": {
                        "revoked_at": micros(now()),
                        "revoked_reason": reason.as_str(),
                    },
                    "$inc": { "rev": 1_i64 },
                },
            )
            .await?;
            Ok(true)
        })
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn revoke_families_for_session(
        &self,
        session_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<u64, Error> {
        revoke_families_in_scope(&self.db, FamilyRevokeScope::Session(session_id), reason).await
    }
}

#[async_trait]
impl AccessTokenDenylist for MongoRefreshTokenStore {
    #[tracing::instrument(skip(self), fields(%jti, %org_id))]
    async fn deny(&self, jti: Uuid, org_id: Uuid, expires_at: DateTime<Utc>) -> Result<(), Error> {
        let org: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        if org.is_none() {
            return Err(Error::Database("the organization does not exist".into()));
        }
        deny_jti(&self.db, jti, org_id, expires_at).await?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%jti))]
    async fn is_denied(&self, jti: Uuid) -> Result<bool, Error> {
        let found: Option<Document> = self
            .db
            .authorizing_read(REVOKED_ACCESS_TOKENS, uuid(jti))
            .await?;
        Ok(found.is_some())
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let deleted = self
            .db
            .collection::<Document>(REVOKED_ACCESS_TOKENS)
            .delete_many(doc! {
                "ttl": { "$lte": date(before + DENY_RETENTION) },
                "expires_at": { "$lte": micros(before) },
            })
            .await
            .map_err(db_error)?;
        Ok(deleted.deleted_count)
    }
}

#[async_trait]
impl RefreshTokenStorage for MongoRefreshTokenStore {
    #[tracing::instrument(skip(self))]
    async fn revoke_families_for_client(&self, client_id: &str) -> Result<u64, Error> {
        revoke_families_in_scope(
            &self.db,
            FamilyRevokeScope::Client(client_id.to_string()),
            FamilyRevocationReason::Revoked,
        )
        .await
    }

    #[tracing::instrument(skip(self, except_session), fields(%user_id))]
    async fn revoke_families_for_user(
        &self,
        user_id: Uuid,
        except_session: Option<Uuid>,
    ) -> Result<(), Error> {
        let scope = FamilyRevokeScope::User(user_id);
        let moved = transaction!(&self.db, |tx| {
            let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                return Ok(false);
            };
            let current_epoch = family_epoch(Some(&user))?;
            let next_epoch = current_epoch + 1;
            let at = micros(now());
            let mut set = doc! {
                "family_epoch": next_epoch,
                "families_revoked_at": at,
                "families_revoked_reason": FamilyRevocationReason::Revoked.as_str(),
            };
            let update = match except_session {
                None => doc! {
                    "$set": set,
                    "$unset": { "families_kept_session": "", "families_kept_from": "" },
                    "$inc": { "rev": 1_i64 },
                },
                Some(kept) => {
                    if user.opt_uuid("families_kept_session")? != Some(kept) {
                        set.insert("families_kept_session", uuid(kept));
                        set.insert("families_kept_from", current_epoch);
                    }
                    doc! {
                        "$set": set,
                        "$inc": { "rev": 1_i64 },
                    }
                }
            };
            tx.update(USERS, uuid(user_id), update).await?;
            Job::RevokeFamilies(scope.clone())
                .leave_or_replace(tx)
                .await?;
            Ok(true)
        })?;
        if moved {
            let _ = stamp_revoked_families(&self.db, &scope).await?;
        }
        Ok(())
    }

    #[tracing::instrument(skip(self, reason), fields(%org_id, ?user_id))]
    async fn revoke_families_in_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
        reason: FamilyRevocationReason,
    ) -> Result<(), Error> {
        let scope = match user_id {
            None => FamilyRevokeScope::Org(org_id),
            Some(user_id) => FamilyRevokeScope::OrgMember(org_id, user_id),
        };
        let moved = transaction!(&self.db, |tx| {
            let at = micros(now());
            let existed = match user_id {
                None => {
                    let Some(org) = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?
                    else {
                        return Ok(false);
                    };
                    let next_epoch = family_epoch(Some(&org))? + 1;
                    tx.update(
                        ORGANIZATIONS,
                        uuid(org_id),
                        doc! {
                            "$set": {
                                "family_epoch": next_epoch,
                                "families_revoked_at": at,
                                "families_revoked_reason": reason.as_str(),
                            },
                            "$inc": { "rev": 1_i64 },
                        },
                    )
                    .await?;
                    true
                }
                Some(user_id) => {
                    if tx
                        .find(ORGANIZATIONS, doc! { "_id": uuid(org_id) })
                        .await?
                        .is_none()
                        || !tx.touch(USERS, uuid(user_id)).await?
                    {
                        return Ok(false);
                    }
                    let id = member_id(org_id, user_id);
                    let existing = tx.find(SESSION_ACTIVITY, doc! { "_id": &id }).await?;
                    let next_epoch = family_epoch(existing.as_ref())? + 1;
                    if existing.is_some() {
                        tx.update(
                            SESSION_ACTIVITY,
                            &id,
                            doc! {
                                "$set": {
                                    "family_epoch": next_epoch,
                                    "families_revoked_at": at,
                                    "families_revoked_reason": reason.as_str(),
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
                                "session_epoch": 0_i64,
                                "family_epoch": next_epoch,
                                "families_revoked_at": at,
                                "families_revoked_reason": reason.as_str(),
                                "rev": 1_i64,
                            },
                        )
                        .await?;
                    }
                    true
                }
            };
            if existed {
                Job::RevokeFamilies(scope.clone())
                    .leave_or_replace(tx)
                    .await?;
            }
            Ok(existed)
        })?;
        if moved {
            let _ = stamp_revoked_families(&self.db, &scope).await?;
        }
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%client_id))]
    async fn client_org(&self, client_id: Uuid) -> Result<Option<Uuid>, Error> {
        let found: Option<Document> = self.db.authorizing_read(CLIENTS, uuid(client_id)).await?;
        let Some(found) = in_live_org(&self.db, found).await? else {
            return Ok(None);
        };
        found.uuid("org_id").map(Some)
    }

    #[tracing::instrument(skip_all)]
    async fn inspect_bound(
        &self,
        token_hash: &str,
    ) -> Result<Option<InspectedRefreshToken>, Error> {
        let Some(token_doc): Option<Document> =
            self.db.authorizing_read(REFRESH_TOKENS, token_hash).await?
        else {
            return Ok(None);
        };
        let token = token_from(&token_doc)?;
        let Some(loaded) = load_family_linearizable(&self.db, token.family_id).await? else {
            return Ok(None);
        };
        Ok(Some(InspectedRefreshToken {
            status: loaded.status,
            token,
            dpop_jkt: loaded.doc.opt_text("dpop_jkt")?,
            tls_x5t_s256: loaded.doc.opt_text("tls_x5t_s256")?,
        }))
    }

    #[tracing::instrument(skip_all)]
    async fn exchange_recording(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, Some(next_hash), rule, audit)
            .await
    }

    #[tracing::instrument(skip_all)]
    async fn renew_recording(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, None, rule, audit).await
    }
}
