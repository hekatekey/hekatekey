//! Refresh families, their tokens, and the access-token denylist.
//!
//! A family is found through its tokens, so one read of the family decides
//! for all of them. Like a session (see `session`), it remembers two epochs
//! from just before it was created, its session's and its client's: revoking
//! all families of either moves the epoch, and stamping each one follows. It
//! also remembers the epochs of its user, its organization and the two
//! together, which are compared only when it is read.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use futures_util::{stream, StreamExt, TryStreamExt};
use hekatekey_core::Error;
use hekatekey_identity::audit::NewAuditEvent;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::refresh::{
    evaluate_refresh, AccessTokenDenylist, FamilyRevocationReason, FamilyStatus, NewRefreshFamily,
    RefreshDecision, RefreshExchange, RefreshFamily, RefreshRule, RefreshTokenRecord,
    RefreshTokenStore,
};
use hekatekey_identity::storage::{InspectedRefreshToken, RefreshTokenStorage};
use uuid::Uuid;

use super::audit::audit_item;
use super::client::api_key;
use super::session::{self, session_key, session_pk};
use super::{
    activity_key, change_once, get_array, in_live_org, lost_race, now, opt_from_json, org_is_live,
    org_key, put_once, to_json, user_key, MAX_RACES,
};
use crate::item::{Item, TTL};
use crate::key::{hashed, Key};
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};
use crate::work::{self, Job};

/// Families stamped at the same time by one walk.
const CONCURRENCY: usize = 16;
/// A client's families are listed in this many partitions: every sign-in to
/// the server itself makes a family of the same client.
pub(crate) const SHARDS: u8 = 8;

store! {
    /// Refresh families and the access-token denylist.
    DynamoRefreshTokenStore
}

pub(crate) fn family_key(family_id: Uuid) -> Key {
    Key::meta(format!("FAMILY#{family_id}"))
}
fn token_key(token_hash: &str) -> Key {
    Key::meta(format!("RT#{token_hash}"))
}
pub(crate) fn denied_key(jti: Uuid) -> Key {
    Key::meta(format!("DENY#{jti}"))
}
/// The epoch of a client's families. Not on the client: a client known by
/// its metadata document, or the server itself, has no item.
fn client_epoch_key(client_hash: &str) -> Key {
    Key::meta(format!("CLIENTFAMILIES#{client_hash}"))
}
pub(crate) fn client_families_pk(client_hash: &str, shard: u8) -> String {
    format!("CLIENTFAMILIES#{client_hash}#{shard}")
}

/// Whose families to revoke.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Scope {
    /// Those of a session that end with it.
    Session(Uuid),
    /// Those of a client, by the hash of its id.
    Client(String),
}

impl Scope {
    /// The item with the epoch, and the family attribute compared to it.
    fn gate(&self) -> (Key, &'static str) {
        match self {
            Scope::Session(id) => (session_key(*id), "session_family_epoch"),
            Scope::Client(hash) => (client_epoch_key(hash), "client_family_epoch"),
        }
    }
}

fn epoch(gate: Option<&Item>) -> Result<i64, Error> {
    Ok(match gate {
        Some(item) => item.opt_int("family_epoch")?.unwrap_or(0),
        None => 0,
    })
}

type Revocation = (DateTime<Utc>, FamilyRevocationReason);

/// The revocation a gate records, if its epoch is past the family's.
fn revoked_by(gate: Option<&Item>, seen: i64) -> Result<Option<Revocation>, Error> {
    if epoch(gate)? == seen {
        return Ok(None);
    }
    let time = match gate {
        Some(item) => item.opt_time("families_revoked_at")?,
        None => None,
    };
    let reason = match gate {
        Some(item) => item.opt_str("families_revoked_reason")?,
        None => None,
    };
    let reason = reason.map_or(
        FamilyRevocationReason::Revoked,
        FamilyRevocationReason::parse,
    );
    Ok(Some((time.unwrap_or_else(now), reason)))
}

/// The revocation of all the user's families, if it includes `family`. The
/// families of a kept session stay, unless an earlier revocation, which did
/// not keep it, had already ended them.
fn revoked_with_user(user: Option<&Item>, family: &Item) -> Result<Option<Revocation>, Error> {
    let seen = family.int("user_family_epoch")?;
    if let Some(user) = user {
        let kept = user.opt_uuid("families_kept_session")? == Some(family.uuid("session_id")?);
        if kept && seen >= user.opt_int("families_kept_from")?.unwrap_or(0) {
            return Ok(None);
        }
    }
    revoked_by(user, seen)
}

/// Observed revocation gate epochs when a family was loaded, checked
/// atomically inside `use_token`'s transaction so concurrent epoch-based
/// revocations (including `session_epoch` bumps for non-offline families)
/// cannot race with token rotation.
struct GateEpochs {
    user: i64,
    user_session: i64,
    user_kept_session: Option<Uuid>,
    org: i64,
    org_session: i64,
    member: i64,
    member_session: i64,
    client: i64,
    session: i64,
}

/// A family with everything that decides about it.
struct Loaded {
    item: Item,
    status: FamilyStatus,
    epochs: GateEpochs,
}

fn session_epoch(gate: Option<&Item>) -> Result<i64, Error> {
    Ok(gate
        .map(|item| item.opt_int("session_epoch"))
        .transpose()?
        .flatten()
        .unwrap_or(0))
}

fn with_epoch_attr(expr: Expr, attr: &str, placeholder: &str, expected: i64) -> Expr {
    if expected == 0 {
        expr.and(&format!(
            "attribute_not_exists({attr}) OR {attr} = {placeholder}"
        ))
        .value(placeholder, 0_i64)
    } else {
        expr.and(&format!("{attr} = {placeholder}"))
            .value(placeholder, expected)
    }
}

fn optional_gate_epochs(expected_family: i64, expected_session: Option<i64>) -> Expr {
    match expected_session {
        None => {
            if expected_family == 0 {
                Expr::new(
                    "attribute_not_exists(pk) OR attribute_not_exists(family_epoch) OR family_epoch = :e",
                )
                .value(":e", 0_i64)
            } else {
                Expr::new("attribute_exists(pk) AND family_epoch = :e").value(":e", expected_family)
            }
        }
        Some(expected_session) => {
            if expected_family == 0 && expected_session == 0 {
                Expr::new(
                    "attribute_not_exists(pk) OR ((attribute_not_exists(family_epoch) OR family_epoch = :e) \
                     AND (attribute_not_exists(session_epoch) OR session_epoch = :se))",
                )
                .value(":e", 0_i64)
                .value(":se", 0_i64)
            } else {
                let expr = with_epoch_attr(Expr::exists(), "family_epoch", ":e", expected_family);
                with_epoch_attr(expr, "session_epoch", ":se", expected_session)
            }
        }
    }
}

/// `None` also when its session, user or organization is gone.
async fn load(table: &Table, family_id: Uuid) -> Result<Option<Loaded>, Error> {
    let Some(item) = table.get(family_key(family_id)).await? else {
        return Ok(None);
    };
    let (org_id, user_id) = (item.uuid("org_id")?, item.uuid("user_id")?);
    let client_id = item.str("client_id")?;
    let keys = [
        session_key(item.uuid("session_id")?),
        user_key(user_id),
        org_key(org_id),
        activity_key(org_id, user_id),
        client_epoch_key(&hashed(&[client_id])),
    ];
    let [session, user, org, activity, client] = get_array(table, keys).await?;
    let by_user = revoked_with_user(user.as_ref(), &item)?;
    // Families from before these epochs were kept have seen none move.
    let seen = |name| item.opt_int(name).map(Option::unwrap_or_default);
    let by_org = revoked_by(org.as_ref(), seen("org_family_epoch")?)?;
    let by_member = revoked_by(activity.as_ref(), seen("member_family_epoch")?)?;
    let epochs = GateEpochs {
        user: epoch(user.as_ref())?,
        user_session: session_epoch(user.as_ref())?,
        user_kept_session: user
            .as_ref()
            .map(|u| u.opt_uuid("families_kept_session"))
            .transpose()?
            .flatten(),
        org: epoch(org.as_ref())?,
        org_session: session_epoch(org.as_ref())?,
        member: epoch(activity.as_ref())?,
        member_session: session_epoch(activity.as_ref())?,
        client: epoch(client.as_ref())?,
        session: epoch(session.as_ref())?,
    };
    let Some(session_item) = session else {
        return Ok(None);
    };
    let Some(session) = session::resolve(&session_item, user, org, activity)? else {
        return Ok(None);
    };
    let mut family = family_from(&item)?;
    if family.revoked_at.is_none() {
        let mut gates = vec![revoked_by(
            client.as_ref(),
            item.int("client_family_epoch")?,
        )?];
        gates.extend([by_user, by_org, by_member]);
        if !family.offline {
            let seen = item.int("session_family_epoch")?;
            gates.push(revoked_by(Some(&session_item), seen)?);
        }
        if let Some((at, reason)) = gates.into_iter().flatten().min_by_key(|(at, _)| *at) {
            family.revoked_at = Some(at);
            family.revoked_reason = Some(reason);
        }
    }
    let status = FamilyStatus {
        family,
        session: Some(session.life()),
    };
    Ok(Some(Loaded {
        item,
        status,
        epochs,
    }))
}

fn family_from(item: &Item) -> Result<RefreshFamily, Error> {
    let reason = item.opt_str("revoked_reason")?;
    Ok(RefreshFamily {
        family_id: item.uuid("family_id")?,
        org_id: item.uuid("org_id")?,
        user_id: item.uuid("user_id")?,
        session_id: item.uuid("session_id")?,
        client_id: item.str("client_id")?.to_string(),
        offline: item.flag("is_offline")?,
        context: opt_from_json(item, "context")?,
        scopes: ScopeSet::from_stored(&item.strings("scopes")?),
        created_at: item.time("created_at")?,
        absolute_expires_at: item.time("absolute_expires_at")?,
        revoked_at: item.opt_time("revoked_at")?,
        revoked_reason: reason.map(FamilyRevocationReason::parse),
    })
}

fn token_from(item: &Item) -> Result<RefreshTokenRecord, Error> {
    let created_at = item.time("created_at")?;
    Ok(RefreshTokenRecord {
        family_id: item.uuid("family_id")?,
        generation: i32::try_from(item.int("generation")?).unwrap_or(i32::MAX),
        created_at,
        renewed_at: item.opt_time("renewed_at")?.unwrap_or(created_at),
        idle_expires_at: item.time("idle_expires_at")?,
        used_at: item.opt_time("used_at")?,
    })
}

/// Tokens stay as long as their family: a used one must be recognized when
/// it is replayed.
fn token_item(
    token_hash: &str,
    family: &RefreshFamily,
    generation: i32,
    created_at: DateTime<Utc>,
    idle_expires_at: DateTime<Utc>,
) -> Item {
    Item::new(token_key(token_hash), "refresh_token")
        .with("family_id", family.family_id)
        .with("generation", i64::from(generation))
        .with("created_at", created_at)
        .with("idle_expires_at", idle_expires_at)
        .with_ttl(garbage_at(family.absolute_expires_at))
}

fn garbage_at(absolute_expires_at: DateTime<Utc>) -> DateTime<Utc> {
    absolute_expires_at + Duration::days(1)
}

const LIVE: &str = "attribute_exists(pk) AND attribute_not_exists(revoked_at)";

/// Revoke one family; `false` when it is revoked already, or unknown.
async fn revoke_one(
    table: &Table,
    family_id: Uuid,
    reason: FamilyRevocationReason,
    at: DateTime<Utc>,
) -> Result<bool, Error> {
    let revoked = Expr::new("SET revoked_at = :now, revoked_reason = :reason")
        .value(":now", at)
        .value(":reason", reason.as_str());
    change_once(table, family_key(family_id), revoked, Expr::new(LIVE)).await
}

/// Moves the epoch of a gate, and applies `rest` with it.
fn epoch_moved(reason: FamilyRevocationReason, rest: &str) -> Expr {
    Expr::new(format!(
        "SET family_epoch = if_not_exists(family_epoch, :zero) + :one, \
         families_revoked_at = :now, families_revoked_reason = :reason{rest}"
    ))
    .value(":zero", 0)
    .value(":one", 1)
    .value(":now", now())
    .value(":reason", reason.as_str())
}

/// Revoke the families in `scope`: at once by moving the epoch, then one by
/// one. Returns how many this call revoked.
async fn revoke_all(
    table: &Table,
    scope: Scope,
    reason: FamilyRevocationReason,
) -> Result<u64, Error> {
    let moved = epoch_moved(reason, "");
    let condition = match scope {
        Scope::Session(_) => Some(Expr::exists()),
        Scope::Client(_) => None,
    };
    let mut tx = Tx::new();
    let gate = tx.update(table, scope.gate().0, moved, condition);
    let work = work::enqueue(table, &mut tx, Job::RevokeFamilies(scope));
    match table.commit(tx).await {
        Ok(()) => work::finish(table, &work).await,
        Err(e) if e.failed_at(gate) => Ok(0),
        Err(e) => Err(e.unexpected("revoke refresh families")),
    }
}

/// Stamp the families in `scope` older than its epoch. Returns how many were
/// not revoked before.
pub(crate) async fn stamp_revoked(table: &Table, scope: &Scope) -> Result<u64, Error> {
    let (gate, seen) = scope.gate();
    let gate = table.get(gate).await?;
    let Some((at, reason)) = revoked_by(gate.as_ref(), 0)? else {
        return Ok(0);
    };
    let epoch = epoch(gate.as_ref())?;
    let pointers = match scope {
        Scope::Session(id) => table.query(&session_pk(*id), "FAMILY#").await?,
        Scope::Client(hash) => {
            stream::iter(0..SHARDS)
                .map(|shard| async move {
                    let pk = client_families_pk(hash, shard);
                    table.query(&pk, "FAMILY#").await
                })
                .buffer_unordered(SHARDS.into())
                .try_concat()
                .await?
        }
    };
    let ids = pointers
        .iter()
        .map(|p| p.uuid("family_id"))
        .collect::<Result<Vec<_>, _>>()?;
    let ends_with_session = matches!(scope, Scope::Session(_));
    stream::iter(ids.into_iter().map(|family_id| async move {
        let revoked = Expr::new("SET revoked_at = :at, revoked_reason = :reason")
            .value(":at", at)
            .value(":reason", reason.as_str());
        let mut older = Expr::new(format!("{LIVE} AND {seen} < :epoch")).value(":epoch", epoch);
        if ends_with_session {
            older = older.and("is_offline = :no").value(":no", false);
        }
        let updated = table.update(family_key(family_id), revoked, Some(older));
        Ok::<u64, Error>(u64::from(updated.await?.is_some()))
    }))
    .buffer_unordered(CONCURRENCY)
    .try_fold(0, |total, one| async move { Ok(total + one) })
    .await
}

impl DynamoRefreshTokenStore {
    async fn inspected(&self, token_hash: &str) -> Result<Option<(Item, Loaded)>, Error> {
        let Some(token) = self.table.get(token_key(token_hash)).await? else {
            return Ok(None);
        };
        let family = load(&self.table, token.uuid("family_id")?).await?;
        Ok(family.map(|family| (token, family)))
    }

    /// Exchange a token for `next_hash`, or without it renew the token. The
    /// token is marked used on condition that it was not, so of two at once
    /// one rotates; the other reads it again, now as used, and the family is
    /// revoked.
    ///
    /// The session is not a condition: if it ends meanwhile, the new token is
    /// refused when it is used, as any other of the family.
    async fn use_token(
        &self,
        presented_hash: &str,
        next_hash: Option<&str>,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        let audit = audit.map(|event| audit_item(event).1);
        for attempt in 0..MAX_RACES {
            let Some((token, loaded)) = self.inspected(presented_hash).await? else {
                return Ok(RefreshExchange::Unknown);
            };
            let token = token_from(&token)?;
            let FamilyStatus {
                mut family,
                session,
            } = loaded.status;
            let at = now();
            let next_idle_expires_at =
                match evaluate_refresh(&family, &token, session.as_ref(), rule, at) {
                    RefreshDecision::Rotate {
                        next_idle_expires_at,
                    } => next_idle_expires_at,
                    RefreshDecision::Reject(rejection) => {
                        if let Some(reason) = rejection.revokes_family() {
                            if !revoke_one(&self.table, family.family_id, reason, at).await? {
                                // Revoked since it was read, for another reason.
                                backoff(attempt).await;
                                continue;
                            }
                            family.revoked_at = Some(at);
                            family.revoked_reason = Some(reason);
                        }
                        return Ok(RefreshExchange::Rejected { family, rejection });
                    }
                };
            let mut tx = Tx::new();
            let unused = Expr::new("attribute_exists(pk) AND attribute_not_exists(used_at)");
            let (update, generation) = match next_hash {
                Some(_) => (
                    Expr::new("SET used_at = :now").value(":now", at),
                    token.generation + 1,
                ),
                None => (
                    Expr::new("SET idle_expires_at = :idle, renewed_at = :now")
                        .value(":idle", next_idle_expires_at)
                        .value(":now", at),
                    token.generation,
                ),
            };
            let presented = tx.update(&self.table, token_key(presented_hash), update, Some(unused));
            let activity = Expr::new("SET last_access_at = :now, latest_idle_expires_at = :idle")
                .value(":now", at)
                .value(":idle", next_idle_expires_at);
            let live = tx.update(
                &self.table,
                family_key(family.family_id),
                activity,
                Some(Expr::new(LIVE)),
            );
            // Check every revocation gate epoch atomically so concurrent
            // epoch-based revocations (`revoke_families_*`, client/session
            // revocation, and `revoke_all_sessions_*` for non-offline families)
            // cannot race with token rotation.
            let mut user_check =
                with_epoch_attr(Expr::exists(), "family_epoch", ":e", loaded.epochs.user);
            if !family.offline {
                user_check = with_epoch_attr(
                    user_check,
                    "session_epoch",
                    ":se",
                    loaded.epochs.user_session,
                );
            }
            user_check = match loaded.epochs.user_kept_session {
                Some(kept) => user_check
                    .and("families_kept_session = :kept")
                    .value(":kept", kept),
                None => user_check.and("attribute_not_exists(families_kept_session)"),
            };
            let mut org_check =
                with_epoch_attr(Expr::live(), "family_epoch", ":e", loaded.epochs.org);
            if !family.offline {
                org_check =
                    with_epoch_attr(org_check, "session_epoch", ":se", loaded.epochs.org_session);
            }
            let member_check = optional_gate_epochs(
                loaded.epochs.member,
                (!family.offline).then_some(loaded.epochs.member_session),
            );
            let mut gate_checks = vec![
                tx.check(&self.table, user_key(family.user_id), user_check),
                tx.check(&self.table, org_key(family.org_id), org_check),
                tx.check(
                    &self.table,
                    activity_key(family.org_id, family.user_id),
                    member_check,
                ),
                tx.check(
                    &self.table,
                    client_epoch_key(&hashed(&[&family.client_id])),
                    optional_gate_epochs(loaded.epochs.client, None),
                ),
            ];
            if !family.offline {
                gate_checks.push(tx.check(
                    &self.table,
                    session_key(family.session_id),
                    with_epoch_attr(Expr::new(LIVE), "family_epoch", ":e", loaded.epochs.session),
                ));
            }
            if let Some(next_hash) = next_hash {
                let next = token_item(next_hash, &family, generation, at, next_idle_expires_at);
                tx.put(&self.table, next, Some(Expr::absent()));
            }
            if let Some(event) = &audit {
                tx.put(&self.table, event.clone(), None);
            }
            match self.table.commit(tx).await {
                Ok(()) => {
                    return Ok(RefreshExchange::Rotated {
                        family,
                        generation,
                        next_idle_expires_at,
                    })
                }
                Err(e)
                    if e.failed_at(presented)
                        || e.failed_at(live)
                        || gate_checks.iter().any(|&check| e.failed_at(check)) =>
                {
                    backoff(attempt).await
                }
                Err(e) => return Err(e.unexpected("the next refresh token is taken")),
            }
        }
        Err(lost_race("refresh token"))
    }
}

#[async_trait]
impl RefreshTokenStore for DynamoRefreshTokenStore {
    async fn create_family(
        &self,
        new: NewRefreshFamily,
        first_token_hash: &str,
        first_idle_expires_at: DateTime<Utc>,
    ) -> Result<RefreshFamily, Error> {
        let client_hash = hashed(&[&new.client_id]);
        let keys = [
            session_key(new.session_id),
            user_key(new.user_id),
            org_key(new.org_id),
            client_epoch_key(&client_hash),
            activity_key(new.org_id, new.user_id),
        ];
        let [session, user, org, client, activity] = get_array(&self.table, keys).await?;
        let (Some(session), Some(user), Some(org)) = (session, user, super::live(org)?) else {
            return Err(Error::Database(
                "a refresh family needs an existing session, user and organization".to_string(),
            ));
        };
        let family_id = Uuid::now_v7();
        let created_at = now();
        let garbage_at = garbage_at(new.absolute_expires_at);
        let context = new.context.as_ref().map(to_json).transpose()?;
        let item = Item::new(family_key(family_id), "refresh_family")
            .with("family_id", family_id)
            .with("org_id", new.org_id)
            .with("user_id", new.user_id)
            .with("session_id", new.session_id)
            .with("client_id", new.client_id)
            .with("is_offline", new.offline)
            .with_opt("context", context.as_ref())
            .with("scopes", &new.scopes.to_stored()[..])
            .with("created_at", created_at)
            .with("last_access_at", created_at)
            .with("latest_idle_expires_at", first_idle_expires_at)
            .with("absolute_expires_at", new.absolute_expires_at)
            .with("session_family_epoch", epoch(Some(&session))?)
            .with("client_family_epoch", epoch(client.as_ref())?)
            .with("user_family_epoch", epoch(Some(&user))?)
            .with("org_family_epoch", epoch(Some(&org))?)
            .with("member_family_epoch", epoch(activity.as_ref())?)
            .with_ttl(garbage_at);
        let family = family_from(&item)?;

        let mut tx = Tx::new();
        tx.put(&self.table, item, Some(Expr::absent()));
        let first = token_item(
            first_token_hash,
            &family,
            1,
            created_at,
            first_idle_expires_at,
        );
        tx.put(&self.table, first, Some(Expr::absent()));
        // The last byte of a version 7 UUID is random.
        let shard = family_id.as_bytes()[15] % SHARDS;
        for pk in [
            session_pk(new.session_id),
            client_families_pk(&client_hash, shard),
        ] {
            let key = Key::new(pk, format!("FAMILY#{family_id}"));
            let pointer = Item::new(key, "family_pointer")
                .with("family_id", family_id)
                .with_ttl(garbage_at);
            tx.put(&self.table, pointer, None);
        }
        // An offline family can outlive its session, whose item it still
        // needs: PostgreSQL keeps sessions, and a family goes with its own.
        if session
            .opt_int(TTL)?
            .is_some_and(|ttl| ttl < garbage_at.timestamp())
        {
            let keep = Expr::new("SET #ttl = :ttl")
                .name("#ttl", TTL)
                .value(":ttl", garbage_at.timestamp());
            let key = session_key(new.session_id);
            tx.update(&self.table, key, keep, Some(Expr::exists()));
        }
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the refresh token is taken"))?;
        Ok(family)
    }

    async fn exchange(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, Some(next_hash), rule, None)
            .await
    }

    async fn renew(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, None, rule, None).await
    }

    async fn inspect(
        &self,
        token_hash: &str,
    ) -> Result<Option<(FamilyStatus, RefreshTokenRecord)>, Error> {
        match self.inspected(token_hash).await? {
            Some((token, family)) => Ok(Some((family.status, token_from(&token)?))),
            None => Ok(None),
        }
    }

    async fn family_status(&self, family_id: Uuid) -> Result<Option<FamilyStatus>, Error> {
        Ok(load(&self.table, family_id).await?.map(|f| f.status))
    }

    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<bool, Error> {
        // It may be revoked with its session or client, and not stamped yet.
        match load(&self.table, family_id).await? {
            Some(family) if family.status.family.revoked_at.is_none() => {
                revoke_one(&self.table, family_id, reason, now()).await
            }
            _ => Ok(false),
        }
    }

    async fn revoke_families_for_session(
        &self,
        session_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<u64, Error> {
        revoke_all(&self.table, Scope::Session(session_id), reason).await
    }
}

/// Deny `jti` until `expires_at`; `false` when it is denied already.
pub(crate) async fn deny(
    table: &Table,
    jti: Uuid,
    org_id: Uuid,
    expires_at: DateTime<Utc>,
) -> Result<bool, Error> {
    put_once(table, denied_item(jti, org_id, expires_at), Expr::absent()).await
}

pub(crate) fn denied_item(jti: Uuid, org_id: Uuid, expires_at: DateTime<Utc>) -> Item {
    Item::new(denied_key(jti), "denied_token")
        .with("org_id", org_id)
        .with("expires_at", expires_at)
        .with_ttl(expires_at + Duration::hours(1))
}

#[async_trait]
impl AccessTokenDenylist for DynamoRefreshTokenStore {
    async fn deny(&self, jti: Uuid, org_id: Uuid, expires_at: DateTime<Utc>) -> Result<(), Error> {
        if !org_is_live(&self.table, org_id).await? {
            return Err(Error::Database(
                "the organization does not exist".to_string(),
            ));
        }
        deny(&self.table, jti, org_id, expires_at).await?;
        Ok(())
    }

    async fn is_denied(&self, jti: Uuid) -> Result<bool, Error> {
        Ok(self.table.get(denied_key(jti)).await?.is_some())
    }

    /// DynamoDB deletes them.
    async fn purge_expired(&self, _now: DateTime<Utc>) -> Result<u64, Error> {
        Ok(0)
    }
}

#[async_trait]
impl RefreshTokenStorage for DynamoRefreshTokenStore {
    async fn revoke_families_for_client(&self, client_id: &str) -> Result<u64, Error> {
        let scope = Scope::Client(hashed(&[client_id]));
        revoke_all(&self.table, scope, FamilyRevocationReason::Revoked).await
    }

    /// Moves the user's epoch, which every read of a family compares.
    async fn revoke_families_for_user(
        &self,
        user_id: Uuid,
        except_session: Option<Uuid>,
    ) -> Result<(), Error> {
        let moved = |rest: &str| epoch_moved(FamilyRevocationReason::Revoked, rest);
        let key = || user_key(user_id);
        let Some(session) = except_session else {
            let all = moved(" REMOVE families_kept_session, families_kept_from");
            self.table.update(key(), all, Some(Expr::exists())).await?;
            return Ok(());
        };
        for attempt in 0..MAX_RACES {
            // The session the last revocation kept as well: what stayed stays.
            let same = Expr::new("families_kept_session = :kept").value(":kept", session);
            let update = self.table.update(key(), moved(""), Some(same));
            if update.await?.is_some() {
                return Ok(());
            }
            let kept = moved(
                ", families_kept_session = :kept, \
                 families_kept_from = if_not_exists(family_epoch, :zero)",
            )
            .value(":kept", session);
            // Unless another call has kept it since: from here on would lose
            // what it kept.
            let other = Expr::exists().and(
                "attribute_not_exists(families_kept_session) OR families_kept_session <> :kept",
            );
            if self.table.update(key(), kept, Some(other)).await?.is_some() {
                return Ok(());
            }
            if self.table.get(key()).await?.is_none() {
                return Ok(());
            }
            backoff(attempt).await;
        }
        Err(lost_race("refresh families"))
    }

    /// Moves the epoch of the organization, or of the member in it.
    async fn revoke_families_in_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
        reason: FamilyRevocationReason,
    ) -> Result<(), Error> {
        let (key, condition) = match user_id {
            Some(user_id) => (activity_key(org_id, user_id), None),
            None => (org_key(org_id), Some(Expr::live())),
        };
        let moved = epoch_moved(reason, "");
        self.table.update(key, moved, condition).await?;
        Ok(())
    }

    async fn client_org(&self, client_id: Uuid) -> Result<Option<Uuid>, Error> {
        let client = self.table.get(api_key(client_id)).await?;
        let client = in_live_org(&self.table, client).await?;
        client.map(|c| c.uuid("org_id")).transpose()
    }

    async fn inspect_bound(
        &self,
        token_hash: &str,
    ) -> Result<Option<InspectedRefreshToken>, Error> {
        let Some((token, family)) = self.inspected(token_hash).await? else {
            return Ok(None);
        };
        let bound = |name: &str| -> Result<Option<String>, Error> {
            Ok(family.item.opt_str(name)?.map(str::to_string))
        };
        Ok(Some(InspectedRefreshToken {
            token: token_from(&token)?,
            dpop_jkt: bound("dpop_jkt")?,
            tls_x5t_s256: bound("tls_x5t_s256")?,
            status: family.status,
        }))
    }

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

    async fn renew_recording(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, None, rule, audit).await
    }
}
