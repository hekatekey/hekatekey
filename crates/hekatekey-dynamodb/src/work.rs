//! What a revocation or a deletion leaves to finish.
//!
//! Both take effect in one transaction: an epoch moves, or an item becomes a
//! tombstone (`deleted_at`), which reads as absent. The same transaction
//! writes a work item. The rest, which may cover any number of items, is
//! done right after, in the same call; if that is interrupted,
//! [`finish_pending`] does it later. Every job can be repeated.

use chrono::{DateTime, Duration, Utc};
use futures_util::{stream, StreamExt, TryStreamExt};
use hekatekey_core::Error;
use uuid::Uuid;

use crate::item::Item;
use crate::key::{hashed, Key};
use crate::schema::Index;
use crate::store::session::{
    org_session_key, session_key, session_pk, stamp_revoked, user_session_key, Scope,
};
use crate::store::{
    activity_key, agent, authorization, client, federation, group, invitation, mfa, now,
    oauth_client, org_key, org_pk, password_reset, refresh, registration, scim, ssf, time_key,
    user_key, user_org_key, user_pk,
};
use crate::table::Table;
use crate::tx::{Expr, Tx};

const QUEUE: &str = "CASCADE";

/// How long the call that created a job has to finish it before
/// [`finish_pending`] takes it up.
const GRACE: Duration = Duration::seconds(60);

const CONCURRENCY: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Job {
    DeleteOrganization(Uuid),
    /// Organization, group.
    DeleteGroup(Uuid, Uuid),
    RevokeSessions(Scope),
    RevokeFamilies(refresh::Scope),
    /// What a deleted account left.
    DeleteUser(Uuid),
    /// Organization, user, and when the membership ended.
    LeaveGroups(Uuid, Uuid, DateTime<Utc>),
    /// Organization, group, and a list of members it does not have.
    DropMembers(Uuid, Uuid, String),
    /// What a deleted stream left, by the hash of its id.
    DeleteStream(String),
    /// What a disabled stream dropped.
    DropQueue(String),
}

impl Job {
    fn write(&self, item: Item) -> Item {
        let (kind, org_id, other) = match *self {
            Job::DeleteOrganization(org) => ("delete_organization", Some(org), None),
            Job::DeleteGroup(org, group) => ("delete_group", Some(org), Some(group)),
            Job::RevokeSessions(Scope::User(user)) => ("revoke_user", None, Some(user)),
            Job::RevokeSessions(Scope::Org(org)) => ("revoke_org", Some(org), None),
            Job::RevokeSessions(Scope::Member(org, user)) => {
                ("revoke_member", Some(org), Some(user))
            }
            Job::RevokeFamilies(refresh::Scope::Session(session)) => {
                ("revoke_session_families", None, Some(session))
            }
            Job::RevokeFamilies(refresh::Scope::Client(ref client)) => {
                return item
                    .with("job", "revoke_client_families")
                    .with("client_hash", client.as_str());
            }
            Job::DeleteUser(user) => ("delete_user", None, Some(user)),
            Job::LeaveGroups(org, user, before) => {
                let item = item.with("before", before);
                return described(item, "leave_groups", Some(org), Some(user));
            }
            Job::DropMembers(org, group, ref rev) => {
                let item = item.with("members_rev", rev.as_str());
                return described(item, "drop_members", Some(org), Some(group));
            }
            Job::DeleteStream(ref stream) => {
                return item
                    .with("job", "delete_stream")
                    .with("stream", stream.as_str());
            }
            Job::DropQueue(ref stream) => {
                return item
                    .with("job", "drop_queue")
                    .with("stream", stream.as_str());
            }
        };
        described(item, kind, org_id, other)
    }

    fn read(item: &Item) -> Result<Self, Error> {
        let org = || item.uuid("org_id");
        let other = || item.uuid("other_id");
        Ok(match item.str("job")? {
            "delete_organization" => Job::DeleteOrganization(org()?),
            "delete_group" => Job::DeleteGroup(org()?, other()?),
            "revoke_user" => Job::RevokeSessions(Scope::User(other()?)),
            "revoke_org" => Job::RevokeSessions(Scope::Org(org()?)),
            "revoke_member" => Job::RevokeSessions(Scope::Member(org()?, other()?)),
            "revoke_session_families" => Job::RevokeFamilies(refresh::Scope::Session(other()?)),
            "revoke_client_families" => {
                let client = item.str("client_hash")?.to_string();
                Job::RevokeFamilies(refresh::Scope::Client(client))
            }
            "delete_user" => Job::DeleteUser(other()?),
            "leave_groups" => Job::LeaveGroups(org()?, other()?, item.time("before")?),
            "drop_members" => {
                let rev = item.str("members_rev")?.to_string();
                Job::DropMembers(org()?, other()?, rev)
            }
            "delete_stream" => Job::DeleteStream(item.str("stream")?.to_string()),
            "drop_queue" => Job::DropQueue(item.str("stream")?.to_string()),
            kind => return Err(Error::Internal(format!("unknown job {kind:?}"))),
        })
    }
}

fn described(item: Item, kind: &str, org_id: Option<Uuid>, other: Option<Uuid>) -> Item {
    item.with("job", kind)
        .with_opt("org_id", org_id)
        .with_opt("other_id", other)
}

/// A job and its work item.
#[derive(Clone, Debug)]
pub(crate) struct Work {
    key: Key,
    job: Job,
}

/// Write `job`'s work item in `tx`.
pub(crate) fn enqueue(table: &Table, tx: &mut Tx, job: Job) -> Work {
    enqueue_in(table, tx, job, GRACE)
}

/// [`enqueue`], for `finish_pending` to take up after `delay`.
pub(crate) fn enqueue_in(table: &Table, tx: &mut Tx, job: Job, delay: Duration) -> Work {
    let key = Key::meta(format!("WORK#{}", Uuid::now_v7()));
    let item = Item::new(key.clone(), "work")
        .with(Index::Work.attributes().0, QUEUE)
        .with(Index::Work.attributes().1, time_key(now() + delay));
    tx.put(table, job.write(item), None);
    Work { key, job }
}

/// Not done, and nobody has started to.
const WAITING: &str = "attribute_exists(pk) AND attribute_not_exists(started_at)";

/// Remove the work item of a [`Job::DropMembers`] in `tx`, on condition that
/// nobody has started the job.
pub(crate) fn cancel(table: &Table, tx: &mut Tx, work: &Work) {
    tx.delete(table, work.key.clone(), Some(Expr::new(WAITING)));
}

pub(crate) async fn is_waiting(table: &Table, work: &Work) -> Result<bool, Error> {
    let item = table.get(work.key.clone()).await?;
    Ok(match item {
        Some(item) => item.opt_time("started_at")?.is_none(),
        None => false,
    })
}

/// Do the job and remove its work item. Returns how many sessions or
/// families it revoked, 0 for the other jobs.
pub(crate) async fn finish(table: &Table, work: &Work) -> Result<u64, Error> {
    let revoked = match work.job {
        Job::RevokeFamilies(ref scope) => refresh::stamp_revoked(table, scope).await?,
        Job::DeleteOrganization(org_id) => {
            sweep_organization(table, org_id).await?;
            0
        }
        Job::DeleteGroup(org_id, group_id) => {
            sweep_group(table, org_id, group_id).await?;
            0
        }
        Job::RevokeSessions(scope) => stamp_revoked(table, scope).await?,
        Job::DeleteUser(user_id) => {
            sweep_user(table, user_id).await?;
            0
        }
        Job::LeaveGroups(org_id, user_id, before) => {
            scim::leave_groups(table, org_id, user_id, before).await?;
            0
        }
        Job::DropMembers(org_id, group_id, ref rev) => {
            // From here on the list cannot become the group's.
            let started =
                Expr::new("SET started_at = if_not_exists(started_at, :now)").value(":now", now());
            let there = table.update(work.key.clone(), started, Some(Expr::exists()));
            if there.await?.is_none() {
                return Ok(0);
            }
            group::drop_members(table, org_id, group_id, rev).await?;
            0
        }
        Job::DeleteStream(ref stream) => {
            ssf::sweep_stream(table, stream).await?;
            0
        }
        Job::DropQueue(ref stream) => {
            ssf::drop_queue(table, stream).await?;
            0
        }
    };
    table.delete_many(std::slice::from_ref(&work.key)).await?;
    Ok(revoked)
}

/// [`finish`], when the caller's change stands whether or not it succeeds.
pub(crate) async fn finish_now(table: &Table, work: &Work) {
    if let Err(error) = finish(table, work).await {
        tracing::warn!(%error, job = ?work.job, "left for finish_pending");
    }
}

/// Do up to `limit` jobs whose own call did not finish them. Returns how
/// many were done. One that fails does not keep the others from being done;
/// its error is returned after them. Two callers at the same time are safe.
pub async fn finish_pending(table: &Table, limit: i32) -> Result<usize, Error> {
    let due = table
        .query_index(Index::Work, QUEUE, &time_key(now()), limit)
        .await?;
    let mut done = 0;
    let mut failure = None;
    for (key, item) in due.iter().zip(table.get_many(&due).await?) {
        // Gone: finished since the index was read.
        let Some(item) = item else { continue };
        let outcome = match Job::read(&item) {
            Ok(job) => {
                let key = key.clone();
                finish(table, &Work { key, job }).await
            }
            Err(error) => Err(error),
        };
        match outcome {
            Ok(_) => done += 1,
            Err(error) => {
                tracing::warn!(%error, work = %key.pk, "pending work failed");
                failure = Some(error);
            }
        }
    }
    failure.map_or(Ok(done), Err)
}

/// Delete everything under a tombstone, and it last. Nothing is added
/// meanwhile, since writing a child requires a live organization. The
/// exception is a sign-in that read the organization just before: its session
/// is not found by any read and expires, and one activity item stays.
async fn sweep_organization(table: &Table, org_id: Uuid) -> Result<(), Error> {
    let own = org_key(org_id);
    let mut inside = Vec::new();
    let mut outside = Vec::new();
    let mut sessions = Vec::new();
    let mut invitations = Vec::new();
    let mut enrolled = Vec::new();
    let mut clients = Vec::new();
    let mut streams = Vec::new();
    for item in table.query(&org_pk(org_id), "").await? {
        let key = item.key()?;
        if key == own {
            continue;
        }
        match key.sk.split('#').next().unwrap_or_default() {
            "MEMBER" => outside.push(user_org_key(item.uuid("user_id")?, org_id)),
            "SESSION" => {
                let session_id = item.uuid("session_id")?;
                outside.push(user_session_key(item.uuid("user_id")?, session_id));
                sessions.push(session_id);
            }
            "APIKEY" => outside.push(client::api_key(item.uuid("client_id")?)),
            "CLIENT" => clients.push(item.str("client_id")?.to_string()),
            "CONSENT" => {
                let client = item.str("client_hash")?;
                outside.push(authorization::consent_key(
                    item.uuid("user_id")?,
                    org_id,
                    client,
                ));
            }
            "RESOURCE" => {
                let resource = item.str("resource_hash")?;
                outside.push(authorization::resource_key(resource, Some(org_id)));
            }
            "IAT" => outside.push(registration::token_hash_key(item.str("token_hash")?)),
            "MFA" => enrolled.push(item.uuid("user_id")?),
            "INVITE" => invitations.push(item.uuid("invitation_id")?),
            "GM" => {
                let (user_id, group_id) = (item.uuid("user_id")?, item.uuid("group_id")?);
                outside.push(group::user_group_key(org_id, user_id, group_id));
            }
            "AGENT" => {
                let sponsor = item.uuid("sponsor_user_id")?;
                outside.push(agent::sponsor_key(sponsor, item.uuid("agent_id")?));
            }
            "FEDERATED" => {
                let subject = hashed(&[item.str("issuer")?, item.str("subject")?]);
                let user_id = item.uuid("user_id")?;
                outside.push(federation::linked_key(user_id, org_id, &subject));
            }
            "SCIMTOKEN" => outside.extend(scim::token_keys(&item)?),
            "STREAM" => streams.push(ssf::pointed_stream(&item)?),
            _ => {}
        }
        inside.push(key);
    }
    outside.extend(invitation::keys(table, &invitations).await?);
    outside.extend(session_partitions(table, sessions).await?);
    stream::iter(enrolled.into_iter().map(Ok))
        .try_for_each_concurrent(CONCURRENCY, |user_id| {
            mfa::delete_enrolled_in(table, org_id, user_id)
        })
        .await?;
    stream::iter(clients.iter().map(Ok))
        .try_for_each_concurrent(CONCURRENCY, |client_id| async move {
            oauth_client::delete_client(table, client_id, None)
                .await
                .map(|_| ())
        })
        .await?;
    stream::iter(streams.iter().map(Ok))
        .try_for_each_concurrent(CONCURRENCY, |stream| ssf::sweep_stream(table, stream))
        .await?;
    // The items inside lead to those outside, so they go after them.
    table.delete_many(&outside).await?;
    table.delete_many(&inside).await?;
    table.delete_many(&[own]).await
}

/// Every key in the partitions of these sessions.
async fn session_partitions(table: &Table, sessions: Vec<Uuid>) -> Result<Vec<Key>, Error> {
    let partitions: Vec<Vec<Key>> = stream::iter(sessions.into_iter().map(|id| async move {
        let items = table.query(&session_pk(id), "").await?;
        items.iter().map(Item::key).collect::<Result<Vec<_>, _>>()
    }))
    .buffer_unordered(CONCURRENCY)
    .try_collect()
    .await?;
    Ok(partitions.into_iter().flatten().collect())
}

/// Delete what an account left: everything in its partition and, found from
/// there, what PostgreSQL deletes with the account's row. What expires and is
/// not read without the account (codes, challenges, refresh families) stays
/// until it does. Does nothing while the account exists.
pub(crate) async fn sweep_user(table: &Table, user_id: Uuid) -> Result<(), Error> {
    if table.get(user_key(user_id)).await?.is_some() {
        return Ok(());
    }
    let mut inside = Vec::new();
    let mut outside = Vec::new();
    let mut sessions = Vec::new();
    let mut invitations = Vec::new();
    let mut resets = Vec::new();
    let mut groups = Vec::new();
    for item in table.query(&user_pk(user_id), "").await? {
        let key = item.key()?;
        match key.sk.split('#').next().unwrap_or_default() {
            "SESSION" => sessions.push(item.uuid("session_id")?),
            "INVITED" => invitations.push(item.uuid("invitation_id")?),
            "RESET" => resets.push(item.uuid("reset_id")?),
            "GROUP" => groups.push((item.uuid("org_id")?, item.uuid("group_id")?)),
            "MFA" => outside.push(mfa::org_mfa_key(item.uuid("org_id")?, user_id)),
            "CONSENT" => {
                let client = hashed(&[item.str("client_id")?]);
                let org_id = item.uuid("org_id")?;
                outside.push(authorization::org_consent_key(org_id, user_id, &client));
            }
            "SPONSOR" => {
                let agent_id = item.uuid("agent_id")?;
                outside.push(agent::agent_key(item.uuid("org_id")?, agent_id));
                outside.push(oauth_client::agent_pointer_key(item.str("client_id")?));
            }
            "FEDERATED" => {
                let subject = item.str("subject_hash")?;
                outside.push(federation::link_hash_key(item.uuid("org_id")?, subject));
            }
            _ => {}
        }
        inside.push(key);
    }
    outside.extend(invitation::keys(table, &invitations).await?);
    outside.extend(password_reset::keys(table, &resets).await?);
    let keys: Vec<Key> = sessions.iter().map(|id| session_key(*id)).collect();
    for session in table.get_many(&keys).await?.iter().flatten() {
        let (org_id, id) = (session.uuid("org_id")?, session.uuid("session_id")?);
        outside.push(org_session_key(org_id, user_id, id));
        outside.push(activity_key(org_id, user_id));
    }
    outside.extend(session_partitions(table, sessions).await?);
    let keys: Vec<Key> = groups
        .iter()
        .map(|(org_id, id)| group::group_key(*org_id, *id))
        .collect();
    for ((org_id, id), group) in groups.iter().zip(table.get_many(&keys).await?) {
        if let Some(group) = group {
            let rev = group::members_rev(&group)?;
            outside.push(group::group_member_key(*org_id, *id, rev, user_id));
        }
    }
    // The items inside lead to those outside, so they go after them.
    table.delete_many(&outside).await?;
    table.delete_many(&inside).await
}

async fn sweep_group(table: &Table, org_id: Uuid, group_id: Uuid) -> Result<(), Error> {
    let prefix = group::group_member_prefix(group_id);
    let mut keys = Vec::new();
    for member in table.query(&org_pk(org_id), &prefix).await? {
        let user_id = member.uuid("user_id")?;
        keys.push(member.key()?);
        keys.push(group::user_group_key(org_id, user_id, group_id));
    }
    table.delete_many(&keys).await?;
    table
        .delete_many(&[group::group_key(org_id, group_id)])
        .await
}
