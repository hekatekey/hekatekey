//! What a revocation or a deletion leaves to finish.
//!
//! Both take effect in one transaction: an epoch moves, or an item becomes a
//! tombstone (`deleted_at`), which reads as absent. The same transaction
//! writes a work item. The rest, which may cover any number of items, is
//! done right after, in the same call; if that is interrupted,
//! [`finish_pending`] does it later. Every job can be repeated.

use chrono::Duration;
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
    activity_key, agent, authorization, client, directory, group, invitation, now, oauth_client,
    org, org_key, org_pk, password_reset, refresh, registration, required_actions, time_key,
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
    DeleteUser(Uuid),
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
        };
        item.with("job", kind)
            .with_opt("org_id", org_id)
            .with_opt("other_id", other)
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
            kind => return Err(Error::Internal(format!("unknown job {kind:?}"))),
        })
    }
}

/// A job and its work item.
#[derive(Clone, Debug)]
pub(crate) struct Work {
    key: Key,
    job: Job,
}

/// Write `job`'s work item in `tx`.
pub(crate) fn enqueue(table: &Table, tx: &mut Tx, job: Job) -> Work {
    let key = Key::meta(format!("WORK#{}", Uuid::now_v7()));
    let item = Item::new(key.clone(), "work")
        .with(Index::Work.attributes().0, QUEUE)
        .with(Index::Work.attributes().1, time_key(now() + GRACE));
    tx.put(table, job.write(item), None);
    Work { key, job }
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
/// its error is returned after them, and it goes to the back of the line: the
/// first `limit` could all fail each time. Two callers at the same time are safe.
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
                let (_, due) = Index::Work.attributes();
                let later = Expr::new(format!("SET {due} = :later"))
                    .value(":later", time_key(now() + GRACE));
                table
                    .update(key.clone(), later, Some(Expr::exists()))
                    .await?;
                failure = Some(error);
            }
        }
    }
    failure.map_or(Ok(done), Err)
}

/// Delete everything under a tombstone, its global realm pointer, and the
/// tombstone last. Nothing is added
/// meanwhile, since writing a child requires a live organization. The
/// exception is a sign-in that read the organization just before: its session
/// is not found by any read and expires, and one activity item stays.
async fn sweep_organization(table: &Table, org_id: Uuid) -> Result<(), Error> {
    let own = org_key(org_id);
    let mut inside = Vec::new();
    let mut outside = Vec::new();
    let mut sessions = Vec::new();
    let mut invitations = Vec::new();
    let mut clients = Vec::new();
    let mut members = Vec::new();
    for item in table.query(&org_pk(org_id), "").await? {
        let key = item.key()?;
        if key == own {
            continue;
        }
        match key.sk.split('#').next().unwrap_or_default() {
            "MEMBER" => {
                let user_id = item.uuid("user_id")?;
                outside.push(user_org_key(user_id, org_id));
                members.push(user_key(user_id));
            }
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
            "INVITE" => invitations.push(item.uuid("invitation_id")?),
            "REQ_MEMBER" => {
                outside.push(required_actions::user_demand_key(
                    item.uuid("user_id")?,
                    org_id,
                ));
            }
            "DIR_COMP" => {
                if item.str("provider_type")?
                    == hekatekey_identity::ldap::component::STORAGE_PROVIDER
                {
                    outside.push(directory::directory_pointer_key(
                        org_id,
                        item.str("comp_hash")?,
                    ));
                }
            }
            "DIR_LINK" => {
                let uid = item.uuid("user_id")?;
                outside.push(directory::dir_account_key(uid));
                let org_str = org_id.to_string();
                let comp_id = item.str("component_id")?;
                let ext_id = item.str("external_id")?;
                outside.push(directory::dir_entry_sentinel(&[&org_str, comp_id, ext_id]).key());
            }
            _ => {}
        }
        inside.push(key);
    }
    outside.extend(invitation::keys(table, &invitations).await?);
    let partitions: Vec<Vec<Key>> = stream::iter(sessions.into_iter().map(|id| async move {
        let items = table.query(&session_pk(id), "").await?;
        items.iter().map(Item::key).collect::<Result<Vec<_>, _>>()
    }))
    .buffer_unordered(CONCURRENCY)
    .try_collect()
    .await?;
    outside.extend(partitions.into_iter().flatten());
    stream::iter(clients.iter().map(Ok))
        .try_for_each_concurrent(CONCURRENCY, |client_id| async move {
            oauth_client::delete_client(table, client_id, None)
                .await
                .map(|_| ())
        })
        .await?;
    // The items inside lead to those outside, so they go after them.
    table.delete_many(&outside).await?;
    for account in table.get_many(&members).await?.into_iter().flatten() {
        if account.opt_str("email")?.is_none() {
            org::delete_unreachable(table, account.uuid("user_id")?).await?;
        }
    }
    table.delete_many(&inside).await?;
    table
        .delete_many(&[own, Key::new("ORGANIZATIONS", org_id.to_string())])
        .await
}

/// Delete what an account left after its main item went away. Every job can
/// be repeated; a recreated account stops the cleanup.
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
            "REQ_DEMAND" => {
                outside.push(required_actions::member_actions_key(
                    item.uuid("org_id")?,
                    user_id,
                ));
            }
            "DIR_ACCOUNT" => {
                let org_id = item.uuid("org_id")?;
                let comp_hash = item.str("comp_hash")?;
                let comp_id = item.str("component_id")?;
                let ext_id = item.str("external_id")?;
                let org_str = org_id.to_string();
                outside.push(directory::dir_link_key_by_hash(org_id, comp_hash, user_id));
                outside.push(directory::dir_entry_sentinel(&[&org_str, comp_id, ext_id]).key());
            }
            _ => {}
        }
        inside.push(key);
    }
    outside.extend(invitation::keys(table, &invitations).await?);
    outside.extend(password_reset::keys(table, &resets).await?);
    for session in table
        .get_many(
            &sessions
                .iter()
                .map(|id| session_key(*id))
                .collect::<Vec<_>>(),
        )
        .await?
        .into_iter()
        .flatten()
    {
        let org_id = session.uuid("org_id")?;
        let session_id = session.uuid("session_id")?;
        outside.push(org_session_key(org_id, user_id, session_id));
        outside.push(activity_key(org_id, user_id));
    }
    for (org_id, group_id) in groups {
        outside.push(group::group_member_key(org_id, group_id, user_id));
    }
    let partitions: Vec<Vec<Key>> = stream::iter(sessions.into_iter().map(|id| async move {
        let items = table.query(&session_pk(id), "").await?;
        items.iter().map(Item::key).collect::<Result<Vec<_>, _>>()
    }))
    .buffer_unordered(CONCURRENCY)
    .try_collect()
    .await?;
    outside.extend(partitions.into_iter().flatten());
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
