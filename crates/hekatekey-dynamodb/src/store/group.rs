use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::group::{Group, GroupStore};
use uuid::Uuid;

use super::{
    get_array, live, lost_race, member_key, now, org_key, org_pk, query_org, user_pk, MAX_RACES,
};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::work::{self, Job, Work};
use crate::TxError;

/// How long writing a new member list may take before it is taken for
/// abandoned. If it takes longer, it starts again.
const STAGING: Duration = Duration::hours(1);

store! {
    /// Groups and their members.
    DynamoGroupStore
}

pub(crate) fn group_key(org_id: Uuid, group_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("GROUP#{group_id}"))
}
/// A group's members, those of every `members_rev` included.
pub(crate) fn group_member_prefix(group_id: Uuid) -> String {
    format!("GM#{group_id}#")
}
/// The members of one `members_rev`. Those whose revision is not the
/// group's are not members: see [`plan_members`].
pub(crate) fn revision_prefix(group_id: Uuid, rev: &str) -> String {
    format!("GM#{group_id}#{rev}#")
}
pub(crate) fn group_member_key(org_id: Uuid, group_id: Uuid, rev: &str, user_id: Uuid) -> Key {
    let prefix = revision_prefix(group_id, rev);
    Key::new(org_pk(org_id), format!("{prefix}{user_id}"))
}
/// Among the user's items, a group they may be in: only the member item says
/// whether they are.
pub(crate) fn user_group_key(org_id: Uuid, user_id: Uuid, group_id: Uuid) -> Key {
    Key::new(user_pk(user_id), format!("GROUP#{org_id}#{group_id}"))
}

/// The `members_rev` of a group nobody replaced the members of.
pub(crate) const FIRST_REVISION: &str = "0";

pub(crate) fn members_rev(group: &Item) -> Result<&str, Error> {
    group.str("members_rev")
}

/// The group is live, and its members are still those of `rev`.
pub(crate) fn same_members(rev: &str) -> Expr {
    Expr::live().and("members_rev = :rev").value(":rev", rev)
}

fn put_member(
    org_id: Uuid,
    group_id: Uuid,
    rev: &str,
    user_id: Uuid,
    added_at: DateTime<Utc>,
) -> [Item; 2] {
    let key = group_member_key(org_id, group_id, rev, user_id);
    let member = Item::new(key, "group_member")
        .with("group_id", group_id)
        .with("user_id", user_id)
        .with("members_rev", rev)
        .with("added_at", added_at);
    let reverse = Item::new(user_group_key(org_id, user_id, group_id), "user_group")
        .with("org_id", org_id)
        .with("group_id", group_id);
    [member, reverse]
}

/// A whole new member list, written but not yet a group's.
pub(crate) struct Staged {
    /// The revision it is to replace; `None` for a new group.
    base: Option<String>,
    rev: String,
    /// Deletes it, unless the group gets it.
    cleanup: Work,
}

/// Delete a list that no group got.
pub(crate) async fn abandon(table: &Table, staged: Option<Staged>) {
    if let Some(staged) = staged {
        work::finish_now(table, &staged.cleanup).await;
    }
}

/// Make `wanted` the members of a group, now those of revision `current`
/// (`None`: a new group), when `tx` commits and gives the group the returned
/// revision. After that, finish the returned work.
///
/// What fits is changed in `tx`. Otherwise the whole new list is written
/// first, under a new revision that nobody reads until the group has it. So
/// readers see the old list or the new one, never a mixture. It stays in
/// `staged` for when `tx` does not commit and the caller tries again.
///
/// `tx` must require [`same_members`] of the group. `spare` is how many more
/// actions the caller will add to it.
pub(crate) async fn plan_members(
    table: &Table,
    tx: &mut Tx,
    (org_id, group_id): (Uuid, Uuid),
    current: Option<&str>,
    wanted: &[Uuid],
    spare: usize,
    staged: &mut Option<Staged>,
) -> Result<(String, Option<Work>), Error> {
    if let Some(old) = staged.take() {
        if old.base.as_deref() == current && work::is_waiting(table, &old.cleanup).await? {
            *staged = Some(old);
        } else {
            abandon(table, Some(old)).await;
        }
    }
    if staged.is_none() {
        let at = now();
        let mut before = HashMap::new();
        if let Some(rev) = current {
            let prefix = revision_prefix(group_id, rev);
            for item in table.query(&org_pk(org_id), &prefix).await? {
                before.insert(item.uuid("user_id")?, item.time("added_at")?);
            }
        }
        let keep: HashSet<Uuid> = wanted.iter().copied().collect();
        let added = wanted.iter().filter(|id| !before.contains_key(id));
        let added: Vec<Uuid> = added.copied().collect();
        let removed = before.keys().filter(|id| !keep.contains(id));
        let removed: Vec<Uuid> = removed.copied().collect();
        if tx.len() + 2 * (added.len() + removed.len()) + spare <= MAX_ACTIONS {
            let rev = current.unwrap_or(FIRST_REVISION);
            for user_id in added {
                let [member, reverse] = put_member(org_id, group_id, rev, user_id, at);
                tx.put(table, member, Some(Expr::absent()));
                tx.put(table, reverse, None);
            }
            for user_id in removed {
                let key = group_member_key(org_id, group_id, rev, user_id);
                tx.delete(table, key, None);
                tx.delete(table, user_group_key(org_id, user_id, group_id), None);
            }
            return Ok((rev.to_string(), None));
        }
        let rev = Uuid::now_v7().simple().to_string();
        // First what cleans up if this stops half way.
        let job = Job::DropMembers(org_id, group_id, rev.clone());
        let mut start = Tx::new();
        let cleanup = work::enqueue_in(table, &mut start, job, STAGING);
        let started = table.commit(start).await;
        started.map_err(|e| e.unexpected("stage group members"))?;
        *staged = Some(Staged {
            base: current.map(str::to_string),
            rev: rev.clone(),
            cleanup,
        });
        let items = wanted.iter().flat_map(|id| {
            let added_at = before.get(id).copied().unwrap_or(at);
            put_member(org_id, group_id, &rev, *id, added_at)
        });
        table.put_many(items.collect()).await?;
    }
    let staged = staged.as_ref().expect("staged above");
    work::cancel(table, tx, &staged.cleanup);
    let replaced = current.map(|old| {
        let job = Job::DropMembers(org_id, group_id, old.to_string());
        work::enqueue(table, tx, job)
    });
    Ok((staged.rev.clone(), replaced))
}

/// Delete the members under a revision the group does not have.
pub(crate) async fn drop_members(
    table: &Table,
    org_id: Uuid,
    group_id: Uuid,
    rev: &str,
) -> Result<(), Error> {
    let prefix = revision_prefix(group_id, rev);
    let dropped = table.query(&org_pk(org_id), &prefix).await?;
    // The check and two actions for each member.
    for chunk in dropped.chunks((MAX_ACTIONS - 1) / 2) {
        for attempt in 0.. {
            let group = live(table.get(group_key(org_id, group_id)).await?)?;
            // Deleting the group deletes the rest.
            let Some(group) = group else { break };
            let current = members_rev(&group)?;
            if current == rev {
                return Ok(());
            }
            let ids = chunk
                .iter()
                .map(|item| item.uuid("user_id"))
                .collect::<Result<Vec<_>, _>>()?;
            let keys: Vec<Key> = ids
                .iter()
                .map(|id| group_member_key(org_id, group_id, current, *id))
                .collect();
            let mut tx = Tx::new();
            let key = group_key(org_id, group_id);
            tx.check(table, key, same_members(current));
            for ((id, key), member) in ids.iter().zip(&keys).zip(table.get_many(&keys).await?) {
                if member.is_none() {
                    tx.check(table, key.clone(), Expr::absent());
                    tx.delete(table, user_group_key(org_id, *id, group_id), None);
                }
            }
            match table.commit(tx).await {
                Ok(()) => break,
                Err(TxError::Condition(_)) if attempt < MAX_RACES => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("drop group members")),
            }
        }
    }
    let keys = dropped
        .iter()
        .map(Item::key)
        .collect::<Result<Vec<_>, _>>()?;
    table.delete_many(&keys).await
}

/// Make a group a tombstone, if it is still at `revision`. Finish the
/// returned work after the transaction.
pub(crate) fn delete(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    group_id: Uuid,
    revision: i64,
) -> Work {
    let deleted = Expr::new("SET deleted_at = :now").value(":now", now());
    let unchanged = Expr::new("v = :v AND attribute_not_exists(deleted_at)").value(":v", revision);
    tx.update(table, group_key(org_id, group_id), deleted, Some(unchanged));
    work::enqueue(table, tx, Job::DeleteGroup(org_id, group_id))
}

pub(crate) fn new_group(
    org_id: Uuid,
    group_id: Uuid,
    name: &str,
    parent_group_id: Option<Uuid>,
    members_rev: &str,
) -> Item {
    Item::new(group_key(org_id, group_id), "group")
        .with("org_id", org_id)
        .with("group_id", group_id)
        .with("name", name)
        .with_opt("parent_group_id", parent_group_id)
        .with("members_rev", members_rev)
        .with("created_at", now())
}

pub(crate) fn group_from(item: &Item) -> Result<Group, Error> {
    Ok(Group {
        group_id: item.uuid("group_id")?,
        org_id: item.uuid("org_id")?,
        name: item.str("name")?.to_string(),
        parent_group_id: item.opt_uuid("parent_group_id")?,
        created_at: item.time("created_at")?,
    })
}

fn no_group(group_id: Uuid) -> Error {
    Error::not_found("Group", group_id.to_string())
}

/// `root` and every group under it, deepest first.
fn subtree(groups: &[Group], root: Uuid) -> Vec<Uuid> {
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for group in groups {
        if let Some(parent) = group.parent_group_id {
            children.entry(parent).or_default().push(group.group_id);
        }
    }
    let mut found = vec![root];
    let mut next = 0;
    while next < found.len() {
        // A group has one parent, given at creation, so there is no cycle.
        found.extend(children.remove(&found[next]).unwrap_or_default());
        next += 1;
    }
    found.reverse();
    found
}

impl DynamoGroupStore {
    async fn groups(&self, org_id: Uuid) -> Result<Vec<Item>, Error> {
        let mut groups = Vec::new();
        for item in query_org(&self.table, org_id, "GROUP#").await? {
            groups.extend(live(Some(item))?);
        }
        Ok(groups)
    }
}

#[async_trait]
impl GroupStore for DynamoGroupStore {
    async fn create_group(
        &self,
        org_id: Uuid,
        name: &str,
        parent_group_id: Option<Uuid>,
    ) -> Result<Group, Error> {
        let mut tx = Tx::new();
        let group_id = Uuid::now_v7();
        let item = new_group(org_id, group_id, name, parent_group_id, FIRST_REVISION);
        let group = group_from(&item)?;
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.check(&self.table, org_key(org_id), Expr::live());
        // Moving the parent's revision makes a concurrent deletion of the
        // parent look again, and find this child.
        let parent = parent_group_id.map(|parent| {
            let bump = Expr::new("SET v = v + :one").value(":one", 1);
            let key = group_key(org_id, parent);
            (
                parent,
                tx.update(&self.table, key, bump, Some(Expr::live())),
            )
        });
        match (self.table.commit(tx).await, parent) {
            (Ok(()), _) => Ok(group),
            (Err(e), Some((parent, index))) if e.failed_at(index) => Err(no_group(parent)),
            (Err(e), _) => Err(e.unexpected("the organization does not exist")),
        }
    }

    async fn get_group(&self, org_id: Uuid, group_id: Uuid) -> Result<Group, Error> {
        let keys = [group_key(org_id, group_id), org_key(org_id)];
        let [group, org] = get_array(&self.table, keys).await?;
        match (live(group)?, live(org)?) {
            (Some(group), Some(_)) => group_from(&group),
            _ => Err(no_group(group_id)),
        }
    }

    /// Atomic for up to 50 groups. Beyond that the deepest go first, so a
    /// child never outlives its parent, even when interrupted.
    async fn delete_group(&self, org_id: Uuid, group_id: Uuid) -> Result<(), Error> {
        'race: for attempt in 0..MAX_RACES {
            let items = self.groups(org_id).await?;
            let mut revisions = HashMap::new();
            let mut groups = Vec::new();
            for item in &items {
                let group = group_from(item)?;
                revisions.insert(group.group_id, item.revision()?);
                groups.push(group);
            }
            if !revisions.contains_key(&group_id) {
                return Err(no_group(group_id));
            }
            for chunk in subtree(&groups, group_id).chunks(MAX_ACTIONS / 2) {
                let mut tx = Tx::new();
                let mut work = Vec::new();
                for id in chunk {
                    work.push(delete(&self.table, &mut tx, org_id, *id, revisions[id]));
                }
                match self.table.commit(tx).await {
                    Ok(()) => {}
                    Err(TxError::Condition(_)) => {
                        backoff(attempt).await;
                        continue 'race;
                    }
                    Err(e) => return Err(e.unexpected("delete group")),
                }
                for work in &work {
                    work::finish_now(&self.table, work).await;
                }
            }
            return Ok(());
        }
        Err(lost_race("group"))
    }

    async fn add_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let current = live(self.table.get(group_key(org_id, group_id)).await?)?;
            let current = current.ok_or_else(|| no_group(group_id))?;
            let rev = members_rev(&current)?;
            let mut tx = Tx::new();
            let key = group_key(org_id, group_id);
            let group = tx.check(&self.table, key, same_members(rev));
            let org = tx.check(&self.table, org_key(org_id), Expr::live());
            let key = member_key(org_id, user_id);
            let member = tx.check(&self.table, key, Expr::exists());
            let [item, reverse] = put_member(org_id, group_id, rev, user_id, now());
            let already = tx.put(&self.table, item, Some(Expr::absent()));
            tx.put(&self.table, reverse, None);
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(e) if e.failed_at(org) => return Err(no_group(group_id)),
                // Deleted, or its members were replaced: look again.
                Err(e) if e.failed_at(group) => backoff(attempt).await,
                Err(e) if e.failed_at(member) => {
                    return Err(Error::not_found("Membership", user_id.to_string()))
                }
                Err(e) if e.failed_at(already) => return Ok(()),
                Err(e) => return Err(e.unexpected("add group member")),
            }
        }
        Err(lost_race("group"))
    }

    async fn remove_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let group = live(self.table.get(group_key(org_id, group_id)).await?)?;
            let Some(group) = group else { return Ok(()) };
            let rev = members_rev(&group)?;
            let mut tx = Tx::new();
            tx.check(&self.table, group.key()?, same_members(rev));
            let key = group_member_key(org_id, group_id, rev, user_id);
            tx.delete(&self.table, key, None);
            let key = user_group_key(org_id, user_id, group_id);
            tx.delete(&self.table, key, None);
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("remove group member")),
            }
        }
        Err(lost_race("group"))
    }

    async fn list_group_members(&self, org_id: Uuid, group_id: Uuid) -> Result<Vec<Uuid>, Error> {
        for attempt in 0..MAX_RACES {
            let keys = [group_key(org_id, group_id), org_key(org_id)];
            let [group, org] = get_array(&self.table, keys).await?;
            let (Some(group), Some(_)) = (live(group)?, live(org)?) else {
                return Ok(Vec::new());
            };
            let rev = members_rev(&group)?;
            let prefix = revision_prefix(group_id, rev);
            let items = self.table.query(&org_pk(org_id), &prefix).await?;
            // Replaced meanwhile, the list may be half deleted.
            let after = live(self.table.get(group.key()?).await?)?;
            let Some(after) = after else {
                return Ok(Vec::new());
            };
            if members_rev(&after)? != rev {
                backoff(attempt).await;
                continue;
            }
            let mut members = items
                .iter()
                .map(|item| Ok((item.time("added_at")?, item.uuid("user_id")?)))
                .collect::<Result<Vec<_>, Error>>()?;
            members.sort();
            return Ok(members.into_iter().map(|(_, user_id)| user_id).collect());
        }
        Err(lost_race("group"))
    }

    async fn list_groups_for_org(&self, org_id: Uuid) -> Result<Vec<Group>, Error> {
        let items = self.groups(org_id).await?;
        let mut groups = items
            .iter()
            .map(group_from)
            .collect::<Result<Vec<_>, _>>()?;
        groups.sort_by_key(|g| (g.created_at, g.group_id));
        Ok(groups)
    }

    async fn list_groups_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<Group>, Error> {
        let mut groups = groups_of(&self.table, org_id, user_id)
            .await?
            .iter()
            .map(group_from)
            .collect::<Result<Vec<_>, _>>()?;
        groups.sort_by_key(|g| (g.created_at, g.group_id));
        Ok(groups)
    }
}

/// The groups of an organization a user is directly in.
pub(crate) async fn groups_of(
    table: &Table,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<Item>, Error> {
    let (partition, prefix) = (user_pk(user_id), format!("GROUP#{org_id}#"));
    let pointers = table.query(&partition, &prefix);
    let (pointers, org) = tokio::try_join!(pointers, table.get(org_key(org_id)))?;
    if live(org)?.is_none() {
        return Ok(Vec::new());
    }
    let keys = pointers
        .iter()
        .map(|p| Ok(group_key(org_id, p.uuid("group_id")?)))
        .collect::<Result<Vec<_>, Error>>()?;
    let mut groups = Vec::new();
    for item in table.get_many(&keys).await? {
        groups.extend(live(item)?);
    }
    for attempt in 0..MAX_RACES {
        let keys = groups
            .iter()
            .map(|g| {
                let id = g.uuid("group_id")?;
                Ok(group_member_key(org_id, id, members_rev(g)?, user_id))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let members = table.get_many(&keys).await?;
        // Missing under the revision read: not a member, or it was replaced
        // meanwhile.
        let mut missing = Vec::new();
        let mut found = Vec::new();
        for (group, member) in groups.into_iter().zip(members) {
            match member {
                Some(_) => found.push(group),
                None => missing.push(group),
            }
        }
        let keys = missing
            .iter()
            .map(Item::key)
            .collect::<Result<Vec<_>, _>>()?;
        let mut replaced = false;
        for (old, new) in missing.iter().zip(table.get_many(&keys).await?) {
            if let Some(new) = live(new)? {
                if members_rev(&new)? != members_rev(old)? {
                    replaced = true;
                    found.push(new);
                }
            }
        }
        groups = found;
        if !replaced {
            return Ok(groups);
        }
        backoff(attempt).await;
    }
    Err(lost_race("group"))
}
