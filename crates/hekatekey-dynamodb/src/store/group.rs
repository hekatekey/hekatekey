use std::collections::HashMap;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::group::{Group, GroupStore};
use uuid::Uuid;

use super::org::tie_to_member;
use super::{get_array, live, lost_race, now, org_key, org_pk, query_org, MAX_RACES};
use crate::item::Item;
use crate::key::Key;
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::work::{self, Job};

store! {
    /// Groups and their members.
    DynamoGroupStore
}

pub(crate) fn group_key(org_id: Uuid, group_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("GROUP#{group_id}"))
}
/// A group's members; the reverse of [`user_group_key`].
pub(crate) fn group_member_prefix(group_id: Uuid) -> String {
    format!("GM#{group_id}#")
}
pub(crate) fn group_member_key(org_id: Uuid, group_id: Uuid, user_id: Uuid) -> Key {
    let prefix = group_member_prefix(group_id);
    Key::new(org_pk(org_id), format!("{prefix}{user_id}"))
}
pub(crate) fn user_group_key(org_id: Uuid, user_id: Uuid, group_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("UG#{user_id}#{group_id}"))
}

fn group_from(item: &Item) -> Result<Group, Error> {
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
    /// Snapshot every item deleted by [`GroupStore::delete_group`] for the
    /// subtree rooted at `group_id` (group records, member pointers, and group
    /// role mappings) so a rolled-back partial import can restore them verbatim.
    pub(crate) async fn snapshot_group_subtree(
        &self,
        org_id: Uuid,
        group_id: Uuid,
    ) -> Result<Vec<Item>, Error> {
        let items_all = self.groups(org_id).await?;
        let mut groups = Vec::with_capacity(items_all.len());
        let mut by_id = HashMap::new();
        for item in items_all {
            let group = group_from(&item)?;
            by_id.insert(group.group_id, item);
            groups.push(group);
        }
        if !by_id.contains_key(&group_id) {
            return Ok(Vec::new());
        }
        let ids = subtree(&groups, group_id);
        let mut snapshot = Vec::new();
        for id in ids {
            if let Some(item) = by_id.remove(&id) {
                snapshot.push(item);
            }
            let gu_items = query_org(&self.table, org_id, &format!("GU#{id}#")).await?;
            let mut ug_keys = Vec::with_capacity(gu_items.len());
            for gu in &gu_items {
                ug_keys.push(user_group_key(org_id, gu.uuid("user_id")?, id));
            }
            snapshot.extend(gu_items);
            if !ug_keys.is_empty() {
                snapshot.extend(self.table.get_many(&ug_keys).await?.into_iter().flatten());
            }
            snapshot.extend(
                query_org(&self.table, org_id, &format!("KC#HOLD#group#{id}#ROLE#")).await?,
            );
        }
        Ok(snapshot)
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
        let item = Item::new(group_key(org_id, group_id), "group")
            .with("org_id", org_id)
            .with("group_id", group_id)
            .with("name", name)
            .with_opt("parent_group_id", parent_group_id)
            .with("created_at", now());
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
                    let deleted = Expr::new("SET deleted_at = :now").value(":now", now());
                    let unchanged = Expr::new("v = :v AND attribute_not_exists(deleted_at)")
                        .value(":v", revisions[id]);
                    let key = group_key(org_id, *id);
                    tx.update(&self.table, key, deleted, Some(unchanged));
                    let job = Job::DeleteGroup(org_id, *id);
                    work.push(work::enqueue(&self.table, &mut tx, job));
                }
                match self.table.commit(tx).await {
                    Ok(()) => {}
                    Err(crate::TxError::Condition(_)) => {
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
        let mut tx = Tx::new();
        let key = group_key(org_id, group_id);
        let group = tx.check(&self.table, key, Expr::live());
        let org = tx.check(&self.table, org_key(org_id), Expr::live());
        let member = tie_to_member(&self.table, &mut tx, org_id, user_id);
        let item = Item::new(group_member_key(org_id, group_id, user_id), "group_member")
            .with("group_id", group_id)
            .with("user_id", user_id)
            .with("added_at", now());
        let already = tx.put(&self.table, item, Some(Expr::absent()));
        let reverse = Item::new(user_group_key(org_id, user_id, group_id), "user_group")
            .with("group_id", group_id);
        tx.put(&self.table, reverse, None);
        match self.table.commit(tx).await {
            Ok(()) => Ok(()),
            Err(e) if e.failed_at(group) || e.failed_at(org) => Err(no_group(group_id)),
            Err(e) if e.failed_at(member) => {
                Err(Error::not_found("Membership", user_id.to_string()))
            }
            Err(e) if e.failed_at(already) => Ok(()),
            Err(e) => Err(e.unexpected("add group member")),
        }
    }

    async fn remove_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error> {
        let mut tx = Tx::new();
        let key = group_member_key(org_id, group_id, user_id);
        tx.delete(&self.table, key, None);
        let key = user_group_key(org_id, user_id, group_id);
        tx.delete(&self.table, key, None);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("remove group member"))
    }

    async fn list_group_members(&self, org_id: Uuid, group_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let prefix = group_member_prefix(group_id);
        let (group, items) = tokio::try_join!(
            self.table.get(group_key(org_id, group_id)),
            query_org(&self.table, org_id, &prefix)
        )?;
        if live(group)?.is_none() {
            return Ok(Vec::new());
        }
        let mut members = items
            .iter()
            .map(|item| Ok((item.time("added_at")?, item.uuid("user_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        members.sort();
        Ok(members.into_iter().map(|(_, user_id)| user_id).collect())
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
        let pointers = query_org(&self.table, org_id, &format!("UG#{user_id}#")).await?;
        let keys = pointers
            .iter()
            .map(|p| Ok(group_key(org_id, p.uuid("group_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let mut groups = Vec::new();
        for item in self.table.get_many(&keys).await? {
            if let Some(item) = live(item)? {
                groups.push(group_from(&item)?);
            }
        }
        groups.sort_by_key(|g| (g.created_at, g.group_id));
        Ok(groups)
    }
}
