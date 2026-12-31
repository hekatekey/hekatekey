//! Groups of an organization and their members.

use std::collections::HashMap;

use async_trait::async_trait;
use bson::{doc, Document};
use hekatekey_core::Error;
use hekatekey_identity::group::{Group, GroupStore};
use uuid::Uuid;

use super::org::authorization_changed;
use super::{of_one_moment, GROUPS, GROUP_MEMBERS, MEMBERSHIPS, ORGANIZATIONS};
use crate::db::{micros, Db};
use crate::transaction;
use crate::value::{now, uuid, uuids, Fields, IN};
use crate::work::Job;

#[derive(Clone, Debug)]
pub struct FirestoreGroupStore {
    db: Db,
}

impl FirestoreGroupStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn groups_from(found: Option<Vec<Document>>) -> Result<Vec<Group>, Error> {
    let found = found.unwrap_or_default();
    let groups: Result<Vec<_>, _> = found.iter().map(group_from).collect();
    let mut groups = groups?;
    groups.sort_by_key(|group| (group.created_at, group.group_id));
    Ok(groups)
}

fn group_from(document: &Document) -> Result<Group, Error> {
    Ok(Group {
        group_id: document.uuid("_id")?,
        org_id: document.uuid("org_id")?,
        name: document.text("name")?,
        parent_group_id: document.opt_uuid("parent_group_id")?,
        created_at: document.at("created_at")?,
    })
}

fn no_group(group_id: Uuid) -> Error {
    Error::not_found("Group", group_id.to_string())
}

fn of_org(org_id: Uuid, group_id: Uuid) -> Document {
    doc! { "_id": uuid(group_id), "org_id": uuid(org_id) }
}

/// `root` and every group below it, `root` first.
fn subtree(groups: &[Group], root: Uuid) -> Vec<Uuid> {
    let mut children: HashMap<Uuid, Vec<Uuid>> = HashMap::new();
    for group in groups {
        if let Some(parent) = group.parent_group_id {
            children.entry(parent).or_default().push(group.group_id);
        }
    }
    let mut found = vec![root];
    let mut next = 0;
    while let Some(group) = found.get(next) {
        // Removed when visited, so that not even a cycle is walked twice.
        found.extend(children.remove(group).unwrap_or_default());
        next += 1;
    }
    found
}

#[async_trait]
impl GroupStore for FirestoreGroupStore {
    #[tracing::instrument(skip(self, name), fields(%org_id, ?parent_group_id))]
    async fn create_group(
        &self,
        org_id: Uuid,
        name: &str,
        parent_group_id: Option<Uuid>,
    ) -> Result<Group, Error> {
        let group = Group {
            group_id: Uuid::now_v7(),
            org_id,
            name: name.to_string(),
            parent_group_id,
            created_at: now(),
        };
        transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            if let Some(parent) = parent_group_id {
                if tx.find(GROUPS, of_org(org_id, parent)).await?.is_none() {
                    return Err(no_group(parent).into());
                }
            }
            let document = doc! {
                "_id": uuid(group.group_id),
                "org_id": uuid(org_id),
                "name": name,
                "parent_group_id": parent_group_id.map(uuid),
                "instance_id": uuid(Uuid::new_v4()),
                "created_at": micros(group.created_at),
            };
            tx.insert_missing(GROUPS, document).await
        })?;
        Ok(group)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id))]
    async fn get_group(&self, org_id: Uuid, group_id: Uuid) -> Result<Group, Error> {
        // Groups go after their organization, so both have to be there.
        let (group, org): (Option<Document>, Option<Document>) = tokio::try_join!(
            self.db.authorizing_read(GROUPS, uuid(group_id)),
            self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
        )?;
        let (Some(group), Some(_)) = (group, org) else {
            return Err(no_group(group_id));
        };
        let group = group_from(&group)?;
        if group.org_id != org_id {
            return Err(no_group(group_id));
        }
        Ok(group)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id))]
    async fn delete_group(&self, org_id: Uuid, group_id: Uuid) -> Result<(), Error> {
        let work = transaction!(&self.db, |tx| {
            if tx.find(GROUPS, of_org(org_id, group_id)).await?.is_none() {
                return Err(no_group(group_id).into());
            }
            authorization_changed(tx, org_id).await?;
            let found = tx.list(GROUPS, doc! { "org_id": uuid(org_id) }).await?;
            let groups: Result<Vec<_>, _> = found.iter().map(group_from).collect();
            let deleted = subtree(&groups?, group_id);
            for ids in deleted.chunks(IN) {
                let these = doc! { "_id": { "$in": uuids(ids.iter().copied()) } };
                tx.delete(GROUPS, these).await?;
            }
            Job::Groups(deleted).leave(tx).await
        })?;
        work.start(&self.db).await;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id, %user_id))]
    async fn add_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error> {
        let id = format!("{group_id}:{user_id}");
        let member = doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) };
        transaction!(&self.db, |tx| {
            if tx.find(GROUPS, of_org(org_id, group_id)).await?.is_none() {
                return Err(no_group(group_id).into());
            }
            if tx.find(MEMBERSHIPS, member.clone()).await?.is_none() {
                return Err(Error::not_found("Membership", user_id.to_string()).into());
            }
            if tx.find(GROUP_MEMBERS, doc! { "_id": &id }).await?.is_some() {
                return Ok(());
            }
            authorization_changed(tx, org_id).await?;
            let document = doc! {
                "_id": &id,
                "org_id": uuid(org_id),
                "group_id": uuid(group_id),
                "user_id": uuid(user_id),
                "added_at": micros(now()),
            };
            tx.insert_missing(GROUP_MEMBERS, document).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id, %user_id))]
    async fn remove_group_member(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        user_id: Uuid,
    ) -> Result<(), Error> {
        let member = doc! {
            "_id": format!("{group_id}:{user_id}"),
            "org_id": uuid(org_id),
        };
        transaction!(&self.db, |tx| {
            if tx.delete(GROUP_MEMBERS, member.clone()).await? == 0 {
                return Ok(());
            }
            authorization_changed(tx, org_id).await
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %group_id))]
    async fn list_group_members(&self, org_id: Uuid, group_id: Uuid) -> Result<Vec<Uuid>, Error> {
        let found = of_one_moment!(&self.db, org_id, |tx| {
            // Members go after their group.
            if tx.find(GROUPS, of_org(org_id, group_id)).await?.is_none() {
                return Ok(Vec::new());
            }
            let of_group = doc! { "group_id": uuid(group_id), "org_id": uuid(org_id) };
            tx.list(GROUP_MEMBERS, of_group).await
        })?;
        let mut members = found
            .iter()
            .flatten()
            .map(|member| Ok((member.at("added_at")?, member.uuid("user_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        members.sort_unstable();
        Ok(members.into_iter().map(|(_, user_id)| user_id).collect())
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_groups_for_org(&self, org_id: Uuid) -> Result<Vec<Group>, Error> {
        groups_from(of_one_moment!(&self.db, org_id, |tx| {
            tx.list(GROUPS, doc! { "org_id": uuid(org_id) }).await
        })?)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn list_groups_for_user(&self, org_id: Uuid, user_id: Uuid) -> Result<Vec<Group>, Error> {
        let of_user = doc! { "org_id": uuid(org_id), "user_id": uuid(user_id) };
        groups_from(of_one_moment!(&self.db, org_id, |tx| {
            let found = tx.list(GROUP_MEMBERS, of_user.clone()).await?;
            if found.is_empty() {
                return Ok(Vec::new());
            }
            let ids: Result<Vec<_>, _> = found.iter().map(|m| m.uuid("group_id")).collect();
            let mut groups = Vec::with_capacity(found.len());
            for ids in ids?.chunks(IN) {
                let these = uuids(ids.iter().copied());
                let theirs = doc! { "_id": { "$in": these }, "org_id": uuid(org_id) };
                groups.extend(tx.list(GROUPS, theirs).await?);
            }
            Ok(groups)
        })?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_subtree_has_every_descendant_and_nothing_else() {
        let ids: Vec<Uuid> = (0..5).map(|_| Uuid::new_v4()).collect();
        let group = |id: usize, parent: Option<usize>| Group {
            group_id: ids[id],
            org_id: Uuid::nil(),
            name: String::new(),
            parent_group_id: parent.map(|parent| ids[parent]),
            created_at: now(),
        };
        let groups = [
            group(4, Some(2)),
            group(2, Some(1)),
            group(1, Some(0)),
            group(0, None),
            group(3, Some(0)),
        ];
        assert_eq!(subtree(&groups, ids[1]), [ids[1], ids[2], ids[4]]);
        assert_eq!(subtree(&groups, ids[0]).len(), 5);
        assert_eq!(subtree(&groups, ids[3]), [ids[3]]);
        let cycle = [group(0, Some(1)), group(1, Some(0))];
        assert_eq!(subtree(&cycle, ids[0]).len(), 3);
    }
}
