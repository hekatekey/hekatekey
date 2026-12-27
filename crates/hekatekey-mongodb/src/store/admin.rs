//! User administration, session administration, access state, and platform
//! operators.

use std::collections::HashMap;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::{
    first_after, AccessState, MemberQuery, MemberRecord, SessionAdminStore, UserAdminStore,
    MAX_MEMBER_PAGE,
};
use hekatekey_identity::org_store::Membership;
use hekatekey_identity::rules::MemberStanding;
use hekatekey_identity::session::Session;
use hekatekey_identity::storage::AdminStorage;
use mongodb::bson::{doc, Document};
use uuid::Uuid;

use super::org::{
    authorization_changed, member_id, membership_from, no_member, no_org, no_user, user_from,
};
use super::owners;
use super::session::{list_active_for_org, revoke_all, standing, RevokeScope};
use super::{of_one_moment, MEMBERSHIPS, ORGANIZATIONS, PLATFORM_ADMINS, SESSION_ACTIVITY, USERS};
use crate::db::{db_error, micros, Db};
use crate::transaction;
use crate::value::{now, uuid, uuids, Fields};

/// Collection owned by the SCIM store (`scim_users`), read here for member
/// directory `user_name` resolution.
const SCIM_USERS_COLLECTION: &str = "scim_users";

const CHUNK: usize = 500;

#[derive(Clone, Debug)]
pub struct MongoAdminStore {
    db: Db,
}

impl MongoAdminStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

fn record_from(
    member: &Document,
    user: &Document,
    activity: Option<&Document>,
    scim_user: Option<&Document>,
) -> Result<MemberRecord, Error> {
    let account = user_from(user)?;
    let scim_name = scim_user
        .map(|doc| doc.opt_text("user_name"))
        .transpose()?
        .flatten();
    let user_name = scim_name.or_else(|| account.email.clone());
    Ok(MemberRecord {
        user_name,
        user: account,
        membership: membership_from(member)?,
        suspended_at: member.opt_at("suspended_at")?,
        disabled_at: user.opt_at("disabled_at")?,
        last_sign_in_at: activity
            .map(|doc| doc.opt_at("last_sign_in_at"))
            .transpose()?
            .flatten(),
        last_seen_at: activity
            .map(|doc| doc.opt_at("last_seen_at"))
            .transpose()?
            .flatten(),
    })
}

#[async_trait]
impl UserAdminStore for MongoAdminStore {
    #[tracing::instrument(skip(self, query), fields(%org_id))]
    async fn list_member_records(
        &self,
        org_id: Uuid,
        query: &MemberQuery,
    ) -> Result<(Vec<MemberRecord>, u64), Error> {
        let members = of_one_moment!(&self.db, org_id, |tx| {
            tx.list(MEMBERSHIPS, doc! { "org_id": uuid(org_id) }).await
        })?;
        let Some(members) = members else {
            return Ok((Vec::new(), 0));
        };
        if members.is_empty() {
            return Ok((Vec::new(), 0));
        }

        let user_ids: Vec<Uuid> = members
            .iter()
            .map(|m| m.uuid("user_id"))
            .collect::<Result<_, _>>()?;
        let mut users = HashMap::with_capacity(user_ids.len());
        for chunk in user_ids.chunks(CHUNK) {
            for doc in self
                .db
                .list(
                    USERS,
                    doc! { "_id": { "$in": uuids(chunk.iter().copied()) } },
                )
                .await?
            {
                users.insert(doc.uuid("_id")?, doc);
            }
        }
        let (activity_docs, scim_docs) = tokio::try_join!(
            self.db
                .list(SESSION_ACTIVITY, doc! { "org_id": uuid(org_id) }),
            self.db
                .list(SCIM_USERS_COLLECTION, doc! { "org_id": uuid(org_id) }),
        )?;
        let mut activities = HashMap::with_capacity(activity_docs.len());
        for doc in activity_docs {
            activities.insert(doc.uuid("user_id")?, doc);
        }
        let mut scim_users = HashMap::with_capacity(scim_docs.len());
        for doc in scim_docs {
            scim_users.insert(doc.uuid("user_id")?, doc);
        }

        let needle = query
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);
        let mut records = Vec::with_capacity(members.len());
        for member in &members {
            let uid = member.uuid("user_id")?;
            let Some(user) = users.get(&uid) else {
                continue;
            };
            let record = record_from(member, user, activities.get(&uid), scim_users.get(&uid))?;
            if let Some(status) = query.status {
                if record.membership.status != status {
                    continue;
                }
            }
            if let Some(suspended) = query.suspended {
                if record.suspended_at.is_some() != suspended {
                    continue;
                }
            }
            if let Some(needle) = &needle {
                let matches = |value: Option<&str>| {
                    value.is_some_and(|v| v.to_lowercase().contains(needle.as_str()))
                };
                if !matches(record.user.email.as_deref())
                    && !matches(record.user.display_name.as_deref())
                    && !matches(record.user_name.as_deref())
                {
                    continue;
                }
            }
            records.push(record);
        }
        records.sort_by_key(|r| (r.membership.invited_at, r.membership.user_id));
        let total = records.len() as u64;
        let offset = query.offset as usize;
        let limit = query.limit.clamp(1, MAX_MEMBER_PAGE) as usize;
        let page = records.into_iter().skip(offset).take(limit).collect();
        Ok((page, total))
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn get_member_record(&self, org_id: Uuid, user_id: Uuid) -> Result<MemberRecord, Error> {
        let mem_id = member_id(org_id, user_id);
        let (org, member, user, activity, scim): (
            Option<Document>,
            Option<Document>,
            Option<Document>,
            Option<Document>,
            Option<Document>,
        ) = tokio::try_join!(
            self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
            self.db.authorizing_read(MEMBERSHIPS, mem_id.as_str()),
            self.db.authorizing_read(USERS, uuid(user_id)),
            self.db.authorizing_read(SESSION_ACTIVITY, mem_id.as_str()),
            self.db
                .authorizing_read(SCIM_USERS_COLLECTION, mem_id.as_str()),
        )?;
        let (Some(_), Some(member), Some(user)) = (org, member, user) else {
            return Err(no_member(org_id, user_id));
        };
        record_from(&member, &user, activity.as_ref(), scim.as_ref())
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, suspended))]
    async fn set_member_suspended(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        suspended: bool,
    ) -> Result<(), Error> {
        let id = member_id(org_id, user_id);
        transaction!(&self.db, |tx| {
            authorization_changed(tx, org_id).await?;
            owners::check_change(tx, org_id, user_id, |now| {
                Some(MemberStanding { suspended, ..now })
            })
            .await?;
            let Some(member) = tx.find(MEMBERSHIPS, doc! { "_id": &id }).await? else {
                return Err(no_member(org_id, user_id).into());
            };
            let update = if suspended {
                let activity = tx.find(SESSION_ACTIVITY, doc! { "_id": &id }).await?;
                let org = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await?;
                let prev = member.opt_at("suspended_at")?.map(micros);
                let since_before = member
                    .opt_at("sign_ins_since")?
                    .max(
                        activity
                            .as_ref()
                            .map(|d| d.opt_at("sign_ins_since"))
                            .transpose()?
                            .flatten(),
                    )
                    .max(
                        org.as_ref()
                            .map(|d| d.opt_at("sign_ins_since"))
                            .transpose()?
                            .flatten(),
                    );
                let at = first_after(now(), since_before);
                doc! {
                    "$set": {
                        "suspended_at": prev.unwrap_or_else(|| micros(at)),
                        "sign_ins_since": micros(at),
                    },
                    "$inc": { "rev": 1_i64 },
                }
            } else {
                doc! {
                    "$set": { "suspended_at": null },
                    "$inc": { "rev": 1_i64 },
                }
            };
            tx.update(MEMBERSHIPS, &id, update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id, disabled))]
    async fn set_user_disabled(&self, user_id: Uuid, disabled: bool) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(user) = tx.find(USERS, doc! { "_id": uuid(user_id) }).await? else {
                return Err(no_user(user_id).into());
            };
            let update = if disabled {
                let prev = user.opt_at("disabled_at")?.map(micros);
                let at = first_after(now(), user.opt_at("sign_ins_since")?);
                doc! {
                    "$set": {
                        "disabled_at": prev.unwrap_or_else(|| micros(at)),
                        "sign_ins_since": micros(at),
                    },
                    "$inc": { "rev": 1_i64 },
                }
            } else {
                doc! {
                    "$set": { "disabled_at": null },
                    "$inc": { "rev": 1_i64 },
                }
            };
            tx.update(USERS, uuid(user_id), update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, suspended))]
    async fn set_organization_suspended(&self, org_id: Uuid, suspended: bool) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let Some(org) = tx.find(ORGANIZATIONS, doc! { "_id": uuid(org_id) }).await? else {
                return Err(no_org(org_id).into());
            };
            let update = if suspended {
                let prev = org.opt_at("suspended_at")?.map(micros);
                let at = first_after(now(), org.opt_at("sign_ins_since")?);
                doc! {
                    "$set": {
                        "suspended_at": prev.unwrap_or_else(|| micros(at)),
                        "sign_ins_since": micros(at),
                    },
                    "$inc": { "rev": 1_i64 },
                }
            } else {
                doc! {
                    "$set": { "suspended_at": null },
                    "$inc": { "rev": 1_i64 },
                }
            };
            tx.update(ORGANIZATIONS, uuid(org_id), update).await?;
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn set_tokens_not_before(
        &self,
        org_id: Uuid,
        not_before: Option<DateTime<Utc>>,
    ) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            let update = match not_before {
                Some(at) => doc! {
                    "$set": { "tokens_not_before": micros(at) },
                    "$inc": { "rev": 1_i64 },
                },
                None => doc! {
                    "$set": { "tokens_not_before": null },
                    "$inc": { "rev": 1_i64 },
                },
            };
            if !tx.update(ORGANIZATIONS, uuid(org_id), update).await? {
                return Err(no_org(org_id).into());
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(?user_id, %org_id))]
    async fn access_state(
        &self,
        user_id: Option<Uuid>,
        org_id: Uuid,
    ) -> Result<AccessState, Error> {
        if let Some(user_id) = user_id {
            return Ok(self.member_standing(org_id, user_id).await?.1);
        }
        let org: Option<Document> = self
            .db
            .authorizing_read(ORGANIZATIONS, uuid(org_id))
            .await?;
        Ok(standing(None, None, org.as_ref(), None)?.1)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn is_platform_admin(&self, user_id: Uuid) -> Result<bool, Error> {
        let (admin, user): (Option<Document>, Option<Document>) = tokio::try_join!(
            self.db.authorizing_read(PLATFORM_ADMINS, uuid(user_id)),
            self.db.authorizing_read(USERS, uuid(user_id)),
        )?;
        Ok(admin.is_some() && user.is_some())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn grant_platform_admin(&self, user_id: Uuid) -> Result<(), Error> {
        transaction!(&self.db, |tx| {
            if !tx.touch(USERS, uuid(user_id)).await? {
                return Err(no_user(user_id).into());
            }
            if tx
                .find(PLATFORM_ADMINS, doc! { "_id": uuid(user_id) })
                .await?
                .is_none()
            {
                tx.insert_missing(
                    PLATFORM_ADMINS,
                    doc! { "_id": uuid(user_id), "granted_at": micros(now()) },
                )
                .await?;
            }
            Ok(())
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn revoke_platform_admin(&self, user_id: Uuid) -> Result<(), Error> {
        self.db
            .collection::<Document>(PLATFORM_ADMINS)
            .delete_one(doc! { "_id": uuid(user_id) })
            .await
            .map_err(db_error)?;
        Ok(())
    }
}

#[async_trait]
impl SessionAdminStore for MongoAdminStore {
    #[tracing::instrument(skip(self), fields(%org_id, ?user_id))]
    async fn list_active_sessions_for_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Result<Vec<Session>, Error> {
        list_active_for_org(&self.db, org_id, user_id).await
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn revoke_sessions_for_user_in_org(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<u64, Error> {
        revoke_all(&self.db, RevokeScope::Member(org_id, user_id)).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn revoke_all_sessions_for_org(&self, org_id: Uuid) -> Result<u64, Error> {
        revoke_all(&self.db, RevokeScope::Org(org_id)).await
    }
}

#[async_trait]
impl AdminStorage for MongoAdminStore {
    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn member_standing(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<(Option<Membership>, AccessState), Error> {
        let mem_id = member_id(org_id, user_id);
        let (member, user, org, activity): (
            Option<Document>,
            Option<Document>,
            Option<Document>,
            Option<Document>,
        ) = tokio::try_join!(
            self.db.authorizing_read(MEMBERSHIPS, mem_id.as_str()),
            self.db.authorizing_read(USERS, uuid(user_id)),
            self.db.authorizing_read(ORGANIZATIONS, uuid(org_id)),
            self.db.authorizing_read(SESSION_ACTIVITY, mem_id.as_str()),
        )?;
        standing(
            member.as_ref(),
            user.as_ref(),
            org.as_ref(),
            activity.as_ref(),
        )
    }
}
