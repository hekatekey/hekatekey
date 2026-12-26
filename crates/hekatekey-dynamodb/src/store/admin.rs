use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::{
    AccessState, MemberQuery, MemberRecord, SessionAdminStore, UserAdminStore, MAX_MEMBER_PAGE,
};
use hekatekey_identity::org_store::Membership;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::Session;
use hekatekey_identity::storage::AdminStorage;
use uuid::Uuid;

use super::org::{membership_from, user_from};
use super::session::{list_active, revoke_all, Scope};
use super::{
    activity_key, get_array, live, member_key, now, org_key, org_pk, query_org, user_key, user_pk,
};
use crate::item::Item;
use crate::key::Key;
use crate::tx::{Expr, Tx};

store! {
    /// User and session administration.
    DynamoAdminStore
}

fn platform_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "PLATFORM")
}

/// A member's record, without what only their activity item tells.
fn record_from(member: &Item, user: &Item) -> Result<MemberRecord, Error> {
    let account = user_from(user)?;
    Ok(MemberRecord {
        user_name: account.email.clone(),
        user: account,
        membership: membership_from(member)?,
        suspended_at: member.opt_time("suspended_at")?,
        disabled_at: user.opt_time("disabled_at")?,
        last_sign_in_at: None,
        last_seen_at: None,
    })
}

fn add_activity(record: &mut MemberRecord, activity: Option<&Item>) -> Result<(), Error> {
    if let Some(activity) = activity {
        record.last_sign_in_at = activity.opt_time("last_sign_in_at")?;
        record.last_seen_at = activity.opt_time("last_seen_at")?;
    }
    Ok(())
}

/// `now`, or just after `since` where another server's clock is ahead: a
/// sign-in that begins here has not ended already.
pub(super) fn after(now: DateTime<Utc>, since: Option<DateTime<Utc>>) -> DateTime<Utc> {
    since.map_or(now, |since| now.max(since + Duration::microseconds(1)))
}

/// Set a block's time, keeping the first one, and end the sign-ins in
/// progress; or remove it.
fn block(attribute: &str, blocked: bool) -> Expr {
    if blocked {
        Expr::new(format!(
            "SET {attribute} = if_not_exists({attribute}, :now), sign_ins_since = :now"
        ))
        .value(":now", now())
    } else {
        Expr::new(format!("REMOVE {attribute}"))
    }
}

/// A membership and what [`UserAdminStore::access_state`] says of it, of the
/// member's, the user's, the organization's and the activity's items.
pub(super) fn standing(
    [member, user, org, activity]: [Option<Item>; 4],
) -> Result<(Option<Membership>, AccessState), Error> {
    let org = live(org)?;
    // What a deleted organization still holds is on its way out.
    let member = member.filter(|_| org.is_some());
    let time = |item: &Option<Item>, name: &str| match item {
        Some(item) => item.opt_time(name),
        None => Ok(None),
    };
    let since = [&member, &user, &org, &activity].map(|item| time(item, "sign_ins_since"));
    let since = since.into_iter().collect::<Result<Vec<_>, _>>()?;
    let sign_ins_since = since.into_iter().flatten().max();
    let state = AccessState {
        user_disabled_at: time(&user, "disabled_at")?,
        membership_suspended_at: time(&member, "suspended_at")?,
        organization_suspended_at: time(&org, "suspended_at")?,
        tokens_not_before: time(&org, "tokens_not_before")?,
        sign_ins_since,
        read_at: after(now(), sign_ins_since),
    };
    Ok((member.as_ref().map(membership_from).transpose()?, state))
}

impl DynamoAdminStore {
    /// Every member's record, oldest membership first, without activity.
    async fn records(&self, org_id: Uuid) -> Result<Vec<MemberRecord>, Error> {
        let members = query_org(&self.table, org_id, "MEMBER#").await?;
        let keys = members
            .iter()
            .map(|m| Ok(user_key(m.uuid("user_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let users = self.table.get_many(&keys).await?;
        let mut records = Vec::with_capacity(members.len());
        for (member, user) in members.iter().zip(&users) {
            if let Some(user) = user {
                records.push(record_from(member, user)?);
            }
        }
        records.sort_by_key(|r| (r.membership.invited_at, r.user.user_id));
        Ok(records)
    }
}

#[async_trait]
impl UserAdminStore for DynamoAdminStore {
    /// Reads the whole organization, whatever the page.
    async fn list_member_records(
        &self,
        org_id: Uuid,
        query: &MemberQuery,
    ) -> Result<(Vec<MemberRecord>, u64), Error> {
        let search = query.search.as_deref().map(str::trim).unwrap_or_default();
        let search = search.to_lowercase();
        let found = |text: &str| text.to_lowercase().contains(&search);
        let mut records = self.records(org_id).await?;
        records.retain(|r| {
            (search.is_empty()
                || r.user.email.as_deref().is_some_and(found)
                || r.user.display_name.as_deref().is_some_and(found))
                && query.status.is_none_or(|s| r.membership.status == s)
                && query
                    .suspended
                    .is_none_or(|s| r.suspended_at.is_some() == s)
        });
        let total = records.len() as u64;
        let mut page: Vec<MemberRecord> = records
            .into_iter()
            .skip(query.offset as usize)
            .take(query.limit.clamp(1, MAX_MEMBER_PAGE) as usize)
            .collect();
        let keys: Vec<Key> = page
            .iter()
            .map(|r| activity_key(org_id, r.user.user_id))
            .collect();
        let activity = self.table.get_many(&keys).await?;
        for (record, activity) in page.iter_mut().zip(&activity) {
            add_activity(record, activity.as_ref())?;
        }
        Ok((page, total))
    }

    async fn get_member_record(&self, org_id: Uuid, user_id: Uuid) -> Result<MemberRecord, Error> {
        let keys = [
            member_key(org_id, user_id),
            user_key(user_id),
            org_key(org_id),
            activity_key(org_id, user_id),
        ];
        let [member, user, org, activity] = get_array(&self.table, keys).await?;
        let (Some(member), Some(user), Some(_)) = (member, user, live(org)?) else {
            return Err(Error::not_found("Membership", user_id.to_string()));
        };
        let mut record = record_from(&member, &user)?;
        add_activity(&mut record, activity.as_ref())?;
        Ok(record)
    }

    async fn set_member_suspended(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        suspended: bool,
    ) -> Result<(), Error> {
        let key = member_key(org_id, user_id);
        let update = block("suspended_at", suspended);
        self.table
            .update(key, update, Some(Expr::exists()))
            .await?
            .map(|_| ())
            .ok_or_else(|| Error::not_found("Membership", user_id.to_string()))
    }

    async fn count_usable_owners(&self, org_id: Uuid) -> Result<u32, Error> {
        let members = query_org(&self.table, org_id, "MEMBER#").await?;
        let mut owners = Vec::new();
        for member in &members {
            let membership = membership_from(member)?;
            if membership.role == Role::Owner
                && membership.status == MemberStatus::Active
                && member.opt_time("suspended_at")?.is_none()
            {
                owners.push(user_key(membership.user_id));
            }
        }
        let mut usable = 0;
        for user in self.table.get_many(&owners).await?.into_iter().flatten() {
            usable += u32::from(user.opt_time("disabled_at")?.is_none());
        }
        Ok(usable)
    }

    async fn set_user_disabled(&self, user_id: Uuid, disabled: bool) -> Result<(), Error> {
        let update = block("disabled_at", disabled);
        self.table
            .update(user_key(user_id), update, Some(Expr::exists()))
            .await?
            .map(|_| ())
            .ok_or_else(|| Error::not_found("User", user_id.to_string()))
    }

    async fn set_organization_suspended(&self, org_id: Uuid, suspended: bool) -> Result<(), Error> {
        let update = block("suspended_at", suspended);
        self.table
            .update(org_key(org_id), update, Some(Expr::live()))
            .await?
            .map(|_| ())
            .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))
    }

    async fn set_tokens_not_before(
        &self,
        org_id: Uuid,
        not_before: Option<DateTime<Utc>>,
    ) -> Result<(), Error> {
        let update = match not_before {
            Some(at) => Expr::new("SET tokens_not_before = :at").value(":at", at),
            None => Expr::new("REMOVE tokens_not_before"),
        };
        self.table
            .update(org_key(org_id), update, Some(Expr::live()))
            .await?
            .map(|_| ())
            .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))
    }

    async fn access_state(
        &self,
        user_id: Option<Uuid>,
        org_id: Uuid,
    ) -> Result<AccessState, Error> {
        if let Some(user_id) = user_id {
            return Ok(self.member_standing(org_id, user_id).await?.1);
        }
        let org = live(self.table.get(org_key(org_id)).await?)?;
        Ok(match org {
            Some(org) => AccessState {
                organization_suspended_at: org.opt_time("suspended_at")?,
                tokens_not_before: org.opt_time("tokens_not_before")?,
                sign_ins_since: org.opt_time("sign_ins_since")?,
                read_at: after(now(), org.opt_time("sign_ins_since")?),
                ..AccessState::default()
            },
            None => AccessState {
                read_at: now(),
                ..AccessState::default()
            },
        })
    }

    async fn is_platform_admin(&self, user_id: Uuid) -> Result<bool, Error> {
        Ok(self.table.get(platform_key(user_id)).await?.is_some())
    }

    async fn grant_platform_admin(&self, user_id: Uuid) -> Result<(), Error> {
        let mut tx = Tx::new();
        tx.check(&self.table, user_key(user_id), Expr::exists());
        let item = Item::new(platform_key(user_id), "platform_admin").with("granted_at", now());
        tx.put(&self.table, item, None);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the user does not exist"))
    }

    async fn revoke_platform_admin(&self, user_id: Uuid) -> Result<(), Error> {
        self.table.delete_many(&[platform_key(user_id)]).await
    }
}

#[async_trait]
impl SessionAdminStore for DynamoAdminStore {
    async fn list_active_sessions_for_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
    ) -> Result<Vec<Session>, Error> {
        let prefix = match user_id {
            Some(user_id) => format!("SESSION#{user_id}#"),
            None => "SESSION#".to_string(),
        };
        list_active(&self.table, &org_pk(org_id), &prefix).await
    }

    async fn revoke_sessions_for_user_in_org(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<u64, Error> {
        revoke_all(&self.table, Scope::Member(org_id, user_id)).await
    }

    async fn revoke_all_sessions_for_org(&self, org_id: Uuid) -> Result<u64, Error> {
        revoke_all(&self.table, Scope::Org(org_id)).await
    }
}

#[async_trait]
impl AdminStorage for DynamoAdminStore {
    async fn member_standing(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<(Option<Membership>, AccessState), Error> {
        let keys = [
            member_key(org_id, user_id),
            user_key(user_id),
            org_key(org_id),
            // Where signing a member out leaves its mark.
            activity_key(org_id, user_id),
        ];
        standing(get_array(&self.table, keys).await?)
    }
}
