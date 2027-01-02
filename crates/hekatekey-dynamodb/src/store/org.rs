use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::org_store::{
    check_email, one_organization_only, validate_timezone, Membership, Organization,
    OrganizationStore, User,
};
use hekatekey_identity::role::{normalize_role, MemberStatus, Role};
use hekatekey_identity::rules::{validate_transfer_ownership, MemberStanding};
use uuid::Uuid;

use super::session::{next_event, same_mark};
use super::{
    activity_key, get_array, live, lost_race, member_key, now, org_key, owners, query_org,
    user_key, user_org_key, user_pk, MAX_RACES,
};
use super::{directory, federation, group, keycloak, required_actions};
use crate::item::Item;
use crate::key::Key;
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::unique::Unique;
use crate::work::{self, Job};
use crate::TxError;

store! {
    /// Organizations, users and memberships.
    DynamoOrganizationStore
}

pub(crate) fn organization_from(item: &Item) -> Result<Organization, Error> {
    Ok(Organization {
        org_id: item.uuid("org_id")?,
        name: item.str("name")?.to_string(),
        timezone: item.str("timezone")?.to_string(),
        created_at: item.time("created_at")?,
    })
}

pub(crate) fn user_from(item: &Item) -> Result<User, Error> {
    Ok(User {
        user_id: item.uuid("user_id")?,
        email: item.opt_str("email")?.map(str::to_string),
        display_name: item.opt_str("display_name")?.map(str::to_string),
        created_at: item.time("created_at")?,
    })
}

pub(crate) fn membership_from(item: &Item) -> Result<Membership, Error> {
    let status = match item.str("member_status")? {
        "pending" => MemberStatus::Pending,
        "active" => MemberStatus::Active,
        other => {
            return Err(Error::Internal(format!(
                "membership: unrecognized status {other:?}"
            )))
        }
    };
    Ok(Membership {
        org_id: item.uuid("org_id")?,
        user_id: item.uuid("user_id")?,
        role: normalize_role(item.str("member_role")?),
        status,
        invited_at: item.time("invited_at")?,
        joined_at: item.opt_time("joined_at")?,
    })
}

/// How emails are compared.
pub(super) fn normalized(email: &str) -> String {
    email.to_lowercase()
}

pub(super) fn email_sentinel<'a>(normalized: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "EMAIL",
        value: normalized,
    }
}

/// The user with `email`, compared case-insensitively.
pub(crate) async fn user_by_email(table: &Table, email: &str) -> Result<Option<Item>, Error> {
    let Some(owner) = email_sentinel(&[&normalized(email)]).owner(table).await? else {
        return Ok(None);
    };
    let user_id = Uuid::parse_str(&owner)
        .map_err(|_| Error::Database("an email's owner is not a user id".to_string()))?;
    table.get(user_key(user_id)).await
}

/// Actions that create an account: their conditions fail when the id, or
/// the email, is taken.
pub(crate) struct NewUser {
    pub user: User,
    pub put: usize,
    /// `None` without an email.
    pub claim: Option<usize>,
    /// The mark that there are accounts; `None` when it is there.
    pub accounts: Option<usize>,
}

impl NewUser {
    /// Whether the commit failed because the email is taken.
    pub fn email_taken(&self, error: &TxError) -> bool {
        self.claim.is_some_and(|claim| error.failed_at(claim))
    }

    /// Whether the commit failed because this is not the first account.
    pub fn not_first(&self, error: &TxError) -> bool {
        self.accounts.is_some_and(|mark| error.failed_at(mark))
    }
}

/// There is, or was, an account. Written with the first one; read by
/// `any_account_exists`, which must not depend on an index.
pub(crate) fn accounts_key() -> Key {
    Key::new("DEPLOYMENT", "ACCOUNTS")
}

/// With `only_first`, the commit also fails if another account came first.
pub(crate) async fn create_user(
    table: &Table,
    tx: &mut Tx,
    user_id: Uuid,
    email: Option<&str>,
    display_name: Option<&str>,
    only_first: bool,
) -> Result<NewUser, Error> {
    let user = User {
        user_id,
        email: email.map(str::to_string),
        display_name: display_name.map(str::to_string),
        created_at: now(),
    };
    let item = Item::new(user_key(user_id), "user")
        .with("user_id", user_id)
        .with_opt("email", email)
        .with_opt("display_name", display_name)
        .with("created_at", user.created_at);
    let put = tx.put(table, item, Some(Expr::absent()));
    let claim = email
        .map(|email| email_sentinel(&[&normalized(email)]).claim(table, tx, &user_id.to_string()));
    let accounts = match table.get(accounts_key()).await? {
        Some(_) => None,
        None => {
            let first = only_first.then(Expr::absent);
            Some(tx.put(table, Item::new(accounts_key(), "accounts"), first))
        }
    };
    Ok(NewUser {
        user,
        put,
        claim,
        accounts,
    })
}

/// Create an organization; the action's condition fails when the id is
/// taken.
pub(crate) fn create_org(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    name: &str,
) -> (Organization, usize) {
    let organization = Organization {
        org_id,
        name: name.to_string(),
        timezone: "UTC".to_string(),
        created_at: now(),
    };
    let item = Item::new(org_key(org_id), "organization")
        .with("org_id", org_id)
        .with("name", name)
        .with("timezone", "UTC")
        .with("created_at", organization.created_at);
    let put = tx.put(table, item, Some(Expr::absent()));
    let pointer = Item::new(
        Key::new("ORGANIZATIONS", org_id.to_string()),
        "keycloak_realm_pointer",
    )
    .with("org_id", org_id)
    .with("created_at", organization.created_at);
    tx.put(table, pointer, None);
    (organization, put)
}

/// Add a member; the action's condition fails when they are one already.
/// The caller checks that the organization and the user exist.
pub(crate) fn create_member(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    role: Role,
    status: MemberStatus,
) -> Result<(Membership, usize), Error> {
    create_member_with_suspension(table, tx, org_id, user_id, role, status, None)
}

/// Add a member, optionally already suspended from creation (atomic initial
/// suspension for SCIM `active: false`).
pub(crate) fn create_member_with_suspension(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
    role: Role,
    status: MemberStatus,
    suspended_at: Option<DateTime<Utc>>,
) -> Result<(Membership, usize), Error> {
    if role == Role::SuperAdmin {
        return Err(Error::bad_request(
            "SuperAdmin cannot be persisted as an organization member",
        ));
    }
    let at = now();
    let joined_at: Option<DateTime<Utc>> = (status == MemberStatus::Active).then_some(at);
    let item = Item::new(member_key(org_id, user_id), "membership")
        .with("org_id", org_id)
        .with("user_id", user_id)
        .with("member_role", role.as_str())
        .with("member_status", status.as_str())
        .with("invited_at", at)
        .with_opt("joined_at", joined_at)
        .with_opt("suspended_at", suspended_at);
    let membership = membership_from(&item)?;
    let put = tx.put(table, item, Some(Expr::absent()));
    let pointer = Item::new(user_org_key(user_id, org_id), "user_org").with("org_id", org_id);
    tx.put(table, pointer, None);
    Ok((membership, put))
}

/// Require the membership, for an item that ends with it ([`tied_to_member`]).
/// It counts as a change of the membership, so none is added while it ends.
pub(crate) fn tie_to_member(table: &Table, tx: &mut Tx, org_id: Uuid, user_id: Uuid) -> usize {
    let bump = Expr::new("SET v = v + :one").value(":one", 1);
    let key = member_key(org_id, user_id);
    tx.update(table, key, bump, Some(Expr::exists()))
}

/// The items that end with a membership, each next to its reverse, and what
/// has to hold to delete it.
pub(super) async fn tied_to_member(
    table: &Table,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Vec<(Key, Option<Expr>)>, Error> {
    let (groups, links, mappings) = (
        format!("UG#{user_id}#"),
        format!("UF#{user_id}#"),
        keycloak::user_role_mapping_prefix(user_id),
    );
    let (groups, links, mappings) = tokio::try_join!(
        query_org(table, org_id, &groups),
        query_org(table, org_id, &links),
        query_org(table, org_id, &mappings)
    )?;
    let mut tied = Vec::new();
    for reverse in groups {
        let group_id = reverse.uuid("group_id")?;
        tied.push((group::group_member_key(org_id, group_id, user_id), None));
        tied.push((reverse.key()?, None));
    }
    for reverse in links {
        let link = federation::link_key(org_id, reverse.str("link_hash")?);
        let theirs = Expr::new("attribute_not_exists(pk) OR user_id = :user_id");
        tied.push((link, Some(theirs.value(":user_id", user_id))));
        tied.push((reverse.key()?, None));
    }
    for mapping in mappings {
        tied.push((mapping.key()?, None));
    }
    tied.push((keycloak::user_attributes_key(org_id, user_id), None));
    tied.push((keycloak::user_not_before_key(org_id, user_id), None));
    tied.push((required_actions::member_actions_key(org_id, user_id), None));
    tied.push((required_actions::user_demand_key(user_id, org_id), None));
    tied.extend(directory::tied_to_member_dir_link(table, org_id, user_id).await?);
    Ok(tied)
}

/// Require that the account may join `org_id`: it exists and, without an
/// email, belongs to no other organization. It counts as a change of the
/// account, so an email cannot be removed while a membership is added.
pub(crate) async fn check_join(
    table: &Table,
    tx: &mut Tx,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<(), Error> {
    let key = user_key(user_id);
    let bump = Expr::new("SET v = v + :one").value(":one", 1);
    let user = table.get(key.clone()).await?;
    let Some(user) = user.filter(|user| matches!(user.opt_str("email"), Ok(None))) else {
        // Still with an email when this commits.
        tx.update(table, key, bump, Some(Expr::new("attribute_exists(email)")));
        return Ok(());
    };
    let mut others = organizations_of(table, user_id).await?;
    others.retain(|other| *other != org_id);
    if !others.is_empty() {
        return Err(one_organization_only());
    }
    tx.update(table, key, bump, Some(Expr::at_revision(user.revision()?)));
    Ok(())
}

async fn organizations_of(table: &Table, user_id: Uuid) -> Result<Vec<Uuid>, Error> {
    let pointers = table.query(&user_pk(user_id), "ORG#").await?;
    pointers.iter().map(|item| item.uuid("org_id")).collect()
}

/// Delete everything of an account without an email that is left without an
/// organization: nobody could sign in to it.
pub(crate) async fn delete_unreachable(table: &Table, user_id: Uuid) -> Result<(), Error> {
    let mut deleted = false;
    for attempt in 0..MAX_RACES {
        let Some(user) = table.get(user_key(user_id)).await? else {
            return Ok(());
        };
        if user.opt_str("email")?.is_some() || !organizations_of(table, user_id).await?.is_empty() {
            return Ok(());
        }
        // The account first, if it is still the one read: a membership added
        // or profile update meanwhile changed it, and one added later requires it.
        let mut tx = Tx::new();
        let unchanged = Expr::at_revision(user.revision()?);
        let account = tx.delete(table, user_key(user_id), Some(unchanged));
        let mut phone_release = None;
        if let Some(phone) = user.opt_str("verified_phone_number")? {
            phone_release = Some(super::oidc::phone_sentinel(&[phone]).release(
                table,
                &mut tx,
                &user_id.to_string(),
            ));
        }
        match table.commit(tx).await {
            Ok(()) => {
                deleted = true;
                break;
            }
            Err(e) if e.failed_at(account) || phone_release.is_some_and(|idx| e.failed_at(idx)) => {
                backoff(attempt).await;
                continue;
            }
            Err(e) => return Err(e.unexpected("delete account")),
        }
    }
    if !deleted {
        return Ok(());
    }
    let mut keys = Vec::new();
    for item in table.query(&user_pk(user_id), "").await? {
        keys.push(item.key()?);
    }
    table.delete_many(&keys).await
}

fn no_org(org_id: Uuid) -> Error {
    Error::not_found("Organization", org_id.to_string())
}
pub(crate) fn no_member(org_id: Uuid, user_id: Uuid) -> Error {
    Error::not_found("Membership", format!("{org_id}/{user_id}"))
}

fn set_role(role: Role) -> Expr {
    Expr::new("SET member_role = :role").value(":role", role.as_str())
}

impl DynamoOrganizationStore {
    async fn update_org(&self, org_id: Uuid, update: Expr) -> Result<Organization, Error> {
        let updated = self
            .table
            .update(org_key(org_id), update, Some(Expr::live()))
            .await?
            .ok_or_else(|| no_org(org_id))?;
        organization_from(&updated)
    }

    async fn members(&self, org_id: Uuid) -> Result<Vec<Membership>, Error> {
        let items = query_org(&self.table, org_id, "MEMBER#").await?;
        items.iter().map(membership_from).collect()
    }
}

#[async_trait]
impl OrganizationStore for DynamoOrganizationStore {
    async fn create_organization(&self, name: &str) -> Result<Organization, Error> {
        self.create_organization_with_id(Uuid::now_v7(), name).await
    }

    async fn create_organization_with_id(
        &self,
        org_id: Uuid,
        name: &str,
    ) -> Result<Organization, Error> {
        let mut tx = Tx::new();
        let (organization, _) = create_org(&self.table, &mut tx, org_id, name);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("the organization id is taken"))?;
        Ok(organization)
    }

    async fn rename_organization(&self, org_id: Uuid, name: &str) -> Result<Organization, Error> {
        let update = Expr::new("SET #name = :name")
            .name("#name", "name")
            .value(":name", name);
        self.update_org(org_id, update).await
    }

    async fn get_organization(&self, org_id: Uuid) -> Result<Organization, Error> {
        let found = live(self.table.get(org_key(org_id)).await?)?;
        organization_from(&found.ok_or_else(|| no_org(org_id))?)
    }

    async fn update_organization_timezone(
        &self,
        org_id: Uuid,
        timezone: &str,
    ) -> Result<Organization, Error> {
        validate_timezone(timezone)?;
        let update = Expr::new("SET #timezone = :timezone")
            .name("#timezone", "timezone")
            .value(":timezone", timezone);
        self.update_org(org_id, update).await
    }

    async fn delete_organization(&self, org_id: Uuid) -> Result<(), Error> {
        let mut tx = Tx::new();
        let deleted = Expr::new("SET deleted_at = :now").value(":now", now());
        let gate = tx.update(&self.table, org_key(org_id), deleted, Some(Expr::live()));
        let work = work::enqueue(&self.table, &mut tx, Job::DeleteOrganization(org_id));
        match self.table.commit(tx).await {
            Ok(()) => {}
            Err(e) if e.failed_at(gate) => return Err(no_org(org_id)),
            Err(e) => return Err(e.unexpected("delete organization")),
        }
        work::finish_now(&self.table, &work).await;
        Ok(())
    }

    async fn upsert_user(
        &self,
        user_id: Uuid,
        email: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<User, Error> {
        let email = check_email(email)?;
        let taken = || Error::Database("the email belongs to another account".to_string());
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            let Some(current) = self.table.get(user_key(user_id)).await? else {
                let new =
                    create_user(&self.table, &mut tx, user_id, email, display_name, false).await?;
                match self.table.commit(tx).await {
                    Ok(()) => return Ok(new.user),
                    // Created meanwhile: update it instead.
                    Err(e) if e.failed_at(new.put) => {}
                    Err(e) if new.email_taken(&e) => return Err(taken()),
                    Err(e) => return Err(e.unexpected("create user")),
                }
                backoff(attempt).await;
                continue;
            };
            let mut user = user_from(&current)?;
            if email.is_none() && organizations_of(&self.table, user_id).await?.len() > 1 {
                return Err(one_organization_only());
            }
            let (old, new) = (user.email.as_deref().map(normalized), email.map(normalized));
            let email_changed = old != new;
            let update_expr = match (email, display_name, email_changed) {
                (Some(_), Some(_), true) => {
                    "SET email = :email, display_name = :name, email_verified = :unverified, v = v + :one"
                }
                (Some(_), Some(_), false) => {
                    "SET email = :email, display_name = :name, v = v + :one"
                }
                (Some(_), None, true) => {
                    "SET email = :email, email_verified = :unverified, v = v + :one REMOVE display_name"
                }
                (Some(_), None, false) => "SET email = :email, v = v + :one REMOVE display_name",
                (None, Some(_), true) => {
                    "SET display_name = :name, email_verified = :unverified, v = v + :one REMOVE email"
                }
                (None, Some(_), false) => "SET display_name = :name, v = v + :one REMOVE email",
                (None, None, true) => {
                    "SET email_verified = :unverified, v = v + :one REMOVE email, display_name"
                }
                (None, None, false) => "SET v = v + :one REMOVE email, display_name",
            };
            let update = Expr::new(update_expr).value(":one", 1);
            let update = if email_changed {
                update.value(":unverified", false)
            } else {
                update
            };
            let update = match email {
                Some(email) => update.value(":email", email),
                None => update,
            };
            let update = match display_name {
                Some(name) => update.value(":name", name),
                None => update,
            };
            let unchanged = Expr::at_revision(current.revision()?);
            let put = tx.update(&self.table, user_key(user_id), update, Some(unchanged));
            let mut claim = None;
            if email_changed {
                super::password_reset::end_latest(&self.table, &mut tx, user_id).await?;
                let owner = user_id.to_string();
                if let Some(old) = &old {
                    email_sentinel(&[old]).release(&self.table, &mut tx, &owner);
                }
                claim = new
                    .as_ref()
                    .map(|new| email_sentinel(&[new]).claim(&self.table, &mut tx, &owner));
            }
            match self.table.commit(tx).await {
                Ok(()) => {
                    user.email = email.map(str::to_string);
                    user.display_name = display_name.map(str::to_string);
                    return Ok(user);
                }
                Err(e) if e.failed_at(put) => backoff(attempt).await,
                Err(e) if claim.is_some_and(|claim| e.failed_at(claim)) => return Err(taken()),
                // The old email's sentinel changed owner: so did the user.
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("update user")),
            }
        }
        Err(lost_race("user"))
    }

    async fn get_user(&self, user_id: Uuid) -> Result<User, Error> {
        let found = self.table.get(user_key(user_id)).await?;
        user_from(&found.ok_or_else(|| Error::not_found("User", user_id.to_string()))?)
    }

    async fn get_user_by_email(&self, email: &str) -> Result<User, Error> {
        let found = user_by_email(&self.table, email).await?;
        user_from(&found.ok_or_else(|| Error::not_found("User", email.to_string()))?)
    }

    async fn add_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role: Role,
        status: MemberStatus,
    ) -> Result<Membership, Error> {
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            let (membership, _) =
                create_member(&self.table, &mut tx, org_id, user_id, role, status)?;
            tx.check(&self.table, org_key(org_id), Expr::live());
            check_join(&self.table, &mut tx, org_id, user_id).await?;
            let realm_check = required_actions::stage_new_member_actions(
                &self.table,
                &mut tx,
                org_id,
                user_id,
                true,
                &[],
            )
            .await?;
            match self.table.commit(tx).await {
                Ok(()) => return Ok(membership),
                Err(e) if realm_check.is_some_and(|idx| e.failed_at(idx)) => {
                    backoff(attempt).await;
                }
                Err(e) => {
                    return Err(e.unexpected(
                        "the organization or user does not exist, or is a member already",
                    ));
                }
            }
        }
        Err(lost_race("membership"))
    }

    /// Atomic while the groups, links, role mappings and membership fit one
    /// transaction. Beyond that the first go before; if it is interrupted then,
    /// removing the member again ends it.
    async fn remove_member(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error> {
        let ids = (org_id, user_id);
        let gone = |_| None;
        'race: for attempt in 0..MAX_RACES {
            // Before anything goes: who is refused keeps it all.
            let mut tx = Tx::new();
            let mut change = owners::check_change(&self.table, &mut tx, ids, None, gone).await?;
            let mut revision = change.member.revision()?;
            let mut checked = Some(tx);
            let tied = tied_to_member(&self.table, org_id, user_id).await?;
            // Each next to its reverse, and room for the member, the pointer
            // to them, the time their sign-ins ended and the count of the
            // owners.
            let mut chunks = tied.chunks(MAX_ACTIONS - 4).peekable();
            loop {
                let chunk = chunks.next().unwrap_or_default();
                let last = chunks.peek().is_none();
                let first = checked.take();
                let mut tx = Tx::new();
                match first {
                    Some(checked) if last => tx = checked,
                    // The other owners may have left since.
                    None if last => {
                        change =
                            owners::check_change(&self.table, &mut tx, ids, None, gone).await?;
                    }
                    _ => {}
                }
                for (key, condition) in chunk {
                    tx.delete(&self.table, key.clone(), condition.clone());
                }
                let key = member_key(org_id, user_id);
                let unchanged = change.unchanged.clone().and("v = :at_revision");
                let unchanged = Some(unchanged.value(":at_revision", revision));
                if last {
                    tx.delete(&self.table, user_org_key(user_id, org_id), None);
                    // What they proved before does not count when they are
                    // added again.
                    let mark = activity_key(org_id, user_id);
                    let activity = self.table.get(mark.clone()).await?;
                    let at = next_event(activity.as_ref())?
                        .0
                        .max(next_event(Some(&change.member))?.0);
                    let ended = Expr::new("SET sign_ins_since = :now").value(":now", at);
                    let same = same_mark(activity.as_ref())?;
                    tx.update(&self.table, mark, ended, Some(same));
                    tx.delete(&self.table, key, unchanged);
                } else {
                    // Moved, so that of two removals only one goes on: what
                    // the other read may be someone else's by now.
                    let bump = Expr::new("SET v = v + :one").value(":one", 1);
                    tx.update(&self.table, key, bump, unchanged);
                }
                match self.table.commit(tx).await {
                    Ok(()) if last => return delete_unreachable(&self.table, user_id).await,
                    Ok(()) => revision += 1,
                    // Another change, or another event, was first.
                    Err(TxError::Condition(_)) => {
                        backoff(attempt).await;
                        continue 'race;
                    }
                    Err(e) => return Err(e.unexpected("remove member")),
                }
            }
        }
        Err(lost_race("membership"))
    }

    async fn change_member_role(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        new_role: Role,
    ) -> Result<Membership, Error> {
        if new_role == Role::SuperAdmin {
            return Err(Error::bad_request(
                "SuperAdmin cannot be persisted as an organization member",
            ));
        }
        let next = |now| MemberStanding {
            role: new_role,
            ..now
        };
        let update = |_: &Item| Ok(set_role(new_role));
        let was = owners::change_member(&self.table, (org_id, user_id), update, next).await?;
        Ok(Membership {
            role: new_role,
            ..membership_from(&was)?
        })
    }

    async fn set_member_status(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        status: MemberStatus,
    ) -> Result<Membership, Error> {
        // joined_at is stamped once, the first time the status is active.
        let at = now();
        let update = match status {
            MemberStatus::Active => {
                Expr::new("SET member_status = :status, joined_at = if_not_exists(joined_at, :now)")
                    .value(":now", at)
            }
            MemberStatus::Pending => Expr::new("SET member_status = :status"),
        }
        .value(":status", status.as_str());
        let next = |now| MemberStanding { status, ..now };
        let update = |_: &Item| Ok(update.clone());
        let was = owners::change_member(&self.table, (org_id, user_id), update, next).await?;
        let was = membership_from(&was)?;
        let joined = (status == MemberStatus::Active).then_some(at);
        Ok(Membership {
            status,
            joined_at: was.joined_at.or(joined),
            ..was
        })
    }

    async fn transfer_ownership(&self, org_id: Uuid, from: Uuid, to: Uuid) -> Result<(), Error> {
        for attempt in 0..MAX_RACES {
            let keys = [
                member_key(org_id, from),
                member_key(org_id, to),
                user_key(to),
            ];
            let [owner, heir, account] = get_array(&self.table, keys).await?;
            let owner = owner.ok_or_else(|| no_member(org_id, from))?;
            let heir = heir.ok_or_else(|| no_member(org_id, to))?;
            let standing = owners::standing(&heir, account.as_ref())?;
            let role = membership_from(&owner)?.role;
            validate_transfer_ownership((from, role), (to, standing))?;
            let promoted = MemberStanding {
                role: Role::Owner,
                ..standing
            };
            let mut tx = Tx::new();
            let next = |now| {
                Some(MemberStanding {
                    role: Role::Admin,
                    ..now
                })
            };
            let ids = (org_id, from);
            owners::check_change(&self.table, &mut tx, ids, Some(promoted), next).await?;
            // On what was read above, which the rules were checked with.
            for (user, member, role) in [(to, &heir, Role::Owner), (from, &owner, Role::Admin)] {
                let unchanged = owners::unchanged(member)?;
                let key = member_key(org_id, user);
                tx.update(&self.table, key, set_role(role), Some(unchanged));
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(()),
                Err(TxError::Condition(_)) => backoff(attempt).await,
                Err(e) => return Err(e.unexpected("transfer ownership")),
            }
        }
        Err(lost_race("ownership"))
    }

    async fn get_membership(&self, org_id: Uuid, user_id: Uuid) -> Result<Membership, Error> {
        let keys = [member_key(org_id, user_id), org_key(org_id)];
        let [member, org] = get_array(&self.table, keys).await?;
        match (member, live(org)?) {
            (Some(member), Some(_)) => membership_from(&member),
            _ => Err(no_member(org_id, user_id)),
        }
    }

    async fn list_members(&self, org_id: Uuid) -> Result<Vec<Membership>, Error> {
        let mut members = self.members(org_id).await?;
        members.sort_by_key(|m| (m.invited_at, m.user_id));
        Ok(members)
    }

    async fn list_organizations_for_user(&self, user_id: Uuid) -> Result<Vec<Organization>, Error> {
        let pointers = self.table.query(&user_pk(user_id), "ORG#").await?;
        let keys = pointers
            .iter()
            .map(|p| Ok(org_key(p.uuid("org_id")?)))
            .collect::<Result<Vec<_>, Error>>()?;
        let mut organizations = Vec::new();
        for item in self.table.get_many(&keys).await? {
            if let Some(item) = live(item)? {
                organizations.push(organization_from(&item)?);
            }
        }
        organizations.sort_by_key(|o| (o.created_at, o.org_id));
        Ok(organizations)
    }
}
