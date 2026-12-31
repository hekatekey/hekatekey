//! [`PgScimStore`] — implements [`hekatekey_identity::scim::store::ScimStore`]
//! and [`ScimTokenStore`] over the "SCIM provisioning" block of `schema.rs`
//! plus the membership, user, credential and group tables it provisions
//! into. Read `hekatekey_identity::scim::store`'s doc comment for the model.
//!
//! Every write is one transaction that first takes a transaction-scoped
//! advisory lock on the organization, so two SCIM writes to one
//! organization never interleave (uniqueness checks that span a unique
//! index and the members' account emails stay exact), and checks the
//! resource revision the caller read. Every query carries `org_id` in its
//! own `WHERE` clause.

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::acts_on;
use hekatekey_identity::role::{normalize_role, MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{
    AccountEmail, CreatedUser, DeletedUser, GroupMember, GroupWrite, ProvisionedUser,
    ScimGroupRecord, ScimStore, ScimStoreError, ScimTokenStore, ScimUserRecord, UserUpdate,
    UserWrite, PASSWORD_NOT_PROVISIONED,
};
use hekatekey_identity::scim::token::{NewScimToken, ScimToken};
use serde_json::{Map, Value};
use sqlx::postgres::PgRow;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::credential_store::replace_password;
use crate::member_names;
use crate::password_reset_store::end_links_to_other_addresses;
use crate::required_action_store::{demand, demand_defaults};
use crate::session_store::{SignInsOf, NEXT_EVENT};

pub struct PgScimStore {
    pool: PgPool,
}

impl PgScimStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn store_err(e: sqlx::Error) -> ScimStoreError {
    ScimStoreError::Storage(db_err(e))
}

/// A unique violation on `constraint` as [`ScimStoreError::Uniqueness`].
fn unique(e: sqlx::Error, constraint: &str, message: &str) -> ScimStoreError {
    if let sqlx::Error::Database(database) = &e {
        if database.code().as_deref() == Some("23505")
            && database
                .constraint()
                .is_some_and(|name| name.starts_with(constraint))
        {
            return ScimStoreError::Uniqueness(message.to_string());
        }
    }
    store_err(e)
}

fn status_from_str(raw: &str) -> Result<MemberStatus, Error> {
    match raw {
        "pending" => Ok(MemberStatus::Pending),
        "active" => Ok(MemberStatus::Active),
        other => Err(Error::Internal(format!(
            "hekatekey_memberships: unrecognized status {other:?}"
        ))),
    }
}

const USER_SELECT: &str = "\
    SELECT m.user_id, u.email, u.display_name, u.disabled_at, m.role, m.status, \
           m.suspended_at, m.invited_at, m.joined_at, \
           s.user_name, s.document, s.owns_account, s.created_at AS scim_created_at, \
           s.updated_at AS scim_updated_at, s.revision, x.external_id \
    FROM hekatekey_memberships m \
    JOIN hekatekey_users u ON u.user_id = m.user_id \
    LEFT JOIN hekatekey_scim_users s ON s.org_id = m.org_id AND s.user_id = m.user_id \
    LEFT JOIN hekatekey_scim_user_external_ids x \
           ON x.org_id = m.org_id AND x.user_id = m.user_id AND x.domain = $2 \
    WHERE m.org_id = $1 AND ($3::uuid IS NULL OR m.user_id = $3) \
    ORDER BY m.invited_at, m.user_id";

const USER_GROUPS_SELECT: &str = "\
    SELECT gm.user_id, g.group_id, g.name \
    FROM hekatekey_group_members gm \
    JOIN hekatekey_groups g ON g.group_id = gm.group_id AND g.org_id = gm.org_id \
    WHERE gm.org_id = $1 AND ($2::uuid IS NULL OR gm.user_id = $2) \
    ORDER BY g.name, g.group_id";

fn user_from_row(row: &PgRow) -> Result<ScimUserRecord, Error> {
    let role: String = row.try_get("role").map_err(db_err)?;
    let status: String = row.try_get("status").map_err(db_err)?;
    let user_name: Option<String> = row.try_get("user_name").map_err(db_err)?;
    let provisioned = match user_name {
        Some(user_name) => {
            let document: Value = row.try_get("document").map_err(db_err)?;
            Some(ProvisionedUser {
                user_name,
                document: match document {
                    Value::Object(map) => map,
                    _ => Map::new(),
                },
                owns_account: row.try_get("owns_account").map_err(db_err)?,
                created_at: row.try_get("scim_created_at").map_err(db_err)?,
                updated_at: row.try_get("scim_updated_at").map_err(db_err)?,
            })
        }
        None => None,
    };
    let revision: Option<i64> = row.try_get("revision").map_err(db_err)?;
    Ok(ScimUserRecord {
        user_id: row.try_get("user_id").map_err(db_err)?,
        email: row.try_get("email").map_err(db_err)?,
        display_name: row.try_get("display_name").map_err(db_err)?,
        role: normalize_role(&role),
        status: status_from_str(&status)?,
        suspended_at: row.try_get("suspended_at").map_err(db_err)?,
        disabled_at: row.try_get("disabled_at").map_err(db_err)?,
        member_since: row.try_get("invited_at").map_err(db_err)?,
        joined_at: row.try_get("joined_at").map_err(db_err)?,
        provisioned,
        external_id: row.try_get("external_id").map_err(db_err)?,
        groups: Vec::new(),
        revision: revision.unwrap_or(0),
    })
}

const GROUP_SELECT: &str = "\
    SELECT g.group_id, g.name, g.parent_group_id, g.created_at, \
           sg.updated_at AS scim_updated_at, sg.revision, x.external_id \
    FROM hekatekey_groups g \
    LEFT JOIN hekatekey_scim_groups sg ON sg.group_id = g.group_id AND sg.org_id = g.org_id \
    LEFT JOIN hekatekey_scim_group_external_ids x \
           ON x.group_id = g.group_id AND x.org_id = g.org_id AND x.domain = $2 \
    WHERE g.org_id = $1 AND ($3::uuid IS NULL OR g.group_id = $3) \
    ORDER BY g.created_at, g.group_id";

/// Direct members that are still members of the organization.
const GROUP_MEMBERS_SELECT: &str = "\
    SELECT gm.group_id, gm.user_id, COALESCE(s.user_name, u.email) AS display \
    FROM hekatekey_group_members gm \
    JOIN hekatekey_memberships m ON m.org_id = gm.org_id AND m.user_id = gm.user_id \
    JOIN hekatekey_users u ON u.user_id = gm.user_id \
    LEFT JOIN hekatekey_scim_users s ON s.org_id = gm.org_id AND s.user_id = gm.user_id \
    WHERE gm.org_id = $1 AND ($2::uuid IS NULL OR gm.group_id = $2) \
    ORDER BY gm.added_at, gm.user_id";

fn group_from_row(row: &PgRow) -> Result<ScimGroupRecord, Error> {
    let created_at: DateTime<Utc> = row.try_get("created_at").map_err(db_err)?;
    let updated_at: Option<DateTime<Utc>> = row.try_get("scim_updated_at").map_err(db_err)?;
    let revision: Option<i64> = row.try_get("revision").map_err(db_err)?;
    Ok(ScimGroupRecord {
        group_id: row.try_get("group_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        parent_group_id: row.try_get("parent_group_id").map_err(db_err)?,
        created_at,
        updated_at: updated_at.unwrap_or(created_at),
        external_id: row.try_get("external_id").map_err(db_err)?,
        members: Vec::new(),
        revision: revision.unwrap_or(0),
    })
}

impl PgScimStore {
    async fn users(
        &self,
        org_id: Uuid,
        domain: &str,
        user_id: Option<Uuid>,
    ) -> Result<Vec<ScimUserRecord>, Error> {
        let rows = sqlx::query(USER_SELECT)
            .bind(org_id)
            .bind(domain)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        let mut users = rows
            .iter()
            .map(user_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let groups = sqlx::query(USER_GROUPS_SELECT)
            .bind(org_id)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        let mut by_user: std::collections::HashMap<Uuid, Vec<(Uuid, String)>> =
            std::collections::HashMap::new();
        for row in &groups {
            by_user
                .entry(row.try_get("user_id").map_err(db_err)?)
                .or_default()
                .push((
                    row.try_get("group_id").map_err(db_err)?,
                    row.try_get("name").map_err(db_err)?,
                ));
        }
        for user in &mut users {
            user.groups = by_user.remove(&user.user_id).unwrap_or_default();
        }
        Ok(users)
    }

    async fn groups(
        &self,
        org_id: Uuid,
        domain: &str,
        group_id: Option<Uuid>,
    ) -> Result<Vec<ScimGroupRecord>, Error> {
        let rows = sqlx::query(GROUP_SELECT)
            .bind(org_id)
            .bind(domain)
            .bind(group_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        let mut groups = rows
            .iter()
            .map(group_from_row)
            .collect::<Result<Vec<_>, _>>()?;
        let members = sqlx::query(GROUP_MEMBERS_SELECT)
            .bind(org_id)
            .bind(group_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        let mut by_group: std::collections::HashMap<Uuid, Vec<GroupMember>> =
            std::collections::HashMap::new();
        for row in &members {
            by_group
                .entry(row.try_get("group_id").map_err(db_err)?)
                .or_default()
                .push(GroupMember {
                    user_id: row.try_get("user_id").map_err(db_err)?,
                    display: row.try_get("display").map_err(db_err)?,
                });
        }
        for group in &mut groups {
            group.members = by_group.remove(&group.group_id).unwrap_or_default();
        }
        Ok(groups)
    }
}

/// Refuse an account email that is another member's user name (see
/// [`member_names`]).
async fn email_free(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    email: Option<&str>,
    account: Option<Uuid>,
) -> Result<(), ScimStoreError> {
    let Some(key) = email.and_then(user_name_key) else {
        return Ok(());
    };
    if member_names::taken(tx, org_id, &key, account).await? {
        return Err(ScimStoreError::Uniqueness(
            "the email is already in use".into(),
        ));
    }
    Ok(())
}

/// Owner protection, checked against the role the membership has now.
fn guard_owner(current: Option<Role>, write: &UserWrite) -> Result<(), ScimStoreError> {
    let is_owner = current == Some(Role::Owner);
    match write.role {
        Some(Role::Owner) if !is_owner => {
            return Err(ScimStoreError::Forbidden(
                "SCIM cannot grant the owner role".into(),
            ))
        }
        Some(Role::SuperAdmin) => {
            return Err(ScimStoreError::InvalidValue(
                "not an organization role".into(),
            ))
        }
        Some(role) if is_owner && role != Role::Owner => {
            return Err(ScimStoreError::OwnerProtected)
        }
        _ => {}
    }
    if is_owner && write.active == Some(false) {
        return Err(ScimStoreError::OwnerProtected);
    }
    Ok(())
}

/// Protect an owner's login name and SCIM `emails` against callers without
/// authority over owners.
fn guard_owner_identity(
    role: Role,
    name_key: Option<&str>,
    existing_doc: Option<&Value>,
    account_email: Option<&str>,
    write: &UserWrite,
) -> Result<(), ScimStoreError> {
    if role != Role::Owner || acts_on(write.acting_as, role) {
        return Ok(());
    }
    if name_key != Some(write.user_name_key.as_str()) {
        return Err(ScimStoreError::OwnerProtected);
    }
    let emails_changed = match existing_doc {
        Some(doc) => doc.get("emails") != write.document.get("emails"),
        None => {
            let next_emails: Option<Vec<String>> = match write.document.get("emails") {
                None => Some(Vec::new()),
                Some(Value::Array(items)) => items
                    .iter()
                    .map(|e| {
                        e.get("value")
                            .and_then(Value::as_str)
                            .map(|s| s.trim().to_ascii_lowercase())
                    })
                    .collect(),
                Some(_) => None,
            };
            let expected: Vec<String> = account_email
                .map(|s| vec![s.trim().to_ascii_lowercase()])
                .unwrap_or_default();
            next_emails.as_deref() != Some(expected.as_slice())
        }
    };
    if emails_changed {
        return Err(ScimStoreError::OwnerProtected);
    }
    Ok(())
}

async fn upsert_external_id(
    tx: &mut Transaction<'_, Postgres>,
    table: &str,
    column: &str,
    org_id: Uuid,
    domain: &str,
    id: Uuid,
    external_id: Option<&str>,
) -> Result<(), ScimStoreError> {
    match external_id {
        Some(external_id) => {
            sqlx::query(&format!(
                "INSERT INTO {table} (org_id, domain, {column}, external_id) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT (org_id, domain, {column}) DO UPDATE SET external_id = EXCLUDED.external_id"
            ))
            .bind(org_id)
            .bind(domain)
            .bind(id)
            .bind(external_id)
            .execute(&mut **tx)
            .await
            .map_err(store_err)?;
        }
        None => {
            sqlx::query(&format!(
                "DELETE FROM {table} WHERE org_id = $1 AND domain = $2 AND {column} = $3"
            ))
            .bind(org_id)
            .bind(domain)
            .bind(id)
            .execute(&mut **tx)
            .await
            .map_err(store_err)?;
        }
    }
    Ok(())
}

pub(crate) async fn insert_membership(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    write: &UserWrite,
) -> Result<(), ScimStoreError> {
    let role = write.role.unwrap_or(Role::Member);
    let suspended = write.active == Some(false);
    sqlx::query(
        "INSERT INTO hekatekey_memberships (org_id, user_id, role, status, joined_at, suspended_at) \
         VALUES ($1, $2, $3, 'active', now(), CASE WHEN $4 THEN now() END)",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(role.as_str())
    .bind(suspended)
    .execute(&mut **tx)
    .await
    .map_err(store_err)?;
    demand_defaults(tx, org_id, user_id)
        .await
        .map_err(store_err)?;
    Ok(())
}

pub(crate) async fn insert_scim_user(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    write: &UserWrite,
    owns_account: bool,
) -> Result<(), ScimStoreError> {
    sqlx::query(
        "INSERT INTO hekatekey_scim_users \
             (org_id, user_id, user_name, user_name_key, document, owns_account) \
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(&write.user_name)
    .bind(&write.user_name_key)
    .bind(Value::Object(write.document.clone()))
    .bind(owns_account)
    .execute(&mut **tx)
    .await
    .map_err(|e| {
        unique(
            e,
            "hekatekey_scim_users_user_name",
            "userName is already in use",
        )
    })?;
    Ok(())
}

async fn check_members(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    members: &[Uuid],
) -> Result<(), ScimStoreError> {
    let found: std::collections::HashSet<Uuid> = sqlx::query_scalar(
        // Locked, so that none ends before the group has them.
        "SELECT user_id FROM hekatekey_memberships \
         WHERE org_id = $1 AND user_id = ANY($2) ORDER BY user_id FOR KEY SHARE",
    )
    .bind(org_id)
    .bind(members)
    .fetch_all(&mut **tx)
    .await
    .map_err(store_err)?
    .into_iter()
    .collect();
    if let Some(missing) = members.iter().find(|id| !found.contains(id)) {
        return Err(ScimStoreError::InvalidValue(format!(
            "member {missing} is not a User of this organization"
        )));
    }
    Ok(())
}

async fn group_name_taken(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    name: &str,
    except: Option<Uuid>,
) -> Result<bool, ScimStoreError> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_groups \
         WHERE org_id = $1 AND lower(name) = lower($2) AND ($3::uuid IS NULL OR group_id <> $3))",
    )
    .bind(org_id)
    .bind(name)
    .bind(except)
    .fetch_one(&mut **tx)
    .await
    .map_err(store_err)
}

fn dedup(members: &[Uuid]) -> Vec<Uuid> {
    let mut seen = std::collections::HashSet::with_capacity(members.len());
    let mut out = Vec::with_capacity(members.len());
    for member in members {
        if seen.insert(*member) {
            out.push(*member);
        }
    }
    out
}

async fn check_group_member_authority(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    changed: &[Uuid],
    acting_as: Role,
) -> Result<(), ScimStoreError> {
    if changed.is_empty() || acts_on(acting_as, Role::Owner) {
        return Ok(());
    }
    let roles: Vec<String> = sqlx::query_scalar(
        "SELECT role FROM hekatekey_memberships \
         WHERE org_id = $1 AND user_id = ANY($2) ORDER BY user_id FOR KEY SHARE",
    )
    .bind(org_id)
    .bind(changed)
    .fetch_all(&mut **tx)
    .await
    .map_err(store_err)?;
    if roles
        .iter()
        .any(|role| !acts_on(acting_as, normalize_role(role)))
    {
        return Err(ScimStoreError::OwnerProtected);
    }
    Ok(())
}

#[async_trait]
impl ScimStore for PgScimStore {
    async fn list_users(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimUserRecord>, Error> {
        self.users(org_id, domain, None).await
    }

    async fn get_user(
        &self,
        org_id: Uuid,
        domain: &str,
        user_id: Uuid,
    ) -> Result<Option<ScimUserRecord>, Error> {
        Ok(self.users(org_id, domain, Some(user_id)).await?.pop())
    }

    async fn user_name(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<String>, Error> {
        sqlx::query_scalar(
            "SELECT user_name FROM hekatekey_scim_users WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn may_set_password(&self, org_id: Uuid, user_id: Uuid) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let owns: Option<bool> = sqlx::query_scalar(
            "SELECT owns_account FROM hekatekey_scim_users WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        Ok(owns == Some(true)
            && !member_names::relied_on_elsewhere(&mut tx, org_id, user_id).await?)
    }

    async fn member_named(
        &self,
        org_id: Uuid,
        key: &str,
        by_email: bool,
    ) -> Result<Option<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT user_id FROM ( \
                 SELECT u.user_id, 0 AS rank FROM hekatekey_users u \
                 JOIN hekatekey_memberships m ON m.user_id = u.user_id AND m.org_id = $1 \
                 LEFT JOIN hekatekey_scim_users s ON s.org_id = $1 AND s.user_id = u.user_id \
                 WHERE lower(u.email) = $2 AND ($3 OR s.user_id IS NULL) \
                 UNION ALL \
                 SELECT user_id, 1 FROM hekatekey_scim_users \
                 WHERE org_id = $1 AND user_name_key = $2 \
                 UNION ALL \
                 SELECT min(s.user_id::text)::uuid, 2 FROM hekatekey_scim_users s \
                 JOIN hekatekey_users u ON u.user_id = s.user_id AND u.email IS NULL \
                 JOIN hekatekey_memberships m ON m.user_id = s.user_id AND m.org_id = $1 \
                     AND m.suspended_at IS NULL \
                 WHERE $3 AND s.org_id = $1 AND lower(s.document #>> '{emails,0,value}') = $2 \
                 HAVING count(*) = 1 \
             ) named ORDER BY rank LIMIT 1",
        )
        .bind(org_id)
        .bind(key)
        .bind(by_email)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn create_user(
        &self,
        org_id: Uuid,
        write: &UserWrite,
    ) -> Result<CreatedUser, ScimStoreError> {
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        member_names::lock_org(&mut tx, org_id).await?;
        let email = write.account_email.address();
        // Without an email there is no account to link: `email` is NULL and
        // equals nothing.
        let account: Option<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM hekatekey_users WHERE lower(email) = lower($1) FOR UPDATE",
        )
        .bind(email)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_err)?;
        if member_names::taken(&mut tx, org_id, &write.user_name_key, account).await? {
            return Err(ScimStoreError::Uniqueness(
                "userName is already in use in this organization".into(),
            ));
        }
        email_free(&mut tx, org_id, email, account).await?;
        if account.is_some() && !write.allow_existing_account {
            return Err(ScimStoreError::Conflict(
                "an account with this email already exists".into(),
            ));
        }
        let created = match account {
            Some(user_id) => {
                let membership: Option<(String, bool)> = sqlx::query_as(
                    "SELECT m.role, s.user_id IS NOT NULL \
                     FROM hekatekey_memberships m \
                     LEFT JOIN hekatekey_scim_users s ON s.org_id = m.org_id AND s.user_id = m.user_id \
                     WHERE m.org_id = $1 AND m.user_id = $2 FOR UPDATE OF m",
                )
                .bind(org_id)
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(store_err)?;
                match membership {
                    Some((_, true)) => {
                        return Err(ScimStoreError::Uniqueness(
                            "a User with this email already exists in this organization".into(),
                        ))
                    }
                    Some((role, false)) => {
                        if write.password_hash.is_some() {
                            return Err(ScimStoreError::Mutability(
                                "an account with this email already exists and is not managed by this \
                                 organization: its password cannot be set through SCIM"
                                    .into(),
                            ));
                        }
                        let role = normalize_role(&role);
                        guard_owner(Some(role), write)?;
                        let current_name_key = email.and_then(user_name_key);
                        guard_owner_identity(
                            role,
                            current_name_key.as_deref(),
                            None,
                            email,
                            write,
                        )?;
                        apply_membership_changes(&mut tx, org_id, user_id, role, write).await?;
                    }
                    None => {
                        return Err(ScimStoreError::Conflict(
                            "an account with this email already exists outside this organization: \
                             the user must accept an invitation before SCIM provisioning can link it"
                                .into(),
                        ))
                    }
                }
                insert_scim_user(&mut tx, org_id, user_id, write, false).await?;
                CreatedUser {
                    user_id,
                    account_created: false,
                }
            }
            None => {
                guard_owner(None, write)?;
                let user_id = Uuid::now_v7();
                sqlx::query(
                    "INSERT INTO hekatekey_users (user_id, email, display_name) VALUES ($1, $2, $3)",
                )
                .bind(user_id)
                .bind(email)
                .bind(write.account_display_name.as_deref())
                .execute(&mut *tx)
                .await
                .map_err(|e| {
                    unique(
                        e,
                        "hekatekey_users_email",
                        "an account with this email already exists",
                    )
                })?;
                if let Some(hash) = &write.password_hash {
                    sqlx::query(
                        "INSERT INTO hekatekey_credentials (user_id, password_hash) VALUES ($1, $2)",
                    )
                    .bind(user_id)
                    .bind(hash)
                    .execute(&mut *tx)
                    .await
                    .map_err(store_err)?;
                }
                insert_membership(&mut tx, org_id, user_id, write).await?;
                insert_scim_user(&mut tx, org_id, user_id, write, true).await?;
                CreatedUser {
                    user_id,
                    account_created: true,
                }
            }
        };
        demand(&mut tx, org_id, created.user_id, &write.required_actions)
            .await
            .map_err(store_err)?;
        upsert_external_id(
            &mut tx,
            "hekatekey_scim_user_external_ids",
            "user_id",
            org_id,
            &write.domain,
            created.user_id,
            write.external_id.as_deref(),
        )
        .await?;
        tx.commit().await.map_err(store_err)?;
        Ok(created)
    }

    async fn update_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        expected_revision: i64,
        write: &UserWrite,
    ) -> Result<UserUpdate, ScimStoreError> {
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        member_names::lock_org(&mut tx, org_id).await?;
        if write.password_hash.is_some() {
            // For the new password, and before the membership, as the sessions
            // being started.
            let account = SignInsOf::Account(user_id).lock(&mut tx).await;
            account.map_err(store_err)?;
        }
        let email = member_names::lock_account(&mut tx, user_id).await?;
        let role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_err)?;
        let role = normalize_role(&role.ok_or(ScimStoreError::NotFound)?);
        let provisioned: Option<(i64, bool, String, Value)> = sqlx::query_as(
            "SELECT revision, owns_account, user_name_key, document FROM hekatekey_scim_users \
             WHERE org_id = $1 AND user_id = $2 FOR UPDATE",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_err)?;
        let email = email.flatten();
        // A member without a row goes by the email.
        let by_email = || (0, false, email.as_deref().and_then(user_name_key), None);
        let (revision, owns_account, name_key, existing_doc) = provisioned
            .map_or_else(by_email, |(r, owns, key, doc)| {
                (r, owns, Some(key), Some(doc))
            });
        if revision != expected_revision {
            return Err(ScimStoreError::RevisionMismatch);
        }
        guard_owner(Some(role), write)?;
        guard_owner_identity(
            role,
            name_key.as_deref(),
            existing_doc.as_ref(),
            email.as_deref(),
            write,
        )?;
        let exclusive = owns_account
            && write.acting_as.can_manage()
            && acts_on(write.acting_as, role)
            && !member_names::relied_on_elsewhere(&mut tx, org_id, user_id).await?;
        let changes_email = write.account_email != AccountEmail::Keep
            && write.account_email.address().map(str::to_lowercase)
                != email.as_deref().map(str::to_lowercase);
        if changes_email && !exclusive && matches!(write.account_email, AccountEmail::Require(_)) {
            return Err(ScimStoreError::Mutability(
                "the account's email can only be changed where the account was created and while \
                 it belongs to no other organization"
                    .into(),
            ));
        }
        // Only a value that changes is checked: a member whose name collided
        // before it was forbidden can still be edited and deactivated.
        if name_key.as_ref() != Some(&write.user_name_key)
            && member_names::taken(&mut tx, org_id, &write.user_name_key, Some(user_id)).await?
        {
            return Err(ScimStoreError::Uniqueness(
                "userName is already in use in this organization".into(),
            ));
        }
        if write.password_hash.is_some() && !exclusive {
            return Err(ScimStoreError::Mutability(PASSWORD_NOT_PROVISIONED.into()));
        }
        sqlx::query(
            "INSERT INTO hekatekey_scim_users \
                 (org_id, user_id, user_name, user_name_key, document, owns_account) \
             VALUES ($1, $2, $3, $4, $5, false) \
             ON CONFLICT (org_id, user_id) DO UPDATE SET \
                 user_name = EXCLUDED.user_name, user_name_key = EXCLUDED.user_name_key, \
                 document = EXCLUDED.document, updated_at = now(), \
                 revision = hekatekey_scim_users.revision + 1",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(&write.user_name)
        .bind(&write.user_name_key)
        .bind(Value::Object(write.document.clone()))
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            unique(
                e,
                "hekatekey_scim_users_user_name",
                "userName is already in use",
            )
        })?;
        let mut outcome = apply_membership_changes(&mut tx, org_id, user_id, role, write).await?;
        if let Some(hash) = &write.password_hash {
            replace_password(&mut tx, user_id, hash, write.keep_passwords)
                .await
                .map_err(store_err)?;
            outcome.password_changed = true;
        }
        if changes_email && exclusive {
            let email = write.account_email.address();
            email_free(&mut tx, org_id, email, Some(user_id)).await?;
            sqlx::query(
                "UPDATE hekatekey_users \
                 SET email = $2, email_verified = false, updated_at = now() WHERE user_id = $1",
            )
            .bind(user_id)
            .bind(email)
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                unique(
                    e,
                    "hekatekey_users_email",
                    "an account with this email already exists",
                )
            })?;
        }
        if exclusive {
            sqlx::query(
                "UPDATE hekatekey_users SET display_name = $2, updated_at = now() \
                 WHERE user_id = $1 AND display_name IS DISTINCT FROM $2",
            )
            .bind(user_id)
            .bind(write.account_display_name.as_deref())
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        }
        upsert_external_id(
            &mut tx,
            "hekatekey_scim_user_external_ids",
            "user_id",
            org_id,
            &write.domain,
            user_id,
            write.external_id.as_deref(),
        )
        .await?;
        let stated = write
            .document
            .get("emails")
            .and_then(|emails| emails[0]["value"].as_str());
        end_links_to_other_addresses(&mut tx, user_id, stated)
            .await
            .map_err(store_err)?;
        tx.commit().await.map_err(store_err)?;
        Ok(outcome)
    }

    async fn delete_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<DeletedUser, ScimStoreError> {
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        member_names::lock_org(&mut tx, org_id).await?;
        // It may go too, which waits for the sessions being started: before
        // the membership, as they do.
        let account = SignInsOf::Account(user_id).lock(&mut tx).await;
        account.map_err(store_err)?;
        let found: Option<(String, Option<bool>)> = sqlx::query_as(
            "SELECT m.role, s.owns_account FROM hekatekey_memberships m \
             LEFT JOIN hekatekey_scim_users s ON s.org_id = m.org_id AND s.user_id = m.user_id \
             WHERE m.org_id = $1 AND m.user_id = $2 FOR UPDATE OF m",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_err)?;
        let (role, owns_account) = found.ok_or(ScimStoreError::NotFound)?;
        if normalize_role(&role) == Role::Owner {
            return Err(ScimStoreError::OwnerProtected);
        }
        crate::session_store::end_former_member_sign_ins(&mut tx, org_id, user_id)
            .await
            .map_err(store_err)?;
        sqlx::query("DELETE FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        let account_deleted = owns_account.unwrap_or(false)
            && !member_names::relied_on_elsewhere(&mut tx, org_id, user_id).await?;
        if account_deleted {
            sqlx::query("DELETE FROM hekatekey_users WHERE user_id = $1")
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(store_err)?;
        }
        tx.commit().await.map_err(store_err)?;
        Ok(DeletedUser { account_deleted })
    }

    async fn list_groups(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimGroupRecord>, Error> {
        self.groups(org_id, domain, None).await
    }

    async fn get_group(
        &self,
        org_id: Uuid,
        domain: &str,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupRecord>, Error> {
        Ok(self.groups(org_id, domain, Some(group_id)).await?.pop())
    }

    async fn create_group(&self, org_id: Uuid, write: &GroupWrite) -> Result<Uuid, ScimStoreError> {
        let members = dedup(&write.members);
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        member_names::lock_org(&mut tx, org_id).await?;
        if group_name_taken(&mut tx, org_id, &write.display_name, None).await? {
            return Err(ScimStoreError::Uniqueness(
                "a Group with this displayName already exists".into(),
            ));
        }
        check_members(&mut tx, org_id, &members).await?;
        check_group_member_authority(&mut tx, org_id, &members, write.acting_as).await?;
        let group_id = Uuid::now_v7();
        sqlx::query("INSERT INTO hekatekey_groups (group_id, org_id, name) VALUES ($1, $2, $3)")
            .bind(group_id)
            .bind(org_id)
            .bind(&write.display_name)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        sqlx::query("INSERT INTO hekatekey_scim_groups (group_id, org_id) VALUES ($1, $2)")
            .bind(group_id)
            .bind(org_id)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_group_members (org_id, group_id, user_id) \
             SELECT $1, $2, unnest($3::uuid[])",
        )
        .bind(org_id)
        .bind(group_id)
        .bind(&members)
        .execute(&mut *tx)
        .await
        .map_err(store_err)?;
        upsert_external_id(
            &mut tx,
            "hekatekey_scim_group_external_ids",
            "group_id",
            org_id,
            &write.domain,
            group_id,
            write.external_id.as_deref(),
        )
        .await?;
        tx.commit().await.map_err(store_err)?;
        Ok(group_id)
    }

    async fn update_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        expected_revision: i64,
        write: &GroupWrite,
    ) -> Result<(), ScimStoreError> {
        let members = dedup(&write.members);
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        member_names::lock_org(&mut tx, org_id).await?;
        let exists: Option<Uuid> = sqlx::query_scalar(
            "SELECT group_id FROM hekatekey_groups WHERE org_id = $1 AND group_id = $2 FOR UPDATE",
        )
        .bind(org_id)
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_err)?;
        exists.ok_or(ScimStoreError::NotFound)?;
        let revision: Option<i64> = sqlx::query_scalar(
            "SELECT revision FROM hekatekey_scim_groups WHERE org_id = $1 AND group_id = $2",
        )
        .bind(org_id)
        .bind(group_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(store_err)?;
        if revision.unwrap_or(0) != expected_revision {
            return Err(ScimStoreError::RevisionMismatch);
        }
        if group_name_taken(&mut tx, org_id, &write.display_name, Some(group_id)).await? {
            return Err(ScimStoreError::Uniqueness(
                "a Group with this displayName already exists".into(),
            ));
        }
        check_members(&mut tx, org_id, &members).await?;
        let current: HashSet<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM hekatekey_group_members WHERE org_id = $1 AND group_id = $2",
        )
        .bind(org_id)
        .bind(group_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(store_err)?
        .into_iter()
        .collect();
        let desired: HashSet<Uuid> = members.iter().copied().collect();
        let changed: Vec<Uuid> = current.symmetric_difference(&desired).copied().collect();
        check_group_member_authority(&mut tx, org_id, &changed, write.acting_as).await?;
        sqlx::query("UPDATE hekatekey_groups SET name = $3 WHERE org_id = $1 AND group_id = $2")
            .bind(org_id)
            .bind(group_id)
            .bind(&write.display_name)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        sqlx::query(
            "DELETE FROM hekatekey_group_members \
             WHERE org_id = $1 AND group_id = $2 AND NOT (user_id = ANY($3))",
        )
        .bind(org_id)
        .bind(group_id)
        .bind(&members)
        .execute(&mut *tx)
        .await
        .map_err(store_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_group_members (org_id, group_id, user_id) \
             SELECT $1, $2, unnest($3::uuid[]) ON CONFLICT DO NOTHING",
        )
        .bind(org_id)
        .bind(group_id)
        .bind(&members)
        .execute(&mut *tx)
        .await
        .map_err(store_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_scim_groups (group_id, org_id) VALUES ($2, $1) \
             ON CONFLICT (group_id) DO UPDATE SET updated_at = now(), \
                 revision = hekatekey_scim_groups.revision + 1",
        )
        .bind(org_id)
        .bind(group_id)
        .execute(&mut *tx)
        .await
        .map_err(store_err)?;
        upsert_external_id(
            &mut tx,
            "hekatekey_scim_group_external_ids",
            "group_id",
            org_id,
            &write.domain,
            group_id,
            write.external_id.as_deref(),
        )
        .await?;
        tx.commit().await.map_err(store_err)?;
        Ok(())
    }

    async fn delete_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        acting_as: Role,
    ) -> Result<(), ScimStoreError> {
        let mut tx = self.pool.begin().await.map_err(store_err)?;
        member_names::lock_org(&mut tx, org_id).await?;
        let (exists, has_children): (bool, bool) = sqlx::query_as(
            "SELECT \
                 EXISTS (SELECT 1 FROM hekatekey_groups WHERE org_id = $1 AND group_id = $2), \
                 EXISTS (SELECT 1 FROM hekatekey_groups WHERE org_id = $1 AND parent_group_id = $2)",
        )
        .bind(org_id)
        .bind(group_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(store_err)?;
        if !exists {
            return Err(ScimStoreError::NotFound);
        }
        if has_children {
            return Err(ScimStoreError::Conflict(
                "this group has sub-groups (managed outside SCIM); remove them first".into(),
            ));
        }
        if !acts_on(acting_as, Role::Owner) {
            let current: Vec<Uuid> = sqlx::query_scalar(
                "SELECT user_id FROM hekatekey_group_members WHERE org_id = $1 AND group_id = $2",
            )
            .bind(org_id)
            .bind(group_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(store_err)?;
            check_group_member_authority(&mut tx, org_id, &current, acting_as).await?;
        }
        sqlx::query("DELETE FROM hekatekey_groups WHERE org_id = $1 AND group_id = $2")
            .bind(org_id)
            .bind(group_id)
            .execute(&mut *tx)
            .await
            .map_err(store_err)?;
        tx.commit().await.map_err(store_err)?;
        Ok(())
    }
}

/// Apply `write.role` and `write.active` to an existing membership whose
/// role is `current`.
async fn apply_membership_changes(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    current: Role,
    write: &UserWrite,
) -> Result<UserUpdate, ScimStoreError> {
    let mut outcome = UserUpdate::default();
    if let Some(role) = write.role.filter(|role| *role != current) {
        sqlx::query(
            "UPDATE hekatekey_memberships SET role = $3 WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(role.as_str())
        .execute(&mut **tx)
        .await
        .map_err(store_err)?;
        outcome.role_changed = true;
    }
    match write.active {
        Some(false) => {
            outcome.deactivated = sqlx::query(&format!(
                "UPDATE hekatekey_memberships \
                 SET suspended_at = now(), sign_ins_since = {NEXT_EVENT} \
                 WHERE org_id = $1 AND user_id = $2 AND suspended_at IS NULL"
            ))
            .bind(org_id)
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(store_err)?
            .rows_affected()
                > 0;
        }
        Some(true) => {
            if current == Role::Owner && !acts_on(write.acting_as, current) {
                let suspended: bool = sqlx::query_scalar(
                    "SELECT suspended_at IS NOT NULL FROM hekatekey_memberships \
                     WHERE org_id = $1 AND user_id = $2",
                )
                .bind(org_id)
                .bind(user_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(store_err)?;
                if suspended {
                    return Err(ScimStoreError::OwnerProtected);
                }
            }
            outcome.reactivated = sqlx::query(
                "UPDATE hekatekey_memberships SET suspended_at = NULL \
                 WHERE org_id = $1 AND user_id = $2 AND suspended_at IS NOT NULL",
            )
            .bind(org_id)
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(store_err)?
            .rows_affected()
                > 0;
        }
        None => {}
    }
    if outcome.deactivated || outcome.reactivated {
        crate::directory_store::suspended_here(tx, org_id, user_id, outcome.deactivated)
            .await
            .map_err(store_err)?;
    }
    Ok(outcome)
}

// ── tokens ───────────────────────────────────────────────────────────────

const TOKEN_COLUMNS: &str = "token_id, org_id, name, provisioning_domain, read_only, created_by, \
                             created_at, expires_at, last_used_at, revoked_at";

fn token_from_row(row: &PgRow) -> Result<ScimToken, Error> {
    Ok(ScimToken {
        token_id: row.try_get("token_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        provisioning_domain: row.try_get("provisioning_domain").map_err(db_err)?,
        read_only: row.try_get("read_only").map_err(db_err)?,
        created_by: row.try_get("created_by").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        last_used_at: row.try_get("last_used_at").map_err(db_err)?,
        revoked_at: row.try_get("revoked_at").map_err(db_err)?,
    })
}

#[async_trait]
impl ScimTokenStore for PgScimStore {
    async fn create_token(&self, new: &NewScimToken) -> Result<ScimToken, Error> {
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_scim_tokens \
                 (token_id, org_id, token_hash, name, provisioning_domain, read_only, created_by, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING {TOKEN_COLUMNS}"
        ))
        .bind(Uuid::now_v7())
        .bind(new.org_id)
        .bind(&new.token_hash)
        .bind(&new.name)
        .bind(&new.provisioning_domain)
        .bind(new.read_only)
        .bind(new.created_by)
        .bind(new.expires_at)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        token_from_row(&row)
    }

    async fn list_tokens(&self, org_id: Uuid) -> Result<Vec<ScimToken>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {TOKEN_COLUMNS} FROM hekatekey_scim_tokens WHERE org_id = $1 \
             ORDER BY created_at DESC, token_id DESC"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(token_from_row).collect()
    }

    async fn revoke_token(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_scim_tokens SET revoked_at = now() \
             WHERE org_id = $1 AND token_id = $2 AND revoked_at IS NULL",
        )
        .bind(org_id)
        .bind(token_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    async fn find_token(&self, token_hash: &str) -> Result<Option<ScimToken>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {TOKEN_COLUMNS} FROM hekatekey_scim_tokens WHERE token_hash = $1"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(token_from_row).transpose()
    }

    async fn touch_token(&self, token_id: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_scim_tokens SET last_used_at = now() \
             WHERE token_id = $1 AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes')",
        )
        .bind(token_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }
}
