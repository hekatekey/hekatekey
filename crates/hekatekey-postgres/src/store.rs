//! [`PgOrganizationStore`] — implements
//! [`hekatekey_identity::org_store::OrganizationStore`] against
//! `hekatekey_organizations`/`hekatekey_users`/
//! `hekatekey_memberships` (see `schema.rs`).
//!
//! Every method maps onto a single round trip against native Postgres —
//! no client-side emulation of anything Postgres does natively (an
//! `INSERT ... ON CONFLICT` upsert for `upsert_user`). The writes that can
//! end or lower an ownership are transactions: see `owners`.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::org_store::{
    check_email, one_organization_only, validate_timezone, Membership, Organization,
    OrganizationStore, User,
};
use hekatekey_identity::role::{normalize_role, MemberStatus, Role};
use hekatekey_identity::rules::{validate_transfer_ownership, MemberStanding};
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::password_reset_store::end_links_to_other_addresses;
use crate::required_action_store::demand_defaults;
use crate::session_store::SignInsOf;
use crate::{member_names, owners};

pub struct PgOrganizationStore {
    pool: PgPool,
}

impl PgOrganizationStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn status_as_str(status: MemberStatus) -> &'static str {
    status.as_str()
}

/// Decode a stored status column. Unlike [`normalize_role`] (deliberately
/// lenient — see its doc comment), an unrecognized status here means the
/// data itself is corrupt (there are only ever two valid values, both
/// written by this crate), so this surfaces as an internal error rather
/// than silently defaulting to one of them.
pub(crate) fn status_from_str(raw: &str) -> Result<MemberStatus, Error> {
    match raw {
        "pending" => Ok(MemberStatus::Pending),
        "active" => Ok(MemberStatus::Active),
        other => Err(Error::Internal(format!(
            "hekatekey_memberships: unrecognized status {other:?}"
        ))),
    }
}

pub(crate) fn membership_from_row(row: &sqlx::postgres::PgRow) -> Result<Membership, Error> {
    let role_raw: String = row.try_get("role").map_err(db_err)?;
    let status_raw: String = row.try_get("status").map_err(db_err)?;
    Ok(Membership {
        org_id: row.try_get("org_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        role: normalize_role(&role_raw),
        status: status_from_str(&status_raw)?,
        invited_at: row.try_get("invited_at").map_err(db_err)?,
        joined_at: row.try_get("joined_at").map_err(db_err)?,
    })
}

async fn read_membership(
    executor: impl sqlx::PgExecutor<'_>,
    org_id: Uuid,
    user_id: Uuid,
) -> Result<Membership, Error> {
    let row = sqlx::query(
        "SELECT org_id, user_id, role, status, invited_at, joined_at \
         FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2",
    )
    .bind(org_id)
    .bind(user_id)
    .fetch_optional(executor)
    .await
    .map_err(db_err)?
    .ok_or_else(|| Error::not_found("Membership", format!("{org_id}/{user_id}")))?;

    membership_from_row(&row)
}

async fn write_role(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    role: Role,
) -> Result<Membership, Error> {
    let row = sqlx::query(
        "UPDATE hekatekey_memberships SET role = $3 \
         WHERE org_id = $1 AND user_id = $2 \
         RETURNING org_id, user_id, role, status, invited_at, joined_at",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(role.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?
    .ok_or_else(|| Error::not_found("Membership", format!("{org_id}/{user_id}")))?;

    membership_from_row(&row)
}

#[async_trait]
impl OrganizationStore for PgOrganizationStore {
    #[tracing::instrument(skip(self))]
    async fn create_organization(&self, name: &str) -> Result<Organization, Error> {
        let org_id = Uuid::now_v7();
        // Defaults to "UTC" — validate_timezone's own domain, not
        // re-validated here since "UTC" is a fixed, known-good literal
        // (never a caller-supplied string at this call site).
        let row = sqlx::query(
            "INSERT INTO hekatekey_organizations (org_id, name, timezone) \
             VALUES ($1, $2, 'UTC') \
             RETURNING org_id, name, timezone, created_at",
        )
        .bind(org_id)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(Organization {
            org_id: row.try_get("org_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            timezone: row.try_get("timezone").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn create_organization_with_id(
        &self,
        org_id: Uuid,
        name: &str,
    ) -> Result<Organization, Error> {
        let row = sqlx::query(
            "INSERT INTO hekatekey_organizations (org_id, name, timezone) \
             VALUES ($1, $2, 'UTC') \
             RETURNING org_id, name, timezone, created_at",
        )
        .bind(org_id)
        .bind(name)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(Organization {
            org_id: row.try_get("org_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            timezone: row.try_get("timezone").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self, name), fields(%org_id))]
    async fn rename_organization(&self, org_id: Uuid, name: &str) -> Result<Organization, Error> {
        let row = sqlx::query(
            "UPDATE hekatekey_organizations SET name = $2, updated_at = now() \
             WHERE org_id = $1 \
             RETURNING org_id, name, timezone, created_at",
        )
        .bind(org_id)
        .bind(name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))?;

        Ok(Organization {
            org_id: row.try_get("org_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            timezone: row.try_get("timezone").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn get_organization(&self, org_id: Uuid) -> Result<Organization, Error> {
        let row = sqlx::query(
            "SELECT org_id, name, timezone, created_at FROM hekatekey_organizations WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))?;

        Ok(Organization {
            org_id: row.try_get("org_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            timezone: row.try_get("timezone").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self, timezone), fields(%org_id))]
    async fn update_organization_timezone(
        &self,
        org_id: Uuid,
        timezone: &str,
    ) -> Result<Organization, Error> {
        // validate_timezone is the ONLY gate on what reaches the column —
        // never trust a caller-supplied string into storage unchecked (see
        // the trait doc comment on this method).
        validate_timezone(timezone)?;
        let row = sqlx::query(
            "UPDATE hekatekey_organizations SET timezone = $2, updated_at = now() \
             WHERE org_id = $1 \
             RETURNING org_id, name, timezone, created_at",
        )
        .bind(org_id)
        .bind(timezone)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Organization", org_id.to_string()))?;

        Ok(Organization {
            org_id: row.try_get("org_id").map_err(db_err)?,
            name: row.try_get("name").map_err(db_err)?,
            timezone: row.try_get("timezone").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn delete_organization(&self, org_id: Uuid) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Nobody joins meanwhile, and the accounts that may go are locked
        // before the memberships, as whoever removes one member does.
        member_names::lock_org(&mut tx, org_id).await?;
        // The organization before them all, as the sessions being started.
        let ours = SignInsOf::Organization(org_id).lock(&mut tx).await;
        ours.map_err(db_err)?;
        let unreachable: Vec<Uuid> = sqlx::query_scalar(
            "SELECT u.user_id FROM hekatekey_memberships m \
             JOIN hekatekey_users u ON u.user_id = m.user_id \
             WHERE m.org_id = $1 AND u.email IS NULL ORDER BY u.user_id FOR UPDATE OF u",
        )
        .bind(org_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "DELETE FROM hekatekey_oauth_client_policies \
             WHERE client_id IN (SELECT client_id FROM hekatekey_oauth_clients WHERE org_id = $1)",
        )
        .bind(org_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        // Memberships cascade via the FK in schema.rs.
        let result = sqlx::query("DELETE FROM hekatekey_organizations WHERE org_id = $1")
            .bind(org_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("Organization", org_id.to_string()));
        }
        member_names::delete_unreachable(&mut tx, &unreachable).await?;
        // Keyed by scope, not by a foreign key: a scope is also `global`.
        for table in [
            "hekatekey_ui_assets",
            "hekatekey_ui_stylesheets",
            "hekatekey_ui_templates",
        ] {
            sqlx::query(&format!("DELETE FROM {table} WHERE scope = $1"))
                .bind(format!("org:{org_id}"))
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self, email, display_name), fields(%user_id))]
    async fn upsert_user(
        &self,
        user_id: Uuid,
        email: Option<&str>,
        display_name: Option<&str>,
    ) -> Result<User, Error> {
        let email = check_email(email)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        if email.is_none() {
            // The row lock keeps a membership from being added meanwhile
            // (`check_join` takes it too).
            member_names::lock_account(&mut tx, user_id).await?;
            let organizations: i64 =
                sqlx::query_scalar("SELECT count(*) FROM hekatekey_memberships WHERE user_id = $1")
                    .bind(user_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db_err)?;
            if organizations > 1 {
                return Err(one_organization_only());
            }
        }
        let row = sqlx::query(
            "INSERT INTO hekatekey_users (user_id, email, display_name) \
             VALUES ($1, $2, $3) \
             ON CONFLICT (user_id) DO UPDATE \
                SET email = EXCLUDED.email, display_name = EXCLUDED.display_name, updated_at = now(), \
                    email_verified = hekatekey_users.email_verified \
                        AND hekatekey_users.email IS NOT DISTINCT FROM EXCLUDED.email \
             RETURNING user_id, email, display_name, created_at",
        )
        .bind(user_id)
        .bind(email)
        .bind(display_name)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        end_links_to_other_addresses(&mut tx, user_id, None)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        Ok(User {
            user_id: row.try_get("user_id").map_err(db_err)?,
            email: row.try_get("email").map_err(db_err)?,
            display_name: row.try_get("display_name").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn get_user(&self, user_id: Uuid) -> Result<User, Error> {
        let row = sqlx::query(
            "SELECT user_id, email, display_name, created_at FROM hekatekey_users WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("User", user_id.to_string()))?;

        Ok(User {
            user_id: row.try_get("user_id").map_err(db_err)?,
            email: row.try_get("email").map_err(db_err)?,
            display_name: row.try_get("display_name").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self, email))]
    async fn get_user_by_email(&self, email: &str) -> Result<User, Error> {
        // lower(email) matches the unique index in schema.rs — see
        // OrganizationStore::get_user_by_email's doc comment for why this
        // lookup exists and its trust boundary.
        let row = sqlx::query(
            "SELECT user_id, email, display_name, created_at FROM hekatekey_users \
             WHERE lower(email) = lower($1)",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("User", email.to_string()))?;

        Ok(User {
            user_id: row.try_get("user_id").map_err(db_err)?,
            email: row.try_get("email").map_err(db_err)?,
            display_name: row.try_get("display_name").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        })
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, role = role.as_str(), status = status.as_str()))]
    async fn add_member(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        role: Role,
        status: MemberStatus,
    ) -> Result<Membership, Error> {
        if role == Role::SuperAdmin {
            // See OrganizationStore::add_member's doc comment: SuperAdmin
            // is a platform-operator role, never an organization
            // membership row.
            return Err(Error::bad_request(
                "SuperAdmin cannot be persisted as an organization member",
            ));
        }
        let joined_at: Option<DateTime<Utc>> = match status {
            MemberStatus::Active => Some(Utc::now()),
            MemberStatus::Pending => None,
        };
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        member_names::check_join(&mut tx, org_id, user_id).await?;
        let row = sqlx::query(
            "INSERT INTO hekatekey_memberships (org_id, user_id, role, status, joined_at) \
             VALUES ($1, $2, $3, $4, $5) \
             RETURNING org_id, user_id, role, status, invited_at, joined_at",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(role.as_str())
        .bind(status_as_str(status))
        .bind(joined_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        demand_defaults(&mut tx, org_id, user_id)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;

        membership_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn remove_member(&self, org_id: Uuid, user_id: Uuid) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        owners::check_change(&mut tx, org_id, user_id, |_| None).await?;
        // It may go too, which waits for the sessions being started: before
        // the membership, as they do.
        let account = SignInsOf::Account(user_id).lock(&mut tx).await;
        account.map_err(db_err)?;
        crate::session_store::end_former_member_sign_ins(&mut tx, org_id, user_id)
            .await
            .map_err(db_err)?;
        let result =
            sqlx::query("DELETE FROM hekatekey_memberships WHERE org_id = $1 AND user_id = $2")
                .bind(org_id)
                .bind(user_id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found(
                "Membership",
                format!("{org_id}/{user_id}"),
            ));
        }
        member_names::delete_unreachable(&mut tx, &[user_id]).await?;
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, new_role = new_role.as_str()))]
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
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let change = |now| {
            Some(MemberStanding {
                role: new_role,
                ..now
            })
        };
        owners::check_change(&mut tx, org_id, user_id, change).await?;
        let membership = write_role(&mut tx, org_id, user_id, new_role).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(membership)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id, status = status.as_str()))]
    async fn set_member_status(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        status: MemberStatus,
    ) -> Result<Membership, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let change = |now| Some(MemberStanding { status, ..now });
        owners::check_change(&mut tx, org_id, user_id, change).await?;
        // Stamp joined_at the moment status flips to Active (accepting an
        // invite); leave it alone on any other transition — a status that
        // moves away from Active and back should not appear to re-join.
        let row = sqlx::query(
            "UPDATE hekatekey_memberships \
             SET status = $3, \
                 joined_at = CASE WHEN $3 = 'active' AND joined_at IS NULL THEN now() ELSE joined_at END \
             WHERE org_id = $1 AND user_id = $2 \
             RETURNING org_id, user_id, role, status, invited_at, joined_at",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(status_as_str(status))
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Membership", format!("{org_id}/{user_id}")))?;
        tx.commit().await.map_err(db_err)?;

        membership_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %from, %to))]
    async fn transfer_ownership(&self, org_id: Uuid, from: Uuid, to: Uuid) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        member_names::lock_org(&mut tx, org_id).await?;
        let owner = read_membership(&mut *tx, org_id, from).await?;
        let heir = owners::standing(&mut tx, org_id, to)
            .await?
            .ok_or_else(|| Error::not_found("Membership", format!("{org_id}/{to}")))?;
        validate_transfer_ownership((from, owner.role), (to, heir))?;
        write_role(&mut tx, org_id, to, Role::Owner).await?;
        let change = |now| {
            Some(MemberStanding {
                role: Role::Admin,
                ..now
            })
        };
        owners::check_change(&mut tx, org_id, from, change).await?;
        write_role(&mut tx, org_id, from, Role::Admin).await?;
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn get_membership(&self, org_id: Uuid, user_id: Uuid) -> Result<Membership, Error> {
        read_membership(&self.pool, org_id, user_id).await
    }

    #[tracing::instrument(skip(self), fields(%org_id))]
    async fn list_members(&self, org_id: Uuid) -> Result<Vec<Membership>, Error> {
        let rows = sqlx::query(
            "SELECT org_id, user_id, role, status, invited_at, joined_at \
             FROM hekatekey_memberships WHERE org_id = $1 \
             ORDER BY invited_at ASC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.iter().map(membership_from_row).collect()
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn list_organizations_for_user(&self, user_id: Uuid) -> Result<Vec<Organization>, Error> {
        let rows = sqlx::query(
            "SELECT o.org_id, o.name, o.timezone, o.created_at \
             FROM hekatekey_organizations o \
             JOIN hekatekey_memberships m ON m.org_id = o.org_id \
             WHERE m.user_id = $1 \
             ORDER BY o.created_at ASC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        rows.into_iter()
            .map(|row| {
                Ok(Organization {
                    org_id: row.try_get("org_id").map_err(db_err)?,
                    name: row.try_get("name").map_err(db_err)?,
                    timezone: row.try_get("timezone").map_err(db_err)?,
                    created_at: row.try_get("created_at").map_err(db_err)?,
                })
            })
            .collect()
    }
}
