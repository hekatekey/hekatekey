//! [`PgProvisioner`] — the multi-table writes an account lifecycle needs
//! to be all-or-nothing: signing up (a user, their password credential, a
//! new organization and the owner membership) and redeeming an invitation
//! (the membership, plus a new user and credential when the invitee has no
//! account yet, plus marking the invitation accepted).
//!
//! Each store in this crate is deliberately one table, one round trip (see
//! `store.rs`). A signup built from four separate store calls could leave a
//! user with no organization, or an organization with no owner, if the
//! process died between calls — so these compositions run in a single
//! transaction here instead. This is also the one other place (besides
//! `credential_store.rs`) that writes `hekatekey_credentials`; it
//! never reads a hash back.

use hekatekey_core::Error;
use hekatekey_identity::invitation::Invitation;
use hekatekey_identity::org_store::{Membership, Organization, User};
use hekatekey_identity::role::Role;
pub use hekatekey_identity::storage::NewAccount;
use sqlx::{PgExecutor, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::invitation_store::MARK_ACCEPTED;
use crate::required_action_store::demand_defaults;
use crate::store::membership_from_row;

pub struct PgProvisioner {
    pool: PgPool,
}

impl PgProvisioner {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Whether any account exists.
    pub async fn any_account_exists(&self) -> Result<bool, Error> {
        any_account_exists(&self.pool).await
    }

    /// Create a user with a password, a new organization named
    /// `organization_name`, and the user as its active owner. With
    /// `organization_id`, the organization takes that id. Fails with a 400-shaped error
    /// when the email is already registered.
    pub async fn create_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
        organization_id: Option<Uuid>,
    ) -> Result<(User, Organization, Membership), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let created = create_account_with_organization_in(
            &mut tx,
            &account,
            organization_name,
            organization_id,
        )
        .await?;
        tx.commit().await.map_err(db_err)?;
        Ok(created)
    }

    /// [`Self::create_account_with_organization`] for the deployment's first
    /// account: `None` when there is one already.
    pub async fn create_first_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
    ) -> Result<Option<(User, Organization, Membership)>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Each waits for the one before it, and then sees its account.
        sqlx::query("SELECT pg_advisory_xact_lock(hashtext('hekatekey-first-account'))")
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        if any_account_exists(&mut *tx).await? {
            return Ok(None);
        }
        let created =
            create_account_with_organization_in(&mut tx, &account, organization_name, None).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(created))
    }

    /// Redeem `invitation` for someone with no account yet: create the user
    /// (with the invitation's email) and password, join the organization
    /// with the invited role, and mark the invitation accepted. Fails, and
    /// writes nothing, when the invitation is no longer pending or the
    /// email is already registered.
    pub async fn create_account_from_invitation(
        &self,
        account: NewAccount<'_>,
        invitation: &Invitation,
    ) -> Result<(User, Membership), Error> {
        if !account.email.eq_ignore_ascii_case(&invitation.email) {
            return Err(Error::bad_request(
                "the account email must match the invitation",
            ));
        }
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        crate::member_names::lock_org(&mut tx, invitation.org_id).await?;
        accept_in(&mut tx, invitation.invitation_id).await?;
        let user = insert_user(&mut tx, &account).await?;
        let membership =
            insert_active_membership(&mut tx, invitation.org_id, user.user_id, invitation.role)
                .await?;
        tx.commit().await.map_err(db_err)?;
        Ok((user, membership))
    }

    /// Redeem `invitation` for an existing user: join the organization with
    /// the invited role and mark the invitation accepted. Fails, and writes
    /// nothing, when the invitation is no longer pending or the user already
    /// belongs to the organization.
    pub async fn join_organization_from_invitation(
        &self,
        user_id: Uuid,
        invitation: &Invitation,
    ) -> Result<Membership, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        crate::member_names::lock_org(&mut tx, invitation.org_id).await?;
        accept_in(&mut tx, invitation.invitation_id).await?;
        let membership =
            insert_active_membership(&mut tx, invitation.org_id, user_id, invitation.role).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(membership)
    }
}

async fn any_account_exists(db: impl PgExecutor<'_>) -> Result<bool, Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM hekatekey_users)")
        .fetch_one(db)
        .await
        .map_err(db_err)
}

/// [`PgProvisioner::create_account_with_organization`] inside a caller's
/// transaction (initialization composes it with more writes).
pub(crate) async fn create_account_with_organization_in(
    tx: &mut Transaction<'_, Postgres>,
    account: &NewAccount<'_>,
    organization_name: &str,
    organization_id: Option<Uuid>,
) -> Result<(User, Organization, Membership), Error> {
    let user = insert_user(tx, account).await?;
    let org_id = organization_id.unwrap_or_else(Uuid::now_v7);
    let row = sqlx::query(
        "INSERT INTO hekatekey_organizations (org_id, name, timezone) \
         VALUES ($1, $2, 'UTC') \
         RETURNING org_id, name, timezone, created_at",
    )
    .bind(org_id)
    .bind(organization_name)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    let organization = Organization {
        org_id: row.try_get("org_id").map_err(db_err)?,
        name: row.try_get("name").map_err(db_err)?,
        timezone: row.try_get("timezone").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    };
    let membership =
        insert_active_membership(tx, organization.org_id, user.user_id, Role::Owner).await?;
    Ok((user, organization, membership))
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// A unique-constraint violation on `constraint`, as a 400-shaped error
/// with `message`; any other failure as a database error.
fn unique_violation(e: sqlx::Error, constraint: &str, message: &str) -> Error {
    if let sqlx::Error::Database(database) = &e {
        if database.code().as_deref() == Some("23505")
            && database
                .constraint()
                .is_some_and(|name| name.starts_with(constraint))
        {
            return Error::bad_request(message);
        }
    }
    db_err(e)
}

pub(crate) async fn insert_user(
    tx: &mut Transaction<'_, Postgres>,
    account: &NewAccount<'_>,
) -> Result<User, Error> {
    let user_id = Uuid::now_v7();
    let row = sqlx::query(
        "INSERT INTO hekatekey_users (user_id, email, display_name) \
         VALUES ($1, $2, $3) \
         RETURNING user_id, email, display_name, created_at",
    )
    .bind(user_id)
    .bind(account.email)
    .bind(account.display_name)
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| {
        unique_violation(
            e,
            "hekatekey_users_email",
            "an account with this email already exists",
        )
    })?;
    sqlx::query("INSERT INTO hekatekey_credentials (user_id, password_hash) VALUES ($1, $2)")
        .bind(user_id)
        .bind(account.password_hash)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(User {
        user_id: row.try_get("user_id").map_err(db_err)?,
        email: row.try_get("email").map_err(db_err)?,
        display_name: row.try_get("display_name").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
    })
}

pub(crate) async fn insert_active_membership(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    user_id: Uuid,
    role: Role,
) -> Result<Membership, Error> {
    if role == Role::SuperAdmin {
        return Err(Error::bad_request(
            "SuperAdmin cannot be persisted as an organization member",
        ));
    }
    crate::member_names::check_join(tx, org_id, user_id).await?;
    let row = sqlx::query(
        "INSERT INTO hekatekey_memberships (org_id, user_id, role, status, joined_at) \
         VALUES ($1, $2, $3, 'active', now()) \
         RETURNING org_id, user_id, role, status, invited_at, joined_at",
    )
    .bind(org_id)
    .bind(user_id)
    .bind(role.as_str())
    .fetch_one(&mut **tx)
    .await
    .map_err(|e| {
        unique_violation(
            e,
            "hekatekey_memberships_pkey",
            "already a member of this organization",
        )
    })?;
    demand_defaults(tx, org_id, user_id).await.map_err(db_err)?;
    membership_from_row(&row)
}

async fn accept_in(tx: &mut Transaction<'_, Postgres>, invitation_id: Uuid) -> Result<(), Error> {
    let result = sqlx::query(MARK_ACCEPTED)
        .bind(invitation_id)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    if result.rows_affected() != 1 {
        return Err(Error::bad_request("this invitation is no longer valid"));
    }
    Ok(())
}
