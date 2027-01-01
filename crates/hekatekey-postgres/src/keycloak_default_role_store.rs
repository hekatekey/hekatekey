//! The default role of a realm and who holds it.
//!
//! Every member and service account holds it unless it was taken from them:
//! that is a flag of theirs, so that whatever adds a member gives it. The
//! role and what it contains are rows like any other
//! ([`hekatekey_identity::keycloak_default_roles`]).

use hekatekey_core::Error;
use hekatekey_identity::keycloak_default_roles::{
    default_role_id, default_role_names, description, CONTAINED, DEFAULT_ROLE_DESCRIPTION,
    OFFLINE_ACCESS,
};
use hekatekey_identity::keycloak_storage::RoleHolder;
use sqlx::{PgConnection, PgExecutor, PgPool};
use uuid::Uuid;

use crate::keycloak_store::lock_names;

/// The schema (idempotent; run by [`crate::schema::migrate`]).
pub const MIGRATIONS: &str = r#"
-- FALSE: the realm's default role was taken from the member or the service
-- account.
ALTER TABLE hekatekey_memberships
    ADD COLUMN IF NOT EXISTS default_role BOOLEAN NOT NULL DEFAULT TRUE;
ALTER TABLE hekatekey_keycloak_service_accounts
    ADD COLUMN IF NOT EXISTS default_role BOOLEAN NOT NULL DEFAULT TRUE;
"#;

/// The default role `$3` of organization `$1`, if member or service account
/// `$2` holds it.
macro_rules! held_default_role {
    () => {
        "SELECT r.role_id FROM hekatekey_keycloak_roles r \
         WHERE r.org_id = $1 AND r.role_id = $3 \
           AND (EXISTS (SELECT 1 FROM hekatekey_memberships d \
                        WHERE d.org_id = $1 AND d.user_id = $2 AND d.default_role) \
                OR EXISTS (SELECT 1 FROM hekatekey_keycloak_service_accounts d \
                           WHERE d.org_id = $1 AND d.user_id = $2 AND d.default_role))"
    };
}
pub(crate) use held_default_role;

fn db_err(e: sqlx::Error) -> Error {
    Error::Internal(format!("keycloak default roles: {e}"))
}

async fn is_seeded<'e>(executor: impl PgExecutor<'e>, org_id: Uuid) -> Result<bool, Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_keycloak_roles WHERE role_id = $1 AND org_id = $2)",
    )
    .bind(default_role_id(org_id))
    .bind(org_id)
    .fetch_one(executor)
    .await
    .map_err(db_err)
}

pub(crate) async fn seed(pool: &PgPool, org_id: Uuid) -> Result<(), Error> {
    if is_seeded(pool, org_id).await? {
        return Ok(());
    }
    let mut tx = pool.begin().await.map_err(db_err)?;
    lock_names(&mut tx, "default-role", org_id).await?;
    seed_in(&mut tx, org_id).await?;
    tx.commit().await.map_err(db_err)
}

pub(crate) async fn seed_in(connection: &mut PgConnection, org_id: Uuid) -> Result<(), Error> {
    let slug: Option<Option<String>> =
        sqlx::query_scalar("SELECT slug FROM hekatekey_organizations WHERE org_id = $1")
            .bind(org_id)
            .fetch_optional(&mut *connection)
            .await
            .map_err(db_err)?;
    let slug = slug.ok_or_else(|| Error::not_found("Organization", org_id.to_string()))?;
    if is_seeded(&mut *connection, org_id).await? {
        return Ok(());
    }
    let insert = "INSERT INTO hekatekey_keycloak_roles (role_id, org_id, name, description) \
                  VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING";
    for name in CONTAINED {
        sqlx::query(insert)
            .bind(Uuid::now_v7())
            .bind(org_id)
            .bind(name)
            .bind(description(name))
            .execute(&mut *connection)
            .await
            .map_err(db_err)?;
    }
    let id = default_role_id(org_id);
    for name in default_role_names(&slug.unwrap_or_else(|| org_id.to_string())) {
        let written = sqlx::query(insert)
            .bind(id)
            .bind(org_id)
            .bind(name)
            .bind(DEFAULT_ROLE_DESCRIPTION)
            .execute(&mut *connection)
            .await
            .map_err(db_err)?;
        if written.rows_affected() == 1 {
            break;
        }
    }
    let names: Vec<&str> = CONTAINED.to_vec();
    // One an administrator made before, and that gives more, is not
    // everyone's.
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_role_composites (parent_id, child_id) \
         SELECT $1, r.role_id FROM hekatekey_keycloak_roles r \
         WHERE r.org_id = $2 AND r.client_id IS NULL \
           AND r.name = ANY($3) \
           AND NOT EXISTS (SELECT 1 FROM hekatekey_keycloak_role_composites c \
                           WHERE c.parent_id = r.role_id) \
         ON CONFLICT DO NOTHING",
    )
    .bind(id)
    .bind(org_id)
    .bind(&names)
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO hekatekey_keycloak_scope_mappings (org_id, scope_id, role_id) \
         SELECT s.org_id, s.scope_id, r.role_id FROM hekatekey_keycloak_client_scopes s \
         JOIN hekatekey_keycloak_roles r ON r.org_id = s.org_id AND r.name = s.name \
         WHERE s.org_id = $1 AND s.name = $2 \
           AND r.client_id IS NULL \
           AND NOT EXISTS (SELECT 1 FROM hekatekey_keycloak_scope_mappings m \
                           WHERE m.scope_id = s.scope_id) \
         ON CONFLICT DO NOTHING",
    )
    .bind(org_id)
    .bind(OFFLINE_ACCESS)
    .execute(&mut *connection)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Give `holder` the default role of its realm or take it: `false` when there
/// is no such holder or role. A group holds it as it does any other.
pub(crate) async fn set<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    holder: RoleHolder,
    held: bool,
) -> Result<bool, Error> {
    let (table, id) = match holder {
        RoleHolder::User(id) => ("hekatekey_memberships", id),
        RoleHolder::ServiceAccount(id) => ("hekatekey_keycloak_service_accounts", id),
        RoleHolder::Group(_) => return Ok(false),
    };
    let done = sqlx::query(&format!(
        "UPDATE {table} SET default_role = $4 WHERE org_id = $1 AND user_id = $2 \
         AND EXISTS (SELECT 1 FROM hekatekey_keycloak_roles WHERE org_id = $1 AND role_id = $3)"
    ))
    .bind(org_id)
    .bind(id)
    .bind(default_role_id(org_id))
    .bind(held)
    .execute(executor)
    .await
    .map_err(db_err)?;
    Ok(done.rows_affected() == 1)
}
