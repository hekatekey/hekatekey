//! [`PgPermissionCatalog`] — implements
//! [`hekatekey_identity::permission::PermissionCatalog`] against
//! `hekatekey_role_permissions` (see `schema.rs`), falling back to
//! [`hekatekey_identity::permission::seed_permissions_for_role`] for any
//! role with no override row. This is the generic, open-core reimplementation
//! of the "seed + runtime-editable override" catalog shape — a host that
//! wants an operator-facing UI to widen/narrow a role's permissions writes
//! rows into `hekatekey_role_permissions` (a `put_override`
//! call below, or a direct `UPSERT` from its own admin surface); a host
//! that never touches that table gets the static seed for every role,
//! unchanged.

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::permission::{seed_permissions_for_role, PermissionCatalog};
use hekatekey_identity::role::Role;
use sqlx::{PgPool, Row};

pub struct PgPermissionCatalog {
    pool: PgPool,
}

impl PgPermissionCatalog {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Set (or replace) the permission override for `role`. Passing an
    /// empty `permissions` slice is a deliberate, explicit override to
    /// "no permissions" — distinct from having no row at all, which falls
    /// back to the static seed. To remove an override entirely (go back to
    /// following the seed), delete the row directly or add a
    /// `clear_override` call as a host needs one — not included here
    /// because nothing in this crate's test suite or `hekatekey-identity`'s
    /// trait contract requires it yet.
    #[tracing::instrument(skip(self, permissions), fields(role = role.as_str()))]
    pub async fn put_override(&self, role: Role, permissions: &[String]) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_role_permissions (role, permissions) \
             VALUES ($1, $2) \
             ON CONFLICT (role) DO UPDATE SET permissions = EXCLUDED.permissions, updated_at = now()",
        )
        .bind(role.as_str())
        .bind(permissions)
        .execute(&self.pool)
        .await
        .map_err(|e| Error::Database(e.to_string()))?;
        Ok(())
    }
}

#[async_trait]
impl PermissionCatalog for PgPermissionCatalog {
    #[tracing::instrument(skip(self), fields(role = role.as_str()))]
    async fn resolve(&self, role: Role) -> Result<Vec<String>, Error> {
        let row = sqlx::query("SELECT permissions FROM hekatekey_role_permissions WHERE role = $1")
            .bind(role.as_str())
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| Error::Database(e.to_string()))?;

        match row {
            Some(row) => {
                let permissions: Vec<String> = row
                    .try_get("permissions")
                    .map_err(|e| Error::Database(e.to_string()))?;
                Ok(permissions)
            }
            None => Ok(seed_permissions_for_role(role)),
        }
    }
}
