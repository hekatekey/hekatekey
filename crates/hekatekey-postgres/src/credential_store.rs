//! [`PgCredentialStore`] — implements
//! [`hekatekey_identity::credential::CredentialStore`] against
//! `hekatekey_credentials` (see `schema.rs`): its OWN table, never
//! `hekatekey_users` — see hekatekey-identity's `credential` module
//! doc comment and this crate's `schema.rs` comment on that table for why
//! that separation is load-bearing, not stylistic.
//!
//! This implementation never touches a plaintext password — every method
//! signature it satisfies takes or returns an already-hashed string (see
//! `CredentialStore`'s trait doc comment). It is also, deliberately, the
//! only place in this crate that reads `hekatekey_credentials` —
//! [`crate::PgOrganizationStore`] never joins against it.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::credential::{CredentialStore, PreviousPassword};
use sqlx::{PgPool, Row};
use uuid::Uuid;

/// Previous passwords, and what locks an account for good.
pub(crate) const REALM_POLICY_MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS hekatekey_previous_passwords (
    user_id        UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    seq            BIGINT      GENERATED ALWAYS AS IDENTITY,
    password_hash  TEXT        NOT NULL,
    set_at         TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, seq)
);
ALTER TABLE hekatekey_login_lockouts
    ADD COLUMN IF NOT EXISTS temporary_lockouts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hekatekey_login_lockouts
    ADD COLUMN IF NOT EXISTS second_factor_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hekatekey_login_lockouts
    ADD COLUMN IF NOT EXISTS permanent BOOLEAN NOT NULL DEFAULT false;
-- One count for the deployment (no organization) and one for each
-- organization with a policy of its own.
ALTER TABLE hekatekey_login_lockouts
    ADD COLUMN IF NOT EXISTS org_id UUID
        REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE;
ALTER TABLE hekatekey_login_lockouts
    DROP CONSTRAINT IF EXISTS hekatekey_login_lockouts_pkey;
CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_login_lockouts_key
    ON hekatekey_login_lockouts
        (user_id, COALESCE(org_id, '00000000-0000-0000-0000-000000000000'))
"#;

pub struct PgCredentialStore {
    pool: PgPool,
}

impl PgCredentialStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// Set the password, and keep the one it replaces among the `keep` previous.
pub(crate) async fn replace_password(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    user_id: Uuid,
    password_hash: &str,
    keep: usize,
) -> Result<(), sqlx::Error> {
    // Two changes at once: the second retires what the first one set.
    sqlx::query("SELECT 1 FROM hekatekey_credentials WHERE user_id = $1 FOR UPDATE")
        .bind(user_id)
        .execute(&mut **tx)
        .await?;
    sqlx::query(
        "INSERT INTO hekatekey_previous_passwords (user_id, password_hash, set_at) \
         SELECT user_id, password_hash, updated_at FROM hekatekey_credentials \
         WHERE user_id = $1 AND $2 > 0",
    )
    .bind(user_id)
    .bind(i64::try_from(keep).unwrap_or(i64::MAX))
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM hekatekey_previous_passwords WHERE user_id = $1 AND seq NOT IN (\
            SELECT seq FROM hekatekey_previous_passwords WHERE user_id = $1 \
            ORDER BY seq DESC LIMIT $2)",
    )
    .bind(user_id)
    .bind(i64::try_from(keep).unwrap_or(i64::MAX))
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO hekatekey_credentials (user_id, password_hash) \
         VALUES ($1, $2) \
         ON CONFLICT (user_id) DO UPDATE \
            SET password_hash = EXCLUDED.password_hash, updated_at = now()",
    )
    .bind(user_id)
    .bind(password_hash)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

#[async_trait]
impl CredentialStore for PgCredentialStore {
    #[tracing::instrument(skip(self, password_hash), fields(%user_id))]
    async fn set_password_hash(
        &self,
        user_id: Uuid,
        password_hash: &str,
        keep: usize,
    ) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        replace_password(&mut tx, user_id, password_hash, keep)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self, current, rehashed), fields(%user_id))]
    async fn rehash_password(
        &self,
        user_id: Uuid,
        current: &str,
        rehashed: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_credentials SET password_hash = $3 \
             WHERE user_id = $1 AND password_hash = $2",
        )
        .bind(user_id)
        .bind(current)
        .bind(rehashed)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn get_password_hash(&self, user_id: Uuid) -> Result<String, Error> {
        let row = sqlx::query("SELECT password_hash FROM hekatekey_credentials WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
            .ok_or_else(|| Error::not_found("Credential", user_id.to_string()))?;

        row.try_get("password_hash").map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn delete_password_hash(&self, user_id: Uuid) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_credentials WHERE user_id = $1")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        // No-op if no row existed — see the trait doc comment.
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn password_set_at(&self, user_id: Uuid) -> Result<Option<DateTime<Utc>>, Error> {
        sqlx::query_scalar("SELECT updated_at FROM hekatekey_credentials WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn previous_passwords(&self, user_id: Uuid) -> Result<Vec<PreviousPassword>, Error> {
        let rows = sqlx::query(
            "SELECT password_hash, set_at FROM hekatekey_previous_passwords \
             WHERE user_id = $1 ORDER BY seq DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter()
            .map(|row| {
                Ok(PreviousPassword {
                    password_hash: row.try_get("password_hash").map_err(db_err)?,
                    set_at: row.try_get("set_at").map_err(db_err)?,
                })
            })
            .collect()
    }
}
