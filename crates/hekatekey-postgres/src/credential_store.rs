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
use hekatekey_core::Error;
use hekatekey_identity::credential::CredentialStore;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgCredentialStore {
    pool: PgPool,
}

impl PgCredentialStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

#[async_trait]
impl CredentialStore for PgCredentialStore {
    #[tracing::instrument(skip(self, password_hash), fields(%user_id))]
    async fn set_password_hash(&self, user_id: Uuid, password_hash: &str) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_credentials (user_id, password_hash) \
             VALUES ($1, $2) \
             ON CONFLICT (user_id) DO UPDATE \
                SET password_hash = EXCLUDED.password_hash, updated_at = now()",
        )
        .bind(user_id)
        .bind(password_hash)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip(self, current, rehashed), fields(%user_id))]
    async fn rehash_password(
        &self,
        user_id: Uuid,
        current: &str,
        rehashed: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_credentials SET password_hash = $3, updated_at = now() \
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
}
