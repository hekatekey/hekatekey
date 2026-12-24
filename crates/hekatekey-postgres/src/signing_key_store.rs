//! [`PgSigningKeyStore`] — implements
//! [`hekatekey_identity::signing_key::SigningKeyStore`] against
//! `hekatekey_signing_keys` (see `schema.rs`).
//!
//! Rotation and bootstrap both run in one transaction under a
//! transaction-scoped advisory lock, so two instances rotating (or two cold
//! starts bootstrapping) at once serialize instead of racing; the partial
//! unique index on `alg WHERE state = 'active'` is the backstop that makes
//! "two active keys for one algorithm" impossible even for a writer that
//! skips the lock. Each algorithm's keys rotate independently. The
//! state changes themselves come from
//! [`hekatekey_identity::signing_key::plan_rotation`] — this file only
//! applies the plan.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::signing_key::{
    expired_retiring, plan_rotation, Jwk, NewSigningKey, SealedPrivateKey, SigningAlgorithm,
    SigningKey, SigningKeyState, SigningKeyStore,
};
use sqlx::types::Json;
use sqlx::{PgPool, Postgres, Row, Transaction};

/// Serializes rotations/bootstraps — distinct from the migration lock key.
const ROTATION_LOCK_KEY: i64 = 0x4153_5452_4b45_5953;

const KEY_COLUMNS: &str =
    "kid, alg, state, public_jwk, created_at, activated_at, retire_after, retired_at";

pub struct PgSigningKeyStore {
    pool: PgPool,
}

impl PgSigningKeyStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn key_from_row(row: &sqlx::postgres::PgRow) -> Result<SigningKey, Error> {
    let alg: String = row.try_get("alg").map_err(db_err)?;
    let state: String = row.try_get("state").map_err(db_err)?;
    let Json(public_jwk): Json<Jwk> = row.try_get("public_jwk").map_err(db_err)?;
    Ok(SigningKey {
        kid: row.try_get("kid").map_err(db_err)?,
        alg: SigningAlgorithm::parse(&alg)
            .ok_or_else(|| Error::Internal(format!("signing key with unsupported alg {alg:?}")))?,
        state: SigningKeyState::parse(&state)
            .ok_or_else(|| Error::Internal(format!("signing key with unknown state {state:?}")))?,
        public_jwk,
        created_at: row.try_get("created_at").map_err(db_err)?,
        activated_at: row.try_get("activated_at").map_err(db_err)?,
        retire_after: row.try_get("retire_after").map_err(db_err)?,
        retired_at: row.try_get("retired_at").map_err(db_err)?,
    })
}

async fn lock(tx: &mut Transaction<'_, Postgres>) -> Result<(), Error> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(ROTATION_LOCK_KEY)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
    Ok(())
}

async fn insert_active(
    tx: &mut Transaction<'_, Postgres>,
    new_key: &NewSigningKey,
    now: DateTime<Utc>,
) -> Result<SigningKey, Error> {
    let sealed = &new_key.sealed_private;
    let row = sqlx::query(&format!(
        "INSERT INTO hekatekey_signing_keys \
            (kid, alg, state, public_jwk, kek_id, wrapped_dek, dek_nonce, private_ciphertext, \
             private_nonce, created_at, activated_at) \
         VALUES ($1, $2, 'active', $3, $4, $5, $6, $7, $8, $9, $9) \
         RETURNING {KEY_COLUMNS}"
    ))
    .bind(&new_key.kid)
    .bind(new_key.alg.as_str())
    .bind(Json(&new_key.public_jwk))
    .bind(&sealed.kek_id)
    .bind(&sealed.wrapped_dek)
    .bind(&sealed.dek_nonce)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(now)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    key_from_row(&row)
}

async fn mark_retired(
    tx: &mut Transaction<'_, Postgres>,
    kids: &[String],
    now: DateTime<Utc>,
) -> Result<u64, Error> {
    if kids.is_empty() {
        return Ok(0);
    }
    let result = sqlx::query(
        "UPDATE hekatekey_signing_keys \
         SET state = 'retired', retired_at = $2 \
         WHERE kid = ANY($1) AND state = 'retiring'",
    )
    .bind(kids)
    .bind(now)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(result.rows_affected())
}

async fn all_keys(tx: &mut Transaction<'_, Postgres>) -> Result<Vec<SigningKey>, Error> {
    let rows = sqlx::query(&format!(
        "SELECT {KEY_COLUMNS} FROM hekatekey_signing_keys WHERE state <> 'retired'"
    ))
    .fetch_all(&mut **tx)
    .await
    .map_err(db_err)?;
    rows.iter().map(key_from_row).collect()
}

#[async_trait]
impl SigningKeyStore for PgSigningKeyStore {
    #[tracing::instrument(skip(self))]
    async fn list_keys(&self) -> Result<Vec<SigningKey>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {KEY_COLUMNS} FROM hekatekey_signing_keys ORDER BY created_at DESC"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(key_from_row).collect()
    }

    #[tracing::instrument(skip(self))]
    async fn active_key_material(
        &self,
        alg: SigningAlgorithm,
    ) -> Result<Option<(SigningKey, SealedPrivateKey)>, Error> {
        let Some(row) = sqlx::query(&format!(
            "SELECT {KEY_COLUMNS}, kek_id, wrapped_dek, dek_nonce, private_ciphertext, \
                    private_nonce \
             FROM hekatekey_signing_keys WHERE state = 'active' AND alg = $1"
        ))
        .bind(alg.as_str())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        else {
            return Ok(None);
        };
        let key = key_from_row(&row)?;
        let missing = || {
            Error::Internal(format!(
                "active signing key {} has no private material",
                key.kid
            ))
        };
        let sealed = SealedPrivateKey {
            kek_id: row
                .try_get::<Option<String>, _>("kek_id")
                .map_err(db_err)?
                .ok_or_else(missing)?,
            wrapped_dek: row
                .try_get::<Option<Vec<u8>>, _>("wrapped_dek")
                .map_err(db_err)?
                .ok_or_else(missing)?,
            dek_nonce: row
                .try_get::<Option<Vec<u8>>, _>("dek_nonce")
                .map_err(db_err)?
                .ok_or_else(missing)?,
            ciphertext: row
                .try_get::<Option<Vec<u8>>, _>("private_ciphertext")
                .map_err(db_err)?
                .ok_or_else(missing)?,
            nonce: row
                .try_get::<Option<Vec<u8>>, _>("private_nonce")
                .map_err(db_err)?
                .ok_or_else(missing)?,
        };
        Ok(Some((key, sealed)))
    }

    #[tracing::instrument(skip(self, new_key), fields(kid = %new_key.kid))]
    async fn rotate(
        &self,
        new_key: NewSigningKey,
        now: DateTime<Utc>,
        retire_delay: Duration,
    ) -> Result<SigningKey, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock(&mut tx).await?;
        // Only the new key's algorithm rotates; the other algorithm's
        // active key keeps signing.
        let existing: Vec<SigningKey> = all_keys(&mut tx)
            .await?
            .into_iter()
            .filter(|key| key.alg == new_key.alg)
            .collect();
        let plan = plan_rotation(&existing, now, retire_delay);

        if !plan.demote_to_retiring.is_empty() {
            // The private half is destroyed here: a retiring key only
            // verifies. See hekatekey-identity's signing_key module doc.
            sqlx::query(
                "UPDATE hekatekey_signing_keys \
                 SET state = 'retiring', retire_after = $2, kek_id = NULL, wrapped_dek = NULL, \
                     dek_nonce = NULL, private_ciphertext = NULL, private_nonce = NULL \
                 WHERE kid = ANY($1) AND state = 'active'",
            )
            .bind(&plan.demote_to_retiring)
            .bind(plan.retire_after)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        mark_retired(&mut tx, &plan.mark_retired, now).await?;
        let key = insert_active(&mut tx, &new_key, now).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(key)
    }

    #[tracing::instrument(skip(self, candidate), fields(kid = %candidate.kid))]
    async fn ensure_active(&self, candidate: NewSigningKey) -> Result<SigningKey, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock(&mut tx).await?;
        let existing = sqlx::query(&format!(
            "SELECT {KEY_COLUMNS} FROM hekatekey_signing_keys WHERE state = 'active' AND alg = $1"
        ))
        .bind(candidate.alg.as_str())
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        let key = match existing {
            Some(row) => key_from_row(&row)?,
            None => insert_active(&mut tx, &candidate, Utc::now()).await?,
        };
        tx.commit().await.map_err(db_err)?;
        Ok(key)
    }

    #[tracing::instrument(skip(self))]
    async fn retire_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        lock(&mut tx).await?;
        let existing = all_keys(&mut tx).await?;
        let retired = mark_retired(&mut tx, &expired_retiring(&existing, now), now).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(retired)
    }
}
