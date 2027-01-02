//! [`PgMfaChallengeStore`] — implements
//! [`hekatekey_identity::mfa_challenge::MfaChallengeStore`] against
//! `hekatekey_mfa_challenges` (see `schema.rs`). Every state change
//! (consume, count a wrong code, burn) is one conditional `UPDATE`, so the
//! single-use and bounded-attempts guarantees hold under concurrency without
//! an explicit transaction.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::mfa_challenge::{
    FirstFactor, FirstStep, MfaChallenge, MfaChallengeStore, MAX_MFA_CHALLENGE_ATTEMPTS,
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgMfaChallengeStore {
    pool: PgPool,
}

/// What the first step was. The sign-ins waiting from before start again.
pub(crate) const FIRST_FACTOR_MIGRATION: &str = "\
DELETE FROM hekatekey_mfa_challenges;
ALTER TABLE hekatekey_mfa_challenges ADD COLUMN IF NOT EXISTS first_factor TEXT NOT NULL;
";

impl PgMfaChallengeStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Delete challenges that expired before `before` — housekeeping; an
    /// expired row is already unusable (see
    /// [`find_open_challenge`](MfaChallengeStore::find_open_challenge)).
    pub async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_mfa_challenges WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const COLUMNS: &str =
    "challenge_id, user_id, org_id, created_at, expires_at, failed_attempts, consumed_at, \
     first_factor, began_at, password_set_at";

fn challenge_from_row(row: &sqlx::postgres::PgRow) -> Result<MfaChallenge, Error> {
    let failed_attempts: i32 = row.try_get("failed_attempts").map_err(db_err)?;
    Ok(MfaChallenge {
        challenge_id: row.try_get("challenge_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        failed_attempts: failed_attempts.max(0) as u32,
        consumed_at: row.try_get("consumed_at").map_err(db_err)?,
        first_factor: FirstFactor::parse(row.try_get("first_factor").map_err(db_err)?)?,
        began_at: row.try_get("began_at").map_err(db_err)?,
        password_set_at: row.try_get("password_set_at").map_err(db_err)?,
    })
}

#[async_trait]
impl MfaChallengeStore for PgMfaChallengeStore {
    #[tracing::instrument(skip(self, token_hash), fields(%user_id, %org_id))]
    async fn create_challenge(
        &self,
        user_id: Uuid,
        org_id: Uuid,
        token_hash: &str,
        ttl: Duration,
        first: FirstStep,
    ) -> Result<MfaChallenge, Error> {
        let created_at = Utc::now();
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_mfa_challenges \
                (challenge_id, token_hash, user_id, org_id, created_at, expires_at, \
                 first_factor, began_at, password_set_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             RETURNING {COLUMNS}"
        ))
        .bind(Uuid::now_v7())
        .bind(token_hash)
        .bind(user_id)
        .bind(org_id)
        .bind(created_at)
        .bind(created_at + ttl)
        .bind(first.factor.as_str())
        .bind(first.began_at)
        .bind(first.password_set_at)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        challenge_from_row(&row)
    }

    #[tracing::instrument(skip(self, token_hash))]
    async fn find_open_challenge(
        &self,
        token_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<MfaChallenge>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS} FROM hekatekey_mfa_challenges \
             WHERE token_hash = $1 AND consumed_at IS NULL AND expires_at > $2 \
               AND failed_attempts < $3"
        ))
        .bind(token_hash)
        .bind(now)
        .bind(MAX_MFA_CHALLENGE_ATTEMPTS as i32)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(challenge_from_row).transpose()
    }

    #[tracing::instrument(skip(self), fields(%challenge_id))]
    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_mfa_challenges SET consumed_at = $2 \
             WHERE challenge_id = $1 AND consumed_at IS NULL AND expires_at > $2 \
               AND failed_attempts < $3",
        )
        .bind(challenge_id)
        .bind(now)
        .bind(MAX_MFA_CHALLENGE_ATTEMPTS as i32)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    /// One statement: bump the count, and burn the challenge in the same
    /// write when the count reaches the limit.
    #[tracing::instrument(skip(self), fields(%challenge_id))]
    async fn record_failed_attempt(&self, challenge_id: Uuid) -> Result<u32, Error> {
        let row = sqlx::query(
            "UPDATE hekatekey_mfa_challenges \
             SET failed_attempts = failed_attempts + 1, \
                 consumed_at = CASE WHEN failed_attempts + 1 >= $2 \
                                    THEN COALESCE(consumed_at, now()) ELSE consumed_at END \
             WHERE challenge_id = $1 \
             RETURNING failed_attempts",
        )
        .bind(challenge_id)
        .bind(MAX_MFA_CHALLENGE_ATTEMPTS as i32)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        match row {
            Some(row) => {
                let count: i32 = row.try_get("failed_attempts").map_err(db_err)?;
                Ok(count.max(0) as u32)
            }
            None => Err(Error::not_found("MfaChallenge", challenge_id.to_string())),
        }
    }
}
