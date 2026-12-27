//! [`PgMfaStore`] — implements [`hekatekey_identity::mfa::MfaStore`] against
//! `hekatekey_mfa`/`hekatekey_mfa_backup_codes` (see
//! `schema.rs`). Every RFC 6238 computation (secret generation, code
//! checking) is delegated to `hekatekey_identity::mfa`'s pure functions —
//! this file's own job is exactly the storage orchestration those
//! functions don't do themselves: persisting the pending/confirmed secret,
//! and enforcing replay prevention with a single atomic `UPDATE` per
//! accepted code (see [`verify_totp_code`](PgMfaStore::verify_totp_code)'s
//! doc comment for why that has to be one round trip, not a
//! check-then-write pair).

use async_trait::async_trait;
use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::mfa::{
    check_totp_code, generate_backup_code_plaintext, generate_totp_enrollment, hash_backup_code,
    verify_backup_code_hash, MfaStore, TotpEnrollment,
};
use hekatekey_identity::session::Proof;
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgMfaStore {
    pool: PgPool,
    seeds: TotpSeedKeeper,
}

impl PgMfaStore {
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            seeds: TotpSeedKeeper::default(),
        }
    }

    /// Replace a seed `stored` as it came with a sealed one, unless it has
    /// changed meanwhile.
    async fn seal_stored(&self, user_id: Uuid, stored: &str) -> Result<u64, Error> {
        let sealed = self.seeds.seal(user_id, stored)?;
        sqlx::query(
            "UPDATE hekatekey_mfa SET secret_base32 = $3 \
             WHERE user_id = $1 AND secret_base32 = $2",
        )
        .bind(user_id)
        .bind(stored)
        .bind(sealed)
        .execute(&self.pool)
        .await
        .map(|done| done.rows_affected())
        .map_err(db_err)
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

#[async_trait]
impl MfaStore for PgMfaStore {
    fn install_seed_key(&self, key: &[u8; 32]) {
        self.seeds.install_key(key);
    }

    async fn seal_stored_seeds(&self) -> Result<u64, Error> {
        let rows: Vec<(Uuid, String)> =
            sqlx::query_as("SELECT user_id, secret_base32 FROM hekatekey_mfa")
                .fetch_all(&self.pool)
                .await
                .map_err(db_err)?;
        let mut sealed = 0;
        for (user_id, stored) in rows {
            if !TotpSeedKeeper::is_sealed(&stored) {
                sealed += self.seal_stored(user_id, &stored).await?;
            }
        }
        Ok(sealed)
    }

    #[tracing::instrument(skip(self), fields(%org_id, %user_id))]
    async fn enroll_totp(&self, org_id: Uuid, user_id: Uuid) -> Result<TotpEnrollment, Error> {
        let enrollment = generate_totp_enrollment(&user_id.to_string())?;
        let sealed = self.seeds.seal(user_id, &enrollment.secret_base32)?;

        // ON CONFLICT DO UPDATE ... WHERE confirmed_at IS NULL: if a
        // CONFIRMED enrollment already exists for this user, the WHERE
        // guard makes the update a no-op (0 rows returned) instead of
        // silently overwriting an active secret — see the trait doc
        // comment on why re-enrolling over an active setup must go through
        // disable_totp first.
        let row = sqlx::query(
            "INSERT INTO hekatekey_mfa \
                (user_id, org_id, secret_base32, confirmed_at, last_accepted_counter, \
                 sign_ins_since) \
             VALUES ($1, $2, $3, NULL, NULL, \
                     (SELECT sign_ins_since FROM hekatekey_users WHERE user_id = $1)) \
             ON CONFLICT (user_id) DO UPDATE \
                SET org_id = EXCLUDED.org_id, \
                    secret_base32 = EXCLUDED.secret_base32, \
                    confirmed_at = NULL, \
                    last_accepted_counter = NULL, \
                    sign_ins_since = EXCLUDED.sign_ins_since, \
                    updated_at = now() \
                WHERE hekatekey_mfa.confirmed_at IS NULL \
             RETURNING user_id",
        )
        .bind(user_id)
        .bind(org_id)
        .bind(sealed)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        if row.is_none() {
            return Err(Error::Validation {
                field: "mfa".to_string(),
                message: "TOTP is already enabled for this user — disable it before re-enrolling"
                    .to_string(),
            });
        }

        Ok(enrollment)
    }

    #[tracing::instrument(skip(self, code), fields(%user_id))]
    async fn confirm_totp_enrollment(&self, user_id: Uuid, code: &str) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // An event that ends sign-ins is before this or after it.
        sqlx::query("SELECT 1 FROM hekatekey_users WHERE user_id = $1 FOR KEY SHARE")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        // Begun by a sign-in that has not ended since.
        let row = sqlx::query(
            "SELECT m.secret_base32 FROM hekatekey_mfa m \
             JOIN hekatekey_users u ON u.user_id = m.user_id \
                AND u.sign_ins_since IS NOT DISTINCT FROM m.sign_ins_since \
             WHERE m.user_id = $1 AND m.confirmed_at IS NULL FOR UPDATE OF m",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Mfa", user_id.to_string()))?;

        let stored: String = row.try_get("secret_base32").map_err(db_err)?;
        let secret_base32 = self.seeds.open(user_id, &stored)?;

        let matched_counter = check_totp_code(&secret_base32, code, Utc::now())?
            .ok_or_else(|| Error::Forbidden("invalid TOTP code".to_string()))?;

        sqlx::query(
            "UPDATE hekatekey_mfa \
             SET confirmed_at = now(), last_accepted_counter = $2, updated_at = now() \
             WHERE user_id = $1 AND confirmed_at IS NULL",
        )
        .bind(user_id)
        .bind(matched_counter as i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self, code, proof), fields(%org_id, %user_id))]
    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        code: &str,
        proof: Proof,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Same lock order as PgSessionStore::create_session, so any event
        // that ends sign-ins or changes the password is before this or after it.
        let (orgs, users, members): (i64, i64, i64) = sqlx::query_as(
            "WITH o AS (SELECT 1 FROM hekatekey_organizations WHERE org_id = $1 FOR KEY SHARE), \
                  u AS (SELECT 1 FROM hekatekey_users WHERE user_id = $2 FOR KEY SHARE), \
                  m AS (SELECT 1 FROM hekatekey_memberships \
                        WHERE org_id = $1 AND user_id = $2 FOR KEY SHARE) \
             SELECT (SELECT count(*) FROM o), (SELECT count(*) FROM u), (SELECT count(*) FROM m)",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        if orgs == 0 || users == 0 || members == 0 {
            return Ok(false);
        }
        // Another statement: it sees what was committed while this one waited.
        let access = crate::admin_store::access_state(&mut tx, Some(user_id), org_id).await?;
        let password_set_at =
            sqlx::query_scalar("SELECT updated_at FROM hekatekey_credentials WHERE user_id = $1")
                .bind(user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if access.is_blocked() || !proof.holds(&access, password_set_at) {
            return Ok(false);
        }
        // Begun by a sign-in that has not ended since.
        let row = sqlx::query(
            "SELECT m.secret_base32 FROM hekatekey_mfa m \
             JOIN hekatekey_users u ON u.user_id = m.user_id \
                AND u.sign_ins_since IS NOT DISTINCT FROM m.sign_ins_since \
             WHERE m.user_id = $1 AND m.confirmed_at IS NULL FOR UPDATE OF m",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("Mfa", user_id.to_string()))?;

        let stored: String = row.try_get("secret_base32").map_err(db_err)?;
        let secret_base32 = self.seeds.open(user_id, &stored)?;

        let matched_counter = check_totp_code(&secret_base32, code, Utc::now())?
            .ok_or_else(|| Error::Forbidden("invalid TOTP code".to_string()))?;

        sqlx::query(
            "UPDATE hekatekey_mfa \
             SET confirmed_at = now(), last_accepted_counter = $2, updated_at = now() \
             WHERE user_id = $1 AND confirmed_at IS NULL",
        )
        .bind(user_id)
        .bind(matched_counter as i64)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    #[tracing::instrument(skip(self, code), fields(%user_id))]
    async fn verify_totp_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error> {
        let row = sqlx::query(
            "SELECT secret_base32 FROM hekatekey_mfa \
             WHERE user_id = $1 AND confirmed_at IS NOT NULL",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        let Some(row) = row else {
            // No active TOTP at all — see the trait doc comment: Ok(false),
            // not an error.
            return Ok(false);
        };
        let stored: String = row.try_get("secret_base32").map_err(db_err)?;
        let secret_base32 = self.seeds.open(user_id, &stored)?;

        let Some(matched_counter) = check_totp_code(&secret_base32, code, Utc::now())? else {
            return Ok(false);
        };

        // Single atomic UPDATE does both the replay check AND the write:
        // the counter must be strictly newer than the last accepted one,
        // so the row is NOT updated (rows_affected is 0) when this code's
        // step was already accepted OR is older than one that was. Only
        // "not the same counter" would let a used code be accepted again
        // after an older code inside the skew window moved the counter
        // back (RFC 6238 §5.2: a code is accepted once). The single
        // statement also stops two concurrent requests replaying the same
        // code from both returning `Ok(true)`. The seed is still the one the
        // code was checked against, and one stored as it came is sealed now
        // if this process has the key.
        let sealed = match TotpSeedKeeper::is_sealed(&stored) {
            true => stored.clone(),
            false => self
                .seeds
                .seal(user_id, &stored)
                .unwrap_or_else(|_| stored.clone()),
        };
        let result = sqlx::query(
            "UPDATE hekatekey_mfa \
             SET last_accepted_counter = $2, secret_base32 = $4, updated_at = now() \
             WHERE user_id = $1 \
               AND confirmed_at IS NOT NULL \
               AND secret_base32 = $3 \
               AND (last_accepted_counter IS NULL OR last_accepted_counter < $2)",
        )
        .bind(user_id)
        .bind(matched_counter as i64)
        .bind(&stored)
        .bind(&sealed)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;

        Ok(result.rows_affected() == 1)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn disable_totp(&self, user_id: Uuid) -> Result<(), Error> {
        // Backup codes cascade via the FK in schema.rs (they reference
        // hekatekey_mfa.user_id, not hekatekey_users) — one
        // statement is enough.
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Before what refers to it, as whoever deletes the account does.
        let account = crate::session_store::SignInsOf::Account(user_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        sqlx::query("DELETE FROM hekatekey_mfa WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        crate::session_store::end_sign_ins(&mut tx, user_id)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        // No-op if no row existed — see the trait doc comment.
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn is_totp_enabled(&self, user_id: Uuid) -> Result<bool, Error> {
        let row = sqlx::query("SELECT confirmed_at FROM hekatekey_mfa WHERE user_id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;

        match row {
            None => Ok(false),
            Some(row) => {
                let confirmed_at: Option<chrono::DateTime<Utc>> =
                    row.try_get("confirmed_at").map_err(db_err)?;
                Ok(confirmed_at.is_some())
            }
        }
    }

    #[tracing::instrument(skip(self), fields(%user_id, count))]
    async fn generate_backup_codes(&self, user_id: Uuid, count: u8) -> Result<Vec<String>, Error> {
        if !self.is_totp_enabled(user_id).await? {
            return Err(Error::Validation {
                field: "mfa".to_string(),
                message: "backup codes require an active TOTP enrollment".to_string(),
            });
        }

        let plaintext_codes: Vec<String> = (0..count)
            .map(|_| generate_backup_code_plaintext())
            .collect();
        // Argon2id is slow on purpose: off the async threads, and before the
        // transaction opens.
        let to_hash = plaintext_codes.clone();
        let hashes = tokio::task::spawn_blocking(move || {
            to_hash
                .iter()
                .map(|code| hash_backup_code(code))
                .collect::<Result<Vec<_>, _>>()
        })
        .await
        .map_err(|e| Error::Internal(e.to_string()))??;

        let mut tx = self.pool.begin().await.map_err(db_err)?;

        // Before what refers to it, as whoever deletes the account does.
        let account = crate::session_store::SignInsOf::Account(user_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        // Regenerating REPLACES the whole set outright — see the trait doc
        // comment.
        sqlx::query("DELETE FROM hekatekey_mfa_backup_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        for code_hash in &hashes {
            sqlx::query(
                "INSERT INTO hekatekey_mfa_backup_codes (code_id, user_id, code_hash) \
                 VALUES ($1, $2, $3)",
            )
            .bind(Uuid::now_v7())
            .bind(user_id)
            .bind(code_hash)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        crate::session_store::end_sign_ins(&mut tx, user_id)
            .await
            .map_err(db_err)?;

        tx.commit().await.map_err(db_err)?;

        Ok(plaintext_codes)
    }

    #[tracing::instrument(skip(self, code), fields(%user_id))]
    async fn consume_backup_code(&self, user_id: Uuid, code: &str) -> Result<bool, Error> {
        let rows = sqlx::query(
            "SELECT code_id, code_hash FROM hekatekey_mfa_backup_codes \
             WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        // Backup codes are salted (Argon2id), so a matching row can't be
        // looked up by hash equality — every unused code for this user must
        // be tried. The set is small (bounded by what generate_backup_codes
        // was last called with), so this stays cheap.
        for row in rows {
            let code_hash: String = row.try_get("code_hash").map_err(db_err)?;
            let candidate = code.to_string();
            let matches = tokio::task::spawn_blocking(move || {
                verify_backup_code_hash(&candidate, &code_hash)
            })
            .await
            .map_err(|e| Error::Internal(e.to_string()))?;
            if !matches {
                continue;
            }
            let code_id: Uuid = row.try_get("code_id").map_err(db_err)?;

            // Atomic mark-as-used, guarded by used_at IS NULL, so two
            // concurrent submissions of the same still-unused code can't
            // both succeed.
            let result = sqlx::query(
                "UPDATE hekatekey_mfa_backup_codes \
                 SET used_at = now() \
                 WHERE code_id = $1 AND used_at IS NULL",
            )
            .bind(code_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;

            if result.rows_affected() == 1 {
                return Ok(true);
            }
            // Someone else consumed it between our SELECT and this UPDATE —
            // keep trying other rows in case of a hash collision-adjacent
            // fluke (practically never), otherwise the loop just ends and
            // this returns Ok(false) below.
        }

        Ok(false)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn count_unused_backup_codes(&self, user_id: Uuid) -> Result<u32, Error> {
        let row = sqlx::query(
            "SELECT count(*) AS unused FROM hekatekey_mfa_backup_codes \
             WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        let unused: i64 = row.try_get("unused").map_err(db_err)?;
        Ok(unused.clamp(0, u32::MAX as i64) as u32)
    }
}
