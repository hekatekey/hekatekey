//! [`PgMfaStore`]: [`MfaStore`] over `hekatekey_mfa`, one row per user with
//! their [`OtpAccount`], and `hekatekey_mfa_backup_codes`. What a code or a
//! label may be is decided there; here the row is locked, read, changed and
//! written in one transaction, so that two requests with one code do not both
//! count.

use std::collections::HashSet;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::mfa::{
    generate_backup_code_plaintext, hash_backup_code, verify_backup_code_hash, MfaStore,
};
use hekatekey_identity::otp::{
    ImportedOtp, NewOtp, OtpAccount, OtpCheck, OtpDevice, OtpEnrollment,
};
use hekatekey_identity::session::Proof;
use hekatekey_identity::totp_seed::{TotpSeedKeeper, SEALED_PREFIX};
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

/// Each user's devices in one document, where there was one secret a row. An
/// enrollment that waited for its first code starts again.
pub(crate) const OTP_DEVICES_MIGRATION: &str = "\
ALTER TABLE hekatekey_mfa
    ADD COLUMN IF NOT EXISTS otp JSONB,
    ADD COLUMN IF NOT EXISTS secret_base32 TEXT,
    ADD COLUMN IF NOT EXISTS confirmed_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_accepted_counter BIGINT;
UPDATE hekatekey_mfa SET otp = jsonb_build_object('pending', NULL, 'devices',
    CASE WHEN confirmed_at IS NULL THEN '[]'::jsonb ELSE jsonb_build_array(jsonb_build_object(
        'id', gen_random_uuid(),
        'label', '',
        'parameters', jsonb_build_object('type', 'totp', 'algorithm', 'HmacSHA1',
            'digits', 6, 'period', 30, 'initialCounter', 0),
        'secret', secret_base32,
        'nextCounter', GREATEST(COALESCE(last_accepted_counter + 1, 0), 0),
        'createdAt', to_char(confirmed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
    )) END)
WHERE otp IS NULL;
ALTER TABLE hekatekey_mfa
    ALTER COLUMN otp SET NOT NULL,
    DROP COLUMN secret_base32,
    DROP COLUMN confirmed_at,
    DROP COLUMN last_accepted_counter,
    DROP COLUMN IF EXISTS sign_ins_since;
";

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

    /// Finish the enrollment of `user_id`, whose account `tx` has locked.
    async fn confirm(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        user_id: Uuid,
        (code, label): (&str, &str),
    ) -> Result<Uuid, Error> {
        let since = sign_ins_since(tx, user_id).await?;
        let mut own = load(tx, user_id)
            .await?
            .ok_or_else(|| Error::not_found("Mfa", user_id.to_string()))?;
        let open = |stored: &str| self.seeds.open(user_id, stored);
        let device = own.confirm(code, label, since, Utc::now(), &open)?;
        save(tx, user_id, &own).await?;
        Ok(device)
    }

    /// Change what `user_id` has and save it if `change` says so.
    async fn change<T>(
        &self,
        user_id: Uuid,
        change: impl FnOnce(&mut OtpAccount) -> Result<Option<T>, Error>,
    ) -> Result<Option<T>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let Some(mut own) = load(&mut tx, user_id).await? else {
            return Ok(None);
        };
        let Some(done) = change(&mut own)? else {
            return Ok(None);
        };
        save(&mut tx, user_id, &own).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(done))
    }

    /// What `user_id` has, to look at.
    async fn current(&self, user_id: Uuid) -> Result<OtpAccount, Error> {
        let stored: Option<String> =
            sqlx::query_scalar("SELECT otp::text FROM hekatekey_mfa WHERE user_id = $1")
                .bind(user_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        stored.map_or_else(
            || Ok(OtpAccount::default()),
            |own| OtpAccount::from_json(&own),
        )
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// What `user_id` has, its row locked until `conn`'s transaction ends.
async fn load(conn: &mut PgConnection, user_id: Uuid) -> Result<Option<OtpAccount>, Error> {
    let stored: Option<String> =
        sqlx::query_scalar("SELECT otp::text FROM hekatekey_mfa WHERE user_id = $1 FOR UPDATE")
            .bind(user_id)
            .fetch_optional(conn)
            .await
            .map_err(db_err)?;
    stored.map(|own| OtpAccount::from_json(&own)).transpose()
}

/// Write what [`load`] read.
async fn save(conn: &mut PgConnection, user_id: Uuid, own: &OtpAccount) -> Result<(), Error> {
    sqlx::query("UPDATE hekatekey_mfa SET otp = $2::jsonb, updated_at = now() WHERE user_id = $1")
        .bind(user_id)
        .bind(own.to_json()?)
        .execute(conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// Delete the devices of `user_id` and, by their foreign key, the backup
/// codes.
async fn delete(conn: &mut PgConnection, user_id: Uuid) -> Result<(), Error> {
    sqlx::query("DELETE FROM hekatekey_mfa WHERE user_id = $1")
        .bind(user_id)
        .execute(conn)
        .await
        .map_err(db_err)?;
    Ok(())
}

/// When the account's sign-ins in progress were ended last. Locks the account
/// so that an event that ends them is before `conn`'s transaction or after it.
async fn sign_ins_since(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<Option<DateTime<Utc>>, Error> {
    sqlx::query_scalar(
        "SELECT sign_ins_since FROM hekatekey_users WHERE user_id = $1 FOR KEY SHARE",
    )
    .bind(user_id)
    .fetch_optional(conn)
    .await
    .map(Option::flatten)
    .map_err(db_err)
}

/// Seal the secrets in rows `org_id` has, or anyone, that are stored as they
/// came. Returns how many rows had any.
pub(crate) async fn seal_stored(
    conn: &mut PgConnection,
    org_id: Option<Uuid>,
    seeds: &TotpSeedKeeper,
) -> Result<u64, Error> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT user_id, otp::text FROM hekatekey_mfa \
         WHERE ($1::uuid IS NULL OR org_id = $1) AND ( \
             NOT starts_with(otp #>> '{pending,secret}', $2) \
             OR EXISTS (SELECT 1 FROM jsonb_array_elements(otp -> 'devices') AS d \
                        WHERE NOT starts_with(d ->> 'secret', $2))) \
         ORDER BY user_id FOR NO KEY UPDATE",
    )
    .bind(org_id)
    .bind(SEALED_PREFIX)
    .fetch_all(&mut *conn)
    .await
    .map_err(db_err)?;
    let mut sealed = 0;
    for (user_id, stored) in rows {
        let mut own = OtpAccount::from_json(&stored)?;
        let seal = |secret: &str| seeds.seal(user_id, secret);
        if own.seal(TotpSeedKeeper::is_sealed, &seal)? {
            save(conn, user_id, &own).await?;
            sealed += 1;
        }
    }
    Ok(sealed)
}

/// Add backup codes, given as hashes, to those of `user_id`.
async fn insert_backup_codes(
    conn: &mut PgConnection,
    user_id: Uuid,
    hashes: &[String],
) -> Result<(), sqlx::Error> {
    let ids: Vec<Uuid> = hashes.iter().map(|_| Uuid::now_v7()).collect();
    sqlx::query(
        "INSERT INTO hekatekey_mfa_backup_codes (code_id, user_id, code_hash) \
         SELECT code_id, $2, code_hash FROM unnest($1::uuid[], $3::text[]) AS c (code_id, code_hash)",
    )
    .bind(ids)
    .bind(user_id)
    .bind(hashes)
    .execute(conn)
    .await?;
    Ok(())
}

/// Whether `user_id` has an enrollment, confirmed or not.
pub(crate) async fn is_enrolled(
    conn: &mut PgConnection,
    user_id: Uuid,
) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM hekatekey_mfa WHERE user_id = $1)")
        .bind(user_id)
        .fetch_one(conn)
        .await
}

/// Store the second factors `user_id` had on another server: `own`, as this
/// one keeps it, and the hashes of backup codes. Returns whether they had none
/// here.
pub(crate) async fn insert_imported(
    conn: &mut PgConnection,
    (org_id, user_id): (Uuid, Uuid),
    own: &OtpAccount,
    backup_code_hashes: &[String],
) -> Result<bool, Error> {
    let inserted = sqlx::query(
        "INSERT INTO hekatekey_mfa (user_id, org_id, otp) VALUES ($1, $2, $3::jsonb) \
         ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(user_id)
    .bind(org_id)
    .bind(own.to_json()?)
    .execute(&mut *conn)
    .await
    .map_err(db_err)?;
    if inserted.rows_affected() == 0 {
        return Ok(false);
    }
    insert_backup_codes(conn, user_id, backup_code_hashes)
        .await
        .map_err(db_err)?;
    Ok(true)
}

#[async_trait]
impl MfaStore for PgMfaStore {
    fn install_seed_key(&self, key: &[u8; 32]) {
        self.seeds.install_key(key);
    }

    async fn seal_stored_seeds(&self) -> Result<u64, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let sealed = seal_stored(&mut tx, None, &self.seeds).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(sealed)
    }

    #[tracing::instrument(skip(self, new), fields(%org_id, %user_id))]
    async fn enroll_totp(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        new: NewOtp,
    ) -> Result<OtpEnrollment, Error> {
        let enrollment = OtpEnrollment::generate(new.parameters);
        let sealed = self.seeds.seal(user_id, &enrollment.secret_base32)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let since = sign_ins_since(&mut tx, user_id).await?;
        sqlx::query(
            "INSERT INTO hekatekey_mfa (user_id, org_id, otp) VALUES ($1, $2, $3::jsonb) \
             ON CONFLICT (user_id) DO NOTHING",
        )
        .bind(user_id)
        .bind(org_id)
        .bind(OtpAccount::default().to_json()?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let mut own = load(&mut tx, user_id)
            .await?
            .ok_or_else(|| Error::Conflict("the second factor is being removed".to_string()))?;
        own.enroll(new, sealed, since, Utc::now())?;
        save(&mut tx, user_id, &own).await?;
        sqlx::query("UPDATE hekatekey_mfa SET org_id = $2 WHERE user_id = $1")
            .bind(user_id)
            .bind(org_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(enrollment)
    }

    #[tracing::instrument(skip_all, fields(%user_id))]
    async fn confirm_totp_enrollment(
        &self,
        user_id: Uuid,
        code: &str,
        label: &str,
    ) -> Result<Uuid, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let device = self.confirm(&mut tx, user_id, (code, label)).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(device)
    }

    #[tracing::instrument(skip_all, fields(%org_id, %user_id))]
    async fn confirm_totp_enrollment_with_proof(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        first: (&str, &str),
        proof: Proof,
    ) -> Result<Option<Uuid>, Error> {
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
            return Ok(None);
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
            return Ok(None);
        }
        let device = self.confirm(&mut tx, user_id, first).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(Some(device))
    }

    #[tracing::instrument(skip_all, fields(%user_id))]
    async fn verify_totp_code(
        &self,
        user_id: Uuid,
        code: &str,
        check: &OtpCheck,
    ) -> Result<bool, Error> {
        let open = |stored: &str| self.seeds.open(user_id, stored);
        let verified = self.change(user_id, |own| own.verify(code, check, Utc::now(), &open));
        Ok(verified.await?.is_some())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn disable_totp(&self, user_id: Uuid) -> Result<(), Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Before what refers to it, as whoever deletes the account does.
        let account = crate::session_store::SignInsOf::Account(user_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        delete(&mut tx, user_id).await?;
        crate::session_store::end_sign_ins(&mut tx, user_id)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn is_totp_enabled(&self, user_id: Uuid) -> Result<bool, Error> {
        Ok(self.current(user_id).await?.is_enabled())
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn otp_devices(&self, user_id: Uuid) -> Result<Vec<OtpDevice>, Error> {
        Ok(self.current(user_id).await?.devices())
    }

    #[tracing::instrument(skip_all)]
    async fn with_otp_device(&self, user_ids: &[Uuid]) -> Result<HashSet<Uuid>, Error> {
        let found: Vec<Uuid> = sqlx::query_scalar(
            "SELECT user_id FROM hekatekey_mfa \
             WHERE user_id = ANY($1) AND otp @? '$.devices[0]'",
        )
        .bind(user_ids)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(found.into_iter().collect())
    }

    #[tracing::instrument(skip(self), fields(%user_id, %device))]
    async fn remove_otp_device(&self, user_id: Uuid, device: Uuid) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Before what refers to it, as whoever deletes the account does.
        let account = crate::session_store::SignInsOf::Account(user_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        let Some(mut own) = load(&mut tx, user_id).await? else {
            return Ok(false);
        };
        if !own.remove(device) {
            return Ok(false);
        }
        if own.is_enabled() {
            save(&mut tx, user_id, &own).await?;
        } else {
            delete(&mut tx, user_id).await?;
        }
        crate::session_store::end_sign_ins(&mut tx, user_id)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }

    #[tracing::instrument(skip(self, label), fields(%user_id, %device))]
    async fn rename_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        label: &str,
    ) -> Result<bool, Error> {
        let rename = |own: &mut OtpAccount| Ok(own.rename(device, label)?.then_some(()));
        Ok(self.change(user_id, rename).await?.is_some())
    }

    #[tracing::instrument(skip(self), fields(%user_id, %device))]
    async fn move_otp_device(
        &self,
        user_id: Uuid,
        device: Uuid,
        after: Option<Uuid>,
    ) -> Result<bool, Error> {
        let reorder = |own: &mut OtpAccount| Ok(own.reorder(device, after).then_some(()));
        Ok(self.change(user_id, reorder).await?.is_some())
    }

    #[tracing::instrument(skip(self), fields(%user_id, count))]
    async fn generate_backup_codes(&self, user_id: Uuid, count: u8) -> Result<Vec<String>, Error> {
        let inactive = || Error::Validation {
            field: "mfa".to_string(),
            message: "backup codes require an authenticator app".to_string(),
        };
        let asked_for = self.current(user_id).await?;
        if !asked_for.is_enabled() {
            return Err(inactive());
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
        // Of the devices they were asked for with, not of later ones.
        let current = load(&mut tx, user_id).await?;
        if !current.is_some_and(|current| current.has_all_of(&asked_for)) {
            return Err(inactive());
        }
        // Regenerating REPLACES the whole set outright — see the trait doc
        // comment.
        sqlx::query("DELETE FROM hekatekey_mfa_backup_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;

        insert_backup_codes(&mut tx, user_id, &hashes)
            .await
            .map_err(db_err)?;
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

    #[tracing::instrument(skip_all, fields(%org_id, %user_id))]
    async fn import_second_factor(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        devices: &[ImportedOtp],
        backup_code_hashes: &[String],
    ) -> Result<bool, Error> {
        if devices.is_empty() && backup_code_hashes.is_empty() {
            return Ok(false);
        }
        let seal = |secret: &str| self.seeds.seal(user_id, secret);
        let own = OtpAccount::of_import(devices, Utc::now(), &seal)?;
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Before what refers to it, as whoever deletes the account does.
        let account = crate::session_store::SignInsOf::Account(user_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        let imported =
            insert_imported(&mut tx, (org_id, user_id), &own, backup_code_hashes).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(imported)
    }

    #[tracing::instrument(skip(self), fields(%user_id))]
    async fn delete_backup_codes(&self, user_id: Uuid) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Before what refers to it, as whoever deletes the account does.
        let account = crate::session_store::SignInsOf::Account(user_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        let deleted = sqlx::query(
            "DELETE FROM hekatekey_mfa_backup_codes WHERE user_id = $1 AND used_at IS NULL",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if deleted.rows_affected() == 0 {
            return Ok(false);
        }
        crate::session_store::end_sign_ins(&mut tx, user_id)
            .await
            .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(true)
    }
}
