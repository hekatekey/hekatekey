//! [`PgWebAuthnStore`] — implements [`hekatekey_identity::webauthn::WebAuthnStore`]
//! against `hekatekey_webauthn_credentials` and `hekatekey_webauthn_challenges`.
//!
//! Every security-critical transition (single-use challenge consumption and
//! monotonic `sign_count` advancement) executes as a single conditional
//! `UPDATE ... RETURNING` statement so concurrent requests cannot replay a
//! challenge or bypass clone detection.

#![forbid(unsafe_code)]

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::keycloak_second_factors::{ImportedPasskey, PasskeysImported};
use hekatekey_identity::webauthn::{
    hash_challenge, CoseAlgorithm, NewWebAuthnCredential, WebAuthnChallenge, WebAuthnChallengeKind,
    WebAuthnCredential, WebAuthnStore,
};
use sqlx::{PgConnection, PgPool, Row};
use uuid::Uuid;

/// Schema for WebAuthn / Passkeys credentials and single-use challenges.
pub const MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS hekatekey_webauthn_credentials (
    id              UUID        PRIMARY KEY,
    account_id      UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    credential_id   BYTEA       NOT NULL UNIQUE,
    public_key_cose BYTEA       NOT NULL,
    algorithm       INTEGER     NOT NULL,
    sign_count      BIGINT      NOT NULL DEFAULT 0,
    transports      TEXT[]      NOT NULL DEFAULT '{}',
    label           TEXT        NOT NULL DEFAULT '',
    backup_eligible BOOLEAN     NOT NULL DEFAULT FALSE,
    backup_state    BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at    TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_webauthn_credentials_account_id_idx
    ON hekatekey_webauthn_credentials (account_id);

CREATE TABLE IF NOT EXISTS hekatekey_webauthn_challenges (
    id                        UUID        PRIMARY KEY,
    challenge_hash            TEXT        NOT NULL UNIQUE,
    challenge                 TEXT        NOT NULL,
    kind                      TEXT        NOT NULL,
    account_id                UUID        REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    org_id                    UUID        REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    require_user_verification BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at                TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at                TIMESTAMPTZ NOT NULL,
    consumed_at               TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_webauthn_challenges_expires_at_idx
    ON hekatekey_webauthn_challenges (expires_at);
"#;

/// Whether a passkey signs in without a password; those there already do.
pub const PASSWORDLESS_MIGRATION: &str = "ALTER TABLE hekatekey_webauthn_credentials \
    ADD COLUMN IF NOT EXISTS passwordless BOOLEAN NOT NULL DEFAULT TRUE";

pub struct PgWebAuthnStore {
    pool: PgPool,
}

impl PgWebAuthnStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const CREDENTIAL_COLUMNS: &str = "id, account_id, credential_id, public_key_cose, algorithm, \
    sign_count, transports, label, passwordless, backup_eligible, backup_state, created_at, \
    last_used_at";

const CHALLENGE_COLUMNS: &str = "id, challenge, kind, account_id, org_id, \
    require_user_verification, created_at, expires_at, consumed_at";

fn credential_from_row(row: &sqlx::postgres::PgRow) -> Result<WebAuthnCredential, Error> {
    let alg_id: i32 = row.try_get("algorithm").map_err(db_err)?;
    let algorithm = CoseAlgorithm::from_cose_id(i64::from(alg_id)).ok_or_else(|| {
        Error::Internal(format!(
            "unknown COSE algorithm {alg_id} in webauthn_credentials"
        ))
    })?;
    let sign_count_raw: i64 = row.try_get("sign_count").map_err(db_err)?;
    let sign_count = u32::try_from(sign_count_raw).map_err(|_| {
        Error::Internal(format!(
            "sign_count {sign_count_raw} out of u32 range in webauthn_credentials"
        ))
    })?;
    Ok(WebAuthnCredential {
        id: row.try_get("id").map_err(db_err)?,
        account_id: row.try_get("account_id").map_err(db_err)?,
        credential_id: row.try_get("credential_id").map_err(db_err)?,
        public_key_cose: row.try_get("public_key_cose").map_err(db_err)?,
        algorithm,
        sign_count,
        transports: row.try_get("transports").map_err(db_err)?,
        label: row.try_get("label").map_err(db_err)?,
        passwordless: row.try_get("passwordless").map_err(db_err)?,
        backup_eligible: row.try_get("backup_eligible").map_err(db_err)?,
        backup_state: row.try_get("backup_state").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        last_used_at: row.try_get("last_used_at").map_err(db_err)?,
    })
}

fn challenge_from_row(row: &sqlx::postgres::PgRow) -> Result<WebAuthnChallenge, Error> {
    let kind_raw: String = row.try_get("kind").map_err(db_err)?;
    let kind = WebAuthnChallengeKind::parse(&kind_raw).ok_or_else(|| {
        Error::Internal(format!(
            "unknown WebAuthn challenge kind `{kind_raw}` in webauthn_challenges"
        ))
    })?;
    Ok(WebAuthnChallenge {
        id: row.try_get("id").map_err(db_err)?,
        challenge: row.try_get("challenge").map_err(db_err)?,
        kind,
        account_id: row.try_get("account_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        require_user_verification: row.try_get("require_user_verification").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        consumed_at: row.try_get("consumed_at").map_err(db_err)?,
    })
}

/// Give `user_id` the passkeys they had on another server, if the import
/// `created` the account: one that was there may have removed them.
pub(crate) async fn insert_imported(
    conn: &mut PgConnection,
    user_id: Uuid,
    created: bool,
    passkeys: &[ImportedPasskey],
) -> Result<PasskeysImported, sqlx::Error> {
    let mut done = PasskeysImported::default();
    if passkeys.is_empty() {
        return Ok(done);
    }
    if !created {
        let own: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT credential_id FROM hekatekey_webauthn_credentials WHERE account_id = $1",
        )
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await?;
        let others = passkeys.iter().filter(|p| !own.contains(&p.credential_id));
        done.left_out = others.count();
        return Ok(done);
    }
    for passkey in passkeys {
        let inserted = sqlx::query(
            "INSERT INTO hekatekey_webauthn_credentials \
                (id, account_id, credential_id, public_key_cose, algorithm, sign_count, \
                 transports, label, passwordless) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) ON CONFLICT (credential_id) DO NOTHING",
        )
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(&passkey.credential_id)
        .bind(&passkey.public_key_cose)
        .bind(passkey.algorithm.cose_id() as i32)
        .bind(i64::from(passkey.sign_count))
        .bind(&passkey.transports)
        .bind(&passkey.label)
        .bind(passkey.passwordless)
        .execute(&mut *conn)
        .await?;
        match inserted.rows_affected() {
            0 => done.elsewhere += 1,
            _ => done.imported += 1,
        }
    }
    Ok(done)
}

#[async_trait]
impl WebAuthnStore for PgWebAuthnStore {
    #[tracing::instrument(skip(self, challenge), fields(?kind, ?account_id))]
    async fn create_challenge(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        account_id: Option<Uuid>,
        org_id: Option<Uuid>,
        require_user_verification: bool,
        ttl: Duration,
    ) -> Result<WebAuthnChallenge, Error> {
        let challenge_hash = hash_challenge(challenge);
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_webauthn_challenges \
                (id, challenge_hash, challenge, kind, account_id, org_id, \
                 require_user_verification, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, now() + make_interval(secs => $8)) \
             RETURNING {CHALLENGE_COLUMNS}"
        ))
        .bind(Uuid::now_v7())
        .bind(&challenge_hash)
        .bind(challenge)
        .bind(kind.as_str())
        .bind(account_id)
        .bind(org_id)
        .bind(require_user_verification)
        .bind(ttl.num_milliseconds() as f64 / 1000.0)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        challenge_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%challenge_id, ?kind))]
    async fn consume_challenge(
        &self,
        challenge_id: Uuid,
        kind: WebAuthnChallengeKind,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let row = sqlx::query(&format!(
            "UPDATE hekatekey_webauthn_challenges \
             SET consumed_at = $3 \
             WHERE id = $1 AND kind = $2 AND consumed_at IS NULL AND expires_at > $3 \
             RETURNING {CHALLENGE_COLUMNS}"
        ))
        .bind(challenge_id)
        .bind(kind.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(challenge_from_row).transpose()
    }

    #[tracing::instrument(skip(self, challenge), fields(?kind))]
    async fn consume_challenge_by_value(
        &self,
        challenge: &str,
        kind: WebAuthnChallengeKind,
        now: DateTime<Utc>,
    ) -> Result<Option<WebAuthnChallenge>, Error> {
        let challenge_hash = hash_challenge(challenge);
        let row = sqlx::query(&format!(
            "UPDATE hekatekey_webauthn_challenges \
             SET consumed_at = $3 \
             WHERE challenge_hash = $1 AND kind = $2 AND consumed_at IS NULL AND expires_at > $3 \
             RETURNING {CHALLENGE_COLUMNS}"
        ))
        .bind(&challenge_hash)
        .bind(kind.as_str())
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(challenge_from_row).transpose()
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired_challenges(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_webauthn_challenges WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected())
    }

    #[tracing::instrument(skip(self, credential), fields(account_id = %credential.account_id))]
    async fn create_credential(
        &self,
        credential: NewWebAuthnCredential,
    ) -> Result<WebAuthnCredential, Error> {
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_webauthn_credentials \
                (id, account_id, credential_id, public_key_cose, algorithm, \
                 sign_count, transports, label, backup_eligible, backup_state, \
                 passwordless) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             RETURNING {CREDENTIAL_COLUMNS}"
        ))
        .bind(Uuid::now_v7())
        .bind(credential.account_id)
        .bind(&credential.credential_id)
        .bind(&credential.public_key_cose)
        .bind(credential.algorithm.cose_id() as i32)
        .bind(i64::from(credential.sign_count))
        .bind(&credential.transports)
        .bind(&credential.label)
        .bind(credential.backup_eligible)
        .bind(credential.backup_state)
        .bind(credential.passwordless)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| match &e {
            sqlx::Error::Database(db) if db.code().as_deref() == Some("23505") => {
                Error::invalid("credential_id", "this passkey is already registered")
            }
            _ => db_err(e),
        })?;
        credential_from_row(&row)
    }

    #[tracing::instrument(skip(self), fields(%id))]
    async fn get_credential_by_id(&self, id: Uuid) -> Result<Option<WebAuthnCredential>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM hekatekey_webauthn_credentials WHERE id = $1"
        ))
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(credential_from_row).transpose()
    }

    #[tracing::instrument(skip(self, credential_id))]
    async fn get_credential_by_credential_id(
        &self,
        credential_id: &[u8],
    ) -> Result<Option<WebAuthnCredential>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM hekatekey_webauthn_credentials \
             WHERE credential_id = $1"
        ))
        .bind(credential_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(credential_from_row).transpose()
    }

    #[tracing::instrument(skip(self), fields(%account_id))]
    async fn list_credentials_for_account(
        &self,
        account_id: Uuid,
    ) -> Result<Vec<WebAuthnCredential>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {CREDENTIAL_COLUMNS} FROM hekatekey_webauthn_credentials \
             WHERE account_id = $1 ORDER BY created_at ASC, id ASC"
        ))
        .bind(account_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(credential_from_row).collect()
    }

    #[tracing::instrument(skip(self), fields(%id, new_sign_count))]
    async fn update_credential_usage(
        &self,
        id: Uuid,
        new_sign_count: u32,
        backup_eligible: bool,
        backup_state: bool,
        used_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_webauthn_credentials \
             SET sign_count = $2, backup_eligible = $3, backup_state = $4, last_used_at = $5 \
             WHERE id = $1 AND ((sign_count = 0 AND $2 = 0) OR $2 > sign_count)",
        )
        .bind(id)
        .bind(i64::from(new_sign_count))
        .bind(backup_eligible)
        .bind(backup_state)
        .bind(used_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    #[tracing::instrument(skip(self), fields(%account_id, %id))]
    async fn delete_credential(&self, account_id: Uuid, id: Uuid) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // Before what refers to it, as whoever deletes the account does.
        let account = crate::session_store::SignInsOf::Account(account_id);
        account.lock(&mut tx).await.map_err(db_err)?;
        let result = sqlx::query(
            "DELETE FROM hekatekey_webauthn_credentials WHERE account_id = $1 AND id = $2",
        )
        .bind(account_id)
        .bind(id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        let removed = result.rows_affected() == 1;
        if removed {
            crate::session_store::end_sign_ins(&mut tx, account_id)
                .await
                .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(removed)
    }
}
