//! OAuth / OpenID Connect client storage (see `schema.rs`):
//!
//! - [`PgOAuthClientStore`] — [`hekatekey_identity::oauth_client::OAuthClientStore`]
//!   over `hekatekey_oauth_clients`, `hekatekey_oauth_client_secrets` and
//!   `hekatekey_oauth_registration_tokens`.
//! - [`PgInitialAccessTokenStore`] — RFC 7591 initial access tokens.
//! - [`PgJwtReplayStore`] — `jti`s already accepted, until their `exp`.
//! - [`PgFederatedIdentityStore`] — accounts linked to a trusted assertion
//!   issuer's subjects.
//! - [`PgSubjectSaltStore`] — the pairwise subject salt.
//!
//! Tokens (registration, initial access) are stored only as SHA-256
//! hashes; client secrets only as Argon2id hashes (and, for
//! `client_secret_jwt` clients, sealed under the key-encryption key).

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::authorization_services::NEEDS_CONFIDENTIAL;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClient, OAuthClientStore,
    GRANT_CLIENT_CREDENTIALS,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
pub use hekatekey_identity::storage::InitialAccessToken;
use sqlx::postgres::PgArguments;
use sqlx::query::QueryScalar;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool, Postgres, Row};
use uuid::Uuid;

use crate::authorization_services_store::{allows, giving_way, wait_briefly};
use crate::memberships;

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

fn source_name(source: &ClientSource) -> &'static str {
    match source {
        ClientSource::Admin => "admin",
        ClientSource::Dynamic => "dynamic",
        ClientSource::MetadataDocument => "metadata_document",
    }
}

fn parse_source(raw: &str) -> ClientSource {
    match raw {
        "dynamic" => ClientSource::Dynamic,
        "metadata_document" => ClientSource::MetadataDocument,
        _ => ClientSource::Admin,
    }
}

/// Clients can be disabled.
pub const MIGRATIONS: &str = r#"
ALTER TABLE hekatekey_oauth_clients
    ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT true;
"#;

const CLIENT_COLUMNS: &str =
    "c.client_id, c.org_id, c.source, c.metadata, c.enabled, c.created_at, \
     c.updated_at, c.last_used_at, s.client_id IS NOT NULL AS has_secret, \
     s.expires_at AS secret_expires_at";

const CLIENT_FROM: &str = "hekatekey_oauth_clients c \
     LEFT JOIN hekatekey_oauth_client_secrets s ON s.client_id = c.client_id";

fn client_from_row(row: &sqlx::postgres::PgRow) -> Result<OAuthClient, Error> {
    let Json(metadata): Json<ClientMetadata> = row.try_get("metadata").map_err(db_err)?;
    let source: String = row.try_get("source").map_err(db_err)?;
    Ok(OAuthClient {
        client_id: row.try_get("client_id").map_err(db_err)?,
        org_id: Some(row.try_get("org_id").map_err(db_err)?),
        metadata,
        source: parse_source(&source),
        enabled: row.try_get("enabled").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
        has_secret: row.try_get("has_secret").map_err(db_err)?,
        secret_expires_at: row.try_get("secret_expires_at").map_err(db_err)?,
        last_used_at: row.try_get("last_used_at").map_err(db_err)?,
    })
}

/// See the module doc comment.
#[derive(Clone)]
pub struct PgOAuthClientStore {
    pool: PgPool,
}

impl PgOAuthClientStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

/// The sealed-secret columns: kek id, wrapped DEK, DEK nonce, ciphertext,
/// nonce — all `NULL` without a sealed secret.
type SealedColumns = (
    Option<String>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

fn sealed_columns(sealed: Option<&SealedPrivateKey>) -> SealedColumns {
    match sealed {
        Some(s) => (
            Some(s.kek_id.clone()),
            Some(s.wrapped_dek.clone()),
            Some(s.dek_nonce.clone()),
            Some(s.ciphertext.clone()),
            Some(s.nonce.clone()),
        ),
        None => (None, None, None, None, None),
    }
}

/// Insert `client` (and its secret and registration token, when it has
/// them) inside a caller's transaction — initialization composes it with
/// its other writes.
pub(crate) async fn insert_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    client: &NewOAuthClient,
) -> Result<(), Error> {
    sqlx::query(
        "INSERT INTO hekatekey_oauth_clients (client_id, org_id, source, metadata, created_by) \
             VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&client.client_id)
    .bind(client.org_id)
    .bind(source_name(&client.source))
    .bind(Json(&client.metadata))
    .bind(client.created_by)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    if let Some(hash) = &client.secret_hash {
        let (kek, dek, dek_nonce, ciphertext, nonce) =
            sealed_columns(client.sealed_secret.as_ref());
        sqlx::query(
                "INSERT INTO hekatekey_oauth_client_secrets (client_id, secret_hash, sealed_kek_id, \
                 sealed_wrapped_dek, sealed_dek_nonce, sealed_ciphertext, sealed_nonce, expires_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
            )
            .bind(&client.client_id)
            .bind(hash)
            .bind(kek)
            .bind(dek)
            .bind(dek_nonce)
            .bind(ciphertext)
            .bind(nonce)
            .bind(client.secret_expires_at)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    if let Some(token_hash) = &client.registration_token_hash {
        sqlx::query(
                "INSERT INTO hekatekey_oauth_registration_tokens (token_hash, client_id) VALUES ($1, $2)",
            )
            .bind(token_hash)
            .bind(&client.client_id)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

/// Insert or replace the secret of `client_id`, including its seal, inside
/// the caller's transaction. A client-secret-jwt re-import uses this so a
/// rotated secret and a first seal of an existing secret are the one the
/// token endpoint opens.
pub(crate) async fn upsert_secret_in(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    client_id: &str,
    hash: &str,
    sealed: Option<&SealedPrivateKey>,
) -> Result<(), Error> {
    let (kek, dek, dek_nonce, ciphertext, nonce) = sealed_columns(sealed);
    sqlx::query(
        "INSERT INTO hekatekey_oauth_client_secrets (client_id, secret_hash, sealed_kek_id, \
         sealed_wrapped_dek, sealed_dek_nonce, sealed_ciphertext, sealed_nonce) \
         VALUES ($1, $2, $3, $4, $5, $6, $7) \
         ON CONFLICT (client_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, \
         sealed_kek_id = EXCLUDED.sealed_kek_id, sealed_wrapped_dek = EXCLUDED.sealed_wrapped_dek, \
         sealed_dek_nonce = EXCLUDED.sealed_dek_nonce, sealed_ciphertext = EXCLUDED.sealed_ciphertext, \
         sealed_nonce = EXCLUDED.sealed_nonce, rotated_at = now()",
    )
    .bind(client_id)
    .bind(hash)
    .bind(kek)
    .bind(dek)
    .bind(dek_nonce)
    .bind(ciphertext)
    .bind(nonce)
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(())
}

impl PgOAuthClientStore {
    /// [`OAuthClientStore::get`] and [`OAuthClientStore::secret_hash`] in
    /// one statement — what authenticating a client by its secret reads.
    #[tracing::instrument(skip(self))]
    pub async fn get_with_secret_hash(
        &self,
        client_id: &str,
    ) -> Result<Option<(OAuthClient, Option<String>)>, Error> {
        sqlx::query(&format!(
            "SELECT {CLIENT_COLUMNS}, s.secret_hash FROM {CLIENT_FROM} WHERE c.client_id = $1"
        ))
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .map(|row| {
            Ok((
                client_from_row(&row)?,
                row.try_get("secret_hash").map_err(db_err)?,
            ))
        })
        .transpose()
    }
}

/// Delete the clients that `delete` says, each with its resource server and
/// client policy.
async fn delete_clients<'q>(
    pool: &PgPool,
    delete: impl Fn() -> QueryScalar<'q, Postgres, String, PgArguments>,
) -> Result<u64, Error> {
    let deleted = |gives_way| {
        let delete = delete();
        async move {
            let mut tx = pool.begin().await?;
            if gives_way {
                wait_briefly(&mut tx).await?;
            }
            let client_ids = delete.fetch_all(&mut *tx).await?;
            if !client_ids.is_empty() {
                sqlx::query(
                    "DELETE FROM hekatekey_oauth_client_policies WHERE client_id = ANY($1)",
                )
                .bind(&client_ids)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
            Ok(client_ids.len() as u64)
        }
    };
    giving_way(deleted).await.map_err(db_err)
}

/// Write a client's metadata in a transaction, which holds the client's row
/// from here on. The outer error is the database's, the inner one says why
/// the metadata cannot be written.
pub(crate) async fn write_metadata(
    conn: &mut PgConnection,
    client_id: &str,
    metadata: &ClientMetadata,
) -> Result<Result<(), Error>, sqlx::Error> {
    let updated = sqlx::query(
        "UPDATE hekatekey_oauth_clients SET metadata = $2, updated_at = now() WHERE client_id = $1",
    )
    .bind(client_id)
    .bind(Json(metadata))
    .execute(&mut *conn)
    .await?;
    if updated.rows_affected() == 0 {
        return Ok(Err(Error::not_found("OAuth client", client_id)));
    }
    // The update holds the client's row: it is no resource server, or
    // becomes one after this and by this metadata.
    if !allows(conn, client_id, metadata).await? {
        return Ok(Err(Error::bad_request(NEEDS_CONFIDENTIAL)));
    }
    // Without the grant there is no service account: its roles must not
    // come back with the grant (`ClientManager.disableServiceAccount`).
    if !metadata
        .grant_types()
        .iter()
        .any(|g| g == GRANT_CLIENT_CREDENTIALS)
    {
        sqlx::query("DELETE FROM hekatekey_keycloak_service_accounts WHERE client_id = $1")
            .bind(client_id)
            .execute(&mut *conn)
            .await?;
    }
    Ok(Ok(()))
}

#[async_trait]
impl OAuthClientStore for PgOAuthClientStore {
    #[tracing::instrument(skip_all, fields(org_id = %client.org_id))]
    async fn create(&self, client: NewOAuthClient) -> Result<OAuthClient, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        insert_in(&mut tx, &client).await?;
        tx.commit().await.map_err(db_err)?;
        self.get(&client.client_id)
            .await?
            .ok_or_else(|| Error::Internal("a client just created is missing".into()))
    }

    async fn get(&self, client_id: &str) -> Result<Option<OAuthClient>, Error> {
        sqlx::query(&format!(
            "SELECT {CLIENT_COLUMNS} FROM {CLIENT_FROM} WHERE c.client_id = $1"
        ))
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .map(|row| client_from_row(&row))
        .transpose()
    }

    async fn get_in_org(&self, org_id: Uuid, client_id: &str) -> Result<OAuthClient, Error> {
        sqlx::query(&format!(
            "SELECT {CLIENT_COLUMNS} FROM {CLIENT_FROM} WHERE c.client_id = $1 AND c.org_id = $2"
        ))
        .bind(client_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .map(|row| client_from_row(&row))
        .transpose()?
        .ok_or_else(|| Error::not_found("OAuth client", client_id))
    }

    async fn list(&self, org_id: Uuid) -> Result<Vec<OAuthClient>, Error> {
        sqlx::query(&format!(
            "SELECT {CLIENT_COLUMNS} FROM {CLIENT_FROM} WHERE c.org_id = $1 ORDER BY c.created_at, c.client_id"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .iter()
        .map(client_from_row)
        .collect()
    }

    async fn update_metadata(
        &self,
        client_id: &str,
        metadata: &ClientMetadata,
    ) -> Result<OAuthClient, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let written = write_metadata(&mut tx, client_id, metadata).await;
        written.map_err(db_err)??;
        tx.commit().await.map_err(db_err)?;
        self.get(client_id)
            .await?
            .ok_or_else(|| Error::not_found("OAuth client", client_id))
    }

    async fn set_enabled(&self, client_id: &str, enabled: bool) -> Result<(), Error> {
        let updated = sqlx::query(
            "UPDATE hekatekey_oauth_clients SET enabled = $2, updated_at = now() WHERE client_id = $1",
        )
        .bind(client_id)
        .bind(enabled)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if updated.rows_affected() == 0 {
            return Err(Error::not_found("OAuth client", client_id));
        }
        Ok(())
    }

    async fn set_secret(
        &self,
        client_id: &str,
        secret: Option<(&str, Option<&SealedPrivateKey>)>,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<(), Error> {
        match secret {
            None => {
                sqlx::query("DELETE FROM hekatekey_oauth_client_secrets WHERE client_id = $1")
                    .bind(client_id)
                    .execute(&self.pool)
                    .await
                    .map_err(db_err)?;
            }
            Some((hash, sealed)) => {
                let (kek, dek, dek_nonce, ciphertext, nonce) = sealed_columns(sealed);
                sqlx::query(
                    "INSERT INTO hekatekey_oauth_client_secrets (client_id, secret_hash, sealed_kek_id, \
                     sealed_wrapped_dek, sealed_dek_nonce, sealed_ciphertext, sealed_nonce, expires_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
                     ON CONFLICT (client_id) DO UPDATE SET secret_hash = EXCLUDED.secret_hash, \
                     sealed_kek_id = EXCLUDED.sealed_kek_id, sealed_wrapped_dek = EXCLUDED.sealed_wrapped_dek, \
                     sealed_dek_nonce = EXCLUDED.sealed_dek_nonce, sealed_ciphertext = EXCLUDED.sealed_ciphertext, \
                     sealed_nonce = EXCLUDED.sealed_nonce, expires_at = EXCLUDED.expires_at, rotated_at = now()",
                )
                .bind(client_id)
                .bind(hash)
                .bind(kek)
                .bind(dek)
                .bind(dek_nonce)
                .bind(ciphertext)
                .bind(nonce)
                .bind(expires_at)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
            }
        }
        Ok(())
    }

    async fn secret_hash(&self, client_id: &str) -> Result<Option<String>, Error> {
        sqlx::query_scalar(
            "SELECT secret_hash FROM hekatekey_oauth_client_secrets WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn sealed_secret(&self, client_id: &str) -> Result<Option<SealedPrivateKey>, Error> {
        let row = sqlx::query(
            "SELECT sealed_kek_id, sealed_wrapped_dek, sealed_dek_nonce, sealed_ciphertext, sealed_nonce \
             FROM hekatekey_oauth_client_secrets WHERE client_id = $1 AND sealed_kek_id IS NOT NULL",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(|row| {
            Ok(SealedPrivateKey {
                kek_id: row.try_get("sealed_kek_id").map_err(db_err)?,
                wrapped_dek: row.try_get("sealed_wrapped_dek").map_err(db_err)?,
                dek_nonce: row.try_get("sealed_dek_nonce").map_err(db_err)?,
                ciphertext: row.try_get("sealed_ciphertext").map_err(db_err)?,
                nonce: row.try_get("sealed_nonce").map_err(db_err)?,
            })
        })
        .transpose()
    }

    async fn set_registration_token(&self, client_id: &str, token_hash: &str) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_oauth_registration_tokens (token_hash, client_id) VALUES ($1, $2) \
             ON CONFLICT (client_id) DO UPDATE SET token_hash = EXCLUDED.token_hash, created_at = now()",
        )
        .bind(token_hash)
        .bind(client_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn find_by_registration_token(
        &self,
        token_hash: &str,
    ) -> Result<Option<OAuthClient>, Error> {
        sqlx::query(&format!(
            "SELECT {CLIENT_COLUMNS} FROM {CLIENT_FROM} JOIN hekatekey_oauth_registration_tokens t ON t.client_id = c.client_id \
             WHERE t.token_hash = $1"
        ))
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        .map(|row| client_from_row(&row))
        .transpose()
    }

    async fn delete(&self, client_id: &str) -> Result<bool, Error> {
        let delete = "DELETE FROM hekatekey_oauth_clients WHERE client_id = $1 RETURNING client_id";
        let deleted =
            delete_clients(&self.pool, || sqlx::query_scalar(delete).bind(client_id)).await?;
        Ok(deleted > 0)
    }

    async fn touch(&self, client_id: &str) -> Result<(), Error> {
        // At most once a minute per client: this runs on every token
        // request.
        sqlx::query(
            "UPDATE hekatekey_oauth_clients SET last_used_at = now() WHERE client_id = $1 \
             AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
        )
        .bind(client_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn purge_abandoned(&self, unused_since: DateTime<Utc>) -> Result<u64, Error> {
        let delete = "DELETE FROM hekatekey_oauth_clients WHERE source = 'dynamic' \
                      AND coalesce(last_used_at, created_at) < $1 RETURNING client_id";
        delete_clients(&self.pool, || sqlx::query_scalar(delete).bind(unused_since)).await
    }
}

// ── initial access tokens ────────────────────────────────────────────────

/// RFC 7591 §3 initial access tokens, by SHA-256.
#[derive(Clone)]
pub struct PgInitialAccessTokenStore {
    pool: PgPool,
}

fn iat_from_row(row: &sqlx::postgres::PgRow) -> Result<InitialAccessToken, Error> {
    Ok(InitialAccessToken {
        token_id: row.try_get("token_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        created_by: row.try_get("created_by").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        max_uses: row.try_get("max_uses").map_err(db_err)?,
        uses: row.try_get("uses").map_err(db_err)?,
        revoked_at: row.try_get("revoked_at").map_err(db_err)?,
    })
}

const IAT_COLUMNS: &str =
    "token_id, org_id, created_by, created_at, expires_at, max_uses, uses, revoked_at";

impl PgInitialAccessTokenStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn create(
        &self,
        org_id: Uuid,
        token_hash: &str,
        expires_at: DateTime<Utc>,
        max_uses: Option<i32>,
        created_by: Option<Uuid>,
    ) -> Result<InitialAccessToken, Error> {
        let row = sqlx::query(&format!(
            "INSERT INTO hekatekey_initial_access_tokens (token_id, token_hash, org_id, created_by, \
             expires_at, max_uses) VALUES ($1, $2, $3, $4, $5, $6) RETURNING {IAT_COLUMNS}"
        ))
        .bind(Uuid::now_v7())
        .bind(token_hash)
        .bind(org_id)
        .bind(created_by)
        .bind(expires_at)
        .bind(max_uses)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        iat_from_row(&row)
    }

    /// Count one use of the token with `token_hash` and return its
    /// organization — `None` when it is unknown, expired, revoked or used
    /// up. Atomic: two concurrent uses of a single-use token cannot both
    /// succeed.
    pub async fn consume(&self, token_hash: &str) -> Result<Option<Uuid>, Error> {
        sqlx::query_scalar(
            "UPDATE hekatekey_initial_access_tokens SET uses = uses + 1 \
             WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > now() \
             AND (max_uses IS NULL OR uses < max_uses) RETURNING org_id",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    pub async fn list(&self, org_id: Uuid) -> Result<Vec<InitialAccessToken>, Error> {
        sqlx::query(&format!(
            "SELECT {IAT_COLUMNS} FROM hekatekey_initial_access_tokens WHERE org_id = $1 \
             ORDER BY created_at DESC"
        ))
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?
        .iter()
        .map(iat_from_row)
        .collect()
    }

    /// Revoke one of `org_id`'s tokens; `false` when there is no such
    /// token in that organization.
    pub async fn revoke(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        let updated = sqlx::query(
            "UPDATE hekatekey_initial_access_tokens SET revoked_at = coalesce(revoked_at, now()) \
             WHERE token_id = $1 AND org_id = $2",
        )
        .bind(token_id)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(updated.rows_affected() > 0)
    }
}

// ── JWT replay ───────────────────────────────────────────────────────────

/// `jti`s already accepted.
#[derive(Clone)]
pub struct PgJwtReplayStore {
    pool: PgPool,
}

impl PgJwtReplayStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Record `jti` in `namespace` until `expires_at`. `true` when this is
    /// its first use, `false` for a replay. A row whose `expires_at` has
    /// passed does not count (it is replaced).
    pub async fn record(
        &self,
        namespace: &str,
        jti: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let inserted = sqlx::query(
            "INSERT INTO hekatekey_jwt_replay (namespace, jti, expires_at) VALUES ($1, $2, $3) \
             ON CONFLICT (namespace, jti) DO UPDATE SET expires_at = EXCLUDED.expires_at \
             WHERE hekatekey_jwt_replay.expires_at < now()",
        )
        .bind(namespace)
        .bind(jti)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(inserted.rows_affected() == 1)
    }

    pub async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let deleted = sqlx::query("DELETE FROM hekatekey_jwt_replay WHERE expires_at < $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(deleted.rows_affected())
    }

    /// Whether `jti` is recorded in `namespace` and has not expired.
    pub async fn contains(&self, namespace: &str, jti: &str) -> Result<bool, Error> {
        let found: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM hekatekey_jwt_replay \
             WHERE namespace = $1 AND jti = $2 AND expires_at >= now())",
        )
        .bind(namespace)
        .bind(jti)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(found)
    }
}

// ── federated identities ─────────────────────────────────────────────────

/// Accounts linked to a trusted issuer's subject, per organization.
#[derive(Clone)]
pub struct PgFederatedIdentityStore {
    pool: PgPool,
}

impl PgFederatedIdentityStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    pub async fn find(
        &self,
        org_id: Uuid,
        issuer: &str,
        subject: &str,
    ) -> Result<Option<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT user_id FROM hekatekey_federated_identities \
             WHERE org_id = $1 AND issuer = $2 AND subject = $3",
        )
        .bind(org_id)
        .bind(issuer)
        .bind(subject)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    /// Link, or return the user an earlier (concurrent) link chose.
    pub async fn link(
        &self,
        org_id: Uuid,
        issuer: &str,
        subject: &str,
        user_id: Uuid,
    ) -> Result<Uuid, Error> {
        sqlx::query_scalar(
            "INSERT INTO hekatekey_federated_identities (org_id, issuer, subject, user_id) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (org_id, issuer, subject) \
             DO UPDATE SET issuer = EXCLUDED.issuer RETURNING user_id",
        )
        .bind(org_id)
        .bind(issuer)
        .bind(subject)
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| memberships::required(e, user_id))
    }

    /// The active member of `org_id` with `email` (case-insensitive), if
    /// any.
    pub async fn member_by_email(&self, org_id: Uuid, email: &str) -> Result<Option<Uuid>, Error> {
        sqlx::query_scalar(
            "SELECT u.user_id FROM hekatekey_users u \
             JOIN hekatekey_memberships m ON m.user_id = u.user_id AND m.org_id = $1 \
             WHERE lower(u.email) = lower($2) AND m.status = 'active' \
             AND m.suspended_at IS NULL AND u.disabled_at IS NULL",
        )
        .bind(org_id)
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }
}

// ── pairwise salt ────────────────────────────────────────────────────────

/// The deployment's pairwise subject salt.
#[derive(Clone)]
pub struct PgSubjectSaltStore {
    pool: PgPool,
}

impl PgSubjectSaltStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The salt, creating it from `fresh` the first time.
    pub async fn get_or_create(&self, fresh: &[u8]) -> Result<Vec<u8>, Error> {
        sqlx::query(
            "INSERT INTO hekatekey_subject_salt (id, salt) VALUES (1, $1) ON CONFLICT DO NOTHING",
        )
        .bind(fresh)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        let row = sqlx::query("SELECT salt FROM hekatekey_subject_salt WHERE id = 1")
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;
        row.try_get("salt").map_err(db_err)
    }
}
