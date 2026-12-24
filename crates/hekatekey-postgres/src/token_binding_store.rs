//! [`PgTokenBindingStore`] — the storage behind sender-constrained tokens
//! and token exchange (see `schema_delegation.rs`):
//!
//! - the seen-`jti` table that makes DPoP proofs and client assertions
//!   single-use ([`insert_seen`](PgTokenBindingStore::insert_seen));
//! - per-client token settings: whether an API key's client must use DPoP,
//!   and which protected resource it is;
//! - the DPoP key, or the TLS client certificate, a refresh family is
//!   bound to;
//! - token lineage, and revoking every token exchanged from a revoked one.

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgTokenBindingStore {
    pool: PgPool,
}

/// What an API key's client is configured with beyond its scopes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientTokenSettings {
    /// RFC 9449 §5.2: refuse token requests without a DPoP proof.
    pub dpop_bound_access_tokens: bool,
    /// The protected resource this client is (its identifier), if it is
    /// one: introspection reports tokens issued for that resource active to
    /// this client only.
    pub resource_uri: Option<String>,
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

impl PgTokenBindingStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Remember `key` until `expires_at`. `true` when it was not already
    /// remembered (or its earlier row had expired); `false` for a replay.
    #[tracing::instrument(skip_all)]
    pub async fn insert_seen(&self, key: &str, expires_at: DateTime<Utc>) -> Result<bool, Error> {
        let result = sqlx::query(
            "INSERT INTO hekatekey_seen_jtis (seen_key, expires_at) VALUES ($1, $2) \
             ON CONFLICT (seen_key) DO UPDATE SET expires_at = EXCLUDED.expires_at \
             WHERE hekatekey_seen_jtis.expires_at <= now()",
        )
        .bind(key)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    /// Drop seen keys and lineage rows past their expiry. Returns how many.
    #[tracing::instrument(skip(self))]
    pub async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let seen = sqlx::query("DELETE FROM hekatekey_seen_jtis WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        let lineage = sqlx::query("DELETE FROM hekatekey_token_lineage WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(seen.rows_affected() + lineage.rows_affected())
    }

    /// The token settings of client `client_id` (of whatever organization:
    /// call only after the client authenticated). `None` when unknown.
    #[tracing::instrument(skip(self), fields(%client_id))]
    pub async fn client_token_settings(
        &self,
        client_id: Uuid,
    ) -> Result<Option<ClientTokenSettings>, Error> {
        let row = sqlx::query(
            "SELECT dpop_bound_access_tokens, resource_uri FROM hekatekey_clients \
             WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(|row| {
            Ok(ClientTokenSettings {
                dpop_bound_access_tokens: row
                    .try_get("dpop_bound_access_tokens")
                    .map_err(db_err)?,
                resource_uri: row.try_get("resource_uri").map_err(db_err)?,
            })
        })
        .transpose()
    }

    /// Set the token settings of client `client_id` of `org_id`. 404 when
    /// the organization has no such client.
    #[tracing::instrument(skip(self, settings), fields(%org_id, %client_id))]
    pub async fn set_client_token_settings(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        settings: &ClientTokenSettings,
    ) -> Result<(), Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_clients SET dpop_bound_access_tokens = $3, resource_uri = $4 \
             WHERE org_id = $1 AND client_id = $2",
        )
        .bind(org_id)
        .bind(client_id)
        .bind(settings.dpop_bound_access_tokens)
        .bind(&settings.resource_uri)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        if result.rows_affected() == 0 {
            return Err(Error::NotFound {
                entity: "api key",
                id: client_id.to_string(),
            });
        }
        Ok(())
    }

    /// The DPoP key thumbprint family `family_id` is bound to, if any.
    #[tracing::instrument(skip(self), fields(%family_id))]
    pub async fn family_jkt(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        let row =
            sqlx::query("SELECT dpop_jkt FROM hekatekey_refresh_families WHERE family_id = $1")
                .bind(family_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(match row {
            Some(row) => row.try_get("dpop_jkt").map_err(db_err)?,
            None => None,
        })
    }

    /// Bind an unbound family to `jkt`. Returns the thumbprint the family
    /// is bound to afterwards: `jkt`, or the one another request bound it
    /// to first — a binding is never replaced.
    #[tracing::instrument(skip(self, jkt), fields(%family_id))]
    pub async fn bind_family(&self, family_id: Uuid, jkt: &str) -> Result<Option<String>, Error> {
        sqlx::query(
            "UPDATE hekatekey_refresh_families SET dpop_jkt = $2 \
             WHERE family_id = $1 AND dpop_jkt IS NULL",
        )
        .bind(family_id)
        .bind(jkt)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        self.family_jkt(family_id).await
    }

    /// The certificate thumbprint (`x5t#S256`) family `family_id` is bound
    /// to, if any (RFC 8705 §4).
    #[tracing::instrument(skip(self), fields(%family_id))]
    pub async fn family_x5t(&self, family_id: Uuid) -> Result<Option<String>, Error> {
        let row =
            sqlx::query("SELECT tls_x5t_s256 FROM hekatekey_refresh_families WHERE family_id = $1")
                .bind(family_id)
                .fetch_optional(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(match row {
            Some(row) => row.try_get("tls_x5t_s256").map_err(db_err)?,
            None => None,
        })
    }

    /// Bind an unbound family to the certificate with thumbprint `x5t`.
    /// Returns the thumbprint the family is bound to afterwards — a
    /// binding is never replaced.
    #[tracing::instrument(skip(self, x5t), fields(%family_id))]
    pub async fn bind_family_certificate(
        &self,
        family_id: Uuid,
        x5t: &str,
    ) -> Result<Option<String>, Error> {
        sqlx::query(
            "UPDATE hekatekey_refresh_families SET tls_x5t_s256 = $2 \
             WHERE family_id = $1 AND tls_x5t_s256 IS NULL",
        )
        .bind(family_id)
        .bind(x5t)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        self.family_x5t(family_id).await
    }

    /// Record that token `jti` was exchanged from access token `parent_jti`
    /// (or from a refresh token: `None`) at the root of refresh family
    /// `family_id`.
    #[tracing::instrument(skip(self), fields(%jti, %org_id))]
    pub async fn record_lineage(
        &self,
        jti: Uuid,
        org_id: Uuid,
        parent_jti: Option<Uuid>,
        family_id: Option<Uuid>,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_token_lineage (jti, org_id, parent_jti, family_id, expires_at) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT (jti) DO NOTHING",
        )
        .bind(jti)
        .bind(org_id)
        .bind(parent_jti)
        .bind(family_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Deny every token exchanged, directly or through others, from access
    /// token `jti`, until each one's own `exp`. Returns how many were newly
    /// denied.
    #[tracing::instrument(skip(self), fields(%jti))]
    pub async fn revoke_descendants(&self, jti: Uuid) -> Result<u64, Error> {
        let result = sqlx::query(
            "WITH RECURSIVE descendants AS ( \
                 SELECT jti, org_id, expires_at FROM hekatekey_token_lineage WHERE parent_jti = $1 \
                 UNION \
                 SELECT l.jti, l.org_id, l.expires_at FROM hekatekey_token_lineage l \
                 JOIN descendants d ON l.parent_jti = d.jti \
             ) \
             INSERT INTO hekatekey_revoked_access_tokens (jti, org_id, expires_at) \
             SELECT jti, org_id, expires_at FROM descendants \
             ON CONFLICT (jti) DO NOTHING",
        )
        .bind(jti)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}
