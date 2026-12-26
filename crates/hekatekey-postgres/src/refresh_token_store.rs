//! [`PgRefreshTokenStore`] — implements
//! [`hekatekey_identity::refresh::RefreshTokenStore`] and
//! [`hekatekey_identity::refresh::AccessTokenDenylist`] against
//! `hekatekey_refresh_families`/`hekatekey_refresh_tokens`/
//! `hekatekey_revoked_access_tokens` (see `schema.rs`).
//!
//! [`exchange`](PgRefreshTokenStore::exchange) is the security-critical
//! method: it locks the presented token's row (`SELECT ... FOR UPDATE`)
//! before deciding anything, so two concurrent exchanges of one token
//! serialize — the first rotates it, the second then reads it as used and
//! revokes the family. The decision itself is
//! [`hekatekey_identity::refresh::evaluate_refresh`]; this file reads the
//! rows it needs (token, family and session in one statement) and applies
//! what it returns, in one transaction — together with the audit event of
//! the rotation when the caller passes one, so a rotation and its record
//! commit (and are flushed) together.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::audit::NewAuditEvent;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::refresh::{
    evaluate_refresh, AccessTokenDenylist, FamilyRevocationReason, FamilyStatus, GrantContext,
    NewRefreshFamily, RefreshDecision, RefreshExchange, RefreshFamily, RefreshRule,
    RefreshTokenRecord, RefreshTokenStore,
};
use hekatekey_identity::session::SessionLife;
pub use hekatekey_identity::storage::InspectedRefreshToken;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

/// Everything a user, or a client, has live is revoked at once, whatever the
/// organization: the live families are few among those kept until pruned.
pub(crate) const LIVE_FAMILY_MIGRATIONS: &str = r#"
CREATE INDEX IF NOT EXISTS hekatekey_refresh_families_live_user_idx
    ON hekatekey_refresh_families (user_id) WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS hekatekey_refresh_families_live_client_idx
    ON hekatekey_refresh_families (client_id) WHERE revoked_at IS NULL;
"#;

pub struct PgRefreshTokenStore {
    pool: PgPool,
}

impl PgRefreshTokenStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Revoke every live refresh family issued to OAuth client
    /// `client_id` (when the client is deleted: RFC 7592 §2.3 — its grants
    /// end with it). Their access tokens stop being accepted by the issuer
    /// at once. Returns how many families were revoked.
    #[tracing::instrument(skip(self))]
    pub async fn revoke_families_for_client(&self, client_id: &str) -> Result<u64, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_refresh_families \
             SET revoked_at = now(), revoked_reason = 'revoked' \
             WHERE client_id = $1 AND revoked_at IS NULL",
        )
        .bind(client_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }

    /// Revoke every live family of `user_id`, except those of
    /// `except_session`.
    #[tracing::instrument(skip(self, except_session), fields(%user_id))]
    pub async fn revoke_families_for_user(
        &self,
        user_id: Uuid,
        except_session: Option<Uuid>,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_refresh_families \
             SET revoked_at = now(), revoked_reason = 'revoked' \
             WHERE user_id = $1 AND revoked_at IS NULL \
               AND session_id IS DISTINCT FROM $2",
        )
        .bind(user_id)
        .bind(except_session)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Revoke every live family in `org_id`, or only those of `user_id`
    /// there.
    #[tracing::instrument(skip(self, reason), fields(%org_id, ?user_id))]
    pub async fn revoke_families_in_org(
        &self,
        org_id: Uuid,
        user_id: Option<Uuid>,
        reason: FamilyRevocationReason,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_refresh_families \
             SET revoked_at = now(), revoked_reason = $3 \
             WHERE org_id = $1 AND ($2::uuid IS NULL OR user_id = $2) \
               AND revoked_at IS NULL",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(reason.as_str())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// The organization a client (service account) belongs to, or `None`
    /// if no client has this id. What an OAuth token endpoint needs before
    /// it can call the org-scoped
    /// [`hekatekey_identity::client::ClientStore::verify_client_secret`]:
    /// an OAuth request names only `client_id`. The answer is not a secret
    /// (an org id is not a credential) and a caller must still verify the
    /// secret — with the same Argon2 cost on a miss — before trusting it.
    #[tracing::instrument(skip(self), fields(%client_id))]
    pub async fn client_org(&self, client_id: Uuid) -> Result<Option<Uuid>, Error> {
        let row = sqlx::query("SELECT org_id FROM hekatekey_clients WHERE client_id = $1")
            .bind(client_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.map(|row| row.try_get("org_id").map_err(db_err))
            .transpose()
    }
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

const FAMILY_COLUMNS: &str = "f.family_id, f.org_id, f.user_id, f.session_id, f.scopes, \
     f.created_at, f.absolute_expires_at, f.revoked_at, f.revoked_reason, \
     f.client_id, f.offline, f.context, \
     s.created_at AS session_created_at, s.last_seen_at AS session_last_seen_at, \
     s.revoked_at AS session_revoked_at, s.expires_at AS session_expires_at, \
     s.idle_expires_at AS session_idle_expires_at, s.remember_me AS session_remember_me";

const FAMILY_FROM: &str = "hekatekey_refresh_families f \
     LEFT JOIN hekatekey_sessions s ON s.session_id = f.session_id";

/// A refresh token's row, its family's and its session's, by token hash:
/// one round trip. The token's own columns carry a `token_` prefix where
/// they would collide with the family's.
const TOKEN_WITH_FAMILY: &str = "SELECT t.generation, t.created_at AS token_created_at, \
     t.idle_expires_at, t.used_at, t.renewed_at, \
     f.family_id, f.org_id, f.user_id, f.session_id, f.scopes, \
     f.created_at, f.absolute_expires_at, f.revoked_at, f.revoked_reason, \
     f.client_id, f.offline, f.context, f.dpop_jkt, f.tls_x5t_s256, \
     s.created_at AS session_created_at, s.last_seen_at AS session_last_seen_at, \
     s.revoked_at AS session_revoked_at, s.expires_at AS session_expires_at, \
     s.idle_expires_at AS session_idle_expires_at, s.remember_me AS session_remember_me \
     FROM hekatekey_refresh_tokens t \
     JOIN hekatekey_refresh_families f ON f.family_id = t.family_id \
     LEFT JOIN hekatekey_sessions s ON s.session_id = f.session_id \
     WHERE t.token_hash = $1";

fn family_from_row(row: &sqlx::postgres::PgRow) -> Result<RefreshFamily, Error> {
    let scopes: Vec<String> = row.try_get("scopes").map_err(db_err)?;
    let reason: Option<String> = row.try_get("revoked_reason").map_err(db_err)?;
    let context: Option<sqlx::types::Json<GrantContext>> =
        row.try_get("context").map_err(db_err)?;
    Ok(RefreshFamily {
        family_id: row.try_get("family_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        user_id: row.try_get("user_id").map_err(db_err)?,
        session_id: row.try_get("session_id").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        offline: row.try_get("offline").map_err(db_err)?,
        context: context.map(|sqlx::types::Json(context)| context),
        scopes: ScopeSet::from_stored(&scopes),
        created_at: row.try_get("created_at").map_err(db_err)?,
        absolute_expires_at: row.try_get("absolute_expires_at").map_err(db_err)?,
        revoked_at: row.try_get("revoked_at").map_err(db_err)?,
        revoked_reason: reason.as_deref().map(FamilyRevocationReason::parse),
    })
}

/// The session columns the family query joins in; `None` when the session
/// was deleted.
fn session_from_row(row: &sqlx::postgres::PgRow) -> Result<Option<SessionLife>, Error> {
    let created_at: Option<DateTime<Utc>> = row.try_get("session_created_at").map_err(db_err)?;
    let Some(created_at) = created_at else {
        return Ok(None);
    };
    Ok(Some(SessionLife {
        created_at,
        last_seen_at: row.try_get("session_last_seen_at").map_err(db_err)?,
        expires_at: row.try_get("session_expires_at").map_err(db_err)?,
        idle_expires_at: row.try_get("session_idle_expires_at").map_err(db_err)?,
        revoked_at: row.try_get("session_revoked_at").map_err(db_err)?,
        remember_me: row.try_get("session_remember_me").map_err(db_err)?,
    }))
}

/// The token of a [`TOKEN_WITH_FAMILY`] row.
fn token_from_row(row: &sqlx::postgres::PgRow) -> Result<RefreshTokenRecord, Error> {
    let created_at = row.try_get("token_created_at").map_err(db_err)?;
    let renewed_at: Option<DateTime<Utc>> = row.try_get("renewed_at").map_err(db_err)?;
    Ok(RefreshTokenRecord {
        family_id: row.try_get("family_id").map_err(db_err)?,
        generation: row.try_get("generation").map_err(db_err)?,
        created_at,
        renewed_at: renewed_at.unwrap_or(created_at),
        idle_expires_at: row.try_get("idle_expires_at").map_err(db_err)?,
        used_at: row.try_get("used_at").map_err(db_err)?,
    })
}

async fn revoke_in(
    tx: &mut Transaction<'_, Postgres>,
    family_id: Uuid,
    reason: FamilyRevocationReason,
    now: DateTime<Utc>,
) -> Result<bool, Error> {
    // Only a live family is updated, so the first revocation's time and
    // reason are the ones that stick.
    let result = sqlx::query(
        "UPDATE hekatekey_refresh_families \
         SET revoked_at = $2, revoked_reason = $3 \
         WHERE family_id = $1 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .bind(now)
    .bind(reason.as_str())
    .execute(&mut **tx)
    .await
    .map_err(db_err)?;
    Ok(result.rows_affected() > 0)
}

impl PgRefreshTokenStore {
    /// [`RefreshTokenStore::inspect`], with the family's DPoP and
    /// certificate bindings: one statement.
    #[tracing::instrument(skip_all)]
    pub async fn inspect_bound(
        &self,
        token_hash: &str,
    ) -> Result<Option<InspectedRefreshToken>, Error> {
        let Some(row) = sqlx::query(TOKEN_WITH_FAMILY)
            .bind(token_hash)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?
        else {
            return Ok(None);
        };
        Ok(Some(InspectedRefreshToken {
            status: FamilyStatus {
                family: family_from_row(&row)?,
                session: session_from_row(&row)?,
            },
            token: token_from_row(&row)?,
            dpop_jkt: row.try_get("dpop_jkt").map_err(db_err)?,
            tls_x5t_s256: row.try_get("tls_x5t_s256").map_err(db_err)?,
        }))
    }

    /// [`RefreshTokenStore::exchange`], recording `audit` in the same
    /// transaction when the token rotates: the rotation and its audit
    /// event commit together, with one WAL flush. Nothing is recorded
    /// when the exchange is refused.
    #[tracing::instrument(skip_all)]
    pub async fn exchange_recording(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, Some(next_hash), rule, audit)
            .await
    }

    /// [`RefreshTokenStore::renew`], recording `audit` with it as
    /// [`Self::exchange_recording`] does.
    #[tracing::instrument(skip_all)]
    pub async fn renew_recording(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, None, rule, audit).await
    }

    /// [`RefreshTokenStore::exchange`] (with `next_hash`) or
    /// [`RefreshTokenStore::renew`] (without): one transaction holding the
    /// token's and the family's row locks.
    async fn use_token(
        &self,
        presented_hash: &str,
        next_hash: Option<&str>,
        rule: &RefreshRule,
        audit: Option<NewAuditEvent>,
    ) -> Result<RefreshExchange, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // The token's row lock is what serializes two concurrent exchanges
        // of the same token; everything below runs with it (and the
        // family's) held. Every exchange takes the two locks the same way,
        // in one statement, and any other writer of a family locks only the
        // family's row, so lock waits cannot form a cycle.
        let Some(row) = sqlx::query(&format!("{TOKEN_WITH_FAMILY} FOR UPDATE OF t, f"))
            .bind(presented_hash)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?
        else {
            return Ok(RefreshExchange::Unknown);
        };
        let token = token_from_row(&row)?;
        let now = Utc::now();
        let mut family = family_from_row(&row)?;
        let session = session_from_row(&row)?;

        match evaluate_refresh(&family, &token, session.as_ref(), rule, now) {
            RefreshDecision::Rotate {
                next_idle_expires_at,
            } => {
                let generation = match next_hash {
                    // No rotation: the presented token stays current, with
                    // its idle expiry moved forward.
                    None => {
                        sqlx::query(
                            "UPDATE hekatekey_refresh_tokens \
                             SET idle_expires_at = $2, renewed_at = $3 \
                             WHERE token_hash = $1",
                        )
                        .bind(presented_hash)
                        .bind(next_idle_expires_at)
                        .bind(now)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                        token.generation
                    }
                    // The presented token is marked used and its successor
                    // inserted by one statement.
                    Some(next_hash) => {
                        let generation = token.generation + 1;
                        sqlx::query(
                            "WITH used AS ( \
                                UPDATE hekatekey_refresh_tokens SET used_at = $2 \
                                WHERE token_hash = $1) \
                             INSERT INTO hekatekey_refresh_tokens \
                                (token_hash, family_id, generation, created_at, idle_expires_at) \
                             VALUES ($3, $4, $5, $2, $6)",
                        )
                        .bind(presented_hash)
                        .bind(now)
                        .bind(next_hash)
                        .bind(family.family_id)
                        .bind(generation)
                        .bind(next_idle_expires_at)
                        .execute(&mut *tx)
                        .await
                        .map_err(db_err)?;
                        generation
                    }
                };
                if let Some(event) = audit {
                    crate::audit_store::insert_event(&mut *tx, event).await?;
                }
                tx.commit().await.map_err(db_err)?;
                Ok(RefreshExchange::Rotated {
                    family,
                    generation,
                    next_idle_expires_at,
                })
            }
            RefreshDecision::Reject(rejection) => {
                if let Some(reason) = rejection.revokes_family() {
                    if revoke_in(&mut tx, family.family_id, reason, now).await? {
                        family.revoked_at = Some(now);
                        family.revoked_reason = Some(reason);
                    }
                }
                tx.commit().await.map_err(db_err)?;
                Ok(RefreshExchange::Rejected { family, rejection })
            }
        }
    }
}

#[async_trait]
impl RefreshTokenStore for PgRefreshTokenStore {
    #[tracing::instrument(skip(self, new, first_token_hash), fields(org_id = %new.org_id, user_id = %new.user_id))]
    async fn create_family(
        &self,
        new: NewRefreshFamily,
        first_token_hash: &str,
        first_idle_expires_at: DateTime<Utc>,
    ) -> Result<RefreshFamily, Error> {
        let family_id = Uuid::now_v7();
        let now = Utc::now();
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_refresh_families \
                (family_id, org_id, user_id, session_id, scopes, created_at, absolute_expires_at, \
                 client_id, offline, context) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(family_id)
        .bind(new.org_id)
        .bind(new.user_id)
        .bind(new.session_id)
        .bind(new.scopes.to_stored())
        .bind(now)
        .bind(new.absolute_expires_at)
        .bind(&new.client_id)
        .bind(new.offline)
        .bind(new.context.as_ref().map(sqlx::types::Json))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO hekatekey_refresh_tokens \
                (token_hash, family_id, generation, created_at, idle_expires_at) \
             VALUES ($1, $2, 1, $3, $4)",
        )
        .bind(first_token_hash)
        .bind(family_id)
        .bind(now)
        .bind(first_idle_expires_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(RefreshFamily {
            family_id,
            org_id: new.org_id,
            user_id: new.user_id,
            session_id: new.session_id,
            client_id: new.client_id,
            offline: new.offline,
            context: new.context,
            scopes: new.scopes,
            created_at: now,
            absolute_expires_at: new.absolute_expires_at,
            revoked_at: None,
            revoked_reason: None,
        })
    }

    #[tracing::instrument(skip_all)]
    async fn exchange(
        &self,
        presented_hash: &str,
        next_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, Some(next_hash), rule, None)
            .await
    }

    #[tracing::instrument(skip_all)]
    async fn renew(
        &self,
        presented_hash: &str,
        rule: &RefreshRule,
    ) -> Result<RefreshExchange, Error> {
        self.use_token(presented_hash, None, rule, None).await
    }

    #[tracing::instrument(skip_all)]
    async fn inspect(
        &self,
        token_hash: &str,
    ) -> Result<Option<(FamilyStatus, RefreshTokenRecord)>, Error> {
        Ok(self
            .inspect_bound(token_hash)
            .await?
            .map(|inspected| (inspected.status, inspected.token)))
    }

    #[tracing::instrument(skip(self), fields(%family_id))]
    async fn family_status(&self, family_id: Uuid) -> Result<Option<FamilyStatus>, Error> {
        let Some(row) = sqlx::query(&format!(
            "SELECT {FAMILY_COLUMNS} FROM {FAMILY_FROM} WHERE f.family_id = $1"
        ))
        .bind(family_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        else {
            return Ok(None);
        };
        Ok(Some(FamilyStatus {
            family: family_from_row(&row)?,
            session: session_from_row(&row)?,
        }))
    }

    #[tracing::instrument(skip(self), fields(%family_id))]
    async fn revoke_family(
        &self,
        family_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let revoked = revoke_in(&mut tx, family_id, reason, Utc::now()).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(revoked)
    }

    #[tracing::instrument(skip(self, session_id))]
    async fn revoke_families_for_session(
        &self,
        session_id: Uuid,
        reason: FamilyRevocationReason,
    ) -> Result<u64, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_refresh_families \
             SET revoked_at = $2, revoked_reason = $3 \
             WHERE session_id = $1 AND revoked_at IS NULL AND NOT offline",
        )
        .bind(session_id)
        .bind(Utc::now())
        .bind(reason.as_str())
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}

#[async_trait]
impl AccessTokenDenylist for PgRefreshTokenStore {
    #[tracing::instrument(skip(self), fields(%jti, %org_id))]
    async fn deny(&self, jti: Uuid, org_id: Uuid, expires_at: DateTime<Utc>) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_revoked_access_tokens (jti, org_id, expires_at) \
             VALUES ($1, $2, $3) ON CONFLICT (jti) DO NOTHING",
        )
        .bind(jti)
        .bind(org_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    #[tracing::instrument(skip(self), fields(%jti))]
    async fn is_denied(&self, jti: Uuid) -> Result<bool, Error> {
        let row = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_revoked_access_tokens \
                            WHERE jti = $1) AS denied",
        )
        .bind(jti)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        row.try_get("denied").map_err(db_err)
    }

    #[tracing::instrument(skip(self))]
    async fn purge_expired(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let result =
            sqlx::query("DELETE FROM hekatekey_revoked_access_tokens WHERE expires_at <= $1")
                .bind(now)
                .execute(&self.pool)
                .await
                .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}
