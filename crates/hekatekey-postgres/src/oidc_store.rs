//! [`PgOidcStore`] — the OpenID Provider's own rows: how a session was
//! authenticated (`auth_time`, `amr`), users' standard-claims profiles,
//! organization slugs, and the hosted pages' interactions.
//!
//! Interactions are stored as an opaque JSON document the server owns (its
//! typed interaction state); this store only keys, binds, expires and
//! completes them. An interaction is usable only by the browser that
//! started it: every read takes the SHA-256 of that browser's binding
//! cookie and matches it in the same query, so a stolen interaction id is
//! useless without the cookie.

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::oidc::{Address, UserProfile};
use hekatekey_identity::otp_channel::{canonical_verified_phone, normalize_e164};
use hekatekey_identity::session_lifetimes::ClientLifetimes;
pub use hekatekey_identity::storage::{InteractionRow, SessionAuthentication, StoredClientPolicy};
use sqlx::types::Json;
use sqlx::{PgPool, Row};
use uuid::Uuid;

pub struct PgOidcStore {
    pool: PgPool,
}

fn db_err(e: sqlx::Error) -> Error {
    Error::Database(e.to_string())
}

/// The profile columns the `profile` JSON holds (everything but `name`,
/// `email` and `email_verified`, which have their own columns).
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct StoredProfile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    given_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    family_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    middle_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nickname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    picture: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    website: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    gender: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    birthdate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    zoneinfo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phone_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    phone_number_verified: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<Address>,
}

impl StoredProfile {
    /// With the claims that have columns of their own.
    pub(crate) fn into_profile(
        self,
        name: Option<String>,
        email: Option<String>,
        email_verified: bool,
        updated_at: DateTime<Utc>,
    ) -> UserProfile {
        UserProfile {
            name,
            // An account without an email has none to verify.
            email_verified: email.is_some().then_some(email_verified),
            email,
            updated_at: Some(updated_at),
            given_name: self.given_name,
            family_name: self.family_name,
            middle_name: self.middle_name,
            nickname: self.nickname,
            preferred_username: self.preferred_username,
            profile: self.profile,
            picture: self.picture,
            website: self.website,
            gender: self.gender,
            birthdate: self.birthdate,
            zoneinfo: self.zoneinfo,
            locale: self.locale,
            phone_number: self.phone_number,
            phone_number_verified: self.phone_number_verified,
            address: self.address,
        }
    }
}

impl PgOidcStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    // ── sessions ────────────────────────────────────────────────────────

    /// Record how `session_id` was authenticated.
    #[tracing::instrument(skip(self, session_id))]
    pub async fn set_session_authentication(
        &self,
        session_id: Uuid,
        auth_time: DateTime<Utc>,
        amr: &[String],
    ) -> Result<(), Error> {
        sqlx::query("UPDATE hekatekey_sessions SET auth_time = $2, amr = $3 WHERE session_id = $1")
            .bind(session_id)
            .bind(auth_time)
            .bind(amr)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    /// How `session_id` was authenticated (`auth_time` falls back to the
    /// session's creation).
    #[tracing::instrument(skip(self, session_id))]
    pub async fn session_authentication(
        &self,
        session_id: Uuid,
    ) -> Result<Option<SessionAuthentication>, Error> {
        let Some(row) = sqlx::query(
            "SELECT COALESCE(auth_time, created_at) AS auth_time, amr \
             FROM hekatekey_sessions WHERE session_id = $1",
        )
        .bind(session_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        else {
            return Ok(None);
        };
        let amr: Option<Vec<String>> = row.try_get("amr").map_err(db_err)?;
        Ok(Some(SessionAuthentication {
            auth_time: row.try_get("auth_time").map_err(db_err)?,
            amr: amr.unwrap_or_else(|| vec!["pwd".to_string()]),
        }))
    }

    // ── profiles ────────────────────────────────────────────────────────

    /// `user_id`'s standard claims (`None`: no such user).
    #[tracing::instrument(skip(self))]
    pub async fn user_profile(&self, user_id: Uuid) -> Result<Option<UserProfile>, Error> {
        let Some(row) = sqlx::query(
            "SELECT email, display_name, email_verified, profile, updated_at \
             FROM hekatekey_users WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        else {
            return Ok(None);
        };
        let email: Option<String> = row.try_get("email").map_err(db_err)?;
        let verified: bool = row.try_get("email_verified").map_err(db_err)?;
        let Json(stored): Json<StoredProfile> = row.try_get("profile").map_err(db_err)?;
        Ok(Some(stored.into_profile(
            row.try_get("display_name").map_err(db_err)?,
            email,
            verified,
            row.try_get("updated_at").map_err(db_err)?,
        )))
    }

    /// Replace `user_id`'s profile claims (and `name` → display name). The
    /// email address and its verification are not changed here.
    #[tracing::instrument(skip(self, profile))]
    pub async fn set_user_profile(
        &self,
        user_id: Uuid,
        profile: &UserProfile,
    ) -> Result<(), Error> {
        let canonical_phone = canonical_verified_phone(
            profile.phone_number.as_deref(),
            profile.phone_number_verified,
        )?;
        let stored = StoredProfile {
            given_name: profile.given_name.clone(),
            family_name: profile.family_name.clone(),
            middle_name: profile.middle_name.clone(),
            nickname: profile.nickname.clone(),
            preferred_username: profile.preferred_username.clone(),
            profile: profile.profile.clone(),
            picture: profile.picture.clone(),
            website: profile.website.clone(),
            gender: profile.gender.clone(),
            birthdate: profile.birthdate.clone(),
            zoneinfo: profile.zoneinfo.clone(),
            locale: profile.locale.clone(),
            phone_number: canonical_phone.or_else(|| profile.phone_number.clone()),
            phone_number_verified: profile.phone_number_verified,
            address: profile.address.clone(),
        };
        let result = sqlx::query(
            "UPDATE hekatekey_users SET profile = $2, display_name = $3, updated_at = now() \
             WHERE user_id = $1",
        )
        .bind(user_id)
        .bind(Json(&stored))
        .bind(&profile.name)
        .execute(&self.pool)
        .await
        .map_err(|e| match e {
            sqlx::Error::Database(db) if db.is_unique_violation() => Error::Conflict(
                "this phone number is already verified on another account".to_string(),
            ),
            other => db_err(other),
        })?;
        if result.rows_affected() == 0 {
            return Err(Error::not_found("User", user_id.to_string()));
        }
        Ok(())
    }

    /// Mark `user_id`'s email address verified (or not). Without an email
    /// there is nothing to verify and nothing changes.
    #[tracing::instrument(skip(self))]
    pub async fn set_email_verified(&self, user_id: Uuid, verified: bool) -> Result<(), Error> {
        sqlx::query("UPDATE hekatekey_users SET email_verified = $2 AND email IS NOT NULL WHERE user_id = $1")
            .bind(user_id)
            .bind(verified)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    /// Mark `user_id`'s email verified if it is still `address`.
    #[tracing::instrument(skip(self, address))]
    pub async fn verify_email(&self, user_id: Uuid, address: &str) -> Result<bool, Error> {
        let done = sqlx::query(
            "UPDATE hekatekey_users SET email_verified = true \
             WHERE user_id = $1 AND lower(email) = lower($2)",
        )
        .bind(user_id)
        .bind(address)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(done.rows_affected() == 1)
    }

    /// Look up the single user whose profile holds this verified E.164 phone
    /// number (`phone_number == phone_number && phone_number_verified == true`).
    #[tracing::instrument(skip(self, phone_number))]
    pub async fn user_by_verified_phone(&self, phone_number: &str) -> Result<Option<Uuid>, Error> {
        let Ok(canon) = normalize_e164(phone_number) else {
            return Ok(None);
        };
        let row = sqlx::query(
            "SELECT user_id FROM hekatekey_users \
             WHERE profile->>'phone_number' = $1 \
               AND profile->>'phone_number_verified' = 'true' \
             LIMIT 1",
        )
        .bind(canon)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.map(|r| r.try_get("user_id").map_err(db_err))
            .transpose()
    }

    // ── organizations ───────────────────────────────────────────────────

    /// The organization whose slug is `slug` (case-insensitive).
    #[tracing::instrument(skip(self))]
    pub async fn organization_by_slug(&self, slug: &str) -> Result<Option<(Uuid, String)>, Error> {
        sqlx::query_as(
            "SELECT org_id, slug FROM hekatekey_organizations WHERE lower(slug) = lower($1)",
        )
        .bind(slug)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)
    }

    /// Set (or clear) `org_id`'s slug. A slug taken by another organization
    /// is a validation error.
    #[tracing::instrument(skip(self))]
    pub async fn set_organization_slug(
        &self,
        org_id: Uuid,
        slug: Option<&str>,
    ) -> Result<(), Error> {
        let result = sqlx::query("UPDATE hekatekey_organizations SET slug = $2 WHERE org_id = $1")
            .bind(org_id)
            .bind(slug)
            .execute(&self.pool)
            .await;
        match result {
            Ok(done) if done.rows_affected() == 0 => {
                Err(Error::not_found("Organization", org_id.to_string()))
            }
            Ok(_) => Ok(()),
            Err(sqlx::Error::Database(e)) if e.is_unique_violation() => Err(Error::invalid(
                "slug",
                "another organization already uses this slug",
            )),
            Err(e) => Err(db_err(e)),
        }
    }

    /// `org_id`'s slug, if it has one.
    #[tracing::instrument(skip(self))]
    pub async fn organization_slug(&self, org_id: Uuid) -> Result<Option<String>, Error> {
        let row = sqlx::query("SELECT slug FROM hekatekey_organizations WHERE org_id = $1")
            .bind(org_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(match row {
            Some(row) => row.try_get("slug").map_err(db_err)?,
            None => None,
        })
    }

    // ── client policies ─────────────────────────────────────────────────

    /// `client_id`'s policy (the defaults when none is stored).
    #[tracing::instrument(skip(self))]
    pub async fn client_policy(&self, client_id: &str) -> Result<StoredClientPolicy, Error> {
        let Some(row) = sqlx::query(
            "SELECT first_party, require_pkce, all_organizations, headless_login_uri, \
                    headless_origins, fapi_profile, web_origins, lifetimes \
             FROM hekatekey_oauth_client_policies WHERE client_id = $1",
        )
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?
        else {
            return Ok(StoredClientPolicy::default());
        };
        Ok(StoredClientPolicy {
            first_party: row.try_get("first_party").map_err(db_err)?,
            require_pkce: row.try_get("require_pkce").map_err(db_err)?,
            all_organizations: row.try_get("all_organizations").map_err(db_err)?,
            headless_login_uri: row.try_get("headless_login_uri").map_err(db_err)?,
            headless_origins: row.try_get("headless_origins").map_err(db_err)?,
            fapi_profile: row.try_get("fapi_profile").map_err(db_err)?,
            web_origins: row.try_get("web_origins").map_err(db_err)?,
            lifetimes: row
                .try_get::<Option<Json<ClientLifetimes>>, _>("lifetimes")
                .map_err(db_err)?
                .map(|Json(lifetimes)| lifetimes)
                .unwrap_or_default(),
        })
    }

    /// Replace `client_id`'s policy.
    #[tracing::instrument(skip(self, policy))]
    pub async fn set_client_policy(
        &self,
        client_id: &str,
        policy: &StoredClientPolicy,
        updated_by: Option<Uuid>,
    ) -> Result<(), Error> {
        put_client_policy(&self.pool, client_id, policy, updated_by).await
    }

    /// Whether `origin` (`scheme://host[:port]`) is that of some stored
    /// client's redirect URI or listed in some client policy's web
    /// origins: whether a CORS preflight from it is worth approving.
    #[tracing::instrument(skip(self))]
    pub async fn origin_is_registered(&self, origin: &str) -> Result<bool, Error> {
        let row = sqlx::query(
            "SELECT EXISTS ( \
                 SELECT 1 FROM hekatekey_oauth_clients AS c \
                 CROSS JOIN LATERAL jsonb_array_elements_text( \
                     CASE WHEN jsonb_typeof(c.metadata -> 'redirect_uris') = 'array' \
                          THEN c.metadata -> 'redirect_uris' ELSE '[]'::jsonb END \
                 ) AS uri(value) \
                 WHERE lower(uri.value) = $1 OR starts_with(lower(uri.value), $1 || '/') \
                    OR starts_with(lower(uri.value), $1 || '?') \
             ) OR EXISTS ( \
                 SELECT 1 FROM hekatekey_oauth_client_policies WHERE $1 = ANY(web_origins) \
             ) AS known",
        )
        .bind(origin)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        row.try_get("known").map_err(db_err)
    }

    /// Forget `client_id`'s policy (when the client is deleted).
    #[tracing::instrument(skip(self))]
    pub async fn delete_client_policy(&self, client_id: &str) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_oauth_client_policies WHERE client_id = $1")
            .bind(client_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    // ── interactions ────────────────────────────────────────────────────

    #[tracing::instrument(skip(self, browser_hash, state))]
    pub async fn create_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: &str,
        client_id: &str,
        state: &serde_json::Value,
        expires_at: DateTime<Utc>,
    ) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_interactions \
                (interaction_id, browser_hash, client_id, state, expires_at) \
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(interaction_id)
        .bind(browser_hash)
        .bind(client_id)
        .bind(Json(state))
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// The open (unexpired, uncompleted) interaction `interaction_id`
    /// started by the browser whose binding hashes to `browser_hash`.
    /// `browser_hash` `None` skips the binding check — only for the
    /// headless API, whose callers authenticate the interaction otherwise
    /// (see the server's headless module).
    #[tracing::instrument(skip(self, browser_hash))]
    pub async fn open_interaction(
        &self,
        interaction_id: Uuid,
        browser_hash: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<Option<InteractionRow>, Error> {
        let row = sqlx::query(
            "SELECT interaction_id, client_id, state, created_at, expires_at, completed_at \
             FROM hekatekey_interactions \
             WHERE interaction_id = $1 AND ($2::text IS NULL OR browser_hash = $2) \
               AND expires_at > $3 AND completed_at IS NULL",
        )
        .bind(interaction_id)
        .bind(browser_hash)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let Json(state): Json<serde_json::Value> = row.try_get("state").map_err(db_err)?;
        Ok(Some(InteractionRow {
            interaction_id: row.try_get("interaction_id").map_err(db_err)?,
            client_id: row.try_get("client_id").map_err(db_err)?,
            state,
            created_at: row.try_get("created_at").map_err(db_err)?,
            expires_at: row.try_get("expires_at").map_err(db_err)?,
            completed_at: row.try_get("completed_at").map_err(db_err)?,
        }))
    }

    /// Replace an open interaction's state. `false` when it is no longer
    /// open.
    #[tracing::instrument(skip(self, state))]
    pub async fn update_interaction(
        &self,
        interaction_id: Uuid,
        state: &serde_json::Value,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_interactions SET state = $2 \
             WHERE interaction_id = $1 AND completed_at IS NULL",
        )
        .bind(interaction_id)
        .bind(Json(state))
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    /// Complete an interaction, atomically: `true` for the one caller that
    /// completes it, `false` for every other (a double submit).
    #[tracing::instrument(skip(self))]
    pub async fn complete_interaction(
        &self,
        interaction_id: Uuid,
        now: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_interactions SET completed_at = $2 \
             WHERE interaction_id = $1 AND completed_at IS NULL AND expires_at > $2",
        )
        .bind(interaction_id)
        .bind(now)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    /// Delete interactions that expired before `before`.
    #[tracing::instrument(skip(self))]
    pub async fn purge_interactions(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_interactions WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}

/// Replace `client_id`'s policy through `executor` (the pool, or a caller's
/// transaction).
pub(crate) async fn put_client_policy<'e, E>(
    executor: E,
    client_id: &str,
    policy: &StoredClientPolicy,
    updated_by: Option<Uuid>,
) -> Result<(), Error>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    sqlx::query(
        "INSERT INTO hekatekey_oauth_client_policies \
                (client_id, first_party, require_pkce, all_organizations, headless_login_uri, \
                 headless_origins, updated_by, fapi_profile, web_origins, lifetimes) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (client_id) DO UPDATE SET first_party = $2, require_pkce = $3, \
                 all_organizations = $4, headless_login_uri = $5, headless_origins = $6, \
                 updated_by = $7, fapi_profile = $8, web_origins = $9, lifetimes = $10, \
                 updated_at = now()",
    )
    .bind(client_id)
    .bind(policy.first_party)
    .bind(policy.require_pkce)
    .bind(policy.all_organizations)
    .bind(&policy.headless_login_uri)
    .bind(&policy.headless_origins)
    .bind(updated_by)
    .bind(&policy.fapi_profile)
    .bind(&policy.web_origins)
    .bind(Json(&policy.lifetimes))
    .execute(executor)
    .await
    .map_err(db_err)?;
    Ok(())
}
