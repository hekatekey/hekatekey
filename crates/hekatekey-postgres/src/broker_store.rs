//! PostgreSQL storage for OIDC Identity Brokering:
//!
//! - [`PgIdentityProviderStore`] — per-organization upstream Identity Providers
//!   (`hekatekey_identity_providers`), storing upstream `client_secret` only as
//!   envelope-encrypted [`SealedPrivateKey`] columns (never plaintext).
//! - [`PgBrokerStateStore`] — single-use CSRF `state` (SHA-256 hash) + PKCE
//!   `code_verifier` + `nonce` rows (`hekatekey_broker_auth_states`), consumed
//!   atomically via `UPDATE ... WHERE consumed_at IS NULL AND expires_at > $2`.
//! - [`PgBrokerFederatedIdentityStore`] — links between local accounts and
//!   upstream external subjects (`hekatekey_broker_federated_identities`).
//! - [`PgBrokerTokenStore`] — the tokens kept for those links
//!   (`hekatekey_broker_tokens`), sealed.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::broker::{
    BrokerAuthState, BrokerStateStore, BrokerTokenStore, FederatedIdentityLink,
    FederatedIdentityStore, IdentityProvider, IdentityProviderStore, NewBrokerAuthState,
    NewIdentityProvider, ProviderPreset, ProviderSettings, ProviderVersion, RenamedLink,
    StoredBrokerToken, UpdateIdentityProvider, UpdatedIdentityProvider,
};
use hekatekey_identity::signing_key::SealedPrivateKey;
use sqlx::types::Json;
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::keycloak_store::lock_names;
use crate::memberships;

/// DDL for Identity Brokering tables, executed by `crate::schema::migrate`.
pub const MIGRATIONS: &str = r#"
CREATE TABLE IF NOT EXISTS hekatekey_identity_providers (
    id                      UUID        PRIMARY KEY,
    org_id                  UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    alias                   TEXT        NOT NULL,
    display_name            TEXT        NOT NULL,
    provider_preset         TEXT        NOT NULL,
    issuer_url              TEXT        NOT NULL,
    authorization_endpoint  TEXT        NOT NULL,
    token_endpoint          TEXT        NOT NULL,
    jwks_uri                TEXT,
    userinfo_endpoint       TEXT,
    client_id               TEXT        NOT NULL,
    secret_kek_id           TEXT,
    secret_wrapped_dek      BYTEA,
    secret_dek_nonce        BYTEA,
    secret_ciphertext       BYTEA,
    secret_nonce            BYTEA,
    scopes                  TEXT[]      NOT NULL DEFAULT '{}',
    enabled                 BOOLEAN     NOT NULL DEFAULT true,
    jit_provisioning        BOOLEAN     NOT NULL DEFAULT false,
    link_by_verified_email  BOOLEAN     NOT NULL DEFAULT false,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, alias)
);

CREATE INDEX IF NOT EXISTS hekatekey_identity_providers_org_idx
    ON hekatekey_identity_providers (org_id);

CREATE TABLE IF NOT EXISTS hekatekey_broker_auth_states (
    state_hash      TEXT        PRIMARY KEY,
    org_id          UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    provider_id     UUID        NOT NULL REFERENCES hekatekey_identity_providers (id) ON DELETE CASCADE,
    provider_alias  TEXT        NOT NULL,
    nonce           TEXT        NOT NULL,
    code_verifier   TEXT        NOT NULL,
    redirect_uri    TEXT        NOT NULL,
    interaction_id  UUID,
    return_to       TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_broker_auth_states_expires_idx
    ON hekatekey_broker_auth_states (expires_at);

CREATE TABLE IF NOT EXISTS hekatekey_broker_federated_identities (
    id                UUID        PRIMARY KEY,
    account_id        UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    org_id            UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    provider_id       UUID        NOT NULL REFERENCES hekatekey_identity_providers (id) ON DELETE CASCADE,
    external_subject  TEXT        NOT NULL,
    external_email    TEXT,
    linked_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider_id, external_subject)
);

CREATE INDEX IF NOT EXISTS hekatekey_broker_federated_identities_account_idx
    ON hekatekey_broker_federated_identities (org_id, account_id);
"#;

/// What the other providers need, and the tokens kept.
pub const SETTINGS_MIGRATIONS: &str = r#"
ALTER TABLE hekatekey_identity_providers
    ADD COLUMN IF NOT EXISTS settings JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_identity_providers_default_idx
    ON hekatekey_identity_providers (org_id)
    WHERE settings ->> 'defaultProvider' = 'true';

-- The answer of an upstream token endpoint, sealed, for the applications the
-- user allows to read it.
CREATE TABLE IF NOT EXISTS hekatekey_broker_tokens (
    link_id      UUID        PRIMARY KEY
                 REFERENCES hekatekey_broker_federated_identities (id) ON DELETE CASCADE,
    revision     UUID        NOT NULL,
    -- Until when one request alone refreshes it.
    refreshing_until TIMESTAMPTZ,
    -- A refresh failed: until when nobody tries again.
    refresh_failed_until TIMESTAMPTZ,
    kek_id       TEXT        NOT NULL,
    wrapped_dek  BYTEA       NOT NULL,
    dek_nonce    BYTEA       NOT NULL,
    ciphertext   BYTEA       NOT NULL,
    nonce        BYTEA       NOT NULL,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
"#;

fn db_err(e: sqlx::Error) -> Error {
    if let sqlx::Error::Database(ref db) = e {
        if db.constraint() == Some("hekatekey_identity_providers_default_idx") {
            return Error::bad_request(
                "another identity provider is the default one of this organization",
            );
        }
        if db.code().as_deref() == Some("23505") {
            return Error::invalid(
                "alias",
                "an identity provider with that alias already exists",
            );
        }
    }
    Error::Database(e.to_string())
}

const PROVIDER_COLUMNS: &str = "id, org_id, alias, display_name, provider_preset, \
    issuer_url, authorization_endpoint, token_endpoint, jwks_uri, userinfo_endpoint, \
    client_id, secret_kek_id, secret_wrapped_dek, secret_dek_nonce, secret_ciphertext, \
    secret_nonce, scopes, enabled, jit_provisioning, link_by_verified_email, \
    settings, created_at, updated_at";

fn provider_from_row(row: &sqlx::postgres::PgRow) -> Result<IdentityProvider, Error> {
    let preset_raw: String = row.try_get("provider_preset").map_err(db_err)?;
    let provider_preset = ProviderPreset::parse(&preset_raw).ok_or_else(|| {
        Error::Internal(format!(
            "unknown identity provider preset in storage: {preset_raw:?}"
        ))
    })?;
    let kek_id: Option<String> = row.try_get("secret_kek_id").map_err(db_err)?;
    let encrypted_client_secret = match kek_id {
        Some(kek_id) => Some(SealedPrivateKey {
            kek_id,
            wrapped_dek: row
                .try_get::<Option<Vec<u8>>, _>("secret_wrapped_dek")
                .map_err(db_err)?
                .ok_or_else(|| Error::Internal("missing secret_wrapped_dek".into()))?,
            dek_nonce: row
                .try_get::<Option<Vec<u8>>, _>("secret_dek_nonce")
                .map_err(db_err)?
                .ok_or_else(|| Error::Internal("missing secret_dek_nonce".into()))?,
            ciphertext: row
                .try_get::<Option<Vec<u8>>, _>("secret_ciphertext")
                .map_err(db_err)?
                .ok_or_else(|| Error::Internal("missing secret_ciphertext".into()))?,
            nonce: row
                .try_get::<Option<Vec<u8>>, _>("secret_nonce")
                .map_err(db_err)?
                .ok_or_else(|| Error::Internal("missing secret_nonce".into()))?,
        }),
        None => None,
    };
    Ok(IdentityProvider {
        id: row.try_get("id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        alias: row.try_get("alias").map_err(db_err)?,
        display_name: row.try_get("display_name").map_err(db_err)?,
        provider_preset,
        issuer_url: row.try_get("issuer_url").map_err(db_err)?,
        authorization_endpoint: row.try_get("authorization_endpoint").map_err(db_err)?,
        token_endpoint: row.try_get("token_endpoint").map_err(db_err)?,
        jwks_uri: row.try_get("jwks_uri").map_err(db_err)?,
        userinfo_endpoint: row.try_get("userinfo_endpoint").map_err(db_err)?,
        client_id: row.try_get("client_id").map_err(db_err)?,
        encrypted_client_secret,
        scopes: row.try_get("scopes").map_err(db_err)?,
        enabled: row.try_get("enabled").map_err(db_err)?,
        jit_provisioning: row.try_get("jit_provisioning").map_err(db_err)?,
        link_by_verified_email: row.try_get("link_by_verified_email").map_err(db_err)?,
        settings: row
            .try_get::<Json<ProviderSettings>, _>("settings")
            .map_err(db_err)?
            .0,
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
    })
}

type SecretColumns<'a> = (
    Option<&'a str>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
);

fn secret_columns(sealed: Option<&SealedPrivateKey>) -> SecretColumns<'_> {
    match sealed {
        Some(s) => (
            Some(s.kek_id.as_str()),
            Some(s.wrapped_dek.as_slice()),
            Some(s.dek_nonce.as_slice()),
            Some(s.ciphertext.as_slice()),
            Some(s.nonce.as_slice()),
        ),
        None => (None, None, None, None, None),
    }
}

// ── PgIdentityProviderStore ──────────────────────────────────────────────

#[derive(Clone)]
pub struct PgIdentityProviderStore {
    pool: PgPool,
}

/// Create a provider in the caller's transaction.
pub(crate) async fn insert_provider(
    tx: &mut Transaction<'_, Postgres>,
    provider: &NewIdentityProvider,
) -> Result<IdentityProvider, Error> {
    let (kek_id, wrapped_dek, dek_nonce, ciphertext, nonce) =
        secret_columns(provider.encrypted_client_secret.as_ref());
    let sql = format!(
        "INSERT INTO hekatekey_identity_providers ( \
             id, org_id, alias, display_name, provider_preset, issuer_url, \
             authorization_endpoint, token_endpoint, jwks_uri, userinfo_endpoint, \
             client_id, secret_kek_id, secret_wrapped_dek, secret_dek_nonce, \
             secret_ciphertext, secret_nonce, scopes, enabled, jit_provisioning, \
             link_by_verified_email, settings \
         ) VALUES ( \
             $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, \
             $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21 \
         ) RETURNING {PROVIDER_COLUMNS}"
    );
    check_alias(tx, provider.org_id, &provider.alias).await?;
    let row = sqlx::query(&sql)
        .bind(provider.id)
        .bind(provider.org_id)
        .bind(&provider.alias)
        .bind(&provider.display_name)
        .bind(provider.provider_preset.as_str())
        .bind(&provider.issuer_url)
        .bind(&provider.authorization_endpoint)
        .bind(&provider.token_endpoint)
        .bind(&provider.jwks_uri)
        .bind(&provider.userinfo_endpoint)
        .bind(&provider.client_id)
        .bind(kek_id)
        .bind(wrapped_dek)
        .bind(dek_nonce)
        .bind(ciphertext)
        .bind(nonce)
        .bind(&provider.scopes)
        .bind(provider.enabled)
        .bind(provider.jit_provisioning)
        .bind(provider.link_by_verified_email)
        .bind(Json(&provider.settings))
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
    provider_from_row(&row)
}

/// Refuse an alias that a provider of the organization has, SAML ones
/// included: it names the provider in URLs and in `kc_idp_hint`.
pub(crate) async fn check_alias(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    alias: &str,
) -> Result<(), Error> {
    lock_names(tx, "provider", org_id).await?;
    let taken: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM hekatekey_identity_providers \
                        WHERE org_id = $1 AND lower(alias) = lower($2)) \
             OR EXISTS (SELECT 1 FROM hekatekey_saml_identity_providers \
                        WHERE org_id = $1 AND lower(alias) = lower($2))",
    )
    .bind(org_id)
    .bind(alias)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    if taken {
        return Err(Error::bad_request(format!(
            "already exists: an identity provider with the alias {alias}"
        )));
    }
    Ok(())
}

/// Aliases that a provider of either protocol has in the same organization,
/// from before they were kept apart. Nobody can tell which one is meant: the
/// sign-in page refuses both until one is disabled or deleted.
pub async fn duplicated_aliases(
    conn: &mut PgConnection,
) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT o.org_id, o.alias FROM hekatekey_identity_providers o \
         JOIN hekatekey_saml_identity_providers s \
           ON s.org_id = o.org_id AND lower(s.alias) = lower(o.alias) \
         ORDER BY o.org_id, o.alias",
    )
    .fetch_all(conn)
    .await
}

impl PgIdentityProviderStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl IdentityProviderStore for PgIdentityProviderStore {
    async fn create(&self, provider: NewIdentityProvider) -> Result<IdentityProvider, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let created = insert_provider(&mut tx, &provider).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(created)
    }

    async fn get_by_id(&self, id: Uuid) -> Result<Option<IdentityProvider>, Error> {
        let sql =
            format!("SELECT {PROVIDER_COLUMNS} FROM hekatekey_identity_providers WHERE id = $1");
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(provider_from_row).transpose()
    }

    async fn get_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<IdentityProvider>, Error> {
        let sql = format!(
            "SELECT {PROVIDER_COLUMNS} FROM hekatekey_identity_providers \
             WHERE org_id = $1 AND lower(alias) = lower($2)"
        );
        let row = sqlx::query(&sql)
            .bind(org_id)
            .bind(alias)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(provider_from_row).transpose()
    }

    async fn list(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error> {
        let sql = format!(
            "SELECT {PROVIDER_COLUMNS} FROM hekatekey_identity_providers \
             WHERE org_id = $1 ORDER BY alias ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        rows.iter().map(provider_from_row).collect()
    }

    async fn list_enabled(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error> {
        let sql = format!(
            "SELECT {PROVIDER_COLUMNS} FROM hekatekey_identity_providers \
             WHERE org_id = $1 AND enabled = true ORDER BY alias ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(org_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        rows.iter().map(provider_from_row).collect()
    }

    async fn update(
        &self,
        org_id: Uuid,
        alias: &str,
        update: UpdateIdentityProvider,
    ) -> Result<UpdatedIdentityProvider, Error> {
        let (kek_id, wrapped_dek, dek_nonce, ciphertext, nonce) =
            secret_columns(update.encrypted_client_secret.as_ref());
        let sql = format!(
            "UPDATE hekatekey_identity_providers SET \
                 display_name = $3, \
                 provider_preset = $4, \
                 issuer_url = $5, \
                 authorization_endpoint = $6, \
                 token_endpoint = $7, \
                 jwks_uri = $8, \
                 userinfo_endpoint = $9, \
                 client_id = $10, \
                 secret_kek_id = $11, \
                 secret_wrapped_dek = $12, \
                 secret_dek_nonce = $13, \
                 secret_ciphertext = $14, \
                 secret_nonce = $15, \
                 scopes = $16, \
                 enabled = $17, \
                 jit_provisioning = $18, \
                 link_by_verified_email = $19, \
                 settings = $20, \
                 updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond') \
             WHERE org_id = $1 AND lower(alias) = lower($2) \
             RETURNING {PROVIDER_COLUMNS}"
        );
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let before = sqlx::query(&format!(
            "SELECT {PROVIDER_COLUMNS} FROM hekatekey_identity_providers \
             WHERE org_id = $1 AND lower(alias) = lower($2) FOR UPDATE"
        ))
        .bind(org_id)
        .bind(alias)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .ok_or_else(|| Error::not_found("identity_provider", alias))?;
        let before = provider_from_row(&before)?;
        let row = sqlx::query(&sql)
            .bind(org_id)
            .bind(alias)
            .bind(&update.display_name)
            .bind(update.provider_preset.as_str())
            .bind(&update.issuer_url)
            .bind(&update.authorization_endpoint)
            .bind(&update.token_endpoint)
            .bind(&update.jwks_uri)
            .bind(&update.userinfo_endpoint)
            .bind(&update.client_id)
            .bind(kek_id)
            .bind(wrapped_dek)
            .bind(dek_nonce)
            .bind(ciphertext)
            .bind(nonce)
            .bind(&update.scopes)
            .bind(update.enabled)
            .bind(update.jit_provisioning)
            .bind(update.link_by_verified_email)
            .bind(Json(&update.settings))
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
        let gone = |sql: &'static str| sqlx::query(sql).bind(before.id);
        let mut links_dropped = 0;
        if !before.keeps_subjects(&update) {
            let links = "DELETE FROM hekatekey_broker_federated_identities WHERE provider_id = $1";
            let dropped = gone(links).execute(&mut *tx).await.map_err(db_err)?;
            links_dropped = dropped.rows_affected();
        }
        if !before.keeps_tokens(&update) {
            let tokens = "DELETE FROM hekatekey_broker_tokens t \
                           USING hekatekey_broker_federated_identities l \
                           WHERE l.id = t.link_id AND l.provider_id = $1";
            gone(tokens).execute(&mut *tx).await.map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(UpdatedIdentityProvider {
            provider: provider_from_row(&row)?,
            links_dropped,
        })
    }

    async fn delete(&self, org_id: Uuid, alias: &str) -> Result<bool, Error> {
        let res = sqlx::query(
            "DELETE FROM hekatekey_identity_providers WHERE org_id = $1 AND lower(alias) = lower($2)",
        )
        .bind(org_id)
        .bind(alias)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }
}

// ── PgBrokerStateStore ───────────────────────────────────────────────────

#[derive(Clone)]
pub struct PgBrokerStateStore {
    pool: PgPool,
}

impl PgBrokerStateStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn broker_state_from_row(row: &sqlx::postgres::PgRow) -> Result<BrokerAuthState, Error> {
    Ok(BrokerAuthState {
        state_hash: row.try_get("state_hash").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        provider_id: row.try_get("provider_id").map_err(db_err)?,
        provider_alias: row.try_get("provider_alias").map_err(db_err)?,
        nonce: row.try_get("nonce").map_err(db_err)?,
        code_verifier: row.try_get("code_verifier").map_err(db_err)?,
        redirect_uri: row.try_get("redirect_uri").map_err(db_err)?,
        interaction_id: row.try_get("interaction_id").map_err(db_err)?,
        return_to: row.try_get("return_to").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        consumed_at: row.try_get("consumed_at").map_err(db_err)?,
    })
}

const STATE_COLUMNS: &str = "state_hash, org_id, provider_id, provider_alias, nonce, \
    code_verifier, redirect_uri, interaction_id, return_to, created_at, expires_at, consumed_at";

#[async_trait]
impl BrokerStateStore for PgBrokerStateStore {
    async fn create(&self, state: NewBrokerAuthState) -> Result<BrokerAuthState, Error> {
        let sql = format!(
            "INSERT INTO hekatekey_broker_auth_states ( \
                 state_hash, org_id, provider_id, provider_alias, nonce, \
                 code_verifier, redirect_uri, interaction_id, return_to, expires_at \
             ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             RETURNING {STATE_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(&state.state_hash)
            .bind(state.org_id)
            .bind(state.provider_id)
            .bind(&state.provider_alias)
            .bind(&state.nonce)
            .bind(&state.code_verifier)
            .bind(&state.redirect_uri)
            .bind(state.interaction_id)
            .bind(&state.return_to)
            .bind(state.expires_at)
            .fetch_one(&self.pool)
            .await
            .map_err(db_err)?;
        broker_state_from_row(&row)
    }

    async fn consume(
        &self,
        state_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<BrokerAuthState>, Error> {
        let sql = format!(
            "UPDATE hekatekey_broker_auth_states \
             SET consumed_at = $2 \
             WHERE state_hash = $1 AND consumed_at IS NULL AND expires_at > $2 \
             RETURNING {STATE_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(state_hash)
            .bind(now)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(broker_state_from_row).transpose()
    }

    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let res = sqlx::query("DELETE FROM hekatekey_broker_auth_states WHERE expires_at < $1")
            .bind(before)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(res.rows_affected())
    }
}

// ── PgBrokerFederatedIdentityStore ───────────────────────────────────────

#[derive(Clone)]
pub struct PgBrokerFederatedIdentityStore {
    pool: PgPool,
    table: &'static str,
    /// The table of the providers the links are to.
    providers: &'static str,
}

impl PgBrokerFederatedIdentityStore {
    /// Links to OpenID Connect providers.
    pub fn new(pool: PgPool) -> Self {
        Self {
            pool,
            table: "hekatekey_broker_federated_identities",
            providers: "hekatekey_identity_providers",
        }
    }

    /// Links to SAML providers.
    pub fn saml(pool: PgPool) -> Self {
        Self {
            pool,
            table: "hekatekey_saml_federated_identities",
            providers: "hekatekey_saml_identity_providers",
        }
    }
}

fn link_from_row(row: &sqlx::postgres::PgRow) -> Result<FederatedIdentityLink, Error> {
    Ok(FederatedIdentityLink {
        id: row.try_get("id").map_err(db_err)?,
        account_id: row.try_get("account_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        provider_id: row.try_get("provider_id").map_err(db_err)?,
        external_subject: row.try_get("external_subject").map_err(db_err)?,
        external_email: row.try_get("external_email").map_err(db_err)?,
        linked_at: row.try_get("linked_at").map_err(db_err)?,
    })
}

const LINK_COLUMNS: &str =
    "id, account_id, org_id, provider_id, external_subject, external_email, linked_at";

#[async_trait]
impl FederatedIdentityStore for PgBrokerFederatedIdentityStore {
    async fn find_by_subject(
        &self,
        provider_id: Uuid,
        external_subject: &str,
    ) -> Result<Option<FederatedIdentityLink>, Error> {
        let table = self.table;
        let sql = format!(
            "SELECT {LINK_COLUMNS} FROM {table} \
             WHERE provider_id = $1 AND external_subject = $2"
        );
        let row = sqlx::query(&sql)
            .bind(provider_id)
            .bind(external_subject)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        row.as_ref().map(link_from_row).transpose()
    }

    async fn list_for_account(
        &self,
        org_id: Uuid,
        account_id: Uuid,
    ) -> Result<Vec<FederatedIdentityLink>, Error> {
        let table = self.table;
        let sql = format!(
            "SELECT {LINK_COLUMNS} FROM {table} \
             WHERE org_id = $1 AND account_id = $2 ORDER BY linked_at ASC"
        );
        let rows = sqlx::query(&sql)
            .bind(org_id)
            .bind(account_id)
            .fetch_all(&self.pool)
            .await
            .map_err(db_err)?;
        rows.iter().map(link_from_row).collect()
    }

    async fn link(
        &self,
        account_id: Uuid,
        org_id: Uuid,
        provider: ProviderVersion,
        external_subject: &str,
        external_email: Option<&str>,
    ) -> Result<Option<FederatedIdentityLink>, Error> {
        let id = Uuid::now_v7();
        let (table, providers) = (self.table, self.providers);
        // The lock waits for a change of the provider under way.
        let sql = format!(
            "INSERT INTO {table} AS links \
                 (id, account_id, org_id, provider_id, external_subject, external_email) \
             SELECT $1, $2, $3, provider.id, $5, $6 FROM {providers} provider \
              WHERE provider.id = $4 AND provider.updated_at = $7 FOR SHARE OF provider \
             ON CONFLICT (provider_id, external_subject) \
             DO UPDATE SET external_email = COALESCE(EXCLUDED.external_email, links.external_email) \
             RETURNING {LINK_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .bind(account_id)
            .bind(org_id)
            .bind(provider.id)
            .bind(external_subject)
            .bind(external_email)
            .bind(provider.updated_at)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| memberships::required(e, account_id))?;
        row.as_ref().map(link_from_row).transpose()
    }

    async fn rename_subject(
        &self,
        provider: ProviderVersion,
        from: &str,
        to: &str,
    ) -> Result<Option<RenamedLink>, Error> {
        let (table, providers) = (self.table, self.providers);
        // The lock waits for a change of the provider under way.
        let as_read = format!(
            "WITH provider AS MATERIALIZED (SELECT id FROM {providers} \
                 WHERE id = $1 AND updated_at = $4 FOR SHARE)"
        );
        let sql = format!(
            "{as_read} UPDATE {table} SET external_subject = $3 FROM provider \
             WHERE provider_id = provider.id AND external_subject = $2 \
               AND NOT EXISTS (SELECT 1 FROM {table} \
                               WHERE provider_id = $1 AND external_subject = $3) \
             RETURNING account_id"
        );
        let renamed = sqlx::query_scalar(&sql)
            .bind(provider.id)
            .bind(from)
            .bind(to)
            .bind(provider.updated_at)
            .fetch_optional(&self.pool)
            .await;
        let renamed = match renamed {
            Ok(renamed) => renamed,
            // The subject was linked meanwhile.
            Err(sqlx::Error::Database(db)) if db.is_unique_violation() => None,
            Err(e) => return Err(db_err(e)),
        };
        if let Some(account_id) = renamed {
            return Ok(Some(RenamedLink {
                account_id,
                removed: false,
            }));
        }
        let sql = format!(
            "{as_read} DELETE FROM {table} USING provider \
             WHERE provider_id = provider.id AND external_subject = $2 \
               AND EXISTS (SELECT 1 FROM {table} \
                           WHERE provider_id = $1 AND external_subject = $3) \
             RETURNING account_id"
        );
        let removed = sqlx::query_scalar(&sql)
            .bind(provider.id)
            .bind(from)
            .bind(to)
            .bind(provider.updated_at)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(removed.map(|account_id| RenamedLink {
            account_id,
            removed: true,
        }))
    }

    async fn unlink(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<bool, Error> {
        let table = self.table;
        let sql = format!(
            "DELETE FROM {table} WHERE org_id = $1 AND account_id = $2 AND provider_id = $3"
        );
        let res = sqlx::query(&sql)
            .bind(org_id)
            .bind(account_id)
            .bind(provider_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(res.rows_affected() > 0)
    }
}

// ── PgBrokerTokenStore ───────────────────────────────────────────────────

#[derive(Clone)]
pub struct PgBrokerTokenStore {
    pool: PgPool,
}

impl PgBrokerTokenStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

#[async_trait]
impl BrokerTokenStore for PgBrokerTokenStore {
    async fn put(
        &self,
        provider: ProviderVersion,
        link_id: Uuid,
        sealed: &SealedPrivateKey,
    ) -> Result<bool, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        // The provider before its link, as an update that drops links.
        let keeps = sqlx::query(
            "SELECT 1 FROM hekatekey_identity_providers provider \
               JOIN hekatekey_broker_federated_identities link \
                 ON link.provider_id = provider.id \
              WHERE link.id = $1 AND provider.id = $2 AND provider.updated_at = $3 \
                AND provider.settings ->> 'storeTokens' = 'true' \
                FOR SHARE OF provider",
        )
        .bind(link_id)
        .bind(provider.id)
        .bind(provider.updated_at)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if keeps.is_none() {
            return Ok(false);
        }
        let written = sqlx::query(
            "INSERT INTO hekatekey_broker_tokens \
                 (link_id, revision, kek_id, wrapped_dek, dek_nonce, ciphertext, nonce) \
             SELECT id, gen_random_uuid(), $2, $3, $4, $5, $6 \
               FROM hekatekey_broker_federated_identities WHERE id = $1 FOR KEY SHARE \
             ON CONFLICT (link_id) DO UPDATE SET \
                 revision = EXCLUDED.revision, refreshing_until = NULL, \
                 refresh_failed_until = NULL, \
                 kek_id = EXCLUDED.kek_id, \
                 wrapped_dek = EXCLUDED.wrapped_dek, dek_nonce = EXCLUDED.dek_nonce, \
                 ciphertext = EXCLUDED.ciphertext, nonce = EXCLUDED.nonce, updated_at = now()",
        )
        .bind(link_id)
        .bind(&sealed.kek_id)
        .bind(&sealed.wrapped_dek)
        .bind(&sealed.dek_nonce)
        .bind(&sealed.ciphertext)
        .bind(&sealed.nonce)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        tx.commit().await.map_err(db_err)?;
        Ok(written.rows_affected() > 0)
    }

    async fn get(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<StoredBrokerToken>, Error> {
        let row = sqlx::query(
            "SELECT t.link_id, t.revision, t.refresh_failed_until, t.kek_id, t.wrapped_dek, t.dek_nonce, \
                    t.ciphertext, t.nonce \
               FROM hekatekey_broker_tokens t \
               JOIN hekatekey_broker_federated_identities l ON l.id = t.link_id \
              WHERE l.org_id = $1 AND l.account_id = $2 AND l.provider_id = $3 \
              ORDER BY t.updated_at DESC, t.link_id LIMIT 1",
        )
        .bind(org_id)
        .bind(account_id)
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some(StoredBrokerToken {
            link_id: row.try_get("link_id").map_err(db_err)?,
            revision: row.try_get("revision").map_err(db_err)?,
            refresh_failed_until: row.try_get("refresh_failed_until").map_err(db_err)?,
            sealed: SealedPrivateKey {
                kek_id: row.try_get("kek_id").map_err(db_err)?,
                wrapped_dek: row.try_get("wrapped_dek").map_err(db_err)?,
                dek_nonce: row.try_get("dek_nonce").map_err(db_err)?,
                ciphertext: row.try_get("ciphertext").map_err(db_err)?,
                nonce: row.try_get("nonce").map_err(db_err)?,
            },
        }))
    }

    async fn replace(
        &self,
        link_id: Uuid,
        revision: Uuid,
        sealed: &SealedPrivateKey,
    ) -> Result<bool, Error> {
        let written = sqlx::query(
            "UPDATE hekatekey_broker_tokens SET \
                 revision = gen_random_uuid(), refreshing_until = NULL, \
                 refresh_failed_until = NULL, \
                 kek_id = $3, wrapped_dek = $4, dek_nonce = $5, \
                 ciphertext = $6, nonce = $7, updated_at = now() \
             WHERE link_id = $1 AND revision = $2",
        )
        .bind(link_id)
        .bind(revision)
        .bind(&sealed.kek_id)
        .bind(&sealed.wrapped_dek)
        .bind(&sealed.dek_nonce)
        .bind(&sealed.ciphertext)
        .bind(&sealed.nonce)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(written.rows_affected() > 0)
    }

    async fn claim_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        now: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let claimed = sqlx::query(
            "UPDATE hekatekey_broker_tokens SET refreshing_until = $4 \
             WHERE link_id = $1 AND revision = $2 \
               AND (refreshing_until IS NULL OR refreshing_until <= $3) \
               AND (refresh_failed_until IS NULL OR refresh_failed_until <= $3)",
        )
        .bind(link_id)
        .bind(revision)
        .bind(now)
        .bind(until)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(claimed.rows_affected() > 0)
    }

    async fn fail_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        until: DateTime<Utc>,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_broker_tokens \
                SET refreshing_until = NULL, refresh_failed_until = $3 \
              WHERE link_id = $1 AND revision = $2",
        )
        .bind(link_id)
        .bind(revision)
        .bind(until)
        .execute(&self.pool)
        .await
        .map(|_| ())
        .map_err(db_err)
    }
}
