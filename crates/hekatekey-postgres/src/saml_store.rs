//! PostgreSQL storage for SAML 2.0 Identity Providers (SP broker),
//! SAML 2.0 Service Providers (IdP clients), single-use `InResponseTo` /
//! assertion `ID` replay tracking, and the SAML signing keys.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::keycloak_admin_roles::{BROKER, REALM_MANAGEMENT};
use hekatekey_identity::saml::keys::{
    activation_step, retirement_step, KeyStep, NewSamlSigningKey, RealmSamlKey, SamlSigningKey,
};
use hekatekey_identity::saml::models::{
    MetadataUpdate, NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord,
    SamlIdentityProvider, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::name_id::persistent_attribute;
use hekatekey_identity::saml::store::{
    KeyStepOutcome, NewSamlParticipant, SamlNameIdStore, SamlParticipant, SamlProviderStore,
    SamlRequestStore, SamlServiceProviderStore, SamlSessionStore, SamlSigningKeyStore,
};
use hekatekey_identity::signing_key::{SealedPrivateKey, SigningKeyState};
use serde::Serialize;
use sqlx::{PgConnection, PgExecutor, PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::broker_store::check_alias;
use crate::keycloak_store::lock_client_names;

/// SAML 2.0 schema migrations. Run idempotently by `schema::migrate`.
pub const MIGRATIONS: &str = r#"
-- Upstream SAML 2.0 Identity Providers configured per organization (SP mode).
CREATE TABLE IF NOT EXISTS hekatekey_saml_identity_providers (
    id                      UUID        PRIMARY KEY,
    org_id                  UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    alias                   TEXT        NOT NULL,
    display_name            TEXT        NOT NULL,
    entity_id               TEXT        NOT NULL,
    sso_url                 TEXT        NOT NULL,
    x509_cert_pem           TEXT        NOT NULL,
    name_id_format          TEXT        NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    want_assertions_signed  BOOLEAN     NOT NULL DEFAULT true,
    enabled                 BOOLEAN     NOT NULL DEFAULT true,
    jit_provisioning        BOOLEAN     NOT NULL DEFAULT true,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, alias)
);

CREATE INDEX IF NOT EXISTS hekatekey_hekatekey_saml_identity_providers_org_idx
    ON hekatekey_saml_identity_providers (org_id);

-- Downstream SAML 2.0 Service Providers configured per organization (IdP mode).
CREATE TABLE IF NOT EXISTS hekatekey_saml_service_providers (
    id                  UUID        PRIMARY KEY,
    org_id              UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    entity_id           TEXT        NOT NULL,
    acs_url             TEXT        NOT NULL,
    slo_url             TEXT,
    sp_x509_cert_pem    TEXT,
    sign_response       BOOLEAN     NOT NULL DEFAULT true,
    sign_assertion      BOOLEAN     NOT NULL DEFAULT true,
    name_id_format      TEXT        NOT NULL DEFAULT 'urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress',
    enabled             BOOLEAN     NOT NULL DEFAULT true,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, entity_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_hekatekey_saml_service_providers_org_idx
    ON hekatekey_saml_service_providers (org_id);

-- Single-use InResponseTo AuthnRequest state and assertion ID replay cache.
CREATE TABLE IF NOT EXISTS hekatekey_saml_auth_requests (
    request_id      TEXT        PRIMARY KEY,
    kind            TEXT        NOT NULL DEFAULT 'authn_request',
    org_id          UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    provider_id     UUID        NOT NULL REFERENCES hekatekey_saml_identity_providers (id) ON DELETE CASCADE,
    relay_state     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS hekatekey_hekatekey_saml_auth_requests_expires_idx
    ON hekatekey_saml_auth_requests (expires_at);
"#;

/// The deployment's SAML signing keys, and every certificate an upstream
/// identity provider may sign with instead of one.
pub const SIGNING_KEY_MIGRATIONS: &str = r#"
-- SAML signing keys (RSA), apart from the access-token keys. The private half
-- is sealed like a token signing key's and destroyed when the key stops
-- signing. The certificate is kept as it was made: Service Providers compare it.
CREATE TABLE IF NOT EXISTS hekatekey_saml_signing_keys (
    kid                 TEXT        PRIMARY KEY,
    state               TEXT        NOT NULL CHECK (state IN ('next', 'active', 'retiring', 'retired')),
    certificate_pem     TEXT        NOT NULL,
    kek_id              TEXT,
    wrapped_dek         BYTEA,
    dek_nonce           BYTEA,
    private_ciphertext  BYTEA,
    private_nonce       BYTEA,
    created_at          TIMESTAMPTZ NOT NULL,
    activated_at        TIMESTAMPTZ,
    retired_at          TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_saml_signing_keys_one_active_idx
    ON hekatekey_saml_signing_keys (state) WHERE state = 'active';

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_saml_signing_keys_one_next_idx
    ON hekatekey_saml_signing_keys (state) WHERE state = 'next';

-- The first statement only matters when the bundle runs again: the UPDATE
-- names a column the last one dropped.
ALTER TABLE hekatekey_saml_identity_providers ADD COLUMN IF NOT EXISTS x509_cert_pem TEXT;

ALTER TABLE hekatekey_saml_identity_providers ADD COLUMN IF NOT EXISTS x509_certs_pem TEXT[];

UPDATE hekatekey_saml_identity_providers
    SET x509_certs_pem = ARRAY[x509_cert_pem] WHERE x509_certs_pem IS NULL;

ALTER TABLE hekatekey_saml_identity_providers ALTER COLUMN x509_certs_pem SET NOT NULL;

ALTER TABLE hekatekey_saml_identity_providers DROP COLUMN x509_cert_pem;
"#;

/// What an administrator decides about a SAML identity provider, where its
/// metadata comes from, and the application's request a sign-in is for.
pub const PROVIDER_MIGRATIONS: &str = r#"
ALTER TABLE hekatekey_saml_identity_providers
    ADD COLUMN IF NOT EXISTS settings JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE hekatekey_saml_identity_providers
    ADD COLUMN IF NOT EXISTS metadata_valid_until TIMESTAMPTZ;

ALTER TABLE hekatekey_saml_identity_providers
    ADD COLUMN IF NOT EXISTS metadata_refresh_at TIMESTAMPTZ;

ALTER TABLE hekatekey_saml_identity_providers
    ADD COLUMN IF NOT EXISTS metadata_signed BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE hekatekey_saml_auth_requests
    ADD COLUMN IF NOT EXISTS interaction_id UUID;

ALTER TABLE hekatekey_saml_auth_requests
    ADD COLUMN IF NOT EXISTS authenticated_since TIMESTAMPTZ;

-- Accounts linked to a SAML provider's subjects, gone with the provider.
CREATE TABLE IF NOT EXISTS hekatekey_saml_federated_identities (
    id                UUID        PRIMARY KEY,
    account_id        UUID        NOT NULL REFERENCES hekatekey_users (user_id) ON DELETE CASCADE,
    org_id            UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    provider_id       UUID        NOT NULL REFERENCES hekatekey_saml_identity_providers (id) ON DELETE CASCADE,
    external_subject  TEXT        NOT NULL,
    external_email    TEXT,
    linked_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (provider_id, external_subject)
);

CREATE INDEX IF NOT EXISTS hekatekey_saml_federated_identities_account_idx
    ON hekatekey_saml_federated_identities (org_id, account_id);
"#;

pub(crate) const PROVIDER_VERSION: &str = "0025_saml_providers";

/// Organizations with links under a name that is both a SAML provider's
/// entity id and a trusted JWT grant issuer: whose links they are, nothing
/// tells.
pub async fn ambiguous_links(conn: &mut PgConnection) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT p.org_id, p.entity_id FROM hekatekey_saml_identity_providers p \
           JOIN hekatekey_settings s ON s.org_id = p.org_id \
          WHERE s.document -> 'jwtBearerIssuers' \
                @> jsonb_build_array(jsonb_build_object('issuer', p.entity_id)) \
            AND EXISTS (SELECT 1 FROM hekatekey_federated_identities f \
                         WHERE f.org_id = p.org_id AND f.issuer = p.entity_id) \
          ORDER BY p.org_id, p.entity_id",
    )
    .fetch_all(conn)
    .await
}

/// The rest of [`PROVIDER_VERSION`], the first time only: the links of SAML
/// providers were among those of the JWT grant issuers, under the entity id,
/// and leave them. A platform operator's is dropped.
pub(crate) async fn separate_links(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::query(
        "INSERT INTO hekatekey_saml_federated_identities \
             (id, account_id, org_id, provider_id, external_subject, linked_at) \
         SELECT gen_random_uuid(), f.user_id, f.org_id, p.id, f.subject, f.created_at \
           FROM hekatekey_federated_identities f \
           JOIN hekatekey_saml_identity_providers p \
             ON p.org_id = f.org_id AND p.entity_id = f.issuer \
          WHERE NOT EXISTS \
                (SELECT 1 FROM hekatekey_platform_admins a WHERE a.user_id = f.user_id)",
    )
    .execute(&mut *conn)
    .await?;
    sqlx::query(
        "DELETE FROM hekatekey_federated_identities f \
          USING hekatekey_saml_identity_providers p \
          WHERE p.org_id = f.org_id AND p.entity_id = f.issuer",
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// What Keycloak's SAML clients need beyond a URL and a certificate.
pub const CLIENT_MIGRATIONS: &str = r#"
ALTER TABLE hekatekey_saml_service_providers
    ADD COLUMN IF NOT EXISTS settings JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE UNIQUE INDEX IF NOT EXISTS hekatekey_saml_service_providers_url_name_idx
    ON hekatekey_saml_service_providers (org_id, (settings ->> 'idpInitiatedUrlName'))
    WHERE settings ->> 'idpInitiatedUrlName' IS NOT NULL;

-- A client role is an OAuth client's or, as saml:<id>, a SAML client's, and
-- goes with either.
ALTER TABLE hekatekey_keycloak_roles
    DROP CONSTRAINT IF EXISTS hekatekey_keycloak_roles_client_id_fkey;

ALTER TABLE hekatekey_keycloak_roles
    ADD COLUMN IF NOT EXISTS oauth_client_id TEXT
    GENERATED ALWAYS AS (CASE WHEN client_id LIKE 'saml:%' THEN NULL ELSE client_id END) STORED
    REFERENCES hekatekey_oauth_clients (client_id) ON DELETE CASCADE;

ALTER TABLE hekatekey_keycloak_roles
    ADD COLUMN IF NOT EXISTS saml_client_id UUID
    GENERATED ALWAYS AS (CASE WHEN client_id LIKE 'saml:%' THEN substr(client_id, 6)::uuid END) STORED
    REFERENCES hekatekey_saml_service_providers (id) ON DELETE CASCADE;

-- Service Providers signed in to through a session. No foreign key to
-- sessions: one deleted with its account must still be noticed as ended.
CREATE TABLE IF NOT EXISTS hekatekey_saml_session_participants (
    participant_id   UUID        PRIMARY KEY,
    session_id       UUID        NOT NULL,
    org_id           UUID        NOT NULL REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    user_id          UUID        NOT NULL,
    sp_id            UUID        NOT NULL REFERENCES hekatekey_saml_service_providers (id) ON DELETE CASCADE,
    idp_entity_id    TEXT        NOT NULL,
    session_index    TEXT        NOT NULL,
    name_id          TEXT        NOT NULL,
    name_id_format   TEXT        NOT NULL,
    attempts         INTEGER     NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until      TIMESTAMPTZ,
    last_error       TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at      TIMESTAMPTZ,
    UNIQUE (session_id, sp_id)
);

CREATE INDEX IF NOT EXISTS hekatekey_saml_session_participants_index_idx
    ON hekatekey_saml_session_participants (sp_id, session_index);

CREATE INDEX IF NOT EXISTS hekatekey_saml_session_participants_due_idx
    ON hekatekey_saml_session_participants (next_attempt_at) WHERE finished_at IS NULL;

-- The key a realm brought from Keycloak, sealed like the deployment's.
CREATE TABLE IF NOT EXISTS hekatekey_saml_realm_keys (
    org_id              UUID        PRIMARY KEY REFERENCES hekatekey_organizations (org_id) ON DELETE CASCADE,
    kid                 TEXT        NOT NULL,
    certificate_pem     TEXT        NOT NULL,
    kek_id              TEXT        NOT NULL,
    wrapped_dek         BYTEA       NOT NULL,
    dek_nonce           BYTEA       NOT NULL,
    private_ciphertext  BYTEA       NOT NULL,
    private_nonce       BYTEA       NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL
)
"#;

/// Serializes changes of the SAML signing keys — distinct from every other
/// lock key.
const SAML_KEY_LOCK_KEY: i64 = 0x5341_4d4c_4b45_5953;

const KEY_COLUMNS: &str = "kid, state, certificate_pem, created_at, activated_at, retired_at";

const KIND_AUTHN_REQUEST: &str = "authn_request";
const KIND_ASSERTION_REPLAY: &str = "assertion_replay";

#[derive(Clone)]
pub struct PgSamlStore {
    pool: PgPool,
}

impl PgSamlStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

fn db_err(e: sqlx::Error) -> Error {
    if let sqlx::Error::Database(ref db) = e {
        if db.code().as_deref() == Some("23505") {
            return Error::bad_request(format!("already exists: {}", db.message()));
        }
        if db.code().as_deref() == Some("23503") {
            return Error::NotFound {
                entity: "saml",
                id: db.message().to_string(),
            };
        }
    }
    Error::Database(e.to_string())
}

fn idp_from_row(row: &sqlx::postgres::PgRow) -> Result<SamlIdentityProvider, Error> {
    Ok(SamlIdentityProvider {
        id: row.try_get("id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        alias: row.try_get("alias").map_err(db_err)?,
        display_name: row.try_get("display_name").map_err(db_err)?,
        entity_id: row.try_get("entity_id").map_err(db_err)?,
        sso_url: row.try_get("sso_url").map_err(db_err)?,
        x509_certs_pem: row.try_get("x509_certs_pem").map_err(db_err)?,
        name_id_format: row.try_get("name_id_format").map_err(db_err)?,
        want_assertions_signed: row.try_get("want_assertions_signed").map_err(db_err)?,
        enabled: row.try_get("enabled").map_err(db_err)?,
        jit_provisioning: row.try_get("jit_provisioning").map_err(db_err)?,
        settings: serde_json::from_value(row.try_get("settings").map_err(db_err)?)
            .map_err(|e| Error::Database(format!("SAML provider settings: {e}")))?,
        metadata_valid_until: row.try_get("metadata_valid_until").map_err(db_err)?,
        metadata_signed: row.try_get("metadata_signed").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
    })
}

fn sp_from_row(row: &sqlx::postgres::PgRow) -> Result<SamlServiceProvider, Error> {
    Ok(SamlServiceProvider {
        id: row.try_get("id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        entity_id: row.try_get("entity_id").map_err(db_err)?,
        acs_url: row.try_get("acs_url").map_err(db_err)?,
        slo_url: row.try_get("slo_url").map_err(db_err)?,
        sp_x509_cert_pem: row.try_get("sp_x509_cert_pem").map_err(db_err)?,
        sign_response: row.try_get("sign_response").map_err(db_err)?,
        sign_assertion: row.try_get("sign_assertion").map_err(db_err)?,
        name_id_format: row.try_get("name_id_format").map_err(db_err)?,
        enabled: row.try_get("enabled").map_err(db_err)?,
        settings: serde_json::from_value(row.try_get("settings").map_err(db_err)?)
            .map_err(|e| Error::Database(format!("SAML client settings: {e}")))?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
    })
}

fn settings_json(settings: &impl Serialize) -> Result<serde_json::Value, Error> {
    serde_json::to_value(settings).map_err(|e| Error::Internal(format!("SAML settings: {e}")))
}

fn participant_from_row(row: &sqlx::postgres::PgRow) -> Result<SamlParticipant, Error> {
    Ok(SamlParticipant {
        id: row.try_get("participant_id").map_err(db_err)?,
        participant: NewSamlParticipant {
            session_id: row.try_get("session_id").map_err(db_err)?,
            org_id: row.try_get("org_id").map_err(db_err)?,
            user_id: row.try_get("user_id").map_err(db_err)?,
            sp_id: row.try_get("sp_id").map_err(db_err)?,
            idp_entity_id: row.try_get("idp_entity_id").map_err(db_err)?,
            session_index: row.try_get("session_index").map_err(db_err)?,
            name_id: row.try_get("name_id").map_err(db_err)?,
            name_id_format: row.try_get("name_id_format").map_err(db_err)?,
        },
        attempts: row.try_get("attempts").map_err(db_err)?,
    })
}

fn req_from_row(row: &sqlx::postgres::PgRow) -> Result<SamlAuthRequestRecord, Error> {
    Ok(SamlAuthRequestRecord {
        request_id: row.try_get("request_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        provider_id: row.try_get("provider_id").map_err(db_err)?,
        relay_state: row.try_get("relay_state").map_err(db_err)?,
        interaction_id: row.try_get("interaction_id").map_err(db_err)?,
        authenticated_since: row.try_get("authenticated_since").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        consumed_at: row.try_get("consumed_at").map_err(db_err)?,
    })
}

/// Create an identity provider in the caller's transaction.
pub(crate) async fn insert_provider(
    tx: &mut Transaction<'_, Postgres>,
    input: &NewSamlIdentityProvider,
) -> Result<SamlIdentityProvider, Error> {
    let id = Uuid::now_v7();
    let now = Utc::now();
    check_alias(tx, input.org_id, &input.alias).await?;
    let row = sqlx::query(
        "INSERT INTO hekatekey_saml_identity_providers \
            (id, org_id, alias, display_name, entity_id, sso_url, x509_certs_pem, \
             name_id_format, want_assertions_signed, enabled, jit_provisioning, \
             created_at, updated_at, settings, metadata_valid_until, metadata_refresh_at, \
             metadata_signed) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12, $13, $14, $15, $16) \
         RETURNING *",
    )
    .bind(id)
    .bind(input.org_id)
    .bind(&input.alias)
    .bind(&input.display_name)
    .bind(&input.entity_id)
    .bind(&input.sso_url)
    .bind(&input.x509_certs_pem)
    .bind(&input.name_id_format)
    .bind(input.want_assertions_signed)
    .bind(input.enabled)
    .bind(input.jit_provisioning)
    .bind(now)
    .bind(settings_json(&input.settings)?)
    .bind(input.metadata_valid_until)
    .bind(input.metadata_refresh_at)
    .bind(input.metadata_signed)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    idp_from_row(&row)
}

#[async_trait]
impl SamlProviderStore for PgSamlStore {
    async fn create_provider(
        &self,
        input: &NewSamlIdentityProvider,
    ) -> Result<SamlIdentityProvider, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let created = insert_provider(&mut tx, input).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(created)
    }

    async fn get_provider(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let row = sqlx::query(
            "SELECT * FROM hekatekey_saml_identity_providers WHERE org_id = $1 AND id = $2",
        )
        .bind(org_id)
        .bind(provider_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(idp_from_row).transpose()
    }

    async fn get_provider_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let row = sqlx::query(
            "SELECT * FROM hekatekey_saml_identity_providers WHERE org_id = $1 AND alias = lower($2)",
        )
        .bind(org_id)
        .bind(alias)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(idp_from_row).transpose()
    }

    async fn list_providers(&self, org_id: Uuid) -> Result<Vec<SamlIdentityProvider>, Error> {
        let rows = sqlx::query(
            "SELECT * FROM hekatekey_saml_identity_providers WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(idp_from_row).collect()
    }

    async fn update_provider(
        &self,
        provider: &SamlIdentityProvider,
        input: &UpdateSamlIdentityProvider,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let row = sqlx::query(
            "UPDATE hekatekey_saml_identity_providers \
                SET display_name = $3, entity_id = $4, sso_url = $5, x509_certs_pem = $6, \
                    name_id_format = $7, want_assertions_signed = $8, enabled = $9, \
                    jit_provisioning = $10, settings = $11, metadata_valid_until = $12, \
                    metadata_refresh_at = $13, metadata_signed = $14, \
                    updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond') \
              WHERE id = $1 AND updated_at = $2 \
             RETURNING *",
        )
        .bind(provider.id)
        .bind(provider.updated_at)
        .bind(&input.display_name)
        .bind(&input.entity_id)
        .bind(&input.sso_url)
        .bind(&input.x509_certs_pem)
        .bind(&input.name_id_format)
        .bind(input.want_assertions_signed)
        .bind(input.enabled)
        .bind(input.jit_provisioning)
        .bind(settings_json(&input.settings)?)
        .bind(input.metadata_valid_until)
        .bind(input.metadata_refresh_at)
        .bind(input.metadata_signed)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?;
        if row.is_some() && !input.keeps_subjects(provider) {
            sqlx::query("DELETE FROM hekatekey_saml_federated_identities WHERE provider_id = $1")
                .bind(provider.id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        row.as_ref().map(idp_from_row).transpose()
    }

    async fn delete_provider(&self, org_id: Uuid, provider_id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query(
            "DELETE FROM hekatekey_saml_identity_providers WHERE org_id = $1 AND id = $2",
        )
        .bind(org_id)
        .bind(provider_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    async fn claim_metadata_refresh(
        &self,
        provider_id: Uuid,
        now: DateTime<Utc>,
        next: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_saml_identity_providers SET metadata_refresh_at = $3 \
              WHERE id = $1 AND metadata_refresh_at <= $2",
        )
        .bind(provider_id)
        .bind(now)
        .bind(next)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }

    async fn update_metadata(
        &self,
        provider: &SamlIdentityProvider,
        update: &MetadataUpdate,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let row = sqlx::query(
            "UPDATE hekatekey_saml_identity_providers \
                SET sso_url = $3, x509_certs_pem = $4, metadata_valid_until = $5, \
                    metadata_refresh_at = $6, metadata_signed = $7, \
                    updated_at = GREATEST(clock_timestamp(), updated_at + interval '1 microsecond') \
              WHERE id = $1 AND updated_at = $2 \
             RETURNING *",
        )
        .bind(provider.id)
        .bind(provider.updated_at)
        .bind(&update.sso_url)
        .bind(&update.x509_certs_pem)
        .bind(update.valid_until)
        .bind(update.refresh_at)
        .bind(update.signed)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(idp_from_row).transpose()
    }
}

/// Refuse the name of an OAuth client, now or until the transaction ends.
async fn check_client_name(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    entity_id: &str,
) -> Result<(), Error> {
    lock_client_names(tx, org_id).await?;
    // The built-in clients may not have been needed yet.
    let taken = entity_id == REALM_MANAGEMENT
        || entity_id == BROKER
        || sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM hekatekey_keycloak_clients \
                            WHERE org_id = $1 AND keycloak_client_id = $2) \
                 OR EXISTS (SELECT 1 FROM hekatekey_oauth_clients c \
                            WHERE c.org_id = $1 AND c.client_id = $2 \
                              AND NOT EXISTS ( \
                                  SELECT 1 FROM hekatekey_keycloak_clients k \
                                   WHERE k.client_id = c.client_id \
                              ))",
        )
        .bind(org_id)
        .bind(entity_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(db_err)?;
    if taken {
        return Err(Error::bad_request(format!(
            "already exists: a client called {entity_id}"
        )));
    }
    Ok(())
}

/// [`SamlServiceProviderStore::create_service_provider`], in the caller's
/// transaction.
pub(crate) async fn insert_service_provider(
    tx: &mut Transaction<'_, Postgres>,
    input: &NewSamlServiceProvider,
) -> Result<SamlServiceProvider, Error> {
    check_client_name(tx, input.org_id, &input.entity_id).await?;
    let id = Uuid::now_v7();
    let now = Utc::now();
    let row = sqlx::query(
        "INSERT INTO hekatekey_saml_service_providers \
            (id, org_id, entity_id, acs_url, slo_url, sp_x509_cert_pem, \
             sign_response, sign_assertion, name_id_format, enabled, \
             created_at, updated_at, settings) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11, $12) \
         RETURNING *",
    )
    .bind(id)
    .bind(input.org_id)
    .bind(&input.entity_id)
    .bind(&input.acs_url)
    .bind(&input.slo_url)
    .bind(&input.sp_x509_cert_pem)
    .bind(input.sign_response)
    .bind(input.sign_assertion)
    .bind(&input.name_id_format)
    .bind(input.enabled)
    .bind(now)
    .bind(settings_json(&input.settings)?)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    sp_from_row(&row)
}

/// [`SamlServiceProviderStore::update_service_provider`], in the caller's
/// transaction.
pub(crate) async fn replace_service_provider(
    tx: &mut Transaction<'_, Postgres>,
    org_id: Uuid,
    client_id: Uuid,
    input: &UpdateSamlServiceProvider,
) -> Result<Option<SamlServiceProvider>, Error> {
    check_client_name(tx, org_id, &input.entity_id).await?;
    let now = Utc::now();
    let row = sqlx::query(
        "UPDATE hekatekey_saml_service_providers \
            SET entity_id = $3, acs_url = $4, slo_url = $5, sp_x509_cert_pem = $6, \
                sign_response = $7, sign_assertion = $8, name_id_format = $9, \
                enabled = $10, updated_at = $11, settings = $12 \
          WHERE org_id = $1 AND id = $2 \
         RETURNING *",
    )
    .bind(org_id)
    .bind(client_id)
    .bind(&input.entity_id)
    .bind(&input.acs_url)
    .bind(&input.slo_url)
    .bind(&input.sp_x509_cert_pem)
    .bind(input.sign_response)
    .bind(input.sign_assertion)
    .bind(&input.name_id_format)
    .bind(input.enabled)
    .bind(now)
    .bind(settings_json(&input.settings)?)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.as_ref().map(sp_from_row).transpose()
}

#[async_trait]
impl SamlServiceProviderStore for PgSamlStore {
    async fn create_service_provider(
        &self,
        input: &NewSamlServiceProvider,
    ) -> Result<SamlServiceProvider, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let created = insert_service_provider(&mut tx, input).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(created)
    }

    async fn get_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let row = sqlx::query(
            "SELECT * FROM hekatekey_saml_service_providers WHERE org_id = $1 AND id = $2",
        )
        .bind(org_id)
        .bind(client_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(sp_from_row).transpose()
    }

    async fn get_service_provider_by_entity_id(
        &self,
        org_id: Uuid,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let row = sqlx::query(
            "SELECT * FROM hekatekey_saml_service_providers WHERE org_id = $1 AND entity_id = $2",
        )
        .bind(org_id)
        .bind(entity_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(sp_from_row).transpose()
    }

    async fn get_service_provider_by_url_name(
        &self,
        org_id: Uuid,
        url_name: &str,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let row = sqlx::query(
            "SELECT * FROM hekatekey_saml_service_providers \
             WHERE org_id = $1 AND settings ->> 'idpInitiatedUrlName' = $2",
        )
        .bind(org_id)
        .bind(url_name)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(sp_from_row).transpose()
    }

    async fn list_service_providers(
        &self,
        org_id: Uuid,
    ) -> Result<Vec<SamlServiceProvider>, Error> {
        let rows = sqlx::query(
            "SELECT * FROM hekatekey_saml_service_providers WHERE org_id = $1 ORDER BY created_at DESC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(sp_from_row).collect()
    }

    async fn update_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        input: &UpdateSamlServiceProvider,
    ) -> Result<Option<SamlServiceProvider>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        let updated = replace_service_provider(&mut tx, org_id, client_id, input).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(updated)
    }

    async fn delete_service_provider(&self, org_id: Uuid, client_id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query(
            "DELETE FROM hekatekey_saml_service_providers WHERE org_id = $1 AND id = $2",
        )
        .bind(org_id)
        .bind(client_id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }
}

#[async_trait]
impl SamlRequestStore for PgSamlStore {
    async fn store_auth_request(&self, record: &SamlAuthRequestRecord) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_saml_auth_requests \
                (request_id, kind, org_id, provider_id, relay_state, created_at, expires_at, \
                 interaction_id, authenticated_since) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(&record.request_id)
        .bind(KIND_AUTHN_REQUEST)
        .bind(record.org_id)
        .bind(record.provider_id)
        .bind(&record.relay_state)
        .bind(record.created_at)
        .bind(record.expires_at)
        .bind(record.interaction_id)
        .bind(record.authenticated_since)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn consume_auth_request(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        request_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SamlAuthRequestRecord>, Error> {
        let row = sqlx::query(
            "UPDATE hekatekey_saml_auth_requests \
                SET consumed_at = $4 \
              WHERE request_id = $1 \
                AND kind = $5 \
                AND org_id = $2 \
                AND provider_id = $3 \
                AND consumed_at IS NULL \
                AND expires_at > $4 \
             RETURNING *",
        )
        .bind(request_id)
        .bind(org_id)
        .bind(provider_id)
        .bind(now)
        .bind(KIND_AUTHN_REQUEST)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(req_from_row).transpose()
    }

    async fn record_assertion_id(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        assertion_id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error> {
        let now = Utc::now();
        let key = format!("assertion:{}:{assertion_id}", provider_id.simple());
        let result = sqlx::query(
            "INSERT INTO hekatekey_saml_auth_requests \
                (request_id, kind, org_id, provider_id, created_at, expires_at, consumed_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $5) \
             ON CONFLICT (request_id) DO UPDATE \
                SET created_at = EXCLUDED.created_at, \
                    expires_at = EXCLUDED.expires_at, \
                    consumed_at = EXCLUDED.consumed_at \
              WHERE hekatekey_saml_auth_requests.expires_at <= $5",
        )
        .bind(&key)
        .bind(KIND_ASSERTION_REPLAY)
        .bind(org_id)
        .bind(provider_id)
        .bind(now)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn purge_expired_requests(&self, now: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_saml_auth_requests WHERE expires_at <= $1")
            .bind(now)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}

fn key_from_row(row: &sqlx::postgres::PgRow) -> Result<SamlSigningKey, Error> {
    let state: String = row.try_get("state").map_err(db_err)?;
    Ok(SamlSigningKey {
        kid: row.try_get("kid").map_err(db_err)?,
        state: SigningKeyState::parse(&state)
            .ok_or_else(|| Error::Internal(format!("SAML signing key with state {state:?}")))?,
        certificate_pem: row.try_get("certificate_pem").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        activated_at: row.try_get("activated_at").map_err(db_err)?,
        retired_at: row.try_get("retired_at").map_err(db_err)?,
    })
}

/// The key in `state`, of which there is at most one.
async fn key_in(
    tx: &mut Transaction<'_, Postgres>,
    state: SigningKeyState,
) -> Result<Option<SamlSigningKey>, Error> {
    let row = sqlx::query(&format!(
        "SELECT {KEY_COLUMNS} FROM hekatekey_saml_signing_keys WHERE state = $1"
    ))
    .bind(state.as_str())
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    row.as_ref().map(key_from_row).transpose()
}

fn sealed_from_row(row: &sqlx::postgres::PgRow) -> Result<SealedPrivateKey, Error> {
    Ok(SealedPrivateKey {
        kek_id: row.try_get("kek_id").map_err(db_err)?,
        wrapped_dek: row.try_get("wrapped_dek").map_err(db_err)?,
        dek_nonce: row.try_get("dek_nonce").map_err(db_err)?,
        ciphertext: row.try_get("private_ciphertext").map_err(db_err)?,
        nonce: row.try_get("private_nonce").map_err(db_err)?,
    })
}

/// Give `org_id` its own SAML key, in place of the one it had.
pub async fn set_realm_key<'e>(
    executor: impl PgExecutor<'e>,
    org_id: Uuid,
    key: &NewSamlSigningKey,
) -> Result<(), Error> {
    let sealed = &key.sealed_private;
    sqlx::query(
        "INSERT INTO hekatekey_saml_realm_keys \
            (org_id, kid, certificate_pem, kek_id, wrapped_dek, dek_nonce, private_ciphertext, \
             private_nonce, created_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
         ON CONFLICT (org_id) DO UPDATE SET \
            kid = EXCLUDED.kid, certificate_pem = EXCLUDED.certificate_pem, \
            kek_id = EXCLUDED.kek_id, wrapped_dek = EXCLUDED.wrapped_dek, \
            dek_nonce = EXCLUDED.dek_nonce, private_ciphertext = EXCLUDED.private_ciphertext, \
            private_nonce = EXCLUDED.private_nonce, created_at = EXCLUDED.created_at",
    )
    .bind(org_id)
    .bind(&key.kid)
    .bind(&key.certificate_pem)
    .bind(&sealed.kek_id)
    .bind(&sealed.wrapped_dek)
    .bind(&sealed.dek_nonce)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(key.created_at)
    .execute(executor)
    .await
    .map_err(db_err)?;
    Ok(())
}

async fn insert_key(
    tx: &mut Transaction<'_, Postgres>,
    key: &NewSamlSigningKey,
    state: SigningKeyState,
) -> Result<SamlSigningKey, Error> {
    let activated_at = (state == SigningKeyState::Active).then_some(key.created_at);
    let sealed = &key.sealed_private;
    let row = sqlx::query(&format!(
        "INSERT INTO hekatekey_saml_signing_keys \
            (kid, state, certificate_pem, kek_id, wrapped_dek, dek_nonce, private_ciphertext, \
             private_nonce, created_at, activated_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
         RETURNING {KEY_COLUMNS}"
    ))
    .bind(&key.kid)
    .bind(state.as_str())
    .bind(&key.certificate_pem)
    .bind(&sealed.kek_id)
    .bind(&sealed.wrapped_dek)
    .bind(&sealed.dek_nonce)
    .bind(&sealed.ciphertext)
    .bind(&sealed.nonce)
    .bind(key.created_at)
    .bind(activated_at)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    key_from_row(&row)
}

/// Move `kid` to a state it does not sign in, destroying its private half.
async fn stop_signing(
    tx: &mut Transaction<'_, Postgres>,
    kid: &str,
    state: SigningKeyState,
    retired_at: Option<DateTime<Utc>>,
) -> Result<SamlSigningKey, Error> {
    let row = sqlx::query(&format!(
        "UPDATE hekatekey_saml_signing_keys \
            SET state = $2, retired_at = $3, kek_id = NULL, wrapped_dek = NULL, \
                dek_nonce = NULL, private_ciphertext = NULL, private_nonce = NULL \
          WHERE kid = $1 \
         RETURNING {KEY_COLUMNS}"
    ))
    .bind(kid)
    .bind(state.as_str())
    .bind(retired_at)
    .fetch_one(&mut **tx)
    .await
    .map_err(db_err)?;
    key_from_row(&row)
}

impl PgSamlStore {
    /// A transaction no other change of the SAML signing keys runs beside.
    async fn key_change(&self) -> Result<Transaction<'static, Postgres>, Error> {
        let mut tx = self.pool.begin().await.map_err(db_err)?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(SAML_KEY_LOCK_KEY)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        Ok(tx)
    }
}

/// `kid`, and what `step` says of the state it is in.
async fn step_of(
    tx: &mut Transaction<'_, Postgres>,
    kid: &str,
    step: fn(SigningKeyState) -> KeyStep,
) -> Result<Option<(SamlSigningKey, KeyStep)>, Error> {
    let row = sqlx::query(&format!(
        "SELECT {KEY_COLUMNS} FROM hekatekey_saml_signing_keys WHERE kid = $1"
    ))
    .bind(kid)
    .fetch_optional(&mut **tx)
    .await
    .map_err(db_err)?;
    let Some(row) = row else { return Ok(None) };
    let key = key_from_row(&row)?;
    let step = step(key.state);
    Ok(Some((key, step)))
}

#[async_trait]
impl SamlSigningKeyStore for PgSamlStore {
    async fn list_saml_keys(&self) -> Result<Vec<SamlSigningKey>, Error> {
        let rows = sqlx::query(&format!(
            "SELECT {KEY_COLUMNS} FROM hekatekey_saml_signing_keys ORDER BY created_at DESC, kid"
        ))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(key_from_row).collect()
    }

    async fn active_saml_key(&self) -> Result<Option<(SamlSigningKey, SealedPrivateKey)>, Error> {
        let row = sqlx::query(&format!(
            "SELECT {KEY_COLUMNS}, kek_id, wrapped_dek, dek_nonce, private_ciphertext, \
                    private_nonce \
             FROM hekatekey_saml_signing_keys WHERE state = 'active'"
        ))
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(row) = row else { return Ok(None) };
        Ok(Some((key_from_row(&row)?, sealed_from_row(&row)?)))
    }

    async fn ensure_active_saml_key(&self, candidate: &NewSamlSigningKey) -> Result<(), Error> {
        let mut tx = self.key_change().await?;
        if key_in(&mut tx, SigningKeyState::Active).await?.is_none() {
            insert_key(&mut tx, candidate, SigningKeyState::Active).await?;
        }
        tx.commit().await.map_err(db_err)
    }

    async fn prepare_saml_key(
        &self,
        candidate: &NewSamlSigningKey,
    ) -> Result<(SamlSigningKey, bool), Error> {
        let mut tx = self.key_change().await?;
        let prepared = match key_in(&mut tx, SigningKeyState::Next).await? {
            Some(next) => (next, false),
            None => {
                let next = insert_key(&mut tx, candidate, SigningKeyState::Next).await?;
                (next, true)
            }
        };
        tx.commit().await.map_err(db_err)?;
        Ok(prepared)
    }

    async fn activate_saml_key(
        &self,
        kid: &str,
        now: DateTime<Utc>,
    ) -> Result<KeyStepOutcome, Error> {
        let mut tx = self.key_change().await?;
        match step_of(&mut tx, kid, activation_step).await? {
            None => return Ok(KeyStepOutcome::Unknown),
            Some((key, KeyStep::Done)) => return Ok(KeyStepOutcome::Unchanged(key)),
            Some((key, KeyStep::Refuse)) => return Ok(KeyStepOutcome::Refused(key)),
            Some((_, KeyStep::Take)) => {}
        }
        if let Some(previous) = key_in(&mut tx, SigningKeyState::Active).await? {
            stop_signing(&mut tx, &previous.kid, SigningKeyState::Retiring, None).await?;
        }
        let row = sqlx::query(&format!(
            "UPDATE hekatekey_saml_signing_keys SET state = 'active', activated_at = $2 \
              WHERE kid = $1 RETURNING {KEY_COLUMNS}"
        ))
        .bind(kid)
        .bind(now)
        .fetch_one(&mut *tx)
        .await
        .map_err(db_err)?;
        let key = key_from_row(&row)?;
        tx.commit().await.map_err(db_err)?;
        Ok(KeyStepOutcome::Changed(key))
    }

    async fn retire_saml_key(
        &self,
        kid: &str,
        now: DateTime<Utc>,
    ) -> Result<KeyStepOutcome, Error> {
        let mut tx = self.key_change().await?;
        match step_of(&mut tx, kid, retirement_step).await? {
            None => return Ok(KeyStepOutcome::Unknown),
            Some((key, KeyStep::Done)) => return Ok(KeyStepOutcome::Unchanged(key)),
            Some((key, KeyStep::Refuse)) => return Ok(KeyStepOutcome::Refused(key)),
            Some((_, KeyStep::Take)) => {}
        }
        let key = stop_signing(&mut tx, kid, SigningKeyState::Retired, Some(now)).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(KeyStepOutcome::Changed(key))
    }

    async fn realm_saml_key(
        &self,
        org_id: Uuid,
    ) -> Result<Option<(RealmSamlKey, SealedPrivateKey)>, Error> {
        let row = sqlx::query("SELECT * FROM hekatekey_saml_realm_keys WHERE org_id = $1")
            .bind(org_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)?;
        let Some(row) = row else { return Ok(None) };
        let key = RealmSamlKey {
            kid: row.try_get("kid").map_err(db_err)?,
            certificate_pem: row.try_get("certificate_pem").map_err(db_err)?,
            created_at: row.try_get("created_at").map_err(db_err)?,
        };
        Ok(Some((key, sealed_from_row(&row)?)))
    }

    async fn set_realm_saml_key(&self, org_id: Uuid, key: &NewSamlSigningKey) -> Result<(), Error> {
        set_realm_key(&self.pool, org_id, key).await
    }

    async fn delete_realm_saml_key(&self, org_id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query("DELETE FROM hekatekey_saml_realm_keys WHERE org_id = $1")
            .bind(org_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(result.rows_affected() > 0)
    }
}

#[async_trait]
impl SamlSessionStore for PgSamlStore {
    async fn record_participant(&self, participant: &NewSamlParticipant) -> Result<(), Error> {
        sqlx::query(
            "INSERT INTO hekatekey_saml_session_participants \
                (participant_id, session_id, org_id, user_id, sp_id, idp_entity_id, \
                 session_index, name_id, name_id_format) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
             ON CONFLICT (session_id, sp_id) DO UPDATE SET \
                idp_entity_id = EXCLUDED.idp_entity_id, session_index = EXCLUDED.session_index, \
                name_id = EXCLUDED.name_id, name_id_format = EXCLUDED.name_id_format, \
                finished_at = NULL, attempts = 0, next_attempt_at = now(), \
                lease_until = NULL, last_error = NULL",
        )
        .bind(Uuid::new_v4())
        .bind(participant.session_id)
        .bind(participant.org_id)
        .bind(participant.user_id)
        .bind(participant.sp_id)
        .bind(&participant.idp_entity_id)
        .bind(&participant.session_index)
        .bind(&participant.name_id)
        .bind(&participant.name_id_format)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn participants_of_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<SamlParticipant>, Error> {
        let rows = sqlx::query(
            "SELECT * FROM hekatekey_saml_session_participants \
             WHERE session_id = $1 AND finished_at IS NULL ORDER BY created_at, participant_id",
        )
        .bind(session_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(participant_from_row).collect()
    }

    async fn participant_by_index(
        &self,
        org_id: Uuid,
        sp_id: Uuid,
        session_index: &str,
    ) -> Result<Option<SamlParticipant>, Error> {
        let row = sqlx::query(
            "SELECT * FROM hekatekey_saml_session_participants \
             WHERE org_id = $1 AND sp_id = $2 AND session_index = $3 AND finished_at IS NULL",
        )
        .bind(org_id)
        .bind(sp_id)
        .bind(session_index)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(participant_from_row).transpose()
    }

    async fn participants_by_name_id(
        &self,
        org_id: Uuid,
        sp_id: Uuid,
        name_id: &str,
    ) -> Result<Vec<SamlParticipant>, Error> {
        let rows = sqlx::query(
            "SELECT p.* FROM hekatekey_saml_session_participants p \
             JOIN hekatekey_sessions s ON s.session_id = p.session_id \
             WHERE p.org_id = $1 AND p.sp_id = $2 AND p.name_id = $3 AND p.finished_at IS NULL \
               AND s.revoked_at IS NULL",
        )
        .bind(org_id)
        .bind(sp_id)
        .bind(name_id)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(participant_from_row).collect()
    }

    async fn move_participants(&self, from: Uuid, to: Uuid) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_saml_session_participants p SET session_id = $2 \
             WHERE p.session_id = $1 AND p.finished_at IS NULL AND NOT EXISTS ( \
                SELECT 1 FROM hekatekey_saml_session_participants other \
                WHERE other.session_id = $2 AND other.sp_id = p.sp_id)",
        )
        .bind(from)
        .bind(to)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn forget_participants(&self, session_id: Uuid) -> Result<(), Error> {
        sqlx::query("DELETE FROM hekatekey_saml_session_participants WHERE session_id = $1")
            .bind(session_id)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        Ok(())
    }

    async fn defer_participants(&self, ids: &[Uuid], by: Duration) -> Result<Vec<Uuid>, Error> {
        sqlx::query_scalar(
            "UPDATE hekatekey_saml_session_participants \
             SET next_attempt_at = clock_timestamp() + make_interval(secs => $2) \
             WHERE participant_id = ANY($1) AND finished_at IS NULL \
               AND (lease_until IS NULL OR lease_until < clock_timestamp()) \
             RETURNING participant_id",
        )
        .bind(ids)
        .bind(by.num_milliseconds() as f64 / 1000.0)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)
    }

    async fn finish_participant(&self, id: Uuid) -> Result<bool, Error> {
        let result = sqlx::query(
            "UPDATE hekatekey_saml_session_participants SET finished_at = now(), lease_until = NULL \
             WHERE participant_id = $1 AND finished_at IS NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() == 1)
    }

    async fn claim_ended_participants(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<SamlParticipant>, Error> {
        let rows = sqlx::query(
            "UPDATE hekatekey_saml_session_participants \
             SET lease_until = clock_timestamp() + make_interval(secs => $1) \
             WHERE participant_id IN ( \
                SELECT p.participant_id FROM hekatekey_saml_session_participants p \
                LEFT JOIN hekatekey_sessions s ON s.session_id = p.session_id \
                WHERE p.finished_at IS NULL AND p.next_attempt_at <= clock_timestamp() \
                  AND (p.lease_until IS NULL OR p.lease_until < clock_timestamp()) \
                  AND (s.session_id IS NULL OR s.revoked_at IS NOT NULL) \
                ORDER BY p.next_attempt_at LIMIT $2 \
                FOR UPDATE OF p SKIP LOCKED) \
             RETURNING *",
        )
        .bind(lease.num_milliseconds() as f64 / 1000.0)
        .bind(i64::from(limit))
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;
        rows.iter().map(participant_from_row).collect()
    }

    async fn participant_failed(
        &self,
        id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error> {
        sqlx::query(
            "UPDATE hekatekey_saml_session_participants \
             SET attempts = attempts + 1, lease_until = NULL, last_error = $3, \
                 next_attempt_at = clock_timestamp() + make_interval(secs => coalesce($2, 0)), \
                 finished_at = CASE WHEN $2::float8 IS NULL THEN now() END \
             WHERE participant_id = $1 AND finished_at IS NULL",
        )
        .bind(id)
        .bind(retry_in.map(|delay| delay.num_milliseconds() as f64 / 1000.0))
        .bind(reason)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    async fn prune_participants(&self, before: DateTime<Utc>) -> Result<u64, Error> {
        let result = sqlx::query(
            "DELETE FROM hekatekey_saml_session_participants p \
             WHERE p.finished_at < $1 OR EXISTS ( \
                SELECT 1 FROM hekatekey_sessions s WHERE s.session_id = p.session_id \
                  AND s.revoked_at IS NULL AND s.expires_at < $1)",
        )
        .bind(before)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected())
    }
}

#[async_trait]
impl SamlNameIdStore for PgSamlStore {
    async fn persistent_name_id(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        entity_id: &str,
        candidate: &str,
    ) -> Result<String, Error> {
        // The conflicting row is locked, so simultaneous sign-ins agree.
        sqlx::query_scalar(
            "INSERT INTO hekatekey_keycloak_user_attributes AS a (org_id, user_id, attributes) \
             VALUES ($1, $2, jsonb_build_object($3::text, jsonb_build_array($5::text))) \
             ON CONFLICT (org_id, user_id) DO UPDATE SET attributes = \
                CASE WHEN coalesce(a.attributes -> $3 ->> 0, a.attributes -> $4 ->> 0) IS NULL \
                     THEN a.attributes || EXCLUDED.attributes ELSE a.attributes END \
             RETURNING coalesce(attributes -> $3 ->> 0, attributes -> $4 ->> 0)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(persistent_attribute(entity_id))
        .bind(persistent_attribute("*"))
        .bind(candidate)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)
    }
}
