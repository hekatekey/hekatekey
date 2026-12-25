//! PostgreSQL storage for SAML 2.0 Identity Providers (SP broker),
//! SAML 2.0 Service Providers (IdP clients), and single-use `InResponseTo` /
//! assertion `ID` replay tracking.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use hekatekey_identity::saml::models::{
    NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord, SamlIdentityProvider,
    SamlServiceProvider, UpdateSamlIdentityProvider, UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::store::{
    SamlProviderStore, SamlRequestStore, SamlServiceProviderStore,
};
use sqlx::{PgPool, Row};
use uuid::Uuid;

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
        x509_cert_pem: row.try_get("x509_cert_pem").map_err(db_err)?,
        name_id_format: row.try_get("name_id_format").map_err(db_err)?,
        want_assertions_signed: row.try_get("want_assertions_signed").map_err(db_err)?,
        enabled: row.try_get("enabled").map_err(db_err)?,
        jit_provisioning: row.try_get("jit_provisioning").map_err(db_err)?,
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
        created_at: row.try_get("created_at").map_err(db_err)?,
        updated_at: row.try_get("updated_at").map_err(db_err)?,
    })
}

fn req_from_row(row: &sqlx::postgres::PgRow) -> Result<SamlAuthRequestRecord, Error> {
    Ok(SamlAuthRequestRecord {
        request_id: row.try_get("request_id").map_err(db_err)?,
        org_id: row.try_get("org_id").map_err(db_err)?,
        provider_id: row.try_get("provider_id").map_err(db_err)?,
        relay_state: row.try_get("relay_state").map_err(db_err)?,
        created_at: row.try_get("created_at").map_err(db_err)?,
        expires_at: row.try_get("expires_at").map_err(db_err)?,
        consumed_at: row.try_get("consumed_at").map_err(db_err)?,
    })
}

#[async_trait]
impl SamlProviderStore for PgSamlStore {
    async fn create_provider(
        &self,
        input: &NewSamlIdentityProvider,
    ) -> Result<SamlIdentityProvider, Error> {
        let id = Uuid::now_v7();
        let now = Utc::now();
        let row = sqlx::query(
            "INSERT INTO hekatekey_saml_identity_providers \
                (id, org_id, alias, display_name, entity_id, sso_url, x509_cert_pem, \
                 name_id_format, want_assertions_signed, enabled, jit_provisioning, \
                 created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $12) \
             RETURNING *",
        )
        .bind(id)
        .bind(input.org_id)
        .bind(&input.alias)
        .bind(&input.display_name)
        .bind(&input.entity_id)
        .bind(&input.sso_url)
        .bind(&input.x509_cert_pem)
        .bind(&input.name_id_format)
        .bind(input.want_assertions_signed)
        .bind(input.enabled)
        .bind(input.jit_provisioning)
        .bind(now)
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        idp_from_row(&row)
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
            "SELECT * FROM hekatekey_saml_identity_providers WHERE org_id = $1 AND alias = $2",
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
        org_id: Uuid,
        provider_id: Uuid,
        input: &UpdateSamlIdentityProvider,
    ) -> Result<Option<SamlIdentityProvider>, Error> {
        let now = Utc::now();
        let row = sqlx::query(
            "UPDATE hekatekey_saml_identity_providers \
                SET display_name = $3, entity_id = $4, sso_url = $5, x509_cert_pem = $6, \
                    name_id_format = $7, want_assertions_signed = $8, enabled = $9, \
                    jit_provisioning = $10, updated_at = $11 \
              WHERE org_id = $1 AND id = $2 \
             RETURNING *",
        )
        .bind(org_id)
        .bind(provider_id)
        .bind(&input.display_name)
        .bind(&input.entity_id)
        .bind(&input.sso_url)
        .bind(&input.x509_cert_pem)
        .bind(&input.name_id_format)
        .bind(input.want_assertions_signed)
        .bind(input.enabled)
        .bind(input.jit_provisioning)
        .bind(now)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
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
}

#[async_trait]
impl SamlServiceProviderStore for PgSamlStore {
    async fn create_service_provider(
        &self,
        input: &NewSamlServiceProvider,
    ) -> Result<SamlServiceProvider, Error> {
        let id = Uuid::now_v7();
        let now = Utc::now();
        let row = sqlx::query(
            "INSERT INTO hekatekey_saml_service_providers \
                (id, org_id, entity_id, acs_url, slo_url, sp_x509_cert_pem, \
                 sign_response, sign_assertion, name_id_format, enabled, \
                 created_at, updated_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $11) \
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
        .fetch_one(&self.pool)
        .await
        .map_err(db_err)?;
        sp_from_row(&row)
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
        let now = Utc::now();
        let row = sqlx::query(
            "UPDATE hekatekey_saml_service_providers \
                SET entity_id = $3, acs_url = $4, slo_url = $5, sp_x509_cert_pem = $6, \
                    sign_response = $7, sign_assertion = $8, name_id_format = $9, \
                    enabled = $10, updated_at = $11 \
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
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        row.as_ref().map(sp_from_row).transpose()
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
                (request_id, kind, org_id, provider_id, relay_state, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(&record.request_id)
        .bind(KIND_AUTHN_REQUEST)
        .bind(record.org_id)
        .bind(record.provider_id)
        .bind(&record.relay_state)
        .bind(record.created_at)
        .bind(record.expires_at)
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
             RETURNING request_id, org_id, provider_id, relay_state, created_at, expires_at, consumed_at",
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
