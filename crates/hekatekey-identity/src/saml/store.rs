//! Storage port traits for SAML 2.0 Identity Providers (SP broker),
//! SAML 2.0 Service Providers (IdP clients), and single-use request / assertion
//! replay tracking.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use uuid::Uuid;

use super::models::{
    NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord, SamlIdentityProvider,
    SamlServiceProvider, UpdateSamlIdentityProvider, UpdateSamlServiceProvider,
};

/// Organization-scoped storage for upstream SAML 2.0 Identity Providers.
#[async_trait]
pub trait SamlProviderStore: Send + Sync {
    async fn create_provider(
        &self,
        input: &NewSamlIdentityProvider,
    ) -> Result<SamlIdentityProvider, Error>;

    async fn get_provider(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<SamlIdentityProvider>, Error>;

    async fn get_provider_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<SamlIdentityProvider>, Error>;

    async fn list_providers(&self, org_id: Uuid) -> Result<Vec<SamlIdentityProvider>, Error>;

    async fn update_provider(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        input: &UpdateSamlIdentityProvider,
    ) -> Result<Option<SamlIdentityProvider>, Error>;

    async fn delete_provider(&self, org_id: Uuid, provider_id: Uuid) -> Result<bool, Error>;
}

/// Organization-scoped storage for downstream SAML 2.0 Service Providers (IdP clients).
#[async_trait]
pub trait SamlServiceProviderStore: Send + Sync {
    async fn create_service_provider(
        &self,
        input: &NewSamlServiceProvider,
    ) -> Result<SamlServiceProvider, Error>;

    async fn get_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
    ) -> Result<Option<SamlServiceProvider>, Error>;

    async fn get_service_provider_by_entity_id(
        &self,
        org_id: Uuid,
        entity_id: &str,
    ) -> Result<Option<SamlServiceProvider>, Error>;

    async fn list_service_providers(&self, org_id: Uuid)
        -> Result<Vec<SamlServiceProvider>, Error>;

    async fn update_service_provider(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        input: &UpdateSamlServiceProvider,
    ) -> Result<Option<SamlServiceProvider>, Error>;

    async fn delete_service_provider(&self, org_id: Uuid, client_id: Uuid) -> Result<bool, Error>;
}

/// Single-use `InResponseTo` request tracker and assertion `ID` replay cache.
#[async_trait]
pub trait SamlRequestStore: Send + Sync {
    /// Persist an outgoing SP `AuthnRequest` so its `InResponseTo` can be consumed once on ACS.
    async fn store_auth_request(&self, record: &SamlAuthRequestRecord) -> Result<(), Error>;

    /// Atomically consume a pending, unexpired `AuthnRequest` for `(org_id, provider_id, request_id)`.
    /// Returns `Some(record)` on the first valid consumption, `None` if unknown, expired, or already used.
    async fn consume_auth_request(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        request_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<SamlAuthRequestRecord>, Error>;

    /// Atomically record an assertion `ID` as seen until `expires_at`.
    /// Returns `true` on first sight, `false` if already seen (replay).
    async fn record_assertion_id(
        &self,
        org_id: Uuid,
        provider_id: Uuid,
        assertion_id: &str,
        expires_at: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Purge expired request and assertion replay rows.
    async fn purge_expired_requests(&self, now: DateTime<Utc>) -> Result<u64, Error>;
}

/// Combined SAML 2.0 storage trait (matching `AuthorizationStorage` and `ScimStorage`).
pub trait SamlStorage: SamlProviderStore + SamlServiceProviderStore + SamlRequestStore {}

impl<T: SamlProviderStore + SamlServiceProviderStore + SamlRequestStore> SamlStorage for T {}
