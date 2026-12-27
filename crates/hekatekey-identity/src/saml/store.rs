//! Storage port traits for SAML 2.0 Identity Providers (SP broker),
//! SAML 2.0 Service Providers (IdP clients) and who is signed in to them,
//! single-use request / assertion replay tracking, and the SAML signing keys.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use uuid::Uuid;

use super::keys::{NewSamlSigningKey, RealmSamlKey, SamlSigningKey};
use super::models::{
    MetadataUpdate, NewSamlIdentityProvider, NewSamlServiceProvider, SamlAuthRequestRecord,
    SamlIdentityProvider, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider,
};
use crate::signing_key::SealedPrivateKey;

/// Organization-scoped storage for upstream SAML 2.0 Identity Providers.
#[async_trait]
pub trait SamlProviderStore: Send + Sync {
    /// Fails with a 400 when the organization has a provider with the alias,
    /// of any protocol.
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

    /// Replace the settings of `provider`, unless somebody changed it since
    /// it was read: `None` then. A new entity id is another identity
    /// provider: the accounts linked to the subjects of the old one are not
    /// linked any more.
    async fn update_provider(
        &self,
        provider: &SamlIdentityProvider,
        input: &UpdateSamlIdentityProvider,
    ) -> Result<Option<SamlIdentityProvider>, Error>;

    /// Its links to accounts go with it.
    async fn delete_provider(&self, org_id: Uuid, provider_id: Uuid) -> Result<bool, Error>;

    /// Whether the caller is to read the provider's metadata URL, which is
    /// due. Nobody else is told so until `next`.
    async fn claim_metadata_refresh(
        &self,
        provider_id: Uuid,
        now: DateTime<Utc>,
        next: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Store what the metadata of `provider` said, unless somebody changed
    /// the provider since it was read: `None` then.
    async fn update_metadata(
        &self,
        provider: &SamlIdentityProvider,
        update: &MetadataUpdate,
    ) -> Result<Option<SamlIdentityProvider>, Error>;
}

/// Organization-scoped storage for downstream SAML 2.0 Service Providers (IdP clients).
#[async_trait]
pub trait SamlServiceProviderStore: Send + Sync {
    /// Fails with a 400 when the organization has a client called
    /// `entity_id`, an OAuth one included; so does the update.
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

    /// The Service Provider whose IdP-initiated sign-in URL ends in
    /// `url_name`. One organization has at most one.
    async fn get_service_provider_by_url_name(
        &self,
        org_id: Uuid,
        url_name: &str,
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

/// What came of an operator's step on a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyStepOutcome {
    Changed(SamlSigningKey),
    /// A repeated request: the key was already there.
    Unchanged(SamlSigningKey),
    /// The key cannot take the step from the state it is in.
    Refused(SamlSigningKey),
    Unknown,
}

/// The deployment's SAML signing keys (see [`super::keys`]). At most one is
/// active and at most one is next, whatever runs at the same time.
#[async_trait]
pub trait SamlSigningKeyStore: Send + Sync {
    /// Every key, newest first.
    async fn list_saml_keys(&self) -> Result<Vec<SamlSigningKey>, Error>;

    /// The key that signs, with its sealed private half.
    async fn active_saml_key(&self) -> Result<Option<(SamlSigningKey, SealedPrivateKey)>, Error>;

    /// Store `candidate` as the active key unless there is one.
    async fn ensure_active_saml_key(&self, candidate: &NewSamlSigningKey) -> Result<(), Error>;

    /// Store `candidate` as the next key unless there is one. Returns the next
    /// key, and whether it is the candidate.
    async fn prepare_saml_key(
        &self,
        candidate: &NewSamlSigningKey,
    ) -> Result<(SamlSigningKey, bool), Error>;

    /// Make the next key `kid` the active one. The key that was active becomes
    /// retiring and its private half is destroyed. See
    /// [`super::keys::activation_step`].
    async fn activate_saml_key(
        &self,
        kid: &str,
        now: DateTime<Utc>,
    ) -> Result<KeyStepOutcome, Error>;

    /// Retire `kid` and destroy its private half if it still has one. See
    /// [`super::keys::retirement_step`].
    async fn retire_saml_key(&self, kid: &str, now: DateTime<Utc>)
        -> Result<KeyStepOutcome, Error>;

    /// The key organization `org_id` signs with instead of the deployment's:
    /// one it brought from Keycloak, which its Service Providers already know.
    async fn realm_saml_key(
        &self,
        org_id: Uuid,
    ) -> Result<Option<(RealmSamlKey, SealedPrivateKey)>, Error>;

    /// Give `org_id` a key of its own, in place of the one it had.
    async fn set_realm_saml_key(&self, org_id: Uuid, key: &NewSamlSigningKey) -> Result<(), Error>;

    /// Forget `org_id`'s own key. `false` when it had none.
    async fn delete_realm_saml_key(&self, org_id: Uuid) -> Result<bool, Error>;
}

/// A Service Provider a session signed in to, and how it knows the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewSamlParticipant {
    pub session_id: Uuid,
    pub org_id: Uuid,
    pub user_id: Uuid,
    pub sp_id: Uuid,
    /// The identity provider the assertion came from.
    pub idp_entity_id: String,
    pub session_index: String,
    pub name_id: String,
    pub name_id_format: String,
}

/// A stored [`NewSamlParticipant`], until its logout is over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamlParticipant {
    pub id: Uuid,
    pub participant: NewSamlParticipant,
    /// Logout requests sent without success.
    pub attempts: i32,
}

/// Which Service Providers a session signed in to, for single logout. A
/// session that ends, however it does, leaves its participants to be told:
/// by the browser ([`Self::finish_participant`] as it goes to each) or by the
/// back-channel worker ([`Self::claim_ended_participants`]).
#[async_trait]
pub trait SamlSessionStore: Send + Sync {
    /// Record a sign-in. The latest one to a Service Provider in a session
    /// counts, and is still to be told whatever became of the one before.
    async fn record_participant(&self, participant: &NewSamlParticipant) -> Result<(), Error>;

    /// The participants of `session_id` whose logout is not over, oldest
    /// first.
    async fn participants_of_session(
        &self,
        session_id: Uuid,
    ) -> Result<Vec<SamlParticipant>, Error>;

    /// The participant Service Provider `sp_id` calls `session_index`.
    async fn participant_by_index(
        &self,
        org_id: Uuid,
        sp_id: Uuid,
        session_index: &str,
    ) -> Result<Option<SamlParticipant>, Error>;

    /// `sp_id`'s participants in the sessions of whom it knows as `name_id`
    /// that nobody signed out of, those past their limits too.
    async fn participants_by_name_id(
        &self,
        org_id: Uuid,
        sp_id: Uuid,
        name_id: &str,
    ) -> Result<Vec<SamlParticipant>, Error>;

    /// Session `to` takes the place of `from`: its participants are now
    /// `to`'s, and keep the index they know.
    async fn move_participants(&self, from: Uuid, to: Uuid) -> Result<(), Error>;

    /// Nobody is to be told that `session_id` ends.
    async fn forget_participants(&self, session_id: Uuid) -> Result<(), Error>;

    /// Keep the worker away from `ids` for `by`, on the database clock: the
    /// browser is about to go to them. Returns those that wait: the others
    /// are finished, or the worker is telling them now.
    async fn defer_participants(&self, ids: &[Uuid], by: Duration) -> Result<Vec<Uuid>, Error>;

    /// The logout of `id` is over. `false` when it already was.
    async fn finish_participant(&self, id: Uuid) -> Result<bool, Error>;

    /// Lease up to `limit` due participants whose session was revoked or
    /// deleted, for `lease`, on the database clock.
    async fn claim_ended_participants(
        &self,
        limit: u32,
        lease: Duration,
    ) -> Result<Vec<SamlParticipant>, Error>;

    /// An attempt to tell `id` failed: retry after `retry_in`, or give up.
    async fn participant_failed(
        &self,
        id: Uuid,
        retry_in: Option<Duration>,
        reason: &str,
    ) -> Result<(), Error>;

    /// Drop participants whose logout was over, or whose session expired,
    /// before `before`.
    async fn prune_participants(&self, before: DateTime<Utc>) -> Result<u64, Error>;
}

/// The persistent identifiers of users (see [`super::name_id`]).
#[async_trait]
pub trait SamlNameIdStore: Send + Sync {
    /// The identifier member `user_id` has at Service Provider `entity_id`:
    /// the client's own, else the one for every client, else `candidate`,
    /// which is then kept. Every caller gets the same one.
    async fn persistent_name_id(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        entity_id: &str,
        candidate: &str,
    ) -> Result<String, Error>;
}

/// [`SamlStorage`] without who is signed in to a service provider.
pub trait SamlConfigurationStorage:
    SamlProviderStore
    + SamlServiceProviderStore
    + SamlRequestStore
    + SamlSigningKeyStore
    + SamlNameIdStore
{
}

impl<T> SamlConfigurationStorage for T where
    T: SamlProviderStore
        + SamlServiceProviderStore
        + SamlRequestStore
        + SamlSigningKeyStore
        + SamlNameIdStore
{
}

/// Combined SAML 2.0 storage trait (matching `AuthorizationStorage` and `ScimStorage`).
pub trait SamlStorage: SamlConfigurationStorage + SamlSessionStore {}

impl<T> SamlStorage for T where T: SamlConfigurationStorage + SamlSessionStore {}
