//! [`HekatekeyState`]: the stores, the settings cache and the unseal state
//! every route shares.

use std::sync::{Arc, RwLock};
use zeroize::Zeroizing;

use hekatekey_identity::agent::AgentStore;
use hekatekey_identity::client::ClientStore;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::invitation::InvitationStore;
use hekatekey_identity::ldap::client::DirectoryClient;
use hekatekey_identity::mailer::{LogMailer, Mailer};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::otp_channel::OtpSender;
use hekatekey_identity::password_reset::PasswordResetStore;
use hekatekey_identity::seal::{KeyProvider, RootKey, SealError};
use hekatekey_identity::security_event::{SecurityEvent, SecurityEventSink};
use hekatekey_identity::session::SessionStore;
use hekatekey_identity::signing_key::KeyEncryptionKeyRing;
use hekatekey_identity::storage::{
    Provisioner, PruneReport, Storage, StorageDiagnostics, StoragePruner,
};
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use uuid::Uuid;

use crate::auth::dpop::DpopService;

use crate::auth::login_hardening::LoginHardening;
use crate::auth::token_routes::TokenService;
use crate::clients::fetch::{Fetcher, SafeFetcher};
use crate::clients::OAuthClients;
use crate::ldap::client::LdapClient;
use crate::oauth::OAuthService;
use crate::otp_adapters::CompositeOtpSender;
use crate::outbound::Outbound;
use crate::settings::{EffectiveSettings, SettingsCache, SettingsSnapshot};
use crate::{internal_error, ApiError};

/// Everything the routes and the authentication middleware need. Cheap to
/// clone (every field is shared).
#[derive(Clone)]
pub struct HekatekeyState {
    /// The backend's stores; the fields below are the most used of them.
    pub(crate) storage: Arc<Storage>,
    pub(crate) orgs: Arc<dyn OrganizationStore>,
    pub(crate) sessions: Arc<dyn SessionStore>,
    pub(crate) credentials: Arc<dyn CredentialStore>,
    pub(crate) clients: Arc<dyn ClientStore>,
    pub(crate) invitations: Arc<dyn InvitationStore>,
    pub(crate) provisioner: Arc<dyn Provisioner>,
    pub(crate) password_resets: Arc<dyn PasswordResetStore>,
    /// Replaces the mailer the `mailer` setting selects (tests, or a
    /// deployment with its own delivery provider).
    pub(crate) mailer_override: Option<Arc<dyn Mailer>>,
    /// Hexagonal multi-channel OTP delivery port (Email, SMS, WhatsApp).
    pub otp_sender: Arc<dyn OtpSender>,
    /// Tracks whether [`Self::with_otp_sender`] was explicitly called so a
    /// later [`Self::with_mailer`] does not clobber a custom composite sender.
    otp_sender_override: bool,
    /// Tokens, signing keys, and whether this process is unsealed.
    pub(crate) tokens: Arc<TokenService>,
    /// DPoP proofs: replay cache, server nonces, per-client settings.
    pub(crate) dpop: Arc<DpopService>,
    /// Agents (see `hekatekey_identity::agent`).
    pub(crate) agents: Arc<dyn AgentStore>,
    /// Lockout, per-source rate limit, MFA and audit stores.
    pub(crate) hardening: Arc<LoginHardening>,
    /// Seals the TOTP seeds of users that are imported. Has its key once
    /// this process is unsealed.
    pub(crate) totp_seeds: Arc<TotpSeedKeeper>,
    /// Keyed HMAC-SHA256 secret derived from the root key for OTP challenges
    /// and phone-verification tokens.
    otp_hmac_key: Arc<RwLock<Option<Zeroizing<[u8; 32]>>>>,
    pub(crate) settings: Arc<SettingsCache>,
    /// The OpenID Provider: codes, consent, interactions, hosted-UI
    /// customization, and its extension seams (see [`crate::oauth`]).
    pub(crate) provider: Arc<OAuthService>,
    /// Connections to other servers (see [`crate::outbound`]).
    pub(crate) outbound: Arc<Outbound>,
    /// LDAP directories (see [`crate::ldap`]).
    pub(crate) ldap: Arc<dyn DirectoryClient>,
    /// OAuth / OpenID Connect clients (see [`crate::clients`]).
    pub(crate) oauth: Arc<OAuthClients>,
    /// The Shared Signals transmitter (see [`crate::ssf`]).
    pub(crate) ssf: Arc<crate::ssf::SsfService>,
    /// OpenID Connect logout (see [`crate::logout`]).
    pub(crate) logout: Arc<crate::logout::LogoutService>,
    /// SAML 2.0 Service Provider & Identity Provider service (see [`crate::saml`]).
    pub(crate) saml: Arc<crate::saml::SamlService>,
    /// Replaces the security event outbox (see [`Self::with_event_sink`]).
    pub(crate) event_sink: Option<Arc<dyn SecurityEventSink>>,
    /// Certificate authorities `tls_client_auth` certificates may chain to
    /// besides the `mtls.trustedCaCertificates` setting: those of
    /// `hekatekey serve --tls-client-ca` (see [`crate::mtls`]).
    pub(crate) client_cas: Arc<hekatekey_identity::mtls::TrustAnchors>,
    /// Components sealed by the same root key (see
    /// [`Self::with_root_key_consumer`]).
    pub(crate) root_key_consumers: Arc<Vec<Arc<dyn RootKeyConsumer>>>,
    /// Prometheus / OpenMetrics counters, histograms and gauges.
    pub(crate) metrics: Arc<crate::telemetry::TelemetryMetrics>,
}

/// A component sealed by the same root key as the signing keys. When the
/// process is unsealed, every consumer is handed the root key once, derives
/// what it needs under its own label (see `hekatekey_identity::seal::RootKey`)
/// and must not keep the root key itself.
pub trait RootKeyConsumer: Send + Sync {
    /// Called on every unseal, with the unwrapped root key.
    fn install_root_key(&self, root: &RootKey);
}

/// Why an unseal attempt failed.
#[derive(Debug, thiserror::Error)]
pub enum UnsealError {
    /// No seal is stored: the database was never initialized.
    #[error("this database has no sealed root key; run `hekatekey init`")]
    NotInitialized,
    #[error(transparent)]
    Seal(#[from] SealError),
    #[error("reading the seal: {0}")]
    Storage(hekatekey_core::Error),
}

impl HekatekeyState {
    /// State over a backend's stores, sealed, with settings read from
    /// them.
    pub fn with_storage(storage: Storage) -> Self {
        let outbound = Arc::new(Outbound::default());
        HekatekeyState {
            orgs: storage.orgs.clone(),
            sessions: storage.sessions.clone(),
            credentials: storage.credentials.clone(),
            clients: storage.clients.clone(),
            invitations: storage.invitations.clone(),
            provisioner: storage.provisioner.clone(),
            password_resets: storage.password_resets.clone(),
            mailer_override: None,
            otp_sender: Arc::new(CompositeOtpSender::from_mailer(Arc::new(LogMailer))),
            otp_sender_override: false,
            tokens: Arc::new(TokenService::with_storage(&storage)),
            dpop: Arc::new(DpopService::with_storage(&storage)),
            agents: storage.agents.clone(),
            hardening: Arc::new(LoginHardening::with_storage(&storage)),
            totp_seeds: Arc::new(TotpSeedKeeper::default()),
            otp_hmac_key: Arc::new(RwLock::new(None)),
            settings: Arc::new(SettingsCache::with_storage(&storage)),
            provider: Arc::new(OAuthService::with_storage(&storage)),
            oauth: Arc::new(
                OAuthClients::with_storage(&storage)
                    .with_fetcher(Arc::new(SafeFetcher::new(outbound.clone()))),
            ),
            ldap: Arc::new(LdapClient::new(outbound.clone())),
            outbound,
            ssf: Arc::new(crate::ssf::SsfService::with_storage(&storage)),
            logout: Arc::new(crate::logout::LogoutService::with_storage(&storage)),
            saml: Arc::new(crate::saml::SamlService::with_storage(&storage)),
            event_sink: None,
            client_cas: Arc::new(hekatekey_identity::mtls::TrustAnchors::default()),
            root_key_consumers: Arc::new(Vec::new()),
            metrics: Arc::new(crate::telemetry::TelemetryMetrics::new()),
            storage: Arc::new(storage),
        }
    }

    /// The Prometheus metrics registry for this state instance.
    pub fn metrics(&self) -> &crate::telemetry::TelemetryMetrics {
        &self.metrics
    }

    /// Hand the root key to `consumer` too whenever this process is
    /// unsealed. Register consumers before unsealing: the root key is not
    /// kept, so one registered afterwards gets it at the next unseal only.
    pub fn with_root_key_consumer(mut self, consumer: Arc<dyn RootKeyConsumer>) -> Self {
        let mut consumers = self.root_key_consumers.as_ref().clone();
        consumers.push(consumer);
        self.root_key_consumers = Arc::new(consumers);
        self
    }

    /// Also trust `anchors` for `tls_client_auth` client certificates
    /// (RFC 8705 §2.1) — the CAs a natively terminated TLS listener was
    /// given (`crate::mtls::tls::NativeTls::client_cas`).
    pub fn with_client_cas(mut self, anchors: hekatekey_identity::mtls::TrustAnchors) -> Self {
        self.client_cas = Arc::new(anchors);
        self
    }

    /// Deliver every email through `mailer` instead of the one the `mailer`
    /// setting selects. Unless [`Self::with_otp_sender`] was explicitly set,
    /// also wires `mailer` as the default Email OTP adapter.
    pub fn with_mailer(mut self, mailer: Arc<dyn Mailer>) -> Self {
        if !self.otp_sender_override {
            self.otp_sender = Arc::new(CompositeOtpSender::from_mailer(mailer.clone()));
        }
        self.mailer_override = Some(mailer);
        self
    }

    /// Replace the multi-channel OTP delivery adapter (Email / SMS / WhatsApp).
    pub fn with_otp_sender(mut self, sender: Arc<dyn OtpSender>) -> Self {
        self.otp_sender = sender;
        self.otp_sender_override = true;
        self
    }

    /// Open every connection to another server as `outbound` says: extra
    /// certificate authorities, private destinations, proxies. An email
    /// relay is the mailer's own ([`Self::with_mailer`]).
    pub fn with_outbound(mut self, outbound: Arc<Outbound>) -> Self {
        self.outbound = outbound.clone();
        self.ldap = Arc::new(LdapClient::new(outbound.clone()));
        self.with_fetcher(Arc::new(SafeFetcher::new(outbound)))
    }

    /// Fetch client-supplied URLs (metadata documents, `jwks_uri`,
    /// `request_uri`, `sector_identifier_uri`) with `fetcher` instead of the
    /// SSRF-safe default (`clients::fetch::SafeFetcher`). For tests, or a
    /// deployment with an egress path of its own. After
    /// [`Self::with_outbound`], which sets the default one.
    pub fn with_fetcher(mut self, fetcher: Arc<dyn Fetcher>) -> Self {
        self.oauth = Arc::new(OAuthClients::with_storage(&self.storage).with_fetcher(fetcher));
        self
    }

    /// Tell users of backchannel (CIBA) requests through `notifier` too —
    /// a push to a first-party app, a chat message — besides the email the
    /// `ciba.notifyByEmail` setting sends and the inbox API.
    pub fn with_approval_notifier(
        self,
        notifier: Arc<dyn hekatekey_identity::backchannel::ApprovalNotifier>,
    ) -> Self {
        self.provider.notifiers.add_approval_notifier(notifier);
        self
    }

    /// Deliver CIBA ping and push callbacks with `sender` instead of the
    /// SSRF-safe default (`crate::oauth::ciba::SafeNotificationSender`) —
    /// for tests, or a deployment with its own egress path.
    pub fn with_ciba_notification_sender(
        self,
        sender: Arc<dyn crate::oauth::ciba::ClientNotificationSender>,
    ) -> Self {
        self.provider.notifiers.set_client_sender(sender);
        self
    }

    /// Send every security event (see `hekatekey_identity::security_event`
    /// — the one seam through which features announce what happened to
    /// accounts, sessions, credentials and agents) to `sink` instead of the
    /// Shared Signals outbox: a host that forwards events elsewhere, or a
    /// test. Events then reach `sink` whether or not the transmitter is
    /// enabled.
    pub fn with_event_sink(mut self, sink: Arc<dyn SecurityEventSink>) -> Self {
        self.event_sink = Some(sink);
        self
    }

    /// Emit a security event (see `hekatekey_identity::security_event`):
    /// into the Shared Signals outbox when the transmitter is enabled (and
    /// nowhere otherwise), or into the sink given to
    /// [`Self::with_event_sink`]. Never fails: the action that
    /// caused the event has already happened, so a failure to record it is
    /// logged, not returned.
    pub async fn emit_security_event(&self, event: SecurityEvent) {
        let event_type = event.event_type();
        let result = match &self.event_sink {
            Some(sink) => sink.emit(event).await,
            None => {
                let enabled = match self.settings.snapshot().await {
                    Ok(settings) => settings.global().ssf.enabled,
                    Err(e) => {
                        tracing::error!(error = %e, event_type, "security event dropped: settings unavailable");
                        return;
                    }
                };
                if !enabled {
                    return;
                }
                let result = self.ssf.outbox.emit(event).await;
                self.ssf.wake();
                result
            }
        };
        if let Err(e) = result {
            tracing::error!(error = %e, event_type, "security event could not be recorded");
        }
    }

    /// Start the Shared Signals delivery worker on the current runtime (see
    /// [`crate::ssf::worker`]). `hekatekey serve` starts one per process.
    pub fn spawn_ssf_worker(&self) -> tokio::task::JoinHandle<()> {
        crate::ssf::worker::spawn(self.clone())
    }

    /// Start the SSF delivery worker and exit cleanly when `shutdown` resolves.
    pub fn spawn_ssf_worker_with_shutdown<F>(&self, shutdown: F) -> tokio::task::JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        crate::ssf::worker::spawn_with_shutdown(self.clone(), shutdown)
    }

    /// One pass of the delivery worker, now — for tests and tools that do
    /// not run [`Self::spawn_ssf_worker`].
    pub async fn run_ssf_worker_once(
        &self,
    ) -> Result<crate::ssf::worker::PassReport, hekatekey_core::Error> {
        crate::ssf::worker::run_once(self).await
    }

    /// Start the task that makes published signing keys active when their time
    /// comes (see [`crate::auth::token_routes::rotation`]). `hekatekey serve`
    /// starts one per process.
    pub fn spawn_signing_key_worker(&self) -> tokio::task::JoinHandle<()> {
        crate::auth::token_routes::rotation::spawn(self.clone())
    }

    /// Start the signing key rotation worker and exit cleanly when `shutdown` resolves.
    pub fn spawn_signing_key_worker_with_shutdown<F>(
        &self,
        shutdown: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        crate::auth::token_routes::rotation::spawn_with_shutdown(self.clone(), shutdown)
    }

    /// One pass of that task, now — for tests and tools that do not run
    /// [`Self::spawn_signing_key_worker`]. Returns the keys it activated.
    pub async fn run_signing_key_worker_once(
        &self,
    ) -> Result<Vec<hekatekey_identity::signing_key::SigningKey>, hekatekey_core::Error> {
        crate::auth::token_routes::rotation::run_once(self).await
    }

    /// Start the task that keeps members of LDAP directories up to date (see
    /// [`crate::ldap::sync`]). `hekatekey serve` starts one per process.
    pub fn spawn_directory_worker(&self) -> tokio::task::JoinHandle<()> {
        crate::ldap::sync::spawn(self.clone())
    }

    /// Start the directory sync worker and exit cleanly when `shutdown` resolves.
    pub fn spawn_directory_worker_with_shutdown<F>(
        &self,
        shutdown: F,
    ) -> tokio::task::JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        crate::ldap::sync::spawn_with_shutdown(self.clone(), shutdown)
    }

    /// One pass of that task, now: how many directories it synchronized.
    /// For tests and tools that do not run [`Self::spawn_directory_worker`].
    pub async fn run_directory_worker_once(&self) -> Result<usize, hekatekey_core::Error> {
        crate::ldap::sync::run_once(self).await
    }

    /// Start the back-channel logout worker on the current runtime (see
    /// [`crate::logout::backchannel`]). `hekatekey serve` starts one per
    /// process.
    pub fn spawn_logout_worker(&self) -> tokio::task::JoinHandle<()> {
        crate::logout::backchannel::spawn(self.clone())
    }

    /// Start the back-channel logout worker and exit cleanly when `shutdown` resolves.
    pub fn spawn_logout_worker_with_shutdown<F>(&self, shutdown: F) -> tokio::task::JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        crate::logout::backchannel::spawn_with_shutdown(self.clone(), shutdown)
    }

    /// One pass of the back-channel logout worker, now — for tests and
    /// tools that do not run [`Self::spawn_logout_worker`].
    pub async fn run_logout_worker_once(
        &self,
    ) -> Result<crate::logout::backchannel::PassReport, hekatekey_core::Error> {
        crate::logout::backchannel::run_once(self).await
    }

    /// Start the CIBA ping/push delivery worker on the current runtime (see
    /// [`crate::oauth::ciba`]). `hekatekey serve` starts one per process.
    pub fn spawn_ciba_worker(&self) -> tokio::task::JoinHandle<()> {
        crate::oauth::ciba::spawn(self.clone())
    }

    /// Start the CIBA ping/push delivery worker and exit cleanly when
    /// `shutdown` resolves.
    pub fn spawn_ciba_worker_with_shutdown<F>(&self, shutdown: F) -> tokio::task::JoinHandle<()>
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        crate::oauth::ciba::spawn_with_shutdown(self.clone(), shutdown)
    }

    /// One pass of the CIBA ping/push delivery worker, now — for tests and
    /// tools that do not run [`Self::spawn_ciba_worker`].
    pub async fn run_ciba_worker_once(
        &self,
    ) -> Result<crate::oauth::ciba::CibaDeliveryReport, hekatekey_core::Error> {
        crate::oauth::ciba::run_once(self).await
    }

    /// OAuth / OpenID Connect clients: lookup, authentication, request
    /// objects, subjects (see [`crate::clients`]).
    pub fn oauth_clients(&self) -> &OAuthClients {
        &self.oauth
    }

    /// Re-read settings at most this often (default
    /// [`crate::settings::SETTINGS_REFRESH`]).
    pub fn with_settings_refresh(mut self, refresh: std::time::Duration) -> Self {
        self.settings = Arc::new(SettingsCache::with_storage(&self.storage).with_refresh(refresh));
        self
    }

    /// The storage backend's port bundle.
    pub fn storage(&self) -> &Arc<Storage> {
        &self.storage
    }

    /// Storage health probe and optional connection-pool diagnostics.
    pub fn diagnostics(&self) -> &Arc<dyn StorageDiagnostics> {
        &self.storage.diagnostics
    }

    /// Unified expired-row garbage-collection port.
    pub fn pruner(&self) -> &Arc<dyn StoragePruner> {
        &self.storage.pruner
    }

    /// Run one TTL garbage-collection pass now and record deleted rows in
    /// Prometheus metrics.
    pub async fn prune_expired_once(&self) -> Result<PruneReport, hekatekey_core::Error> {
        let report = self
            .storage
            .pruner
            .prune_expired(chrono::Utc::now())
            .await?;
        self.metrics.record_pruned_rows(report.total_deleted);
        Ok(report)
    }

    /// The Keycloak storage (see [`crate::keycloak::stores`]).
    pub(crate) fn keycloak(&self) -> &dyn hekatekey_identity::keycloak_storage::KeycloakStore {
        crate::keycloak::stores(&self.storage)
    }

    /// Whether organization `org_id` exists.
    pub(crate) async fn orgs_exists(&self, org_id: Uuid) -> Result<bool, ApiError> {
        match self.orgs.get_organization(org_id).await {
            Ok(_) => Ok(true),
            Err(e) if e.status_code() == 404 => Ok(false),
            Err(e) => Err(internal_error("organization lookup", e)),
        }
    }

    /// The current settings.
    pub async fn settings(&self) -> Result<Arc<SettingsSnapshot>, ApiError> {
        self.settings
            .snapshot()
            .await
            .map_err(|e| internal_error("loading settings", e))
    }

    /// Re-read the settings now instead of at the next refresh (after
    /// writing them some other way than the settings routes).
    pub async fn reload_settings(&self) -> Result<(), ApiError> {
        self.settings
            .reload()
            .await
            .map(|_| ())
            .map_err(|e| internal_error("loading settings", e))
    }

    pub(crate) async fn global_settings(&self) -> Result<Arc<EffectiveSettings>, ApiError> {
        Ok(self.settings().await?.global())
    }

    pub(crate) async fn org_settings(
        &self,
        org_id: Uuid,
    ) -> Result<Arc<EffectiveSettings>, ApiError> {
        Ok(self.settings().await?.for_org(org_id))
    }

    /// The mailer to send with under `settings`.
    pub(crate) fn mailer(&self, settings: &EffectiveSettings) -> Arc<dyn Mailer> {
        self.mailer_override
            .clone()
            .unwrap_or_else(|| settings.auth.mailer.build())
    }

    /// Verify `token`, an access token presented as a `Bearer` credential
    /// outside an HTTP request — by a component in this same process (the
    /// in-process transport of the internal API): the same checks as the
    /// authentication middleware runs, including revocation, the agents in
    /// its delegation chain, and the audience (this server's own API). A
    /// DPoP- or certificate-bound token is refused: there is no proof or
    /// certificate to check it against here.
    pub async fn verify_access_token(
        &self,
        token: &str,
    ) -> Result<
        (
            crate::Principal,
            hekatekey_identity::token::AccessTokenClaims,
        ),
        ApiError,
    > {
        if !hekatekey_identity::token::looks_like_jwt(token) {
            return Err(ApiError::invalid_token());
        }
        crate::auth::token_routes::principal_from_presented_token(
            self,
            token,
            None,
            &crate::mtls::PresentedCertificate::default(),
        )
        .await
        .map(|resolved| (resolved.principal, resolved.claims))
    }

    /// Whether this process still lacks its root key (token minting and
    /// signing-key routes answer 503 until it is unsealed).
    pub fn is_sealed(&self) -> bool {
        self.tokens.is_sealed()
    }

    /// Unseal with `provider`: read the stored seal, unwrap the root key,
    /// derive the key-encryption key and start signing. Unsealing an
    /// unsealed process again with the right input is harmless.
    pub async fn unseal(&self, provider: &dyn KeyProvider) -> Result<(), UnsealError> {
        let sealed = self
            .storage
            .seal
            .get()
            .await
            .map_err(UnsealError::Storage)?
            .ok_or(UnsealError::NotInitialized)?;
        let root = provider.unseal(&sealed).await?;
        self.install_root_key(&root);
        tracing::info!(provider = provider.kind(), "unsealed");
        // Seeds that are not sealed yet still work, so this can fail and be
        // done at the next unseal.
        match self.hardening.mfa.seal_stored_seeds().await {
            Ok(0) => {}
            Ok(sealed) => tracing::info!(sealed, "sealed stored TOTP seeds"),
            Err(e) => tracing::error!(error = %e, "sealing stored TOTP seeds"),
        }
        Ok(())
    }

    /// Return the derived HMAC-SHA256 key for OTP challenges, or `503` while
    /// this instance is still sealed.
    pub(crate) fn otp_hmac_key(&self) -> Result<Zeroizing<[u8; 32]>, ApiError> {
        self.otp_hmac_key
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|k| Zeroizing::new(**k))
            .ok_or_else(|| {
                ApiError::new(
                    axum::http::StatusCode::SERVICE_UNAVAILABLE,
                    "the server is sealed; unseal before issuing or verifying OTP codes",
                )
            })
    }

    /// Start signing with keys protected by `root`. [`Self::unseal`] calls
    /// this after unwrapping the stored root key; a caller that obtained
    /// the root key another way (a test, a future key provider) may call it
    /// directly. Installing a key other than the stored one makes existing
    /// signing keys unopenable, so outside tests use [`Self::unseal`].
    pub fn install_root_key(&self, root: &RootKey) {
        self.tokens
            .install_keys(KeyEncryptionKeyRing::new(root.key_encryption_key()));
        self.dpop.install_nonce_key(root.dpop_nonce_key());
        self.hardening.mfa.install_seed_key(&root.totp_seed_key());
        self.totp_seeds.install_key(&root.totp_seed_key());
        *self.otp_hmac_key.write().unwrap_or_else(|e| e.into_inner()) = Some(root.otp_hmac_key());
        for consumer in self.root_key_consumers.iter() {
            consumer.install_root_key(root);
        }
    }
}
