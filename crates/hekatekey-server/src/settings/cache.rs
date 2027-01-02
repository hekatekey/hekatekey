//! Runtime effective settings, snapshots, and in-memory settings cache.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration as StdDuration, Instant};

use chrono::Duration;
use hekatekey_core::Error;
use hekatekey_identity::browser_headers::BrowserHeaders;
use hekatekey_identity::brute_force::BruteForce;
use hekatekey_identity::client::{ScopeCatalog, ScopeSet};
use hekatekey_identity::custom_domain::{host_name, CUSTOM_DOMAIN};
use hekatekey_identity::languages::Languages;
use hekatekey_identity::lockout::LockoutPolicy;
use hekatekey_identity::otp_policy::OtpPolicy;
use hekatekey_identity::password_policy::PasswordPolicy;
use hekatekey_identity::password_reset::DEFAULT_PASSWORD_RESET_TTL_MINUTES;
use hekatekey_identity::password_rules::PasswordRules;
use hekatekey_identity::rate_limit::RateLimitPolicy;
use hekatekey_identity::refresh::RefreshPolicy;
use hekatekey_identity::role::Role;
use hekatekey_identity::session_lifetimes::{LifetimeOverrides, SessionLifetimes};
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::storage::SettingsScope;
use hekatekey_identity::storage::{SettingsStore, Storage};
use uuid::Uuid;

use super::stored::{load_stored, IgnoredField, IgnoredFields};
use super::types::{GlobalSettings, OrganizationSettings, WebAuthnConfig};
use super::validate::{parse_role_name, valid_audience};
use crate::auth::client_ip::{Cidr, TrustedProxies};
use crate::auth::login_hardening::LoginHardeningConfig;
use crate::auth::mail::{parse_public_url, MailerKind};
use crate::auth::token_routes::{DpopConfig, ExchangePolicy, TokenSettings};
use crate::auth::{AuthConfig, SignupPolicy};
use crate::clients::settings::{trusted_issuers, ClientSettings, RegistrationPolicy};
use crate::ui::theme::ThemeSettings;

/// How long a cached copy of the settings is used before it is re-read.
pub const SETTINGS_REFRESH: StdDuration = StdDuration::from_secs(10);

impl GlobalSettings {
    /// The typed runtime form. Call only on a validated document; a value
    /// that somehow fails to parse falls back to its default.
    pub fn to_effective(&self) -> EffectiveSettings {
        let auth = self.to_auth_config();
        let hardening = self.to_hardening_config();
        let tokens = self.to_token_settings();
        let oauth_rate_limit = RateLimitPolicy {
            max_requests: self.oauth_rate_limit.max_requests,
            window: Duration::seconds(self.oauth_rate_limit.window_seconds),
        };
        let password_grant_rate_limit = RateLimitPolicy {
            max_requests: self.password_grant_rate_limit.max_requests,
            window: Duration::seconds(self.password_grant_rate_limit.window_seconds),
        };
        let (scope_catalog, role_scopes) = self.to_scope_catalog_and_roles();
        let issuer = self
            .issuer
            .as_deref()
            .or(self.public_url.as_deref())
            .and_then(parse_public_url);
        EffectiveSettings {
            auth,
            hardening,
            tokens,
            oauth_rate_limit,
            password_grant_rate_limit,
            issuer,
            scope_catalog,
            role_scopes,
            oauth: crate::oauth::OAuthConfig {
                code_ttl: Duration::seconds(self.oauth.authorization_code_ttl_seconds),
                interaction_ttl: Duration::seconds(self.oauth.interaction_ttl_seconds),
                user_action_ttl: Duration::seconds(crate::oauth::DEFAULT_USER_ACTION_TTL_SECONDS),
                id_token_ttl: Duration::seconds(self.oauth.id_token_ttl_seconds),
                pushed_request_ttl: Duration::seconds(self.oauth.pushed_request_ttl_seconds),
                require_pushed_authorization_requests: self
                    .oauth
                    .require_pushed_authorization_requests,
                allow_loopback_http_redirects: self.oauth.allow_loopback_http_redirects,
            },
            theme: self.theme.clone(),
            custom_domain: None,
            clients: self.clients.to_effective(),
            scim: self.scim.to_effective(),
            ssf: self.ssf.to_effective(),
            keycloak_admin: self.keycloak_admin.clone(),
            grants: crate::oauth::grant_settings::to_effective(
                &self.device_authorization,
                &self.ciba,
                &self.authorization_details,
            ),
            fapi_profile: self.fapi_profile,
            user_link_ttl: Duration::minutes(DEFAULT_PASSWORD_RESET_TTL_MINUTES),
            admin_link_ttl: Duration::minutes(DEFAULT_PASSWORD_RESET_TTL_MINUTES),
            login_with_email_allowed: true,
            password_rules: PasswordRules::default(),
            security_headers: BrowserHeaders::default(),
            languages: Languages::default(),
            brute_force: None,
            otp: OtpPolicy::default(),
            registration_allowed: false,
            registration_email_as_username: false,
            verify_email: false,
            reset_password_allowed: true,
            edit_username_allowed: false,
            amr_references: Vec::new(),
            logout: self.logout.to_effective(),
            password_policy: PasswordPolicy {
                min_length: self.password_policy.min_length,
                min_length_without_mfa: self.password_policy.min_length_without_mfa,
                max_length: self.password_policy.max_length,
                block_common_passwords: self.password_policy.block_common_passwords,
                hibp_check_enabled: self.password_policy.hibp_check_enabled,
            },
            webauthn: WebAuthnConfig {
                rp_id: self
                    .webauthn
                    .rp_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_ascii_lowercase),
                rp_name: self.webauthn.rp_name.trim().to_string(),
                allowed_origins: self.webauthn.allowed_origins.clone(),
                challenge_ttl: Duration::seconds(self.webauthn.challenge_ttl_seconds),
                require_user_verification: self.webauthn.require_user_verification,
            },
        }
    }

    fn to_auth_config(&self) -> AuthConfig {
        let defaults = AuthConfig::default();
        AuthConfig {
            secure_cookies: self.secure_cookies,
            signup: SignupPolicy::parse(&self.signup).unwrap_or(defaults.signup),
            public_url: self.public_url.as_deref().and_then(parse_public_url),
            mailer: MailerKind::parse(&self.mailer).unwrap_or(defaults.mailer),
        }
    }

    fn to_hardening_config(&self) -> LoginHardeningConfig {
        LoginHardeningConfig {
            lockout: Some(LockoutPolicy {
                max_failed_attempts: self.lockout.max_failures,
                lockout_duration: Duration::seconds(self.lockout.lock_seconds),
                reset_window: Duration::seconds(self.lockout.window_seconds),
                growth: None,
            }),
            rate_limit: RateLimitPolicy {
                max_requests: self.rate_limit.max_requests,
                window: Duration::seconds(self.rate_limit.window_seconds),
            },
            trusted_proxies: TrustedProxies::new(
                self.trusted_proxies
                    .iter()
                    .filter_map(|entry| Cidr::parse(entry))
                    .collect(),
            ),
            mfa_challenge_ttl: Duration::seconds(self.mfa.challenge_ttl_seconds),
            totp_issuer: self.mfa.totp_issuer.trim().to_string(),
        }
    }

    fn to_token_settings(&self) -> TokenSettings {
        TokenSettings {
            audience: self
                .tokens
                .audience
                .clone()
                .filter(|audience| valid_audience(audience)),
            access_token_ttl: Duration::seconds(self.tokens.access_token_ttl_seconds),
            longest_access_token_ttl: Duration::seconds(self.tokens.access_token_ttl_seconds),
            sessions: SessionLifetimes::new(
                Duration::hours(self.session_ttl_hours),
                self.session_idle_timeout_seconds.map(Duration::seconds),
                RefreshPolicy {
                    idle_timeout: Duration::seconds(self.tokens.refresh_idle_timeout_seconds),
                    absolute_lifetime: Duration::seconds(
                        self.tokens.refresh_absolute_lifetime_seconds,
                    ),
                },
            ),
            signing_algorithm: SigningAlgorithm::parse(&self.tokens.signing_algorithm)
                .unwrap_or(SigningAlgorithm::MlDsa65),
            response_signing_algorithm: SigningAlgorithm::parse(
                &self.tokens.response_signing_algorithm,
            )
            .unwrap_or(SigningAlgorithm::MlDsa65),
            pqc_only: self.tokens.pqc_only,
            max_response_jwt_ttl: Duration::seconds(self.oauth.id_token_ttl_seconds)
                .max(self.logout.to_effective().logout_token_ttl)
                .max(Duration::seconds(crate::oauth::authorize::JARM_TTL_SECONDS)),
            key_retire_grace: Duration::seconds(self.tokens.key_retire_grace_seconds),
            clock_leeway: Duration::seconds(self.tokens.clock_leeway_seconds),
            key_admin_org: self.tokens.key_admin_org,
            dpop: DpopConfig {
                algorithms: {
                    let mut algs: Vec<_> = self
                        .dpop
                        .signing_alg_values
                        .iter()
                        .filter_map(|alg| hekatekey_resource::JwsAlgorithm::parse(alg))
                        .filter(|alg| !alg.is_symmetric())
                        .collect();
                    if self.tokens.pqc_only {
                        algs.retain(|alg| alg.is_post_quantum());
                    }
                    algs
                },
                require_nonce: self.dpop.require_nonce,
                nonce_rotation: Duration::seconds(self.dpop.nonce_rotation_seconds),
                proof_max_age: Duration::seconds(self.dpop.proof_max_age_seconds),
            },
            exchange: ExchangePolicy {
                enabled: self.token_exchange.enabled,
                allow_impersonation: self.token_exchange.allow_impersonation,
                max_delegation_depth: self.token_exchange.max_delegation_depth,
                accept_refresh_tokens: self.token_exchange.accept_refresh_tokens,
            },
            mtls: self.mtls.to_config(
                self.mtls_base_url
                    .as_deref()
                    .and_then(parse_public_url)
                    .as_deref(),
            ),
        }
    }

    fn to_scope_catalog_and_roles(&self) -> (ScopeCatalog, HashMap<Role, ScopeSet>) {
        let catalog = ScopeCatalog::new(ScopeSet::from_stored(&self.scope_catalog));
        let role_scopes = self
            .role_scopes
            .iter()
            .filter_map(|(role, scopes)| {
                let role = parse_role_name(role)?;
                let scopes = ScopeSet::from_stored(scopes).intersect(catalog.scopes());
                Some((role, scopes))
            })
            .collect();
        (catalog, role_scopes)
    }
}

impl OrganizationSettings {
    /// `global` with these overrides applied.
    pub fn apply(&self, global: &EffectiveSettings) -> EffectiveSettings {
        let mut effective = global.clone();
        // Absent session overrides still apply: an idle nobody set is
        // Keycloak's 30 minutes, not the deployment refresh idle.
        let sessions = self.sessions.clone().unwrap_or_default();
        effective.tokens.sessions = sessions.apply(&global.tokens.sessions);
        if let Some(own) = &self.security_headers {
            effective.security_headers = own.clone();
        }
        if let Some(own) = &self.languages {
            effective.languages = own.clone();
        }
        effective.brute_force = self.brute_force.clone();
        effective.otp = self.otp_policy.unwrap_or_default();
        if let Some(policy) = &self.password_policy {
            // Checked when it was written: use `parse_stored` so legacy inert
            // hashing/threshold tokens saved by earlier releases do not drop
            // active rules, while genuinely unreadable policies still fail closed.
            let rules = PasswordRules::parse_stored(policy);
            effective.password_rules = rules.unwrap_or_else(|_| PasswordRules::unreadable());
        }
        let code = self.authorization_code_ttl_seconds;
        for (value, own) in [
            (&mut effective.oauth.code_ttl, code),
            (
                &mut effective.oauth.interaction_ttl,
                self.interaction_ttl_seconds,
            ),
            (
                &mut effective.oauth.user_action_ttl,
                self.user_action_ttl_seconds,
            ),
            (
                &mut effective.grants.device_code_ttl,
                self.device_code_ttl_seconds,
            ),
            (&mut effective.user_link_ttl, self.user_link_ttl_seconds),
            (&mut effective.admin_link_ttl, self.admin_link_ttl_seconds),
        ] {
            if let Some(seconds) = own {
                *value = Duration::seconds(seconds);
            }
        }
        if let Some(seconds) = self.device_interval_seconds {
            effective.grants.device_interval = seconds;
        }
        if let Some(seconds) = self.mfa_challenge_ttl_seconds {
            effective.hardening.mfa_challenge_ttl = Duration::seconds(seconds);
        }
        if let Some(seconds) = self.access_token_ttl_seconds {
            effective.tokens.access_token_ttl =
                Duration::seconds(seconds).min(global.tokens.access_token_ttl);
        }
        if let Some(alg) = self
            .signing_algorithm
            .as_deref()
            .and_then(SigningAlgorithm::parse)
            .filter(|alg| !global.tokens.pqc_only || alg.is_post_quantum())
        {
            effective.tokens.signing_algorithm = alg;
            if self.response_signing_algorithm.is_none() {
                effective.tokens.response_signing_algorithm = alg;
            }
        }
        if let Some(alg) = self
            .response_signing_algorithm
            .as_deref()
            .and_then(SigningAlgorithm::parse)
            .filter(|alg| !global.tokens.pqc_only || alg.is_post_quantum())
        {
            effective.tokens.response_signing_algorithm = alg;
        }
        if let Some(theme) = &self.theme {
            effective.theme = theme.over(&global.theme);
        }
        effective.custom_domain = self.custom_domain.clone();
        if let Some(enabled) = self.token_exchange_enabled {
            effective.tokens.exchange.enabled = enabled;
        }
        if let Some(allow) = self.allow_impersonation {
            effective.tokens.exchange.allow_impersonation = allow;
        }
        if let Some(policy) = self
            .registration_policy
            .as_deref()
            .and_then(RegistrationPolicy::parse)
        {
            effective.clients.registration_policy = policy;
        }
        if let Some(allowed) = &self.metadata_document_allowed_domains {
            effective.clients.metadata_document_domains.allowed = allowed.clone();
        }
        if let Some(denied) = &self.metadata_document_denied_domains {
            effective.clients.metadata_document_domains.denied = denied.clone();
        }
        if let Some(issuers) = &self.jwt_bearer_issuers {
            effective.clients.jwt_bearer_issuers = trusted_issuers(issuers);
        }
        if let Some(types) = &self.authorization_details_types {
            effective.grants.details = hekatekey_identity::authorization_details::Registry::layered(
                global.grants.details.types(),
                types,
            );
        }
        if let Some(profile) = self.fapi_profile {
            if !global.tokens.pqc_only {
                effective.fapi_profile = global.fapi_profile.max(profile);
            }
        }
        if let Some(allowed) = self.login_with_email_allowed {
            effective.login_with_email_allowed = allowed;
        }
        if let Some(allowed) = self.registration_allowed {
            effective.registration_allowed = allowed;
        }
        if let Some(email) = self.registration_email_as_username {
            effective.registration_email_as_username = email;
        }
        if let Some(verify) = self.verify_email {
            effective.verify_email = verify;
        }
        if let Some(reset) = self.reset_password_allowed {
            effective.reset_password_allowed = reset;
        }
        if let Some(edit) = self.edit_username_allowed {
            effective.edit_username_allowed = edit;
        }
        if let Some(references) = &self.amr_references {
            effective.amr_references = references.clone();
        }
        effective
    }
}

/// The settings as the rest of the crate uses them.
#[derive(Debug, Clone)]
pub struct EffectiveSettings {
    pub auth: AuthConfig,
    pub hardening: LoginHardeningConfig,
    /// An organization's own password rules (none for the deployment, whose
    /// policy applies anyway).
    pub password_rules: PasswordRules,
    /// The security headers of pages, and their languages (per organization
    /// only).
    pub security_headers: BrowserHeaders,
    pub languages: Languages,
    /// An organization's own lockout, which counts at itself; the
    /// deployment's is `hardening.lockout`.
    pub brute_force: Option<BruteForce>,
    /// How the codes of authenticator apps are (per organization only).
    pub otp: OtpPolicy,
    pub tokens: TokenSettings,
    /// Per-address limit on the OAuth endpoints.
    pub oauth_rate_limit: RateLimitPolicy,
    /// Per confidential client on the password grant.
    pub password_grant_rate_limit: RateLimitPolicy,
    /// `None`: tokens are not configured (no `issuer` and no `publicUrl`).
    pub issuer: Option<String>,
    pub scope_catalog: ScopeCatalog,
    pub role_scopes: HashMap<Role, ScopeSet>,
    /// The OAuth provider's tunables.
    pub oauth: crate::oauth::OAuthConfig,
    /// The hosted pages' theme (for an organization: its theme over the
    /// global one).
    pub theme: ThemeSettings,
    /// The organization's custom domain (`None` for the global settings).
    pub custom_domain: Option<String>,
    /// OAuth / OpenID Connect clients (with the organization's overrides).
    pub clients: ClientSettings,
    /// SCIM provisioning limits.
    pub scim: crate::scim::settings::ScimSettings,
    /// The Shared Signals transmitter (deployment-wide).
    pub ssf: crate::ssf::settings::SsfSettings,
    /// The Keycloak-compatible Admin REST API (deployment-wide).
    pub keycloak_admin: crate::keycloak::admin::settings::KeycloakAdminSettings,
    /// The device and CIBA grants, and the authorization details types
    /// (for an organization: its own over the global ones).
    pub grants: crate::oauth::grant_settings::GrantSettings,
    /// The FAPI 2.0 profile (for an organization: the stricter of its own
    /// and the deployment's).
    pub fapi_profile: crate::fapi::FapiProfile,
    /// How long a link in an email is good: one the user asked for, and one
    /// an administrator sent.
    pub user_link_ttl: Duration,
    pub admin_link_ttl: Duration,
    /// Whether an organization's members sign in to it with their email,
    /// whether that is their user name, and whether their email must be
    /// verified before signing in (per organization only).
    pub login_with_email_allowed: bool,
    pub registration_allowed: bool,
    pub registration_email_as_username: bool,
    pub verify_email: bool,
    pub reset_password_allowed: bool,
    pub edit_username_allowed: bool,
    /// Authenticator AMR references. Empty keeps the session's own `amr`.
    pub amr_references: Vec<hekatekey_identity::keycloak_import::AmrReference>,
    /// OpenID Connect logout (deployment-wide).
    pub logout: crate::logout::settings::LogoutSettings,
    /// NIST SP 800-63B-4 password length and breached-password policy.
    pub password_policy: PasswordPolicy,
    /// WebAuthn / Passkeys (FIDO2) relying party settings.
    pub webauthn: WebAuthnConfig,
}

impl EffectiveSettings {
    /// What a signed-in member with `role` holds.
    pub fn scopes_for_role(&self, role: Role) -> ScopeSet {
        self.role_scopes.get(&role).cloned().unwrap_or_default()
    }

    /// Resolve the WebAuthn [`hekatekey_identity::webauthn::RelyingParty`] from
    /// the configured `issuer` / `publicUrl` and `webauthn` settings.
    pub fn relying_party(&self) -> Result<hekatekey_identity::webauthn::RelyingParty, Error> {
        let base_url = self
            .issuer
            .as_deref()
            .or(self.auth.public_url.as_deref())
            .ok_or_else(|| {
                Error::invalid(
                    "issuer",
                    "WebAuthn requires `issuer` or `publicUrl` to be configured in deployment settings",
                )
            })?;
        let mut extra_origins = self.webauthn.allowed_origins.clone();
        if let (Some(issuer), Some(public_url)) =
            (self.issuer.as_deref(), self.auth.public_url.as_deref())
        {
            if issuer != public_url {
                if let Ok(url) = url::Url::parse(public_url) {
                    if let Ok(origin) = hekatekey_identity::webauthn::normalize_origin(&url) {
                        if !extra_origins.contains(&origin) {
                            extra_origins.push(origin);
                        }
                    }
                }
            }
        }
        hekatekey_identity::webauthn::RelyingParty::from_base_url(
            base_url,
            self.webauthn.rp_id.as_deref(),
            &self.webauthn.rp_name,
            &extra_origins,
        )
    }
}

impl Default for EffectiveSettings {
    fn default() -> Self {
        GlobalSettings::default().to_effective()
    }
}

/// One consistent reading of every settings document.
#[derive(Debug, Clone, Default)]
pub struct SettingsSnapshot {
    global: Arc<EffectiveSettings>,
    organizations: HashMap<Uuid, Arc<EffectiveSettings>>,
    /// The one organization of each custom domain.
    hosts: HashMap<String, Uuid>,
    /// Stored fields without effect.
    ignored: Vec<IgnoredField>,
}

impl SettingsSnapshot {
    /// Build from raw documents: `global` (`None` = all defaults) and each
    /// organization's overrides. A field this version does not know is
    /// ignored; a document that does not parse otherwise is an error — the server must not silently run on defaults when the
    /// operator configured something else.
    pub fn from_documents(
        global: Option<&serde_json::Value>,
        organizations: &[(Uuid, serde_json::Value)],
    ) -> Result<Self, Error> {
        let mut ignored = Vec::new();
        let mut ignore = |organization, paths: Vec<String>| {
            ignored.extend(
                paths
                    .into_iter()
                    .map(|path| IgnoredField { organization, path }),
            );
        };
        let global_doc: GlobalSettings = match global {
            None => GlobalSettings::default(),
            Some(document) => {
                let (parsed, paths) = load_stored(document).map_err(|e| {
                    Error::Internal(format!("the stored global settings do not parse: {e}"))
                })?;
                ignore(None, paths);
                parsed
            }
        };
        let global = Arc::new(global_doc.to_effective());
        let mut by_org = HashMap::new();
        let mut named: HashMap<String, Vec<Uuid>> = HashMap::new();
        for (org_id, document) in organizations {
            let (overrides, paths) =
                load_stored::<OrganizationSettings>(document).map_err(|e| {
                    Error::Internal(format!(
                        "the stored settings of organization {org_id} do not parse: {e}"
                    ))
                })?;
            ignore(Some(*org_id), paths);
            if let Some(domain) = &overrides.custom_domain {
                named.entry(host_name(domain)).or_default().push(*org_id);
            }
            let policy = overrides.password_policy.as_deref();
            if let Some(Err(e)) = policy.map(PasswordRules::parse_stored) {
                tracing::error!(%org_id, error = %e, "the organization's password policy cannot be \
                     read: its members cannot set a password until an operator corrects it");
            }
            by_org.insert(*org_id, Arc::new(overrides.apply(&global)));
        }
        let mut hosts = HashMap::new();
        for (domain, organizations) in named {
            if let [only] = organizations[..] {
                hosts.insert(domain, only);
                continue;
            }
            for org_id in organizations {
                ignore(Some(org_id), vec![CUSTOM_DOMAIN.to_string()]);
            }
        }
        Ok(SettingsSnapshot {
            global,
            organizations: by_org,
            hosts,
            ignored,
        })
    }

    pub fn global(&self) -> Arc<EffectiveSettings> {
        self.global.clone()
    }

    /// The organization whose custom domain is `host`, compared by
    /// [`host_name`]. Nobody's, when several have it: only settings from
    /// before the storage refused that can be so.
    pub fn org_for_host(&self, host: &str) -> Option<Uuid> {
        self.hosts.get(&host_name(host)).copied()
    }

    /// Every organization with settings of its own.
    pub fn organizations(&self) -> impl Iterator<Item = (Uuid, &EffectiveSettings)> {
        let organizations = self.organizations.iter();
        organizations.map(|(org_id, settings)| (*org_id, settings.as_ref()))
    }

    /// The settings in force for `org_id`: its overrides over the global
    /// settings, or the global settings.
    pub fn for_org(&self, org_id: Uuid) -> Arc<EffectiveSettings> {
        if let Some(own) = self.organizations.get(&org_id) {
            return own.clone();
        }
        // A realm with no settings document still has Keycloak's idle
        // default. The global settings themselves stay the deployment's.
        let mut effective = (*self.global).clone();
        effective.tokens.sessions =
            LifetimeOverrides::default().apply(&self.global.tokens.sessions);
        Arc::new(effective)
    }
}

/// The in-memory copy of the settings; see the module doc comment.
pub struct SettingsCache {
    pub(crate) store: Arc<dyn SettingsStore>,
    cached: RwLock<Option<(Arc<SettingsSnapshot>, Instant)>>,
    reload_lock: tokio::sync::Mutex<()>,
    refresh: StdDuration,
    ignored: IgnoredFields,
}

impl SettingsCache {
    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        SettingsCache {
            store: storage.settings.clone(),
            cached: RwLock::new(None),
            reload_lock: tokio::sync::Mutex::new(()),
            refresh: SETTINGS_REFRESH,
            ignored: IgnoredFields::default(),
        }
    }

    /// Use another refresh interval (tests).
    pub fn with_refresh(mut self, refresh: StdDuration) -> Self {
        self.refresh = refresh;
        self
    }

    /// The current settings, re-read when the cached copy is older than the
    /// refresh interval.
    pub async fn snapshot(&self) -> Result<Arc<SettingsSnapshot>, Error> {
        if let Some((snapshot, loaded)) = self.cached.read().expect("settings lock").as_ref() {
            if loaded.elapsed() < self.refresh {
                return Ok(snapshot.clone());
            }
        }
        let _guard = self.reload_lock.lock().await;
        if let Some((snapshot, loaded)) = self.cached.read().expect("settings lock").as_ref() {
            if loaded.elapsed() < self.refresh {
                return Ok(snapshot.clone());
            }
        }
        self.reload_locked().await
    }

    /// Re-read now (after a write).
    pub async fn reload(&self) -> Result<Arc<SettingsSnapshot>, Error> {
        let _guard = self.reload_lock.lock().await;
        self.reload_locked().await
    }

    async fn reload_locked(&self) -> Result<Arc<SettingsSnapshot>, Error> {
        let rows = self.store.list().await?;
        let mut global = None;
        let mut organizations = Vec::new();
        for row in rows {
            match row.scope {
                SettingsScope::Global => global = Some(row.document),
                SettingsScope::Organization(org_id) => organizations.push((org_id, row.document)),
            }
        }
        let snapshot = Arc::new(SettingsSnapshot::from_documents(
            global.as_ref(),
            &organizations,
        )?);
        self.ignored.warn_about(&snapshot.ignored);
        *self.cached.write().expect("settings lock") = Some((snapshot.clone(), Instant::now()));
        Ok(snapshot)
    }
}
