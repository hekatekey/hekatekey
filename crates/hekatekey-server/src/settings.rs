//! Every runtime setting, stored in the database — never read from the
//! environment.
//!
//! Two documents shapes, both JSON in `hekatekey_settings` (see
//! `hekatekey_postgres::settings_store`):
//!
//! - [`GlobalSettings`] — one per deployment. Every field has a safe
//!   [`Default`]; a stored document may omit any of them.
//! - [`OrganizationSettings`] — optional, one per organization, overriding
//!   the few settings that make sense per organization. An absent field
//!   follows the global value.
//!
//! Both are validated before every write ([`GlobalSettings::validate`],
//! [`OrganizationSettings::validate`]) and turned into the typed runtime
//! structures the rest of the crate uses ([`EffectiveSettings`]: the
//! existing [`AuthConfig`], [`LoginHardeningConfig`] and [`TokenSettings`]).
//!
//! [`SettingsCache`] keeps the parsed documents in memory and re-reads them
//! at most every [`SETTINGS_REFRESH`], and immediately after a write through
//! this process; another instance picks a write up within that interval.
//!
//! `docs/configuration.md` documents every field.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};
use std::time::{Duration as StdDuration, Instant};

use chrono::Duration;
use hekatekey_core::Error;
use hekatekey_identity::client::{is_valid_scope_name, ScopeCatalog, ScopeSet};
use hekatekey_identity::lockout::LockoutPolicy;
use hekatekey_identity::password_policy::{
    PasswordPolicy, MAX_ALLOWED_MAX_LENGTH, MAX_ALLOWED_MIN_LENGTH, MIN_ALLOWED_MAX_LENGTH,
    MIN_ALLOWED_MIN_LENGTH,
};
use hekatekey_identity::rate_limit::RateLimitPolicy;
use hekatekey_identity::role::Role;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::storage::{SettingsStore, Storage};
use hekatekey_postgres::SettingsScope;
use serde::{Deserialize, Serialize};
use sqlx::PgPool;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::client_ip::{Cidr, TrustedProxies};
use crate::auth::login_hardening::LoginHardeningConfig;
use crate::auth::mail::{parse_public_url, MailerKind};
use crate::auth::token_routes::{DpopConfig, ExchangePolicy, TokenSettings};
use crate::auth::{AuthConfig, SignupPolicy};
use crate::clients::settings::{
    trusted_issuers, validate_org_overrides, ClientSettings, ClientSettingsDocument,
    JwtBearerIssuerDocument, RegistrationPolicy,
};
use crate::ui::theme::ThemeSettings;

/// How long a cached copy of the settings is used before it is re-read.
pub const SETTINGS_REFRESH: StdDuration = StdDuration::from_secs(10);

/// Roles a `roleScopes` entry may name.
const MAPPABLE_ROLES: [Role; 4] = [Role::Owner, Role::Admin, Role::Member, Role::Viewer];

// ── documents ────────────────────────────────────────────────────────────

/// Per-account lockout after repeated failed sign-ins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LockoutSettings {
    /// Failures within `windowSeconds` that lock the account (1 to 100).
    pub max_failures: u32,
    /// How far back failures are counted (60 to 86400 seconds).
    pub window_seconds: i64,
    /// How long a lock lasts (60 to 86400 seconds).
    pub lock_seconds: i64,
}

impl Default for LockoutSettings {
    fn default() -> Self {
        let policy = LockoutPolicy::default();
        LockoutSettings {
            max_failures: policy.max_failed_attempts,
            window_seconds: policy.reset_window.num_seconds(),
            lock_seconds: policy.lockout_duration.num_seconds(),
        }
    }
}

/// Requests per client address per endpoint on the sign-in routes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RateLimitSettings {
    /// Requests allowed per window (1 to 100000).
    pub max_requests: u32,
    /// Window length (1 to 86400 seconds).
    pub window_seconds: i64,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        let config = LoginHardeningConfig::default();
        RateLimitSettings {
            max_requests: config.rate_limit.max_requests,
            window_seconds: config.rate_limit.window.num_seconds(),
        }
    }
}

/// The OAuth 2.0 / OpenID Connect provider's tunables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct OAuthSettings {
    /// Lifetime of an authorization code (10 to 600 seconds).
    pub authorization_code_ttl_seconds: i64,
    /// How long a sign-in started at the authorization endpoint may take
    /// (60 to 3600 seconds).
    pub interaction_ttl_seconds: i64,
    /// Lifetime of an ID token (60 to 86400 seconds).
    pub id_token_ttl_seconds: i64,
    /// Lifetime of a pushed authorization request's `request_uri`, the
    /// `expires_in` of `POST /oauth/par` (10 to 599 seconds).
    pub pushed_request_ttl_seconds: i64,
    /// Refuse every authorization request that does not come through
    /// `POST /oauth/par` (RFC 9126 §5 `require_pushed_authorization_requests`).
    pub require_pushed_authorization_requests: bool,
    /// Development only: let web clients use the `http` redirect URIs on a
    /// loopback host (`localhost`, `127.0.0.1`, `[::1]`) that registration
    /// accepts. Off, an authorization response goes over plain `http` only
    /// to a native app's loopback interface (RFC 9700 §2.6, RFC 8252 §7.3).
    pub allow_loopback_http_redirects: bool,
}

impl Default for OAuthSettings {
    fn default() -> Self {
        let config = crate::oauth::OAuthConfig::default();
        OAuthSettings {
            authorization_code_ttl_seconds: config.code_ttl.num_seconds(),
            interaction_ttl_seconds: config.interaction_ttl.num_seconds(),
            id_token_ttl_seconds: config.id_token_ttl.num_seconds(),
            pushed_request_ttl_seconds: config.pushed_request_ttl.num_seconds(),
            require_pushed_authorization_requests: config.require_pushed_authorization_requests,
            allow_loopback_http_redirects: config.allow_loopback_http_redirects,
        }
    }
}

/// Second-factor settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct MfaSettings {
    /// How long a sign-in waits for its second factor (30 to 1800 seconds).
    pub challenge_ttl_seconds: i64,
    /// The name an authenticator app shows above the account (1 to 64
    /// characters, no `:`).
    pub totp_issuer: String,
}

impl Default for MfaSettings {
    fn default() -> Self {
        let config = LoginHardeningConfig::default();
        MfaSettings {
            challenge_ttl_seconds: config.mfa_challenge_ttl.num_seconds(),
            totp_issuer: config.totp_issuer,
        }
    }
}

/// WebAuthn / Passkeys (FIDO2) relying party settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct WebAuthnSettings {
    /// Relying Party ID (domain name, e.g. `auth.example.com`).
    /// `null`: derived from the configured `issuer` or `publicUrl` host.
    pub rp_id: Option<String>,
    /// Human-readable Relying Party display name shown by authenticators
    /// (1 to 120 characters).
    pub rp_name: String,
    /// Additional allowed WebAuthn origins (`scheme://host[:port]`) besides
    /// the origin(s) derived from `issuer` and `publicUrl`.
    pub allowed_origins: Vec<String>,
    /// Lifetime of a WebAuthn registration or login challenge (30 to 600
    /// seconds).
    pub challenge_ttl_seconds: i64,
    /// Require user verification (biometric / PIN) during registration and
    /// sign-in ceremonies.
    pub require_user_verification: bool,
}

impl Default for WebAuthnSettings {
    fn default() -> Self {
        WebAuthnSettings {
            rp_id: None,
            rp_name: "Hekatekey".to_string(),
            allowed_origins: Vec::new(),
            challenge_ttl_seconds:
                hekatekey_identity::webauthn::DEFAULT_WEBAUTHN_CHALLENGE_TTL_SECS,
            require_user_verification: false,
        }
    }
}

/// Runtime WebAuthn configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebAuthnConfig {
    pub rp_id: Option<String>,
    pub rp_name: String,
    pub allowed_origins: Vec<String>,
    pub challenge_ttl: Duration,
    pub require_user_verification: bool,
}

/// Access tokens, refresh tokens and signing keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TokenSettingsDocument {
    /// `aud` of every token. `null`: the issuer.
    pub audience: Option<String>,
    /// Access-token lifetime (60 to 3600 seconds).
    pub access_token_ttl_seconds: i64,
    /// A refresh token unused this long expires (300 seconds to 365 days).
    pub refresh_idle_timeout_seconds: i64,
    /// A refresh family's hard limit (at least the idle timeout, at most
    /// 365 days).
    pub refresh_absolute_lifetime_seconds: i64,
    /// `ML-DSA-65` (default), `ML-DSA-87`, `ES256`, `RS256` or `PS256`:
    /// the algorithm access tokens are signed with.
    pub signing_algorithm: String,
    /// `ML-DSA-65` (default), `ML-DSA-87`, `ES256`, `RS256` or `PS256`:
    /// the algorithm of ID tokens, JARM responses, logout tokens and JWT
    /// introspection responses for clients that registered none. A client
    /// can still register its own (`id_token_signed_response_alg` and
    /// friends), e.g. `ES256` when its library cannot verify ML-DSA. FAPI
    /// 2.0 clients always get PS256 or ES256.
    pub response_signing_algorithm: String,
    /// How much longer than the access-token lifetime a demoted key stays
    /// published (0 to 86400 seconds; a safe floor always applies).
    pub key_retire_grace_seconds: i64,
    /// Clock-skew tolerance (0 to 300 seconds).
    pub clock_leeway_seconds: i64,
    /// Owners of this organization may rotate signing keys, besides
    /// platform operators.
    pub key_admin_org: Option<Uuid>,
}

impl Default for TokenSettingsDocument {
    fn default() -> Self {
        let settings = TokenSettings::default();
        TokenSettingsDocument {
            audience: settings.audience,
            access_token_ttl_seconds: settings.access_token_ttl.num_seconds(),
            refresh_idle_timeout_seconds: settings.refresh_idle_timeout.num_seconds(),
            refresh_absolute_lifetime_seconds: settings.refresh_absolute_lifetime.num_seconds(),
            signing_algorithm: settings.signing_algorithm.as_str().to_string(),
            response_signing_algorithm: settings.response_signing_algorithm.as_str().to_string(),
            key_retire_grace_seconds: settings.key_retire_grace.num_seconds(),
            clock_leeway_seconds: settings.clock_leeway.num_seconds(),
            key_admin_org: settings.key_admin_org,
        }
    }
}

/// DPoP (RFC 9449): sender-constrained tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct DpopSettings {
    /// JWS algorithms accepted on DPoP proofs, advertised as
    /// `dpop_signing_alg_values_supported`. Asymmetric only: `ES256`,
    /// `ES384`, `EdDSA`, `PS256`, `RS256`.
    pub signing_alg_values: Vec<String>,
    /// Require a server-provided nonce in every proof at the token endpoint
    /// (`use_dpop_nonce`, RFC 9449 §8).
    pub require_nonce: bool,
    /// How often the nonce changes (10 to 3600 seconds); a nonce is
    /// accepted for one to two periods.
    pub nonce_rotation_seconds: i64,
    /// How old a proof's `iat` may be (5 to 300 seconds).
    pub proof_max_age_seconds: i64,
}

impl Default for DpopSettings {
    fn default() -> Self {
        let dpop = TokenSettings::default().dpop;
        DpopSettings {
            signing_alg_values: dpop
                .algorithms
                .iter()
                .map(|alg| alg.as_str().to_string())
                .collect(),
            require_nonce: dpop.require_nonce,
            nonce_rotation_seconds: dpop.nonce_rotation.num_seconds(),
            proof_max_age_seconds: dpop.proof_max_age.num_seconds(),
        }
    }
}

/// Token exchange (RFC 8693) and delegation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct TokenExchangeSettings {
    /// Whether the token-exchange grant is offered at all.
    pub enabled: bool,
    /// Allow exchanges that issue a token for another subject without an
    /// `act` claim recording who acts (impersonation, RFC 8693 §1.1).
    pub allow_impersonation: bool,
    /// Longest delegation chain (`act` nesting) a token may carry (1 to 10).
    pub max_delegation_depth: u32,
    /// Accept refresh tokens as `subject_token`.
    pub accept_refresh_tokens: bool,
}

impl Default for TokenExchangeSettings {
    fn default() -> Self {
        let policy = TokenSettings::default().exchange;
        TokenExchangeSettings {
            enabled: policy.enabled,
            allow_impersonation: policy.allow_impersonation,
            max_delegation_depth: policy.max_delegation_depth,
            accept_refresh_tokens: policy.accept_refresh_tokens,
        }
    }
}

/// Requests per client address per window on the OAuth endpoints (token,
/// introspection, revocation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct OAuthRateLimitSettings {
    /// Requests allowed per window (1 to 1000000).
    pub max_requests: u32,
    /// Window length (1 to 86400 seconds).
    pub window_seconds: i64,
}

impl Default for OAuthRateLimitSettings {
    fn default() -> Self {
        OAuthRateLimitSettings {
            max_requests: 1200,
            window_seconds: 60,
        }
    }
}

/// NIST SP 800-63B-4 password policy and breached-password defense.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PasswordPolicySettings {
    /// Minimum password length (8 to 128 characters; default 8).
    pub min_length: usize,
    /// Optional stricter minimum length when MFA is not enabled on the account
    /// (e.g. `15` for NIST SP 800-63B-4 standalone single-factor passwords;
    /// 8 to 128, or `null` to apply `minLength` uniformly).
    pub min_length_without_mfa: Option<usize>,
    /// Maximum password length (64 to 1024 characters; default 128).
    pub max_length: usize,
    /// Reject passwords in the built-in commonly breached password blocklist
    /// (default `true`).
    pub block_common_passwords: bool,
    /// Query the Have I Been Pwned k-anonymity range API (`/range/{prefix5}`
    /// with `Add-Padding: true`) so breached passwords are refused without
    /// ever sending plaintext or full hashes (default `false`).
    pub hibp_check_enabled: bool,
}

impl Default for PasswordPolicySettings {
    fn default() -> Self {
        let policy = PasswordPolicy::default();
        PasswordPolicySettings {
            min_length: policy.min_length,
            min_length_without_mfa: policy.min_length_without_mfa,
            max_length: policy.max_length,
            block_common_passwords: policy.block_common_passwords,
            hibp_check_enabled: policy.hibp_check_enabled,
        }
    }
}

/// The deployment-wide settings document. Every field is optional in a
/// stored document and defaults to the value shown in
/// `docs/configuration.md`; an unknown field is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct GlobalSettings {
    /// The absolute URL of the web application people use (links in
    /// password-reset and invitation emails point here). `null`: no such
    /// email is sent.
    pub public_url: Option<String>,
    /// `iss` of every token and the base of every URL in the discovery
    /// document: the absolute URL this server's API is reached at. `null`:
    /// `publicUrl`. With neither, the token routes answer 404.
    pub issuer: Option<String>,
    /// `open`, `first-account-only` or `invite-only`.
    pub signup: String,
    /// `log` or `none`.
    pub mailer: String,
    /// Mark the session cookie `Secure` (turn on behind HTTPS).
    pub secure_cookies: bool,
    /// Session lifetime (1 to 8760 hours).
    pub session_ttl_hours: i64,
    pub lockout: LockoutSettings,
    pub rate_limit: RateLimitSettings,
    /// Networks of this deployment's own reverse proxies (CIDR or bare
    /// address). Empty: the TCP peer is always the client.
    pub trusted_proxies: Vec<String>,
    pub mfa: MfaSettings,
    /// WebAuthn / Passkeys (FIDO2) relying party settings.
    pub webauthn: WebAuthnSettings,
    pub tokens: TokenSettingsDocument,
    pub dpop: DpopSettings,
    pub token_exchange: TokenExchangeSettings,
    pub oauth_rate_limit: OAuthRateLimitSettings,
    /// Scope names API keys may be minted with. Empty: none.
    pub scope_catalog: Vec<String>,
    /// Scopes a signed-in member holds, by role (`owner`, `admin`,
    /// `member`, `viewer`); each must be in `scopeCatalog`. A role without
    /// an entry holds none.
    pub role_scopes: BTreeMap<String, Vec<String>>,
    /// The authorization endpoint, codes and ID tokens.
    pub oauth: OAuthSettings,
    /// The hosted pages' look (see docs/ui-customization.md).
    pub theme: ThemeSettings,
    /// OAuth / OpenID Connect clients: registration, client ID metadata
    /// documents, request objects, client assertions.
    pub clients: ClientSettingsDocument,
    /// SCIM provisioning limits.
    pub scim: crate::scim::settings::ScimSettingsDocument,
    /// The Shared Signals transmitter (SSF 1.0, CAEP, RISC).
    pub ssf: crate::ssf::settings::SsfSettingsDocument,
    /// The Keycloak-compatible Admin REST API (see `interop/keycloak-admin/README.md`).
    pub keycloak_admin: crate::keycloak::admin::settings::KeycloakAdminSettings,
    /// Mutual-TLS client authentication and certificate-bound tokens
    /// (RFC 8705).
    pub mtls: crate::mtls::MtlsSettingsDocument,
    /// Where clients reach the token, introspection and revocation
    /// endpoints with mutual TLS when that is another host (or path) than
    /// the issuer, advertised as `mtls_endpoint_aliases` (RFC 8705 §5).
    /// `null`: no aliases. Needs `mtls.enabled`.
    pub mtls_base_url: Option<String>,
    /// The Device Authorization Grant (RFC 8628).
    pub device_authorization: crate::oauth::grant_settings::DeviceSettingsDocument,
    /// Client-Initiated Backchannel Authentication (CIBA Core 1.0).
    pub ciba: crate::oauth::grant_settings::CibaSettingsDocument,
    /// Rich authorization requests (RFC 9396): the accepted types.
    pub authorization_details: crate::oauth::grant_settings::AuthorizationDetailsSettingsDocument,
    /// The FAPI 2.0 profile every client is held to: `none`,
    /// `fapi2-security` or `fapi2-message-signing` (see `crate::fapi`).
    /// Organizations and clients may raise it, never lower it.
    pub fapi_profile: crate::fapi::FapiProfile,
    /// OpenID Connect logout: RP-initiated, front- and back-channel.
    pub logout: crate::logout::settings::LogoutSettingsDocument,
    /// NIST SP 800-63B-4 password length and breached-password policy.
    pub password_policy: PasswordPolicySettings,
}

impl Default for GlobalSettings {
    fn default() -> Self {
        let auth = AuthConfig::default();
        GlobalSettings {
            public_url: None,
            issuer: None,
            signup: auth.signup.as_str().to_string(),
            mailer: auth.mailer.as_str().to_string(),
            secure_cookies: auth.secure_cookies,
            session_ttl_hours: auth.session_ttl.num_hours(),
            lockout: LockoutSettings::default(),
            rate_limit: RateLimitSettings::default(),
            trusted_proxies: Vec::new(),
            mfa: MfaSettings::default(),
            webauthn: WebAuthnSettings::default(),
            tokens: TokenSettingsDocument::default(),
            dpop: DpopSettings::default(),
            token_exchange: TokenExchangeSettings::default(),
            oauth_rate_limit: OAuthRateLimitSettings::default(),
            scope_catalog: Vec::new(),
            role_scopes: BTreeMap::new(),
            oauth: OAuthSettings::default(),
            theme: ThemeSettings::default(),
            clients: ClientSettingsDocument::default(),
            scim: crate::scim::settings::ScimSettingsDocument::default(),
            ssf: crate::ssf::settings::SsfSettingsDocument::default(),
            keycloak_admin: Default::default(),
            mtls: crate::mtls::MtlsSettingsDocument::default(),
            mtls_base_url: None,
            device_authorization: Default::default(),
            ciba: Default::default(),
            authorization_details: Default::default(),
            fapi_profile: crate::fapi::FapiProfile::None,
            logout: crate::logout::settings::LogoutSettingsDocument::default(),
            password_policy: PasswordPolicySettings::default(),
        }
    }
}

/// Per-organization overrides. `null`/absent follows the global setting.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct OrganizationSettings {
    /// Session lifetime for sessions in this organization (1 to 8760
    /// hours).
    pub session_ttl_hours: Option<i64>,
    /// Second-factor wait for sign-ins into this organization (30 to 1800
    /// seconds).
    pub mfa_challenge_ttl_seconds: Option<i64>,
    /// Access-token lifetime for this organization's tokens (60 to 3600
    /// seconds). Can shorten the global lifetime, never lengthen it: a
    /// longer value is capped at the global one when used, because signing
    /// keys are retired on the global lifetime's schedule.
    pub access_token_ttl_seconds: Option<i64>,
    /// This organization's look, laid over the global theme field by field.
    pub theme: Option<ThemeSettings>,
    /// A host name (`login.acme.com`) whose requests are this
    /// organization's: its theme, and its organization preselected at
    /// sign-in. TLS and routing for it are the deployment's proxy's job.
    pub custom_domain: Option<String>,
    /// Whether this organization offers token exchange.
    pub token_exchange_enabled: Option<bool>,
    /// Whether this organization allows impersonation by token exchange.
    pub allow_impersonation: Option<bool>,
    /// Who may register clients into this organization through
    /// `POST /oauth/register`: `open`, `initial-access-token` or
    /// `disabled`.
    pub registration_policy: Option<String>,
    /// Hosts client ID metadata documents are accepted from when this
    /// organization is involved (replaces the global list).
    pub metadata_document_allowed_domains: Option<Vec<String>>,
    /// Hosts never accepted (replaces the global list).
    pub metadata_document_denied_domains: Option<Vec<String>>,
    /// Issuers whose JWT authorization grants (RFC 7523) this
    /// organization's clients may exchange for tokens.
    pub jwt_bearer_issuers: Option<Vec<JwtBearerIssuerDocument>>,
    /// Authorization details types (RFC 9396) this organization accepts
    /// besides the global ones; a type named in both uses this one.
    #[schema(value_type = Option<Vec<Object>>)]
    pub authorization_details_types:
        Option<Vec<hekatekey_identity::authorization_details::DetailsType>>,
    /// The FAPI 2.0 profile this organization's clients are held to; it
    /// can only be stricter than the deployment's (the stricter applies).
    pub fapi_profile: Option<crate::fapi::FapiProfile>,
}

// ── validation ───────────────────────────────────────────────────────────

/// One problem with a settings document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SettingsViolation {
    /// The JSON path of the offending field, e.g. `lockout.maxFailures`.
    pub field: String,
    pub message: String,
}

/// Every problem found, not just the first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SettingsErrors(pub Vec<SettingsViolation>);

impl SettingsErrors {
    pub(crate) fn push(&mut self, field: &str, message: impl Into<String>) {
        self.0.push(SettingsViolation {
            field: field.to_string(),
            message: message.into(),
        });
    }

    pub(crate) fn range(&mut self, field: &str, value: i64, min: i64, max: i64) {
        if !(min..=max).contains(&value) {
            self.push(field, format!("must be between {min} and {max}"));
        }
    }

    fn into_result(self) -> Result<(), SettingsErrors> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(self)
        }
    }
}

impl std::fmt::Display for SettingsErrors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let parts: Vec<String> = self
            .0
            .iter()
            .map(|violation| format!("{}: {}", violation.field, violation.message))
            .collect();
        write!(f, "invalid settings: {}", parts.join("; "))
    }
}

impl From<SettingsErrors> for Error {
    fn from(e: SettingsErrors) -> Self {
        let field = e.0.first().map(|v| v.field.clone()).unwrap_or_default();
        Error::invalid(field, e.to_string())
    }
}

fn parse_role_name(raw: &str) -> Option<Role> {
    MAPPABLE_ROLES.into_iter().find(|role| role.as_str() == raw)
}

/// A DNS host name: lower-case labels of letters, digits and hyphens.
pub fn is_valid_host_name(raw: &str) -> bool {
    raw.len() <= 253
        && raw.contains('.')
        && raw.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        })
}

fn push_theme_violations(errors: &mut SettingsErrors, prefix: &str, theme: &ThemeSettings) {
    for (field, message) in theme.violations() {
        errors.push(&format!("{prefix}.{field}"), message);
    }
}

/// Whether `url` (normalized) may be the token issuer: `https`, or `http`
/// on a loopback host.
pub(crate) fn is_secure_issuer(url: &str) -> bool {
    if url.starts_with("https://") {
        return true;
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost") || host == "::1" || host.starts_with("127.")
}

fn valid_audience(raw: &str) -> bool {
    !raw.trim().is_empty() && raw.len() <= 512 && !raw.chars().any(char::is_whitespace)
}

impl GlobalSettings {
    /// Every rule a stored document must satisfy.
    pub fn validate(&self) -> Result<(), SettingsErrors> {
        let mut errors = SettingsErrors::default();
        if let Some(url) = &self.public_url {
            if parse_public_url(url).is_none() {
                errors.push("publicUrl", "must be an absolute http(s) URL");
            }
        }
        if let Some(url) = &self.issuer {
            if parse_public_url(url).is_none() {
                errors.push("issuer", "must be an absolute http(s) URL");
            }
        }
        // Every endpoint URL in the metadata document is built from the
        // issuer (or, without one, the public URL): none may be plain HTTP
        // (RFC 7009 §2, RFC 8414 §2, RFC 9700 §2.6), except on a loopback
        // host for development.
        let effective_issuer = self.issuer.as_ref().or(self.public_url.as_ref());
        if let Some(url) = effective_issuer.and_then(|url| parse_public_url(url)) {
            if url.contains(['?', '#']) {
                errors.push(
                    if self.issuer.is_some() {
                        "issuer"
                    } else {
                        "publicUrl"
                    },
                    "the token issuer has no query or fragment (RFC 8414 §2)",
                );
            } else if !is_secure_issuer(&url) {
                errors.push(
                    if self.issuer.is_some() {
                        "issuer"
                    } else {
                        "publicUrl"
                    },
                    "the token issuer must be an https URL (http only on a loopback host, for development)",
                );
            }
        }
        if SignupPolicy::parse(&self.signup).is_none() {
            errors.push(
                "signup",
                "must be `open`, `first-account-only` or `invite-only`",
            );
        }
        if MailerKind::parse(&self.mailer).is_none() {
            errors.push("mailer", "must be `log` or `none`");
        }
        errors.range("sessionTtlHours", self.session_ttl_hours, 1, 8760);
        errors.range(
            "lockout.maxFailures",
            i64::from(self.lockout.max_failures),
            1,
            100,
        );
        errors.range(
            "lockout.windowSeconds",
            self.lockout.window_seconds,
            60,
            86_400,
        );
        errors.range("lockout.lockSeconds", self.lockout.lock_seconds, 60, 86_400);
        errors.range(
            "rateLimit.maxRequests",
            i64::from(self.rate_limit.max_requests),
            1,
            100_000,
        );
        errors.range(
            "rateLimit.windowSeconds",
            self.rate_limit.window_seconds,
            1,
            86_400,
        );
        errors.range(
            "oauth.authorizationCodeTtlSeconds",
            self.oauth.authorization_code_ttl_seconds,
            10,
            600,
        );
        errors.range(
            "oauth.interactionTtlSeconds",
            self.oauth.interaction_ttl_seconds,
            60,
            3600,
        );
        errors.range(
            "oauth.idTokenTtlSeconds",
            self.oauth.id_token_ttl_seconds,
            60,
            86_400,
        );
        errors.range(
            "oauth.pushedRequestTtlSeconds",
            self.oauth.pushed_request_ttl_seconds,
            10,
            hekatekey_identity::par::MAX_REQUEST_URI_TTL_SECONDS,
        );
        push_theme_violations(&mut errors, "theme", &self.theme);
        for (index, entry) in self.trusted_proxies.iter().enumerate() {
            if Cidr::parse(entry).is_none() {
                errors.push(
                    &format!("trustedProxies[{index}]"),
                    format!("`{entry}` is not a network (address or address/prefix)"),
                );
            }
        }
        errors.range(
            "mfa.challengeTtlSeconds",
            self.mfa.challenge_ttl_seconds,
            30,
            1800,
        );
        let issuer = self.mfa.totp_issuer.trim();
        if issuer.is_empty() || issuer.chars().count() > 64 || issuer.contains(':') {
            errors.push("mfa.totpIssuer", "must be 1 to 64 characters without `:`");
        }
        let tokens = &self.tokens;
        if let Some(audience) = &tokens.audience {
            if !valid_audience(audience) {
                errors.push(
                    "tokens.audience",
                    "must be a non-empty string without spaces",
                );
            }
        }
        errors.range(
            "tokens.accessTokenTtlSeconds",
            tokens.access_token_ttl_seconds,
            60,
            3600,
        );
        errors.range(
            "tokens.refreshIdleTimeoutSeconds",
            tokens.refresh_idle_timeout_seconds,
            300,
            365 * 86_400,
        );
        errors.range(
            "tokens.refreshAbsoluteLifetimeSeconds",
            tokens.refresh_absolute_lifetime_seconds,
            300,
            365 * 86_400,
        );
        if tokens.refresh_absolute_lifetime_seconds < tokens.refresh_idle_timeout_seconds {
            errors.push(
                "tokens.refreshAbsoluteLifetimeSeconds",
                "must be at least refreshIdleTimeoutSeconds",
            );
        }
        for (field, value) in [
            ("tokens.signingAlgorithm", &tokens.signing_algorithm),
            (
                "tokens.responseSigningAlgorithm",
                &tokens.response_signing_algorithm,
            ),
        ] {
            if SigningAlgorithm::parse(value).is_none() {
                errors.push(
                    field,
                    "must be `ML-DSA-65`, `ML-DSA-87`, `ES256`, `RS256` or `PS256`",
                );
            }
        }
        errors.range(
            "tokens.keyRetireGraceSeconds",
            tokens.key_retire_grace_seconds,
            0,
            86_400,
        );
        errors.range(
            "tokens.clockLeewaySeconds",
            tokens.clock_leeway_seconds,
            0,
            300,
        );
        if self.dpop.signing_alg_values.is_empty() {
            errors.push("dpop.signingAlgValues", "at least one algorithm");
        }
        for (index, alg) in self.dpop.signing_alg_values.iter().enumerate() {
            if !hekatekey_resource::JwsAlgorithm::parse(alg).is_some_and(|alg| !alg.is_symmetric())
            {
                errors.push(
                    &format!("dpop.signingAlgValues[{index}]"),
                    "must be an asymmetric JWS algorithm: RS256, RS384, RS512, PS256, PS384, PS512, ES256, ES384 or EdDSA",
                );
            }
        }
        errors.range(
            "dpop.nonceRotationSeconds",
            self.dpop.nonce_rotation_seconds,
            10,
            3600,
        );
        errors.range(
            "dpop.proofMaxAgeSeconds",
            self.dpop.proof_max_age_seconds,
            5,
            300,
        );
        errors.range(
            "tokenExchange.maxDelegationDepth",
            i64::from(self.token_exchange.max_delegation_depth),
            1,
            10,
        );
        errors.range(
            "oauthRateLimit.maxRequests",
            i64::from(self.oauth_rate_limit.max_requests),
            1,
            1_000_000,
        );
        errors.range(
            "oauthRateLimit.windowSeconds",
            self.oauth_rate_limit.window_seconds,
            1,
            86_400,
        );
        let mut catalog = ScopeSet::empty();
        for (index, name) in self.scope_catalog.iter().enumerate() {
            match hekatekey_identity::client::Scope::parse(name) {
                Ok(scope) => catalog.insert(scope),
                Err(e) => errors.push(&format!("scopeCatalog[{index}]"), e.to_string()),
            }
        }
        if self.scope_catalog.len() > 1000 {
            errors.push("scopeCatalog", "at most 1000 scopes");
        }
        for (role, scopes) in &self.role_scopes {
            if parse_role_name(role).is_none() {
                errors.push(
                    &format!("roleScopes.{role}"),
                    "must be one of owner, admin, member, viewer",
                );
            }
            for scope in scopes {
                if !is_valid_scope_name(scope) {
                    errors.push(
                        &format!("roleScopes.{role}"),
                        format!("`{scope}` is not a valid scope name"),
                    );
                } else if !catalog.allows(scope) {
                    errors.push(
                        &format!("roleScopes.{role}"),
                        format!("`{scope}` is not in scopeCatalog"),
                    );
                }
            }
        }
        self.clients.validate(&mut errors);
        self.scim.validate(&mut errors);
        let effective_issuer = self
            .issuer
            .as_deref()
            .or(self.public_url.as_deref())
            .and_then(parse_public_url);
        self.ssf.validate(effective_issuer.as_deref(), &mut errors);
        if let Some(url) = &self.mtls_base_url {
            match parse_public_url(url) {
                Some(url) if url.contains(['?', '#']) => {
                    errors.push("mtlsBaseUrl", "has no query or fragment")
                }
                Some(url) if !is_secure_issuer(&url) => errors.push(
                    "mtlsBaseUrl",
                    "must be an https URL (http only on a loopback host, for development)",
                ),
                Some(_) => {}
                None => errors.push("mtlsBaseUrl", "must be an absolute http(s) URL"),
            }
        }
        self.mtls
            .validate(self.mtls_base_url.as_deref(), &mut errors);
        self.device_authorization.validate(&mut errors);
        self.ciba.validate(&mut errors);
        crate::oauth::grant_settings::validate_types(
            &mut errors,
            "authorizationDetails.types",
            &self.authorization_details.types,
        );
        self.logout.validate(&mut errors);
        errors.range(
            "passwordPolicy.minLength",
            self.password_policy.min_length as i64,
            MIN_ALLOWED_MIN_LENGTH as i64,
            MAX_ALLOWED_MIN_LENGTH as i64,
        );
        errors.range(
            "passwordPolicy.maxLength",
            self.password_policy.max_length as i64,
            MIN_ALLOWED_MAX_LENGTH as i64,
            MAX_ALLOWED_MAX_LENGTH as i64,
        );
        if self.password_policy.min_length > self.password_policy.max_length {
            errors.push("passwordPolicy.minLength", "must be at most maxLength");
        }
        if let Some(standalone) = self.password_policy.min_length_without_mfa {
            errors.range(
                "passwordPolicy.minLengthWithoutMfa",
                standalone as i64,
                MIN_ALLOWED_MIN_LENGTH as i64,
                MAX_ALLOWED_MIN_LENGTH as i64,
            );
            if standalone > self.password_policy.max_length {
                errors.push(
                    "passwordPolicy.minLengthWithoutMfa",
                    "must be at most maxLength",
                );
            }
        }
        errors.range(
            "webauthn.challengeTtlSeconds",
            self.webauthn.challenge_ttl_seconds,
            30,
            600,
        );
        let rp_name = self.webauthn.rp_name.trim();
        if rp_name.is_empty()
            || rp_name.chars().count() > hekatekey_identity::webauthn::MAX_PASSKEY_LABEL_LEN
        {
            errors.push("webauthn.rpName", "must be 1 to 120 characters");
        }
        if let Some(rp_id) = self.webauthn.rp_id.as_deref() {
            let trimmed = rp_id.trim();
            let valid_rp = !trimmed.is_empty()
                && !trimmed.chars().any(char::is_whitespace)
                && !trimmed.contains(['/', ':', '?', '#'])
                && (trimmed.eq_ignore_ascii_case("localhost")
                    || trimmed == "127.0.0.1"
                    || is_valid_host_name(&trimmed.to_ascii_lowercase()));
            if !valid_rp {
                errors.push(
                    "webauthn.rpId",
                    "must be a valid domain name (or localhost)",
                );
            }
        }
        for (index, origin) in self.webauthn.allowed_origins.iter().enumerate() {
            match url::Url::parse(origin) {
                Ok(parsed)
                    if (parsed.scheme() == "https" || is_secure_issuer(origin))
                        && parsed.path() == "/"
                        && parsed.query().is_none()
                        && parsed.fragment().is_none()
                        && !origin.ends_with('/') => {}
                _ => errors.push(
                    &format!("webauthn.allowedOrigins[{index}]"),
                    "must be an https origin (`scheme://host[:port]`, no path or trailing slash; http allowed on loopback)",
                ),
            }
        }
        errors.into_result()
    }

    /// The typed runtime form. Call only on a validated document; a value
    /// that somehow fails to parse falls back to its default.
    pub fn to_effective(&self) -> EffectiveSettings {
        let defaults = AuthConfig::default();
        let auth = AuthConfig {
            session_ttl: Duration::hours(self.session_ttl_hours),
            secure_cookies: self.secure_cookies,
            signup: SignupPolicy::parse(&self.signup).unwrap_or(defaults.signup),
            public_url: self.public_url.as_deref().and_then(parse_public_url),
            mailer: MailerKind::parse(&self.mailer).unwrap_or(defaults.mailer),
        };
        let hardening = LoginHardeningConfig {
            lockout: LockoutPolicy {
                max_failed_attempts: self.lockout.max_failures,
                lockout_duration: Duration::seconds(self.lockout.lock_seconds),
                reset_window: Duration::seconds(self.lockout.window_seconds),
            },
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
        };
        let tokens = TokenSettings {
            audience: self
                .tokens
                .audience
                .clone()
                .filter(|audience| valid_audience(audience)),
            access_token_ttl: Duration::seconds(self.tokens.access_token_ttl_seconds),
            refresh_idle_timeout: Duration::seconds(self.tokens.refresh_idle_timeout_seconds),
            refresh_absolute_lifetime: Duration::seconds(
                self.tokens.refresh_absolute_lifetime_seconds,
            ),
            signing_algorithm: SigningAlgorithm::parse(&self.tokens.signing_algorithm)
                .unwrap_or(SigningAlgorithm::MlDsa65),
            response_signing_algorithm: SigningAlgorithm::parse(
                &self.tokens.response_signing_algorithm,
            )
            .unwrap_or(SigningAlgorithm::MlDsa65),
            max_response_jwt_ttl: Duration::seconds(self.oauth.id_token_ttl_seconds)
                .max(self.logout.to_effective().logout_token_ttl)
                .max(Duration::seconds(crate::oauth::authorize::JARM_TTL_SECONDS)),
            key_retire_grace: Duration::seconds(self.tokens.key_retire_grace_seconds),
            clock_leeway: Duration::seconds(self.tokens.clock_leeway_seconds),
            key_admin_org: self.tokens.key_admin_org,
            dpop: DpopConfig {
                algorithms: self
                    .dpop
                    .signing_alg_values
                    .iter()
                    .filter_map(|alg| hekatekey_resource::JwsAlgorithm::parse(alg))
                    .filter(|alg| !alg.is_symmetric())
                    .collect(),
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
        };
        let oauth_rate_limit = RateLimitPolicy {
            max_requests: self.oauth_rate_limit.max_requests,
            window: Duration::seconds(self.oauth_rate_limit.window_seconds),
        };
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
            issuer,
            scope_catalog: catalog,
            role_scopes,
            oauth: crate::oauth::OAuthConfig {
                code_ttl: Duration::seconds(self.oauth.authorization_code_ttl_seconds),
                interaction_ttl: Duration::seconds(self.oauth.interaction_ttl_seconds),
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
}

impl OrganizationSettings {
    pub fn validate(&self) -> Result<(), SettingsErrors> {
        let mut errors = SettingsErrors::default();
        if let Some(hours) = self.session_ttl_hours {
            errors.range("sessionTtlHours", hours, 1, 8760);
        }
        if let Some(seconds) = self.mfa_challenge_ttl_seconds {
            errors.range("mfaChallengeTtlSeconds", seconds, 30, 1800);
        }
        if let Some(seconds) = self.access_token_ttl_seconds {
            errors.range("accessTokenTtlSeconds", seconds, 60, 3600);
        }
        if let Some(theme) = &self.theme {
            push_theme_violations(&mut errors, "theme", theme);
        }
        if let Some(domain) = &self.custom_domain {
            if !is_valid_host_name(domain) {
                errors.push(
                    "customDomain",
                    "must be a lower-case host name such as login.example.com",
                );
            }
        }
        validate_org_overrides(
            &mut errors,
            self.registration_policy.as_deref(),
            self.metadata_document_allowed_domains.as_deref(),
            self.metadata_document_denied_domains.as_deref(),
            self.jwt_bearer_issuers.as_deref(),
        );
        if let Some(types) = &self.authorization_details_types {
            crate::oauth::grant_settings::validate_types(
                &mut errors,
                "authorizationDetailsTypes",
                types,
            );
        }
        errors.into_result()
    }

    /// `global` with these overrides applied.
    pub fn apply(&self, global: &EffectiveSettings) -> EffectiveSettings {
        let mut effective = global.clone();
        if let Some(hours) = self.session_ttl_hours {
            effective.auth.session_ttl = Duration::hours(hours);
        }
        if let Some(seconds) = self.mfa_challenge_ttl_seconds {
            effective.hardening.mfa_challenge_ttl = Duration::seconds(seconds);
        }
        if let Some(seconds) = self.access_token_ttl_seconds {
            effective.tokens.access_token_ttl =
                Duration::seconds(seconds).min(global.tokens.access_token_ttl);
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
            effective.fapi_profile = global.fapi_profile.max(profile);
        }
        effective
    }
}

// ── runtime form ─────────────────────────────────────────────────────────

/// The settings as the rest of the crate uses them.
#[derive(Debug, Clone)]
pub struct EffectiveSettings {
    pub auth: AuthConfig,
    pub hardening: LoginHardeningConfig,
    pub tokens: TokenSettings,
    /// Per-address limit on the OAuth endpoints.
    pub oauth_rate_limit: RateLimitPolicy,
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
}

impl SettingsSnapshot {
    /// Build from raw documents: `global` (`None` = all defaults) and each
    /// organization's overrides. A document that does not parse is an
    /// error — the server must not silently run on defaults when the
    /// operator configured something else.
    pub fn from_documents(
        global: Option<&serde_json::Value>,
        organizations: &[(Uuid, serde_json::Value)],
    ) -> Result<Self, Error> {
        let global_doc: GlobalSettings = match global {
            None => GlobalSettings::default(),
            Some(document) => serde_json::from_value(document.clone()).map_err(|e| {
                Error::Internal(format!("the stored global settings do not parse: {e}"))
            })?,
        };
        let global = Arc::new(global_doc.to_effective());
        let mut by_org = HashMap::new();
        for (org_id, document) in organizations {
            let overrides: OrganizationSettings = serde_json::from_value(document.clone())
                .map_err(|e| {
                    Error::Internal(format!(
                        "the stored settings of organization {org_id} do not parse: {e}"
                    ))
                })?;
            by_org.insert(*org_id, Arc::new(overrides.apply(&global)));
        }
        Ok(SettingsSnapshot {
            global,
            organizations: by_org,
        })
    }

    pub fn global(&self) -> Arc<EffectiveSettings> {
        self.global.clone()
    }

    /// The organization whose custom domain is `host` (compared without a
    /// port, case-insensitively). With several claiming it, the one with the
    /// smallest id wins — deterministic, and the settings route refuses a
    /// domain another organization already uses.
    pub fn org_for_host(&self, host: &str) -> Option<Uuid> {
        let host = host
            .rsplit_once(':')
            .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
            .map_or(host, |(name, _)| name)
            .to_ascii_lowercase();
        self.organizations
            .iter()
            .filter(|(_, settings)| settings.custom_domain.as_deref() == Some(host.as_str()))
            .map(|(org_id, _)| *org_id)
            .min()
    }

    /// The settings in force for `org_id`: its overrides over the global
    /// settings, or the global settings.
    pub fn for_org(&self, org_id: Uuid) -> Arc<EffectiveSettings> {
        self.organizations
            .get(&org_id)
            .cloned()
            .unwrap_or_else(|| self.global.clone())
    }
}

/// The in-memory copy of the settings; see the module doc comment.
pub struct SettingsCache {
    pub(crate) store: Arc<dyn SettingsStore>,
    /// What [`Self::store`] returns, when built from a PostgreSQL pool.
    postgres: Option<hekatekey_postgres::PgSettingsStore>,
    cached: RwLock<Option<(Arc<SettingsSnapshot>, Instant)>>,
    refresh: StdDuration,
}

impl SettingsCache {
    pub fn new(pool: PgPool) -> Self {
        Self {
            postgres: Some(hekatekey_postgres::PgSettingsStore::new(pool.clone())),
            ..Self::with_storage(&hekatekey_postgres::storage(pool))
        }
    }

    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        SettingsCache {
            store: storage.settings.clone(),
            postgres: None,
            cached: RwLock::new(None),
            refresh: SETTINGS_REFRESH,
        }
    }

    /// Use another refresh interval (tests).
    pub fn with_refresh(mut self, refresh: StdDuration) -> Self {
        self.refresh = refresh;
        self
    }

    /// The PostgreSQL store.
    ///
    /// # Panics
    ///
    /// When built with [`Self::with_storage`].
    pub fn store(&self) -> &hekatekey_postgres::PgSettingsStore {
        self.postgres
            .as_ref()
            .expect("built with `with_storage`: there is no PostgreSQL store")
    }

    /// The current settings, re-read when the cached copy is older than the
    /// refresh interval.
    pub async fn snapshot(&self) -> Result<Arc<SettingsSnapshot>, Error> {
        if let Some((snapshot, loaded)) = self.cached.read().expect("settings lock").as_ref() {
            if loaded.elapsed() < self.refresh {
                return Ok(snapshot.clone());
            }
        }
        self.reload().await
    }

    /// Re-read now (after a write).
    pub async fn reload(&self) -> Result<Arc<SettingsSnapshot>, Error> {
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
        *self.cached.write().expect("settings lock") = Some((snapshot.clone(), Instant::now()));
        Ok(snapshot)
    }
}

/// Parse and validate a global document as submitted (strict: unknown
/// fields refused). URLs are stored normalized (trimmed, no trailing
/// slash), so the `issuer` a client reads back from the metadata document
/// is exactly the configured one.
pub fn parse_global(document: &serde_json::Value) -> Result<GlobalSettings, Error> {
    let mut parsed: GlobalSettings = serde_json::from_value(document.clone())
        .map_err(|e| Error::invalid("settings", e.to_string()))?;
    parsed.validate()?;
    parsed.public_url = parsed.public_url.as_deref().and_then(parse_public_url);
    parsed.issuer = parsed.issuer.as_deref().and_then(parse_public_url);
    parsed.mtls_base_url = parsed.mtls_base_url.as_deref().and_then(parse_public_url);
    Ok(parsed)
}

/// Parse and validate an organization document as submitted.
pub fn parse_organization(document: &serde_json::Value) -> Result<OrganizationSettings, Error> {
    let parsed: OrganizationSettings = serde_json::from_value(document.clone())
        .map_err(|e| Error::invalid("settings", e.to_string()))?;
    parsed.validate()?;
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_are_valid_and_match_the_typed_defaults() {
        let defaults = GlobalSettings::default();
        defaults.validate().unwrap();
        let effective = defaults.to_effective();
        let auth = AuthConfig::default();
        assert_eq!(effective.auth.session_ttl, auth.session_ttl);
        assert_eq!(effective.auth.signup, auth.signup);
        assert_eq!(effective.auth.mailer, auth.mailer);
        assert!(!effective.auth.secure_cookies);
        assert_eq!(effective.hardening.lockout, LockoutPolicy::default());
        assert_eq!(
            effective.hardening.rate_limit,
            LoginHardeningConfig::default().rate_limit
        );
        assert!(effective.hardening.trusted_proxies.is_empty());
        assert_eq!(effective.tokens, TokenSettings::default());
        assert_eq!(effective.issuer, None);
        assert!(effective.scope_catalog.scopes().is_empty());
        assert!(effective.scopes_for_role(Role::Owner).is_empty());
    }

    #[test]
    fn an_empty_document_is_all_defaults() {
        let parsed = parse_global(&json!({})).unwrap();
        assert_eq!(parsed, GlobalSettings::default());
    }

    #[test]
    fn unknown_fields_are_refused() {
        assert!(parse_global(&json!({ "sesionTtlHours": 1 })).is_err());
        assert!(parse_global(&json!({ "lockout": { "max": 1 } })).is_err());
        assert!(parse_organization(&json!({ "signup": "open" })).is_err());
    }

    #[test]
    fn every_violation_is_reported() {
        let settings = GlobalSettings {
            public_url: Some("not a url".to_string()),
            signup: "sometimes".to_string(),
            mailer: "smtp".to_string(),
            session_ttl_hours: 0,
            trusted_proxies: vec!["10.0.0.0/8".to_string(), "nope".to_string()],
            ..GlobalSettings::default()
        };
        let errors = settings.validate().unwrap_err();
        let fields: Vec<&str> = errors.0.iter().map(|v| v.field.as_str()).collect();
        assert_eq!(
            fields,
            vec![
                "publicUrl",
                "signup",
                "mailer",
                "sessionTtlHours",
                "trustedProxies[1]"
            ]
        );
        let error: Error = errors.into();
        assert_eq!(error.status_code(), 400);
    }

    #[test]
    fn token_bounds_are_enforced() {
        let mut settings = GlobalSettings::default();
        settings.tokens.access_token_ttl_seconds = 86_400;
        settings.tokens.refresh_idle_timeout_seconds = 10 * 86_400;
        settings.tokens.refresh_absolute_lifetime_seconds = 86_400;
        settings.tokens.signing_algorithm = "HS256".to_string();
        let errors = settings.validate().unwrap_err();
        let fields: Vec<&str> = errors.0.iter().map(|v| v.field.as_str()).collect();
        assert!(fields.contains(&"tokens.accessTokenTtlSeconds"));
        assert!(fields.contains(&"tokens.refreshAbsoluteLifetimeSeconds"));
        assert!(fields.contains(&"tokens.signingAlgorithm"));
    }

    #[test]
    fn the_scope_catalog_and_role_scopes_are_validated() {
        let bad = parse_global(&json!({
            "scopeCatalog": ["reports:read", "Bad Scope"],
            "roleScopes": { "viewer": ["reports:read", "reports:write"], "boss": [] }
        }));
        let message = bad.unwrap_err().to_string();
        assert!(message.contains("scopeCatalog[1]"), "{message}");
        assert!(
            message.contains("`reports:write` is not in scopeCatalog"),
            "{message}"
        );
        assert!(message.contains("roleScopes.boss"), "{message}");

        let good = parse_global(&json!({
            "scopeCatalog": ["reports:read", "reports:write"],
            "roleScopes": { "viewer": ["reports:read"], "member": ["reports:read", "reports:write"] }
        }))
        .unwrap()
        .to_effective();
        assert_eq!(
            good.scopes_for_role(Role::Viewer),
            ScopeSet::parse(&["reports:read"]).unwrap()
        );
        assert_eq!(good.scopes_for_role(Role::Member).len(), 2);
        assert!(good.scopes_for_role(Role::Owner).is_empty());
        assert!(good.scope_catalog.contains("reports:write"));
    }

    // req: rfc8414-2-a, rfc9207-2-b, oidc-discovery-3-a, oauth-2.1-1.5-b, oidc-core-2-a, oidc-core-1.2-b, rfc8414-3-b, rfc6749-3.1-b, rfc6749-3.2-a, oauth-2.1-3.1-b, oauth-2.1-3.2-a
    #[test]
    fn the_issuer_must_be_https_except_on_loopback() {
        assert!(parse_global(&json!({ "issuer": "http://id.example.com" })).is_err());
        assert!(parse_global(&json!({ "issuer": "https://id.example.com?x=1" })).is_err());
        assert!(parse_global(&json!({ "issuer": "https://id.example.com" })).is_ok());
        assert!(parse_global(&json!({ "issuer": "http://127.0.0.1:8080" })).is_ok());
        assert!(parse_global(&json!({ "issuer": "http://localhost:8080/t" })).is_ok());
    }

    #[test]
    fn identity_servers_default_to_invite_only_signup() {
        assert_eq!(GlobalSettings::default().signup, "invite-only");
        assert_eq!(
            GlobalSettings::default().to_effective().auth.signup,
            SignupPolicy::InviteOnly
        );
    }

    #[test]
    fn oauth_settings_and_themes_are_validated() {
        let errors = parse_global(&json!({
            "oauth": { "authorizationCodeTtlSeconds": 3600, "idTokenTtlSeconds": 10 },
            "theme": { "colors": { "primary": "blue" }, "layout": "diagonal" }
        }))
        .unwrap_err()
        .to_string();
        for field in [
            "oauth.authorizationCodeTtlSeconds",
            "oauth.idTokenTtlSeconds",
            "theme.colors.primary",
            "theme.layout",
        ] {
            assert!(errors.contains(field), "{field}: {errors}");
        }
        let effective = parse_global(&json!({ "oauth": { "authorizationCodeTtlSeconds": 30 } }))
            .unwrap()
            .to_effective();
        assert_eq!(effective.oauth.code_ttl, Duration::seconds(30));
        assert!(parse_organization(&json!({ "customDomain": "Login.Acme.com" })).is_err());
        assert!(parse_organization(&json!({ "customDomain": "login.acme.com" })).is_ok());
        assert!(parse_organization(&json!({ "theme": { "font": "comic" } })).is_err());
    }

    #[test]
    fn organizations_are_found_by_custom_domain_and_themes_layer() {
        let org = Uuid::now_v7();
        let snapshot = SettingsSnapshot::from_documents(
            Some(&json!({ "theme": { "displayName": "Platform", "colors": { "primary": "#111111" } } })),
            &[(
                org,
                json!({ "customDomain": "login.acme.com", "theme": { "displayName": "Acme" } }),
            )],
        )
        .unwrap();
        assert_eq!(snapshot.org_for_host("login.acme.com"), Some(org));
        assert_eq!(snapshot.org_for_host("LOGIN.acme.com:443"), Some(org));
        assert_eq!(snapshot.org_for_host("other.example"), None);
        let theme = &snapshot.for_org(org).theme;
        assert_eq!(theme.display_name.as_deref(), Some("Acme"));
        assert_eq!(theme.colors.primary.as_deref(), Some("#111111"));
        assert_eq!(
            snapshot.global().theme.display_name.as_deref(),
            Some("Platform")
        );
    }

    #[test]
    fn urls_are_stored_normalized() {
        let parsed = parse_global(&json!({
            "publicUrl": " https://app.example.com/ ",
            "issuer": "https://id.example.com/tenant/"
        }))
        .unwrap();
        assert_eq!(
            parsed.public_url.as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            parsed.issuer.as_deref(),
            Some("https://id.example.com/tenant")
        );
    }

    #[test]
    fn the_issuer_defaults_to_the_public_url() {
        let effective = parse_global(&json!({ "publicUrl": "https://id.example.com/" }))
            .unwrap()
            .to_effective();
        assert_eq!(effective.issuer.as_deref(), Some("https://id.example.com"));
        let effective = parse_global(&json!({
            "publicUrl": "https://app.example.com",
            "issuer": "https://id.example.com/api"
        }))
        .unwrap()
        .to_effective();
        assert_eq!(
            effective.issuer.as_deref(),
            Some("https://id.example.com/api")
        );
        assert_eq!(
            effective.auth.public_url.as_deref(),
            Some("https://app.example.com")
        );
    }

    #[test]
    fn organization_overrides_take_precedence_and_cannot_lengthen_tokens() {
        let org = Uuid::now_v7();
        let other = Uuid::now_v7();
        let snapshot = SettingsSnapshot::from_documents(
            Some(&json!({ "sessionTtlHours": 24, "tokens": { "accessTokenTtlSeconds": 600 } })),
            &[(
                org,
                json!({
                    "sessionTtlHours": 2,
                    "mfaChallengeTtlSeconds": 60,
                    "accessTokenTtlSeconds": 3600
                }),
            )],
        )
        .unwrap();
        let global = snapshot.global();
        assert_eq!(global.auth.session_ttl, Duration::hours(24));
        let overridden = snapshot.for_org(org);
        assert_eq!(overridden.auth.session_ttl, Duration::hours(2));
        assert_eq!(
            overridden.hardening.mfa_challenge_ttl,
            Duration::seconds(60)
        );
        assert_eq!(
            overridden.tokens.access_token_ttl,
            Duration::seconds(600),
            "an organization can shorten the token lifetime, never lengthen it"
        );
        // Everything not overridden follows the global settings.
        assert_eq!(overridden.hardening.lockout, global.hardening.lockout);
        // An organization without overrides gets the global settings.
        assert_eq!(
            snapshot.for_org(other).auth.session_ttl,
            Duration::hours(24)
        );

        let shorter = SettingsSnapshot::from_documents(
            None,
            &[(org, json!({ "accessTokenTtlSeconds": 120 }))],
        )
        .unwrap();
        assert_eq!(
            shorter.for_org(org).tokens.access_token_ttl,
            Duration::seconds(120)
        );
    }

    #[test]
    fn organization_documents_are_validated() {
        assert!(parse_organization(&json!({})).is_ok());
        assert!(parse_organization(&json!({ "sessionTtlHours": 0 })).is_err());
        assert!(parse_organization(&json!({ "mfaChallengeTtlSeconds": 5 })).is_err());
        assert!(parse_organization(&json!({ "accessTokenTtlSeconds": 7200 })).is_err());
    }

    #[test]
    fn a_stored_document_that_does_not_parse_is_an_error_not_defaults() {
        assert!(SettingsSnapshot::from_documents(Some(&json!({ "signup": 3 })), &[]).is_err());
    }

    // req: fapi2-sp-5.4.2-a
    // req: rfc7009-2-d, rfc7009-2-h, rfc7009-2-c
    #[test]
    fn the_issuer_every_endpoint_url_is_built_from_must_be_https() {
        for bad in [
            json!({ "issuer": "http://id.example.com" }),
            json!({ "publicUrl": "http://app.example.com" }),
            json!({ "issuer": "http://10.0.0.1:8080" }),
        ] {
            assert!(parse_global(&bad).is_err(), "{bad}");
        }
        for good in [
            json!({ "issuer": "https://id.example.com" }),
            json!({ "publicUrl": "http://app.example.com", "issuer": "https://id.example.com" }),
            json!({ "issuer": "http://127.0.0.1:8080" }),
            json!({ "issuer": "http://localhost:8080/tenant" }),
        ] {
            assert!(parse_global(&good).is_ok(), "{good}");
        }
        // The metadata document's endpoints are absolute URLs without a
        // fragment: an issuer with a query or fragment is refused.
        assert!(parse_global(&json!({ "issuer": "https://id.example.com/#x" })).is_err());
        assert!(!is_secure_issuer("ftp://x"));
    }

    #[test]
    fn dpop_exchange_and_oauth_limit_settings_are_validated() {
        let bad = parse_global(&json!({
            "dpop": { "signingAlgValues": ["ES256", "HS256", "none"], "nonceRotationSeconds": 1, "proofMaxAgeSeconds": 9999 },
            "tokenExchange": { "maxDelegationDepth": 0 },
            "oauthRateLimit": { "maxRequests": 0 }
        }));
        let message = bad.unwrap_err().to_string();
        for field in [
            "dpop.signingAlgValues[1]",
            "dpop.signingAlgValues[2]",
            "dpop.nonceRotationSeconds",
            "dpop.proofMaxAgeSeconds",
            "tokenExchange.maxDelegationDepth",
            "oauthRateLimit.maxRequests",
        ] {
            assert!(message.contains(field), "{field}: {message}");
        }
        assert!(parse_global(&json!({ "dpop": { "signingAlgValues": [] } })).is_err());

        let good = parse_global(&json!({
            "dpop": { "signingAlgValues": ["EdDSA"], "requireNonce": true },
            "tokenExchange": { "allowImpersonation": true, "acceptRefreshTokens": true }
        }))
        .unwrap()
        .to_effective();
        // Resources live in the registry (`/admin/resources`), no longer
        // in the settings: the old list is refused.
        assert!(
            parse_global(&json!({ "tokens": { "resources": ["https://mcp.example.com"] } }))
                .unwrap_err()
                .to_string()
                .contains("resources")
        );
        assert_eq!(
            good.tokens.dpop.algorithms,
            vec![hekatekey_resource::JwsAlgorithm::EdDsa]
        );
        assert!(good.tokens.dpop.require_nonce);
        assert!(good.tokens.exchange.allow_impersonation);
        assert!(good.tokens.exchange.accept_refresh_tokens);

        let org = Uuid::now_v7();
        let snapshot = SettingsSnapshot::from_documents(
            None,
            &[(
                org,
                json!({ "allowImpersonation": true, "tokenExchangeEnabled": false }),
            )],
        )
        .unwrap();
        assert!(!snapshot.global().tokens.exchange.allow_impersonation);
        assert!(snapshot.for_org(org).tokens.exchange.allow_impersonation);
        assert!(!snapshot.for_org(org).tokens.exchange.enabled);
    }

    #[test]
    fn documents_round_trip_as_camel_case_json() {
        let json = serde_json::to_value(GlobalSettings::default()).unwrap();
        assert!(json.get("sessionTtlHours").is_some());
        assert!(json["tokens"].get("accessTokenTtlSeconds").is_some());
        assert!(json["passwordPolicy"].get("minLength").is_some());
        let back: GlobalSettings = serde_json::from_value(json).unwrap();
        assert_eq!(back, GlobalSettings::default());
    }

    #[test]
    fn password_policy_settings_are_validated_and_applied() {
        let bad = parse_global(&json!({
            "passwordPolicy": {
                "minLength": 4,
                "minLengthWithoutMfa": 200,
                "maxLength": 32
            }
        }))
        .unwrap_err()
        .to_string();
        for field in [
            "passwordPolicy.minLength",
            "passwordPolicy.minLengthWithoutMfa",
            "passwordPolicy.maxLength",
        ] {
            assert!(bad.contains(field), "{field}: {bad}");
        }

        let good = parse_global(&json!({
            "passwordPolicy": {
                "minLength": 8,
                "minLengthWithoutMfa": 15,
                "maxLength": 128,
                "blockCommonPasswords": true,
                "hibpCheckEnabled": true
            }
        }))
        .unwrap()
        .to_effective();
        assert_eq!(good.password_policy.min_length, 8);
        assert_eq!(good.password_policy.min_length_without_mfa, Some(15));
        assert_eq!(good.password_policy.max_length, 128);
        assert!(good.password_policy.block_common_passwords);
        assert!(good.password_policy.hibp_check_enabled);
    }
}
