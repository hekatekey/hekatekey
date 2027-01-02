//! Settings wire/DTO documents and defaults.

use std::collections::BTreeMap;

use chrono::Duration;
use hekatekey_identity::lockout::LockoutPolicy;
use hekatekey_identity::password_policy::PasswordPolicy;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::login_hardening::LoginHardeningConfig;
use crate::auth::token_routes::TokenSettings;
use crate::auth::AuthConfig;
use crate::clients::settings::{ClientSettingsDocument, JwtBearerIssuerDocument};
use crate::ui::theme::ThemeSettings;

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
    /// `ML-DSA-65` (default) or `ML-DSA-87`: the algorithm access tokens
    /// are signed with.
    pub signing_algorithm: String,
    /// `ML-DSA-65` (default) or `ML-DSA-87`: the algorithm of ID tokens,
    /// JARM responses, logout tokens and JWT introspection responses for
    /// clients that registered none.
    pub response_signing_algorithm: String,
    /// Require post-quantum JWS signature algorithms (`ML-DSA-65`, `ML-DSA-87`)
    /// across token signing, client registration, inbound JWS verification
    /// (JAR, `private_key_jwt`, `jwt-bearer`, DPoP, token exchange), and
    /// discovery metadata. Default `false`. Cannot be combined with a FAPI 2.0
    /// profile.
    pub pqc_only: bool,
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
        let refresh = hekatekey_identity::refresh::RefreshPolicy::default();
        TokenSettingsDocument {
            audience: settings.audience,
            access_token_ttl_seconds: settings.access_token_ttl.num_seconds(),
            refresh_idle_timeout_seconds: refresh.idle_timeout.num_seconds(),
            refresh_absolute_lifetime_seconds: refresh.absolute_lifetime.num_seconds(),
            signing_algorithm: settings.signing_algorithm.as_str().to_string(),
            response_signing_algorithm: settings.response_signing_algorithm.as_str().to_string(),
            pqc_only: settings.pqc_only,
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
    /// `dpop_signing_alg_values_supported`. Asymmetric only: RSA
    /// (`RS*`, `PS*`), `ES256`, `ES384`, `ES512`, `EdDSA`, `ML-DSA-65`,
    /// `ML-DSA-87`.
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

/// Password grants per confidential client per window, on top of the limit
/// each user name has (`rateLimit`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct PasswordGrantRateLimitSettings {
    /// Requests allowed per window (1 to 1000000).
    pub max_requests: u32,
    /// Window length (1 to 86400 seconds).
    pub window_seconds: i64,
}

impl Default for PasswordGrantRateLimitSettings {
    fn default() -> Self {
        PasswordGrantRateLimitSettings {
            max_requests: 600,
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
    /// A session unused this long ends (60 to 31536000 seconds). `null`:
    /// only `sessionTtlHours` ends it.
    pub session_idle_timeout_seconds: Option<i64>,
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
    /// Limit of a confidential client on the password grant.
    pub password_grant_rate_limit: PasswordGrantRateLimitSettings,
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
            session_ttl_hours: 168,
            session_idle_timeout_seconds: None,
            lockout: LockoutSettings::default(),
            rate_limit: RateLimitSettings::default(),
            trusted_proxies: Vec::new(),
            mfa: MfaSettings::default(),
            webauthn: WebAuthnSettings::default(),
            tokens: TokenSettingsDocument::default(),
            dpop: DpopSettings::default(),
            token_exchange: TokenExchangeSettings::default(),
            oauth_rate_limit: OAuthRateLimitSettings::default(),
            password_grant_rate_limit: PasswordGrantRateLimitSettings::default(),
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
    /// How long sessions and refresh tokens of this organization last, in
    /// seconds, over the deployment's: `idleSeconds`, `maxSeconds`,
    /// `rememberMe`, `rememberMeIdleSeconds`, `rememberMeMaxSeconds`,
    /// `clientIdleSeconds`, `clientMaxSeconds`, `offlineIdleSeconds`,
    /// `offlineMaxEnabled`, `offlineMaxSeconds`, `clientOfflineIdleSeconds`
    /// and `clientOfflineMaxSeconds` (see docs/configuration.md).
    #[schema(value_type = Option<Object>)]
    pub sessions: Option<hekatekey_identity::session_lifetimes::LifetimeOverrides>,
    /// How long an authorization code of this organization is good (10 to
    /// 600 seconds).
    pub authorization_code_ttl_seconds: Option<i64>,
    /// How long a sign-in at a client of this organization may take (60 to
    /// 3600 seconds).
    pub interaction_ttl_seconds: Option<i64>,
    /// How long a required action stays open after that sign-in started
    /// (60 to 3600 seconds). Keycloak's `accessCodeLifespanUserAction`.
    /// Absent: five minutes. A longer value does not outlive the sign-in.
    pub user_action_ttl_seconds: Option<i64>,
    /// How long a device code is good (60 to 3600 seconds).
    pub device_code_ttl_seconds: Option<i64>,
    /// How often a device may ask for its tokens (1 to 60 seconds).
    pub device_interval_seconds: Option<i64>,
    /// How long a link in an email the user asked for is good (60 to 86400
    /// seconds).
    pub user_link_ttl_seconds: Option<i64>,
    /// How long a link in an email an administrator sent is good (60 to
    /// 86400 seconds).
    pub admin_link_ttl_seconds: Option<i64>,
    /// Second-factor wait for sign-ins into this organization (30 to 1800
    /// seconds).
    pub mfa_challenge_ttl_seconds: Option<i64>,
    /// Access-token lifetime for this organization's tokens (60 to 3600
    /// seconds). Can shorten the global lifetime, never lengthen it: a
    /// longer value is capped at the global one when used, because signing
    /// keys are retired on the global lifetime's schedule.
    pub access_token_ttl_seconds: Option<i64>,
    /// Password rules of this organization, on top of the deployment's
    /// `passwordPolicy`, in Keycloak's syntax: `length(12) and digits(1)`
    /// (see docs/configuration.md).
    pub password_policy: Option<String>,
    /// The account lockout of this organization's members, instead of the
    /// deployment's `lockout`: `protected`, `failureFactor`, `strategy`
    /// (`MULTIPLE` or `LINEAR`), `waitIncrementSeconds`,
    /// `maxFailureWaitSeconds`, `maxDeltaTimeSeconds`,
    /// `quickLoginCheckMilliseconds`, `minimumQuickLoginWaitSeconds`,
    /// `permanentLockout`, `maxTemporaryLockouts` and
    /// `maxSecondaryAuthFailures` (see docs/configuration.md).
    #[schema(value_type = Option<Object>)]
    pub brute_force: Option<hekatekey_identity::brute_force::BruteForce>,
    /// This organization's policy for the codes of authenticator apps:
    /// `type` (`totp` or `hotp`), `algorithm` (`HmacSHA1`, `HmacSHA256` or
    /// `HmacSHA512`), `digits`, `period`, `initialCounter`,
    /// `lookAheadWindow` and `codeReusable` (see docs/configuration.md).
    #[schema(value_type = Option<Object>)]
    pub otp_policy: Option<hekatekey_identity::otp_policy::OtpPolicy>,
    /// The security headers of this organization's pages, instead of the
    /// deployment's: `xFrameOptions`, `contentSecurityPolicy`,
    /// `contentSecurityPolicyReportOnly`, `xContentTypeOptions`,
    /// `xRobotsTag`, `strictTransportSecurity` and `referrerPolicy` (see
    /// docs/configuration.md). Empty: not sent.
    #[schema(value_type = Option<Object>)]
    pub security_headers: Option<hekatekey_identity::browser_headers::BrowserHeaders>,
    /// The languages of the pages under this organization's realm URLs:
    /// `enabled` (`false`: English only), `supported` and `default` (see
    /// docs/configuration.md).
    #[schema(value_type = Option<Object>)]
    pub languages: Option<hekatekey_identity::languages::Languages>,
    /// `ML-DSA-65` or `ML-DSA-87`: the algorithm access tokens of this
    /// organization are signed with. Also becomes this organization's
    /// default for signed responses unless `responseSigningAlgorithm` is set.
    /// A stored classical name is ignored.
    pub signing_algorithm: Option<String>,
    /// `ML-DSA-65` or `ML-DSA-87`: the algorithm ID tokens, JARM responses,
    /// back-channel logout tokens and JWT introspection responses for
    /// clients of this organization that registered none are signed with.
    /// Absent/`null` follows this organization's `signingAlgorithm` when
    /// set, otherwise the global `tokens.responseSigningAlgorithm`. A stored
    /// classical name is ignored.
    pub response_signing_algorithm: Option<String>,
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
    /// Whether people may create their own account in this organization
    /// through its hosted registration page (default `false`; Keycloak's
    /// `registrationAllowed`).
    pub registration_allowed: Option<bool>,
    /// Whether members sign in with their email besides their user name
    /// where the organization is known: its realm endpoints and its own
    /// clients (default `true`; Keycloak's `loginWithEmailAllowed`). A
    /// member without a user name of their own goes by the email either way.
    pub login_with_email_allowed: Option<bool>,
    /// Whether a member's user name is their email: users created and
    /// updated through the Keycloak Admin and Account APIs get it as their
    /// user name (default `false`; Keycloak's
    /// `registrationEmailAsUsername`).
    pub registration_email_as_username: Option<bool>,
    /// Whether members with an unverified account email must verify it before
    /// signing in to this organization (default `false`; Keycloak's
    /// `verifyEmail`).
    pub verify_email: Option<bool>,
    /// Whether a member may ask for a password reset link by themselves
    /// (default `true`; Keycloak's `resetPasswordAllowed`). An administrator
    /// may still send one.
    pub reset_password_allowed: Option<bool>,
    /// Whether a member may change their own user name through self-service
    /// profile endpoints (default `false`; Keycloak's `editUsernameAllowed`).
    pub edit_username_allowed: Option<bool>,
    /// Authenticator AMR references imported from a realm file
    /// (`default.reference.value` and `default.reference.maxAge` on
    /// `auth-username-password-form` and `auth-otp-form`). Absent, or an
    /// empty list, leaves the session's own `amr`. A non-empty list
    /// replaces `amr` on access and ID tokens while each reference is still
    /// inside its max age.
    #[schema(value_type = Option<Vec<Object>>)]
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr_references: Option<Vec<hekatekey_identity::keycloak_import::AmrReference>>,
}
