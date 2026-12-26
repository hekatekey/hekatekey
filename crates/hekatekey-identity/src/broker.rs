//! Upstream OIDC Identity Brokering & Social Login: domain models, provider
//! presets, PKCE `S256` + CSRF `state` + `nonce` generation, ID token
//! verification (delegating cryptography to [`crate::jose`] / `aws-lc-rs`),
//! safe account-linking and JIT-provisioning rules, and storage port traits.
//!
//! Zero I/O: outbound HTTP (discovery, token exchange, JWKS, userinfo) lives
//! in `hekatekey-server` behind its SSRF-guarded fetcher, and persistence lives
//! behind [`IdentityProviderStore`], [`BrokerStateStore`], and
//! [`FederatedIdentityStore`].
//!
//! # Security invariants
//!
//! - **Envelope-encrypted client secrets**: upstream `client_secret` values are
//!   stored only as [`SealedPrivateKey`] (AES-256-GCM envelope-encrypted under
//!   the deployment's sealed root key, AAD-bound to `(org_id, provider_id)`).
//! - **Single-use CSRF state**: `state` is 256 bits from `OsRng`, stored only
//!   as its SHA-256 hex digest, and consumed atomically on callback.
//! - **PKCE S256 & OIDC nonce**: every upstream authorization request carries a
//!   fresh PKCE `S256` challenge and a 256-bit `nonce` checked in constant time
//!   against the verified ID token.
//! - **Verified-email linking only**: an unverified upstream email is NEVER
//!   auto-linked to an existing local account (prevents account takeover).

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::authorization::{constant_time_eq, s256_challenge, PKCE_METHOD_S256};
use crate::jose::{
    audiences, check_times, string_claim, ClaimError, CompactJws, JwkSet, JwsAlgorithm, JwsError,
    TimeRules, VerificationKeys,
};
use crate::signing_key::SealedPrivateKey;

/// Default lifetime of an in-flight broker authorization state (10 minutes).
pub const DEFAULT_BROKER_STATE_TTL_SECONDS: i64 = 600;

/// Clock-skew leeway applied to upstream ID token `exp` / `nbf` / `iat`.
pub const ID_TOKEN_LEEWAY_SECONDS: i64 = 60;

/// Maximum alias length.
pub const MAX_ALIAS_LEN: usize = 64;

/// Maximum display name length.
pub const MAX_DISPLAY_NAME_LEN: usize = 120;

/// Maximum client_id length.
pub const MAX_CLIENT_ID_LEN: usize = 256;

/// Envelope-encryption AAD label binding a sealed upstream client secret to its
/// organization and identity provider row, so ciphertext moved across rows or
/// organizations fails authentication.
pub fn broker_secret_label(org_id: Uuid, provider_id: Uuid) -> String {
    format!("broker-idp:{org_id}:{provider_id}")
}

// ── presets ──────────────────────────────────────────────────────────────

/// Built-in upstream provider preset.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderPreset {
    Google,
    Github,
    Microsoft,
    Apple,
    GenericOidc,
}

/// Default endpoints and scopes for a [`ProviderPreset`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PresetDefaults {
    pub display_name: &'static str,
    pub issuer_url: Option<&'static str>,
    pub authorization_endpoint: Option<&'static str>,
    pub token_endpoint: Option<&'static str>,
    pub jwks_uri: Option<&'static str>,
    pub userinfo_endpoint: Option<&'static str>,
    pub default_scopes: &'static [&'static str],
    /// Whether this preset authenticates via OIDC ID tokens (`true`) or OAuth 2.0
    /// access token + UserInfo endpoint (`false`, e.g. GitHub OAuth Apps).
    pub uses_oidc_id_token: bool,
}

impl ProviderPreset {
    pub const ALL: [ProviderPreset; 5] = [
        ProviderPreset::Google,
        ProviderPreset::Github,
        ProviderPreset::Microsoft,
        ProviderPreset::Apple,
        ProviderPreset::GenericOidc,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ProviderPreset::Google => "google",
            ProviderPreset::Github => "github",
            ProviderPreset::Microsoft => "microsoft",
            ProviderPreset::Apple => "apple",
            ProviderPreset::GenericOidc => "generic_oidc",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "google" => Some(ProviderPreset::Google),
            "github" => Some(ProviderPreset::Github),
            "microsoft" | "entra" | "azure" => Some(ProviderPreset::Microsoft),
            "apple" => Some(ProviderPreset::Apple),
            "generic_oidc" | "oidc" | "keycloak-oidc" => Some(ProviderPreset::GenericOidc),
            _ => None,
        }
    }

    /// Standard endpoints and scopes for this preset.
    pub fn defaults(self) -> PresetDefaults {
        match self {
            ProviderPreset::Google => PresetDefaults {
                display_name: "Google",
                issuer_url: Some("https://accounts.google.com"),
                authorization_endpoint: Some("https://accounts.google.com/o/oauth2/v2/auth"),
                token_endpoint: Some("https://oauth2.googleapis.com/token"),
                jwks_uri: Some("https://www.googleapis.com/oauth2/v3/certs"),
                userinfo_endpoint: Some("https://openidconnect.googleapis.com/v1/userinfo"),
                default_scopes: &["openid", "email", "profile"],
                uses_oidc_id_token: true,
            },
            ProviderPreset::Github => PresetDefaults {
                display_name: "GitHub",
                issuer_url: Some("https://github.com"),
                authorization_endpoint: Some("https://github.com/login/oauth/authorize"),
                token_endpoint: Some("https://github.com/login/oauth/access_token"),
                jwks_uri: None,
                userinfo_endpoint: Some("https://api.github.com/user"),
                default_scopes: &["read:user", "user:email"],
                uses_oidc_id_token: false,
            },
            ProviderPreset::Microsoft => PresetDefaults {
                display_name: "Microsoft",
                issuer_url: Some("https://login.microsoftonline.com/common/v2.0"),
                authorization_endpoint: Some(
                    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
                ),
                token_endpoint: Some("https://login.microsoftonline.com/common/oauth2/v2.0/token"),
                jwks_uri: Some("https://login.microsoftonline.com/common/discovery/v2.0/keys"),
                userinfo_endpoint: Some("https://graph.microsoft.com/oidc/userinfo"),
                default_scopes: &["openid", "email", "profile"],
                uses_oidc_id_token: true,
            },
            ProviderPreset::Apple => PresetDefaults {
                display_name: "Apple",
                issuer_url: Some("https://appleid.apple.com"),
                authorization_endpoint: Some("https://appleid.apple.com/auth/authorize"),
                token_endpoint: Some("https://appleid.apple.com/auth/token"),
                jwks_uri: Some("https://appleid.apple.com/auth/keys"),
                userinfo_endpoint: None,
                default_scopes: &["openid", "email", "name"],
                uses_oidc_id_token: true,
            },
            ProviderPreset::GenericOidc => PresetDefaults {
                display_name: "OpenID Connect",
                issuer_url: None,
                authorization_endpoint: None,
                token_endpoint: None,
                jwks_uri: None,
                userinfo_endpoint: None,
                default_scopes: &["openid", "email", "profile"],
                uses_oidc_id_token: true,
            },
        }
    }
}

impl std::fmt::Display for ProviderPreset {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

// ── OIDC Discovery document ──────────────────────────────────────────────

/// Relevant endpoints extracted from an upstream provider's
/// `/.well-known/openid-configuration` document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcDiscoveryDocument {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
}

/// Build the OpenID Connect Discovery URL for `issuer_url`.
pub fn discovery_url_for_issuer(issuer_url: &str) -> Result<String, BrokerError> {
    validate_https_url("issuer_url", issuer_url)?;
    Ok(format!(
        "{}/.well-known/openid-configuration",
        issuer_url.trim_end_matches('/')
    ))
}

/// Parse and validate an upstream OIDC discovery document, ensuring its
/// `issuer` matches `expected_issuer` (OpenID Connect Discovery 1.0 §4.3) and
/// every endpoint is a valid `https` URL.
pub fn parse_discovery_document(
    expected_issuer: &str,
    document: &Value,
) -> Result<OidcDiscoveryDocument, BrokerError> {
    let obj = document
        .as_object()
        .ok_or_else(|| BrokerError::InvalidDiscovery("document must be a JSON object".into()))?;
    let required = |name: &'static str| -> Result<String, BrokerError> {
        let raw = obj
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| BrokerError::InvalidDiscovery(format!("missing `{name}`")))?;
        validate_https_url(name, raw)?;
        Ok(raw.to_string())
    };
    let issuer = required("issuer")?;
    if issuer.trim_end_matches('/') != expected_issuer.trim_end_matches('/') {
        return Err(BrokerError::InvalidDiscovery(format!(
            "discovery issuer {issuer:?} does not match expected issuer {expected_issuer:?}"
        )));
    }
    let authorization_endpoint = required("authorization_endpoint")?;
    let token_endpoint = required("token_endpoint")?;
    let jwks_uri = required("jwks_uri")?;
    let userinfo_endpoint = match obj.get("userinfo_endpoint").and_then(Value::as_str) {
        Some(raw) if !raw.is_empty() => {
            validate_https_url("userinfo_endpoint", raw)?;
            Some(raw.to_string())
        }
        _ => None,
    };
    Ok(OidcDiscoveryDocument {
        issuer,
        authorization_endpoint,
        token_endpoint,
        jwks_uri,
        userinfo_endpoint,
    })
}

// ── domain models ────────────────────────────────────────────────────────

/// A configured upstream Identity Provider belonging to an organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityProvider {
    pub id: Uuid,
    pub org_id: Uuid,
    pub alias: String,
    pub display_name: String,
    pub provider_preset: ProviderPreset,
    pub issuer_url: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    pub encrypted_client_secret: Option<SealedPrivateKey>,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Parameters for creating a new [`IdentityProvider`].
#[derive(Clone, Debug)]
pub struct NewIdentityProvider {
    pub id: Uuid,
    pub org_id: Uuid,
    pub alias: String,
    pub display_name: String,
    pub provider_preset: ProviderPreset,
    pub issuer_url: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    pub encrypted_client_secret: Option<SealedPrivateKey>,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
}

/// Parameters for replacing an existing [`IdentityProvider`].
#[derive(Clone, Debug)]
pub struct UpdateIdentityProvider {
    pub display_name: String,
    pub provider_preset: ProviderPreset,
    pub issuer_url: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    pub encrypted_client_secret: Option<SealedPrivateKey>,
    pub scopes: Vec<String>,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
}

/// Single-use CSRF + PKCE + nonce authorization state stored while a browser is
/// redirected to an upstream Identity Provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrokerAuthState {
    /// SHA-256 hex digest of the raw `state` parameter sent to the upstream IdP.
    pub state_hash: String,
    pub org_id: Uuid,
    pub provider_id: Uuid,
    pub provider_alias: String,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    /// Optional pending HekateKey OAuth `/oauth/authorize` interaction to resume
    /// after upstream login succeeds.
    pub interaction_id: Option<Uuid>,
    /// Optional safe relative redirect path after standalone broker login.
    pub return_to: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

/// Parameters for inserting a fresh [`BrokerAuthState`].
#[derive(Clone, Debug)]
pub struct NewBrokerAuthState {
    pub state_hash: String,
    pub org_id: Uuid,
    pub provider_id: Uuid,
    pub provider_alias: String,
    pub nonce: String,
    pub code_verifier: String,
    pub redirect_uri: String,
    pub interaction_id: Option<Uuid>,
    pub return_to: Option<String>,
    pub expires_at: DateTime<Utc>,
}

/// A link between a local HekateKey account and an external subject at a
/// configured [`IdentityProvider`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FederatedIdentityLink {
    pub id: Uuid,
    pub account_id: Uuid,
    pub org_id: Uuid,
    pub provider_id: Uuid,
    pub external_subject: String,
    pub external_email: Option<String>,
    pub linked_at: DateTime<Utc>,
}

// ── errors ───────────────────────────────────────────────────────────────

/// Pure domain errors for Identity Brokering.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BrokerError {
    #[error("invalid {field}: {reason}")]
    InvalidConfig { field: &'static str, reason: String },
    #[error("invalid OIDC discovery document: {0}")]
    InvalidDiscovery(String),
    #[error("broker authorization state is invalid, expired, or already used")]
    InvalidState,
    #[error("broker authorization state does not match this organization or provider")]
    StateMismatch,
    #[error("upstream ID token signature or format is invalid: {0}")]
    InvalidIdToken(String),
    #[error("upstream ID token claim check failed: {0}")]
    InvalidClaims(String),
    #[error("upstream ID token nonce mismatch")]
    NonceMismatch,
    #[error("cannot link existing account because upstream email is not verified")]
    UnverifiedEmailLinkRefused,
    #[error("account linking by verified email is disabled for this identity provider")]
    AutoLinkDisabled,
    #[error(
        "an account with this email already exists outside this organization; it joins by invitation"
    )]
    NotAMember,
    #[error("this account is not linked by email; sign in directly")]
    OperatorAccount,
    #[error("just-in-time user provisioning is disabled for this identity provider")]
    JitProvisioningDisabled,
    #[error("upstream identity provider did not supply an email address")]
    MissingEmail,
}

impl From<BrokerError> for Error {
    fn from(e: BrokerError) -> Self {
        match e {
            BrokerError::InvalidConfig { field, reason } => Error::invalid(field, reason),
            BrokerError::InvalidDiscovery(msg) => Error::bad_request(msg),
            BrokerError::InvalidState
            | BrokerError::StateMismatch
            | BrokerError::InvalidIdToken(_)
            | BrokerError::InvalidClaims(_)
            | BrokerError::NonceMismatch
            | BrokerError::MissingEmail => Error::bad_request(e.to_string()),
            BrokerError::UnverifiedEmailLinkRefused
            | BrokerError::AutoLinkDisabled
            | BrokerError::NotAMember
            | BrokerError::OperatorAccount
            | BrokerError::JitProvisioningDisabled => Error::forbidden(e.to_string()),
        }
    }
}

// ── validation helpers ───────────────────────────────────────────────────

/// Validate a provider alias: 1..=64 ASCII lowercase alphanumeric, `-`, `_`,
/// starting with an alphanumeric character.
pub fn validate_alias(raw: &str) -> Result<String, BrokerError> {
    let alias = raw.trim().to_ascii_lowercase();
    if alias.is_empty() || alias.len() > MAX_ALIAS_LEN {
        return Err(BrokerError::InvalidConfig {
            field: "alias",
            reason: format!("must be 1 to {MAX_ALIAS_LEN} characters"),
        });
    }
    let mut chars = alias.chars();
    let first_ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    let rest_ok =
        chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    if !first_ok || !rest_ok {
        return Err(BrokerError::InvalidConfig {
            field: "alias",
            reason: "must start with a letter or digit and contain only lowercase letters, digits, `-`, or `_`".into(),
        });
    }
    Ok(alias)
}

/// Validate that `raw` is a clean `https://` URL with no userinfo and no
/// fragment.
pub fn validate_https_url(field: &'static str, raw: &str) -> Result<url::Url, BrokerError> {
    let parsed = url::Url::parse(raw.trim()).map_err(|_| BrokerError::InvalidConfig {
        field,
        reason: "must be a valid URL".into(),
    })?;
    if parsed.scheme() != "https" {
        return Err(BrokerError::InvalidConfig {
            field,
            reason: "must use https".into(),
        });
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BrokerError::InvalidConfig {
            field,
            reason: "must not include credentials".into(),
        });
    }
    if parsed.fragment().is_some() {
        return Err(BrokerError::InvalidConfig {
            field,
            reason: "must not include a fragment".into(),
        });
    }
    if parsed.host().is_none() {
        return Err(BrokerError::InvalidConfig {
            field,
            reason: "must include a host".into(),
        });
    }
    Ok(parsed)
}

/// Validate a safe relative `return_to` path: must start with a single `/` and
/// never `//` or `\` (prevents open redirects).
pub fn validate_return_to(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('/')
        && !trimmed.starts_with("//")
        && !trimmed.contains('\\')
        && !trimmed.chars().any(char::is_control)
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Borrowed fields checked by [`validate_provider_fields`].
#[derive(Clone, Copy, Debug)]
pub struct ProviderConfigValidation<'a> {
    pub alias: &'a str,
    pub display_name: &'a str,
    pub preset: ProviderPreset,
    pub issuer_url: &'a str,
    pub authorization_endpoint: &'a str,
    pub token_endpoint: &'a str,
    pub jwks_uri: Option<&'a str>,
    pub userinfo_endpoint: Option<&'a str>,
    pub client_id: &'a str,
    pub scopes: &'a [String],
}

/// Validate provider fields and normalize alias / display name / scopes.
pub fn validate_provider_fields(cfg: &ProviderConfigValidation<'_>) -> Result<(), BrokerError> {
    validate_alias(cfg.alias)?;
    let display = cfg.display_name.trim();
    if display.is_empty() || display.chars().count() > MAX_DISPLAY_NAME_LEN {
        return Err(BrokerError::InvalidConfig {
            field: "display_name",
            reason: format!("must be 1 to {MAX_DISPLAY_NAME_LEN} characters"),
        });
    }
    let cid = cfg.client_id.trim();
    if cid.is_empty() || cid.len() > MAX_CLIENT_ID_LEN {
        return Err(BrokerError::InvalidConfig {
            field: "client_id",
            reason: format!("must be 1 to {MAX_CLIENT_ID_LEN} characters"),
        });
    }
    validate_https_url("issuer_url", cfg.issuer_url)?;
    validate_https_url("authorization_endpoint", cfg.authorization_endpoint)?;
    validate_https_url("token_endpoint", cfg.token_endpoint)?;
    match cfg.jwks_uri.map(str::trim).filter(|s| !s.is_empty()) {
        Some(uri) => {
            validate_https_url("jwks_uri", uri)?;
        }
        None if cfg.preset.defaults().uses_oidc_id_token => {
            return Err(BrokerError::InvalidConfig {
                field: "jwks_uri",
                reason: "is required for OIDC identity providers".into(),
            });
        }
        None => {}
    }
    if let Some(uri) = cfg
        .userinfo_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        validate_https_url("userinfo_endpoint", uri)?;
    }
    for scope in cfg.scopes {
        let s = scope.trim();
        if s.is_empty() || s.chars().any(char::is_whitespace) {
            return Err(BrokerError::InvalidConfig {
                field: "scopes",
                reason: "scope entries must be non-empty tokens without whitespace".into(),
            });
        }
    }
    Ok(())
}

// ── PKCE / state / nonce generation ──────────────────────────────────────

/// Cryptographically random single-use parameters for one upstream login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GeneratedBrokerAuth {
    /// Raw opaque `state` sent to the upstream IdP (never stored in clear).
    pub state: String,
    /// SHA-256 hex digest of `state` (stored in `broker_auth_states`).
    pub state_hash: String,
    /// OIDC `nonce` sent to the upstream IdP and verified in the ID token.
    pub nonce: String,
    /// PKCE `code_verifier` kept server-side and sent at the token endpoint.
    pub code_verifier: String,
    /// PKCE `S256` `code_challenge` sent to the upstream authorization endpoint.
    pub code_challenge: String,
    pub expires_at: DateTime<Utc>,
}

fn random_b64url_32() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// SHA-256 hex digest of a raw `state` token.
pub fn hash_broker_state(raw_state: &str) -> String {
    Sha256::digest(raw_state.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl GeneratedBrokerAuth {
    /// Generate a fresh `state`, `nonce`, and PKCE `S256` pair expiring after `ttl`.
    pub fn generate(now: DateTime<Utc>, ttl: Duration) -> Self {
        let state = random_b64url_32();
        let state_hash = hash_broker_state(&state);
        let nonce = random_b64url_32();
        let code_verifier = random_b64url_32();
        let code_challenge = s256_challenge(&code_verifier);
        GeneratedBrokerAuth {
            state,
            state_hash,
            nonce,
            code_verifier,
            code_challenge,
            expires_at: now + ttl,
        }
    }
}

/// Build the upstream authorization redirect URL carrying `response_type=code`,
/// `client_id`, `redirect_uri`, `scope`, `state`, PKCE `S256`, and `nonce`
/// (for OIDC providers).
pub fn build_authorization_url(
    provider: &IdentityProvider,
    redirect_uri: &str,
    auth: &GeneratedBrokerAuth,
    login_hint: Option<&str>,
) -> Result<String, BrokerError> {
    let mut url = validate_https_url("authorization_endpoint", &provider.authorization_endpoint)?;
    let scope_str = if provider.scopes.is_empty() {
        provider.provider_preset.defaults().default_scopes.join(" ")
    } else {
        provider.scopes.join(" ")
    };
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair("client_id", &provider.client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        pairs.append_pair("scope", &scope_str);
        pairs.append_pair("state", &auth.state);
        pairs.append_pair("code_challenge", &auth.code_challenge);
        pairs.append_pair("code_challenge_method", PKCE_METHOD_S256);
        if provider.jwks_uri.is_some() || provider.provider_preset.defaults().uses_oidc_id_token {
            pairs.append_pair("nonce", &auth.nonce);
        }
        if let Some(hint) = login_hint.map(str::trim).filter(|s| !s.is_empty()) {
            pairs.append_pair("login_hint", hint);
        }
    }
    Ok(url.into())
}

/// Verify that a loaded (and atomically consumed) [`BrokerAuthState`] matches
/// the callback's organization and provider and is not expired.
pub fn verify_broker_state(
    state: &BrokerAuthState,
    expected_org_id: Uuid,
    expected_provider_id: Uuid,
    now: DateTime<Utc>,
) -> Result<(), BrokerError> {
    if state.expires_at <= now {
        return Err(BrokerError::InvalidState);
    }
    if state.org_id != expected_org_id || state.provider_id != expected_provider_id {
        return Err(BrokerError::StateMismatch);
    }
    Ok(())
}

// ── upstream ID token verification ───────────────────────────────────────

/// Verified claims extracted from an upstream OIDC ID token (or OAuth2 userinfo
/// response for non-OIDC presets like GitHub).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedUpstreamIdentity {
    pub subject: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    pub raw_claims: Map<String, Value>,
}

/// Parse `email_verified` strictly: accepts JSON `true` or the exact string
/// `"true"` (Apple Sign In emits `"true"` as a string); everything else
/// (including missing or `false`) is `false`.
pub fn parse_email_verified(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// Extract a display name from standard OIDC claims (`name`, or
/// `given_name` + `family_name`, or `preferred_username`).
fn extract_display_name(claims: &Map<String, Value>) -> Option<String> {
    let non_empty = |key: &str| {
        claims
            .get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    if let Some(name) = non_empty("name") {
        return Some(name);
    }
    match (non_empty("given_name"), non_empty("family_name")) {
        (Some(given), Some(family)) => Some(format!("{given} {family}")),
        (Some(given), None) => Some(given),
        (None, Some(family)) => Some(family),
        (None, None) => non_empty("preferred_username"),
    }
}

/// Verify an upstream OIDC ID token against `jwks` using `aws-lc-rs` via
/// [`crate::jose`]:
///
/// 1. Asymmetric signature only (`JwsAlgorithm::ASYMMETRIC` — `none` and HMAC
///    are refused).
/// 2. `iss` matches `expected_issuer`.
/// 3. `aud` contains `expected_client_id`, and if `aud` has multiple entries,
///    `azp` (when present) equals `expected_client_id` (OIDC Core §3.1.3.7).
/// 4. `exp` (required), `nbf`, `iat` pass [`check_times`] with leeway.
/// 5. `nonce` is present and matches `expected_nonce` in constant time.
/// 6. `sub` is present and non-empty.
pub fn verify_upstream_id_token(
    raw_id_token: &str,
    jwks: &JwkSet,
    expected_issuer: &str,
    expected_client_id: &str,
    expected_nonce: &str,
    now: DateTime<Utc>,
) -> Result<VerifiedUpstreamIdentity, BrokerError> {
    let jws =
        CompactJws::parse(raw_id_token).map_err(|e| BrokerError::InvalidIdToken(e.to_string()))?;
    jws.verify(VerificationKeys::Public(jwks), &JwsAlgorithm::ASYMMETRIC)
        .map_err(|e| BrokerError::InvalidIdToken(jws_error_message(e)))?;
    let claims = jws
        .claims()
        .map_err(|e| BrokerError::InvalidIdToken(e.to_string()))?;

    let iss =
        string_claim(&claims, "iss").map_err(|e| BrokerError::InvalidClaims(e.to_string()))?;
    if iss != expected_issuer {
        return Err(BrokerError::InvalidClaims(format!(
            "issuer mismatch: expected {expected_issuer:?}, got {iss:?}"
        )));
    }

    let aud = audiences(&claims).map_err(|e| BrokerError::InvalidClaims(e.to_string()))?;
    if !aud.iter().any(|a| a == expected_client_id) {
        return Err(BrokerError::InvalidClaims(
            "audience does not contain client_id".into(),
        ));
    }
    if aud.len() > 1 {
        if let Some(azp) = claims.get("azp").and_then(Value::as_str) {
            if azp != expected_client_id {
                return Err(BrokerError::InvalidClaims(
                    "authorized party (azp) does not match client_id".into(),
                ));
            }
        }
    }

    check_times(
        &claims,
        &TimeRules {
            now,
            leeway_seconds: ID_TOKEN_LEEWAY_SECONDS,
            require_exp: true,
            max_lifetime_seconds: None,
        },
    )
    .map_err(|e| BrokerError::InvalidClaims(claim_error_message(e)))?;

    let nonce = string_claim(&claims, "nonce").map_err(|_| BrokerError::NonceMismatch)?;
    if !constant_time_eq(nonce.as_bytes(), expected_nonce.as_bytes()) {
        return Err(BrokerError::NonceMismatch);
    }

    let subject = string_claim(&claims, "sub")
        .map_err(|e| BrokerError::InvalidClaims(e.to_string()))?
        .to_string();
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let email_verified = parse_email_verified(claims.get("email_verified"));
    let display_name = extract_display_name(&claims);

    Ok(VerifiedUpstreamIdentity {
        subject,
        email,
        email_verified,
        display_name,
        raw_claims: claims,
    })
}

fn jws_error_message(e: JwsError) -> String {
    e.to_string()
}

fn claim_error_message(e: ClaimError) -> String {
    e.to_string()
}

// ── account linking & JIT provisioning decision matrix ───────────────────

/// Existing local user found by matching email address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExistingUserMatch {
    pub user_id: Uuid,
    /// An active member, not merely invited.
    pub is_member_of_org: bool,
    /// Operates the whole deployment.
    pub is_platform_operator: bool,
}

/// Provider policy governing account linking and just-in-time provisioning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccountResolutionPolicy {
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
}

/// Outcome of the pure account-resolution decision matrix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountResolution {
    /// Already linked to `(provider_id, external_subject)`.
    ExistingLinked { user_id: Uuid },
    /// Link the upstream subject to an existing member of the organization
    /// matched by a **verified** email address.
    LinkExistingUser { user_id: Uuid },
    /// Create a new local user, add them to the organization, and link the
    /// upstream subject.
    ProvisionNewUser {
        email: String,
        display_name: Option<String>,
    },
}

/// Pure decision matrix for resolving an upstream identity to a local account:
///
/// 1. If a [`FederatedIdentityLink`] already exists for `(provider_id, sub)`,
///    always sign in to that linked `account_id`.
/// 2. Else if a local account with the same email already exists:
///    - **NEVER** auto-link if `identity.email_verified == false`
///      ([`BrokerError::UnverifiedEmailLinkRefused`]).
///    - Refuse if `!policy.link_by_verified_email`
///      ([`BrokerError::AutoLinkDisabled`]).
///    - Refuse if the account is not a member of the organization
///      ([`BrokerError::NotAMember`]). The organization chooses its identity
///      provider, so that provider's word cannot bring in an account other
///      organizations rely on: its owner joins by accepting an invitation.
///    - Refuse a platform operator's ([`BrokerError::OperatorAccount`]).
///    - Otherwise link to the existing member.
/// 3. Else (no existing link and no local user with that email):
///    - Refuse if `!policy.jit_provisioning`
///      ([`BrokerError::JitProvisioningDisabled`]).
///    - Refuse if `identity.email` is missing ([`BrokerError::MissingEmail`]).
///    - Otherwise JIT-provision a new user in the organization.
pub fn resolve_broker_identity(
    existing_link: Option<Uuid>,
    existing_user_by_email: Option<ExistingUserMatch>,
    identity: &VerifiedUpstreamIdentity,
    policy: AccountResolutionPolicy,
) -> Result<AccountResolution, BrokerError> {
    if let Some(user_id) = existing_link {
        return Ok(AccountResolution::ExistingLinked { user_id });
    }
    if let Some(existing) = existing_user_by_email {
        if !identity.email_verified {
            return Err(BrokerError::UnverifiedEmailLinkRefused);
        }
        if !policy.link_by_verified_email {
            return Err(BrokerError::AutoLinkDisabled);
        }
        if !existing.is_member_of_org {
            return Err(BrokerError::NotAMember);
        }
        if existing.is_platform_operator {
            return Err(BrokerError::OperatorAccount);
        }
        return Ok(AccountResolution::LinkExistingUser {
            user_id: existing.user_id,
        });
    }
    if !policy.jit_provisioning {
        return Err(BrokerError::JitProvisioningDisabled);
    }
    let email = identity
        .email
        .clone()
        .filter(|e| !e.is_empty())
        .ok_or(BrokerError::MissingEmail)?;
    Ok(AccountResolution::ProvisionNewUser {
        email,
        display_name: identity.display_name.clone(),
    })
}

// ── storage port traits ──────────────────────────────────────────────────

/// Storage for per-organization upstream Identity Providers.
#[async_trait]
pub trait IdentityProviderStore: Send + Sync {
    /// Fails with a 400 when the organization has a provider with the alias,
    /// of any protocol.
    async fn create(&self, provider: NewIdentityProvider) -> Result<IdentityProvider, Error>;

    async fn get_by_id(&self, id: Uuid) -> Result<Option<IdentityProvider>, Error>;

    async fn get_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<IdentityProvider>, Error>;

    async fn list(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error>;

    async fn list_enabled(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error>;

    async fn update(
        &self,
        org_id: Uuid,
        alias: &str,
        update: UpdateIdentityProvider,
    ) -> Result<IdentityProvider, Error>;

    async fn delete(&self, org_id: Uuid, alias: &str) -> Result<bool, Error>;
}

/// Storage for single-use upstream broker authorization states.
#[async_trait]
pub trait BrokerStateStore: Send + Sync {
    async fn create(&self, state: NewBrokerAuthState) -> Result<BrokerAuthState, Error>;

    /// Atomically mark `state_hash` consumed at `now` and return it — `None`
    /// when unknown, already consumed (replay), or expired.
    async fn consume(
        &self,
        state_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<BrokerAuthState>, Error>;

    async fn purge_expired(&self, before: DateTime<Utc>) -> Result<u64, Error>;
}

/// Storage for links between local accounts and upstream broker subjects.
#[async_trait]
pub trait FederatedIdentityStore: Send + Sync {
    async fn find_by_subject(
        &self,
        provider_id: Uuid,
        external_subject: &str,
    ) -> Result<Option<FederatedIdentityLink>, Error>;

    async fn list_for_account(
        &self,
        org_id: Uuid,
        account_id: Uuid,
    ) -> Result<Vec<FederatedIdentityLink>, Error>;

    /// Create a link (or return the existing link on concurrent race).
    async fn link(
        &self,
        account_id: Uuid,
        org_id: Uuid,
        provider_id: Uuid,
        external_subject: &str,
        external_email: Option<&str>,
    ) -> Result<FederatedIdentityLink, Error>;

    async fn unlink(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<bool, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{parse_public_jwk_set, JwsSigningKey};
    use serde_json::json;

    fn sample_provider(preset: ProviderPreset) -> IdentityProvider {
        let d = preset.defaults();
        let now = Utc::now();
        IdentityProvider {
            id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            alias: preset.as_str().to_string(),
            display_name: d.display_name.to_string(),
            provider_preset: preset,
            issuer_url: d
                .issuer_url
                .unwrap_or("https://idp.example.com")
                .to_string(),
            authorization_endpoint: d
                .authorization_endpoint
                .unwrap_or("https://idp.example.com/authorize")
                .to_string(),
            token_endpoint: d
                .token_endpoint
                .unwrap_or("https://idp.example.com/token")
                .to_string(),
            jwks_uri: d.jwks_uri.map(str::to_string).or_else(|| {
                (preset == ProviderPreset::GenericOidc)
                    .then(|| "https://idp.example.com/jwks".to_string())
            }),
            userinfo_endpoint: d.userinfo_endpoint.map(str::to_string),
            client_id: "broker-client-123".to_string(),
            encrypted_client_secret: None,
            scopes: d.default_scopes.iter().map(|s| s.to_string()).collect(),
            enabled: true,
            jit_provisioning: true,
            link_by_verified_email: true,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn presets_round_trip_and_provide_expected_defaults() {
        for preset in ProviderPreset::ALL {
            assert_eq!(ProviderPreset::parse(preset.as_str()), Some(preset));
            let d = preset.defaults();
            assert!(!d.display_name.is_empty());
            assert!(!d.default_scopes.is_empty());
        }
        assert_eq!(
            ProviderPreset::Google.defaults().issuer_url,
            Some("https://accounts.google.com")
        );
        assert_eq!(
            ProviderPreset::Apple.defaults().jwks_uri,
            Some("https://appleid.apple.com/auth/keys")
        );
        assert!(!ProviderPreset::Github.defaults().uses_oidc_id_token);
        assert_eq!(
            ProviderPreset::parse("oidc"),
            Some(ProviderPreset::GenericOidc)
        );
        assert_eq!(ProviderPreset::parse("unknown"), None);
    }

    #[test]
    fn pkce_state_and_nonce_generation_is_unique_and_valid_s256() {
        let now = Utc::now();
        let a = GeneratedBrokerAuth::generate(now, Duration::seconds(600));
        let b = GeneratedBrokerAuth::generate(now, Duration::seconds(600));
        assert_ne!(a.state, b.state);
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.code_verifier, b.code_verifier);
        assert_eq!(a.state.len(), 43);
        assert_eq!(a.nonce.len(), 43);
        assert_eq!(a.code_verifier.len(), 43);
        assert_eq!(a.state_hash, hash_broker_state(&a.state));
        assert_eq!(a.code_challenge, s256_challenge(&a.code_verifier));

        let provider = sample_provider(ProviderPreset::Google);
        let url = build_authorization_url(
            &provider,
            "https://id.example.com/auth/broker/acme/google/callback",
            &a,
            Some("ada@example.com"),
        )
        .unwrap();
        let parsed = url::Url::parse(&url).unwrap();
        let params: std::collections::HashMap<_, _> = parsed.query_pairs().into_owned().collect();
        assert_eq!(params["response_type"], "code");
        assert_eq!(params["client_id"], "broker-client-123");
        assert_eq!(params["state"], a.state);
        assert_eq!(params["nonce"], a.nonce);
        assert_eq!(params["code_challenge"], a.code_challenge);
        assert_eq!(params["code_challenge_method"], "S256");
        assert_eq!(params["login_hint"], "ada@example.com");
    }

    #[test]
    fn id_token_verification_checks_signature_iss_aud_exp_and_nonce() {
        let signing_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let jwk = signing_key.public_jwk("k1").unwrap();
        let jwks = parse_public_jwk_set(&json!({ "keys": [jwk] })).unwrap();
        let now = Utc::now();
        let exp = now.timestamp() + 300;
        let iat = now.timestamp();

        let sign = |claims: Value| signing_key.sign(&json!({ "kid": "k1" }), &claims).unwrap();

        let valid_token = sign(json!({
            "iss": "https://idp.example.com",
            "sub": "ext-user-42",
            "aud": "client-abc",
            "exp": exp,
            "iat": iat,
            "nonce": "nonce-xyz",
            "email": "Ada@Example.com",
            "email_verified": true,
            "name": "Ada Lovelace",
        }));
        let verified = verify_upstream_id_token(
            &valid_token,
            &jwks,
            "https://idp.example.com",
            "client-abc",
            "nonce-xyz",
            now,
        )
        .unwrap();
        assert_eq!(verified.subject, "ext-user-42");
        assert_eq!(verified.email.as_deref(), Some("ada@example.com"));
        assert!(verified.email_verified);
        assert_eq!(verified.display_name.as_deref(), Some("Ada Lovelace"));

        // Nonce mismatch rejected.
        assert_eq!(
            verify_upstream_id_token(
                &valid_token,
                &jwks,
                "https://idp.example.com",
                "client-abc",
                "wrong-nonce",
                now,
            ),
            Err(BrokerError::NonceMismatch)
        );

        // Issuer mismatch rejected.
        assert!(matches!(
            verify_upstream_id_token(
                &valid_token,
                &jwks,
                "https://other.example.com",
                "client-abc",
                "nonce-xyz",
                now,
            ),
            Err(BrokerError::InvalidClaims(_))
        ));

        // Audience mismatch rejected.
        assert!(matches!(
            verify_upstream_id_token(
                &valid_token,
                &jwks,
                "https://idp.example.com",
                "other-client",
                "nonce-xyz",
                now,
            ),
            Err(BrokerError::InvalidClaims(_))
        ));

        // Expired token rejected.
        let expired = sign(json!({
            "iss": "https://idp.example.com",
            "sub": "ext-user-42",
            "aud": "client-abc",
            "exp": now.timestamp() - 120,
            "iat": now.timestamp() - 600,
            "nonce": "nonce-xyz",
        }));
        assert!(matches!(
            verify_upstream_id_token(
                &expired,
                &jwks,
                "https://idp.example.com",
                "client-abc",
                "nonce-xyz",
                now,
            ),
            Err(BrokerError::InvalidClaims(_))
        ));

        // Wrong signing key rejected.
        let other_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let forged = other_key
            .sign(
                &json!({ "kid": "k1" }),
                &json!({
                    "iss": "https://idp.example.com",
                    "sub": "ext-user-42",
                    "aud": "client-abc",
                    "exp": exp,
                    "nonce": "nonce-xyz",
                }),
            )
            .unwrap();
        assert!(matches!(
            verify_upstream_id_token(
                &forged,
                &jwks,
                "https://idp.example.com",
                "client-abc",
                "nonce-xyz",
                now,
            ),
            Err(BrokerError::InvalidIdToken(_))
        ));
    }

    #[test]
    fn unverified_email_is_never_auto_linked_and_jit_rules_hold() {
        let linked_uid = Uuid::now_v7();
        let existing_uid = Uuid::now_v7();

        let verified_id = VerifiedUpstreamIdentity {
            subject: "sub-1".into(),
            email: Some("ada@example.com".into()),
            email_verified: true,
            display_name: Some("Ada".into()),
            raw_claims: Map::new(),
        };
        let unverified_id = VerifiedUpstreamIdentity {
            email_verified: false,
            ..verified_id.clone()
        };

        let all_on = AccountResolutionPolicy {
            jit_provisioning: true,
            link_by_verified_email: true,
        };
        let all_off = AccountResolutionPolicy {
            jit_provisioning: false,
            link_by_verified_email: false,
        };

        // 1. Existing federated link wins regardless of JIT / email policy.
        assert_eq!(
            resolve_broker_identity(Some(linked_uid), None, &unverified_id, all_off),
            Ok(AccountResolution::ExistingLinked {
                user_id: linked_uid
            })
        );

        // 2. Unverified email matching an existing user is ALWAYS refused.
        assert_eq!(
            resolve_broker_identity(
                None,
                Some(ExistingUserMatch {
                    user_id: existing_uid,
                    is_member_of_org: true,
                    is_platform_operator: false
                }),
                &unverified_id,
                all_on
            ),
            Err(BrokerError::UnverifiedEmailLinkRefused)
        );

        // 3. Verified email matching existing user is refused when link_by_verified_email=false.
        assert_eq!(
            resolve_broker_identity(
                None,
                Some(ExistingUserMatch {
                    user_id: existing_uid,
                    is_member_of_org: true,
                    is_platform_operator: false
                }),
                &verified_id,
                AccountResolutionPolicy {
                    jit_provisioning: true,
                    link_by_verified_email: false,
                }
            ),
            Err(BrokerError::AutoLinkDisabled)
        );

        // 4. Verified email links an existing member, and nobody else.
        for (is_member_of_org, expected) in [
            (
                true,
                Ok(AccountResolution::LinkExistingUser {
                    user_id: existing_uid,
                }),
            ),
            (false, Err(BrokerError::NotAMember)),
        ] {
            assert_eq!(
                resolve_broker_identity(
                    None,
                    Some(ExistingUserMatch {
                        user_id: existing_uid,
                        is_member_of_org,
                        is_platform_operator: false
                    }),
                    &verified_id,
                    all_on
                ),
                expected
            );
        }

        assert_eq!(
            resolve_broker_identity(
                None,
                Some(ExistingUserMatch {
                    user_id: existing_uid,
                    is_member_of_org: true,
                    is_platform_operator: true
                }),
                &verified_id,
                all_on
            ),
            Err(BrokerError::OperatorAccount)
        );

        // 5. New user refused when JIT is disabled.
        assert_eq!(
            resolve_broker_identity(None, None, &verified_id, all_off),
            Err(BrokerError::JitProvisioningDisabled)
        );

        // 6. New user provisioned when JIT is enabled and email is present.
        assert_eq!(
            resolve_broker_identity(None, None, &verified_id, all_on),
            Ok(AccountResolution::ProvisionNewUser {
                email: "ada@example.com".into(),
                display_name: Some("Ada".into()),
            })
        );

        // 7. New user refused when upstream did not provide an email.
        let no_email = VerifiedUpstreamIdentity {
            email: None,
            ..verified_id
        };
        assert_eq!(
            resolve_broker_identity(None, None, &no_email, all_on),
            Err(BrokerError::MissingEmail)
        );
    }

    #[test]
    fn discovery_document_validation_rejects_mismatched_issuer_and_http() {
        let doc = json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "https://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token",
            "jwks_uri": "https://idp.example.com/jwks",
            "userinfo_endpoint": "https://idp.example.com/userinfo",
        });
        let parsed = parse_discovery_document("https://idp.example.com", &doc).unwrap();
        assert_eq!(parsed.token_endpoint, "https://idp.example.com/token");
        assert!(parse_discovery_document("https://other.example.com", &doc).is_err());

        let insecure = json!({
            "issuer": "https://idp.example.com",
            "authorization_endpoint": "http://idp.example.com/auth",
            "token_endpoint": "https://idp.example.com/token",
            "jwks_uri": "https://idp.example.com/jwks",
        });
        assert!(parse_discovery_document("https://idp.example.com", &insecure).is_err());
    }

    #[test]
    fn alias_and_return_to_validation_rejects_unsafe_inputs() {
        assert_eq!(validate_alias("Google_Prod-1").unwrap(), "google_prod-1");
        assert!(validate_alias("").is_err());
        assert!(validate_alias("-bad").is_err());
        assert!(validate_alias("bad/slash").is_err());

        assert_eq!(
            validate_return_to("/dashboard?tab=1").as_deref(),
            Some("/dashboard?tab=1")
        );
        assert_eq!(validate_return_to("//evil.example"), None);
        assert_eq!(validate_return_to("https://evil.example"), None);
        assert_eq!(validate_return_to("/\\evil.example"), None);
    }

    #[test]
    fn apple_string_email_verified_and_azp_and_broker_state_checks() {
        assert!(parse_email_verified(Some(&json!(true))));
        assert!(parse_email_verified(Some(&json!("true"))));
        assert!(!parse_email_verified(Some(&json!("false"))));
        assert!(!parse_email_verified(Some(&json!(false))));
        assert!(!parse_email_verified(None));

        let signing_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let jwks = parse_public_jwk_set(&json!({
            "keys": [signing_key.public_jwk("k1").unwrap()]
        }))
        .unwrap();
        let now = Utc::now();

        // Multi-audience with mismatched azp is rejected.
        let bad_azp = signing_key
            .sign(
                &json!({ "kid": "k1" }),
                &json!({
                    "iss": "https://appleid.apple.com",
                    "sub": "apple-sub-1",
                    "aud": ["client-a", "client-b"],
                    "azp": "client-b",
                    "exp": now.timestamp() + 300,
                    "nonce": "n1",
                    "email": "user@privaterelay.appleid.com",
                    "email_verified": "true",
                }),
            )
            .unwrap();
        assert!(matches!(
            verify_upstream_id_token(
                &bad_azp,
                &jwks,
                "https://appleid.apple.com",
                "client-a",
                "n1",
                now,
            ),
            Err(BrokerError::InvalidClaims(_))
        ));

        // Multi-audience with matching azp + string email_verified succeeds.
        let good_azp = signing_key
            .sign(
                &json!({ "kid": "k1" }),
                &json!({
                    "iss": "https://appleid.apple.com",
                    "sub": "apple-sub-1",
                    "aud": ["client-a", "client-b"],
                    "azp": "client-a",
                    "exp": now.timestamp() + 300,
                    "nonce": "n1",
                    "email": "user@privaterelay.appleid.com",
                    "email_verified": "true",
                }),
            )
            .unwrap();
        let verified = verify_upstream_id_token(
            &good_azp,
            &jwks,
            "https://appleid.apple.com",
            "client-a",
            "n1",
            now,
        )
        .unwrap();
        assert!(verified.email_verified);

        // BrokerAuthState org/provider mismatch & expiry checks.
        let org_id = Uuid::now_v7();
        let provider_id = Uuid::now_v7();
        let state = BrokerAuthState {
            state_hash: "abc".into(),
            org_id,
            provider_id,
            provider_alias: "apple".into(),
            nonce: "n1".into(),
            code_verifier: "v1".into(),
            redirect_uri: "https://id.example.com/cb".into(),
            interaction_id: None,
            return_to: None,
            created_at: now,
            expires_at: now + Duration::seconds(60),
            consumed_at: None,
        };
        assert!(verify_broker_state(&state, org_id, provider_id, now).is_ok());
        assert_eq!(
            verify_broker_state(&state, Uuid::now_v7(), provider_id, now),
            Err(BrokerError::StateMismatch)
        );
        assert_eq!(
            verify_broker_state(&state, org_id, Uuid::now_v7(), now),
            Err(BrokerError::StateMismatch)
        );
        assert_eq!(
            verify_broker_state(&state, org_id, provider_id, now + Duration::seconds(120)),
            Err(BrokerError::InvalidState)
        );
    }
}
