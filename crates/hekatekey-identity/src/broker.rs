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

mod client_auth;
pub mod microsoft;
mod preset;
mod profile;
mod settings;
mod token;

pub use client_auth::{
    apple_client_secret, assertion_claims, secret_assertion, ClientAuthMethod, ClientCredentials,
};
pub use preset::{Endpoints, ProviderPreset, SignInAge, GOVBR_ISSUER, GOVBR_STAGING_ISSUER};
pub use profile::{identity_from_profile, profile_request, ProfileRequest};
pub use settings::{
    claim, is_credential_config_key, ClaimFilter, ClaimNames, ProviderSettings, UpdateProfileMode,
    EXTRA_CONFIG_ALLOWLIST,
};
pub use token::{parse_token_response, refresh_due, refreshed_token, token_to_keep};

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
    if !same_issuer(&issuer, expected_issuer) {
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
    pub settings: ProviderSettings,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl IdentityProvider {
    /// Whether the browser brings the answer in a cross-site `POST`: Apple
    /// refuses to send an email or a name otherwise.
    pub fn answers_by_post(&self) -> bool {
        self.provider_preset == ProviderPreset::Apple
            && self.scopes.iter().any(|s| s == "email" || s == "name")
    }

    /// Whether a subject still is the same person after `update`. If not, the
    /// links are somebody else's: user 5 of one site is not user 5 of another.
    pub fn keeps_subjects(&self, update: &UpdateIdentityProvider) -> bool {
        let preset = self.provider_preset;
        if preset != update.provider_preset {
            return false;
        }
        let same_issuer = same_issuer(&self.issuer_url, &update.issuer_url);
        let same_endpoints =
            self.jwks_uri == update.jwks_uri && self.token_endpoint == update.token_endpoint;
        if preset == ProviderPreset::Microsoft {
            return microsoft::same_cloud(&self.issuer_url, &update.issuer_url) && same_endpoints;
        }
        if preset.signs_id_tokens() {
            return same_issuer && same_endpoints;
        }
        // Whoever answers there says who the user is, whatever the issuer.
        same_issuer
            && self.token_endpoint == update.token_endpoint
            && self.userinfo_endpoint == update.userinfo_endpoint
            && self.settings.same_place(&update.settings)
            && self.settings.claims.subject == update.settings.claims.subject
    }

    /// Whether the tokens kept are still wanted after `update`, and would be
    /// refreshed at the same place by the same client.
    pub fn keeps_tokens(&self, update: &UpdateIdentityProvider) -> bool {
        update.settings.store_tokens
            && self.token_endpoint == update.token_endpoint
            && self.client_id == update.client_id
    }

    /// Whether `update` lets in who was kept out, changes who answers for the
    /// users or whom they become here, asks more of the provider, or gives its tokens to more: that is
    /// for who administers everything.
    pub fn widened_by(&self, update: &UpdateIdentityProvider) -> bool {
        self.provider_preset != update.provider_preset
            || self.issuer_url != update.issuer_url
            || self.authorization_endpoint != update.authorization_endpoint
            || self.token_endpoint != update.token_endpoint
            || self.jwks_uri != update.jwks_uri
            || self.userinfo_endpoint != update.userinfo_endpoint
            || self.client_id != update.client_id
            || (update.enabled && !self.enabled)
            || (update.jit_provisioning && !self.jit_provisioning)
            || (update.link_by_verified_email && !self.link_by_verified_email)
            || update.scopes.iter().any(|s| !self.scopes.contains(s))
            || self.settings.widened_by(&update.settings)
    }

    pub fn version(&self) -> ProviderVersion {
        ProviderVersion {
            id: self.id,
            updated_at: self.updated_at,
        }
    }

    /// Whether the provider's word that it verified an email counts. A GitHub
    /// or GitLab of one's own may confirm none, and mark them all the same.
    pub fn confirms_emails(&self) -> bool {
        let preset = self.provider_preset;
        if !matches!(preset, ProviderPreset::Github | ProviderPreset::Gitlab) {
            return true;
        }
        let public = preset.endpoints(&ProviderSettings::default()).userinfo;
        self.settings.confirms_emails || self.userinfo_endpoint == public
    }
}

/// Whether both name one issuer: a discovery document may write it with or
/// without the slash at the end.
pub fn same_issuer(one: &str, other: &str) -> bool {
    one.trim_end_matches('/') == other.trim_end_matches('/')
}

/// A provider as somebody read it. What they learned from it is written only
/// if it did not change since.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderVersion {
    pub id: Uuid,
    pub updated_at: DateTime<Utc>,
}

/// What an update left.
#[derive(Clone, Debug)]
pub struct UpdatedIdentityProvider {
    pub provider: IdentityProvider,
    /// The links to accounts that went ([`IdentityProvider::keeps_subjects`]).
    pub links_dropped: u64,
}

/// Input to create or update an Identity Provider, shared between the native
/// HekateKey API and the Keycloak Admin API.
#[derive(Clone, Debug)]
pub struct ProviderInput {
    pub alias: String,
    pub display_name: Option<String>,
    pub preset: ProviderPreset,
    pub issuer_url: Option<String>,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub jwks_uri: Option<String>,
    pub userinfo_endpoint: Option<String>,
    pub client_id: String,
    /// `None` = keep existing secret on update (no secret on create);
    /// `Some("")` = clear secret; `Some(secret)` = envelope-encrypt under KEK.
    pub client_secret: Option<String>,
    pub scopes: Option<Vec<String>>,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_verified_email: bool,
    pub settings: ProviderSettings,
    /// When `true`, fetch `{issuer_url}/.well-known/openid-configuration` to
    /// populate any omitted endpoints.
    pub discover: bool,
}

impl ProviderInput {
    /// What this asks of `before`, as far as can be known without asking the
    /// provider.
    pub fn asked_of(&self, before: &IdentityProvider) -> UpdateIdentityProvider {
        let given = |value: &Option<String>| {
            let value = value.as_deref().map(str::trim).filter(|v| !v.is_empty());
            value.map(str::to_string)
        };
        let kept = |issuer: &String| self.discover && same_issuer(issuer, &before.issuer_url);
        let words = split_scopes(
            self.preset,
            self.scopes.iter().flatten().map(String::as_str),
        );
        UpdateIdentityProvider {
            display_name: before.display_name.clone(),
            provider_preset: self.preset,
            issuer_url: given(&self.issuer_url)
                .filter(|issuer| !kept(issuer))
                .unwrap_or_else(|| before.issuer_url.clone()),
            authorization_endpoint: given(&self.authorization_endpoint)
                .unwrap_or_else(|| before.authorization_endpoint.clone()),
            token_endpoint: given(&self.token_endpoint)
                .unwrap_or_else(|| before.token_endpoint.clone()),
            jwks_uri: given(&self.jwks_uri).or_else(|| before.jwks_uri.clone()),
            userinfo_endpoint: given(&self.userinfo_endpoint)
                .or_else(|| before.userinfo_endpoint.clone()),
            client_id: self.client_id.trim().to_string(),
            encrypted_client_secret: before.encrypted_client_secret.clone(),
            scopes: words,
            enabled: self.enabled,
            jit_provisioning: self.jit_provisioning,
            link_by_verified_email: self.link_by_verified_email,
            settings: self.settings.clone().normalized(),
        }
    }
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
    pub settings: ProviderSettings,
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
    pub settings: ProviderSettings,
}

impl From<NewIdentityProvider> for UpdateIdentityProvider {
    fn from(new: NewIdentityProvider) -> Self {
        UpdateIdentityProvider {
            display_name: new.display_name,
            provider_preset: new.provider_preset,
            issuer_url: new.issuer_url,
            authorization_endpoint: new.authorization_endpoint,
            token_endpoint: new.token_endpoint,
            jwks_uri: new.jwks_uri,
            userinfo_endpoint: new.userinfo_endpoint,
            client_id: new.client_id,
            encrypted_client_secret: new.encrypted_client_secret,
            scopes: new.scopes,
            enabled: new.enabled,
            jit_provisioning: new.jit_provisioning,
            link_by_verified_email: new.link_by_verified_email,
            settings: new.settings,
        }
    }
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
    #[error("the upstream provider does not say who the user is: {0}")]
    InvalidProfile(String),
    #[error("this account is not one the identity provider's settings allow")]
    Restricted,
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
            | BrokerError::InvalidProfile(_)
            | BrokerError::MissingEmail => Error::bad_request(e.to_string()),
            BrokerError::UnverifiedEmailLinkRefused
            | BrokerError::AutoLinkDisabled
            | BrokerError::NotAMember
            | BrokerError::OperatorAccount
            | BrokerError::Restricted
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
    pub settings: &'a ProviderSettings,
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
        None if cfg.preset.signs_id_tokens() => {
            return Err(BrokerError::InvalidConfig {
                field: "jwks_uri",
                reason: "is required for OIDC identity providers".into(),
            });
        }
        None => {}
    }
    match cfg
        .userinfo_endpoint
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(uri) => {
            validate_https_url("userinfo_endpoint", uri)?;
        }
        None if !cfg.preset.signs_id_tokens() => {
            return Err(BrokerError::InvalidConfig {
                field: "userinfo_endpoint",
                reason: "is required for identity providers without ID tokens".into(),
            });
        }
        None => {}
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
    cfg.settings.validate(cfg.preset)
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

/// Split raw scope strings into individual scope tokens, also splitting on
/// commas for providers whose authorization URL uses comma-separated scopes
/// (TikTok Login Kit v2).
pub fn split_scopes<'a>(
    preset: ProviderPreset,
    items: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let comma = preset.scope_separator() == ",";
    items
        .into_iter()
        .flat_map(|item| {
            item.split(move |c: char| c.is_whitespace() || (comma && c == ','))
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .collect()
}

/// Build the upstream authorization redirect URL carrying `response_type=code`,
/// `client_id` (or `client_key` for TikTok), `redirect_uri`, `scope`, `state`,
/// PKCE `S256` (where the provider has it), and `nonce` (for OIDC providers).
pub fn build_authorization_url(
    provider: &IdentityProvider,
    redirect_uri: &str,
    auth: &GeneratedBrokerAuth,
    login_hint: Option<&str>,
) -> Result<String, BrokerError> {
    let mut url = validate_https_url("authorization_endpoint", &provider.authorization_endpoint)?;
    let preset = provider.provider_preset;
    let settings = &provider.settings;
    let mut scopes: Vec<&str> = provider.scopes.iter().map(String::as_str).collect();
    if scopes.is_empty() {
        scopes = preset.default_scopes().to_vec();
    }
    // Without `profile` Microsoft leaves `oid` out.
    if preset == ProviderPreset::Microsoft && !scopes.contains(&"profile") {
        scopes.push("profile");
    }
    let scope = scopes.join(preset.scope_separator());
    {
        let mut pairs = url.query_pairs_mut();
        pairs.append_pair("response_type", "code");
        pairs.append_pair(preset.client_id_param(), &provider.client_id);
        pairs.append_pair("redirect_uri", redirect_uri);
        if !scope.is_empty() {
            pairs.append_pair("scope", &scope);
        }
        pairs.append_pair("state", &auth.state);
        if preset.uses_pkce() {
            pairs.append_pair("code_challenge", &auth.code_challenge);
            pairs.append_pair("code_challenge_method", PKCE_METHOD_S256);
        }
        if preset.signs_id_tokens() {
            pairs.append_pair("nonce", &auth.nonce);
        }
        if provider.answers_by_post() {
            pairs.append_pair("response_mode", "form_post");
        }
        // Only shows the right accounts first: the ID token decides.
        if let Some(domains) = &settings.hosted_domain {
            let one = if domains.contains(',') { "*" } else { domains };
            pairs.append_pair("hd", one);
        }
        if settings.offline_access {
            pairs.append_pair("access_type", "offline");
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
    /// What this server knew the user by before `subject`. A link that has it
    /// is the user's, and gets `subject` instead.
    pub former_subject: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub display_name: Option<String>,
    /// The user name there, which nothing keeps from being another person's
    /// here.
    pub username: Option<String>,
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

/// What an ID token must say.
#[derive(Clone, Copy, Debug)]
pub struct IdTokenRules<'a> {
    pub preset: ProviderPreset,
    pub settings: &'a ProviderSettings,
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: DateTime<Utc>,
}

/// Verify an upstream OIDC ID token against `jwks` using `aws-lc-rs` via
/// [`crate::jose`]:
///
/// 1. Asymmetric signature only (`JwsAlgorithm::ASYMMETRIC` — `none` and HMAC
///    are refused).
/// 2. `iss` is the provider's (for Microsoft, see [`microsoft`]).
/// 3. `aud` contains the client id, and `azp`, when present, equals it (OIDC
///    Core §3.1.3.7).
/// 4. `exp` (required), `nbf`, `iat` pass [`check_times`] with leeway.
/// 5. `nonce` matches in constant time; it is required, except of a provider
///    that sends none ([`ProviderPreset::requires_nonce`]).
/// 6. `sub` is present and non-empty; Microsoft's users are known by `tid` and
///    `oid` instead.
/// 7. `hd` is one of the hosted domains, when the settings have any.
pub fn verify_upstream_id_token(
    raw_id_token: &str,
    jwks: &JwkSet,
    rules: &IdTokenRules<'_>,
) -> Result<VerifiedUpstreamIdentity, BrokerError> {
    let expected_client_id = rules.client_id;
    let jws =
        CompactJws::parse(raw_id_token).map_err(|e| BrokerError::InvalidIdToken(e.to_string()))?;
    jws.verify(VerificationKeys::Public(jwks), &JwsAlgorithm::ASYMMETRIC)
        .map_err(|e| BrokerError::InvalidIdToken(jws_error_message(e)))?;
    let claims = jws
        .claims()
        .map_err(|e| BrokerError::InvalidIdToken(e.to_string()))?;

    let iss =
        string_claim(&claims, "iss").map_err(|e| BrokerError::InvalidClaims(e.to_string()))?;
    let expected_issuer = match rules.preset {
        ProviderPreset::Microsoft => microsoft::expected_issuer(rules.issuer, &claims)?,
        _ => rules.issuer.to_string(),
    };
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
    let azp = claims.get("azp");
    if aud.len() > 1 && azp.is_none() {
        return Err(BrokerError::InvalidClaims(
            "multi-audience ID token must include authorized party (azp)".into(),
        ));
    }
    if azp.is_some_and(|azp| azp.as_str() != Some(expected_client_id)) {
        return Err(BrokerError::InvalidClaims(
            "authorized party (azp) does not match client_id".into(),
        ));
    }

    check_times(
        &claims,
        &TimeRules {
            now: rules.now,
            leeway_seconds: ID_TOKEN_LEEWAY_SECONDS,
            require_exp: true,
            max_lifetime_seconds: None,
        },
    )
    .map_err(|e| BrokerError::InvalidClaims(claim_error_message(e)))?;

    if claims.contains_key("nonce") || rules.preset.requires_nonce() {
        let nonce = string_claim(&claims, "nonce").map_err(|_| BrokerError::NonceMismatch)?;
        if !constant_time_eq(nonce.as_bytes(), rules.nonce.as_bytes()) {
            return Err(BrokerError::NonceMismatch);
        }
    }
    if let Some(domains) = &rules.settings.hosted_domain {
        check_hosted_domain(domains, claims.get("hd").and_then(Value::as_str))?;
    }

    let mut subject = string_claim(&claims, "sub")
        .map_err(|e| BrokerError::InvalidClaims(e.to_string()))?
        .to_string();
    let mut former_subject = None;
    if rules.preset == ProviderPreset::Microsoft {
        let known = microsoft::subject(iss, &claims)?;
        former_subject = Some(std::mem::replace(&mut subject, known));
    }
    let email = claims
        .get("email")
        .and_then(Value::as_str)
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let email_verified = email_is_verified(rules.preset, &claims);
    let display_name = extract_display_name(&claims);
    let username = claims
        .get("preferred_username")
        .and_then(Value::as_str)
        .map(str::to_string);

    Ok(VerifiedUpstreamIdentity {
        subject,
        former_subject,
        email,
        email_verified,
        display_name,
        username,
        raw_claims: claims,
    })
}

/// Whether the provider says, in the ID token or UserInfo answer `claims`,
/// that the account's email is verified.
pub fn email_is_verified(preset: ProviderPreset, claims: &Map<String, Value>) -> bool {
    match preset {
        ProviderPreset::Microsoft => microsoft::email_verified(claims),
        _ => parse_email_verified(claims.get("email_verified")),
    }
}

/// `hd`: the Google Workspace domain of the account, absent for a personal
/// one. `*` is any domain, not any account.
fn check_hosted_domain(allowed: &str, hd: Option<&str>) -> Result<(), BrokerError> {
    let hd = hd.filter(|hd| !hd.is_empty());
    let fine = |allowed: &str| match hd {
        Some(hd) => allowed == "*" || allowed.eq_ignore_ascii_case(hd),
        None => false,
    };
    let allowed = allowed.split(',').any(|domain| fine(domain.trim()));
    allowed.then_some(()).ok_or(BrokerError::Restricted)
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
    /// Whether a new user may have no email
    /// ([`ProviderPreset::may_lack_email`]).
    pub without_email: bool,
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
    /// As above, for a provider that has no emails: the member is known by a
    /// user name.
    ProvisionNamedUser {
        /// The name there, if it can be one here.
        username: Option<String>,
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
///    - Without an `identity.email`, provision a user known by a name if
///      `policy.without_email`, else refuse ([`BrokerError::MissingEmail`]).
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
    match identity.email.clone().filter(|e| !e.is_empty()) {
        Some(email) => Ok(AccountResolution::ProvisionNewUser {
            email,
            display_name: identity.display_name.clone(),
        }),
        None if policy.without_email => Ok(AccountResolution::ProvisionNamedUser {
            // A name in the form of an email would be read as one.
            username: identity.username.clone().filter(|n| !n.contains('@')),
            display_name: identity.display_name.clone(),
        }),
        None => Err(BrokerError::MissingEmail),
    }
}

// ── storage port traits ──────────────────────────────────────────────────

/// Storage for per-organization upstream Identity Providers.
#[async_trait]
pub trait IdentityProviderStore: Send + Sync {
    /// Fails with a 400 when the organization has a provider with the alias,
    /// of any protocol, or another default provider, as [`Self::update`] does.
    async fn create(&self, provider: NewIdentityProvider) -> Result<IdentityProvider, Error>;

    async fn get_by_id(&self, id: Uuid) -> Result<Option<IdentityProvider>, Error>;

    async fn get_by_alias(
        &self,
        org_id: Uuid,
        alias: &str,
    ) -> Result<Option<IdentityProvider>, Error>;

    async fn list(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error>;

    async fn list_enabled(&self, org_id: Uuid) -> Result<Vec<IdentityProvider>, Error>;

    /// Drops the links to accounts that no longer mean the same person
    /// ([`IdentityProvider::keeps_subjects`]), and the tokens that are no
    /// longer to be kept ([`IdentityProvider::keeps_tokens`]).
    async fn update(
        &self,
        org_id: Uuid,
        alias: &str,
        update: UpdateIdentityProvider,
    ) -> Result<UpdatedIdentityProvider, Error>;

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

/// The link whose subject was the former one of its user.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RenamedLink {
    pub account_id: Uuid,
    /// The new subject had a link already, so this one went.
    pub removed: bool,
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

    /// Create a link (or return the existing link on concurrent race). `None`
    /// when `provider` changed since it was read, or is gone.
    async fn link(
        &self,
        account_id: Uuid,
        org_id: Uuid,
        provider: ProviderVersion,
        external_subject: &str,
        external_email: Option<&str>,
    ) -> Result<Option<FederatedIdentityLink>, Error>;

    /// Give the link with the subject `from` the subject `to`, or remove it
    /// when a link has that one already. `None` when there is none with
    /// `from`, or when `provider` changed since it was read, or is gone.
    async fn rename_subject(
        &self,
        provider: ProviderVersion,
        from: &str,
        to: &str,
    ) -> Result<Option<RenamedLink>, Error>;

    async fn unlink(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<bool, Error>;
}

/// The answer of a provider's token endpoint, kept for an application to
/// use, sealed ([`broker_token_label`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredBrokerToken {
    pub link_id: Uuid,
    /// Changes with every write.
    pub revision: Uuid,
    /// The provider did not refresh it: nobody asks again before this.
    pub refresh_failed_until: Option<DateTime<Utc>>,
    pub sealed: SealedPrivateKey,
}

/// Envelope-encryption AAD label binding a stored token to its link, and to
/// the provider and the account the link is between.
pub fn broker_token_label(
    org_id: Uuid,
    provider_id: Uuid,
    account_id: Uuid,
    link_id: Uuid,
) -> String {
    format!("broker-token:{org_id}:{provider_id}:{account_id}:{link_id}")
}

/// Storage for the tokens of [`ProviderSettings::store_tokens`], one per link
/// between an account and an OpenID Connect or OAuth 2.0 provider, gone with
/// it.
#[async_trait]
pub trait BrokerTokenStore: Send + Sync {
    /// Keep `sealed`, issued by `provider`, for its link `link_id`, in place
    /// of what was kept. `false` when there is no such link, the provider
    /// changed since it was read, or it does not keep tokens.
    async fn put(
        &self,
        provider: ProviderVersion,
        link_id: Uuid,
        sealed: &SealedPrivateKey,
    ) -> Result<bool, Error>;

    /// What is kept for `account_id` at `provider_id`: the newest, when the
    /// account has more links than one there.
    async fn get(
        &self,
        org_id: Uuid,
        account_id: Uuid,
        provider_id: Uuid,
    ) -> Result<Option<StoredBrokerToken>, Error>;

    /// As [`Self::put`], only if what is kept still is `revision`.
    async fn replace(
        &self,
        link_id: Uuid,
        revision: Uuid,
        sealed: &SealedPrivateKey,
    ) -> Result<bool, Error>;

    /// Take the refresh of what is kept, if it still is `revision`, nobody
    /// has it at `now` and none failed just before. It is the caller's until
    /// `until`, or until the token is written or [`Self::fail_refresh`] is
    /// called.
    async fn claim_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        now: DateTime<Utc>,
        until: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// The refresh of `revision` failed: nobody takes it again before
    /// `until`.
    async fn fail_refresh(
        &self,
        link_id: Uuid,
        revision: Uuid,
        until: DateTime<Utc>,
    ) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::{parse_public_jwk_set, JwsSigningKey};
    use serde_json::json;

    fn sample_provider(preset: ProviderPreset) -> IdentityProvider {
        let settings = ProviderSettings::default();
        let known = preset.endpoints(&settings);
        let at = |url: Option<String>, path: &str| {
            url.unwrap_or_else(|| format!("https://idp.example.com{path}"))
        };
        let now = Utc::now();
        IdentityProvider {
            id: Uuid::now_v7(),
            org_id: Uuid::now_v7(),
            alias: preset.as_str().to_string(),
            display_name: preset.display_name().to_string(),
            provider_preset: preset,
            issuer_url: at(known.issuer, ""),
            authorization_endpoint: at(known.authorization, "/authorize"),
            token_endpoint: at(known.token, "/token"),
            jwks_uri: preset.signs_id_tokens().then(|| at(known.jwks, "/jwks")),
            userinfo_endpoint: Some(at(known.userinfo, "/userinfo")),
            client_id: "broker-client-123".to_string(),
            encrypted_client_secret: None,
            scopes: preset
                .default_scopes()
                .iter()
                .map(|s| s.to_string())
                .collect(),
            enabled: true,
            jit_provisioning: true,
            link_by_verified_email: true,
            settings,
            created_at: now,
            updated_at: now,
        }
    }

    #[test]
    fn a_token_label_names_all_it_is_bound_to() {
        let ids = [1, 2, 3, 4].map(Uuid::from_u128);
        let label = |[org, provider, account, link]: [Uuid; 4]| {
            broker_token_label(org, provider, account, link)
        };
        for changed in 0..ids.len() {
            let mut others = ids;
            others[changed] = Uuid::from_u128(9);
            assert_ne!(label(others), label(ids), "{changed}");
        }
    }

    #[test]
    fn letting_more_people_in_widens_and_fewer_does_not() {
        let mut closed = sample_provider(ProviderPreset::GenericOidc);
        closed.enabled = false;
        closed.jit_provisioning = false;
        closed.link_by_verified_email = false;
        let update = |of: &IdentityProvider| UpdateIdentityProvider {
            display_name: of.display_name.clone(),
            provider_preset: of.provider_preset,
            issuer_url: of.issuer_url.clone(),
            authorization_endpoint: of.authorization_endpoint.clone(),
            token_endpoint: of.token_endpoint.clone(),
            jwks_uri: of.jwks_uri.clone(),
            userinfo_endpoint: of.userinfo_endpoint.clone(),
            client_id: of.client_id.clone(),
            encrypted_client_secret: None,
            scopes: of.scopes.clone(),
            enabled: of.enabled,
            jit_provisioning: of.jit_provisioning,
            link_by_verified_email: of.link_by_verified_email,
            settings: of.settings.clone(),
        };
        assert!(!closed.widened_by(&update(&closed)));
        let opens: [fn(&mut IdentityProvider); 3] = [
            |p| p.enabled = true,
            |p| p.jit_provisioning = true,
            |p| p.link_by_verified_email = true,
        ];
        for (index, open) in opens.into_iter().enumerate() {
            let mut opened = closed.clone();
            open(&mut opened);
            assert!(closed.widened_by(&update(&opened)), "{index}");
            assert!(!opened.widened_by(&update(&closed)), "{index}");
        }
    }

    #[test]
    fn a_server_of_ones_own_confirms_emails_only_by_setting() {
        for preset in [ProviderPreset::Github, ProviderPreset::Gitlab] {
            let mut provider = sample_provider(preset);
            assert!(provider.confirms_emails(), "{preset:?}");
            provider.userinfo_endpoint = Some("https://git.test/user".into());
            assert!(!provider.confirms_emails(), "{preset:?}");
            provider.settings.confirms_emails = true;
            assert!(provider.confirms_emails(), "{preset:?}");
        }
    }

    fn check(
        token: &str,
        jwks: &JwkSet,
        issuer: &str,
        client_id: &str,
        nonce: &str,
        now: DateTime<Utc>,
    ) -> Result<VerifiedUpstreamIdentity, BrokerError> {
        let rules = IdTokenRules {
            preset: ProviderPreset::GenericOidc,
            settings: &ProviderSettings::default(),
            issuer,
            client_id,
            nonce,
            now,
        };
        verify_upstream_id_token(token, jwks, &rules)
    }

    #[test]
    fn a_nonce_may_be_missing_but_never_wrong_and_a_restriction_holds() {
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let jwks = json!({ "keys": [key.public_jwk("k").unwrap()] });
        let jwks = parse_public_jwk_set(&jwks).unwrap();
        let now = Utc::now();
        let verify = |preset, settings: Value, more: Value| {
            let mut claims = json!({
                "iss": "https://idp.test", "sub": "s", "aud": "c",
                "exp": now.timestamp() + 60,
            });
            for (name, value) in more.as_object().unwrap() {
                claims[name] = value.clone();
            }
            let token = key.sign(&json!({ "kid": "k" }), &claims).unwrap();
            let settings = serde_json::from_value(settings).unwrap();
            let rules = IdTokenRules {
                preset,
                settings: &settings,
                issuer: "https://idp.test",
                client_id: "c",
                nonce: "n",
                now,
            };
            verify_upstream_id_token(&token, &jwks, &rules).map(|_| ())
        };
        use ProviderPreset as P;
        assert_eq!(verify(P::Linkedin, json!({}), json!({})), Ok(()));
        assert_eq!(
            verify(P::Linkedin, json!({}), json!({"nonce": "x"})),
            Err(BrokerError::NonceMismatch)
        );
        assert_eq!(
            verify(P::GenericOidc, json!({}), json!({})),
            Err(BrokerError::NonceMismatch)
        );
        let only = json!({"hostedDomain": "a.com"});
        assert_eq!(
            verify(
                P::Google,
                only.clone(),
                json!({"nonce": "n", "email": "x@a.com"})
            ),
            Err(BrokerError::Restricted)
        );
        assert_eq!(
            verify(P::Google, only, json!({"nonce": "n", "hd": "a.com"})),
            Ok(())
        );
    }

    #[test]
    fn a_request_has_only_what_the_provider_knows() {
        let now = Utc::now();
        let auth = GeneratedBrokerAuth::generate(now, Duration::seconds(600));
        let ask = |provider: &IdentityProvider| {
            let url = build_authorization_url(provider, "https://id.test/cb", &auth, None).unwrap();
            let pairs = url::Url::parse(&url).unwrap();
            pairs
                .query_pairs()
                .into_owned()
                .collect::<std::collections::HashMap<_, _>>()
        };
        let apple = ask(&sample_provider(ProviderPreset::Apple));
        assert_eq!(apple["response_mode"], "form_post");
        assert_eq!(apple["nonce"], auth.nonce);
        assert!(!apple.contains_key("code_challenge"));
        let mut google = sample_provider(ProviderPreset::Google);
        google.settings.hosted_domain = Some("a.com,b.com".into());
        google.settings.offline_access = true;
        let google = ask(&google);
        assert_eq!(
            (google["hd"].as_str(), google["access_type"].as_str()),
            ("*", "offline")
        );
        assert!(!google.contains_key("response_mode"));
        let overflow = ask(&sample_provider(ProviderPreset::StackOverflow));
        assert!(!overflow.contains_key("scope") && !overflow.contains_key("nonce"));
        assert!(ask(&sample_provider(ProviderPreset::X)).contains_key("code_challenge"));

        let mut tiktok = sample_provider(ProviderPreset::Tiktok);
        tiktok.scopes = vec!["user.info.basic".into(), "user.info.profile".into()];
        let tiktok = ask(&tiktok);
        assert_eq!(
            tiktok.get("client_key").map(String::as_str),
            Some("broker-client-123")
        );
        assert!(!tiktok.contains_key("client_id"));
        assert_eq!(
            tiktok.get("scope").map(String::as_str),
            Some("user.info.basic,user.info.profile")
        );
        assert_eq!(
            tiktok.get("code_challenge_method").map(String::as_str),
            Some(PKCE_METHOD_S256)
        );
        assert!(!tiktok.contains_key("nonce"));

        let govbr = ask(&sample_provider(ProviderPreset::Govbr));
        assert_eq!(
            govbr.get("client_id").map(String::as_str),
            Some("broker-client-123")
        );
        assert_eq!(
            govbr.get("scope").map(String::as_str),
            Some("openid email profile govbr_confiabilidades")
        );
        assert_eq!(
            govbr.get("nonce").map(String::as_str),
            Some(auth.nonce.as_str())
        );
        assert!(govbr.contains_key("code_challenge"));

        let ml = ask(&sample_provider(ProviderPreset::MercadoLivre));
        assert!(!ml.contains_key("scope"));
        assert!(ml.contains_key("code_challenge"));
        assert!(!ml.contains_key("nonce"));
    }

    #[test]
    fn a_hosted_domain_is_the_accounts_not_the_emails() {
        for (allowed, hd, fine) in [
            ("a.com", Some("A.com"), true),
            ("a.com, b.com", Some("b.com"), true),
            ("a.com", Some("evil-a.com"), false),
            ("a.com", None, false),
            ("*", Some("any.org"), true),
            ("*", None, false),
            ("*", Some(""), false),
        ] {
            assert_eq!(
                check_hosted_domain(allowed, hd).is_ok(),
                fine,
                "{allowed} {hd:?}"
            );
        }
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
        let verified = check(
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
            check(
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
            check(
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
            check(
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
            check(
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
            check(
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
            former_subject: None,
            email: Some("ada@example.com".into()),
            email_verified: true,
            display_name: Some("Ada".into()),
            username: Some("ada".into()),
            raw_claims: Map::new(),
        };
        let unverified_id = VerifiedUpstreamIdentity {
            email_verified: false,
            ..verified_id.clone()
        };

        let all_on = AccountResolutionPolicy {
            jit_provisioning: true,
            link_by_verified_email: true,
            without_email: false,
        };
        let all_off = AccountResolutionPolicy {
            jit_provisioning: false,
            link_by_verified_email: false,
            without_email: false,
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
                    without_email: false,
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

        // 8. Unless the provider is known not to have one.
        let nameless = |username: Option<&str>| {
            let identity = VerifiedUpstreamIdentity {
                username: username.map(str::to_string),
                ..no_email.clone()
            };
            let policy = AccountResolutionPolicy {
                without_email: true,
                ..all_on
            };
            match resolve_broker_identity(None, None, &identity, policy) {
                Ok(AccountResolution::ProvisionNamedUser { username, .. }) => username,
                other => panic!("{other:?}"),
            }
        };
        assert_eq!(nameless(Some("ada")).as_deref(), Some("ada"));
        assert_eq!(nameless(Some("ada@example.com")), None);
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
            check(
                &bad_azp,
                &jwks,
                "https://appleid.apple.com",
                "client-a",
                "n1",
                now,
            ),
            Err(BrokerError::InvalidClaims(_))
        ));

        // So is one for this client alone, or that is no text.
        for azp in [json!("client-b"), json!(["client-a"])] {
            let claims = json!({
                "iss": "https://appleid.apple.com", "sub": "apple-sub-1", "aud": "client-a",
                "azp": azp, "exp": now.timestamp() + 300, "nonce": "n1",
            });
            let token = signing_key.sign(&json!({ "kid": "k1" }), &claims).unwrap();
            let issuer = "https://appleid.apple.com";
            let refused = check(&token, &jwks, issuer, "client-a", "n1", now);
            assert!(matches!(refused, Err(BrokerError::InvalidClaims(_))));
        }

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
        let verified = check(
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
