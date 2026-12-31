//! Access tokens, refresh tokens and signing keys over HTTP: the OAuth 2.0
//! token endpoint, introspection, revocation, the discovery document and the
//! JWKS — the token-minting layer on top of sessions and API keys, which it
//! sits alongside and does not replace.
//!
//! # Routes
//!
//! - `GET /.well-known/oauth-authorization-server` (and, for an issuer
//!   with a path, `/.well-known/oauth-authorization-server{path}`, RFC 8414
//!   §3) — authorization-server metadata, the same document as OpenID
//!   Connect discovery (see `crate::oauth::discovery`).
//! - `GET /.well-known/jwks.json` — the next, active and retiring public keys.
//! - `POST /auth/token` — a signed-in browser session obtains its first
//!   access + refresh pair (see below).
//! - `POST /oauth/token` (RFC 6749 §3.2, form-encoded) —
//!   `grant_type=authorization_code` (see `crate::oauth::code_grant`),
//!   `grant_type=refresh_token` (rotation + reuse detection, see
//!   `hekatekey_identity::refresh`) and `grant_type=client_credentials` (an
//!   API key's client, authenticated with its id and secret; access token
//!   only, no refresh token, per RFC 6749 §4.4.3). A request from an OAuth
//!   client (a `wsc_...` or `https://` client id, or a client assertion) or
//!   for the JWT-bearer grant is handed to `crate::clients::jwt_bearer`,
//!   which passes `authorization_code` and OAuth clients' `refresh_token`
//!   grants on to `crate::oauth::code_grant`. Rate-limited per client
//!   address (the `rateLimit.tokenMaxRequests` setting), failing closed.
//! - `POST /oauth/introspect` (RFC 7662) — client-authenticated; a token of
//!   another organization than the caller's is reported inactive, never
//!   described.
//! - `POST /oauth/revoke` (RFC 7009) — a client revokes only tokens issued
//!   to it (the first-party session client, a public client, needs no
//!   authentication); a refresh token revokes its whole family, an access
//!   token is denylisted by `jti` until its `exp`.
//! - `GET /auth/signing-keys`, `POST /auth/signing-keys/rotate` — the key
//!   set, and rotation (see "Who may rotate").
//!
//! # Why `POST /auth/token` takes the session cookie
//!
//! The first pair has to come from somewhere a user already authenticated.
//! The existing [`super::authenticate`] middleware already turns the
//! `hekatekey_session` cookie into a [`CurrentUser`] — including the
//! still-an-active-member check and the cross-site-write refusal — so a
//! same-origin `POST` with the cookie reuses all of that instead of inventing
//! a password grant (deprecated, RFC 9700 §2.4) or an authorization-code
//! flow this deployment has no consent screen for. The route additionally
//! insists the cookie itself is present, so an access token (which also
//! resolves to a user, see below) cannot mint itself a fresh refresh family.
//!
//! # This server accepts its own access tokens
//!
//! [`principal_from_presented_token`] is called from [`super::authenticate`]
//! for a `Bearer` credential that has the shape of a JWT. Beyond the offline
//! checks every verifier runs (`hekatekey_identity::token`), the issuer also
//! checks what only it can: the `jti` denylist, that a user token's refresh
//! family is still live (so reuse detection, revocation and ending the
//! session cut its access tokens off immediately, not at `exp`) and the user
//! is still an active member, and that a client token's client is not
//! revoked. A resource server elsewhere, verifying offline against the JWKS,
//! gets none of that and relies on the short access-token lifetime instead.
//!
//! # Who may rotate
//!
//! Signing keys belong to the whole deployment, not to an organization, so
//! "owner of some organization" cannot be enough on a deployment where
//! anyone may sign up and own one. Rotation is allowed to platform
//! operators, to a `SuperAdmin`, and to owners of the one organization
//! named by [`TokenSettings::key_admin_org`].
//!
//! A new key is published before it signs, and [`rotation`] makes the switch
//! once no cached key set can lack it. `?immediate=true` switches at once.
//!
//! # Configuration and the seal
//!
//! The issuer and every tunable come from the settings documents (see
//! [`crate::settings`]): tokens are off (404) while neither the `issuer` nor
//! the `publicUrl` setting is set. Minting also needs the key-encryption
//! key, which only exists once the process is unsealed (see
//! `hekatekey_identity::seal`): until then `POST /auth/token`,
//! `POST /oauth/token` and key rotation answer 503. Discovery, the JWKS,
//! introspection and revocation need no private key and keep working while
//! sealed, so resource servers are unaffected by a restart.

use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

use axum::extract::rejection::FormRejection;
use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::admin::AccessState;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::mtls::{thumbprints_match, ClientCertificate};
use hekatekey_identity::refresh::{
    family_absolute_expiry, generate_refresh_token, hash_refresh_token, is_family_live,
    is_refresh_token_active, looks_like_refresh_token, next_idle_expiry, FamilyRevocationReason,
    FamilyStatus, NewRefreshFamily, RefreshExchange, RefreshFamily, RefreshPolicy,
    RefreshRejection, RefreshRule, RefreshTokenRecord,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::SessionLife;
use hekatekey_identity::session_lifetimes::{ClientLifetimes, SessionLifetimes};
use hekatekey_identity::signing_key::{
    activation_delay, generate_signing_key_for, is_due, is_publishable, open_private_key,
    open_signer, publishable_jwks, retirement_delay, seal_private_key, Jwks, KeyEncryptionKeyRing,
    NewSigningKey, SealedPrivateKey, SigningAlgorithm, SigningKey, SigningKeyState,
    SigningKeyStore, TokenSigner,
};
use hekatekey_identity::storage::{InspectedRefreshToken, RefreshTokenStorage, Storage};
use hekatekey_identity::token::{
    is_subset, looks_like_jwt, mint_access_token, parse_scope_string, sign_jws,
    verify_access_token, AccessTokenClaims, AccessTokenGrant, ActorClaim, Audience, Confirmation,
    MayAct, TokenError, TokenSubjectKind, VerifyOptions, DEFAULT_LEEWAY_SECONDS,
    FIRST_PARTY_CLIENT_ID,
};
use hekatekey_resource::dpop::{VerifiedProof, DPOP_NONCE_HEADER};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::mtls::PresentedCertificate;

use super::dpop::{proof_error, ProofSite};
use super::login_hardening::{self, record_action, ClientContext};
use super::{
    cookie_session_id, parse_api_key, unauthorized, verify_api_key, CurrentUser, HekatekeyState,
    Principal, API_KEY_PREFIX,
};
use crate::{internal_error, ApiError, ErrorResponse};

/// How long an instance keeps using the signing key and JWKS it loaded
/// before re-reading them. Part of [`retirement_delay`]: another instance
/// may keep signing with a just-demoted key for up to this long.
const KEY_CACHE_SECONDS: i64 = 60;
/// A verifier that meets an unknown `kid` refetches the key set, but not
/// more often than this — a stream of tokens with made-up `kid`s must not
/// turn into a stream of database reads.
const FORCED_REFRESH_MIN_INTERVAL_SECONDS: u64 = 5;
/// `Cache-Control: max-age` on the JWKS.
const JWKS_MAX_AGE_SECONDS: u32 = 300;

/// Bounds a configured access-token lifetime is clamped to: under a minute
/// every client refreshes constantly; past an hour a "short-lived" token
/// stops being one, and every revocation guarantee a resource server gets
/// from a short lifetime erodes with it.
const MIN_ACCESS_TOKEN_TTL_SECONDS: i64 = 60;
const MAX_ACCESS_TOKEN_TTL_SECONDS: i64 = 3600;
/// Upper bound on the configured clock leeway.
const MAX_CLOCK_LEEWAY_SECONDS: i64 = 300;

// ── configuration ────────────────────────────────────────────────────────

/// Token tunables, with defaults. The running values come from the
/// `tokens` settings document (see [`crate::settings`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenSettings {
    /// `aud` of every token. Default `None`: the issuer.
    pub audience: Option<String>,
    /// Access-token lifetime. Default 10 minutes; clamped to 1 minute ..=
    /// 1 hour when used.
    pub access_token_ttl: Duration,
    /// The deployment's `access_token_ttl`: signing keys retire on its
    /// schedule, so no organization or client gets a longer token.
    pub longest_access_token_ttl: Duration,
    /// How long sessions, and the refresh tokens in them, last. By default
    /// a session lasts a week, and a refresh token 14 days without use and
    /// 30 in all, never past its session.
    pub sessions: SessionLifetimes,
    /// The JWS algorithm of access tokens. Default ML-DSA-65 (FIPS 204);
    /// ES256, RS256, PS256 and ML-DSA-87 also implemented.
    pub signing_algorithm: SigningAlgorithm,
    /// The JWS algorithm of ID tokens and of every other signed response
    /// (JARM, back-channel logout tokens, JWT introspection responses) for
    /// a client that registered none (`id_token_signed_response_alg`,
    /// `authorization_signed_response_alg`,
    /// `introspection_signed_response_alg`). Default ML-DSA-65. A client
    /// whose library cannot verify ML-DSA registers `ES256` (or `RS256`,
    /// `PS256`); FAPI 2.0 clients always get PS256 or ES256 (see
    /// `crate::fapi::fapi_signing_algorithm`).
    pub response_signing_algorithm: SigningAlgorithm,
    /// Post-quantum-only signature enforcement. Default `false`. When
    /// enabled, only post-quantum JWS algorithms (`ML-DSA-65`, `ML-DSA-87`)
    /// are permitted for server signing, client registration, inbound
    /// assertions/JAR/DPoP/token-exchange verification, and discovery
    /// metadata. Cannot be combined with a FAPI 2.0 profile.
    pub pqc_only: bool,
    /// The longest lifetime of any JWT other than an access token that the
    /// signing keys sign: ID tokens, JARM responses, logout tokens. Filled
    /// from the OAuth and logout settings; a demoted key stays published
    /// at least this long (see [`TokenConfig::retire_delay`]).
    pub max_response_jwt_ttl: Duration,
    /// How much longer than the access-token lifetime a demoted key stays
    /// published. Default 90 seconds; never less than the 60-second key
    /// cache plus the clock leeway, whatever is configured (below that a
    /// token minted by an instance that has not yet noticed the rotation
    /// could outlive its key's publication).
    pub key_retire_grace: Duration,
    /// Clock-skew tolerance on `exp`/`nbf`/`iat`. Default 30 seconds;
    /// clamped to 0 ..= 5 minutes when used.
    pub clock_leeway: Duration,
    /// Owners of this organization may rotate signing keys over HTTP (see
    /// "Who may rotate"). Default `None`: only platform operators.
    pub key_admin_org: Option<Uuid>,
    /// DPoP proofs at the token endpoint.
    pub dpop: DpopConfig,
    /// Token exchange (RFC 8693).
    pub exchange: ExchangePolicy,
    /// Mutual TLS (RFC 8705): client certificates, certificate-bound
    /// tokens, the mTLS endpoint aliases.
    pub mtls: crate::mtls::MtlsConfig,
}

/// How DPoP proofs are checked (RFC 9449).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpopConfig {
    /// Accepted proof algorithms. Default: all asymmetric ones hekatekey
    /// verifies.
    pub algorithms: Vec<hekatekey_resource::JwsAlgorithm>,
    /// Require server nonces at the token endpoint. Default off.
    pub require_nonce: bool,
    /// Nonce rotation period. Default 2 minutes.
    pub nonce_rotation: Duration,
    /// How old a proof may be. Default 60 seconds.
    pub proof_max_age: Duration,
}

impl Default for DpopConfig {
    fn default() -> Self {
        DpopConfig {
            algorithms: hekatekey_resource::JwsAlgorithm::ASYMMETRIC.to_vec(),
            require_nonce: false,
            nonce_rotation: Duration::minutes(2),
            proof_max_age: Duration::seconds(60),
        }
    }
}

/// Token-exchange policy (RFC 8693), global with per-organization
/// overrides of `enabled` and `allow_impersonation`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangePolicy {
    /// Default on.
    pub enabled: bool,
    /// Default off: an exchange that drops who is acting is refused.
    pub allow_impersonation: bool,
    /// Default 3: user → agent → sub-agent → sub-sub-agent.
    pub max_delegation_depth: u32,
    /// Default off: refresh tokens are not accepted as subject tokens.
    pub accept_refresh_tokens: bool,
}

impl Default for ExchangePolicy {
    fn default() -> Self {
        ExchangePolicy {
            enabled: true,
            allow_impersonation: false,
            max_delegation_depth: 3,
            accept_refresh_tokens: false,
        }
    }
}

impl Default for TokenSettings {
    fn default() -> Self {
        let refresh = RefreshPolicy::default();
        TokenSettings {
            audience: None,
            access_token_ttl: Duration::minutes(10),
            longest_access_token_ttl: Duration::minutes(10),
            sessions: SessionLifetimes::new(Duration::hours(168), None, refresh),
            signing_algorithm: SigningAlgorithm::MlDsa65,
            response_signing_algorithm: SigningAlgorithm::MlDsa65,
            pqc_only: false,
            max_response_jwt_ttl: Duration::hours(1),
            key_retire_grace: Duration::seconds(90),
            clock_leeway: Duration::seconds(DEFAULT_LEEWAY_SECONDS),
            key_admin_org: None,
            dpop: DpopConfig::default(),
            exchange: ExchangePolicy::default(),
            mtls: crate::mtls::MtlsConfig::default(),
        }
    }
}

/// The issuer and [`TokenSettings`] one request works with — read from the
/// settings, so it is built per request (see [`token_config`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokenConfig {
    /// `iss` of every token and the base of every endpoint URL in the
    /// discovery document, without a trailing slash: the absolute URL this
    /// server is reached at, including any path prefix.
    pub issuer: String,
    pub settings: TokenSettings,
}

impl TokenConfig {
    /// `issuer` with default [`TokenSettings`].
    pub fn new(issuer: &str) -> Self {
        TokenConfig {
            issuer: issuer.trim().trim_end_matches('/').to_string(),
            settings: TokenSettings::default(),
        }
    }

    pub fn with_settings(mut self, settings: TokenSettings) -> Self {
        self.settings = settings;
        self
    }

    pub fn audience(&self) -> String {
        self.settings
            .audience
            .clone()
            .filter(|aud| !aud.trim().is_empty())
            .unwrap_or_else(|| self.issuer.clone())
    }

    pub fn access_token_ttl(&self) -> Duration {
        Duration::seconds(
            self.settings
                .access_token_ttl
                .num_seconds()
                .clamp(MIN_ACCESS_TOKEN_TTL_SECONDS, MAX_ACCESS_TOKEN_TTL_SECONDS),
        )
    }

    pub fn clock_leeway(&self) -> Duration {
        Duration::seconds(
            self.settings
                .clock_leeway
                .num_seconds()
                .clamp(0, MAX_CLOCK_LEEWAY_SECONDS),
        )
    }

    /// The access-token lifetime of a client with `own` lifetimes.
    pub fn access_token_ttl_for(&self, own: &ClientLifetimes) -> Duration {
        own.access_token(
            self.access_token_ttl(),
            self.settings.longest_access_token_ttl,
        )
    }

    /// `ttl`, or until `ends_at` when that is sooner: the tokens of a grant
    /// do not outlive it.
    pub(crate) fn within(ttl: Duration, ends_at: DateTime<Utc>) -> Duration {
        ttl.min(ends_at - Utc::now()).max(Duration::seconds(1))
    }

    /// How long a new key is published before it signs: every key set an
    /// instance or a client cached without it has expired by then.
    pub fn activation_delay(&self) -> Duration {
        activation_delay(
            Duration::seconds(KEY_CACHE_SECONDS),
            Duration::seconds(i64::from(JWKS_MAX_AGE_SECONDS)),
            self.clock_leeway(),
        )
    }

    /// How long a demoted key stays published: the longest lifetime of any
    /// JWT the key can have signed (access token, ID token, JARM response,
    /// logout token) plus the configured grace, but never less than
    /// [`retirement_delay`] over that lifetime with this module's key cache
    /// and the clock leeway. One key per algorithm signs every kind of
    /// token, so a relying party must be able to verify an ID token for its
    /// whole `exp` even after the key that signed it was rotated out.
    pub fn retire_delay(&self) -> Duration {
        let longest = self
            .access_token_ttl()
            .max(self.settings.max_response_jwt_ttl);
        let floor = retirement_delay(
            longest,
            Duration::seconds(KEY_CACHE_SECONDS),
            self.clock_leeway(),
        );
        floor.max(longest + self.settings.key_retire_grace)
    }

    /// `{issuer}{path}`: the absolute URL of one of this server's routes.
    pub(crate) fn endpoint(&self, path: &str) -> String {
        // Under a Keycloak-compatible realm route the standard endpoints
        // have Keycloak's paths.
        let path = crate::keycloak::public_path(path);
        format!("{}{path}", self.issuer)
    }

    /// The token endpoint's URL — `htu` of a token-endpoint DPoP proof,
    /// and the audience of a token only good for token exchange.
    pub(crate) fn token_endpoint(&self) -> String {
        self.endpoint("/oauth/token")
    }
}

/// The audience for a token of `org_id` requested with `resources` (RFC
/// 8707 `resource`, or RFC 8693 `audience`): the default audience when
/// none, else each must be the default audience or a resource of the
/// registry available to `org_id` (a global registration or the
/// organization's own) — `invalid_target` otherwise.
pub(crate) async fn requested_audience(
    state: &HekatekeyState,
    config: &TokenConfig,
    org_id: Option<Uuid>,
    resources: &[String],
) -> Result<Audience, OAuthError> {
    if resources.is_empty() {
        return Ok(Audience::One(config.audience()));
    }
    let mut out: Vec<String> = Vec::new();
    for resource in resources {
        if !hekatekey_identity::delegation::is_absolute_uri_without_fragment(resource) {
            return Err(OAuthError::invalid_target(
                "resource must be an absolute URI without a fragment",
            ));
        }
        let available =
            crate::oauth::authorize::resource_available(state, config, resource, org_id)
                .await
                .map_err(|e| OAuthError::server("resource lookup", e.message()))?;
        if !available {
            return Err(OAuthError::invalid_target(format!(
                "`{resource}` is not a resource this server issues tokens for"
            )));
        }
        if !out.contains(resource) {
            out.push(resource.clone());
        }
    }
    Ok(audience_of(out))
}

/// One audience as a string, several as an array (RFC 7519 §4.1.3).
pub(crate) fn audience_of(mut audiences: Vec<String>) -> Audience {
    if audiences.len() == 1 {
        Audience::One(audiences.remove(0))
    } else {
        Audience::Many(audiences)
    }
}

/// Claims beyond an [`AccessTokenGrant`]: binding, delegation, the agent,
/// and a non-default audience.
#[derive(Clone, Debug, Default)]
pub(crate) struct ClaimExtras {
    pub cnf_jkt: Option<String>,
    /// `cnf.x5t#S256`: the TLS client certificate the token is bound to
    /// (RFC 8705 §3.1).
    pub cnf_x5t: Option<String>,
    pub act: Option<ActorClaim>,
    pub may_act: Option<MayAct>,
    pub agent_id: Option<Uuid>,
    pub audience: Option<Audience>,
    /// RFC 9396 §9.1: the authorization details the token carries.
    pub authorization_details: Option<serde_json::Value>,
    /// UMA requesting party token: `{ "permissions": [...] }`.
    pub authorization: Option<serde_json::Value>,
    /// What the token of a Keycloak-compatible realm is made from.
    pub realm: crate::keycloak::claims::RealmContext,
}

mod service;
#[allow(unused_imports)]
pub use service::*;
pub mod rotation;
mod wire;
#[allow(unused_imports)]
pub use wire::*;
mod discovery;
#[allow(unused_imports)]
pub use discovery::*;
mod grants;
#[allow(unused_imports)]
pub use grants::*;
mod introspect;
#[allow(unused_imports)]
pub use introspect::*;
mod keys;
#[allow(unused_imports)]
pub use keys::*;
#[cfg(test)]
mod tests;
