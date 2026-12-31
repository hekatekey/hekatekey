//! Client authentication for OAuth clients (RFC 6749 §2.3, OpenID Connect
//! Core §9, RFC 7523 §2.2) at the token, introspection, revocation and
//! pushed authorization request endpoints.
//!
//! [`PresentedCredentials`] is what a request carries; [`authenticate`]
//! turns it into an [`AuthenticatedClient`] or an error:
//!
//! - **Exactly one method** per request (RFC 6749 §2.3): HTTP Basic, a
//!   `client_secret` form parameter, or a `client_assertion` — two at once
//!   is `invalid_request`. A `client_id` alone is the `none` method of a
//!   public client.
//! - **The registered method only**: a client registered for
//!   `private_key_jwt` cannot fall back to a secret, a public client
//!   cannot present one (OpenID Connect Registration §2
//!   `token_endpoint_auth_method`; a metadata document client can only be
//!   `none` or `private_key_jwt`).
//! - `client_secret_basic` / `client_secret_post`: Argon2id verification
//!   on the blocking pool, the same cost for an unknown client; an expired
//!   secret no longer verifies. A secret that verified recently against
//!   the same stored hash is accepted from a keyed in-memory MAC instead
//!   (`super::secret_cache`); a wrong secret always pays Argon2id.
//! - `client_secret_jwt`: HMAC with the secret itself, which is sealed at
//!   rest — only possible while the server is unsealed.
//! - `private_key_jwt`: the client's `jwks` or `jwks_uri` keys, refetched
//!   (throttled) once when the `kid` is unknown or the signature fails, so
//!   a client can rotate keys.
//! - For both JWT methods, RFC 7523 §3 (see
//!   `hekatekey_identity::client_assertion`): `iss` = `sub` = client id
//!   (under a Keycloak realm, or the client's `clientId`), an
//!   audience of this server's issuer identifier, token endpoint URL or
//!   pushed authorization request endpoint URL (RFC 9126 §2; or their mTLS
//!   aliases, RFC 8705 §5), `exp` within
//!   `clients.assertions.maxLifetimeSeconds`, a `jti` never seen before
//!   (recorded until `exp`), and the registered
//!   `token_endpoint_auth_signing_alg` when there is one.
//! - `tls_client_auth` (RFC 8705 §2.1): the request's TLS client
//!   certificate ([`crate::mtls`]) chains to a trusted CA (the
//!   `mtls.trustedCaCertificates` setting and `--tls-client-ca`) and has
//!   the subject the client registered — its RFC 4514 subject DN or one of
//!   its subjectAltName entries (see `hekatekey_identity::mtls`).
//! - `self_signed_tls_client_auth` (RFC 8705 §2.2): the certificate is one
//!   the client registered in the `x5c` of a key of its `jwks` or
//!   `jwks_uri` (refetched once, throttled, for rotation).
//! - Both mTLS methods need the `client_id` parameter (RFC 8705 §2) — the
//!   certificate alone never selects a client — and `mtls.enabled`.
//!
//! Every failure is `invalid_client` (401) with a description; the
//! description never says whether the client exists.

use std::sync::{Arc, LazyLock};

use axum::http::{header, HeaderMap, StatusCode};
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_identity::cimd::is_metadata_document_client_id;
use hekatekey_identity::client::hash_client_secret;
use hekatekey_identity::client_assertion::{
    claimed_client_id, single_jwt, verify_client_assertion, AssertionError, AssertionRules,
    CLIENT_ASSERTION_TYPE_JWT,
};
use hekatekey_identity::jose::{JwsAlgorithm, JwsError, TimeRules, VerificationKeys};
use hekatekey_identity::mtls::{
    registered_certificate_matches, verify_client_chain, ClientCertificate,
};
use hekatekey_identity::oauth_client::{
    looks_like_client_id, ClientSource, OAuthClient, TokenEndpointAuthMethod,
};
use hekatekey_identity::rate_limit::RateLimitPolicy;
use hekatekey_identity::session_lifetimes::ClientLifetimes;

use super::{lookup_client_with_secret_hash, ClientLookupError};
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::token_routes::{form_decode, token_config};
use crate::state::HekatekeyState;

/// Where the client is authenticating (all accept the same methods; kept
/// for audit and for endpoint-specific rules a profile may add).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthEndpoint {
    Token,
    Introspection,
    Revocation,
    PushedAuthorization,
    /// RFC 8628 §3.1.
    DeviceAuthorization,
    /// CIBA Core §7.1: a client assertion may also name this endpoint as
    /// its audience (§7.1).
    BackchannelAuthentication,
}

/// The client credentials a request presented, before verification.
#[derive(Clone, Default)]
pub struct PresentedCredentials {
    /// HTTP Basic `client_id:client_secret`, form-decoded (RFC 6749 §2.3.1).
    pub basic: Option<(String, String)>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub client_assertion_type: Option<String>,
    pub client_assertion: Option<String>,
    /// The request's TLS client certificate (see [`crate::mtls`]): the
    /// credential of the mTLS methods, and what certificate-bound tokens
    /// are bound to.
    pub certificate: Option<Arc<ClientCertificate>>,
    /// The caller's network context (resolved client IP and User-Agent) for
    /// per-IP / per-client Argon2id rate limiting on uncached secret checks.
    pub client_context: Option<ClientContext>,
}

impl std::fmt::Debug for PresentedCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PresentedCredentials")
            .field("client_id", &self.named_client_id())
            .finish_non_exhaustive()
    }
}

/// Why client authentication failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientAuthError {
    /// `invalid_request` (400): the request itself is malformed.
    InvalidRequest(String),
    /// `invalid_client` (401). `basic`: the client tried HTTP Basic, so the
    /// response carries a `Basic` challenge (RFC 6749 §5.2).
    InvalidClient { description: String, basic: bool },
    /// `too_many_requests` (429) or `temporarily_unavailable` (503) when
    /// uncached client-secret verification exceeds the rate limit.
    RateLimited {
        status: StatusCode,
        description: String,
        headers: HeaderMap,
    },
    /// The server could not decide (500, or 503 while sealed).
    Server { description: String, sealed: bool },
}

impl ClientAuthError {
    fn client(description: impl Into<String>, basic: bool) -> Self {
        ClientAuthError::InvalidClient {
            description: description.into(),
            basic,
        }
    }

    fn server(context: &str, e: impl std::fmt::Display) -> Self {
        tracing::error!(error = %e, "{context}");
        ClientAuthError::Server {
            description: format!("internal error: {context}"),
            sealed: false,
        }
    }
}

/// A client that proved who it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedClient {
    pub client: OAuthClient,
    pub method: TokenEndpointAuthMethod,
    /// The TLS client certificate the request presented, whatever the
    /// method (tokens of a client registered for
    /// `tls_client_certificate_bound_access_tokens` are bound to it).
    pub certificate: Option<Arc<ClientCertificate>>,
    /// The FAPI 2.0 profile the client is held to (`crate::fapi`).
    pub profile: crate::fapi::FapiProfile,
    /// The token and session lifetimes the client has of its own.
    pub lifetimes: ClientLifetimes,
}

impl AuthenticatedClient {
    /// The `x5t#S256` the client's tokens must be bound to: the presented
    /// certificate's, when the client registered
    /// `tls_client_certificate_bound_access_tokens` (RFC 8705 §3.4).
    /// `None` when it did not, or presented no certificate (see
    /// [`Self::missing_bound_certificate`]).
    pub fn certificate_binding(&self) -> Option<String> {
        if !self.client.metadata.requires_certificate_bound_tokens() {
            return None;
        }
        self.certificate
            .as_deref()
            .map(|certificate| certificate.thumbprint().to_string())
    }

    /// Whether the client must have its tokens bound to a certificate but
    /// presented none.
    pub fn missing_bound_certificate(&self) -> bool {
        self.client.metadata.requires_certificate_bound_tokens() && self.certificate.is_none()
    }

    /// The `x5t#S256` the tokens of this request are bound to: the
    /// registered binding ([`Self::certificate_binding`]), or — under a
    /// FAPI profile, which sender-constrains every token — the presented
    /// certificate when no DPoP proof binds them (FAPI 2.0 §5.3.2.1-4).
    pub fn certificate_binding_with(&self, dpop: bool) -> Option<String> {
        self.certificate_binding().or_else(|| {
            (self.profile.is_fapi() && !dpop)
                .then(|| {
                    self.certificate
                        .as_deref()
                        .map(|certificate| certificate.thumbprint().to_string())
                })
                .flatten()
        })
    }

    /// Return a copy of this authenticated client escalated to at least the
    /// FAPI 2.0 profile (and lifetimes when the client has no fixed org) of
    /// `org_id`.
    pub async fn for_org(
        &self,
        state: &HekatekeyState,
        org_id: uuid::Uuid,
    ) -> Result<AuthenticatedClient, crate::ApiError> {
        let (org_profile, org_lifetimes) =
            crate::fapi::profile_and_lifetimes_for_org(state, &self.client, Some(org_id)).await?;
        let mut effective = self.clone();
        if org_profile > effective.profile {
            effective.profile = org_profile;
        }
        if effective.client.org_id.is_none() && crate::keycloak::current().is_none() {
            effective.lifetimes = org_lifetimes;
        }
        Ok(effective)
    }
}

/// Whether `client_id` belongs to this module (a registered OAuth client
/// or a metadata document URL) rather than to an API key.
pub fn is_oauth_client_id(client_id: &str) -> bool {
    looks_like_client_id(client_id) || is_metadata_document_client_id(client_id)
}

impl PresentedCredentials {
    /// From a request's `Authorization` header and form parameters.
    pub fn from_request(
        headers: &HeaderMap,
        client_id: Option<&str>,
        client_secret: Option<&str>,
        client_assertion_type: Option<&str>,
        client_assertion: Option<&str>,
    ) -> Result<Self, ClientAuthError> {
        Ok(PresentedCredentials {
            basic: basic(headers)?,
            client_id: client_id.map(str::to_string),
            client_secret: client_secret.map(str::to_string),
            client_assertion_type: client_assertion_type.map(str::to_string),
            client_assertion: client_assertion.map(str::to_string),
            certificate: None,
            client_context: None,
        })
    }

    /// These credentials with the request's TLS client certificate.
    pub fn with_certificate(mut self, certificate: Option<Arc<ClientCertificate>>) -> Self {
        self.certificate = certificate;
        self
    }

    /// These credentials with the caller's resolved [`ClientContext`].
    pub fn with_client_context(mut self, context: ClientContext) -> Self {
        self.client_context = Some(context);
        self
    }

    /// The client these credentials name, if any: the Basic user, the
    /// `client_id` parameter, or a client assertion's `sub`.
    pub fn named_client_id(&self) -> Option<String> {
        if let Some((id, _)) = &self.basic {
            return Some(id.clone());
        }
        if let Some(id) = &self.client_id {
            return Some(id.clone());
        }
        let assertion = self.client_assertion.as_deref()?;
        claimed_client_id(&single_jwt(assertion).ok()?)
    }

    /// Whether these credentials are for an OAuth client (so
    /// [`authenticate`] handles them) — or carry a client assertion, which
    /// only OAuth clients can use.
    pub fn is_for_oauth_client(&self) -> bool {
        self.client_assertion.is_some()
            || self.client_assertion_type.is_some()
            || self
                .named_client_id()
                .is_some_and(|id| is_oauth_client_id(&id))
    }

    /// Whether anything at all was presented.
    pub fn is_empty(&self) -> bool {
        self.basic.is_none()
            && self.client_id.is_none()
            && self.client_secret.is_none()
            && self.client_assertion.is_none()
            && self.client_assertion_type.is_none()
    }
}

/// HTTP Basic client credentials, form-decoded. `None` without a Basic
/// `Authorization` header. Multiple `Authorization` headers are refused
/// (`invalid_request`) to prevent header smuggling / parser disagreement.
fn basic(headers: &HeaderMap) -> Result<Option<(String, String)>, ClientAuthError> {
    if headers.get_all(header::AUTHORIZATION).iter().count() > 1 {
        return Err(ClientAuthError::InvalidRequest(
            "multiple Authorization headers are not allowed".into(),
        ));
    }
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let Some((scheme, encoded)) = value.to_str().ok().and_then(|v| v.split_once(' ')) else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return Ok(None);
    }
    let bad = || ClientAuthError::client("malformed HTTP Basic credentials", true);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(bad)?;
    let (id, secret) = decoded.split_once(':').ok_or_else(bad)?;
    Ok(Some((
        form_decode(id).ok_or_else(bad)?,
        form_decode(secret).ok_or_else(bad)?,
    )))
}

/// Burns the same Argon2 cost as a real check when there is nothing to
/// check against.
static UNKNOWN_CLIENT_HASH: LazyLock<String> =
    LazyLock::new(|| hash_client_secret("hekatekey unknown oauth client").unwrap_or_default());

async fn verify_secret(stored: Option<String>, presented: &str) -> Result<bool, ClientAuthError> {
    crate::auth::argon2_pool::verify_client_secret_or_dummy(
        stored,
        presented.to_string(),
        &UNKNOWN_CLIENT_HASH,
    )
    .await
    .map_err(|e| {
        if crate::auth::argon2_pool::is_overloaded(&e) {
            ClientAuthError::Server {
                description: "temporarily unavailable; try again".into(),
                sealed: true,
            }
        } else {
            ClientAuthError::server("client secret verification", e)
        }
    })
}

/// Enforce per-IP and per-client rate limits BEFORE invoking Argon2id on an
/// uncached client-secret verification (cached valid secrets bypass Argon2id
/// and are never throttled here). Uses the deployment's credential-guessing
/// `rateLimit` policy (default 30/300s) per source IP and `2x` per `client_id`.
async fn enforce_secret_rate_limit(
    state: &HekatekeyState,
    client_id: &str,
    client_ctx: Option<&ClientContext>,
) -> Result<(), ClientAuthError> {
    let settings = state
        .global_settings()
        .await
        .map_err(|e| ClientAuthError::server("loading settings", e.message().to_string()))?;
    let ip_policy = settings.hardening.rate_limit;
    let fallback = ClientContext::default();
    let ctx = client_ctx.unwrap_or(&fallback);
    let ip_bucket = login_hardening::rate_limit_bucket(ctx.ip);
    let to_err = |over: login_hardening::OverLimit| ClientAuthError::RateLimited {
        status: over.status,
        description: match over.status {
            StatusCode::SERVICE_UNAVAILABLE => "temporarily unavailable; try again".into(),
            _ => over.message.into(),
        },
        headers: over.headers,
    };
    login_hardening::count_request(state, "client-secret", &ip_bucket, ctx, ip_policy)
        .await
        .map_err(to_err)?;
    let client_policy = RateLimitPolicy {
        max_requests: ip_policy.max_requests.saturating_mul(2),
        window: ip_policy.window,
    };
    login_hardening::count_request(state, "client-secret-id", client_id, ctx, client_policy)
        .await
        .map_err(to_err)?;
    Ok(())
}

/// [`verify_secret`] for a known client, skipping Argon2id when this exact
/// secret recently verified against this exact stored hash (see
/// `super::secret_cache`). Never evicts a valid entry on a wrong secret;
/// only evicts when `stored` is `None` or has changed. Rate-limits uncached
/// Argon2id checks before touching the blocking pool.
async fn verify_client_secret(
    state: &HekatekeyState,
    client_id: &str,
    stored: Option<String>,
    presented: &str,
    client_ctx: Option<&ClientContext>,
) -> Result<bool, ClientAuthError> {
    let cache = &state.oauth.verified_secrets;
    cache.remove_if_hash_changed(client_id, stored.as_deref());
    if let Some(hash) = stored.as_deref() {
        if !presented.is_empty() && cache.contains(client_id, hash, presented) {
            return Ok(true);
        }
    }
    enforce_secret_rate_limit(state, client_id, client_ctx).await?;
    let hash = stored.clone();
    let verified = verify_secret(stored, presented).await?;
    if let Some(hash) = hash.filter(|_| verified && !presented.is_empty()) {
        cache.insert(client_id, &hash, presented);
    }
    Ok(verified)
}

/// The label a client's secret is sealed under.
pub(crate) fn secret_label(client_id: &str) -> String {
    hekatekey_identity::oauth_client::client_secret_seal_label(client_id)
}

/// Whether `client` is one of the realm the request came in under: its own, or
/// one every organization shares. Any other is as unknown there as one that
/// does not exist.
async fn serves_this_realm(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<bool, ClientAuthError> {
    let Some(realm) = crate::keycloak::current() else {
        return Ok(true);
    };
    if client.source == ClientSource::MetadataDocument {
        return super::metadata_document_permitted_for_org(state, client, realm.org_id)
            .await
            .map_err(|e| {
                ClientAuthError::server("loading the realm's settings", e.message().to_string())
            });
    }
    if client.org_id.is_none_or(|org_id| org_id == realm.org_id) {
        return Ok(true);
    }
    let policy = crate::oauth::resources::client_policy(state, client)
        .await
        .map_err(|e| {
            ClientAuthError::server("loading the client's policy", e.message().to_string())
        })?;
    Ok(policy.all_organizations)
}

/// Authenticate the client `credentials` present. See the module doc
/// comment.
pub async fn authenticate(
    state: &HekatekeyState,
    credentials: &PresentedCredentials,
    endpoint: AuthEndpoint,
) -> Result<AuthenticatedClient, ClientAuthError> {
    let via_basic = credentials.basic.is_some();
    let methods = [
        credentials.basic.is_some(),
        credentials.client_secret.is_some(),
        credentials.client_assertion.is_some() || credentials.client_assertion_type.is_some(),
    ]
    .iter()
    .filter(|present| **present)
    .count();
    if methods > 1 {
        return Err(ClientAuthError::InvalidRequest(
            "use exactly one client authentication method".into(),
        ));
    }
    if let (Some((basic_id, _)), Some(param)) = (&credentials.basic, &credentials.client_id) {
        if basic_id != param {
            return Err(ClientAuthError::InvalidRequest(
                "client_id differs from the HTTP Basic client".into(),
            ));
        }
    }
    let presented_method = if credentials.basic.is_some() {
        TokenEndpointAuthMethod::ClientSecretBasic
    } else if credentials.client_secret.is_some() {
        TokenEndpointAuthMethod::ClientSecretPost
    } else if credentials.client_assertion.is_some() || credentials.client_assertion_type.is_some()
    {
        // Which JWT method is decided by the client's registration.
        TokenEndpointAuthMethod::PrivateKeyJwt
    } else {
        TokenEndpointAuthMethod::None
    };
    let client_id = credentials
        .named_client_id()
        .ok_or_else(|| ClientAuthError::client("client authentication is required", via_basic))?;
    let found = match lookup_client_with_secret_hash(state, &client_id).await {
        Ok((client, _)) if !serves_this_realm(state, &client).await? => {
            Err(ClientLookupError::Unknown)
        }
        found => found,
    };
    let (client, stored_secret_hash) = match found {
        Ok(found) => found,
        Err(ClientLookupError::Server(e)) => {
            return Err(ClientAuthError::server("client lookup", e))
        }
        Err(ClientLookupError::MetadataDocument(e)) => {
            return Err(ClientAuthError::client(e.to_string(), via_basic))
        }
        Err(ClientLookupError::Unknown | ClientLookupError::Disabled) => {
            if let Some(secret) = credentials
                .client_secret
                .as_deref()
                .or(credentials.basic.as_ref().map(|(_, s)| s.as_str()))
            {
                enforce_secret_rate_limit(state, &client_id, credentials.client_context.as_ref())
                    .await?;
                let _ = verify_secret(None, secret).await?;
            }
            return Err(ClientAuthError::client(
                "client authentication failed",
                via_basic,
            ));
        }
    };
    let presented_secret = credentials
        .client_secret
        .as_deref()
        .or(credentials.basic.as_ref().map(|(_, s)| s.as_str()));
    if let Some(org_id) = client.org_id {
        let blocked = crate::auth::admin_routes::access_blocked(state, None, org_id)
            .await
            .map_err(|e| ClientAuthError::server("checking access", e.message().to_string()))?;
        if blocked {
            if let Some(secret) = presented_secret {
                enforce_secret_rate_limit(
                    state,
                    &client.client_id,
                    credentials.client_context.as_ref(),
                )
                .await?;
                let _ = verify_secret(None, secret).await?;
            }
            return Err(ClientAuthError::client(
                "client authentication failed",
                via_basic,
            ));
        }
    }
    let registered = client.auth_method();
    let method_matches = match presented_method {
        TokenEndpointAuthMethod::PrivateKeyJwt => registered.uses_jwt(),
        // A `client_id` alone: a public client, or one authenticating with
        // its TLS certificate (RFC 8705 §2).
        TokenEndpointAuthMethod::None => {
            registered == TokenEndpointAuthMethod::None || registered.uses_mtls()
        }
        // Keycloak's client-secret authenticator takes the secret in the
        // `Authorization` header or in the body alike, and its clients
        // send either: under a Keycloak-compatible realm route, so does
        // this server.
        TokenEndpointAuthMethod::ClientSecretBasic | TokenEndpointAuthMethod::ClientSecretPost
            if crate::keycloak::current().is_some() =>
        {
            matches!(
                registered,
                TokenEndpointAuthMethod::ClientSecretBasic
                    | TokenEndpointAuthMethod::ClientSecretPost
            )
        }
        other => other == registered,
    };
    if !method_matches {
        // Burn dummy Argon2id work when a secret was presented and return a
        // uniform failure message so callers cannot distinguish unknown
        // clients from clients registered with a different auth method.
        if let Some(secret) = presented_secret {
            enforce_secret_rate_limit(
                state,
                &client.client_id,
                credentials.client_context.as_ref(),
            )
            .await?;
            let _ = verify_secret(None, secret).await?;
        }
        return Err(ClientAuthError::client(
            "client authentication failed",
            via_basic,
        ));
    }
    let now = Utc::now();
    // FAPI 2.0 §5.3.2.1-3, -6: confidential clients authenticating with
    // private_key_jwt or mutual TLS only.
    let (profile, lifetimes) = crate::fapi::profile_and_lifetimes(state, &client)
        .await
        .map_err(|e| {
            ClientAuthError::server("loading the client's profile", e.message().to_string())
        })?;
    if profile.is_fapi() && !crate::fapi::is_fapi_auth_method(registered) {
        return Err(ClientAuthError::client(
            "under the FAPI 2.0 profile clients authenticate with private_key_jwt or mutual TLS",
            via_basic,
        ));
    }
    match registered {
        TokenEndpointAuthMethod::None => {}
        TokenEndpointAuthMethod::ClientSecretBasic | TokenEndpointAuthMethod::ClientSecretPost => {
            let secret = credentials
                .client_secret
                .as_deref()
                .or(credentials.basic.as_ref().map(|(_, s)| s.as_str()))
                .unwrap_or_default();
            if secret.is_empty() {
                return Err(ClientAuthError::client(
                    "client authentication failed",
                    via_basic,
                ));
            }
            // Keycloak returns before trying the rotated secret when the
            // current one is expired.
            if client.secret_expired(now) {
                return Err(ClientAuthError::client(
                    "the client secret has expired",
                    via_basic,
                ));
            }
            let verified = verify_client_secret(
                state,
                &client.client_id,
                stored_secret_hash,
                secret,
                credentials.client_context.as_ref(),
            )
            .await?;
            if !verified {
                let rotated = client.rotated_secret_hash(now).map(str::to_string);
                let rotated_ok = match rotated {
                    Some(hash) => {
                        verify_client_secret(
                            state,
                            &client.client_id,
                            Some(hash),
                            secret,
                            credentials.client_context.as_ref(),
                        )
                        .await?
                    }
                    None => false,
                };
                if !rotated_ok {
                    return Err(ClientAuthError::client(
                        "client authentication failed",
                        via_basic,
                    ));
                }
            }
        }
        TokenEndpointAuthMethod::ClientSecretJwt | TokenEndpointAuthMethod::PrivateKeyJwt => {
            verify_assertion(state, &client, credentials, now, profile, endpoint).await?;
        }
        TokenEndpointAuthMethod::TlsClientAuth
        | TokenEndpointAuthMethod::SelfSignedTlsClientAuth => {
            verify_certificate(state, &client, credentials.certificate.as_deref(), now).await?;
        }
    }
    // The store records a use at most once a minute; the row just read
    // says whether this one would be recorded, so a recent use costs no
    // write.
    if client
        .last_used_at
        .is_none_or(|at| now - at >= chrono::Duration::minutes(1))
    {
        let _ = state.oauth.store.touch(&client.client_id).await;
    }
    crate::cors::record_authenticated_client(&client);
    Ok(AuthenticatedClient {
        method: registered,
        client,
        certificate: credentials.certificate.clone(),
        profile,
        lifetimes,
    })
}

/// RFC 8705 §2: the client's certificate binding. Every failure is
/// `invalid_client` (§2: "If no certificate is presented, or that which is
/// presented doesn't match ...").
async fn verify_certificate(
    state: &HekatekeyState,
    client: &OAuthClient,
    certificate: Option<&ClientCertificate>,
    now: DateTime<Utc>,
) -> Result<(), ClientAuthError> {
    let invalid = |description: &str| ClientAuthError::client(description, false);
    let settings = state
        .global_settings()
        .await
        .map_err(|e| ClientAuthError::server("loading settings", e.message().to_string()))?;
    if !settings.tokens.mtls.enabled {
        return Err(invalid(
            "mutual-TLS client authentication is not enabled on this server",
        ));
    }
    let certificate = certificate.ok_or_else(|| {
        invalid("this client authenticates with a TLS client certificate, and none was presented")
    })?;
    match client.auth_method() {
        TokenEndpointAuthMethod::TlsClientAuth => {
            let anchors = settings
                .tokens
                .mtls
                .trust_anchors
                .union(state.client_cas.as_ref());
            let now = u64::try_from(now.timestamp()).unwrap_or_default();
            if let Err(e) = verify_client_chain(certificate, &anchors, now) {
                tracing::debug!(error = %e, client_id = %client.client_id, "tls_client_auth chain refused");
                return Err(invalid(
                    "the TLS client certificate is not issued by a trusted certificate authority",
                ));
            }
            if let Some(policy) = client.metadata.client_x509_policy() {
                if !policy.matches(certificate) {
                    return Err(invalid(
                        "the TLS client certificate does not match the registered client-x509 subject/issuer policy",
                    ));
                }
            } else {
                if let Some(issuer_raw) = client.metadata.tls_client_auth_issuer_dn.as_deref() {
                    let expected_issuer =
                        hekatekey_identity::mtls::DistinguishedName::parse(issuer_raw.trim())
                            .map_err(|_| {
                                invalid("the client has an invalid tls_client_auth_issuer_dn")
                            })?;
                    if !expected_issuer.matches(certificate.issuer()) {
                        return Err(invalid(
                            "the TLS client certificate issuer does not match the registered tls_client_auth_issuer_dn",
                        ));
                    }
                }
                let expected = client.metadata.tls_client_auth_subject().ok_or_else(|| {
                    invalid("the client has no valid tls_client_auth subject registered")
                })?;
                if !expected.matches(certificate) {
                    return Err(invalid(&format!(
                        "the TLS client certificate does not match the registered {}",
                        expected.metadata_name()
                    )));
                }
            }
            Ok(())
        }
        _ => {
            if !certificate.is_valid_at(now.timestamp()) {
                return Err(invalid(
                    "the TLS client certificate is outside its validity period",
                ));
            }
            for force in [false, true] {
                let keys = state
                    .oauth
                    .client_keys(client, force, &settings)
                    .await
                    .map_err(|e| invalid(&format!("the client's keys: {e}")))?
                    .ok_or_else(|| invalid("the client has no registered certificates"))?;
                if registered_certificate_matches(&keys, certificate.der()) {
                    return Ok(());
                }
                if client.inline_jwks().is_some() {
                    break;
                }
            }
            Err(invalid(
                "the TLS client certificate is not one this client registered",
            ))
        }
    }
}

async fn verify_assertion(
    state: &HekatekeyState,
    client: &OAuthClient,
    credentials: &PresentedCredentials,
    now: DateTime<Utc>,
    profile: crate::fapi::FapiProfile,
    endpoint: AuthEndpoint,
) -> Result<(), ClientAuthError> {
    let invalid = |description: String| ClientAuthError::client(description, false);
    if credentials.client_assertion_type.as_deref() != Some(CLIENT_ASSERTION_TYPE_JWT) {
        return Err(ClientAuthError::InvalidRequest(format!(
            "client_assertion_type must be {CLIENT_ASSERTION_TYPE_JWT}"
        )));
    }
    let raw = credentials
        .client_assertion
        .as_deref()
        .ok_or_else(|| ClientAuthError::InvalidRequest("client_assertion is missing".into()))?;
    let jws = single_jwt(raw).map_err(|e| invalid(e.to_string()))?;
    let foreign = crate::keycloak::current()
        .is_some_and(|realm| client.org_id.is_some_and(|org_id| org_id != realm.org_id));
    if foreign {
        return Err(invalid("this client belongs to another realm".into()));
    }
    let name = crate::keycloak::client_ids::named_in(
        &client.client_id,
        claimed_client_id(&jws).as_deref(),
    )
    .await
    .map_err(|e| ClientAuthError::server("client lookup", e))?;
    let config = token_config(state, client.org_id)
        .await
        .map_err(|e| ClientAuthError::server("loading settings", e.message().to_string()))?
        .ok_or_else(|| ClientAuthError::server("loading settings", "tokens not configured"))?;
    let settings = state
        .global_settings()
        .await
        .map_err(|e| ClientAuthError::server("loading settings", e.message().to_string()))?;
    let registered_alg = client.auth_signing_alg();
    let symmetric = client.auth_method() == TokenEndpointAuthMethod::ClientSecretJwt;
    let mut allowed: Vec<JwsAlgorithm> = match registered_alg {
        Some(alg) => vec![alg],
        None if symmetric => JwsAlgorithm::SYMMETRIC.to_vec(),
        None => JwsAlgorithm::ASYMMETRIC.to_vec(),
    };
    if profile.is_fapi() {
        // FAPI 2.0 §5.4.1: PS256, ES256 or EdDSA.
        allowed.retain(|alg| crate::fapi::is_fapi_algorithm(*alg));
    }
    if !symmetric && config.settings.pqc_only {
        allowed.retain(|alg| alg.is_post_quantum());
    }
    // RFC 7523 §3: the issuer identifier or the token endpoint URL. RFC 9126
    // §2 and CIBA Core §7.1 add the endpoint's own URL, there and nowhere
    // else. Each also by its mTLS alias (RFC 8705 §5).
    let own = match endpoint {
        AuthEndpoint::PushedAuthorization => Some(crate::oauth::par::PAR_PATH),
        AuthEndpoint::BackchannelAuthentication => Some("/oauth/bc-authorize"),
        AuthEndpoint::Token
        | AuthEndpoint::Introspection
        | AuthEndpoint::Revocation
        | AuthEndpoint::DeviceAuthorization => None,
    };
    let mut audiences = vec![config.issuer.clone()];
    for path in std::iter::once("/oauth/token").chain(own) {
        audiences.push(format!("{}{path}", config.issuer));
        // Under a Keycloak-compatible realm route, the realm's own URL (the
        // same as above outside one).
        audiences.push(config.endpoint(path));
        if let Some(alias) = &config.settings.mtls.base_url {
            audiences.push(format!("{alias}{path}"));
        }
    }
    if profile.is_fapi() {
        // FAPI 2.0 §5.3.2.1-8: the issuer identifier only, as a string.
        audiences = vec![config.issuer.clone()];
    }
    let leeway = if profile.is_fapi() {
        crate::fapi::fapi_leeway_seconds(config.clock_leeway().num_seconds())
    } else {
        config.clock_leeway().num_seconds()
    };
    let deployment_max = settings.clients.assertion_max_lifetime.num_seconds();
    let max_lifetime = client
        .metadata
        .token_endpoint_auth_signing_max_exp
        .filter(|&seconds| seconds > 0)
        .map_or(deployment_max, |seconds| seconds.min(deployment_max));
    let rules = AssertionRules {
        audiences,
        allowed_algs: allowed,
        time: TimeRules {
            now,
            leeway_seconds: leeway,
            require_exp: true,
            max_lifetime_seconds: Some(max_lifetime),
        },
        require_jti: true,
        audience_as_string: profile.is_fapi(),
    };
    let verified = if symmetric {
        let sealed = state
            .oauth
            .store
            .sealed_secret(&client.client_id)
            .await
            .map_err(|e| ClientAuthError::server("client secret lookup", e))?
            .ok_or_else(|| invalid("client authentication failed".into()))?;
        if client.secret_expired(now) {
            return Err(invalid("the client secret has expired".into()));
        }
        let secret = state
            .tokens
            .open_secret(&secret_label(&client.client_id), &sealed)
            .map_err(|e| {
                if state.is_sealed() {
                    ClientAuthError::Server {
                        description: "this server is sealed".into(),
                        sealed: true,
                    }
                } else {
                    ClientAuthError::server("opening a client secret", e)
                }
            })?;
        verify_client_assertion(&jws, &name, VerificationKeys::Secret(&secret), &rules)
    } else {
        let mut result = Err(AssertionError::Jws(JwsError::NoMatchingKey));
        for force in [false, true] {
            let keys = state
                .oauth
                .client_keys(client, force, &settings)
                .await
                .map_err(|e| invalid(format!("the client's keys: {e}")))?
                .ok_or_else(|| invalid("the client has no registered keys".into()))?;
            result = verify_client_assertion(&jws, &name, VerificationKeys::Public(&keys), &rules);
            let retry = matches!(
                result,
                Err(AssertionError::Jws(
                    JwsError::NoMatchingKey | JwsError::BadSignature
                ))
            ) && client.inline_jwks().is_none();
            if !retry {
                break;
            }
        }
        result
    }
    .map_err(|e| invalid(format!("client assertion: {e}")))?;
    let jti = verified
        .jti
        .ok_or_else(|| invalid("client assertion: the jti claim is required".into()))?;
    let expires = rules.time.accepted_until(verified.exp);
    let first_use = state
        .oauth
        .replay
        .record(&format!("client:{}", client.client_id), &jti, expires)
        .await
        .map_err(|e| ClientAuthError::server("recording a client assertion", e))?;
    if !first_use {
        return Err(invalid(format!(
            "client assertion: {}",
            AssertionError::Replayed
        )));
    }
    Ok(())
}
