//! [`ResourceServer`]: every check a protected resource runs on a request,
//! framework-agnostic (it takes `http` types and returns a [`Rejection`]
//! that knows its status, challenges and headers).
//!
//! # What a request goes through
//!
//! 1. The token is read from `Authorization` ([`crate::credentials`]);
//!    a malformed header, two methods at once or a token in the query is
//!    400 `invalid_request`.
//! 2. No token: 401 with a challenge per accepted scheme, each carrying
//!    `resource_metadata` (RFC 9728 §5.1) and, when the operation's scopes
//!    are known, `scope` — and no `error` (RFC 6750 §3.1).
//! 3. The token is verified: as a JWT against the issuer's JWKS (RFC 9068,
//!    refetching the JWKS once for an unknown `kid`), or by introspection
//!    (RFC 7662). Either way its audience must be this resource. Failure:
//!    401 `invalid_token` in the scheme the token came with.
//! 4. Sender constraint (RFC 9449 §7): a token with `cnf.jkt` is refused
//!    under `Bearer`; under `DPoP` the proof must verify (including `ath`
//!    and, when configured, a server nonce — `use_dpop_nonce` with a fresh
//!    `DPoP-Nonce`) and be signed by the bound key. A resource configured
//!    with [`DpopMode::Required`] refuses unbound tokens too.
//!    A token with `cnf.x5t#S256` (RFC 8705 §3) is accepted only from a
//!    request presenting that TLS client certificate — 401 `invalid_token`
//!    otherwise, whatever the scheme; a certificate never stands in for a
//!    DPoP proof, nor a proof for a certificate. The certificate comes from
//!    the TLS connection, or from a header set by one of the deployment's
//!    own proxies ([`CertificateSource`]); see
//!    [`ResourceServer::client_certificate`].
//! 5. Scopes ([`ResourceServer::authorize`]): a valid token lacking one is
//!    403 `insufficient_scope` naming every scope the operation needs.
//!
//! Tokens are never logged: [`Authenticated`]'s `Debug` leaves them out.

use std::net::IpAddr;
use std::sync::Arc;

use hekatekey_identity::mtls::{
    certificate_thumbprint, parse_forwarded_certificate, thumbprints_match,
    CertificateHeaderFormat, PeerCertificates,
};
use hekatekey_identity::proxy::TrustedProxies;

use crate::challenge::{AuthScheme, Challenge, ErrorCode};
use crate::credentials::{extract, CredentialError};
use crate::discovery::{
    is_https, is_secure_for_issuer, is_valid_issuer, Discovery, DiscoveryError,
};
use crate::dpop::{
    proof_from_headers, DpopError, DpopPolicy, DpopVerifier, MemoryReplayCache, NonceIssuer,
    ProofRequest, ReplayCache, VerifiedProof,
};
use crate::introspection::IntrospectionClient;
use crate::jose::JwsAlgorithm;
use crate::metadata::{
    is_valid_resource, well_known_path, well_known_url, ProtectedResourceMetadata,
};
use crate::token::{verify_jwt, AccessToken, TokenError, TokenValidation};

/// How tokens are verified.
#[derive(Clone)]
pub enum VerificationMode {
    /// Offline, as RFC 9068 JWTs against the issuer's JWKS. Revocation
    /// takes effect at `exp` at the latest.
    Jwt,
    /// By asking the issuer's introspection endpoint (RFC 7662), with this
    /// resource's client credentials. Revocation takes effect within the
    /// cache time.
    Introspection {
        client_id: String,
        client_secret: String,
        /// Cache answers this long at most (never past a token's `exp`).
        cache_seconds: i64,
    },
}

impl std::fmt::Debug for VerificationMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VerificationMode::Jwt => f.write_str("Jwt"),
            VerificationMode::Introspection {
                client_id,
                cache_seconds,
                ..
            } => f
                .debug_struct("Introspection")
                .field("client_id", client_id)
                .field("cache_seconds", cache_seconds)
                .finish_non_exhaustive(),
        }
    }
}

/// What this resource does with DPoP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DpopMode {
    /// Only `Bearer`. A DPoP-bound token is still refused under `Bearer`.
    Disabled,
    /// `Bearer` for unbound tokens, `DPoP` for bound ones.
    Accepted,
    /// Only DPoP-bound tokens (`dpop_bound_access_tokens_required`).
    Required,
}

/// Where a resource gets a request's TLS client certificate, for
/// certificate-bound tokens (RFC 8705 §3).
#[derive(Clone, Debug, Default)]
pub struct CertificateSource {
    /// The header this deployment's TLS-terminating proxy forwards the
    /// client certificate in (`X-Client-Cert`, `Client-Cert`,
    /// `X-Forwarded-Client-Cert`, …). `None`: only certificates from TLS
    /// this process terminates (see [`ResourceServer::client_certificate`]).
    pub header: Option<String>,
    /// How the header encodes it (see `hekatekey_identity::mtls`).
    pub header_format: CertificateHeaderFormat,
    /// The proxies the header is believed from — from any other peer it is
    /// ignored. Never list networks untrusted parties connect from.
    pub trusted_proxies: TrustedProxies,
}

/// Everything a [`ResourceServer`] is configured with.
#[derive(Clone, Debug)]
pub struct ResourceServerConfig {
    /// This resource's identifier — the `aud` its tokens carry and the
    /// `resource` a client requests them for (RFC 8707). An `https` URL.
    pub resource: String,
    /// The authorization server's issuer identifier.
    pub issuer: String,
    /// The realm in challenges. Default: `resource`.
    pub realm: Option<String>,
    pub verification: VerificationMode,
    /// `alg` values accepted on access tokens. Default: ML-DSA-65, ML-DSA-87,
    /// ES256, PS256 and RS256 (see `TokenValidation::algorithms`).
    pub token_algorithms: Vec<JwsAlgorithm>,
    /// Clock skew tolerated on token times. Default 30 seconds.
    pub leeway_seconds: i64,
    pub dpop: DpopMode,
    pub dpop_policy: DpopPolicy,
    /// Server nonces for DPoP proofs (RFC 9449 §9). With
    /// `dpop_policy.require_nonce`, every proof must carry one.
    pub dpop_nonces: Option<NonceIssuer>,
    /// Scheme, host and any path prefix requests reach this resource at,
    /// for comparing a proof's `htu`. Default: the origin of `resource`.
    pub public_base_url: Option<String>,
    /// Published in the metadata document.
    pub scopes_supported: Vec<String>,
    pub resource_name: Option<String>,
    pub resource_documentation: Option<String>,
    /// Use this JWKS URL instead of discovering it from the issuer.
    pub jwks_uri: Option<String>,
    /// Accept certificate-bound access tokens (RFC 8705), from the client
    /// certificates this source yields. `None` (default): no certificate is
    /// ever read, and a certificate-bound token is refused.
    pub client_certificates: Option<CertificateSource>,
}

impl ResourceServerConfig {
    /// JWT verification, DPoP accepted, everything else default.
    pub fn new(resource: impl Into<String>, issuer: impl Into<String>) -> Self {
        ResourceServerConfig {
            resource: resource.into(),
            issuer: issuer.into().trim_end_matches('/').to_string(),
            realm: None,
            verification: VerificationMode::Jwt,
            token_algorithms: crate::token::TokenValidation::new("", "").algorithms,
            leeway_seconds: 30,
            dpop: DpopMode::Accepted,
            dpop_policy: DpopPolicy::default(),
            dpop_nonces: None,
            public_base_url: None,
            scopes_supported: Vec::new(),
            resource_name: None,
            resource_documentation: None,
            jwks_uri: None,
            client_certificates: None,
        }
    }
}

/// A configuration that cannot work.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    #[error("resource must be an absolute https URL without a fragment")]
    BadResource,
    #[error("issuer must be an https URL (http only on a loopback host)")]
    BadIssuer,
    #[error("jwks_uri must be an https URL (http only on a loopback host)")]
    BadJwksUri,
    #[error("dpop_policy.require_nonce requires dpop_nonces to be configured")]
    MissingDpopNonces,
}

/// A request that passed [`ResourceServer::authenticate`].
#[derive(Clone)]
pub struct Authenticated {
    pub token: AccessToken,
    /// The scheme the token came with.
    pub scheme: AuthScheme,
    /// The DPoP proof, for a DPoP-bound token.
    pub dpop: Option<VerifiedProof>,
    /// `x5t#S256` of the TLS client certificate, for a certificate-bound
    /// token.
    pub certificate_thumbprint: Option<String>,
}

impl std::fmt::Debug for Authenticated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authenticated")
            .field("sub", &self.token.sub)
            .field("client_id", &self.token.client_id)
            .field("scopes", &self.token.scopes)
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// A refusal: status, challenges, and the nonce to hand out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    pub status: u16,
    /// One `WWW-Authenticate` header per challenge.
    pub challenges: Vec<Challenge>,
    /// `DPoP-Nonce` to send (RFC 9449 §9).
    pub dpop_nonce: Option<String>,
    /// For the JSON body.
    pub error: String,
    pub error_description: String,
}

impl Rejection {
    /// The `WWW-Authenticate` values.
    pub fn www_authenticate(&self) -> Vec<String> {
        self.challenges
            .iter()
            .map(Challenge::to_header_value)
            .collect()
    }

    /// The JSON body (`{"error": ..., "error_description": ...}`).
    pub fn body(&self) -> String {
        serde_json::json!({ "error": self.error, "error_description": self.error_description })
            .to_string()
    }

    /// As an `http` response.
    pub fn to_http_response(&self) -> http::Response<String> {
        let mut builder = http::Response::builder()
            .status(self.status)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CACHE_CONTROL, "no-store");
        for value in self.www_authenticate() {
            builder = builder.header(http::header::WWW_AUTHENTICATE, value);
        }
        if let Some(nonce) = &self.dpop_nonce {
            builder = builder.header(crate::dpop::DPOP_NONCE_HEADER, nonce);
        }
        builder
            .body(self.body())
            .expect("status and headers are valid")
    }
}

/// The checks of the module doc comment, for one resource.
pub struct ResourceServer {
    config: ResourceServerConfig,
    discovery: Discovery,
    introspection: Option<IntrospectionClient>,
    dpop: DpopVerifier,
    metadata_url: String,
    base_url: String,
    http: reqwest::Client,
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn origin(url: &str) -> String {
    match url.split_once("://") {
        Some((scheme, rest)) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            format!("{}://{}", scheme.to_ascii_lowercase(), &rest[..end])
        }
        None => url.to_string(),
    }
}

impl ResourceServer {
    /// A resource server over `config`, remembering DPoP proofs in memory
    /// and fetching with an HTTP client that follows no redirect: the
    /// documents and answers come from the configured URLs or not at all.
    pub fn new(config: ResourceServerConfig) -> Result<Self, ConfigError> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let http = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| ConfigError::BadIssuer)?;
        Self::with_http_client(config, http)
    }

    /// Like [`Self::new`], fetching with `http` (which should follow no
    /// redirects either).
    pub fn with_http_client(
        config: ResourceServerConfig,
        http: reqwest::Client,
    ) -> Result<Self, ConfigError> {
        if !is_valid_resource(&config.resource) {
            return Err(ConfigError::BadResource);
        }
        if !is_valid_issuer(&config.issuer) {
            return Err(ConfigError::BadIssuer);
        }
        if !config
            .jwks_uri
            .as_deref()
            .is_none_or(|url| is_secure_for_issuer(&config.issuer, url))
        {
            return Err(ConfigError::BadJwksUri);
        }
        if config.dpop_policy.require_nonce && config.dpop_nonces.is_none() {
            return Err(ConfigError::MissingDpopNonces);
        }
        let metadata_url =
            well_known_url(&config.resource).map_err(|_| ConfigError::BadResource)?;
        let mut discovery = Discovery::new(config.issuer.clone(), http.clone());
        if let Some(jwks_uri) = &config.jwks_uri {
            discovery = discovery.with_jwks_uri(jwks_uri.clone());
        }
        let require_https = is_https(&config.issuer);
        let introspection = match &config.verification {
            VerificationMode::Jwt => None,
            VerificationMode::Introspection {
                client_id,
                client_secret,
                cache_seconds,
            } => Some(
                IntrospectionClient::new(
                    format!("{}/oauth/introspect", config.issuer),
                    client_id.clone(),
                    client_secret.clone(),
                    http.clone(),
                )
                .with_require_https(require_https)
                .with_cache_seconds(*cache_seconds)
                .with_leeway_seconds(config.leeway_seconds),
            ),
        };
        let mut dpop = DpopVerifier::new(
            config.dpop_policy.clone(),
            Arc::new(MemoryReplayCache::default()),
        );
        if let Some(nonces) = &config.dpop_nonces {
            dpop = dpop.with_nonces(nonces.clone());
        }
        let base_url = config
            .public_base_url
            .clone()
            .unwrap_or_else(|| origin(&config.resource))
            .trim_end_matches('/')
            .to_string();
        Ok(ResourceServer {
            config,
            discovery,
            introspection,
            dpop,
            metadata_url,
            base_url,
            http,
        })
    }

    /// Remember DPoP proofs in `cache` (shared across instances) instead
    /// of in process memory.
    pub fn with_replay_cache(mut self, cache: Arc<dyn ReplayCache>) -> Self {
        let mut dpop = DpopVerifier::new(self.config.dpop_policy.clone(), cache);
        if let Some(nonces) = &self.config.dpop_nonces {
            dpop = dpop.with_nonces(nonces.clone());
        }
        self.dpop = dpop;
        self
    }

    /// Use the introspection endpoint at `endpoint` instead of
    /// `{issuer}/oauth/introspect` (introspection mode only).
    pub fn with_introspection_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        if let VerificationMode::Introspection {
            client_id,
            client_secret,
            cache_seconds,
        } = &self.config.verification
        {
            self.introspection = Some(
                IntrospectionClient::new(
                    endpoint,
                    client_id.clone(),
                    client_secret.clone(),
                    self.http.clone(),
                )
                .with_require_https(is_https(&self.config.issuer))
                .with_cache_seconds(*cache_seconds)
                .with_leeway_seconds(self.config.leeway_seconds),
            );
        }
        self
    }

    pub fn config(&self) -> &ResourceServerConfig {
        &self.config
    }

    /// The RFC 9728 document for this resource.
    pub fn metadata(&self) -> ProtectedResourceMetadata {
        let dpop_algs = if self.config.dpop == DpopMode::Disabled {
            Vec::new()
        } else {
            self.config.dpop_policy.algorithm_names()
        };
        ProtectedResourceMetadata {
            resource: self.config.resource.clone(),
            authorization_servers: vec![self.config.issuer.clone()],
            scopes_supported: self.config.scopes_supported.clone(),
            bearer_methods_supported: vec!["header".to_string()],
            resource_name: self.config.resource_name.clone(),
            resource_documentation: self.config.resource_documentation.clone(),
            dpop_signing_alg_values_supported: dpop_algs,
            dpop_bound_access_tokens_required: self.config.dpop == DpopMode::Required,
            tls_client_certificate_bound_access_tokens: self.config.client_certificates.is_some(),
            ..ProtectedResourceMetadata::default()
        }
    }

    /// Where [`Self::metadata`] is served (a path on this resource's host).
    pub fn metadata_path(&self) -> String {
        well_known_path(&self.config.resource).expect("validated at construction")
    }

    /// The absolute URL of the metadata document.
    pub fn metadata_url(&self) -> &str {
        &self.metadata_url
    }

    fn realm(&self) -> &str {
        self.config
            .realm
            .as_deref()
            .unwrap_or(&self.config.resource)
    }

    fn challenge(&self, scheme: AuthScheme) -> Challenge {
        let challenge =
            Challenge::new(scheme, self.realm()).resource_metadata(self.metadata_url.clone());
        match scheme {
            AuthScheme::Dpop => challenge.algs(&self.config.dpop_policy.algorithm_names()),
            AuthScheme::Bearer => challenge,
        }
    }

    /// The schemes this resource accepts, in challenge order.
    fn schemes(&self) -> Vec<AuthScheme> {
        match self.config.dpop {
            DpopMode::Disabled => vec![AuthScheme::Bearer],
            DpopMode::Accepted => vec![AuthScheme::Bearer, AuthScheme::Dpop],
            DpopMode::Required => vec![AuthScheme::Dpop],
        }
    }

    fn fresh_nonce(&self) -> Option<String> {
        self.dpop.fresh_nonce(unix_now())
    }

    /// A refusal carrying `error` in `scheme`'s challenge, and plain
    /// challenges for the other accepted schemes (RFC 9449 §7.2).
    fn reject(
        &self,
        scheme: AuthScheme,
        error: ErrorCode,
        description: &str,
        scopes: &[&str],
    ) -> Rejection {
        let mut challenges = Vec::new();
        let mut schemes = self.schemes();
        if !schemes.contains(&scheme) {
            schemes.insert(0, scheme);
        }
        for each in schemes {
            let mut challenge = self.challenge(each);
            if each == scheme {
                challenge = challenge.error(error, description).scope(scopes);
            }
            challenges.push(challenge);
        }
        Rejection {
            status: error.status(),
            challenges,
            dpop_nonce: self.fresh_nonce(),
            error: error.as_str().to_string(),
            error_description: description.to_string(),
        }
    }

    /// 401 for a request without a token: a challenge per accepted scheme,
    /// no error (RFC 6750 §3.1, RFC 9449 §7.2), `scope` when the operation's
    /// scopes are known.
    pub fn unauthenticated(&self, scopes: &[&str]) -> Rejection {
        Rejection {
            status: 401,
            challenges: self
                .schemes()
                .into_iter()
                .map(|scheme| self.challenge(scheme).scope(scopes))
                .collect(),
            dpop_nonce: self.fresh_nonce(),
            error: "unauthorized".to_string(),
            error_description: "an access token is required".to_string(),
        }
    }

    /// RFC 9470 step-up: 401 `insufficient_user_authentication` asking for
    /// `acr_values` and/or `max_age`, in the scheme the token came with.
    pub fn step_up(
        &self,
        authenticated: &Authenticated,
        acr_values: &[&str],
        max_age: Option<u64>,
        description: &str,
    ) -> Rejection {
        let mut rejection = self.reject(
            authenticated.scheme,
            ErrorCode::InsufficientUserAuthentication,
            description,
            &[],
        );
        for challenge in &mut rejection.challenges {
            if challenge.scheme == authenticated.scheme {
                *challenge = challenge.clone().step_up(acr_values, max_age);
            }
        }
        rejection
    }

    /// 403 `insufficient_scope` unless the token holds every scope in
    /// `required`; the challenge names all of `required` (the MCP scope
    /// challenge: the whole set the operation needs, in one challenge).
    pub fn require_scopes(
        &self,
        authenticated: &Authenticated,
        required: &[&str],
    ) -> Result<(), Rejection> {
        if authenticated.token.missing_scopes(required).is_empty() {
            return Ok(());
        }
        let mut rejection = self.reject(
            authenticated.scheme,
            ErrorCode::InsufficientScope,
            "the access token lacks a scope this operation needs",
            required,
        );
        // Only the scheme that was used matters for a 403.
        rejection
            .challenges
            .retain(|challenge| challenge.scheme == authenticated.scheme);
        Err(rejection)
    }

    /// [`Self::authenticate`], then [`Self::require_scopes`]; a 401 also
    /// names `required` in its `scope` parameter. No client certificate:
    /// certificate-bound tokens are refused (see
    /// [`Self::authorize_with_certificate`]).
    pub async fn authorize(
        &self,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        required: &[&str],
    ) -> Result<Authenticated, Rejection> {
        self.authorize_with_certificate(method, uri, headers, None, required)
            .await
    }

    /// [`Self::authorize`] for a request that presented the TLS client
    /// certificate `certificate` (DER; see [`Self::client_certificate`]).
    pub async fn authorize_with_certificate(
        &self,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        certificate: Option<&[u8]>,
        required: &[&str],
    ) -> Result<Authenticated, Rejection> {
        let authenticated = self
            .authenticate_with(method, uri, headers, certificate, required)
            .await?;
        self.require_scopes(&authenticated, required)?;
        Ok(authenticated)
    }

    /// Steps 1–4 of the module doc comment, for a request without a TLS
    /// client certificate.
    pub async fn authenticate(
        &self,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
    ) -> Result<Authenticated, Rejection> {
        self.authenticate_with(method, uri, headers, None, &[])
            .await
    }

    /// Steps 1–4 for a request that presented the TLS client certificate
    /// `certificate` (DER).
    pub async fn authenticate_with_certificate(
        &self,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        certificate: Option<&[u8]>,
    ) -> Result<Authenticated, Rejection> {
        self.authenticate_with(method, uri, headers, certificate, &[])
            .await
    }

    /// The TLS client certificate (DER) of a request from `peer` with
    /// `headers`, whose TLS connection (if this process terminated it)
    /// yielded `native`: when [`ResourceServerConfig::client_certificates`]
    /// names a header and `peer` is one of its trusted proxies, that
    /// header — and only it: the proxy's own certificate never counts —;
    /// otherwise the connection's. `None` without a certificate source.
    pub fn client_certificate(
        &self,
        peer: Option<IpAddr>,
        headers: &http::HeaderMap,
        native: Option<&PeerCertificates>,
    ) -> Option<Vec<u8>> {
        let source = self.config.client_certificates.as_ref()?;
        let from_proxy = peer.is_some_and(|peer| {
            !source.trusted_proxies.is_empty() && source.trusted_proxies.contains(peer)
        });
        match (&source.header, from_proxy) {
            (Some(name), true) => {
                let Ok(values) = headers
                    .get_all(name.as_str())
                    .iter()
                    .map(|value| value.to_str())
                    .collect::<Result<Vec<_>, _>>()
                else {
                    tracing::warn!("ignoring a non-ASCII forwarded client certificate header");
                    return None;
                };
                match parse_forwarded_certificate(&values, source.header_format) {
                    Ok(chain) => chain?.into_iter().next(),
                    Err(e) => {
                        tracing::warn!(error = %e, "ignoring a forwarded client certificate");
                        None
                    }
                }
            }
            _ => native.and_then(|PeerCertificates(chain)| chain.first().cloned()),
        }
    }

    async fn authenticate_with(
        &self,
        method: &http::Method,
        uri: &http::Uri,
        headers: &http::HeaderMap,
        certificate: Option<&[u8]>,
        scopes: &[&str],
    ) -> Result<Authenticated, Rejection> {
        let presented = match extract(uri, headers) {
            Ok(Some(presented)) => presented,
            Ok(None) => return Err(self.unauthenticated(scopes)),
            Err(e) => {
                let scheme = self.schemes()[0];
                let description = match e {
                    CredentialError::TokenInQuery => {
                        "access tokens are not accepted in the URI; use the Authorization header"
                    }
                    CredentialError::MultipleMethods | CredentialError::MultipleHeaders => {
                        "the access token was sent by more than one method"
                    }
                    CredentialError::Malformed => "the Authorization header is malformed",
                };
                return Err(self.reject(scheme, ErrorCode::InvalidRequest, description, &[]));
            }
        };
        let scheme = presented.scheme;
        if scheme == AuthScheme::Dpop && self.config.dpop == DpopMode::Disabled {
            return Err(self.reject(
                AuthScheme::Bearer,
                ErrorCode::InvalidRequest,
                "this resource does not accept DPoP",
                &[],
            ));
        }
        let now = unix_now();
        let token = match self.verify_token(&presented.token, now).await {
            Ok(token) => token,
            Err(VerifyFailure::Token(e)) => {
                tracing::debug!(error = %e, "access token refused");
                return Err(self.reject(
                    scheme,
                    ErrorCode::InvalidToken,
                    "the access token is invalid, expired or not for this resource",
                    scopes,
                ));
            }
            Err(VerifyFailure::Server(e)) => {
                tracing::error!(error = %e, "cannot verify access tokens");
                return Err(Rejection {
                    status: 503,
                    challenges: Vec::new(),
                    dpop_nonce: None,
                    error: "temporarily_unavailable".to_string(),
                    error_description: "the authorization server could not be reached".to_string(),
                });
            }
        };
        // RFC 8705 §3: a certificate-bound token needs its certificate.
        let certificate_thumbprint = certificate
            .filter(|_| self.config.client_certificates.is_some())
            .map(certificate_thumbprint);
        if let Some(bound) = &token.cnf_x5t_s256 {
            if !certificate_thumbprint
                .as_deref()
                .is_some_and(|presented| thumbprints_match(presented, bound))
            {
                return Err(self.reject(
                    scheme,
                    ErrorCode::InvalidToken,
                    "this access token is bound to a TLS client certificate; present it over \
                     mutual TLS with that certificate",
                    scopes,
                ));
            }
        }
        let certificate_thumbprint = token.cnf_x5t_s256.as_ref().and(certificate_thumbprint);
        match scheme {
            AuthScheme::Bearer => {
                if token.cnf_jkt.is_some() {
                    return Err(self.reject(
                        AuthScheme::Bearer,
                        ErrorCode::InvalidToken,
                        "this access token is DPoP-bound; present it with the DPoP scheme and a proof",
                        scopes,
                    ));
                }
                if self.config.dpop == DpopMode::Required {
                    return Err(self.reject(
                        AuthScheme::Dpop,
                        ErrorCode::InvalidToken,
                        "this resource only accepts DPoP-bound access tokens",
                        scopes,
                    ));
                }
                Ok(Authenticated {
                    token,
                    scheme,
                    dpop: None,
                    certificate_thumbprint,
                })
            }
            AuthScheme::Dpop => {
                let proof = match proof_from_headers(headers) {
                    Ok(Some(proof)) => proof,
                    Ok(None) => {
                        return Err(self.reject(
                            AuthScheme::Dpop,
                            ErrorCode::InvalidDpopProof,
                            "a DPoP proof is required with a DPoP access token",
                            scopes,
                        ))
                    }
                    Err(e) => return Err(self.dpop_rejection(&e, scopes)),
                };
                let url = format!("{}{}", self.base_url, uri.path());
                let Some(bound_to) = token.cnf_jkt.as_deref() else {
                    return Err(self.reject(
                        AuthScheme::Dpop,
                        ErrorCode::InvalidToken,
                        "this access token is not DPoP-bound",
                        scopes,
                    ));
                };
                let request = ProofRequest {
                    method: method.as_str(),
                    url: &url,
                    access_token: Some(&presented.token),
                    bound_to: Some(bound_to),
                };
                let verified = self
                    .dpop
                    .verify(proof, &request, now)
                    .await
                    .map_err(|e| self.dpop_rejection(&e, scopes))?;
                Ok(Authenticated {
                    token,
                    scheme,
                    dpop: Some(verified),
                    certificate_thumbprint,
                })
            }
        }
    }

    fn dpop_rejection(&self, error: &DpopError, scopes: &[&str]) -> Rejection {
        match error {
            DpopError::UseNonce => self.reject(
                AuthScheme::Dpop,
                ErrorCode::UseDpopNonce,
                "the DPoP proof must carry the nonce this resource provides",
                scopes,
            ),
            DpopError::KeyMismatch => self.reject(
                AuthScheme::Dpop,
                ErrorCode::InvalidToken,
                "the DPoP proof is not signed by the key this token is bound to",
                scopes,
            ),
            DpopError::Unavailable => Rejection {
                status: 503,
                challenges: Vec::new(),
                dpop_nonce: None,
                error: "temporarily_unavailable".to_string(),
                error_description: "DPoP proofs cannot be checked right now".to_string(),
            },
            other => self.reject(
                AuthScheme::Dpop,
                ErrorCode::InvalidDpopProof,
                &other.to_string(),
                scopes,
            ),
        }
    }

    async fn verify_token(&self, token: &str, now: i64) -> Result<AccessToken, VerifyFailure> {
        if let Some(introspection) = &self.introspection {
            let verified = introspection
                .introspect(token, now)
                .await
                .map_err(|e| VerifyFailure::Server(e.to_string()))?
                .ok_or(VerifyFailure::Token(TokenError::Inactive))?;
            if verified.exp <= unix_now() {
                return Err(VerifyFailure::Token(TokenError::Expired));
            }
            if verified.iss != self.config.issuer {
                return Err(VerifyFailure::Token(TokenError::WrongIssuer));
            }
            if !verified.aud.contains(&self.config.resource) {
                return Err(VerifyFailure::Token(TokenError::WrongAudience));
            }
            return Ok(verified);
        }
        let validation = TokenValidation {
            issuer: self.config.issuer.clone(),
            audience: self.config.resource.clone(),
            algorithms: self.config.token_algorithms.clone(),
            leeway_seconds: self.config.leeway_seconds,
        };
        let jwks = self.discovery.jwks(false).await.map_err(server_failure)?;
        match verify_jwt(token, &jwks, &validation, now) {
            Err(TokenError::UnknownKey) => {
                let jwks = self.discovery.jwks(true).await.map_err(server_failure)?;
                verify_jwt(token, &jwks, &validation, now).map_err(VerifyFailure::Token)
            }
            other => other.map_err(VerifyFailure::Token),
        }
    }
}

enum VerifyFailure {
    Token(TokenError),
    Server(String),
}

fn server_failure(e: DiscoveryError) -> VerifyFailure {
    VerifyFailure::Server(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::parse_challenge;

    fn server(dpop: DpopMode) -> ResourceServer {
        let mut config =
            ResourceServerConfig::new("https://mcp.example.com/mcp", "https://id.example.com");
        config.dpop = dpop;
        config.scopes_supported = vec!["tools:call".into()];
        ResourceServer::new(config).unwrap()
    }

    fn names(challenge: &str) -> Vec<String> {
        parse_challenge(challenge)
            .unwrap()
            .1
            .into_iter()
            .map(|(name, _)| name)
            .collect()
    }

    // req: rfc6750-3-a, rfc6750-3.1-e, rfc9449-7.2-c, rfc9449-7.2-b, rfc9728-5-a
    #[test]
    fn no_token_is_a_401_with_one_challenge_per_scheme_and_no_error() {
        let rejection = server(DpopMode::Accepted).unauthenticated(&["tools:call"]);
        assert_eq!(rejection.status, 401);
        let values = rejection.www_authenticate();
        assert_eq!(values.len(), 2);
        assert!(values[0].starts_with("Bearer "));
        assert!(values[1].starts_with("DPoP "));
        for value in &values {
            let names = names(value);
            assert!(!names.contains(&"error".to_string()), "{value}");
            assert!(names.contains(&"resource_metadata".to_string()));
            assert!(value.contains(r#"scope="tools:call""#));
        }
        assert!(values[1].contains("algs="));
        assert!(values[0].contains(
            r#"resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource/mcp""#
        ));
    }

    // req: rfc9449-7.1-g
    #[test]
    fn a_rejection_never_uses_proxy_authentication_headers() {
        let rejection = server(DpopMode::Required).unauthenticated(&[]);
        let response = rejection.to_http_response();
        assert!(response.headers().get("proxy-authenticate").is_none());
        assert_eq!(
            response
                .headers()
                .get_all("www-authenticate")
                .iter()
                .count(),
            1
        );
        assert_eq!(response.headers()["cache-control"], "no-store");
    }

    // req: rfc9728-2-b, rfc9728-2-f, rfc9728-3.3-a, rfc9728-3.3-b
    #[test]
    fn the_metadata_describes_this_resource() {
        let server = server(DpopMode::Required);
        let metadata = server.metadata();
        assert_eq!(metadata.resource, "https://mcp.example.com/mcp");
        assert_eq!(
            metadata.authorization_servers,
            vec!["https://id.example.com"]
        );
        assert_eq!(metadata.bearer_methods_supported, vec!["header"]);
        assert!(metadata.dpop_bound_access_tokens_required);
        assert!(!metadata.dpop_signing_alg_values_supported.is_empty());
        assert_eq!(
            server.metadata_path(),
            "/.well-known/oauth-protected-resource/mcp"
        );
        metadata.validate().unwrap();
        let disabled = self::server(DpopMode::Disabled).metadata();
        assert!(disabled.dpop_signing_alg_values_supported.is_empty());
    }

    // req: rfc9700-4.9.3-c
    #[test]
    fn an_authenticated_request_never_prints_its_token() {
        let token = AccessToken::from_claims(
            serde_json::json!({ "iss": "i", "sub": "s", "exp": 1, "jti": "secret-jti-value" })
                .as_object()
                .unwrap()
                .clone(),
        )
        .unwrap();
        let authenticated = Authenticated {
            token,
            scheme: AuthScheme::Bearer,
            dpop: None,
            certificate_thumbprint: None,
        };
        let printed = format!("{authenticated:?}");
        assert!(printed.contains("\"s\""));
        assert!(!printed.contains("secret-jti-value"));
    }

    #[test]
    fn introspection_configuration_never_prints_its_client_secret() {
        let mut config = ResourceServerConfig::new("https://api.example.com", "https://id");
        config.verification = VerificationMode::Introspection {
            client_id: "rs-client".into(),
            client_secret: "rs-super-secret-value".into(),
            cache_seconds: 30,
        };
        let printed = format!("{config:?}");
        assert!(printed.contains("rs-client"));
        assert!(!printed.contains("rs-super-secret-value"));
    }

    #[test]
    fn configuration_is_validated() {
        assert!(ResourceServer::new(ResourceServerConfig::new(
            "http://api.example.com",
            "https://id"
        ))
        .is_err());
        assert!(ResourceServer::new(ResourceServerConfig::new(
            "https://api.example.com#x",
            "https://id"
        ))
        .is_err());
        assert!(
            ResourceServer::new(ResourceServerConfig::new("https://api.example.com", "id"))
                .is_err()
        );
        let mut require_nonce_without_issuer =
            ResourceServerConfig::new("https://api.example.com", "https://id.example.com");
        require_nonce_without_issuer.dpop_policy.require_nonce = true;
        assert!(matches!(
            ResourceServer::new(require_nonce_without_issuer),
            Err(ConfigError::MissingDpopNonces)
        ));
    }
}
