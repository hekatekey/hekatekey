//! Settings for OAuth / OpenID Connect clients: dynamic registration,
//! client ID metadata documents, request objects, client assertions — the
//! `clients` member of the global settings document — and the
//! per-organization overrides (registration policy, metadata document
//! domains, trusted JWT-bearer issuers). Documented in
//! `docs/configuration.md` ("OAuth clients").

use chrono::Duration;
use hekatekey_identity::cimd::{CacheBounds, DomainPolicy};
use hekatekey_identity::jose::{parse_algorithms, parse_public_jwk_set, JwkSet, JwsAlgorithm};
use hekatekey_identity::oauth_client::is_https_url;
use hekatekey_identity::software_statement::TrustedStatementIssuer;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::settings::SettingsErrors;

// ── documents ────────────────────────────────────────────────────────────

/// Who may use `POST /oauth/register`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistrationPolicy {
    /// Anyone, without an initial access token (RFC 7591 §3), into the
    /// organization named by `openRegistrationOrganization`. Requests with
    /// an initial access token are accepted too.
    Open,
    /// Only with an initial access token minted by the organization's
    /// owners or admins.
    InitialAccessToken,
    /// Nobody.
    Disabled,
}

impl RegistrationPolicy {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "open" => Some(RegistrationPolicy::Open),
            "initial-access-token" => Some(RegistrationPolicy::InitialAccessToken),
            "disabled" => Some(RegistrationPolicy::Disabled),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            RegistrationPolicy::Open => "open",
            RegistrationPolicy::InitialAccessToken => "initial-access-token",
            RegistrationPolicy::Disabled => "disabled",
        }
    }
}

/// A party whose software statements are trusted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SoftwareStatementIssuerDocument {
    /// The statement's `iss`, compared exactly.
    pub issuer: String,
    /// Its public keys, a JWK Set.
    #[schema(value_type = Object)]
    pub jwks: Value,
}

/// Registration request limits per client address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RegistrationRateLimitDocument {
    /// Registrations per address per window (1 to 100000).
    pub max_requests: u32,
    /// The window (1 to 86400 seconds).
    pub window_seconds: i64,
}

impl Default for RegistrationRateLimitDocument {
    fn default() -> Self {
        RegistrationRateLimitDocument {
            max_requests: 20,
            window_seconds: 3600,
        }
    }
}

/// Dynamic client registration (RFC 7591, RFC 7592).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RegistrationSettingsDocument {
    /// `open`, `initial-access-token` or `disabled`. Default
    /// `initial-access-token`.
    pub policy: String,
    /// Where open registrations (without an initial access token) land.
    /// `null`: open registration is refused even when `policy` is `open`.
    pub open_registration_organization: Option<Uuid>,
    /// Whether public clients (`token_endpoint_auth_method: none`) may
    /// register.
    pub allow_public_clients: bool,
    /// Require `logo_uri`, `client_uri`, `policy_uri` and `tos_uri` to be on
    /// the host of a registered redirect URI.
    pub display_uris_on_redirect_host: bool,
    /// Lifetime of issued client secrets (0: they never expire, else 3600
    /// to 315360000 seconds).
    pub secret_ttl_seconds: i64,
    /// Dynamically registered clients unused this many days are deleted (0:
    /// never; else 1 to 3650).
    pub abandoned_after_days: i64,
    /// Default lifetime of an initial access token (300 to 31536000
    /// seconds).
    pub initial_access_token_ttl_seconds: i64,
    pub rate_limit: RegistrationRateLimitDocument,
    /// Refuse registrations without a software statement from a trusted
    /// issuer.
    pub require_software_statement: bool,
    pub software_statement_issuers: Vec<SoftwareStatementIssuerDocument>,
}

impl Default for RegistrationSettingsDocument {
    fn default() -> Self {
        RegistrationSettingsDocument {
            policy: RegistrationPolicy::InitialAccessToken.as_str().to_string(),
            open_registration_organization: None,
            allow_public_clients: true,
            display_uris_on_redirect_host: true,
            secret_ttl_seconds: 0,
            abandoned_after_days: 90,
            initial_access_token_ttl_seconds: 86_400,
            rate_limit: RegistrationRateLimitDocument::default(),
            require_software_statement: false,
            software_statement_issuers: Vec::new(),
        }
    }
}

/// Client ID metadata documents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct MetadataDocumentSettingsDocument {
    /// Accept `https://` client ids and fetch their metadata. Default off:
    /// it makes this server fetch URLs chosen by anyone.
    pub enabled: bool,
    /// Hosts (`app.example.com`, `*.example.com`) documents are accepted
    /// from. Empty: any host not denied.
    pub allowed_domains: Vec<String>,
    /// Hosts never accepted; wins over `allowedDomains`.
    pub denied_domains: Vec<String>,
    /// Bounds on how long a fetched document is reused, whatever its
    /// `Cache-Control` says (seconds).
    pub cache_min_seconds: i64,
    pub cache_max_seconds: i64,
    /// Reuse time when the response has no `max-age`.
    pub cache_default_seconds: i64,
    /// Largest document accepted (512 to 65536 bytes).
    pub max_document_bytes: usize,
    /// Fetch timeout (100 to 30000 milliseconds).
    pub fetch_timeout_ms: u64,
}

impl Default for MetadataDocumentSettingsDocument {
    fn default() -> Self {
        let bounds = CacheBounds::default();
        MetadataDocumentSettingsDocument {
            enabled: false,
            allowed_domains: Vec::new(),
            denied_domains: Vec::new(),
            cache_min_seconds: bounds.min.num_seconds(),
            cache_max_seconds: bounds.max.num_seconds(),
            cache_default_seconds: bounds.default.num_seconds(),
            max_document_bytes: hekatekey_identity::cimd::DEFAULT_MAX_DOCUMENT_BYTES,
            fetch_timeout_ms: 5000,
        }
    }
}

/// Request objects (RFC 9101).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct RequestObjectSettingsDocument {
    /// Accept `request` (by value).
    pub by_value: bool,
    /// Accept `request_uri` (by reference; fetched only from the client's
    /// registered `request_uris`).
    pub by_reference: bool,
    /// Require every authorization request to be a signed request object
    /// (advertised as `require_signed_request_object`).
    pub require_signed: bool,
    /// Require `aud` in request objects.
    pub require_audience: bool,
    /// Refuse a request object whose `jti` was already used.
    pub reject_replayed_jti: bool,
    /// Fetch timeout for `request_uri` (100 to 30000 milliseconds).
    pub fetch_timeout_ms: u64,
    /// Largest request object fetched (1024 to 65536 bytes).
    pub max_bytes: usize,
}

impl Default for RequestObjectSettingsDocument {
    fn default() -> Self {
        RequestObjectSettingsDocument {
            by_value: true,
            by_reference: true,
            require_signed: false,
            require_audience: false,
            reject_replayed_jti: true,
            fetch_timeout_ms: 5000,
            max_bytes: 64 * 1024,
        }
    }
}

/// The `clients` member of the global settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ClientSettingsDocument {
    pub registration: RegistrationSettingsDocument,
    pub metadata_documents: MetadataDocumentSettingsDocument,
    pub request_objects: RequestObjectSettingsDocument,
    pub assertions: AssertionSettingsDocument,
}

/// Client assertions and JWT authorization grants (RFC 7523).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct AssertionSettingsDocument {
    /// How far in the future `exp` may be (60 to 86400 seconds); bounds
    /// how long a used `jti` is remembered.
    pub max_lifetime_seconds: i64,
    /// Fetch timeout for a `jwks_uri` (100 to 30000 milliseconds).
    pub jwks_fetch_timeout_ms: u64,
}

impl Default for AssertionSettingsDocument {
    fn default() -> Self {
        AssertionSettingsDocument {
            max_lifetime_seconds: 3600,
            jwks_fetch_timeout_ms: 5000,
        }
    }
}

/// A trusted issuer of JWT authorization grants for one organization
/// (RFC 7523 §2.1, and the ID-JAG profile).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct JwtBearerIssuerDocument {
    /// The assertion's `iss`, compared exactly.
    pub issuer: String,
    /// Its public keys inline (a JWK Set)...
    #[serde(default)]
    #[schema(value_type = Option<Object>)]
    pub jwks: Option<Value>,
    /// ...or where to fetch them (https).
    #[serde(default)]
    pub jwks_uri: Option<String>,
    /// Accepted algorithms. Default: every asymmetric one.
    #[serde(default)]
    pub algorithms: Vec<String>,
    /// Link an unknown `sub` to the member with the assertion's verified
    /// `email` (`email_verified: true`). Default true.
    #[serde(default = "yes")]
    pub link_by_email: bool,
    /// Clients of the organization allowed to present its assertions.
    /// Empty: any of the organization's clients registered for the grant.
    #[serde(default)]
    pub allowed_clients: Vec<String>,
    /// Accept Identity Assertion JWT Authorization Grants
    /// (`typ: oauth-id-jag+jwt`) from it. Default true.
    #[serde(default = "yes")]
    pub id_jag: bool,
}

fn yes() -> bool {
    true
}

// ── validation ───────────────────────────────────────────────────────────

fn domains(errors: &mut SettingsErrors, field: &str, patterns: &[String]) {
    for (index, pattern) in patterns.iter().enumerate() {
        if !DomainPolicy::valid_pattern(pattern) {
            errors.push(
                &format!("{field}[{index}]"),
                format!("`{pattern}` is not a host name or `*.domain` pattern"),
            );
        }
    }
}

impl ClientSettingsDocument {
    pub fn validate(&self, errors: &mut SettingsErrors) {
        let r = &self.registration;
        if RegistrationPolicy::parse(&r.policy).is_none() {
            errors.push(
                "clients.registration.policy",
                "must be `open`, `initial-access-token` or `disabled`",
            );
        }
        if r.secret_ttl_seconds != 0 {
            errors.range(
                "clients.registration.secretTtlSeconds",
                r.secret_ttl_seconds,
                3600,
                315_360_000,
            );
        }
        errors.range(
            "clients.registration.abandonedAfterDays",
            r.abandoned_after_days,
            0,
            3650,
        );
        errors.range(
            "clients.registration.initialAccessTokenTtlSeconds",
            r.initial_access_token_ttl_seconds,
            300,
            31_536_000,
        );
        errors.range(
            "clients.registration.rateLimit.maxRequests",
            i64::from(r.rate_limit.max_requests),
            1,
            100_000,
        );
        errors.range(
            "clients.registration.rateLimit.windowSeconds",
            r.rate_limit.window_seconds,
            1,
            86_400,
        );
        for (index, issuer) in r.software_statement_issuers.iter().enumerate() {
            let field = format!("clients.registration.softwareStatementIssuers[{index}]");
            if issuer.issuer.trim().is_empty() {
                errors.push(&field, "issuer must not be empty");
            }
            if let Err(e) = parse_public_jwk_set(&issuer.jwks) {
                errors.push(&field, format!("jwks: {e}"));
            }
        }
        let m = &self.metadata_documents;
        domains(
            errors,
            "clients.metadataDocuments.allowedDomains",
            &m.allowed_domains,
        );
        domains(
            errors,
            "clients.metadataDocuments.deniedDomains",
            &m.denied_domains,
        );
        errors.range(
            "clients.metadataDocuments.cacheMinSeconds",
            m.cache_min_seconds,
            0,
            86_400,
        );
        errors.range(
            "clients.metadataDocuments.cacheMaxSeconds",
            m.cache_max_seconds,
            m.cache_min_seconds.max(0),
            7 * 86_400,
        );
        errors.range(
            "clients.metadataDocuments.cacheDefaultSeconds",
            m.cache_default_seconds,
            0,
            7 * 86_400,
        );
        errors.range(
            "clients.metadataDocuments.maxDocumentBytes",
            m.max_document_bytes as i64,
            512,
            65_536,
        );
        errors.range(
            "clients.metadataDocuments.fetchTimeoutMs",
            m.fetch_timeout_ms as i64,
            100,
            30_000,
        );
        let o = &self.request_objects;
        errors.range(
            "clients.requestObjects.fetchTimeoutMs",
            o.fetch_timeout_ms as i64,
            100,
            30_000,
        );
        errors.range(
            "clients.requestObjects.maxBytes",
            o.max_bytes as i64,
            1024,
            65_536,
        );
        let a = &self.assertions;
        errors.range(
            "clients.assertions.maxLifetimeSeconds",
            a.max_lifetime_seconds,
            60,
            86_400,
        );
        errors.range(
            "clients.assertions.jwksFetchTimeoutMs",
            a.jwks_fetch_timeout_ms as i64,
            100,
            30_000,
        );
    }
}

/// Validate the organization overrides that concern clients.
pub fn validate_org_overrides(
    errors: &mut SettingsErrors,
    registration_policy: Option<&str>,
    allowed: Option<&[String]>,
    denied: Option<&[String]>,
    issuers: Option<&[JwtBearerIssuerDocument]>,
) {
    if let Some(policy) = registration_policy {
        if RegistrationPolicy::parse(policy).is_none() {
            errors.push(
                "registrationPolicy",
                "must be `open`, `initial-access-token` or `disabled`",
            );
        }
    }
    if let Some(allowed) = allowed {
        domains(errors, "metadataDocumentAllowedDomains", allowed);
    }
    if let Some(denied) = denied {
        domains(errors, "metadataDocumentDeniedDomains", denied);
    }
    for (index, issuer) in issuers.unwrap_or_default().iter().enumerate() {
        let field = format!("jwtBearerIssuers[{index}]");
        if issuer.issuer.trim().is_empty() {
            errors.push(&field, "issuer must not be empty");
        }
        match (&issuer.jwks, &issuer.jwks_uri) {
            (Some(jwks), None) => {
                if let Err(e) = parse_public_jwk_set(jwks) {
                    errors.push(&field, format!("jwks: {e}"));
                }
            }
            (None, Some(uri)) => {
                if !is_https_url(uri) {
                    errors.push(&field, "jwksUri must be an https URL");
                }
            }
            _ => errors.push(&field, "exactly one of jwks and jwksUri is required"),
        }
        for alg in &issuer.algorithms {
            if JwsAlgorithm::parse(alg).is_none_or(JwsAlgorithm::is_symmetric) {
                errors.push(
                    &field,
                    format!("`{alg}` is not a supported asymmetric algorithm"),
                );
            }
        }
    }
}

// ── runtime form ─────────────────────────────────────────────────────────

/// Keys of a trusted issuer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuerKeys {
    Inline(JwkSet),
    Remote(String),
}

/// A trusted JWT-bearer issuer, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedAssertionIssuer {
    pub issuer: String,
    pub keys: IssuerKeys,
    pub algorithms: Vec<JwsAlgorithm>,
    pub link_by_email: bool,
    pub allowed_clients: Vec<String>,
    pub id_jag: bool,
}

/// The client settings as the rest of the crate uses them (with an
/// organization's overrides applied, where it has them).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSettings {
    pub registration_policy: RegistrationPolicy,
    pub open_registration_organization: Option<Uuid>,
    pub allow_public_clients: bool,
    pub display_uris_on_redirect_host: bool,
    /// `None`: secrets never expire.
    pub secret_ttl: Option<Duration>,
    /// `None`: abandoned registrations are kept.
    pub abandoned_after: Option<Duration>,
    pub initial_access_token_ttl: Duration,
    pub registration_rate_limit: hekatekey_identity::rate_limit::RateLimitPolicy,
    pub require_software_statement: bool,
    pub software_statement_issuers: Vec<TrustedStatementIssuer>,
    pub metadata_documents_enabled: bool,
    pub metadata_document_domains: DomainPolicy,
    pub metadata_document_cache: CacheBounds,
    pub metadata_document_max_bytes: usize,
    pub metadata_document_timeout: std::time::Duration,
    pub request_by_value: bool,
    pub request_by_reference: bool,
    pub require_signed_request_object: bool,
    pub request_object_require_audience: bool,
    pub reject_replayed_request_objects: bool,
    pub request_object_timeout: std::time::Duration,
    pub request_object_max_bytes: usize,
    pub assertion_max_lifetime: Duration,
    pub jwks_fetch_timeout: std::time::Duration,
    /// Per organization only.
    pub jwt_bearer_issuers: Vec<TrustedAssertionIssuer>,
}

impl ClientSettingsDocument {
    /// The runtime form. Call on a validated document.
    pub fn to_effective(&self) -> ClientSettings {
        let r = &self.registration;
        let m = &self.metadata_documents;
        let o = &self.request_objects;
        ClientSettings {
            registration_policy: RegistrationPolicy::parse(&r.policy)
                .unwrap_or(RegistrationPolicy::InitialAccessToken),
            open_registration_organization: r.open_registration_organization,
            allow_public_clients: r.allow_public_clients,
            display_uris_on_redirect_host: r.display_uris_on_redirect_host,
            secret_ttl: (r.secret_ttl_seconds > 0).then(|| Duration::seconds(r.secret_ttl_seconds)),
            abandoned_after: (r.abandoned_after_days > 0)
                .then(|| Duration::days(r.abandoned_after_days)),
            initial_access_token_ttl: Duration::seconds(r.initial_access_token_ttl_seconds),
            registration_rate_limit: hekatekey_identity::rate_limit::RateLimitPolicy {
                max_requests: r.rate_limit.max_requests,
                window: Duration::seconds(r.rate_limit.window_seconds),
            },
            require_software_statement: r.require_software_statement,
            software_statement_issuers: r
                .software_statement_issuers
                .iter()
                .filter_map(|doc| {
                    Some(TrustedStatementIssuer {
                        issuer: doc.issuer.clone(),
                        keys: parse_public_jwk_set(&doc.jwks).ok()?,
                    })
                })
                .collect(),
            metadata_documents_enabled: m.enabled,
            metadata_document_domains: DomainPolicy {
                allowed: m.allowed_domains.clone(),
                denied: m.denied_domains.clone(),
            },
            metadata_document_cache: CacheBounds {
                min: Duration::seconds(m.cache_min_seconds),
                max: Duration::seconds(m.cache_max_seconds),
                default: Duration::seconds(m.cache_default_seconds),
            },
            metadata_document_max_bytes: m.max_document_bytes,
            metadata_document_timeout: std::time::Duration::from_millis(m.fetch_timeout_ms),
            request_by_value: o.by_value,
            request_by_reference: o.by_reference,
            require_signed_request_object: o.require_signed,
            request_object_require_audience: o.require_audience,
            reject_replayed_request_objects: o.reject_replayed_jti,
            request_object_timeout: std::time::Duration::from_millis(o.fetch_timeout_ms),
            request_object_max_bytes: o.max_bytes,
            assertion_max_lifetime: Duration::seconds(self.assertions.max_lifetime_seconds),
            jwks_fetch_timeout: std::time::Duration::from_millis(
                self.assertions.jwks_fetch_timeout_ms,
            ),
            jwt_bearer_issuers: Vec::new(),
        }
    }
}

/// Parse an organization's trusted issuers (validated documents).
pub fn trusted_issuers(docs: &[JwtBearerIssuerDocument]) -> Vec<TrustedAssertionIssuer> {
    docs.iter()
        .filter_map(|doc| {
            let keys = match (&doc.jwks, &doc.jwks_uri) {
                (Some(jwks), None) => IssuerKeys::Inline(parse_public_jwk_set(jwks).ok()?),
                (None, Some(uri)) => IssuerKeys::Remote(uri.clone()),
                _ => return None,
            };
            let algorithms = if doc.algorithms.is_empty() {
                JwsAlgorithm::ASYMMETRIC.to_vec()
            } else {
                parse_algorithms(&doc.algorithms)
                    .into_iter()
                    .filter(|alg| !alg.is_symmetric())
                    .collect()
            };
            Some(TrustedAssertionIssuer {
                issuer: doc.issuer.clone(),
                keys,
                algorithms,
                link_by_email: doc.link_by_email,
                allowed_clients: doc.allowed_clients.clone(),
                id_jag: doc.id_jag,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_defaults_are_valid_and_conservative() {
        let doc = ClientSettingsDocument::default();
        let mut errors = SettingsErrors::default();
        doc.validate(&mut errors);
        assert!(errors.0.is_empty(), "{errors}");
        let effective = doc.to_effective();
        assert_eq!(
            effective.registration_policy,
            RegistrationPolicy::InitialAccessToken
        );
        assert!(!effective.metadata_documents_enabled);
        assert_eq!(effective.secret_ttl, None);
        assert_eq!(effective.abandoned_after, Some(Duration::days(90)));
        assert_eq!(effective.metadata_document_max_bytes, 5 * 1024);
    }

    #[test]
    fn bad_values_are_reported() {
        let doc: ClientSettingsDocument = serde_json::from_value(json!({
            "registration": { "policy": "sometimes", "secretTtlSeconds": 5,
                              "softwareStatementIssuers": [{"issuer": "", "jwks": {}}] },
            "metadataDocuments": { "allowedDomains": ["https://x"], "maxDocumentBytes": 1 },
            "assertions": { "maxLifetimeSeconds": 1 }
        }))
        .unwrap();
        let mut errors = SettingsErrors::default();
        doc.validate(&mut errors);
        let fields: Vec<&str> = errors.0.iter().map(|v| v.field.as_str()).collect();
        for expected in [
            "clients.registration.policy",
            "clients.registration.secretTtlSeconds",
            "clients.registration.softwareStatementIssuers[0]",
            "clients.metadataDocuments.allowedDomains[0]",
            "clients.metadataDocuments.maxDocumentBytes",
            "clients.assertions.maxLifetimeSeconds",
        ] {
            assert!(fields.contains(&expected), "{expected} in {fields:?}");
        }
    }

    #[test]
    fn trusted_issuers_need_exactly_one_key_source() {
        let docs: Vec<JwtBearerIssuerDocument> = serde_json::from_value(json!([
            { "issuer": "https://a", "jwksUri": "https://a/jwks" },
            { "issuer": "https://b" },
            { "issuer": "https://c", "jwksUri": "http://c/jwks" },
            { "issuer": "https://d", "jwks": {"keys": []}, "algorithms": ["HS256"] }
        ]))
        .unwrap();
        let mut errors = SettingsErrors::default();
        validate_org_overrides(&mut errors, Some("nope"), None, None, Some(&docs));
        let fields: Vec<&str> = errors.0.iter().map(|v| v.field.as_str()).collect();
        assert!(fields.contains(&"registrationPolicy"));
        assert!(fields.contains(&"jwtBearerIssuers[1]"));
        assert!(fields.contains(&"jwtBearerIssuers[2]"));
        assert!(fields.contains(&"jwtBearerIssuers[3]"));
        assert!(!fields.contains(&"jwtBearerIssuers[0]"));
        let parsed = trusted_issuers(&docs[..1]);
        assert_eq!(parsed[0].keys, IssuerKeys::Remote("https://a/jwks".into()));
        assert!(parsed[0].link_by_email && parsed[0].id_jag);
        assert_eq!(parsed[0].algorithms, JwsAlgorithm::ASYMMETRIC.to_vec());
    }
}
