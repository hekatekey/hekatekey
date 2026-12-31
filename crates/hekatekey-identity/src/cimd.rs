//! OAuth Client ID Metadata Documents
//! (draft-ietf-oauth-client-id-metadata-document-02): a client whose
//! `client_id` is an `https` URL publishes its metadata AT that URL, and
//! the authorization server fetches it instead of requiring registration.
//!
//! This module is the pure half — what a fetched document and the URL
//! itself must satisfy, how long a document may be cached, and which hosts
//! an organization accepts. The fetching (SSRF-safe, no redirects, size
//! and time bounded) and the cache live in the server
//! (`hekatekey_server::clients::cimd`).
//!
//! - [`parse_client_id_url`] — §3: `https`, a path, no `.`/`..` segments, no
//!   fragment, no user info. Checked on the string as received, because a
//!   URL parser would silently normalize exactly what must be refused.
//! - [`validate_document`] — §4: `client_id` equal to the URL (simple
//!   string comparison), no shared-secret authentication, no secrets, only
//!   public keys, redirect URIs present; then the ordinary metadata rules
//!   ([`crate::oauth_client::validate_metadata`]). A document's
//!   `token_endpoint_auth_method` defaults to `none`: the RFC 7591 default,
//!   `client_secret_basic`, is forbidden here.
//! - [`cache_lifetime`] — §5.2: HTTP caching headers, within bounds.
//! - [`DomainPolicy`] — which hosts an organization accepts documents from.

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use uuid::Uuid;

use crate::oauth_client::{
    validate_metadata, ClientMetadata, ClientSource, OAuthClient, RegistrationError,
    RegistrationPolicy, TokenEndpointAuthMethod,
};

/// §8.7: the recommended cap on a document's size.
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 5 * 1024;

/// Why a client identifier URL or its document was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CimdError {
    #[error("the client identifier is not a valid client ID metadata document URL: {0}")]
    InvalidUrl(&'static str),
    #[error("the client ID metadata document is invalid: {0}")]
    InvalidDocument(String),
    #[error("client ID metadata documents from this host are not accepted")]
    HostNotAllowed,
    #[error("the client ID metadata document could not be fetched: {0}")]
    Fetch(String),
}

/// Whether `client_id` is meant as a metadata document URL (and so must
/// be handled by this module rather than looked up as a registered id).
pub fn is_metadata_document_client_id(client_id: &str) -> bool {
    client_id.starts_with("https://") || client_id.starts_with("http://")
}

/// A client identifier URL that passed [`parse_client_id_url`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdUrl {
    /// Exactly as received — the only form ever compared.
    pub raw: String,
    pub url: url::Url,
    /// The host, lowercase.
    pub host: String,
}

/// §3: validate a client identifier URL.
pub fn parse_client_id_url(raw: &str) -> Result<ClientIdUrl, CimdError> {
    let rest = raw
        .strip_prefix("https://")
        .ok_or(CimdError::InvalidUrl("it must use the https scheme"))?;
    if raw.contains('#') {
        return Err(CimdError::InvalidUrl("it must not contain a fragment"));
    }
    if raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(CimdError::InvalidUrl("it must not contain whitespace"));
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(at) => (&rest[..at], &rest[at..]),
        None => return Err(CimdError::InvalidUrl("it must contain a path")),
    };
    if authority.is_empty() {
        return Err(CimdError::InvalidUrl("it must name a host"));
    }
    if authority.contains('@') {
        return Err(CimdError::InvalidUrl(
            "it must not contain a username or password",
        ));
    }
    let path = path_and_query.split('?').next().unwrap_or_default();
    if path == "/" || path.is_empty() {
        return Err(CimdError::InvalidUrl("it must contain a path"));
    }
    if path.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().as_str(),
            "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
        )
    }) {
        return Err(CimdError::InvalidUrl(
            "it must not contain `.` or `..` path segments",
        ));
    }
    let url = url::Url::parse(raw).map_err(|_| CimdError::InvalidUrl("it is not a URL"))?;
    let host = url
        .host_str()
        .ok_or(CimdError::InvalidUrl("it must name a host"))?
        .to_ascii_lowercase();
    Ok(ClientIdUrl {
        raw: raw.to_string(),
        url,
        host,
    })
}

/// §4 / §4.1 / §4.2: validate a fetched document for `client_id`, and
/// build the client it describes. `policy` restricts authentication to
/// what a document may use (`none`, `private_key_jwt`).
pub fn validate_document(
    client_id: &ClientIdUrl,
    document: &Value,
    policy: &RegistrationPolicy,
    fetched_at: DateTime<Utc>,
) -> Result<OAuthClient, CimdError> {
    let object = document
        .as_object()
        .ok_or_else(|| CimdError::InvalidDocument("not a JSON object".into()))?;
    match object.get("client_id").and_then(Value::as_str) {
        Some(id) if id == client_id.raw => {}
        _ => {
            return Err(CimdError::InvalidDocument(
                "its client_id does not equal the URL it was fetched from".into(),
            ))
        }
    }
    for forbidden in ["client_secret", "client_secret_expires_at"] {
        if object.contains_key(forbidden) {
            return Err(CimdError::InvalidDocument(format!(
                "it must not contain {forbidden}"
            )));
        }
    }
    let mut metadata = ClientMetadata::from_json(document).map_err(invalid)?;
    let method = metadata
        .token_endpoint_auth_method
        .clone()
        .unwrap_or_else(|| "none".to_string());
    match TokenEndpointAuthMethod::parse(&method) {
        Some(TokenEndpointAuthMethod::None) | Some(TokenEndpointAuthMethod::PrivateKeyJwt) => {}
        Some(_) => {
            return Err(CimdError::InvalidDocument(format!(
                "token_endpoint_auth_method {method} relies on a shared secret"
            )))
        }
        None => {
            return Err(CimdError::InvalidDocument(format!(
                "token_endpoint_auth_method {method:?} is not supported"
            )))
        }
    }
    metadata.token_endpoint_auth_method = Some(method);
    if metadata.redirect_uris.is_empty() {
        return Err(CimdError::InvalidDocument(
            "it must list redirect_uris".into(),
        ));
    }
    // Intersect the deployment's allowed auth methods with what a metadata
    // document may use (`none`, `private_key_jwt`), and preserve
    // `allow_public_clients` so FAPI and strict policies cannot be bypassed.
    let auth_methods = policy
        .auth_methods
        .iter()
        .copied()
        .filter(|m| {
            matches!(
                m,
                TokenEndpointAuthMethod::None | TokenEndpointAuthMethod::PrivateKeyJwt
            )
        })
        .collect();
    let policy = RegistrationPolicy {
        auth_methods,
        ..policy.clone()
    };
    let metadata = validate_metadata(metadata, &policy).map_err(invalid)?;
    Ok(OAuthClient {
        client_id: client_id.raw.clone(),
        org_id: None::<Uuid>,
        metadata,
        source: ClientSource::MetadataDocument,
        enabled: true,
        created_at: fetched_at,
        updated_at: fetched_at,
        has_secret: false,
        secret_expires_at: None,
        last_used_at: None,
    })
}

fn invalid(e: RegistrationError) -> CimdError {
    CimdError::InvalidDocument(e.description)
}

/// Whether `content_type` is JSON: `application/json`, or a more specific
/// `application/<something>+json` (§4), parameters ignored.
pub fn is_json_content_type(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/json"
        || essence
            .strip_prefix("application/")
            .is_some_and(|sub| sub.ends_with("+json") && sub.len() > "+json".len())
}

/// Bounds on how long a fetched document is reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CacheBounds {
    pub min: Duration,
    pub max: Duration,
    /// When the response says nothing.
    pub default: Duration,
}

impl Default for CacheBounds {
    fn default() -> Self {
        CacheBounds {
            min: Duration::seconds(60),
            max: Duration::hours(24),
            default: Duration::minutes(15),
        }
    }
}

/// §5.2: how long a successfully validated document may be reused, from
/// its `Cache-Control` header: `no-store` or `no-cache` → not cached
/// (`None`); `max-age=N` → N; otherwise the default. The result is
/// clamped into the bounds (a very long `max-age` must not pin a document
/// the client has since changed; a zero one must not turn every request
/// into a fetch). Errors and invalid documents are never passed here.
pub fn cache_lifetime(cache_control: Option<&str>, bounds: &CacheBounds) -> Option<Duration> {
    let mut max_age = None;
    for directive in cache_control.unwrap_or_default().split(',') {
        let directive = directive.trim().to_ascii_lowercase();
        if directive == "no-store" || directive == "no-cache" {
            return None;
        }
        if let Some(seconds) = directive.strip_prefix("max-age=") {
            max_age = seconds.trim_matches('"').parse::<i64>().ok();
        }
    }
    let lifetime = max_age.map(Duration::seconds).unwrap_or(bounds.default);
    Some(lifetime.clamp(bounds.min, bounds.max))
}

/// Which hosts client ID metadata documents are accepted from. A pattern
/// is a host name (`app.example.com`, exact) or `*.example.com` (any
/// subdomain, not `example.com` itself). A denied match always wins; an
/// empty allow list allows every host not denied.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainPolicy {
    pub allowed: Vec<String>,
    pub denied: Vec<String>,
}

fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn host_matches(pattern: &str, host: &str) -> bool {
    let pattern = normalize_host(pattern);
    match pattern.strip_prefix("*.") {
        Some(suffix) => host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}")),
        None => pattern == host,
    }
}

impl DomainPolicy {
    pub fn permits(&self, host: &str) -> bool {
        let host = normalize_host(host);
        if self.denied.iter().any(|p| host_matches(p, &host)) {
            return false;
        }
        self.allowed.is_empty() || self.allowed.iter().any(|p| host_matches(p, &host))
    }

    /// Whether `pattern` is well formed (for settings validation).
    pub fn valid_pattern(pattern: &str) -> bool {
        let host = pattern.strip_prefix("*.").unwrap_or(pattern);
        !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // req: cimd-3-a, cimd-3-b, cimd-3-d, cimd-3-e, cimd-3-g, cimd-8.6-e
    #[test]
    fn client_identifier_urls_are_checked_as_received() {
        for good in [
            "https://app.example.com/client.json",
            "https://app.example.com:8443/oauth/metadata",
            "https://app.example.com/c?v=1",
        ] {
            assert!(parse_client_id_url(good).is_ok(), "{good}");
        }
        for bad in [
            "http://app.example.com/client.json",
            "javascript:alert(1)",
            "ftp://app.example.com/client.json",
            "https://user:pw@app.example.com/client.json",
            "https://user@app.example.com/client.json",
            "https://app.example.com",
            "https://app.example.com/",
            "https://app.example.com/a/../client.json",
            "https://app.example.com/./client.json",
            "https://app.example.com/a/%2e%2e/client.json",
            "https://app.example.com/client.json#frag",
            "https:///client.json",
            "https://app.example.com/cli ent.json",
        ] {
            assert!(parse_client_id_url(bad).is_err(), "{bad}");
        }
    }

    // req: cimd-3-c
    #[test]
    fn a_port_is_allowed() {
        let parsed = parse_client_id_url("https://App.Example.com:8443/c").unwrap();
        assert_eq!(parsed.host, "app.example.com");
        assert_eq!(parsed.raw, "https://App.Example.com:8443/c");
    }

    fn doc(id: &str) -> Value {
        json!({
            "client_id": id,
            "client_name": "Example",
            "redirect_uris": ["https://app.example.com/cb"],
        })
    }

    fn validated(id: &str, document: Value) -> Result<OAuthClient, CimdError> {
        validate_document(
            &parse_client_id_url(id).unwrap(),
            &document,
            &RegistrationPolicy::default(),
            Utc::now(),
        )
    }

    // req: cimd-4-a, cimd-3-h
    #[test]
    fn the_documents_client_id_must_equal_the_url_exactly() {
        let id = "https://app.example.com/client.json";
        let client = validated(id, doc(id)).unwrap();
        assert_eq!(client.client_id, id);
        assert_eq!(client.org_id, None);
        assert_eq!(client.source, ClientSource::MetadataDocument);
        // Default auth method in a document is `none`.
        assert_eq!(client.auth_method(), TokenEndpointAuthMethod::None);
        for other in [
            "https://app.example.com:443/client.json",
            "https://APP.example.com/client.json",
            "https://app.example.com/client.json/",
            "https://app.example.com/other.json",
        ] {
            assert!(validated(id, doc(other)).is_err(), "{other}");
        }
        let mut missing = doc(id);
        missing.as_object_mut().unwrap().remove("client_id");
        assert!(validated(id, missing).is_err());
    }

    // req: cimd-4.1-a, cimd-4.1-b
    #[test]
    fn documents_cannot_use_shared_secrets() {
        let id = "https://app.example.com/client.json";
        for method in [
            "client_secret_basic",
            "client_secret_post",
            "client_secret_jwt",
        ] {
            let mut d = doc(id);
            d["token_endpoint_auth_method"] = json!(method);
            assert!(validated(id, d).is_err(), "{method}");
        }
        for member in ["client_secret", "client_secret_expires_at"] {
            let mut d = doc(id);
            d[member] = json!("x");
            assert!(validated(id, d).is_err(), "{member}");
        }
    }

    // req: cimd-4.1-c, cimd-8.2-b
    #[test]
    fn documents_carry_only_public_keys_for_private_key_jwt() {
        let id = "https://app.example.com/client.json";
        let mut d = doc(id);
        d["token_endpoint_auth_method"] = json!("private_key_jwt");
        assert!(
            validated(id, d.clone()).is_err(),
            "private_key_jwt without keys"
        );
        d["jwks"] = json!({"keys": [{"kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}]});
        assert!(validated(id, d.clone()).is_err(), "private key material");
        d["jwks"]["keys"][0].as_object_mut().unwrap().remove("d");
        let client = validated(id, d).unwrap();
        assert_eq!(client.auth_method(), TokenEndpointAuthMethod::PrivateKeyJwt);
        assert!(client.inline_jwks().is_some());
    }

    #[test]
    fn validate_document_preserves_allow_public_clients_and_auth_methods() {
        let id = "https://app.example.com/client.json";
        let url = parse_client_id_url(id).unwrap();

        // When the deployment policy forbids public clients (e.g. FAPI 2.0),
        // a metadata document defaulting to `none` MUST be rejected.
        let strict_no_public = RegistrationPolicy {
            allow_public_clients: false,
            auth_methods: vec![TokenEndpointAuthMethod::PrivateKeyJwt],
            ..RegistrationPolicy::default()
        };
        assert!(validate_document(&url, &doc(id), &strict_no_public, Utc::now()).is_err());

        // `private_key_jwt` remains allowed when permitted by policy.
        let mut pkey_doc = doc(id);
        pkey_doc["token_endpoint_auth_method"] = json!("private_key_jwt");
        pkey_doc["jwks"] = json!({"keys": [{"kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]});
        assert!(validate_document(&url, &pkey_doc, &strict_no_public, Utc::now()).is_ok());

        // When policy excludes `private_key_jwt`, a document using it MUST be rejected.
        let no_pkey = RegistrationPolicy {
            auth_methods: vec![TokenEndpointAuthMethod::None],
            ..RegistrationPolicy::default()
        };
        assert!(validate_document(&url, &pkey_doc, &no_pkey, Utc::now()).is_err());
        assert!(validate_document(&url, &doc(id), &no_pkey, Utc::now()).is_ok());
    }

    // req: cimd-4.2-a
    #[test]
    fn documents_must_list_redirect_uris() {
        let id = "https://app.example.com/client.json";
        let mut d = doc(id);
        d.as_object_mut().unwrap().remove("redirect_uris");
        assert!(validated(id, d).is_err());
        let mut d = doc(id);
        d["redirect_uris"] = json!(["http://evil.example/cb"]);
        assert!(validated(id, d).is_err());
    }

    // req: cimd-4-c
    #[test]
    fn json_and_more_specific_json_content_types_are_accepted() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("application/json; charset=utf-8"));
        assert!(is_json_content_type("Application/JSON"));
        assert!(is_json_content_type("application/client-metadata+json"));
        assert!(!is_json_content_type("text/html"));
        assert!(!is_json_content_type("application/+json"));
        assert!(!is_json_content_type("text/json"));
    }

    // req: cimd-5.2-b, cimd-9.1-a
    #[test]
    fn cache_headers_are_respected_within_bounds() {
        let bounds = CacheBounds::default();
        assert_eq!(
            cache_lifetime(Some("public, max-age=600"), &bounds),
            Some(Duration::seconds(600))
        );
        assert_eq!(
            cache_lifetime(Some("max-age=5"), &bounds),
            Some(Duration::seconds(60))
        );
        assert_eq!(
            cache_lifetime(Some("max-age=99999999"), &bounds),
            Some(Duration::hours(24))
        );
        assert_eq!(cache_lifetime(Some("no-store"), &bounds), None);
        assert_eq!(cache_lifetime(Some("max-age=60, no-cache"), &bounds), None);
        assert_eq!(cache_lifetime(None, &bounds), Some(Duration::minutes(15)));
    }

    #[test]
    fn the_domain_policy_denies_first_then_allows() {
        let open = DomainPolicy::default();
        assert!(open.permits("anything.example"));
        let policy = DomainPolicy {
            allowed: vec!["*.example.com".into(), "partner.test".into()],
            denied: vec!["evil.example.com".into()],
        };
        assert!(policy.permits("app.example.com"));
        assert!(policy.permits("A.B.Example.com"));
        assert!(!policy.permits("example.com"));
        assert!(!policy.permits("evil.example.com"));
        assert!(!policy.permits("evil.example.com."));
        assert!(policy.permits("app.example.com."));
        let wild_deny = DomainPolicy {
            allowed: vec![],
            denied: vec!["*.example.com".into()],
        };
        assert!(!wild_deny.permits("sub.example.com."));
        assert!(!policy.permits("notexample.com"));
        assert!(policy.permits("partner.test"));
        assert!(!policy.permits("sub.partner.test"));
        assert!(DomainPolicy::valid_pattern("*.example.com"));
        assert!(DomainPolicy::valid_pattern("app.example.com"));
        assert!(!DomainPolicy::valid_pattern("*"));
        assert!(!DomainPolicy::valid_pattern("https://x"));
        assert!(!DomainPolicy::valid_pattern("a..b"));
    }
}
