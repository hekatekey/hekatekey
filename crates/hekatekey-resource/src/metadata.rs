//! OAuth 2.0 Protected Resource Metadata (RFC 9728): the document a
//! resource publishes at `/.well-known/oauth-protected-resource{path}` so a
//! client (an MCP client, typically) can find the authorization server and
//! the scopes and token types the resource accepts.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// The registered well-known suffix (RFC 9728 §3, §8.3).
pub const WELL_KNOWN_SUFFIX: &str = "/.well-known/oauth-protected-resource";

/// The metadata document. Empty lists and unset values are omitted when
/// serialized (RFC 9728 §3.2: parameters with zero values are left out).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ProtectedResourceMetadata {
    /// The resource identifier (RFC 9728 §2, REQUIRED).
    pub resource: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub authorization_servers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bearer_methods_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resource_signing_alg_values_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_documentation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_policy_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_tos_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dpop_signing_alg_values_supported: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dpop_bound_access_tokens_required: bool,
    /// RFC 9728 §2 (RFC 8705): this resource accepts access tokens bound
    /// to a TLS client certificate.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tls_client_certificate_bound_access_tokens: bool,
    /// Additional parameters (RFC 9728 §2 allows them).
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// Why a resource identifier or metadata document is unusable.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MetadataError {
    #[error("the resource identifier must be an absolute https URL without a fragment")]
    BadResource,
    #[error("{0} must be an https URL")]
    NotHttps(&'static str),
    #[error("resource_signing_alg_values_supported must not contain none")]
    NoneAlgorithm,
}

fn is_loopback_host(authority: &str) -> bool {
    if let Some(rest) = authority.strip_prefix('[') {
        let Some((host, tail)) = rest.split_once(']') else {
            return false;
        };
        if !tail.is_empty() {
            let Some(port) = tail.strip_prefix(':') else {
                return false;
            };
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
        }
        return host
            .parse::<std::net::Ipv6Addr>()
            .is_ok_and(|ip| ip.is_loopback());
    }
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    if port.is_some_and(|p| p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit())) {
        return false;
    }
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::Ipv4Addr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// `(scheme, authority, path-and-query)` of an absolute http(s) URL whose
/// scheme is `https`, or `http` on a loopback host (development only).
fn split_url(url: &str) -> Option<(&str, &str, &str)> {
    if url.contains('#') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(at);
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let secure = scheme.eq_ignore_ascii_case("https")
        || (scheme.eq_ignore_ascii_case("http") && is_loopback_host(authority));
    secure.then_some((scheme, authority, tail))
}

/// Whether `url` is an acceptable resource identifier: an absolute `https`
/// URL (or `http` on a loopback host, for development) without a fragment.
pub fn is_valid_resource(url: &str) -> bool {
    split_url(url).is_some()
}

/// The path at which a resource's metadata is served (RFC 9728 §3.1): the
/// well-known suffix inserted between the authority and the resource's path
/// (terminating slash removed) and query.
pub fn well_known_path(resource: &str) -> Result<String, MetadataError> {
    let (_, _, tail) = split_url(resource).ok_or(MetadataError::BadResource)?;
    let (path, query) = match tail.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (tail, None),
    };
    let path = path.trim_end_matches('/');
    Ok(match query {
        Some(query) => format!("{WELL_KNOWN_SUFFIX}{path}?{query}"),
        None => format!("{WELL_KNOWN_SUFFIX}{path}"),
    })
}

/// The absolute URL of a resource's metadata document — what
/// `resource_metadata` in a challenge points to.
pub fn well_known_url(resource: &str) -> Result<String, MetadataError> {
    let (scheme, authority, _) = split_url(resource).ok_or(MetadataError::BadResource)?;
    Ok(format!(
        "{}://{}{}",
        scheme.to_ascii_lowercase(),
        authority,
        well_known_path(resource)?
    ))
}

impl ProtectedResourceMetadata {
    /// A document for `resource` with nothing else set.
    pub fn new(resource: impl Into<String>) -> Self {
        ProtectedResourceMetadata {
            resource: resource.into(),
            ..Default::default()
        }
    }

    /// The rules RFC 9728 §2 puts on the values.
    pub fn validate(&self) -> Result<(), MetadataError> {
        if !is_valid_resource(&self.resource) {
            return Err(MetadataError::BadResource);
        }
        if let Some(jwks_uri) = &self.jwks_uri {
            if split_url(jwks_uri).is_none() {
                return Err(MetadataError::NotHttps("jwks_uri"));
            }
        }
        if self
            .resource_signing_alg_values_supported
            .iter()
            .any(|alg| alg.eq_ignore_ascii_case("none"))
        {
            return Err(MetadataError::NoneAlgorithm);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // req: rfc9728-3-a, rfc9728-3-b, rfc9728-3.1-b
    #[test]
    fn the_well_known_suffix_goes_between_host_and_path() {
        assert_eq!(
            well_known_path("https://resource.example.com").unwrap(),
            "/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            well_known_path("https://resource.example.com/").unwrap(),
            "/.well-known/oauth-protected-resource"
        );
        assert_eq!(
            well_known_path("https://resource.example.com/resource1/").unwrap(),
            "/.well-known/oauth-protected-resource/resource1"
        );
        assert_eq!(
            well_known_path("https://r.example.com/a/b?tenant=1").unwrap(),
            "/.well-known/oauth-protected-resource/a/b?tenant=1"
        );
        assert_eq!(
            well_known_url("https://resource.example.com/mcp").unwrap(),
            "https://resource.example.com/.well-known/oauth-protected-resource/mcp"
        );
    }

    // req: rfc9728-1.2-a
    #[test]
    fn resource_identifiers_are_https_without_fragment() {
        assert!(is_valid_resource("https://api.example.com/mcp"));
        assert!(
            is_valid_resource("http://127.0.0.1:8080/mcp"),
            "loopback, for development"
        );
        assert!(is_valid_resource("http://[::1]:8080/mcp"));
        assert!(is_valid_resource("http://localhost/mcp"));
        assert!(!is_valid_resource("http://127.example.com/mcp"));
        assert!(!is_valid_resource("http://[::1/mcp"));
        assert!(!is_valid_resource("http://api.example.com/mcp"));
        assert!(!is_valid_resource("https://api.example.com/mcp#frag"));
        assert!(!is_valid_resource("api.example.com/mcp"));
        assert!(!is_valid_resource("https://user@api.example.com/"));
    }

    // req: rfc9728-2-a, rfc9728-3.2-b, rfc9728-2-e, rfc9728-2-h
    #[test]
    fn empty_values_are_omitted_and_resource_is_always_present() {
        let bare = serde_json::to_value(ProtectedResourceMetadata::new("https://api.example.com"))
            .unwrap();
        assert_eq!(bare, json!({ "resource": "https://api.example.com" }));
        let full = ProtectedResourceMetadata {
            authorization_servers: vec!["https://id.example.com".into()],
            scopes_supported: vec!["tools:call".into()],
            bearer_methods_supported: vec!["header".into()],
            resource_name: Some("Example".into()),
            dpop_signing_alg_values_supported: vec!["ES256".into()],
            dpop_bound_access_tokens_required: true,
            ..ProtectedResourceMetadata::new("https://api.example.com")
        };
        let json = serde_json::to_value(&full).unwrap();
        assert_eq!(json["scopes_supported"], json!(["tools:call"]));
        assert_eq!(json["dpop_bound_access_tokens_required"], json!(true));
        assert!(json.get("jwks_uri").is_none());
        full.validate().unwrap();
    }

    // req: rfc9728-2-c, rfc9728-2-g
    #[test]
    fn jwks_uri_must_be_https_and_none_is_not_a_signing_algorithm() {
        let mut doc = ProtectedResourceMetadata::new("https://api.example.com");
        doc.jwks_uri = Some("http://api.example.com/jwks".into());
        assert_eq!(doc.validate(), Err(MetadataError::NotHttps("jwks_uri")));
        doc.jwks_uri = Some("https://api.example.com/jwks".into());
        doc.resource_signing_alg_values_supported = vec!["ES256".into(), "none".into()];
        assert_eq!(doc.validate(), Err(MetadataError::NoneAlgorithm));
    }
}
