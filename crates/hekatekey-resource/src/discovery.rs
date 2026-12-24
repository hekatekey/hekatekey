//! Finding and caching what a resource needs from the authorization server:
//! its RFC 8414 metadata and its JWKS.
//!
//! - The metadata is read from `/.well-known/oauth-authorization-server`
//!   with RFC 8414 §3.1 path insertion, and refused unless its `issuer` is
//!   exactly the configured issuer (§3.3) — a document served for another
//!   issuer must never decide which keys are trusted.
//! - The JWKS is cached for its `Cache-Control: max-age`, bounded to
//!   between 30 seconds and one hour (5 minutes when absent). A token with
//!   an unknown `kid` forces one refetch, at most once per 10 seconds, so
//!   a rotated key is picked up at once and a stream of made-up `kid`s does
//!   not become a stream of fetches.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::jose::JwkSet;

const METADATA_CACHE: Duration = Duration::from_secs(3600);
const JWKS_DEFAULT_CACHE: Duration = Duration::from_secs(300);
const JWKS_MIN_CACHE: Duration = Duration::from_secs(30);
const JWKS_MAX_CACHE: Duration = Duration::from_secs(3600);
const FORCED_REFETCH_INTERVAL: Duration = Duration::from_secs(10);
/// Largest metadata or JWKS document read.
const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Why the authorization server's documents could not be used.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DiscoveryError {
    #[error("fetching {0} failed")]
    Fetch(String),
    #[error("the document at {0} is not valid")]
    Invalid(String),
    #[error("the metadata names issuer {found}, not {expected}")]
    IssuerMismatch { expected: String, found: String },
    #[error("the metadata has no {0}")]
    Missing(&'static str),
}

/// The RFC 8414 metadata a resource uses.
#[derive(Clone, Debug)]
pub struct AuthorizationServerMetadata {
    pub issuer: String,
    pub jwks_uri: Option<String>,
    pub introspection_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    /// Every member as served.
    pub document: Map<String, Value>,
}

/// RFC 8414 §3.1: the metadata URL of `issuer`, with the well-known suffix
/// inserted between the authority and the issuer's path.
pub fn metadata_url(issuer: &str) -> String {
    let issuer = issuer.trim_end_matches('/');
    match issuer.split_once("://") {
        Some((scheme, rest)) => match rest.find('/') {
            Some(at) => format!(
                "{scheme}://{}/.well-known/oauth-authorization-server{}",
                &rest[..at],
                &rest[at..]
            ),
            None => format!("{scheme}://{rest}/.well-known/oauth-authorization-server"),
        },
        None => format!("{issuer}/.well-known/oauth-authorization-server"),
    }
}

#[derive(Default)]
struct Cache {
    metadata: Option<(Arc<AuthorizationServerMetadata>, Instant)>,
    jwks: Option<(Arc<JwkSet>, Instant, Duration)>,
    last_forced: Option<Instant>,
}

/// One authorization server's documents, fetched on demand and cached.
pub struct Discovery {
    issuer: String,
    jwks_uri: Option<String>,
    http: reqwest::Client,
    cache: Mutex<Cache>,
}

fn max_age(headers: &reqwest::header::HeaderMap) -> Option<Duration> {
    let value = headers.get(reqwest::header::CACHE_CONTROL)?.to_str().ok()?;
    value.split(',').find_map(|directive| {
        let (name, value) = directive.trim().split_once('=')?;
        name.eq_ignore_ascii_case("max-age")
            .then(|| value.trim().parse::<u64>().ok().map(Duration::from_secs))
            .flatten()
    })
}

pub(crate) async fn fetch_json(
    http: &reqwest::Client,
    url: &str,
) -> Result<(Value, reqwest::header::HeaderMap), DiscoveryError> {
    let response = http
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| DiscoveryError::Fetch(url.to_string()))?;
    if !response.status().is_success() {
        return Err(DiscoveryError::Fetch(url.to_string()));
    }
    let headers = response.headers().clone();
    let bytes = response
        .bytes()
        .await
        .map_err(|_| DiscoveryError::Fetch(url.to_string()))?;
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(DiscoveryError::Invalid(url.to_string()));
    }
    let value =
        serde_json::from_slice(&bytes).map_err(|_| DiscoveryError::Invalid(url.to_string()))?;
    Ok((value, headers))
}

impl Discovery {
    /// Documents of `issuer`, fetched with `http`.
    pub fn new(issuer: impl Into<String>, http: reqwest::Client) -> Self {
        Discovery {
            issuer: issuer.into().trim_end_matches('/').to_string(),
            jwks_uri: None,
            http,
            cache: Mutex::new(Cache::default()),
        }
    }

    /// Use this JWKS URL instead of the metadata's `jwks_uri`.
    pub fn with_jwks_uri(mut self, jwks_uri: impl Into<String>) -> Self {
        self.jwks_uri = Some(jwks_uri.into());
        self
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The metadata document, cached for an hour.
    pub async fn metadata(&self) -> Result<Arc<AuthorizationServerMetadata>, DiscoveryError> {
        if let Some((metadata, at)) = &self.cache.lock().expect("discovery cache").metadata {
            if at.elapsed() < METADATA_CACHE {
                return Ok(metadata.clone());
            }
        }
        let url = metadata_url(&self.issuer);
        let (value, _) = fetch_json(&self.http, &url).await?;
        let Value::Object(document) = value else {
            return Err(DiscoveryError::Invalid(url));
        };
        let get = |name: &str| {
            document
                .get(name)
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let issuer = get("issuer").ok_or(DiscoveryError::Missing("issuer"))?;
        if issuer != self.issuer {
            return Err(DiscoveryError::IssuerMismatch {
                expected: self.issuer.clone(),
                found: issuer,
            });
        }
        let metadata = Arc::new(AuthorizationServerMetadata {
            jwks_uri: get("jwks_uri"),
            introspection_endpoint: get("introspection_endpoint"),
            token_endpoint: get("token_endpoint"),
            issuer,
            document,
        });
        self.cache.lock().expect("discovery cache").metadata =
            Some((metadata.clone(), Instant::now()));
        Ok(metadata)
    }

    /// The key set. `refetch` asks for a fresh copy (after an unknown
    /// `kid`); it is honored at most once per 10 seconds.
    pub async fn jwks(&self, refetch: bool) -> Result<Arc<JwkSet>, DiscoveryError> {
        {
            let mut cache = self.cache.lock().expect("discovery cache");
            let throttled = cache
                .last_forced
                .is_some_and(|at| at.elapsed() < FORCED_REFETCH_INTERVAL);
            if let Some((jwks, at, ttl)) = &cache.jwks {
                if at.elapsed() < *ttl && (!refetch || throttled) {
                    return Ok(jwks.clone());
                }
            }
            if refetch {
                cache.last_forced = Some(Instant::now());
            }
        }
        let url = match &self.jwks_uri {
            Some(url) => url.clone(),
            None => self
                .metadata()
                .await?
                .jwks_uri
                .clone()
                .ok_or(DiscoveryError::Missing("jwks_uri"))?,
        };
        let (value, headers) = fetch_json(&self.http, &url).await?;
        let jwks = Arc::new(
            crate::jose::parse_public_jwk_set(&value).map_err(|_| DiscoveryError::Invalid(url))?,
        );
        let ttl = max_age(&headers)
            .unwrap_or(JWKS_DEFAULT_CACHE)
            .clamp(JWKS_MIN_CACHE, JWKS_MAX_CACHE);
        self.cache.lock().expect("discovery cache").jwks =
            Some((jwks.clone(), Instant::now(), ttl));
        Ok(jwks)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_urls_use_path_insertion() {
        assert_eq!(
            metadata_url("https://id.example.com"),
            "https://id.example.com/.well-known/oauth-authorization-server"
        );
        assert_eq!(
            metadata_url("https://id.example.com/tenant/"),
            "https://id.example.com/.well-known/oauth-authorization-server/tenant"
        );
    }

    #[test]
    fn cache_control_max_age_is_read() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::CACHE_CONTROL,
            "public, max-age=120".parse().unwrap(),
        );
        assert_eq!(max_age(&headers), Some(Duration::from_secs(120)));
        headers.insert(reqwest::header::CACHE_CONTROL, "no-store".parse().unwrap());
        assert_eq!(max_age(&headers), None);
    }
}
