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
//!   not become a stream of fetches. One fetch runs at a time: who needs the
//!   keys meanwhile waits for its outcome, success or failure.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::jose::JwkSet;

const METADATA_CACHE: Duration = Duration::from_secs(3600);
const JWKS_DEFAULT_CACHE: Duration = Duration::from_secs(300);
const JWKS_MIN_CACHE: Duration = Duration::from_secs(30);
const JWKS_MAX_CACHE: Duration = Duration::from_secs(3600);
const FORCED_REFETCH_INTERVAL: Duration = Duration::from_secs(10);
/// Largest metadata or JWKS document read; nothing past it is waited for.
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
    /// Why and when the last fetch failed; `None` once one succeeds.
    failed: Option<(DiscoveryError, Instant)>,
}

impl Cache {
    /// The answer to a request for the keys made at `asked`, unless it
    /// takes a fetch.
    fn answer(&self, refetch: bool, asked: Instant) -> Option<Result<Arc<JwkSet>, DiscoveryError>> {
        let throttled = self
            .last_forced
            .is_some_and(|at| at.elapsed() < FORCED_REFETCH_INTERVAL);
        if let Some((error, at)) = &self.failed {
            if *at >= asked || (refetch && throttled) {
                return Some(Err(error.clone()));
            }
        }
        let (jwks, at, ttl) = self.jwks.as_ref()?;
        let answers = *at >= asked || (at.elapsed() < *ttl && (!refetch || throttled));
        answers.then(|| Ok(jwks.clone()))
    }
}

/// One authorization server's documents, fetched on demand and cached.
pub struct Discovery {
    issuer: String,
    jwks_uri: Option<String>,
    http: reqwest::Client,
    cache: Mutex<Cache>,
    /// Held while the keys are fetched.
    fetching: tokio::sync::Mutex<()>,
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
    let failed = |_| DiscoveryError::Fetch(url.to_string());
    let invalid = || DiscoveryError::Invalid(url.to_string());
    let mut response = http
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(failed)?;
    if !response.status().is_success() {
        return Err(DiscoveryError::Fetch(url.to_string()));
    }
    let headers = response.headers().clone();
    if response
        .content_length()
        .is_some_and(|length| length > MAX_DOCUMENT_BYTES as u64)
    {
        return Err(invalid());
    }
    let mut document = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(failed)? {
        if document.len() + chunk.len() > MAX_DOCUMENT_BYTES {
            return Err(invalid());
        }
        document.extend_from_slice(&chunk);
    }
    let value = serde_json::from_slice(&document).map_err(|_| invalid())?;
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
            fetching: tokio::sync::Mutex::new(()),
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
    /// `kid`); it is honored at most once per 10 seconds, and answers with
    /// the error when that one copy could not be had.
    pub async fn jwks(&self, refetch: bool) -> Result<Arc<JwkSet>, DiscoveryError> {
        let asked = Instant::now();
        let known = || {
            let cache = self.cache.lock().expect("discovery cache");
            cache.answer(refetch, asked)
        };
        if let Some(answer) = known() {
            return answer;
        }
        let _fetching = self.fetching.lock().await;
        if let Some(answer) = known() {
            return answer;
        }
        let fetched = self.fetch_jwks().await;
        let mut cache = self.cache.lock().expect("discovery cache");
        if refetch {
            cache.last_forced = Some(Instant::now());
        }
        match fetched {
            Ok((jwks, ttl)) => {
                cache.jwks = Some((jwks.clone(), Instant::now(), ttl));
                cache.failed = None;
                Ok(jwks)
            }
            Err(error) => {
                cache.failed = Some((error.clone(), Instant::now()));
                Err(error)
            }
        }
    }

    async fn fetch_jwks(&self) -> Result<(Arc<JwkSet>, Duration), DiscoveryError> {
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
        Ok((jwks, ttl))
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

    /// Serves `answer(n)` to the nth request, each after a moment.
    async fn serving(
        answer: impl Fn(usize) -> String + Send + 'static,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = Arc::new(AtomicUsize::new(0));
        let count = served.clone();
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let body = answer(count.fetch_add(1, Ordering::SeqCst));
                tokio::spawn(async move {
                    let mut request = [0; 4096];
                    let _ = socket.read(&mut request).await;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let _ = socket.write_all(body.as_bytes()).await;
                });
            }
        });
        (base, served)
    }

    fn keys(kids: &[&str]) -> String {
        let keys: Vec<Value> = kids
            .iter()
            .map(|kid| {
                let mut jwk = crate::jose::test_keys::EcKey::generate().public_jwk();
                jwk["kid"] = Value::from(*kid);
                jwk
            })
            .collect();
        let body = serde_json::json!({ "keys": keys }).to_string();
        format!(
            "HTTP/1.1 200 OK\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        )
    }

    fn unavailable() -> String {
        "HTTP/1.1 500 Down\r\nconnection: close\r\ncontent-length: 0\r\n\r\n".to_string()
    }

    fn discovery(base: &str) -> Discovery {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        Discovery::new(base, reqwest::Client::new()).with_jwks_uri(format!("{base}/jwks"))
    }

    #[tokio::test]
    async fn everyone_who_asks_for_new_keys_gets_them() {
        let (base, served) = serving(|n| match n {
            0 => keys(&["old"]),
            _ => keys(&["old", "new"]),
        })
        .await;
        let discovery = discovery(&base);
        assert_eq!(discovery.jwks(false).await.unwrap().keys.len(), 1);
        let (a, b, c) = tokio::join!(
            discovery.jwks(true),
            discovery.jwks(true),
            discovery.jwks(true)
        );
        for jwks in [a, b, c] {
            assert_eq!(jwks.unwrap().keys.len(), 2);
        }
        assert_eq!(discovery.jwks(true).await.unwrap().keys.len(), 2);
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn keys_newer_than_the_question_answer_it() {
        let (base, served) = serving(|_| keys(&["a"])).await;
        let discovery = discovery(&base);
        let (first, refetched) = tokio::join!(discovery.jwks(false), discovery.jwks(true));
        assert!(first.is_ok() && refetched.is_ok());
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_refetch_too_soon_waits_for_no_other() {
        let (base, _) = serving(|_| keys(&["a"])).await;
        let discovery = discovery(&base);
        discovery.jwks(true).await.unwrap();
        let _fetching = discovery.fetching.lock().await;
        let answer = tokio::time::timeout(Duration::from_secs(5), discovery.jwks(true));
        answer.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_failed_refetch_is_an_error_for_everyone_who_asked() {
        let (base, served) = serving(|n| match n {
            0 => keys(&["old"]),
            _ => unavailable(),
        })
        .await;
        let discovery = discovery(&base);
        discovery.jwks(false).await.unwrap();
        let (a, b) = tokio::join!(discovery.jwks(true), discovery.jwks(true));
        assert!(a.is_err() && b.is_err());
        assert!(discovery.jwks(true).await.is_err());
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 2);
        // The keys there are still verify what they signed.
        assert_eq!(discovery.jwks(false).await.unwrap().keys.len(), 1);
    }

    #[tokio::test]
    async fn an_abandoned_refetch_does_not_count() {
        let (base, _) = serving(|n| match n {
            0 => keys(&["old"]),
            _ => keys(&["old", "new"]),
        })
        .await;
        let discovery = discovery(&base);
        discovery.jwks(false).await.unwrap();
        let abandoned = tokio::time::timeout(Duration::from_millis(20), discovery.jwks(true));
        assert!(abandoned.await.is_err());
        assert_eq!(discovery.jwks(true).await.unwrap().keys.len(), 2);
    }

    /// Fetches from a server that sends `answer` and keeps the connection.
    async fn fetched(answer: String) -> Result<Value, DiscoveryError> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/jwks", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = socket.read(&mut request).await;
            let _ = socket.write_all(answer.as_bytes()).await;
            std::future::pending::<()>().await;
        });
        let http = reqwest::Client::new();
        let fetching = fetch_json(&http, &url);
        tokio::time::timeout(Duration::from_secs(5), fetching)
            .await
            .expect("answered without the rest of the document")
            .map(|(value, _)| value)
    }

    #[tokio::test]
    async fn a_document_of_the_largest_size_is_read() {
        let document = "{}".to_string() + &" ".repeat(MAX_DOCUMENT_BYTES - 2);
        let answer = format!("HTTP/1.1 200 OK\r\ncontent-length: {MAX_DOCUMENT_BYTES}\r\n\r\n");
        assert_eq!(fetched(answer + &document).await, Ok(serde_json::json!({})));
    }

    #[tokio::test]
    async fn a_document_that_says_it_is_too_large_is_not_read() {
        let answer = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n",
            MAX_DOCUMENT_BYTES + 1
        );
        assert!(matches!(
            fetched(answer).await,
            Err(DiscoveryError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn a_document_is_read_no_further_than_the_limit() {
        let document = " ".repeat(MAX_DOCUMENT_BYTES + 1);
        assert!(matches!(
            fetched(format!("HTTP/1.1 200 OK\r\n\r\n{document}")).await,
            Err(DiscoveryError::Invalid(_))
        ));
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
