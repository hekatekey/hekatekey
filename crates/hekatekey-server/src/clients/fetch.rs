//! Fetching URLs that clients chose — client ID metadata documents,
//! `jwks_uri`s, `request_uri`s, `sector_identifier_uri`s, trusted issuers'
//! key sets — without letting a client turn this server into a proxy onto
//! its own network (server-side request forgery).
//!
//! [`SafeFetcher`] sends through [`crate::outbound::Outbound`] — `https`
//! only, the certificate checked, no redirects (a 3xx is returned as is,
//! and every caller treats anything but 200 as an error), no special-use
//! destination the operator did not allow — and adds a size cap and a
//! timeout for the whole exchange, body included.
//!
//! [`Fetcher`] is the seam: tests (and a deployment with an egress path of
//! its own) inject another implementation through
//! `HekatekeyState::with_fetcher`.

use std::sync::{Arc, LazyLock};
use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::Semaphore;

use crate::outbound::{Outbound, OutboundError};

/// Process-wide cap on concurrent outbound HTTP fetches triggered by client
/// metadata, JWKS, request objects, or upstream discovery.
const MAX_CONCURRENT_FETCHES: usize = 64;

static OUTBOUND_FETCH_SEMAPHORE: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_FETCHES)));

/// Bounds for one fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FetchLimits {
    pub max_bytes: usize,
    pub timeout: Duration,
}

/// A response as the callers need it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchedResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub cache_control: Option<String>,
    pub body: Vec<u8>,
}

/// Why a fetch failed. The message is safe to show the client whose URL it
/// was (it names no internal address).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FetchError {
    #[error("only https URLs are fetched")]
    NotHttps,
    #[error("the URL resolves to an address this server does not fetch from")]
    ForbiddenAddress,
    #[error("the host could not be reached (DNS, TCP or TLS certificate verification)")]
    Connect,
    #[error("the response is larger than allowed")]
    TooLarge,
    #[error("the fetch timed out")]
    Timeout,
    #[error("the fetch failed")]
    Transport,
    #[error("the response status was {0}, not 200")]
    Status(u16),
    #[error("the response is not JSON")]
    NotJson,
}

/// Fetches a URL with [`FetchLimits`].
#[async_trait]
pub trait Fetcher: Send + Sync {
    async fn get(&self, url: &str, limits: FetchLimits) -> Result<FetchedResponse, FetchError>;

    /// Validate that `url` is `https` and does not resolve to a forbidden
    /// special-use address (used before redirecting to or storing an upstream
    /// endpoint URL).
    async fn check_url(&self, url: &str) -> Result<(), FetchError>;

    /// Syntactic SSRF check for a client-supplied outbound URL at registration
    /// or update time without performing DNS lookup.
    fn check_registration_url(&self, url: &str) -> Result<(), FetchError> {
        Outbound::default()
            .check_registration_url(url)
            .map_err(FetchError::from)
    }

    /// `GET` with an `Authorization: Bearer <token>` header (e.g. OIDC/OAuth2
    /// UserInfo endpoints).
    async fn get_with_bearer(
        &self,
        url: &str,
        bearer: &str,
        limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError>;

    /// `POST` an `application/x-www-form-urlencoded` body (e.g. upstream OAuth2
    /// token exchange), with optional HTTP Basic credentials.
    async fn post_form(
        &self,
        url: &str,
        form: &[(String, String)],
        basic_auth: Option<(&str, &str)>,
        limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError>;
}

impl From<OutboundError> for FetchError {
    fn from(e: OutboundError) -> Self {
        match e {
            OutboundError::NotHttps => FetchError::NotHttps,
            OutboundError::ForbiddenAddress => FetchError::ForbiddenAddress,
            OutboundError::Resolve | OutboundError::Connect => FetchError::Connect,
            OutboundError::Timeout => FetchError::Timeout,
            OutboundError::Transport => FetchError::Transport,
        }
    }
}

/// The production [`Fetcher`]. See the module doc comment.
pub struct SafeFetcher {
    outbound: Arc<Outbound>,
}

impl SafeFetcher {
    pub fn new(outbound: Arc<Outbound>) -> Self {
        SafeFetcher { outbound }
    }

    async fn exchange(
        &self,
        method: reqwest::Method,
        url: &str,
        limits: FetchLimits,
        prepare: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder + Send,
    ) -> Result<FetchedResponse, FetchError> {
        let exchange = async {
            let _permit = Arc::clone(&OUTBOUND_FETCH_SEMAPHORE)
                .acquire_owned()
                .await
                .map_err(|_| FetchError::Transport)?;
            let mut response = self.outbound.send(method, url, prepare).await?;
            if response
                .content_length()
                .is_some_and(|len| len > limits.max_bytes as u64)
            {
                return Err(FetchError::TooLarge);
            }
            let header = |name: reqwest::header::HeaderName| {
                response
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
            };
            let content_type = header(reqwest::header::CONTENT_TYPE);
            let cache_control = header(reqwest::header::CACHE_CONTROL);
            let encoding = header(reqwest::header::CONTENT_ENCODING);
            let status = response.status().as_u16();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(OutboundError::from)? {
                body.extend_from_slice(&chunk);
                if body.len() > limits.max_bytes {
                    return Err(FetchError::TooLarge);
                }
            }
            // Nothing here asks for it, but Stack Exchange always does it.
            if encoding.is_some_and(|e| e.trim().eq_ignore_ascii_case("gzip")) {
                body = gunzip(&body, limits.max_bytes)?;
            }
            Ok(FetchedResponse {
                status,
                content_type,
                cache_control,
                body,
            })
        };
        tokio::time::timeout(limits.timeout, exchange)
            .await
            .map_err(|_| FetchError::Timeout)?
    }
}

#[async_trait]
impl Fetcher for SafeFetcher {
    async fn get(&self, url: &str, limits: FetchLimits) -> Result<FetchedResponse, FetchError> {
        self.exchange(reqwest::Method::GET, url, limits, |request| {
            request.header(reqwest::header::ACCEPT, "application/json, */*;q=0.1")
        })
        .await
    }

    async fn check_url(&self, url: &str) -> Result<(), FetchError> {
        Ok(self.outbound.check(url).await?)
    }

    fn check_registration_url(&self, url: &str) -> Result<(), FetchError> {
        self.outbound
            .check_registration_url(url)
            .map_err(FetchError::from)
    }

    async fn get_with_bearer(
        &self,
        url: &str,
        bearer: &str,
        limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError> {
        self.exchange(reqwest::Method::GET, url, limits, |request| {
            request
                .header(reqwest::header::ACCEPT, "application/json")
                .bearer_auth(bearer)
        })
        .await
    }

    async fn post_form(
        &self,
        url: &str,
        form: &[(String, String)],
        basic_auth: Option<(&str, &str)>,
        limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError> {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        self.exchange(reqwest::Method::POST, url, limits, |request| {
            let request = request
                .header(reqwest::header::ACCEPT, "application/json")
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(body);
            match basic_auth {
                Some((user, password)) => request.basic_auth(user, Some(password)),
                None => request,
            }
        })
        .await
    }
}

/// `body` decompressed, up to `max` bytes of it.
fn gunzip(body: &[u8], max: usize) -> Result<Vec<u8>, FetchError> {
    use std::io::Read;
    let mut text = Vec::new();
    flate2::read::GzDecoder::new(body)
        .take(max as u64 + 1)
        .read_to_end(&mut text)
        .map_err(|_| FetchError::Transport)?;
    if text.len() > max {
        return Err(FetchError::TooLarge);
    }
    Ok(text)
}

/// Fetch a JSON document: 200, a JSON content type, a body that parses.
pub async fn get_json(
    fetcher: &dyn Fetcher,
    url: &str,
    limits: FetchLimits,
) -> Result<(serde_json::Value, FetchedResponse), FetchError> {
    let response = fetcher.get(url, limits).await?;
    if response.status != 200 {
        return Err(FetchError::Status(response.status));
    }
    if !response
        .content_type
        .as_deref()
        .is_some_and(hekatekey_identity::cimd::is_json_content_type)
    {
        return Err(FetchError::NotJson);
    }
    let value = serde_json::from_slice(&response.body).map_err(|_| FetchError::NotJson)?;
    Ok((value, response))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_compressed_body_is_no_larger_than_allowed_either() {
        use std::io::Write;
        let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        packed.write_all(&[b'a'; 10_000]).unwrap();
        let packed = packed.finish().unwrap();
        assert!(packed.len() < 1_000);
        assert_eq!(gunzip(&packed, 10_000).unwrap().len(), 10_000);
        assert_eq!(gunzip(&packed, 9_999), Err(FetchError::TooLarge));
        assert_eq!(gunzip(b"plain", 100), Err(FetchError::Transport));
    }
}
