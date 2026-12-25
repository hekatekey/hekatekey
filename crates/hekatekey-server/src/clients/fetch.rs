//! Fetching URLs that clients chose — client ID metadata documents,
//! `jwks_uri`s, `request_uri`s, `sector_identifier_uri`s, trusted issuers'
//! key sets — without letting a client turn this server into a proxy onto
//! its own network (server-side request forgery).
//!
//! [`SafeFetcher`] enforces, on every fetch:
//!
//! - **`https` only**, with the certificate checked against the host name
//!   (DNS-ID in the subjectAltName, never the Common Name: `rustls` and
//!   `webpki` implement RFC 6125 that way), and no proxy — not even one
//!   configured in the environment.
//! - **No special-use destination** (`hekatekey_identity::ssrf`): an IP
//!   literal is checked before connecting; a host name is resolved by
//!   [`GuardedResolver`], which refuses the name when ANY of its addresses
//!   is special-use and hands the connector exactly the addresses it
//!   checked. The connection therefore goes to a vetted address — a name
//!   that resolves to a public address when checked and to `127.0.0.1` a
//!   moment later (DNS rebinding) is never re-resolved in between.
//! - **No redirects**: a 3xx is returned as is, and every caller treats
//!   anything but 200 as an error.
//! - **A size cap and a timeout** for the whole exchange, body included.
//!
//! [`Fetcher`] is the seam: tests (and a deployment with an egress proxy of
//! its own) inject another implementation through
//! `HekatekeyState::with_fetcher`. The loopback exception exists only on
//! [`SafeFetcher::for_tests`], which no setting can reach.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hekatekey_identity::ssrf::is_special_use;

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
    #[error("the host name could not be resolved")]
    Resolve,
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

/// The resolver error that marks a refused destination, recognised again
/// in the error chain reqwest returns.
#[derive(Debug)]
struct ForbiddenDestination;

impl std::fmt::Display for ForbiddenDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("forbidden destination")
    }
}

impl std::error::Error for ForbiddenDestination {}

fn forbidden(ip: IpAddr, allow_loopback: bool) -> bool {
    !(allow_loopback && ip.to_canonical().is_loopback()) && is_special_use(ip)
}

/// Resolves names for [`SafeFetcher`]'s connector, refusing any name with a
/// special-use address (see the module doc comment).
#[derive(Debug, Clone, Copy)]
pub struct GuardedResolver {
    allow_loopback: bool,
}

impl GuardedResolver {
    /// A resolver refusing special-use addresses (with `allow_loopback`,
    /// except loopback — for tests only).
    pub fn new(allow_loopback: bool) -> Self {
        GuardedResolver { allow_loopback }
    }
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let allow_loopback = self.allow_loopback;
        let host = name.as_str().to_string();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err("no addresses".into());
            }
            if addrs
                .iter()
                .any(|addr| forbidden(addr.ip(), allow_loopback))
            {
                return Err(
                    Box::new(ForbiddenDestination) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// The production [`Fetcher`]. See the module doc comment.
pub struct SafeFetcher {
    client: reqwest::Client,
    allow_loopback: bool,
}

impl SafeFetcher {
    /// Trusting the public Web PKI roots; never loopback.
    pub fn new() -> Self {
        Self::build(None, false).expect("a default HTTP client always builds")
    }

    /// For tests only: trust `root_certificate_der` instead of the public
    /// roots, and optionally allow loopback destinations (the local test
    /// server). Never reachable from settings.
    #[doc(hidden)]
    pub fn for_tests(root_certificate_der: &[u8], allow_loopback: bool) -> Self {
        Self::build(Some(root_certificate_der), allow_loopback).expect("test client builds")
    }

    fn build(root: Option<&[u8]>, allow_loopback: bool) -> Result<Self, reqwest::Error> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut builder = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(GuardedResolver { allow_loopback }))
            .connect_timeout(Duration::from_secs(5))
            .user_agent(concat!("hekatekey/", env!("CARGO_PKG_VERSION")));
        if let Some(der) = root {
            builder = builder
                .tls_built_in_root_certs(false)
                .add_root_certificate(reqwest::Certificate::from_der(der)?);
        }
        Ok(SafeFetcher {
            client: builder.build()?,
            allow_loopback,
        })
    }
}

impl Default for SafeFetcher {
    fn default() -> Self {
        Self::new()
    }
}

fn classify(e: &reqwest::Error) -> FetchError {
    if e.is_timeout() {
        return FetchError::Timeout;
    }
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if err.downcast_ref::<ForbiddenDestination>().is_some() {
            return FetchError::ForbiddenAddress;
        }
        source = err.source();
    }
    if e.is_connect() {
        FetchError::Resolve
    } else {
        FetchError::Transport
    }
}

impl SafeFetcher {
    fn parse_and_check_literal(&self, raw: &str) -> Result<url::Url, FetchError> {
        let url = url::Url::parse(raw).map_err(|_| FetchError::NotHttps)?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(FetchError::NotHttps);
        }
        match url.host() {
            Some(url::Host::Ipv4(ip)) if forbidden(IpAddr::V4(ip), self.allow_loopback) => {
                return Err(FetchError::ForbiddenAddress)
            }
            Some(url::Host::Ipv6(ip)) if forbidden(IpAddr::V6(ip), self.allow_loopback) => {
                return Err(FetchError::ForbiddenAddress)
            }
            None => return Err(FetchError::NotHttps),
            _ => {}
        }
        Ok(url)
    }

    async fn read_bounded(
        request: reqwest::RequestBuilder,
        limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError> {
        let exchange = async {
            let request = crate::telemetry::inject_trace_headers(request);
            let mut response = request.send().await.map_err(|e| classify(&e))?;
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
            let status = response.status().as_u16();
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|e| classify(&e))? {
                body.extend_from_slice(&chunk);
                if body.len() > limits.max_bytes {
                    return Err(FetchError::TooLarge);
                }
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
    async fn get(&self, raw: &str, limits: FetchLimits) -> Result<FetchedResponse, FetchError> {
        let url = self.parse_and_check_literal(raw)?;
        let req = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json, */*;q=0.1");
        Self::read_bounded(req, limits).await
    }

    async fn check_url(&self, raw: &str) -> Result<(), FetchError> {
        let url = self.parse_and_check_literal(raw)?;
        if let Some(url::Host::Domain(host)) = url.host() {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, 443))
                .await
                .map_err(|_| FetchError::Resolve)?
                .collect();
            if addrs.is_empty() {
                return Err(FetchError::Resolve);
            }
            if addrs
                .iter()
                .any(|addr| forbidden(addr.ip(), self.allow_loopback))
            {
                return Err(FetchError::ForbiddenAddress);
            }
        }
        Ok(())
    }

    async fn get_with_bearer(
        &self,
        raw: &str,
        bearer: &str,
        limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError> {
        let url = self.parse_and_check_literal(raw)?;
        let req = self
            .client
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .bearer_auth(bearer);
        Self::read_bounded(req, limits).await
    }

    async fn post_form(
        &self,
        raw: &str,
        form: &[(String, String)],
        basic_auth: Option<(&str, &str)>,
        limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError> {
        let url = self.parse_and_check_literal(raw)?;
        let body = {
            let mut encoded = form_urlencoded::Serializer::new(String::new());
            for (k, v) in form {
                encoded.append_pair(k, v);
            }
            encoded.finish()
        };
        let mut req = self
            .client
            .post(url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(body);
        if let Some((user, pass)) = basic_auth {
            req = req.basic_auth(user, Some(pass));
        }
        Self::read_bounded(req, limits).await
    }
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
