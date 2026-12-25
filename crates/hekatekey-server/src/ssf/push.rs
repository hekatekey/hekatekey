//! Push delivery (RFC 8935): one HTTP POST of a SET to a receiver's
//! endpoint.
//!
//! The endpoint URL is chosen by the receiver, so this client is as careful
//! as the fetcher of client-supplied URLs (`crate::clients::fetch`):
//!
//! - **`https` only**, the server certificate checked against the host name
//!   (RFC 6125, by `rustls`/`webpki`) and the public Web PKI plus the CAs in
//!   `ssf.push.trustedCertificates` — never skipped.
//! - **No special-use destination** (loopback, private, link-local, cloud
//!   metadata, ...): an IP literal is checked before connecting, a host
//!   name is resolved once and refused if any address is special-use, and
//!   the connection goes to exactly the addresses checked. The only way
//!   around it is naming the host in `ssf.push.allowedPrivateHosts` — an
//!   operator decision, per host.
//! - **No redirects, no proxy**, a timeout for the whole exchange, and at
//!   most [`MAX_RESPONSE_BYTES`] of response read.
//!
//! The request is `POST` with `Content-Type: application/secevent+jwt`,
//! `Accept: application/json` and, when the receiver configured one, its
//! `authorization_header` as `Authorization` (SSF 1.0 §6.1.1).

use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hekatekey_identity::ssf::delivery::{classify_push_response, PushOutcome};
use hekatekey_identity::ssf::set::SET_MEDIA_TYPE;
use hekatekey_identity::ssrf::is_special_use;

use super::settings::SsfSettings;

/// Most of a receiver's response read (an RFC 8935 error body is tiny).
pub const MAX_RESPONSE_BYTES: usize = 16 * 1024;

#[derive(Debug)]
struct ForbiddenDestination;

impl std::fmt::Display for ForbiddenDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("forbidden destination")
    }
}

impl std::error::Error for ForbiddenDestination {}

/// Resolves push endpoint hosts, refusing special-use addresses except for
/// the operator's allowed hosts.
#[derive(Clone)]
struct PushResolver {
    allowed_private: Arc<HashSet<String>>,
}

impl reqwest::dns::Resolve for PushResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_ascii_lowercase();
        let allowed = self.allowed_private.contains(&host);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            if addrs.is_empty() {
                return Err("no addresses".into());
            }
            if !allowed && addrs.iter().any(|addr| is_special_use(addr.ip())) {
                return Err(
                    Box::new(ForbiddenDestination) as Box<dyn std::error::Error + Send + Sync>
                );
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// One configured push client.
pub struct PushClient {
    client: reqwest::Client,
    allowed_private: Arc<HashSet<String>>,
    timeout: Duration,
}

/// An HTTP client for URLs other parties chose (push endpoints, logout
/// endpoints) with the protections in the module doc comment: https only,
/// the certificate verified against the Web PKI plus `trusted_pems`, no
/// redirects, no proxy, and no special-use destination unless its host is
/// in `allowed_private`. Also returns that host set, for checking IP
/// literals with [`literal_refused`].
pub(crate) fn guarded_client(
    connect_timeout: Duration,
    trusted_pems: &[String],
    allowed_private_hosts: &[String],
) -> Result<(reqwest::Client, Arc<HashSet<String>>), String> {
    let allowed_private: Arc<HashSet<String>> = Arc::new(
        allowed_private_hosts
            .iter()
            .map(|host| host.to_ascii_lowercase())
            .collect(),
    );
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(PushResolver {
            allowed_private: allowed_private.clone(),
        }))
        .connect_timeout(connect_timeout)
        .user_agent(concat!("hekatekey/", env!("CARGO_PKG_VERSION")));
    for pem in trusted_pems {
        let certificate = reqwest::Certificate::from_pem(pem.as_bytes())
            .map_err(|e| format!("a trusted certificate does not parse: {e}"))?;
        builder = builder.add_root_certificate(certificate);
    }
    Ok((builder.build().map_err(|e| e.to_string())?, allowed_private))
}

/// Whether `url` names a special-use IP literal whose host the operator
/// did not allow (a host name is checked when it is resolved).
pub(crate) fn literal_refused(url: &url::Url, allowed_private: &HashSet<String>) -> bool {
    let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
    let literal: Option<IpAddr> = match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
        _ => None,
    };
    literal.is_some_and(is_special_use) && !allowed_private.contains(&host)
}

impl PushClient {
    /// A client for `settings` (the push part).
    pub fn build(settings: &SsfSettings) -> Result<Self, String> {
        let (client, allowed_private) = guarded_client(
            settings.push_timeout,
            &settings.push_trusted_certificates,
            &settings.push_allowed_private_hosts,
        )?;
        Ok(PushClient {
            client,
            allowed_private,
            timeout: settings.push_timeout,
        })
    }

    /// POST `set` to `url`. Never errors: every failure is an outcome.
    #[tracing::instrument(skip_all, name = "ssf.push.deliver")]
    pub async fn deliver(&self, url: &str, authorization: Option<&str>, set: &str) -> PushOutcome {
        let retry = |reason: &str| PushOutcome::Retry {
            reason: reason.to_string(),
            retry_after: None,
        };
        let Ok(parsed) = url::Url::parse(url) else {
            return PushOutcome::Rejected {
                reason: "the endpoint URL does not parse".into(),
            };
        };
        if parsed.scheme() != "https" {
            return PushOutcome::Rejected {
                reason: "the endpoint URL is not https".into(),
            };
        }
        if literal_refused(&parsed, &self.allowed_private) {
            return retry("the endpoint resolves to an address this server does not send to");
        }
        let mut request = crate::telemetry::inject_trace_headers(
            self.client
                .post(parsed)
                .header(reqwest::header::CONTENT_TYPE, SET_MEDIA_TYPE)
                .header(reqwest::header::ACCEPT, "application/json")
                .body(set.to_string()),
        );
        if let Some(authorization) = authorization {
            request = request.header(reqwest::header::AUTHORIZATION, authorization);
        }
        let exchange = async {
            let mut response = request.send().await?;
            let status = response.status().as_u16();
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok())
                .map(str::to_string);
            let mut body = Vec::new();
            while let Some(chunk) = response.chunk().await? {
                body.extend_from_slice(&chunk);
                if body.len() >= MAX_RESPONSE_BYTES {
                    body.truncate(MAX_RESPONSE_BYTES);
                    break;
                }
            }
            Ok::<_, reqwest::Error>((status, body, retry_after))
        };
        match tokio::time::timeout(self.timeout, exchange).await {
            Err(_) => retry("timed out"),
            Ok(Err(e)) => retry(&describe(&e)),
            Ok(Ok((status, body, retry_after))) => {
                classify_push_response(status, &body, retry_after.as_deref())
            }
        }
    }
}

/// A reqwest error, as far as it is safe and useful to record.
pub(crate) fn describe(e: &reqwest::Error) -> String {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if err.downcast_ref::<ForbiddenDestination>().is_some() {
            return "the endpoint resolves to an address this server does not send to".into();
        }
        source = err.source();
    }
    if e.is_connect() {
        // Includes TLS failures: an untrusted or mismatched certificate.
        "could not connect (DNS, TCP or TLS certificate verification)".into()
    } else if e.is_timeout() {
        "timed out".into()
    } else {
        "the request failed".into()
    }
}

/// The push client, rebuilt when the push settings change.
#[derive(Default)]
pub struct PushClients {
    current: Mutex<Option<(SsfSettings, Arc<PushClient>)>>,
}

impl PushClients {
    pub fn for_settings(&self, settings: &SsfSettings) -> Result<Arc<PushClient>, String> {
        let mut current = self.current.lock().expect("push client lock");
        if let Some((built_for, client)) = &*current {
            if built_for.push_timeout == settings.push_timeout
                && built_for.push_trusted_certificates == settings.push_trusted_certificates
                && built_for.push_allowed_private_hosts == settings.push_allowed_private_hosts
            {
                return Ok(client.clone());
            }
        }
        let client = Arc::new(PushClient::build(settings)?);
        *current = Some((settings.clone(), client.clone()));
        Ok(client)
    }
}
