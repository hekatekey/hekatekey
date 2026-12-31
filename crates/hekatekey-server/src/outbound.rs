//! Every connection this server opens to another one: which certificate
//! authorities it trusts, which private destinations it may reach, and
//! whether it goes through a proxy. The operator decides all three where
//! the process is started (`[outbound]` in `hekatekey.toml`); no route and
//! no stored setting reaches them, so no administrator can widen them.
//!
//! Two kinds of URL are told apart:
//!
//! - **Chosen by other parties** ([`Outbound::send`], [`Outbound::check`]):
//!   client metadata documents, `jwks_uri`s, `request_uri`s, identity
//!   providers, push receivers, logout and CIBA notification endpoints.
//!   `https` only, no redirects, and no special-use destination
//!   (`hekatekey_identity::ssrf`) but those in [`PrivateHosts`].
//! - **Chosen by the operator** ([`Outbound::operator_request`]): the
//!   telemetry collector, the breached-password service. Any address.
//!
//! The mail server of an organization ([`Outbound::smtp_addresses`]) is under
//! the rules of the first kind, without the proxies.
//!
//! LDAP directories ([`Outbound::connect`], [`Outbound::connector`]) are
//! chosen by an organization's administrators: the same address rule, always
//! directly, since the proxies here are HTTP ones. Unencrypted only where
//! [`OutboundConfig::allow_plaintext_ldap`] says so.
//!
//! The certificate is always checked against the host name (RFC 6125, by
//! `rustls`/`webpki`), with the public Web PKI roots plus the operator's.
//! The proxy variables of the environment are never read.
//!
//! # The address check
//!
//! *Direct connections*: an IP literal is checked before connecting; a name
//! is resolved once by [`GuardedResolver`], refused when ANY address is not
//! permitted, and the connector gets exactly the addresses checked, so a
//! name that resolves differently a moment later (DNS rebinding) is never
//! resolved again.
//!
//! *Through a proxy* it is the proxy that resolves the name and connects, so
//! the address it reaches cannot be checked here. Literals are checked all
//! the same, a name that resolves here is refused by the same rule, and one
//! that does not is sent to the proxy only if it could be public
//! (`is_private_name`). The rest is up to the proxy's own egress rules.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use hekatekey_identity::ssrf::{is_private_name, PrivateHosts};
use regex::Regex;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long a name bound for a proxy may take to resolve here. Networks
/// that need a proxy often resolve no outside name at all.
const PROXIED_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// What the operator configured. The default trusts the public roots only,
/// reaches no private destination and uses no proxy.
#[derive(Debug, Clone, Default)]
pub struct OutboundConfig {
    /// Certificate authorities trusted besides the public Web PKI roots
    /// (see [`load_trusted_cas`]).
    pub trusted_cas: Vec<CertificateDer<'static>>,
    pub private_hosts: PrivateHosts,
    pub proxies: ProxyMappings,
    /// Whether a directory may be spoken to without TLS, sending its bind
    /// credential and its users' passwords in the clear.
    pub allow_plaintext_ldap: bool,
}

/// Which proxy serves which host: an ordered list, the first match wins,
/// and a host no mapping matches is reached directly.
#[derive(Clone, Default)]
pub struct ProxyMappings(Vec<(Regex, Option<url::Url>)>);

impl std::fmt::Debug for ProxyMappings {
    // Proxy URLs may carry a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.0.iter().map(|(pattern, proxy)| {
                let proxy = proxy.as_ref().and_then(url::Url::host_str);
                format!("{pattern} -> {}", proxy.unwrap_or("NO_PROXY"))
            }))
            .finish()
    }
}

impl ProxyMappings {
    /// Entries as Keycloak's `proxy-mappings` takes them:
    /// `<host pattern>;<proxy URL>` or `<host pattern>;NO_PROXY`, the
    /// pattern a regular expression matched against the whole host name.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        entries
            .iter()
            .enumerate()
            .map(|(index, entry)| {
                Self::parse_entry(entry.as_ref()).map_err(|e| format!("proxy mapping {index}: {e}"))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(ProxyMappings)
    }

    /// Errors never repeat the entry: it may hold a password.
    fn parse_entry(entry: &str) -> Result<(Regex, Option<url::Url>), String> {
        let (pattern, proxy) = entry
            .split_once(';')
            .ok_or("must be `<host pattern>;<proxy URL>` or `<host pattern>;NO_PROXY`")?;
        // Compiled alone first, so it cannot close the group around it.
        Regex::new(pattern).map_err(|e| format!("the host pattern: {e}"))?;
        let pattern = regex::RegexBuilder::new(&format!("^(?:{pattern})$"))
            .case_insensitive(true)
            .build()
            .map_err(|e| format!("the host pattern: {e}"))?;
        let proxy = proxy.trim();
        if proxy == "NO_PROXY" {
            return Ok((pattern, None));
        }
        let url = url::Url::parse(proxy).map_err(|e| format!("the proxy URL: {e}"))?;
        if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
            return Err("the proxy URL must be http:// or https:// and name a host".into());
        }
        if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
            return Err("the proxy URL must not have a path, query or fragment".into());
        }
        if url.username().is_empty() != url.password().is_none() {
            return Err("proxy credentials need both a user name and a password".into());
        }
        Ok((pattern, Some(url)))
    }

    /// The root dot of a fully qualified name is not part of what the
    /// patterns match: with or without it, it is the same host.
    fn proxy_for(&self, host: &str) -> Option<&url::Url> {
        let host = host.trim_end_matches('.');
        self.0
            .iter()
            .find(|(pattern, _)| pattern.is_match(host))
            .and_then(|(_, proxy)| proxy.as_ref())
    }
}

/// Read certificate authorities from `paths`: PEM files (each may hold
/// several), or directories searched, with their subdirectories, for
/// `.pem`, `.crt` and `.cer` files. Hidden entries of a directory are not
/// read (Kubernetes keeps its bookkeeping there). A path without a
/// certificate is an error: it would have no effect.
pub fn load_trusted_cas(paths: &[PathBuf]) -> Result<Vec<CertificateDer<'static>>, String> {
    let mut found = Vec::new();
    for path in paths {
        let before = found.len();
        load_path(path, &mut found)?;
        if found.len() == before {
            return Err(format!("{}: no .pem, .crt or .cer file", path.display()));
        }
    }
    let mut unique: Vec<CertificateDer<'static>> = Vec::new();
    for certificate in found {
        if !unique.contains(&certificate) {
            unique.push(certificate);
        }
    }
    Ok(unique)
}

fn load_path(path: &Path, found: &mut Vec<CertificateDer<'static>>) -> Result<(), String> {
    let error = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
    if path.is_dir() {
        let mut entries = std::fs::read_dir(path)
            .and_then(|entries| {
                entries
                    .map(|entry| entry.map(|entry| entry.path()))
                    .collect::<Result<Vec<_>, _>>()
            })
            .map_err(|e| error(&e))?;
        entries.sort();
        for entry in entries {
            let hidden = entry
                .file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with('.'));
            let certificate = entry.extension().is_some_and(|extension| {
                ["pem", "crt", "cer"]
                    .iter()
                    .any(|known| extension.eq_ignore_ascii_case(known))
            });
            if !hidden && (certificate || entry.is_dir()) {
                load_path(&entry, found)?;
            }
        }
        return Ok(());
    }
    let pem = std::fs::read(path).map_err(|e| error(&e))?;
    let certificates = CertificateDer::pem_slice_iter(&pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| error(&e))?;
    if certificates.is_empty() {
        return Err(error(&"holds no PEM certificate"));
    }
    for certificate in &certificates {
        webpki::anchor_from_trusted_cert(certificate)
            .map_err(|e| error(&format!("not a usable certificate authority: {e}")))?;
    }
    found.extend(certificates);
    Ok(())
}

/// `certificates` as PEM, for clients configured with it (PostgreSQL).
pub fn to_pem(certificates: &[CertificateDer<'_>]) -> String {
    let mut pem = String::new();
    for certificate in certificates {
        let body = base64::engine::general_purpose::STANDARD.encode(certificate);
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        for line in body.as_bytes().chunks(64) {
            pem.extend(line.iter().map(|byte| char::from(*byte)));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}

/// Marks a refused destination in the error chain reqwest returns.
#[derive(Debug)]
struct ForbiddenDestination;

impl std::fmt::Display for ForbiddenDestination {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("forbidden destination")
    }
}

impl std::error::Error for ForbiddenDestination {}

/// Resolves names for direct connections to URLs other parties chose (see
/// the module doc comment).
struct GuardedResolver {
    private_hosts: Arc<PrivateHosts>,
}

impl reqwest::dns::Resolve for GuardedResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let private_hosts = self.private_hosts.clone();
        Box::pin(async move {
            let addrs = lookup(name.as_str())
                .await
                .ok_or("the name does not resolve")?;
            if !addrs
                .iter()
                .all(|addr| private_hosts.permits(name.as_str(), addr.ip()))
            {
                return Err(ForbiddenDestination.into());
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

async fn lookup(host: &str) -> Option<Vec<SocketAddr>> {
    let addrs: Vec<_> = tokio::net::lookup_host((host, 0)).await.ok()?.collect();
    (!addrs.is_empty()).then_some(addrs)
}

/// Why nothing was sent, or no answer came.
#[derive(Debug, thiserror::Error)]
pub enum OutboundError {
    #[error("the URL is not an https URL")]
    NotHttps,
    #[error("the address is not one this server connects to")]
    ForbiddenAddress,
    #[error("the host name does not resolve")]
    Resolve,
    /// DNS, TCP, the proxy, or TLS (an untrusted or mismatched
    /// certificate).
    #[error("could not connect (DNS, TCP or TLS certificate verification)")]
    Connect,
    #[error("timed out")]
    Timeout,
    #[error("the request failed")]
    Transport,
}

impl From<reqwest::Error> for OutboundError {
    fn from(e: reqwest::Error) -> Self {
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&e);
        while let Some(err) = source {
            if err.is::<ForbiddenDestination>() {
                return OutboundError::ForbiddenAddress;
            }
            source = err.source();
        }
        if e.is_timeout() {
            OutboundError::Timeout
        } else if e.is_connect() {
            OutboundError::Connect
        } else {
            OutboundError::Transport
        }
    }
}

/// The host as allowances and proxy mappings see it: an IPv6 literal
/// without brackets.
fn host_of(url: &url::Url) -> Option<(String, Option<IpAddr>)> {
    Some(match url.host()? {
        url::Host::Domain(name) => (name.to_string(), None),
        url::Host::Ipv4(ip) => (ip.to_string(), Some(ip.into())),
        url::Host::Ipv6(ip) => (ip.to_string(), Some(ip.into())),
    })
}

fn tls_connector(
    trusted_cas: &[CertificateDer<'static>],
) -> Result<tokio_rustls::TlsConnector, String> {
    let mut roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    for certificate in trusted_cas {
        roots.add(certificate.clone()).map_err(|e| e.to_string())?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(config).into())
}

/// See the module doc comment.
pub struct Outbound {
    config: OutboundConfig,
    /// Direct connections, through [`GuardedResolver`].
    guarded: reqwest::Client,
    /// Direct connections of the operator's own.
    direct: reqwest::Client,
    /// One client per proxy, tunnelling everything through it. Kept apart
    /// from `guarded`, whose resolver would refuse a proxy on the private
    /// network — or, told to let it pass, a client's URL naming it.
    proxied: Vec<(url::Url, reqwest::Client)>,
    /// TLS for what is not HTTP: the same roots.
    connector: tokio_rustls::TlsConnector,
}

impl Outbound {
    pub fn new(config: OutboundConfig) -> Result<Self, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let builder = || {
            let mut builder = reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                // Also what keeps the proxy variables of the environment out.
                .no_proxy()
                .connect_timeout(CONNECT_TIMEOUT)
                .user_agent(concat!("hekatekey/", env!("CARGO_PKG_VERSION")));
            for certificate in &config.trusted_cas {
                builder = builder.add_root_certificate(
                    reqwest::Certificate::from_der(certificate).map_err(|e| e.to_string())?,
                );
            }
            Ok::<_, String>(builder)
        };
        let build = |builder: reqwest::ClientBuilder| {
            builder
                .build()
                .map_err(|e| format!("the outbound HTTP client: {e}"))
        };
        let mut proxied: Vec<(url::Url, reqwest::Client)> = Vec::new();
        for url in config.proxies.0.iter().filter_map(|(_, url)| url.as_ref()) {
            if proxied.iter().all(|(known, _)| known != url) {
                // No `e` in the message: the URL may carry a password.
                let proxy = reqwest::Proxy::all(url.clone())
                    .map_err(|_| "a proxy URL cannot be used".to_string())?;
                proxied.push((url.clone(), build(builder()?.proxy(proxy))?));
            }
        }
        Ok(Outbound {
            guarded: build(
                builder()?
                    .https_only(true)
                    .dns_resolver(Arc::new(GuardedResolver {
                        private_hosts: Arc::new(config.private_hosts.clone()),
                    })),
            )?,
            direct: build(builder()?)?,
            proxied,
            connector: tls_connector(&config.trusted_cas)?,
            config,
        })
    }

    pub fn allows_plaintext_ldap(&self) -> bool {
        self.config.allow_plaintext_ldap
    }

    /// TLS over a connection of [`Self::connect`], with the public roots and
    /// the operator's.
    pub fn connector(&self) -> &tokio_rustls::TlsConnector {
        &self.connector
    }

    /// The addresses of a host another party chose, resolved once; refused
    /// when any of them is not permitted.
    async fn permitted(&self, host: &str) -> Result<Vec<SocketAddr>, OutboundError> {
        if self.config.private_hosts.is_blocked_name(host) {
            return Err(OutboundError::ForbiddenAddress);
        }
        let addrs = lookup(host).await.ok_or(OutboundError::Resolve)?;
        let allowed = &self.config.private_hosts;
        match addrs.iter().all(|addr| allowed.permits(host, addr.ip())) {
            true => Ok(addrs),
            false => Err(OutboundError::ForbiddenAddress),
        }
    }

    /// A TCP connection to a host another party chose, by the same address
    /// rule as [`Self::send`]: the name is resolved once, and refused when
    /// any of its addresses is not permitted.
    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        timeout: Duration,
    ) -> Result<tokio::net::TcpStream, OutboundError> {
        let connect = async {
            let addrs = self.permitted(host).await?;
            // An address that does not answer leaves time for the next.
            let each = timeout / u32::try_from(addrs.len()).unwrap_or(u32::MAX);
            let mut error = OutboundError::Connect;
            for addr in addrs {
                let addr = SocketAddr::new(addr.ip(), port);
                match tokio::time::timeout(each, tokio::net::TcpStream::connect(addr)).await {
                    Ok(Ok(stream)) => {
                        let _ = stream.set_nodelay(true);
                        return Ok(stream);
                    }
                    Ok(Err(_)) => error = OutboundError::Connect,
                    Err(_) => error = OutboundError::Timeout,
                }
            }
            Err(error)
        };
        tokio::time::timeout(timeout, connect)
            .await
            .unwrap_or(Err(OutboundError::Timeout))
    }

    /// The certificate authorities trusted besides the public roots.
    pub fn trusted_cas(&self) -> &[CertificateDer<'static>] {
        &self.config.trusted_cas
    }

    fn proxied_client(&self, host: &str) -> Option<&reqwest::Client> {
        let proxy = self.config.proxies.proxy_for(host)?;
        self.proxied
            .iter()
            .find(|(url, _)| url == proxy)
            .map(|(_, client)| client)
    }

    /// What can be decided about a URL another party chose before
    /// connecting; the client to use for it. A direct client still checks
    /// what the name resolves to.
    async fn client_for(&self, url: &url::Url) -> Result<&reqwest::Client, OutboundError> {
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(OutboundError::NotHttps);
        }
        let (host, literal) = host_of(url).ok_or(OutboundError::NotHttps)?;
        let allowed = &self.config.private_hosts;
        if allowed.is_blocked_name(&host) || literal.is_some_and(|ip| !allowed.permits(&host, ip)) {
            return Err(OutboundError::ForbiddenAddress);
        }
        let Some(client) = self.proxied_client(&host) else {
            return Ok(&self.guarded);
        };
        if literal.is_none() {
            let resolved = tokio::time::timeout(PROXIED_LOOKUP_TIMEOUT, lookup(&host)).await;
            let permitted = match resolved.ok().flatten() {
                Some(addrs) => addrs.iter().all(|addr| allowed.permits(&host, addr.ip())),
                None => !is_private_name(&host) || allowed.names(&host),
            };
            if !permitted {
                return Err(OutboundError::ForbiddenAddress);
            }
        }
        Ok(client)
    }

    /// Send a request to a URL another party chose. `prepare` adds headers
    /// and body.
    pub async fn send(
        &self,
        method: reqwest::Method,
        url: &str,
        prepare: impl FnOnce(reqwest::RequestBuilder) -> reqwest::RequestBuilder,
    ) -> Result<reqwest::Response, OutboundError> {
        let url = url::Url::parse(url).map_err(|_| OutboundError::NotHttps)?;
        let request = prepare(self.client_for(&url).await?.request(method, url));
        Ok(crate::telemetry::inject_trace_headers(request)
            .send()
            .await?)
    }

    /// Whether [`Self::send`] would connect to `url`, without connecting:
    /// for a URL a browser is about to be sent to.
    pub async fn check(&self, url: &str) -> Result<(), OutboundError> {
        let url = url::Url::parse(url).map_err(|_| OutboundError::NotHttps)?;
        self.client_for(&url).await?;
        let (host, literal) = host_of(&url).ok_or(OutboundError::NotHttps)?;
        if literal.is_none() && self.proxied_client(&host).is_none() {
            let addrs = lookup(&host).await.ok_or(OutboundError::Resolve)?;
            if !addrs
                .iter()
                .all(|addr| self.config.private_hosts.permits(&host, addr.ip()))
            {
                return Err(OutboundError::ForbiddenAddress);
            }
        }
        Ok(())
    }

    /// Syntactic SSRF check for a client-supplied outbound URL at registration
    /// or update time without performing DNS lookup: requires `https` with no
    /// embedded credentials, and rejects forbidden special-use IP literals
    /// (loopback, RFC 1918, link-local, cloud metadata, IPv4-mapped IPv6,
    /// etc.) and local-only hostnames unless explicitly permitted by
    /// `private_hosts`.
    pub fn check_registration_url(&self, raw: &str) -> Result<(), OutboundError> {
        let url = url::Url::parse(raw).map_err(|_| OutboundError::NotHttps)?;
        if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
            return Err(OutboundError::NotHttps);
        }
        let (host, literal) = host_of(&url).ok_or(OutboundError::NotHttps)?;
        let allowed = &self.config.private_hosts;
        if let Some(ip) = literal {
            if !allowed.permits(&host, ip) {
                return Err(OutboundError::ForbiddenAddress);
            }
        } else if is_private_name(&host) && !allowed.names(&host) {
            return Err(OutboundError::ForbiddenAddress);
        }
        Ok(())
    }

    /// Where to connect for the mail server `host`, which an organization's
    /// settings name: its addresses, none unless all are permitted. Mail
    /// never goes through a proxy.
    pub async fn smtp_addresses(
        &self,
        host: &str,
        timeout: Duration,
    ) -> Result<Vec<IpAddr>, OutboundError> {
        let found = tokio::time::timeout(timeout, self.permitted(host)).await;
        let found = found.map_err(|_| OutboundError::Timeout)??;
        Ok(found.iter().map(SocketAddr::ip).collect())
    }

    /// A request to a URL the operator chose: any scheme and address.
    pub fn operator_request(
        &self,
        method: reqwest::Method,
        url: url::Url,
    ) -> reqwest::RequestBuilder {
        host_of(&url)
            .and_then(|(host, _)| self.proxied_client(&host))
            .unwrap_or(&self.direct)
            .request(method, url)
    }
}

impl Default for Outbound {
    fn default() -> Self {
        Outbound::new(OutboundConfig::default()).expect("a default HTTP client always builds")
    }
}

impl std::fmt::Debug for Outbound {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Outbound")
            .field("trusted_cas", &self.config.trusted_cas.len())
            .field("private_hosts", &self.config.private_hosts)
            .field("proxies", &self.config.proxies)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_mail_server_is_reached_only_where_it_may_be() {
        let outbound = |private: &[&str]| {
            Outbound::new(OutboundConfig {
                private_hosts: PrivateHosts::parse(private).unwrap(),
                ..OutboundConfig::default()
            })
            .unwrap()
        };
        let limit = Duration::from_secs(10);
        for host in [
            "127.0.0.1",
            "10.1.2.3",
            "169.254.169.254",
            "::1",
            "localhost",
        ] {
            let refused = outbound(&[]).smtp_addresses(host, limit).await;
            assert!(
                matches!(refused, Err(OutboundError::ForbiddenAddress)),
                "{host}: {refused:?}"
            );
        }
        let literal = "192.0.2.1".parse::<IpAddr>().unwrap();
        for (allowed, host, expected) in [
            ("127.0.0.1", "127.0.0.1", vec!["127.0.0.1".parse().unwrap()]),
            ("192.0.2.0/24", "192.0.2.1", vec![literal]),
        ] {
            let found = outbound(&[allowed]).smtp_addresses(host, limit).await;
            assert_eq!(found.unwrap(), expected);
        }
    }

    #[test]
    fn registration_url_rejects_private_and_metadata_destinations_by_default() {
        let default = Outbound::default();
        for forbidden in [
            "https://169.254.169.254/latest/meta-data/",
            "https://127.0.0.1:9001/jwks.json",
            "https://[::1]/jwks.json",
            "https://[::ffff:169.254.169.254]/jwks.json",
            "https://[fd00:ec2::254]/latest/meta-data/",
            "https://168.63.129.16/metadata",
            "https://10.0.0.5/jwks.json",
            "https://192.168.1.1/jwks.json",
            "https://localhost/jwks.json",
            "https://svc.internal/jwks.json",
        ] {
            assert!(
                matches!(
                    default.check_registration_url(forbidden),
                    Err(OutboundError::ForbiddenAddress)
                ),
                "expected ForbiddenAddress for {forbidden}"
            );
        }
        assert!(matches!(
            default.check_registration_url("http://client.example.com/jwks.json"),
            Err(OutboundError::NotHttps)
        ));
        assert!(default
            .check_registration_url("https://client.example.com/jwks.json")
            .is_ok());

        let with_localhost = Outbound::new(OutboundConfig {
            private_hosts: PrivateHosts::parse(&["localhost"]).unwrap(),
            ..OutboundConfig::default()
        })
        .unwrap();
        assert!(with_localhost
            .check_registration_url("https://localhost:8443/jwks.json")
            .is_ok());
        assert!(matches!(
            with_localhost.check_registration_url("https://169.254.169.254/latest/meta-data/"),
            Err(OutboundError::ForbiddenAddress)
        ));
    }

    #[test]
    fn the_first_matching_mapping_decides() {
        let mappings = ProxyMappings::parse(&[
            r".*\.(google\.com|googleapis\.com);http://www-proxy.acme.corp.com:8080",
            r".*\.acme\.corp\.com;NO_PROXY",
            r"10\..*;NO_PROXY",
            r".*\.example;https://user:p%40ss@proxy.example:8443",
        ])
        .unwrap();
        let proxy = |host: &str| {
            mappings
                .proxy_for(host)
                .and_then(|url| url.host_str())
                .map(str::to_string)
        };
        assert_eq!(
            proxy("www.googleapis.com").as_deref(),
            Some("www-proxy.acme.corp.com")
        );
        assert_eq!(
            proxy("WWW.Google.com").as_deref(),
            Some("www-proxy.acme.corp.com")
        );
        assert_eq!(proxy("idp.acme.corp.com"), None);
        assert_eq!(proxy("10.0.0.7"), None);
        assert_eq!(proxy("a.example").as_deref(), Some("proxy.example"));
        // The root dot changes nothing, for a proxy or for NO_PROXY.
        assert_eq!(proxy("a.example.").as_deref(), Some("proxy.example"));
        assert_eq!(proxy("idp.acme.corp.com."), None);
        // The whole name must match, and nothing matched is direct.
        assert_eq!(proxy("www.google.com.evil.test"), None);
        assert_eq!(proxy("elsewhere.test"), None);
        assert!(!format!("{mappings:?}").contains("p%40ss"));
    }

    #[test]
    fn unusable_mappings_are_refused_without_repeating_a_password() {
        for bad in [
            "http://proxy:8080",
            ".*;socks5://u:hunter2@proxy:1080",
            ".*;proxy:8080",
            ".*;http://u:hunter2@proxy:8080/path",
            ".*;http://token@proxy:8080",
            "(;http://proxy:8080",
            "a)|(b;http://proxy:8080",
            ".*;",
        ] {
            let error = ProxyMappings::parse(&[bad]).unwrap_err();
            assert!(!error.contains("hunter2"), "{error}");
        }
    }

    #[test]
    fn certificate_authorities_come_from_files_and_directories() {
        let dir = std::env::temp_dir().join(format!("hekatekey-cas-{}", uuid::Uuid::new_v4()));
        let sub = dir.join("more");
        std::fs::create_dir_all(sub.join(".hidden")).unwrap();
        let ca = |name: &str| {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.self_signed(&key).unwrap()
        };
        let (a, b, c) = (ca("a"), ca("b"), ca("c"));
        std::fs::write(dir.join("bundle.pem"), a.pem() + &b.pem()).unwrap();
        std::fs::write(sub.join("c.CRT"), c.pem()).unwrap();
        std::fs::write(sub.join("again.pem"), a.pem()).unwrap();
        std::fs::write(sub.join("README"), "not a certificate").unwrap();
        std::fs::write(sub.join(".hidden/x.pem"), "not a certificate").unwrap();
        let loaded = load_trusted_cas(std::slice::from_ref(&dir)).unwrap();
        assert_eq!(
            loaded,
            [a.der().clone(), b.der().clone(), c.der().clone()],
            "each once"
        );
        assert_eq!(
            CertificateDer::pem_slice_iter(to_pem(&loaded).as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
            loaded
        );

        // What would have no effect is an error.
        let empty = dir.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        std::fs::write(sub.join("broken.pem"), "nothing here").unwrap();
        for path in [
            empty,
            dir.join("missing.pem"),
            sub.join("README"),
            dir.clone(),
        ] {
            assert!(
                load_trusted_cas(std::slice::from_ref(&path)).is_err(),
                "{path:?}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
