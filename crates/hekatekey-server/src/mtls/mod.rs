//! Mutual TLS (RFC 8705) on this server: where a request's client
//! certificate comes from, and the settings that govern it. Client
//! authentication with it is `crate::clients::authenticator`
//! (`tls_client_auth`, `self_signed_tls_client_auth`); binding tokens to it
//! is `crate::auth::token_routes`.
//!
//! # Where the certificate comes from
//!
//! Only while the `mtls.enabled` setting is on, and from exactly one
//! place ([`resolve`]):
//!
//! - **A trusted proxy's header.** When the request's TCP peer is in
//!   `trustedProxies` and `mtls.clientCertificateHeader` names a header,
//!   the certificate is that header (in `mtls.clientCertificateHeaderFormat`)
//!   — and only that header: a request from the proxy without it has no
//!   certificate, even when the proxy itself connected with one. From any
//!   other peer the header is ignored, whatever it holds: anyone can send a
//!   header, and believing it would let anyone claim any client's
//!   certificate. The proxy must remove the header from what clients send
//!   and set it only after a TLS handshake in which the client proved
//!   possession of the key (RFC 8705 §2, §6.5).
//! - **This server's own TLS** (`hekatekey serve --tls-cert`, [`tls`]): the
//!   certificate the client sent in the handshake, which rustls has checked
//!   the CertificateVerify signature of.
//!
//! The chain is not validated here — the self-signed method has none to
//! validate — but at client authentication (`tls_client_auth`) against the
//! `mtls.trustedCaCertificates` setting plus `--tls-client-ca`.

pub mod settings;
pub mod tls;
pub(crate) mod x509_user;

use std::net::SocketAddr;
use std::sync::Arc;

use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{Extensions, HeaderMap};
use hekatekey_identity::mtls::{parse_forwarded_certificate, ClientCertificate, PeerCertificates};
use hekatekey_identity::proxy::TrustedProxies;

use crate::state::HekatekeyState;
use crate::ApiError;
pub use settings::{ForwardedCertificateHeader, MtlsConfig, MtlsSettingsDocument};

/// The TLS client certificate of the request being handled, if it has
/// one (see the module doc comment). The authentication middleware
/// resolves it once and stores it in the request's extensions.
#[derive(Clone, Debug, Default)]
pub struct PresentedCertificate(pub Option<Arc<ClientCertificate>>);

impl PresentedCertificate {
    pub fn certificate(&self) -> Option<&ClientCertificate> {
        self.0.as_deref()
    }

    /// `x5t#S256` of the certificate.
    pub fn thumbprint(&self) -> Option<&str> {
        self.0.as_deref().map(ClientCertificate::thumbprint)
    }
}

/// The client certificate of a request with `extensions` (where the TCP
/// peer and a natively terminated TLS connection's certificates are) and
/// `headers`. See the module doc comment.
pub fn resolve(
    config: &MtlsConfig,
    trusted: &TrustedProxies,
    extensions: &Extensions,
    headers: &HeaderMap,
) -> Option<Arc<ClientCertificate>> {
    if !config.enabled {
        return None;
    }
    let peer = extensions
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(peer)| peer.ip().to_canonical());
    let chain = match (&config.header, peer) {
        (Some(header), Some(peer)) if !trusted.is_empty() && trusted.contains(peer) => {
            let Ok(values) = headers
                .get_all(&header.name)
                .iter()
                .map(|value| value.to_str())
                .collect::<Result<Vec<_>, _>>()
            else {
                tracing::warn!(
                    header = %header.name,
                    "ignoring a non-UTF-8 forwarded client certificate header"
                );
                return None;
            };
            match parse_forwarded_certificate(&values, header.format) {
                Ok(chain) => chain,
                Err(e) => {
                    tracing::warn!(error = %e, header = %header.name, "ignoring a forwarded client certificate");
                    None
                }
            }
        }
        _ => extensions
            .get::<PeerCertificates>()
            .map(|PeerCertificates(chain)| chain.as_ref().clone()),
    }?;
    match ClientCertificate::parse(chain) {
        Ok(certificate) => Some(Arc::new(certificate)),
        Err(e) => {
            tracing::warn!(error = %e, "ignoring an unusable client certificate");
            None
        }
    }
}

/// [`resolve`] with the settings in force.
pub(crate) async fn presented_certificate(
    state: &HekatekeyState,
    extensions: &Extensions,
    headers: &HeaderMap,
) -> Result<PresentedCertificate, ApiError> {
    let settings = state.global_settings().await?;
    Ok(PresentedCertificate(resolve(
        &settings.tokens.mtls,
        &settings.hardening.trusted_proxies,
        extensions,
        headers,
    )))
}

impl FromRequestParts<HekatekeyState> for PresentedCertificate {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &HekatekeyState,
    ) -> Result<Self, ApiError> {
        if let Some(presented) = parts.extensions.get::<PresentedCertificate>() {
            return Ok(presented.clone());
        }
        presented_certificate(state, &parts.extensions, &parts.headers).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::{HeaderName, HeaderValue};
    use hekatekey_identity::mtls::CertificateHeaderFormat;
    use hekatekey_identity::proxy::Cidr;

    fn certificate_der() -> Vec<u8> {
        let key = rcgen::KeyPair::generate().unwrap();
        rcgen::CertificateParams::new(vec!["client.example.com".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .der()
            .to_vec()
    }

    fn config(header: bool) -> MtlsConfig {
        MtlsConfig {
            enabled: true,
            header: header.then(|| ForwardedCertificateHeader {
                name: HeaderName::from_static("x-client-cert"),
                format: CertificateHeaderFormat::Pem,
            }),
            ..MtlsConfig::default()
        }
    }

    fn extensions(peer: &str, native: Option<Vec<u8>>) -> Extensions {
        let mut extensions = Extensions::new();
        extensions.insert(ConnectInfo(SocketAddr::new(peer.parse().unwrap(), 4000)));
        if let Some(der) = native {
            extensions.insert(PeerCertificates(Arc::new(vec![der])));
        }
        extensions
    }

    fn header(der: &[u8]) -> HeaderMap {
        use base64::Engine;
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-client-cert",
            HeaderValue::from_str(&base64::engine::general_purpose::STANDARD.encode(der)).unwrap(),
        );
        headers
    }

    fn proxies() -> TrustedProxies {
        TrustedProxies::new(vec![Cidr::parse("10.0.0.0/8").unwrap()])
    }

    #[test]
    fn the_header_is_believed_only_from_a_trusted_proxy() {
        let der = certificate_der();
        let from_proxy = resolve(
            &config(true),
            &proxies(),
            &extensions("10.1.2.3", None),
            &header(&der),
        );
        assert_eq!(from_proxy.unwrap().der(), der.as_slice());
        let spoofed = resolve(
            &config(true),
            &proxies(),
            &extensions("203.0.113.9", None),
            &header(&der),
        );
        assert!(spoofed.is_none(), "an untrusted peer's header is ignored");
        let no_proxies = resolve(
            &config(true),
            &TrustedProxies::default(),
            &extensions("10.1.2.3", None),
            &header(&der),
        );
        assert!(no_proxies.is_none());
        let no_header_configured = resolve(
            &config(false),
            &proxies(),
            &extensions("10.1.2.3", None),
            &header(&der),
        );
        assert!(no_header_configured.is_none());
    }

    #[test]
    fn a_trusted_proxys_own_certificate_never_stands_for_the_clients() {
        let proxy_cert = certificate_der();
        let from_proxy = resolve(
            &config(true),
            &proxies(),
            &extensions("10.1.2.3", Some(proxy_cert.clone())),
            &HeaderMap::new(),
        );
        assert!(from_proxy.is_none());
        let direct = resolve(
            &config(true),
            &proxies(),
            &extensions("203.0.113.9", Some(proxy_cert.clone())),
            &HeaderMap::new(),
        );
        assert_eq!(direct.unwrap().der(), proxy_cert.as_slice());
    }

    #[test]
    fn nothing_is_read_while_mtls_is_off_or_the_certificate_is_garbage() {
        let der = certificate_der();
        let off = MtlsConfig {
            enabled: false,
            ..config(true)
        };
        assert!(resolve(
            &off,
            &proxies(),
            &extensions("10.1.2.3", Some(der.clone())),
            &header(&der)
        )
        .is_none());
        assert!(resolve(
            &config(true),
            &proxies(),
            &extensions("203.0.113.9", Some(b"garbage".to_vec())),
            &HeaderMap::new()
        )
        .is_none());
    }

    #[test]
    fn non_utf8_forwarded_header_fails_closed() {
        let der = certificate_der();
        let mut headers = header(&der);
        headers.append(
            "x-client-cert",
            HeaderValue::from_bytes(&[0xff, 0xfe]).unwrap(),
        );
        assert!(resolve(
            &config(true),
            &proxies(),
            &extensions("10.1.2.3", None),
            &headers,
        )
        .is_none());
    }
}
