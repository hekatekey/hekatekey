//! TLS terminated by this process (`hekatekey serve --tls-cert --tls-key
//! [--tls-client-ca]`), with client certificates requested but optional.
//!
//! Every handshake asks for a client certificate; a client may send none
//! (browsers, most API callers) and is served as usual. When one is sent,
//! rustls verifies the handshake signature made with its private key
//! (CertificateVerify — RFC 8705 §2: an actual mutual-TLS handshake), and
//! the chain is handed to the request as [`PeerCertificates`] — whether
//! it chains to a CA is decided later, by the client authentication method
//! the client registered (`tls_client_auth` validates the chain against the
//! trusted CAs; `self_signed_tls_client_auth` compares the certificate with
//! the registered one). The handshake itself therefore accepts self-signed
//! certificates; the CAs of `--tls-client-ca` are sent as hints
//! (`certificate_authorities`) and are trust anchors for `tls_client_auth`.
//!
//! Each connection's requests carry `ConnectInfo<SocketAddr>` (the TCP
//! peer) like `axum::serve`'s, so client addresses, rate limits and trusted
//! proxies work the same over TLS.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::Router;
use hekatekey_identity::mtls::{pem_certificates, PeerCertificates, TrustAnchors};
use rustls::client::danger::HandshakeSignatureValid;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, SignatureScheme};

/// How long a client gets to complete the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long an HTTP/1.x client gets to finish sending request headers.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(15);
/// Maximum concurrent TLS connections accepted by this listener.
const MAX_CONCURRENT_CONNECTIONS: usize = 4096;
/// How long open connections get to finish at shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(20);

/// A TLS server configuration: this server's certificate and key, and the
/// client CAs.
#[derive(Clone)]
pub struct NativeTls {
    config: Arc<rustls::ServerConfig>,
    client_cas: TrustAnchors,
    pqc_only: bool,
}

impl std::fmt::Debug for NativeTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeTls")
            .field("client_cas", &self.client_cas.len())
            .field("pqc_only", &self.pqc_only)
            .finish_non_exhaustive()
    }
}

/// Accepts any client certificate whose handshake signature verifies; see
/// the module doc comment.
#[derive(Debug)]
struct RequestClientCertificates {
    hints: Vec<DistinguishedName>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for RequestClientCertificates {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        // Only that it is a certificate at all; trust is the client
        // authentication method's decision.
        webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

impl NativeTls {
    /// From PEM: this server's certificate chain, its private key (PKCS #8,
    /// PKCS #1 or SEC1) and, optionally, the client CAs. Keeps TLS 1.3 with
    /// post-quantum hybrid `X25519MLKEM768` preferred and classical fallback
    /// enabled for clients that do not yet support ML-KEM.
    pub fn from_pem(
        certificate_chain: &str,
        private_key: &str,
        client_cas: Option<&str>,
    ) -> Result<Self, String> {
        Self::from_pem_with_options(certificate_chain, private_key, client_cas, false)
    }

    /// Like [`Self::from_pem`], with strict post-quantum TLS mode: when
    /// `pqc_only` is `true`, restricts the server to TLS 1.3 only and the
    /// `X25519MLKEM768` (FIPS 203) key-exchange group only, rejecting TLS 1.2
    /// and classical-only key exchange groups at the handshake.
    pub fn from_pem_with_options(
        certificate_chain: &str,
        private_key: &str,
        client_cas: Option<&str>,
        pqc_only: bool,
    ) -> Result<Self, String> {
        use rustls::pki_types::pem::PemObject;
        let chain: Vec<CertificateDer<'static>> = pem_certificates(certificate_chain)
            .map_err(|e| format!("the TLS certificate: {e}"))?
            .into_iter()
            .map(CertificateDer::from)
            .collect();
        if chain.is_empty() {
            return Err("the TLS certificate file holds no certificate".to_string());
        }
        let key = PrivateKeyDer::from_pem_slice(private_key.as_bytes())
            .map_err(|e| format!("the TLS private key: {e}"))?;
        let client_cas = match client_cas {
            Some(pem) => {
                TrustAnchors::from_pem([pem]).map_err(|e| format!("the client CAs: {e}"))?
            }
            None => TrustAnchors::default(),
        };
        let hints = client_cas
            .ders()
            .iter()
            .filter_map(|der| {
                let cert = CertificateDer::from(der.as_slice());
                webpki::anchor_from_trusted_cert(&cert)
                    .ok()
                    .map(|anchor| DistinguishedName::in_sequence(anchor.subject.as_ref()))
            })
            .collect();
        // AWS-LC crypto provider enables TLS 1.3 post-quantum hybrid key
        // exchange (X25519MLKEM768, FIPS 203) by default. In strict PQC-only
        // mode, restrict to TLS 1.3 and X25519MLKEM768 exclusively.
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        if pqc_only {
            provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        }
        let provider = Arc::new(provider);
        let verifier = Arc::new(RequestClientCertificates {
            hints,
            algorithms: provider.signature_verification_algorithms,
        });
        let builder = rustls::ServerConfig::builder_with_provider(provider);
        let builder = if pqc_only {
            builder.with_protocol_versions(&[&rustls::version::TLS13])
        } else {
            builder.with_safe_default_protocol_versions()
        }
        .map_err(|e| format!("TLS configuration: {e}"))?;
        let mut config = builder
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|e| format!("the TLS certificate and key: {e}"))?;
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Ok(NativeTls {
            config: Arc::new(config),
            client_cas,
            pqc_only,
        })
    }

    /// Whether this TLS listener is restricted to TLS 1.3 with
    /// `X25519MLKEM768` only.
    pub fn is_pqc_only(&self) -> bool {
        self.pqc_only
    }

    /// The CAs of `--tls-client-ca`: trust anchors for `tls_client_auth`
    /// (give them to [`crate::HekatekeyState::with_client_cas`]).
    pub fn client_cas(&self) -> &TrustAnchors {
        &self.client_cas
    }
}

/// Serve `app` over TLS on `listener` until `shutdown` completes, then let
/// open connections finish (up to 20 seconds).
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: Router,
    tls: NativeTls,
    shutdown: impl Future<Output = ()> + Send,
) -> std::io::Result<()> {
    use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
    use hyper_util::server::conn::auto::Builder;
    use hyper_util::server::graceful::GracefulShutdown;

    let acceptor = tokio_rustls::TlsAcceptor::from(tls.config.clone());
    let connections = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let graceful = GracefulShutdown::new();
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            permit = connections.clone().acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
            () = &mut shutdown => break,
        };
        let (tcp, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(error = %e, "accepting a connection");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
            () = &mut shutdown => break,
        };
        let acceptor = acceptor.clone();
        let app = app.clone();
        let watcher = graceful.watcher();
        tokio::spawn(async move {
            let _permit = permit;
            let stream = match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, %peer, "TLS handshake failed");
                    return;
                }
                Err(_) => {
                    tracing::debug!(%peer, "TLS handshake timed out");
                    return;
                }
            };
            let certificates = stream.get_ref().1.peer_certificates().map(|chain| {
                PeerCertificates(Arc::new(chain.iter().map(|der| der.to_vec()).collect()))
            });
            let service = hyper::service::service_fn(
                move |mut request: hyper::Request<hyper::body::Incoming>| {
                    request.extensions_mut().insert(ConnectInfo(peer));
                    if let Some(certificates) = &certificates {
                        request.extensions_mut().insert(certificates.clone());
                    }
                    let mut app = app.clone();
                    async move {
                        use tower_service::Service;
                        let response = app.call(request.map(axum::body::Body::new)).await;
                        Ok::<_, Infallible>(response.unwrap_or_else(|never| match never {}))
                    }
                },
            );
            let mut builder = Builder::new(TokioExecutor::new());
            builder
                .http1()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT);
            let connection = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
            let connection = watcher.watch(connection.into_owned());
            if let Err(e) = connection.await {
                tracing::debug!(error = %e, %peer, "connection ended with an error");
            }
        });
    }
    drop(listener);
    let _ = tokio::time::timeout(SHUTDOWN_GRACE, graceful.shutdown()).await;
    Ok(())
}

/// The peer address of a connection, as [`serve`] records it.
pub type PeerAddress = ConnectInfo<SocketAddr>;
