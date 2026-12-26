//! A local HTTPS server for the fetcher's tests: a fresh CA per server, a
//! leaf certificate for the names asked for (or a Common-Name-only one),
//! canned responses per path, and a hit counter per path. HTTP/1.1, one
//! request per connection.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clients::fetch::SafeFetcher;
use crate::outbound::{Outbound, OutboundConfig};
use hekatekey_identity::ssrf::PrivateHosts;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

/// One canned response.
#[derive(Clone, Debug)]
pub struct Route {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub delay: Duration,
    /// Answer only when told to.
    pub hold: Option<Arc<Notify>>,
}

impl Route {
    pub fn json(value: &Value) -> Self {
        Route {
            status: 200,
            headers: vec![("content-type".into(), "application/json".into())],
            body: value.to_string().into_bytes(),
            delay: Duration::ZERO,
            hold: None,
        }
    }

    /// A plain-text body with `content_type`.
    pub fn text(body: &str, content_type: &str) -> Self {
        Route {
            status: 200,
            headers: vec![("content-type".into(), content_type.into())],
            body: body.as_bytes().to_vec(),
            delay: Duration::ZERO,
            hold: None,
        }
    }

    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    pub fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

/// Every request a server received: path, header block, body.
type Recorded = Arc<Mutex<Vec<(String, String, Vec<u8>)>>>;

/// Answers a request by its body.
type Handler = Arc<dyn Fn(&[u8]) -> Route + Send + Sync>;

/// A fresh private CA (DER) and a TLS listener side whose certificate it
/// issued for `names` in the subjectAltName — or, with `cn_only`, only in
/// the subject Common Name.
pub fn acceptor(names: &[&str], cn_only: bool) -> (Vec<u8>, tokio_rustls::TlsAcceptor) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "hekatekey test CA");
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let leaf_key = KeyPair::generate().unwrap();
    let sans: Vec<String> = if cn_only {
        Vec::new()
    } else {
        names.iter().map(|n| n.to_string()).collect()
    };
    let mut leaf_params = CertificateParams::new(sans).unwrap();
    leaf_params
        .distinguished_name
        .push(DnType::CommonName, names[0]);
    let leaf = leaf_params.signed_by(&leaf_key, &ca, &ca_key).unwrap();

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![leaf.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
        )
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    (ca.der().to_vec(), acceptor)
}

pub struct TestHttps {
    pub port: u16,
    pub ca_der: Vec<u8>,
    routes: Arc<Mutex<HashMap<String, Handler>>>,
    hits: Arc<Mutex<HashMap<String, usize>>>,
    connections: Arc<AtomicUsize>,
    /// Every request: path, header block, body.
    requests: Recorded,
}

impl TestHttps {
    /// A server whose certificate is valid for `localhost`.
    pub async fn start() -> Self {
        Self::start_for(&["localhost"], false).await
    }

    /// A server with [`acceptor`]'s certificate for `names`.
    pub async fn start_for(names: &[&str], cn_only: bool) -> Self {
        let (ca_der, acceptor) = acceptor(names, cn_only);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let routes: Arc<Mutex<HashMap<String, Handler>>> = Arc::default();
        let hits: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let requests: Recorded = Arc::default();
        let connections: Arc<AtomicUsize> = Arc::default();
        let accepted = connections.clone();
        let (r, h, q) = (routes.clone(), hits.clone(), requests.clone());
        tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    return;
                };
                accepted.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let (routes, hits, requests) = (r.clone(), h.clone(), q.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(stream).await else {
                        return;
                    };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 65536 {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let head = String::from_utf8_lossy(&buf);
                    let path = head
                        .lines()
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or("/")
                        .to_string();
                    *hits.lock().unwrap().entry(path.clone()).or_default() += 1;
                    // The body, as far as Content-Length says.
                    let split = buf
                        .windows(4)
                        .position(|w| w == b"\r\n\r\n")
                        .map(|at| at + 4)
                        .unwrap_or(buf.len());
                    let length = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) = line.split_once(':')?;
                            name.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| value.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[split..].to_vec();
                    while body.len() < length {
                        match tls.read(&mut chunk).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let handler = routes.lock().unwrap().get(&path).cloned();
                    let route = handler
                        .map(|answer| answer(&body))
                        .unwrap_or_else(|| Route::text("not found", "text/plain").status(404));
                    requests.lock().unwrap().push((
                        path.clone(),
                        String::from_utf8_lossy(&buf[..split]).to_string(),
                        body,
                    ));
                    if !route.delay.is_zero() {
                        tokio::time::sleep(route.delay).await;
                    }
                    if let Some(told) = &route.hold {
                        told.notified().await;
                    }
                    let mut response = format!("HTTP/1.1 {} X\r\n", route.status);
                    for (name, value) in &route.headers {
                        response.push_str(&format!("{name}: {value}\r\n"));
                    }
                    response.push_str(&format!(
                        "content-length: {}\r\nconnection: close\r\n\r\n",
                        route.body.len()
                    ));
                    let _ = tls.write_all(response.as_bytes()).await;
                    let _ = tls.write_all(&route.body).await;
                    let _ = tls.shutdown().await;
                });
            }
        });
        TestHttps {
            port,
            ca_der,
            routes,
            hits,
            connections,
            requests,
        }
    }

    /// The TCP connections made, whatever came of them.
    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// `https://localhost:<port><path>`.
    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    pub fn set(&self, path: &str, route: Route) {
        self.on(path, move |_| route.clone());
    }

    /// Answer requests at `path` with what `handler` makes of their body.
    pub fn on(&self, path: &str, handler: impl Fn(&[u8]) -> Route + Send + Sync + 'static) {
        let mut routes = self.routes.lock().unwrap();
        routes.insert(path.to_string(), Arc::new(handler));
    }

    /// Every request received at `path`: its header block and body.
    pub fn requests(&self, path: &str) -> Vec<(String, Vec<u8>)> {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _, _)| p == path)
            .map(|(_, head, body)| (head.clone(), body.clone()))
            .collect()
    }

    pub fn hits(&self, path: &str) -> usize {
        self.hits.lock().unwrap().get(path).copied().unwrap_or(0)
    }

    /// [`outbound`] reaching this server.
    pub fn outbound(&self) -> Arc<Outbound> {
        outbound(&self.ca_der, &["localhost"])
    }

    /// A fetcher reaching this server.
    pub fn fetcher(&self) -> Arc<SafeFetcher> {
        Arc::new(SafeFetcher::new(self.outbound()))
    }
}

/// Outbound connections trusting `ca_der` and reaching `private_hosts`, as
/// an operator would configure them.
pub fn outbound(ca_der: &[u8], private_hosts: &[&str]) -> Arc<Outbound> {
    let outbound = Outbound::new(OutboundConfig {
        trusted_cas: vec![ca_der.to_vec().into()],
        private_hosts: PrivateHosts::parse(private_hosts).unwrap(),
        ..OutboundConfig::default()
    });
    Arc::new(outbound.unwrap())
}

/// An HTTP proxy that tunnels every `CONNECT` to `target`, whatever host it
/// names (as if it resolved the name there), or refuses with 502.
pub struct TestProxy {
    pub port: u16,
    heads: Arc<Mutex<Vec<String>>>,
}

impl TestProxy {
    pub async fn start(target: Option<u16>) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let heads: Arc<Mutex<Vec<String>>> = Arc::default();
        let recorded = heads.clone();
        tokio::spawn(async move {
            while let Ok((mut client, _)) = listener.accept().await {
                let recorded = recorded.clone();
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        match client.read_u8().await {
                            Ok(byte) => head.push(byte),
                            Err(_) => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&head).to_string();
                    let connect = head.starts_with("CONNECT ");
                    recorded.lock().unwrap().push(head);
                    let Some(target) = target.filter(|_| connect) else {
                        let refusal = b"HTTP/1.1 502 X\r\ncontent-length: 0\r\n\r\n";
                        let _ = client.write_all(refusal).await;
                        return;
                    };
                    let mut upstream = tokio::net::TcpStream::connect(("127.0.0.1", target))
                        .await
                        .unwrap();
                    client.write_all(b"HTTP/1.1 200 X\r\n\r\n").await.unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                });
            }
        });
        TestProxy { port, heads }
    }

    /// The request heads received, in order.
    pub fn heads(&self) -> Vec<String> {
        self.heads.lock().unwrap().clone()
    }
}
