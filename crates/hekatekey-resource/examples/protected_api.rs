//! A protected JSON API behind a TLS-terminating proxy, accepting hekatekey
//! access tokens: Bearer, DPoP-bound (RFC 9449) and certificate-bound
//! (RFC 8705, the client certificate forwarded by the proxy).
//!
//! ```sh
//! cargo run -p hekatekey-resource --example protected_api -- \
//!     --issuer https://id.example.com \
//!     --resource https://id.example.com \
//!     --public-base-url https://api.example.com \
//!     --jwks-uri http://127.0.0.1:8080/.well-known/jwks.json \
//!     --client-cert-header X-Client-Cert --trusted-proxy 127.0.0.1 \
//!     --scope accounts --bind 127.0.0.1:8084
//! ```
//!
//! - `GET|POST /api/accounts` — needs `--scope` (default `accounts`);
//!   answers who called and how the token was bound.
//! - `--resource` is the `aud` accepted: the resource indicator tokens are
//!   requested for, or the issuer's default audience.
//! - `--jwks-uri` skips metadata discovery (for a JWKS reachable at another
//!   address than the issuer's).
//! - `--introspect <client_id> <secret> <endpoint>` verifies tokens by
//!   introspection instead (revocation takes effect at once), with those
//!   client credentials at that endpoint.
//!
//! The OpenID conformance setup (`conformance/fapi-setup.sh`) runs it as the
//! protected resource of the FAPI 2.0 plans without OpenID Connect.

use std::sync::Arc;

use axum::routing::get;
use axum::{Json, Router};
use hekatekey_identity::proxy::{Cidr, TrustedProxies};
use hekatekey_resource::axum::{metadata_router, ResourceLayer, Token};
use hekatekey_resource::server::VerificationMode;
use hekatekey_resource::{CertificateSource, ResourceServer, ResourceServerConfig};
use serde_json::{json, Value};

async fn accounts(Token(auth): Token) -> Json<Value> {
    Json(json!({
        "accounts": [{ "id": "1", "name": "Everyday account" }],
        "caller": {
            "sub": auth.token.sub,
            "scheme": format!("{:?}", auth.scheme),
            "dpop": auth.dpop.is_some(),
            "certificate": auth.certificate_thumbprint.is_some(),
        },
    }))
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn args_named(args: &[String], name: &str) -> Vec<String> {
    args.windows(2)
        .filter(|pair| pair[0] == name)
        .map(|pair| pair[1].clone())
        .collect()
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (Some(issuer), Some(resource)) = (arg(&args, "--issuer"), arg(&args, "--resource")) else {
        eprintln!(
            "usage: protected_api --issuer <url> --resource <url> [--public-base-url <url>] \
             [--jwks-uri <url> | --introspect <client_id> <secret> <endpoint>] \
             [--client-cert-header <name> --trusted-proxy <cidr>...] [--scope <scope>] [--bind <addr>]"
        );
        std::process::exit(2);
    };
    let bind = arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1:8084".to_string());
    let scope = arg(&args, "--scope").unwrap_or_else(|| "accounts".to_string());
    let mut config = ResourceServerConfig::new(resource, issuer);
    config.public_base_url = arg(&args, "--public-base-url");
    config.jwks_uri = arg(&args, "--jwks-uri");
    config.scopes_supported = vec![scope.clone()];
    config.resource_name = Some("Example protected API".into());
    config.token_algorithms = vec![
        hekatekey_resource::JwsAlgorithm::Es256,
        hekatekey_resource::JwsAlgorithm::Ps256,
        hekatekey_resource::JwsAlgorithm::Rs256,
    ];
    if let Some(header) = arg(&args, "--client-cert-header") {
        config.client_certificates = Some(CertificateSource {
            header: Some(header),
            trusted_proxies: TrustedProxies::new(
                args_named(&args, "--trusted-proxy")
                    .iter()
                    .filter_map(|cidr| Cidr::parse(cidr))
                    .collect(),
            ),
            ..CertificateSource::default()
        });
    }
    let introspect = args
        .iter()
        .position(|a| a == "--introspect")
        .and_then(|i| args.get(i + 1..i + 4));
    if let Some([client_id, client_secret, _]) = introspect {
        config.verification = VerificationMode::Introspection {
            client_id: client_id.clone(),
            client_secret: client_secret.clone(),
            cache_seconds: 0,
        };
    }
    let mut server = ResourceServer::new(config).expect("valid configuration");
    if let Some([_, _, endpoint]) = introspect {
        server = server.with_introspection_endpoint(endpoint.clone());
    }
    let server = Arc::new(server);
    let app = Router::new()
        .route("/api/accounts", get(accounts).post(accounts))
        .layer(ResourceLayer::new(server.clone()).require_scopes(&[scope.as_str()]))
        .merge(metadata_router(server));
    let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
    println!("listening on {bind}");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await
    .expect("serve");
}
