# hekatekey-resource

The library an API or an MCP server links to accept access tokens issued by
a [Hekatekey](../../README.md) authorization server — or by any OAuth 2.0
server that issues RFC 9068 JWT access tokens. No database, no environment
variables: everything is passed in.

It answers, for every request:

1. **Is this token from my authorization server, for me?** — RFC 9068 JWT
   verification against the issuer's JWKS (found through RFC 8414 metadata
   and cached), or RFC 7662 introspection with a cache that never outlives a
   token's `exp`. The audience must be this resource (RFC 8707).
2. **Is the caller the party the token was issued to?** — DPoP (RFC 9449):
   a token with `cnf.jkt` needs a valid proof signed by that key, with
   `ath`, fresh `iat`, single-use `jti`, and optionally a server nonce.
   Mutual TLS (RFC 8705): a token with `cnf.x5t#S256` needs the request to
   present that TLS client certificate.
3. **May it do this?** — scope checks and RFC 9470 step-up.
4. **If not, what now?** — `WWW-Authenticate` challenges a client can act
   on: 401 with `resource_metadata` (RFC 9728) and the scopes needed, 403
   `insufficient_scope`, `invalid_dpop_proof`, `use_dpop_nonce` with a fresh
   `DPoP-Nonce`, `insufficient_user_authentication` with `acr_values` /
   `max_age`.

And it serves the RFC 9728 Protected Resource Metadata an MCP client
discovers the authorization server from.

## With axum

```rust
use std::sync::Arc;
use axum::{routing::post, Router};
use hekatekey_resource::axum::{metadata_router, ResourceLayer, Token};
use hekatekey_resource::{DpopMode, ResourceServer, ResourceServerConfig};

let mut config = ResourceServerConfig::new(
    "https://mcp.example.com/mcp",   // this resource's identifier (the `aud` of its tokens)
    "https://id.example.com",        // the authorization server's issuer
);
config.scopes_supported = vec!["tools:list".into(), "tools:call".into()];
config.dpop = DpopMode::Required;    // or Accepted (default) / Disabled
let rs = Arc::new(ResourceServer::new(config)?);

let app = Router::new()
    .route("/mcp", post(handle))
    .layer(ResourceLayer::new(rs.clone()).require_scopes(&["tools:list"]))
    .merge(metadata_router(rs)); // GET /.well-known/oauth-protected-resource/mcp

async fn handle(Token(auth): Token) -> String {
    // auth.token.sub, auth.token.scopes, auth.token.current_actor(), ...
    auth.token.sub
}
```

When the scopes depend on the request (an MCP `tools/call` of a given tool),
call [`ResourceServer::authorize`] in the handler with the scopes that
operation needs instead of using the layer; see
[`examples/mcp_server.rs`](examples/mcp_server.rs):

```sh
cargo run -p hekatekey-resource --example mcp_server -- \
    --issuer https://id.example.com --resource https://mcp.example.com/mcp
```

## Without a framework

`ResourceServer::authenticate(&method, &uri, &headers)` and
`ResourceServer::authorize(&method, &uri, &headers, &scopes)` take `http`
crate types and return `Result<Authenticated, Rejection>`;
`Rejection::to_http_response()` (or its `status`, `www_authenticate()`,
`dpop_nonce` and `body()`) is the answer to send.

## Fetching

`ResourceServer::new` fetches the authorization server metadata, the JWKS and
introspection answers with a client that times out after 10 seconds and
follows no redirect: they come from the configured URLs or not at all. A
client given to `with_http_client` should follow none either. Every one of
those URLs is `https`, or `http` on a loopback host for development.

## Mutual TLS (RFC 8705)

A certificate-bound token (`cnf.x5t#S256`) is accepted only from a request
presenting the same TLS client certificate — otherwise 401 `invalid_token`,
whatever the scheme. A certificate never replaces a DPoP proof, nor a proof
a certificate: a token bound both ways needs both. Configure where the
certificate comes from:

```rust
use hekatekey_identity::mtls::CertificateHeaderFormat;
use hekatekey_identity::proxy::TrustedProxies;
use hekatekey_resource::CertificateSource;

config.client_certificates = Some(CertificateSource {
    // The header your TLS-terminating proxy sets (and strips from clients).
    header: Some("X-Client-Cert".into()),
    header_format: CertificateHeaderFormat::Pem, // or Rfc9440, Xfcc
    // Believed only from these peers; from anyone else it is ignored.
    trusted_proxies: TrustedProxies::parse_list("10.0.0.0/8")?,
});
```

- **Behind a proxy**: the layer reads the peer from axum's `ConnectInfo`
  (serve with `into_make_service_with_connect_info::<SocketAddr>()`) and
  the header only when that peer is a trusted proxy.
- **Terminating TLS yourself** (rustls / tokio-rustls): insert the
  handshake's `peer_certificates()` into each request's extensions as
  `hekatekey_identity::mtls::PeerCertificates` (leaf first, DER), with
  `ConnectInfo<SocketAddr>`; the layer picks it up. The handshake must
  verify the client's signature (any rustls client-certificate verifier
  does); chain trust is the authorization server's business.
- **Without the layer**: `ResourceServer::client_certificate(peer, &headers,
  native)` resolves the certificate by the same rules, and
  `authenticate_with_certificate` / `authorize_with_certificate` take it.

With no `CertificateSource` (the default), no certificate is read and
certificate-bound tokens are refused. The RFC 9728 metadata advertises
`tls_client_certificate_bound_access_tokens` when one is configured.

## Public API

| Item | What |
|---|---|
| `server::ResourceServer` | `new`, `with_http_client`, `with_replay_cache`, `with_introspection_endpoint`, `authenticate`, `authenticate_with_certificate`, `authorize`, `authorize_with_certificate`, `client_certificate`, `require_scopes`, `unauthenticated`, `step_up`, `metadata`, `metadata_path`, `metadata_url`. |
| `server::ResourceServerConfig` | `resource`, `issuer`, `realm`, `verification` (`Jwt` / `Introspection { client_id, client_secret, cache_seconds }`), `token_algorithms`, `leeway_seconds`, `dpop` (`Disabled` / `Accepted` / `Required`), `dpop_policy`, `dpop_nonces`, `public_base_url`, `scopes_supported`, `resource_name`, `resource_documentation`, `jwks_uri`, `client_certificates`. |
| `server::CertificateSource` | `header`, `header_format`, `trusted_proxies`: where client certificates come from (RFC 8705). |
| `server::Authenticated` | `token: AccessToken`, `scheme`, `dpop: Option<VerifiedProof>`, `certificate_thumbprint`. `Debug` never prints the token. |
| `server::Rejection` | `status`, `challenges`, `dpop_nonce`, `error`, `error_description`; `www_authenticate()`, `body()`, `to_http_response()`; `IntoResponse` with the `axum` feature. |
| `token::AccessToken` | `iss`, `sub`, `aud`, `exp`, `client_id`, `jti`, `scopes`, `cnf_jkt`, `cnf_x5t_s256`, `act`, `claims`; `has_scope`, `missing_scopes`, `claim_str` (e.g. `org_id`, `agent_id`, `kind`), `current_actor`. |
| `token::Actor` | One `act` level: `sub`, `iss`, `claims`, nested `act`; `chain()`. Authorize on the current actor only (RFC 8693 §4.1). |
| `token::verify_jwt`, `token::TokenValidation` | Offline RFC 9068 verification. |
| `dpop` | `DpopVerifier` (`new`, `with_nonces`, `verify`, `fresh_nonce`), `DpopPolicy`, `ProofRequest`, `VerifiedProof`, `verify_proof`, `proof_from_headers`, `check_bound_key`, `access_token_hash`, `normalize_htu`, `NonceIssuer` (stateless HMAC nonces), `ReplayCache` + `MemoryReplayCache`, `DpopError::error_code`. |
| `jose` | `JwsAlgorithm` (ML-DSA-65, ML-DSA-87, ES256, ES384, ES512, EdDSA, PS256, PS384, PS512, RS256, RS384, RS512, and HS256, HS384, HS512 with a shared secret), `PublicJwk` (`from_json`, `thumbprint`, `verify`), `JwkSet`, `CompactJws`. |
| `challenge` | `Challenge` (`error`, `scope`, `resource_metadata`, `algs`, `step_up`, `to_header_value`), `AuthScheme`, `ErrorCode`, `parse_challenge`. |
| `metadata` | `ProtectedResourceMetadata` (`validate`), `well_known_path`, `well_known_url`, `is_valid_resource`. |
| `discovery` | `Discovery` (RFC 8414 metadata with the issuer check, JWKS cache), `metadata_url`. |
| `introspection` | `IntrospectionClient`, `interpret`. |
| `axum` (feature, default) | `ResourceLayer` (+ `require_scopes`), `Token` extractor, `metadata_router`. |
| `credentials` | `extract` (Authorization header only; `access_token` in the query is refused), `is_b64token`. |

## Behaviour worth knowing

- **Only the `Authorization` header.** The form-body method is not read; a
  token in the URI query is `400 invalid_request` (RFC 9700 §4.3.2).
- **DPoP-bound tokens are refused under `Bearer`**, and unbound tokens
  under `DPoP`. With `DpopMode::Required` every token must be bound.
- **Replay detection is per process by default** (`MemoryReplayCache`).
  Behind a load balancer, give every instance the same `ReplayCache`
  (`with_replay_cache`) and, if you use nonces, the same `NonceIssuer` key.
  The default remembers 100,000 proofs for about a minute, at most 10,000 of
  one key; past that it refuses the key's next proofs, not those of others.
  For clients that send more, give it a larger `MemoryReplayCache::new`.
- **The JWKS is refetched once for an unknown `kid`**, at most every 10
  seconds; otherwise it is cached for its `Cache-Control: max-age`, bounded
  to 30 s – 1 h.
- **Revocation.** JWT verification sees a revoked token until its `exp`
  (Hekatekey's access tokens live 10 minutes by default). Use the
  introspection mode when revocation — including an agent's kill switch —
  must take effect at once; give the resource its own API key whose token
  settings name the resource.
- **Agents.** Hekatekey tokens carry `kind` (`user`, `client`, `agent`),
  `org_id`, `agent_id` for tokens of or through an agent, and `act` for
  delegated tokens: `token.current_actor()` is who acts for `token.sub`
  right now.
- **Step-up.** `step_up(&auth, &["urn:example:mfa"], Some(300), "...")`
  returns the RFC 9470 challenge; enforcing `acr`/`auth_time` at the
  authorization server comes with its authorization endpoint.
