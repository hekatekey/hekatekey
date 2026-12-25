//! What an API or an MCP server links to accept Hekatekey access tokens.
//!
//! A protected resource needs to answer four questions about every request,
//! and to answer "no" in the way OAuth clients understand:
//!
//! - **Is this a token the authorization server issued, for me?**
//!   [`token::verify_jwt`] checks an RFC 9068 JWT (`typ: at+jwt`, issuer,
//!   audience = this resource, lifetime, an asymmetric `alg` from an
//!   allowlist) against the issuer's JWKS, which [`discovery::Discovery`]
//!   finds through RFC 8414 metadata and caches; or
//!   [`introspection::IntrospectionClient`] asks the issuer (RFC 7662), with
//!   a cache that never outlives a token's `exp`.
//! - **Is the caller the party the token was issued to?** For a DPoP-bound
//!   token (`cnf.jkt`), [`dpop`] verifies the proof (RFC 9449 §4.3 and §7:
//!   `typ`, `alg`, public `jwk`, signature, `htm`, `htu`, `iat`, `ath`,
//!   `jti` replay, optional server nonces) and the key binding. The same
//!   module is what the Hekatekey server itself runs at its token endpoint.
//!   For a certificate-bound token (`cnf.x5t#S256`, RFC 8705 §3), the
//!   request must present that TLS client certificate — from the TLS
//!   connection or from a header set by the deployment's own proxy
//!   ([`server::CertificateSource`]).
//! - **May it do this?** Scope checks, and step-up (RFC 9470).
//! - **If not, what should it do next?** [`challenge`] writes RFC 6750 /
//!   RFC 9449 `WWW-Authenticate` challenges with `resource_metadata`
//!   (RFC 9728 §5.1) — 401 to authenticate, 403 `insufficient_scope` with
//!   the scopes needed, `use_dpop_nonce` with a fresh `DPoP-Nonce` — and
//!   [`metadata`] builds the RFC 9728 document a client discovers the
//!   authorization server from.
//!
//! [`server::ResourceServer`] puts it all together over framework-agnostic
//! `http` types; the `axum` feature (on by default) adds a layer, an
//! extractor and the metadata route ([`mod@axum`]).
//!
//! This crate performs no database access and reads no environment: all
//! configuration is passed in ([`server::ResourceServerConfig`]).

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod challenge;
pub mod credentials;
pub mod discovery;
pub mod dpop;
pub mod introspection;
pub mod jose;
pub mod metadata;
pub mod server;
pub mod token;

#[cfg(feature = "axum")]
pub mod axum;

pub use challenge::{AuthScheme, Challenge, ErrorCode};
pub use dpop::{DpopPolicy, DpopVerifier, NonceIssuer, ReplayCache, VerifiedProof};
pub use jose::JwsAlgorithm;
pub use metadata::ProtectedResourceMetadata;
pub use server::{
    Authenticated, CertificateSource, DpopMode, Rejection, ResourceServer, ResourceServerConfig,
    VerificationMode,
};
pub use token::{AccessToken, Actor};
