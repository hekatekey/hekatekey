//! Pushed authorization requests (RFC 9126): what the pushed authorization
//! request endpoint stores, and the `request_uri` it hands back.
//!
//! # The `request_uri`
//!
//! `urn:ietf:params:oauth:request_uri:<reference>` (RFC 9126 §2.2), the
//! reference being 32 bytes from the OS CSPRNG, base64url — 256 bits, far
//! beyond RFC 9101 §10.2's "sufficient entropy" and the 128 bits FAPI 2.0
//! asks for any credential. Storage keeps only its SHA-256
//! ([`hash_request_uri`]), like authorization codes: a database reader
//! cannot turn a stored row back into a usable `request_uri`.
//!
//! # Lifetime and use
//!
//! A pushed request is bound to the client that pushed it, lives for a
//! short time (`expires_in`, [`DEFAULT_REQUEST_URI_TTL_SECONDS`] by
//! default, always under 600 seconds as FAPI 2.0 requires), and is **used
//! once**: [`PushedRequestStore::consume`] marks it at the moment an
//! authorization code is issued from it — not when the authorization
//! endpoint first loads it, so a browser reload or a page that preloads
//! URLs does not burn it (RFC 9126 §4, FAPI 2.0 §5.3.2.2 note 3). A second
//! authorization from the same `request_uri` is refused.
//!
//! # What is stored
//!
//! The authorization request's parameters exactly as the endpoint validated
//! them (for a request object: the object's parameters, never the form
//! around it), whether they came in a signed request object, and the DPoP
//! key the request is bound to (RFC 9449 §10). The authorization endpoint
//! validates them again as it would any request (RFC 9126 §4) — only these
//! parameters apply; whatever else the front-channel request carries is
//! ignored.

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// RFC 9126 §2.2: the URN prefix of every `request_uri` this server issues.
pub const REQUEST_URI_PREFIX: &str = "urn:ietf:params:oauth:request_uri:";

/// Default lifetime of a pushed request (`expires_in`), in seconds.
pub const DEFAULT_REQUEST_URI_TTL_SECONDS: i64 = 60;

/// FAPI 2.0 §5.3.2.2: `expires_in` must be less than 600 seconds.
pub const MAX_REQUEST_URI_TTL_SECONDS: i64 = 599;

/// A fresh `request_uri`: the URN prefix and 256 random bits.
pub fn generate_request_uri() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{REQUEST_URI_PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// What storage keeps for a `request_uri`: its SHA-256, hex.
pub fn hash_request_uri(request_uri: &str) -> String {
    Sha256::digest(request_uri.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `raw` has the form of a `request_uri` this server issues (it
/// may still be unknown, expired or used).
pub fn is_pushed_request_uri(raw: &str) -> bool {
    raw.strip_prefix(REQUEST_URI_PREFIX)
        .is_some_and(|reference| {
            reference.len() == 43
                && reference
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

/// A pushed authorization request as stored.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushedRequest {
    /// [`hash_request_uri`] of the `request_uri`.
    pub request_uri_hash: String,
    /// The client that pushed it; only that client may use it.
    pub client_id: String,
    /// The authorization request's parameters, in order.
    pub parameters: Vec<(String, String)>,
    /// Whether they came in a signed request object (RFC 9101).
    pub signed: bool,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// When an authorization code was issued from it.
    pub consumed_at: Option<DateTime<Utc>>,
}

impl PushedRequest {
    /// Past its `expires_in`.
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }

    /// Whether an authorization request may still start from it.
    pub fn usable(&self, now: DateTime<Utc>) -> bool {
        self.consumed_at.is_none() && !self.is_expired(now)
    }

    /// The value of parameter `name` (first occurrence).
    pub fn parameter(&self, name: &str) -> Option<&str> {
        self.parameters
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }
}

/// Storage for pushed authorization requests.
#[async_trait]
pub trait PushedRequestStore: Send + Sync {
    async fn create_pushed_request(&self, request: &PushedRequest) -> Result<(), Error>;

    /// The request stored under `request_uri_hash`, used or not, expired or
    /// not (the caller decides what either means).
    async fn find_pushed_request(
        &self,
        request_uri_hash: &str,
    ) -> Result<Option<PushedRequest>, Error>;

    /// Mark the request used at `now`, atomically: `true` for the first
    /// caller only.
    async fn consume_pushed_request(
        &self,
        request_uri_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<bool, Error>;

    /// Delete requests that expired before `before`.
    async fn purge_pushed_requests(&self, before: DateTime<Utc>) -> Result<u64, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    // req: rfc9126-2.2-c, rfc9126-2.2-d, rfc9126-7.1-a, rfc9101-11.2.1-b, rfc9101-5.2.1-a, rfc9101-10.2-f
    #[test]
    fn request_uris_are_urns_with_256_random_bits() {
        let a = generate_request_uri();
        let b = generate_request_uri();
        assert!(a.starts_with("urn:ietf:params:oauth:request_uri:"));
        assert_ne!(a, b);
        let reference = a.strip_prefix(REQUEST_URI_PREFIX).unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(reference).unwrap().len(), 32);
        assert!(is_pushed_request_uri(&a));
        assert!(!is_pushed_request_uri(
            "urn:ietf:params:oauth:request_uri:short"
        ));
        assert!(!is_pushed_request_uri("https://client.example/request.jwt"));
        // Stored only hashed.
        assert_eq!(hash_request_uri(&a).len(), 64);
        assert_ne!(hash_request_uri(&a), hash_request_uri(&b));
        assert!(!hash_request_uri(&a).contains(reference));
    }

    #[test]
    fn a_request_is_usable_until_it_expires_or_is_consumed() {
        let now = Utc::now();
        let mut request = PushedRequest {
            request_uri_hash: hash_request_uri(&generate_request_uri()),
            client_id: "wsc_x".into(),
            parameters: vec![("state".into(), "s".into())],
            signed: false,
            created_at: now,
            expires_at: now + Duration::seconds(60),
            consumed_at: None,
        };
        assert!(request.usable(now));
        assert_eq!(request.parameter("state"), Some("s"));
        assert!(!request.usable(now + Duration::seconds(60)));
        request.consumed_at = Some(now);
        assert!(!request.usable(now));
    }
}
