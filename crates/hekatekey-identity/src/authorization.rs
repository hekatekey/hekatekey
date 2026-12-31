//! The authorization-code grant's state: codes, PKCE, consent grants and
//! the resource registry. Pure types, rules and storage traits.
//!
//! # Authorization codes
//!
//! A code is 32 bytes from the OS CSPRNG (base64url, prefixed `wac_`),
//! handed to the client once and stored only as its SHA-256
//! ([`hash_authorization_code`]). The row binds everything the token request
//! must match or carry forward: the client, the redirect URI as sent, the
//! PKCE challenge, the scopes and resources, the nonce, the user,
//! organization and session, and when and how the user authenticated. A
//! code lives [`DEFAULT_CODE_TTL_SECONDS`] by default.
//!
//! **Single use.** [`AuthorizationCodeStore::redeem`] marks a code consumed
//! atomically and reports a second presentation as
//! [`CodeRedemption::AlreadyUsed`]. RFC 6749 §4.1.2 says the server SHOULD
//! then revoke what the code produced, so the store also remembers the
//! refresh family and access-token `jti` issued from each code
//! ([`AuthorizationCodeStore::record_issued`]), and a replay revokes both.
//! A replay that arrives while the tokens are still being issued is
//! remembered, and the redemption revokes them itself.
//!
//! # PKCE (RFC 7636)
//!
//! Only `S256` ([`verify_pkce`]): `plain` exposes the verifier to anyone
//! who sees the authorization request, and OAuth 2.1 §4.1.1 forbids it.
//! The challenge is stored with the code and never returned anywhere.
//!
//! # Consent
//!
//! [`ConsentGrant`]: the scopes a user granted a client within one
//! organization. A new approval UNIONS with what was granted before
//! (incremental consent), so asking for one more scope later shows only the
//! question that is new, and a narrower request never shrinks the grant.
//!
//! # Resources (RFC 8707)
//!
//! [`ResourceServer`]: an API the deployment knows, by its resource
//! indicator (an absolute URI without a fragment). Registered globally or
//! for one organization; a `resource` parameter must name one registered
//! for the organization a token is issued in (or globally), and becomes the
//! access token's `aud`.

use std::collections::BTreeMap;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Default lifetime of an authorization code (RFC 6749 §4.1.2 recommends at
/// most ten minutes; one is plenty for a redirect and a back-channel call).
pub const DEFAULT_CODE_TTL_SECONDS: i64 = 60;

/// Every authorization code starts with this and an underscore.
pub const AUTHORIZATION_CODE_PREFIX: &str = "wac";

/// A fresh code: 256 bits from the OS CSPRNG, so guessing one has
/// probability 2^-256 per try.
pub fn generate_authorization_code() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!(
        "{AUTHORIZATION_CODE_PREFIX}_{}",
        URL_SAFE_NO_PAD.encode(bytes)
    )
}

/// What storage keeps for a code: its SHA-256, hex.
pub fn hash_authorization_code(code: &str) -> String {
    hex(&Sha256::digest(code.as_bytes()))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The PKCE methods accepted: `S256` only.
pub const PKCE_METHOD_S256: &str = "S256";

/// RFC 7636 §4.1/§4.2: 43 to 128 characters of `[A-Za-z0-9-._~]`. The same
/// grammar applies to a verifier and to an S256 challenge (base64url of a
/// SHA-256 is 43 characters of it).
pub fn is_valid_pkce_value(raw: &str) -> bool {
    (43..=128).contains(&raw.len())
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// `BASE64URL(SHA256(ASCII(code_verifier)))` (RFC 7636 §4.2).
pub fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Whether `verifier` answers `challenge` under `method`. Only
/// [`PKCE_METHOD_S256`] can succeed. Compared in constant time.
pub fn verify_pkce(method: &str, challenge: &str, verifier: &str) -> bool {
    if method != PKCE_METHOD_S256 || !is_valid_pkce_value(verifier) {
        return false;
    }
    constant_time_eq(s256_challenge(verifier).as_bytes(), challenge.as_bytes())
}

/// Byte-wise equality whose running time depends only on the lengths.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// A code as stored (never the code itself).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationCode {
    pub code_hash: String,
    pub client_id: String,
    /// The `redirect_uri` parameter of the authorization request, exactly
    /// as sent; `None` when the request omitted it (the token request must
    /// then omit it too, or send the registered one).
    pub redirect_uri: Option<String>,
    /// The redirect URI the response actually went to.
    pub effective_redirect_uri: String,
    pub user_id: Uuid,
    pub org_id: Uuid,
    pub session_id: Uuid,
    /// Granted scope tokens, sorted.
    pub scopes: Vec<String>,
    /// RFC 8707 resource indicators the token's `aud` will carry.
    pub resources: Vec<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub nonce: Option<String>,
    pub auth_time: DateTime<Utc>,
    pub acr: Option<String>,
    pub amr: Vec<String>,
    /// The OpenID Connect `claims` request, as parsed JSON.
    pub claims: Option<serde_json::Value>,
    /// Whether the authorization request was an OpenID Connect one
    /// (`openid` in scope): only then does the token response carry an ID
    /// token.
    pub openid: bool,
    /// Whether offline access was granted (the refresh token outlives the
    /// session).
    pub offline_access: bool,
    /// RFC 9449 §10: the `dpop_jkt` of the authorization request; the code
    /// is redeemed only with a DPoP proof by that key.
    #[serde(default)]
    pub dpop_jkt: Option<String>,
    /// RFC 9396: the authorization details the user approved (enriched).
    #[serde(default)]
    pub authorization_details: Option<serde_json::Value>,
    /// Extra authorization parameters, by name. A session-note mapper reads
    /// each as `client_request_param_<name>`. Absent on a code stored before
    /// this field.
    #[serde(default)]
    pub additional_params: BTreeMap<String, String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub consumed_at: Option<DateTime<Utc>>,
}

impl AuthorizationCode {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        now >= self.expires_at
    }
}

/// What the tokens issued from a code were, so a replay can revoke them.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedFromCode {
    pub family_id: Option<Uuid>,
    pub access_token_jti: Option<Uuid>,
    pub access_token_expires_at: Option<DateTime<Utc>>,
}

/// The outcome of [`AuthorizationCodeStore::redeem`].
#[derive(Clone, Debug, PartialEq)]
pub enum CodeRedemption {
    /// First presentation: the code is now consumed.
    Redeemed(AuthorizationCode),
    /// Presented before. `issued` is what the first redemption produced.
    AlreadyUsed {
        code: AuthorizationCode,
        issued: IssuedFromCode,
    },
    /// No such code.
    Unknown,
}

#[async_trait]
pub trait AuthorizationCodeStore: Send + Sync {
    async fn create_code(&self, code: &AuthorizationCode) -> Result<(), Error>;

    /// Consume the code with this hash, atomically: of two concurrent
    /// redemptions exactly one is [`CodeRedemption::Redeemed`]. Expiry is
    /// the caller's check (an expired code is still reported, so a replay of
    /// an expired code is still detectable). A second presentation is
    /// remembered for [`Self::record_issued`].
    async fn redeem_code(
        &self,
        code_hash: &str,
        now: DateTime<Utc>,
    ) -> Result<CodeRedemption, Error>;

    /// Remember what was issued from a redeemed code. Returns whether the
    /// code was presented again before this: that replay had nothing to
    /// revoke yet, so the caller revokes `issued`. Of a replay and a record
    /// at the same time, at least one sees the other.
    async fn record_issued(&self, code_hash: &str, issued: &IssuedFromCode) -> Result<bool, Error>;

    /// Delete codes that expired before `before`. Returns how many.
    async fn purge_codes(&self, before: DateTime<Utc>) -> Result<u64, Error>;
}

/// The scopes a user granted a client in one organization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentGrant {
    pub user_id: Uuid,
    pub client_id: String,
    pub org_id: Uuid,
    /// Sorted, unique.
    pub scopes: Vec<String>,
    pub granted_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl ConsentGrant {
    /// Whether every one of `requested` was already granted.
    pub fn covers(&self, requested: &[String]) -> bool {
        requested.iter().all(|scope| self.scopes.contains(scope))
    }
}

/// `a ∪ b`, sorted and unique.
pub fn union_scopes(a: &[String], b: &[String]) -> Vec<String> {
    let mut all: Vec<String> = a.iter().chain(b).cloned().collect();
    all.sort();
    all.dedup();
    all
}

#[async_trait]
pub trait ConsentStore: Send + Sync {
    async fn get_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<Option<ConsentGrant>, Error>;

    /// Add `scopes` to the grant (creating it), returning the union.
    async fn grant_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
        scopes: &[String],
    ) -> Result<ConsentGrant, Error>;

    /// Withdraw the grant entirely.
    async fn revoke_consent(
        &self,
        user_id: Uuid,
        client_id: &str,
        org_id: Uuid,
    ) -> Result<(), Error>;

    /// Every grant of a user (their "connected applications").
    async fn list_consents(&self, user_id: Uuid) -> Result<Vec<ConsentGrant>, Error>;
}

/// An API tokens can be issued for (RFC 8707).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceServer {
    /// The resource indicator, e.g. `https://api.example.com`.
    pub resource: String,
    /// `None`: available to every organization.
    pub org_id: Option<Uuid>,
    pub name: String,
    pub created_at: DateTime<Utc>,
}

/// Why a resource indicator was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResourceError {
    #[error("a resource indicator must be an absolute URI")]
    NotAbsolute,
    #[error("a resource indicator must not contain a fragment")]
    Fragment,
}

/// RFC 8707 §2: an absolute URI (a scheme and a hierarchical part), no
/// fragment, at most 2000 characters and no whitespace.
pub fn validate_resource_indicator(raw: &str) -> Result<(), ResourceError> {
    if raw.contains('#') {
        return Err(ResourceError::Fragment);
    }
    let Some((scheme, rest)) = raw.split_once(':') else {
        return Err(ResourceError::NotAbsolute);
    };
    let scheme_ok = scheme
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'));
    if !scheme_ok
        || rest.is_empty()
        || raw.len() > 2000
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(ResourceError::NotAbsolute);
    }
    Ok(())
}

#[async_trait]
pub trait ResourceStore: Send + Sync {
    /// The resource registered as `resource` for `org_id` or globally.
    async fn find_resource(
        &self,
        resource: &str,
        org_id: Option<Uuid>,
    ) -> Result<Option<ResourceServer>, Error>;

    /// Register a resource (`org_id` `None`: globally).
    async fn create_resource(&self, resource: &ResourceServer) -> Result<ResourceServer, Error>;

    /// Resources of `org_id` (`None`: the global ones).
    async fn list_resources(&self, org_id: Option<Uuid>) -> Result<Vec<ResourceServer>, Error>;

    async fn delete_resource(&self, resource: &str, org_id: Option<Uuid>) -> Result<(), Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: fapi2-sp-5.4.1-f
    // req: rfc6749-10.10-a, rfc6749-10.10-b, oauth-2.1-7.7-a, oauth-2.1-7.7-b, oauth-2.1-1.4.2-b, rfc7636-4.4-b, rfc7636-7.2-b, oauth-2.1-4.1.2-g
    #[test]
    fn codes_are_256_bit_random_and_stored_hashed() {
        let a = generate_authorization_code();
        let b = generate_authorization_code();
        assert_ne!(a, b);
        assert!(a.starts_with("wac_"));
        let raw = URL_SAFE_NO_PAD
            .decode(a.trim_start_matches("wac_"))
            .unwrap();
        assert_eq!(raw.len(), 32);
        let hash = hash_authorization_code(&a);
        assert_eq!(hash.len(), 64);
        assert!(!hash.contains(&a));
        assert_eq!(hash, hash_authorization_code(&a));
    }

    // req: rfc7636-4.2-a, rfc7636-4.6-a, rfc7636-4.6-b, rfc7636-4.6-c
    #[test]
    fn s256_matches_the_rfc_7636_appendix_b_example() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
        assert_eq!(s256_challenge(verifier), challenge);
        assert!(verify_pkce("S256", challenge, verifier));
        assert!(!verify_pkce("S256", challenge, &verifier.replace('d', "e")));
    }

    // req: oauth-2.1-4.1.1-h, rfc7636-4.2-b
    #[test]
    fn plain_and_malformed_values_never_verify() {
        let verifier = "a".repeat(43);
        assert!(!verify_pkce("plain", &verifier, &verifier));
        assert!(!verify_pkce("s256", &s256_challenge(&verifier), &verifier));
        assert!(is_valid_pkce_value(&"a".repeat(43)));
        assert!(is_valid_pkce_value(&"Az09-._~".repeat(16)));
        assert!(!is_valid_pkce_value(&"a".repeat(42)));
        assert!(!is_valid_pkce_value(&"a".repeat(129)));
        assert!(!is_valid_pkce_value(&format!("{}+", "a".repeat(43))));
        assert!(!is_valid_pkce_value(&format!("{}=", "a".repeat(43))));
        let short = "a".repeat(42);
        assert!(!verify_pkce("S256", &s256_challenge(&short), &short));
    }

    // req: rfc8707-2-a, rfc8707-2-b
    #[test]
    fn resource_indicators_are_absolute_without_fragment() {
        for good in [
            "https://api.example.com",
            "https://api.example.com/v1?tenant=a",
            "urn:example:api",
        ] {
            assert!(validate_resource_indicator(good).is_ok(), "{good}");
        }
        assert_eq!(
            validate_resource_indicator("https://api.example.com/#x"),
            Err(ResourceError::Fragment)
        );
        for bad in [
            "/relative",
            "api.example.com",
            "",
            "https:",
            "1http://x",
            "https://a b",
        ] {
            assert_eq!(
                validate_resource_indicator(bad),
                Err(ResourceError::NotAbsolute),
                "{bad}"
            );
        }
    }

    #[test]
    fn consent_unions_and_covers() {
        let now = Utc::now();
        let grant = ConsentGrant {
            user_id: Uuid::nil(),
            client_id: "c".to_string(),
            org_id: Uuid::nil(),
            scopes: vec!["email".to_string(), "openid".to_string()],
            granted_at: now,
            updated_at: now,
        };
        assert!(grant.covers(&["openid".to_string()]));
        assert!(!grant.covers(&["openid".to_string(), "profile".to_string()]));
        assert_eq!(
            union_scopes(&grant.scopes, &["profile".to_string(), "email".to_string()]),
            vec!["email", "openid", "profile"]
        );
    }

    #[test]
    fn constant_time_eq_compares_bytes() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
