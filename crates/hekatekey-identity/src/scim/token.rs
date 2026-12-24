//! SCIM bearer tokens: what an organization's identity provider (Entra ID,
//! Okta, ...) authenticates its provisioning requests with.
//!
//! A token is `wsscim_` followed by 32 bytes from the OS CSPRNG
//! (base64url) — 256 bits, so it cannot be guessed (RFC 7644 §7.4). It is
//! shown once, when an owner or admin mints it; storage keeps only its
//! SHA-256 (a high-entropy secret needs no slow hash). Every token belongs
//! to one organization, has a provisioning domain (whose `externalId`
//! values it reads and writes), may be read-only, expires, and can be
//! revoked.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

/// Every SCIM token starts with this and an underscore.
pub const SCIM_TOKEN_PREFIX: &str = "wsscim";

/// The provisioning domain a token gets when none is named, and the one
/// access tokens and API keys act in.
pub const DEFAULT_PROVISIONING_DOMAIN: &str = "default";

/// A fresh token. Shown to the administrator once.
pub fn generate_scim_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    format!("{SCIM_TOKEN_PREFIX}_{}", URL_SAFE_NO_PAD.encode(bytes))
}

/// What storage keeps for `token`: its SHA-256, as hex.
pub fn hash_scim_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Whether `raw` has the shape of a SCIM token.
pub fn looks_like_scim_token(raw: &str) -> bool {
    raw.strip_prefix(SCIM_TOKEN_PREFIX)
        .and_then(|rest| rest.strip_prefix('_'))
        .is_some_and(|rest| rest.len() == 43)
}

/// Whether `domain` is a valid provisioning domain name: 1–64 characters of
/// `a-z`, `0-9`, `.`, `_`, `-`.
pub fn is_valid_domain(domain: &str) -> bool {
    !domain.is_empty()
        && domain.len() <= 64
        && domain
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-'))
}

/// A stored SCIM token (never the token itself).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimToken {
    pub token_id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub provisioning_domain: String,
    pub read_only: bool,
    pub created_by: Option<Uuid>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_used_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

impl ScimToken {
    /// Whether the token authenticates requests at `now`.
    pub fn is_usable(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && now < self.expires_at
    }
}

/// A token to store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewScimToken {
    pub org_id: Uuid,
    pub name: String,
    pub provisioning_domain: String,
    pub read_only: bool,
    pub created_by: Option<Uuid>,
    pub expires_at: DateTime<Utc>,
    /// [`hash_scim_token`] of the token.
    pub token_hash: String,
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    // req: rfc7644-7.4-a
    #[test]
    fn tokens_have_256_bits_and_a_recognisable_shape() {
        let a = generate_scim_token();
        let b = generate_scim_token();
        assert_ne!(a, b);
        assert!(looks_like_scim_token(&a));
        let secret = a.strip_prefix("wsscim_").unwrap();
        assert_eq!(URL_SAFE_NO_PAD.decode(secret).unwrap().len(), 32);
        assert_eq!(hash_scim_token(&a).len(), 64);
        assert_ne!(hash_scim_token(&a), hash_scim_token(&b));
        assert!(!looks_like_scim_token("wsk_abc"));
    }

    // req: rfc7644-7.4-c
    #[test]
    fn a_token_stops_working_when_it_expires_or_is_revoked() {
        let now = Utc::now();
        let mut token = ScimToken {
            token_id: Uuid::nil(),
            org_id: Uuid::nil(),
            name: "entra".into(),
            provisioning_domain: DEFAULT_PROVISIONING_DOMAIN.into(),
            read_only: false,
            created_by: None,
            created_at: now,
            expires_at: now + Duration::days(1),
            last_used_at: None,
            revoked_at: None,
        };
        assert!(token.is_usable(now));
        assert!(!token.is_usable(now + Duration::days(2)));
        token.revoked_at = Some(now);
        assert!(!token.is_usable(now));
    }

    #[test]
    fn domains_are_short_lowercase_names() {
        assert!(is_valid_domain("entra-prod"));
        assert!(!is_valid_domain(""));
        assert!(!is_valid_domain("Entra"));
        assert!(!is_valid_domain(&"a".repeat(65)));
    }
}
