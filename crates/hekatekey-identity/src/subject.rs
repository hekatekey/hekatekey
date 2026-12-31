//! Subject identifiers per client (OpenID Connect Core §8): the `sub` an
//! ID token, userinfo response or access token gives a user.
//!
//! - `public` — the same for every client: the user id.
//! - `pairwise` — different per *sector* (the host of the client's
//!   `sector_identifier_uri`, else the host of its redirect URIs), so
//!   clients of different sectors cannot correlate a user by `sub`:
//!   `base64url(SHA-256(sector || 0x00 || user_id || 0x00 || salt))`
//!   (§8.1's construction with unambiguous separators). The salt is a
//!   per-deployment secret; changing it changes every pairwise `sub`.
//!
//! [`SubjectResolver`] is the seam the authorization, token and userinfo
//! endpoints call.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::oauth_client::{OAuthClient, SubjectType};

/// The sector a pairwise `sub` is computed for: the host of
/// `sector_identifier_uri`, else the host of the (single-host) redirect
/// URIs, lowercase. `None` for a client with neither.
pub fn sector_identifier(client: &OAuthClient) -> Option<String> {
    let host = |raw: &str| {
        url::Url::parse(raw)
            .ok()
            .and_then(|url| url.host_str().map(str::to_ascii_lowercase))
    };
    if let Some(uri) = &client.metadata.sector_identifier_uri {
        return host(uri);
    }
    client
        .metadata
        .redirect_uris
        .iter()
        .find_map(|uri| host(uri))
        .or_else(|| crate::oauth_client::ciba_sector_uri(&client.metadata).and_then(host))
}

/// Keycloak's `SHA256PairwiseSubMapper.generateSub`: SHA-256 of the sector,
/// the local user id and the mapper's salt, then the UUID Keycloak prints
/// (`UUID.nameUUIDFromBytes` of that digest). The salt stays inside the
/// SHA-256. The UUID step is the claim text a migrated client already has,
/// not a signature and not a password hash.
pub fn keycloak_pairwise_sub(sector: &str, local_sub: &str, salt: &str) -> String {
    let mut sha = Sha256::new();
    sha.update(sector.as_bytes());
    sha.update(local_sub.as_bytes());
    sha.update(salt.as_bytes());
    let digest = sha.finalize();
    let named = {
        use md5::Digest;
        let mut md = md5::Md5::new();
        md.update(digest.as_slice());
        md.finalize()
    };
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&named);
    bytes[6] = (bytes[6] & 0x0f) | 0x30;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes).to_string()
}

/// Computes `sub` values.
pub struct SubjectResolver {
    salt: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for SubjectResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SubjectResolver")
    }
}

impl SubjectResolver {
    /// With the deployment's pairwise salt (at least 16 bytes).
    pub fn new(salt: &[u8]) -> Self {
        assert!(
            salt.len() >= 16,
            "the pairwise salt must be at least 16 bytes"
        );
        SubjectResolver {
            salt: Zeroizing::new(salt.to_vec()),
        }
    }

    /// The pairwise `sub` of `user_id` in `sector`.
    pub fn pairwise(&self, sector: &str, user_id: Uuid) -> String {
        let mut hash = Sha256::new();
        hash.update(sector.as_bytes());
        hash.update([0]);
        hash.update(user_id.as_hyphenated().to_string().as_bytes());
        hash.update([0]);
        hash.update(self.salt.as_slice());
        URL_SAFE_NO_PAD.encode(hash.finalize())
    }

    /// The `sub` `client` sees for `user_id`.
    pub fn subject_for(&self, client: &OAuthClient, user_id: Uuid) -> String {
        match (client.subject_type(), sector_identifier(client)) {
            (SubjectType::Pairwise, Some(sector)) => self.pairwise(&sector, user_id),
            _ => user_id.to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth_client::{
        validate_metadata, ClientMetadata, ClientSource, RegistrationPolicy,
    };
    use chrono::Utc;
    use serde_json::json;

    fn client(metadata: serde_json::Value) -> OAuthClient {
        let metadata = validate_metadata(
            ClientMetadata::from_json(&metadata).unwrap(),
            &RegistrationPolicy::default(),
        )
        .unwrap();
        OAuthClient {
            client_id: crate::oauth_client::generate_client_id(),
            org_id: None,
            metadata,
            source: ClientSource::Admin,
            enabled: true,
            created_at: Utc::now(),
            updated_at: Utc::now(),
            has_secret: false,
            secret_expires_at: None,
            last_used_at: None,
        }
    }

    // req: oidc-registration-2-q, oidc-registration-2-r
    #[test]
    fn pairwise_subjects_are_per_sector_and_public_ones_are_the_user_id() {
        let resolver = SubjectResolver::new(&[7u8; 32]);
        let user = Uuid::now_v7();
        let public = client(json!({"redirect_uris": ["https://a.example.com/cb"]}));
        assert_eq!(resolver.subject_for(&public, user), user.to_string());

        let a1 = client(
            json!({"redirect_uris": ["https://a.example.com/cb"], "subject_type": "pairwise"}),
        );
        let a2 = client(
            json!({"redirect_uris": ["https://A.example.com/other"], "subject_type": "pairwise"}),
        );
        let b = client(
            json!({"redirect_uris": ["https://b.example.com/cb"], "subject_type": "pairwise"}),
        );
        let sub_a1 = resolver.subject_for(&a1, user);
        assert_ne!(sub_a1, user.to_string());
        // Same sector, same sub; another sector, another sub.
        assert_eq!(sub_a1, resolver.subject_for(&a2, user));
        assert_ne!(sub_a1, resolver.subject_for(&b, user));
        // Another user in the same sector differs.
        assert_ne!(sub_a1, resolver.subject_for(&a1, Uuid::now_v7()));
        // The sector_identifier_uri's host decides when registered.
        let with_sector = client(json!({
            "redirect_uris": ["https://x.example.com/cb", "https://y.example.com/cb"],
            "subject_type": "pairwise",
            "sector_identifier_uri": "https://a.example.com/sector.json"
        }));
        assert_eq!(
            sector_identifier(&with_sector).as_deref(),
            Some("a.example.com")
        );
        assert_eq!(resolver.subject_for(&with_sector, user), sub_a1);
        // A different salt changes every pairwise sub.
        assert_ne!(
            SubjectResolver::new(&[8u8; 32]).subject_for(&a1, user),
            sub_a1
        );
    }

    /// `SHA256PairwiseSubMapper` of Keycloak 26.8.4, checked against an
    /// independent SHA-256 then `UUID.nameUUIDFromBytes`.
    #[test]
    fn keycloak_pairwise_sub_is_the_uuid_of_the_salted_sha256() {
        let sub = keycloak_pairwise_sub(
            "app.example.test",
            "6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f",
            "salt-0123456789abcdef",
        );
        assert_eq!(sub, "f4aa5950-c926-304b-b32e-1c57201ae990");
        assert_ne!(
            sub,
            keycloak_pairwise_sub(
                "other.example.test",
                "6f1c3b0e-2d4a-4c8e-9b7f-1a2b3c4d5e6f",
                "salt-0123456789abcdef",
            )
        );
    }
}
