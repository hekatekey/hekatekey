//! The keys SETs are signed with.
//!
//! RS256 (RSASSA-PKCS1-v1_5 with SHA-256, 2048-bit keys): the one algorithm
//! every SSF receiver implements, and the one the CAEP interoperability
//! profile requires (§2.6). They are a key set of their own, published at
//! the transmitter's `jwks_uri`, apart from the ES256 access-token keys, so
//! a key rotation of one never touches the other, and no verifier of
//! access tokens ever meets an RSA key.
//!
//! Keys are generated and signed through `aws-lc-rs` (constant-time,
//! blinded RSA with zero dependence on the pure-Rust `rsa` crate).
//!
//! The private key is kept exactly like an access-token signing key: its
//! PKCS#8 form sealed under the deployment's key-encryption key
//! ([`crate::signing_key::seal_private_key`]), bound to its `kid`.

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::jose::{JwsAlgorithm, JwsSigningKey};
use crate::signing_key::SigningKeyState;

/// Modulus size of a generated key.
pub const RSA_BITS: usize = 2048;

/// The only algorithm SETs are signed with.
pub const SET_SIGNING_ALGORITHM: JwsAlgorithm = JwsAlgorithm::Rs256;

/// A freshly generated key: public JWK and PKCS#8 private key (to be
/// sealed before it is stored).
pub struct NewSetSigningKey {
    pub kid: String,
    pub public_jwk: Value,
    pub private_pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for NewSetSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewSetSigningKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// RFC 7638 thumbprint of an RSA public key from its base64url `n` and
/// `e`.
pub fn rsa_thumbprint(n: &str, e: &str) -> String {
    let canonical = format!(r#"{{"e":"{e}","kty":"RSA","n":"{n}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Generate a 2048-bit RSA key via AWS-LC.
pub fn generate_set_signing_key() -> Result<NewSetSigningKey, Error> {
    let internal = |e: &dyn std::fmt::Display| Error::Internal(format!("SET signing key: {e}"));
    let key = PrivateDecryptingKey::generate(KeySize::Rsa2048).map_err(|e| internal(&e))?;
    let der = key.as_der().map_err(|e| internal(&e))?;
    let private_pkcs8 = Zeroizing::new(der.as_ref().to_vec());
    let signer = open_set_signing_key(&private_pkcs8)?;
    let (n, e) = signer
        .rsa_components()
        .ok_or_else(|| internal(&"an RSA key has modulus and exponent"))?;
    let kid = rsa_thumbprint(&n, &e);
    let public_jwk = signer
        .public_jwk(&kid)
        .ok_or_else(|| internal(&"an RSA key has a public JWK"))?;
    Ok(NewSetSigningKey {
        kid,
        public_jwk,
        private_pkcs8,
    })
}

/// The signer for a stored key's PKCS#8 form.
pub fn open_set_signing_key(private_pkcs8: &[u8]) -> Result<JwsSigningKey, Error> {
    JwsSigningKey::rsa_from_pkcs8(SET_SIGNING_ALGORITHM, private_pkcs8)
}

/// A stored SET signing key: metadata and the public half.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SetSigningKey {
    pub kid: String,
    pub state: SigningKeyState,
    pub public_jwk: Value,
    pub created_at: DateTime<Utc>,
    /// When a retiring key leaves the key set.
    pub retire_after: Option<DateTime<Utc>>,
}

impl SetSigningKey {
    /// Whether the key belongs in the published key set at `now`: the
    /// active key, and retiring keys until `retire_after` (SETs signed just
    /// before a rotation keep verifying — a receiver may hold a polled SET
    /// for a while before checking it).
    pub fn is_published(&self, now: DateTime<Utc>) -> bool {
        match self.state {
            SigningKeyState::Next | SigningKeyState::Active => true,
            SigningKeyState::Retiring => self.retire_after.is_some_and(|at| at > now),
            SigningKeyState::Retired => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jose::parse_public_jwk_set;
    use serde_json::json;

    #[test]
    fn a_generated_key_signs_rs256_under_its_thumbprint() {
        let key = generate_set_signing_key().unwrap();
        assert_eq!(key.public_jwk["kty"], "RSA");
        assert_eq!(key.public_jwk["alg"], "RS256");
        assert_eq!(key.public_jwk["use"], "sig");
        assert_eq!(key.public_jwk["kid"], key.kid);
        assert_eq!(
            key.kid,
            rsa_thumbprint(
                key.public_jwk["n"].as_str().unwrap(),
                key.public_jwk["e"].as_str().unwrap()
            )
        );
        assert!(key.public_jwk.get("d").is_none(), "no private member");
        let n = URL_SAFE_NO_PAD
            .decode(key.public_jwk["n"].as_str().unwrap())
            .unwrap();
        assert_eq!(n.len() * 8, RSA_BITS);
        let signer = open_set_signing_key(&key.private_pkcs8).unwrap();
        let raw = crate::ssf::set::sign_set(&signer, &key.kid, &json!({"iss": "x"})).unwrap();
        let jwks = parse_public_jwk_set(&json!({ "keys": [key.public_jwk] })).unwrap();
        crate::jose::CompactJws::parse(&raw)
            .unwrap()
            .verify(
                crate::jose::VerificationKeys::Public(&jwks),
                &[JwsAlgorithm::Rs256],
            )
            .unwrap();
        assert!(!format!("{key:?}").contains("private"));
    }

    #[test]
    fn retiring_keys_stay_published_until_their_time() {
        let now = Utc::now();
        let key = |state, retire_after| SetSigningKey {
            kid: "k".into(),
            state,
            public_jwk: json!({}),
            created_at: now,
            retire_after,
        };
        assert!(key(SigningKeyState::Active, None).is_published(now));
        assert!(key(
            SigningKeyState::Retiring,
            Some(now + chrono::Duration::seconds(1))
        )
        .is_published(now));
        assert!(!key(SigningKeyState::Retiring, Some(now)).is_published(now));
        assert!(!key(SigningKeyState::Retired, None).is_published(now));
    }
}
