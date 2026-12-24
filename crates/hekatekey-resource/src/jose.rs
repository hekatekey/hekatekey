//! JOSE for resource servers. There is one JWS/JWK implementation in
//! hekatekey — `hekatekey_identity::jose` — shared by DPoP proofs, client
//! assertions (`private_key_jwt`), request objects, authorization grants
//! and access tokens; this module re-exports it and adds the few encoding
//! helpers DPoP needs.
//!
//! What that implementation guarantees, and what this crate relies on:
//! the algorithm comes from an allowlist the caller passes (`none` is never
//! on one; an HMAC algorithm never verifies against a public key), the key
//! must fit the algorithm (`kty`, `crv`, its own `alg`/`use`/`key_ops`),
//! `crit` is refused, RSA keys are at least 2048 bits, and a JWK with
//! private or symmetric material is refused when parsed as public.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use sha2::{Digest, Sha256};

pub use hekatekey_identity::jose::{
    parse_public_jwk, parse_public_jwk_set, CompactJws, Jwk, JwkError, JwkSet, JwsAlgorithm,
    JwsError, VerificationKeys,
};

/// base64url without padding, strict.
pub fn b64_decode(segment: &str) -> Result<Vec<u8>, JwsError> {
    URL_SAFE_NO_PAD
        .decode(segment)
        .map_err(|_| JwsError::Malformed)
}

pub fn b64_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `base64url(SHA-256(input))` — the DPoP `ath` encoding.
pub fn sha256_b64(input: &[u8]) -> String {
    b64_encode(&Sha256::digest(input))
}

/// `algorithms` without the symmetric (HMAC) ones: what a public key may
/// ever verify.
pub fn asymmetric_only(algorithms: &[JwsAlgorithm]) -> Vec<JwsAlgorithm> {
    algorithms
        .iter()
        .copied()
        .filter(|alg| !alg.is_symmetric())
        .collect()
}

#[cfg(test)]
pub(crate) mod test_keys {
    //! Keys and signing helpers for this crate's tests.
    use super::*;
    use hekatekey_identity::jose::JwsSigningKey;
    use serde_json::Value;

    /// A P-256 key pair backed by `aws-lc-rs`.
    pub struct EcKey {
        pub signing: JwsSigningKey,
    }

    impl EcKey {
        pub fn generate() -> Self {
            EcKey {
                signing: JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap(),
            }
        }

        pub fn public_jwk(&self) -> Value {
            let mut jwk = self.signing.public_jwk("test").unwrap();
            if let Some(obj) = jwk.as_object_mut() {
                obj.remove("kid");
                obj.remove("alg");
            }
            jwk
        }

        pub fn thumbprint(&self) -> String {
            parse_public_jwk(&self.public_jwk())
                .unwrap()
                .thumbprint()
                .unwrap()
        }

        pub fn sign(&self, header: &Value, payload: &Value) -> String {
            self.signing.sign_raw_header(header, payload).unwrap()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::EcKey;
    use super::*;
    use serde_json::json;

    #[test]
    fn only_asymmetric_algorithms_remain() {
        let all = asymmetric_only(&JwsAlgorithm::ALL);
        assert!(all.iter().all(|alg| !alg.is_symmetric()));
        assert!(all.contains(&JwsAlgorithm::Es256));
        assert!(!all.contains(&JwsAlgorithm::Hs256));
        for bad in ["none", "es256", "", "RS1"] {
            assert_eq!(JwsAlgorithm::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn private_and_symmetric_keys_are_refused() {
        let ec = EcKey::generate();
        let mut private = ec.public_jwk();
        private["d"] = json!(b64_encode(&[0x42u8; 32]));
        assert!(matches!(
            parse_public_jwk(&private),
            Err(JwkError::PrivateMaterial { .. })
        ));
        assert!(matches!(
            parse_public_jwk(&json!({ "kty": "oct", "k": "c2VjcmV0" })),
            Err(JwkError::PrivateMaterial { .. })
        ));
    }

    #[test]
    fn a_signed_compact_jws_verifies_and_another_keys_does_not() {
        let key = EcKey::generate();
        let token = key.sign(&json!({ "alg": "ES256" }), &json!({ "a": 1 }));
        let jws = CompactJws::parse(&token).unwrap();
        let set = JwkSet {
            keys: vec![parse_public_jwk(&key.public_jwk()).unwrap()],
        };
        assert_eq!(
            jws.verify(VerificationKeys::Public(&set), &[JwsAlgorithm::Es256]),
            Ok(JwsAlgorithm::Es256)
        );
        assert_eq!(jws.claims().unwrap()["a"], 1);
        let other = JwkSet {
            keys: vec![parse_public_jwk(&EcKey::generate().public_jwk()).unwrap()],
        };
        assert_eq!(
            jws.verify(VerificationKeys::Public(&other), &[JwsAlgorithm::Es256]),
            Err(JwsError::BadSignature)
        );
        assert!(matches!(
            jws.verify(VerificationKeys::Public(&set), &[JwsAlgorithm::Es384]),
            Err(JwsError::AlgorithmNotAllowed(_))
        ));
    }
}
