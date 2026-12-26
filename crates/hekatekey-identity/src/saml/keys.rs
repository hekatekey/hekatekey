//! The keys SAML responses are signed with: RSA keys of the deployment, apart
//! from the access-token keys, so that a token key rotation leaves the
//! certificate every Service Provider keeps alone.
//!
//! A key goes `next -> active -> retiring -> retired`, like a token signing
//! key, but only when an operator says so: Service Providers read the metadata
//! days later, or never, and nothing here can tell when all of them have.
//! The metadata publishes every key that is not retired.
//!
//! The certificate is made once, with the key, and stored: Service Providers
//! compare it byte for byte.
//!
//! The private half is sealed like a token signing key's
//! ([`crate::signing_key::seal_private_key`]) and destroyed when the key stops
//! signing.

use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use zeroize::Zeroizing;

use super::xmldsig::build_self_signed_cert;
use crate::signing_key::{generate_key_pair, SealedPrivateKey, SigningAlgorithm, SigningKeyState};

/// The certificate's subject. Service Providers trust the certificate itself,
/// not a name in it.
const COMMON_NAME: &str = "Hekatekey SAML";

/// A stored key: metadata and the public half, as its certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SamlSigningKey {
    pub kid: String,
    pub state: SigningKeyState,
    pub certificate_pem: String,
    pub created_at: DateTime<Utc>,
    pub activated_at: Option<DateTime<Utc>>,
    pub retired_at: Option<DateTime<Utc>>,
}

/// A freshly generated key, its private half (PKCS#8) not sealed yet.
pub struct GeneratedSamlKey {
    pub kid: String,
    pub certificate_pem: String,
    pub private_pkcs8: Zeroizing<Vec<u8>>,
    pub created_at: DateTime<Utc>,
}

impl std::fmt::Debug for GeneratedSamlKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedSamlKey")
            .field("kid", &self.kid)
            .finish_non_exhaustive()
    }
}

/// A key ready to be stored.
#[derive(Clone, Debug)]
pub struct NewSamlSigningKey {
    pub kid: String,
    pub certificate_pem: String,
    pub sealed_private: SealedPrivateKey,
    pub created_at: DateTime<Utc>,
}

/// The key one organization signs with instead of the deployment's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmSamlKey {
    pub kid: String,
    pub certificate_pem: String,
    pub created_at: DateTime<Utc>,
}

/// What a SAML signing key's private half is sealed as.
pub fn seal_label(kid: &str) -> String {
    format!("saml-signing-key:{kid}")
}

/// Generate a 2048-bit RSA key and its self-signed certificate.
pub fn generate_saml_signing_key(now: DateTime<Utc>) -> Result<GeneratedSamlKey, Error> {
    let alg = SigningAlgorithm::Rs256;
    let (jwk, private_pkcs8) = generate_key_pair(alg)?;
    let certificate_pem = build_self_signed_cert(&private_pkcs8, alg, COMMON_NAME, now, &jwk.kid)
        .map_err(|e| Error::Internal(format!("SAML signing certificate: {e}")))?;
    Ok(GeneratedSamlKey {
        kid: jwk.kid,
        certificate_pem,
        private_pkcs8,
        created_at: now,
    })
}

/// The keys the metadata publishes: the active one first, for a Service
/// Provider that reads only one, then the next, then those that no longer sign.
pub fn published(keys: &[SamlSigningKey]) -> Vec<&SamlSigningKey> {
    [
        SigningKeyState::Active,
        SigningKeyState::Next,
        SigningKeyState::Retiring,
    ]
    .into_iter()
    .flat_map(|state| keys.iter().filter(move |key| key.state == state))
    .collect()
}

/// What an operator's step does to a key in some state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyStep {
    /// The key changes state.
    Take,
    /// It is already there: a repeated request.
    Done,
    /// The key cannot take the step.
    Refuse,
}

/// Only the prepared key can become the one that signs.
pub fn activation_step(state: SigningKeyState) -> KeyStep {
    match state {
        SigningKeyState::Next => KeyStep::Take,
        SigningKeyState::Active => KeyStep::Done,
        SigningKeyState::Retiring | SigningKeyState::Retired => KeyStep::Refuse,
    }
}

/// Any key but the active one can leave the metadata: the previous one, or a
/// prepared one that is not wanted after all.
pub fn retirement_step(state: SigningKeyState) -> KeyStep {
    match state {
        SigningKeyState::Next | SigningKeyState::Retiring => KeyStep::Take,
        SigningKeyState::Retired => KeyStep::Done,
        SigningKeyState::Active => KeyStep::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::saml::xmldsig::{SamlSigningAlgorithm, SamlXmlSigner};

    #[test]
    fn a_generated_key_signs_under_its_own_certificate_only() {
        let now = Utc::now();
        let key = generate_saml_signing_key(now).unwrap();
        let other = generate_saml_signing_key(now).unwrap();
        assert_ne!(key.kid, other.kid);
        let signer = |private: &[u8], certificate: &str| {
            SamlXmlSigner::from_pkcs8_and_cert(
                SamlSigningAlgorithm::RsaSha256,
                private,
                certificate,
            )
        };
        assert!(signer(&key.private_pkcs8, &key.certificate_pem).is_ok());
        assert!(signer(&key.private_pkcs8, &other.certificate_pem).is_err());
    }

    #[test]
    fn steps_only_go_forward() {
        use KeyStep::{Done, Refuse, Take};
        use SigningKeyState::{Active, Next, Retired, Retiring};
        for (state, activation, retirement) in [
            (Next, Take, Take),
            (Active, Done, Refuse),
            (Retiring, Refuse, Take),
            (Retired, Refuse, Done),
        ] {
            assert_eq!(activation_step(state), activation, "{state:?}");
            assert_eq!(retirement_step(state), retirement, "{state:?}");
        }
    }
}
