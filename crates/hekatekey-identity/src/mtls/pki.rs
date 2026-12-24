//! The PKI method's chain validation (RFC 8705 §2.1): the client's
//! certificate must chain, through the intermediates it sent, to one of the
//! configured certificate authorities, be within its validity period and,
//! when it has an extended key usage, allow TLS client authentication.
//! `webpki` does the path building and signature checks (RFC 8705 §7.5).
//!
//! A trust anchor need not be a root: listing an issuing intermediate
//! trusts exactly the certificates it issues, which is also how a
//! deployment whose proxy forwards only the leaf certificate validates it
//! (RFC 8705 §7.4 recommends trusting only CAs whose issuance the
//! deployment accepts).

use std::time::Duration;

use rustls_pki_types::{CertificateDer, UnixTime};

use super::{pem_certificates, ClientCertificate};

/// Why a chain did not validate.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PkiError {
    #[error("no certificate authority is configured for tls_client_auth")]
    NoTrustAnchors,
    #[error("a configured certificate authority is not a usable certificate: {0}")]
    BadAnchor(String),
    #[error("the client certificate does not chain to a trusted certificate authority: {0}")]
    Untrusted(String),
}

/// The certificate authorities `tls_client_auth` certificates must chain to
/// (DER).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustAnchors {
    ders: Vec<Vec<u8>>,
}

impl TrustAnchors {
    /// From DER certificates, each checked to be usable as an anchor.
    pub fn from_ders(ders: Vec<Vec<u8>>) -> Result<Self, PkiError> {
        for der in &ders {
            let cert = CertificateDer::from(der.as_slice());
            webpki::anchor_from_trusted_cert(&cert)
                .map_err(|e| PkiError::BadAnchor(e.to_string()))?;
        }
        Ok(TrustAnchors { ders })
    }

    /// From one or more PEM texts (each may hold several certificates).
    pub fn from_pem<'a>(texts: impl IntoIterator<Item = &'a str>) -> Result<Self, PkiError> {
        let mut ders = Vec::new();
        for text in texts {
            let found = pem_certificates(text).map_err(|e| PkiError::BadAnchor(e.to_string()))?;
            if found.is_empty() {
                return Err(PkiError::BadAnchor(
                    "no -----BEGIN CERTIFICATE----- block".to_string(),
                ));
            }
            ders.extend(found);
        }
        Self::from_ders(ders)
    }

    /// Both sets.
    pub fn union(&self, other: &TrustAnchors) -> TrustAnchors {
        let mut ders = self.ders.clone();
        for der in &other.ders {
            if !ders.contains(der) {
                ders.push(der.clone());
            }
        }
        TrustAnchors { ders }
    }

    pub fn is_empty(&self) -> bool {
        self.ders.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ders.len()
    }

    /// The anchors' DER encodings.
    pub fn ders(&self) -> &[Vec<u8>] {
        &self.ders
    }
}

/// Whether `certificate` (with the intermediates it came with) chains to
/// one of `anchors` at `now` (Unix seconds), for TLS client authentication.
pub fn verify_client_chain(
    certificate: &ClientCertificate,
    anchors: &TrustAnchors,
    now: u64,
) -> Result<(), PkiError> {
    if anchors.is_empty() {
        return Err(PkiError::NoTrustAnchors);
    }
    let anchor_certs: Vec<CertificateDer<'_>> = anchors
        .ders
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    let trust_anchors = anchor_certs
        .iter()
        .map(|cert| webpki::anchor_from_trusted_cert(cert))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| PkiError::BadAnchor(e.to_string()))?;
    let leaf = CertificateDer::from(certificate.der());
    let end_entity =
        webpki::EndEntityCert::try_from(&leaf).map_err(|e| PkiError::Untrusted(e.to_string()))?;
    let intermediates: Vec<CertificateDer<'_>> = certificate
        .intermediates()
        .iter()
        .map(|der| CertificateDer::from(der.as_slice()))
        .collect();
    end_entity
        .verify_for_usage(
            webpki::ALL_VERIFICATION_ALGS,
            &trust_anchors,
            &intermediates,
            UnixTime::since_unix_epoch(Duration::from_secs(now)),
            webpki::KeyUsage::client_auth(),
            None,
            None,
        )
        .map(|_| ())
        .map_err(|e| PkiError::Untrusted(e.to_string()))
}
