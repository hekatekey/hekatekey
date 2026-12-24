//! The `mtls` block of the global settings document and the top-level
//! `mtlsBaseUrl` (see `docs/configuration.md`, "Mutual TLS").

use axum::http::HeaderName;
use hekatekey_identity::mtls::{CertificateHeaderFormat, TrustAnchors};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::settings::SettingsErrors;

/// Mutual-TLS client authentication and certificate-bound tokens
/// (RFC 8705), as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct MtlsSettingsDocument {
    /// Offer `tls_client_auth` and `self_signed_tls_client_auth` and
    /// certificate-bound access tokens, and read client certificates at
    /// all. Off by default.
    pub enabled: bool,
    /// The request header a trusted proxy (`trustedProxies`) forwards the
    /// client's certificate in, e.g. `X-Client-Cert`,
    /// `X-SSL-Client-Cert`, `Client-Cert` or `X-Forwarded-Client-Cert`.
    /// `null`: certificates come only from TLS this server terminates
    /// itself (`hekatekey serve --tls-cert`).
    pub client_certificate_header: Option<String>,
    /// How that header encodes the certificate: `pem` (PEM, URL-encoded or
    /// not, or bare base64 DER), `rfc9440` (`:base64:`) or `xfcc` (Envoy
    /// `x-forwarded-client-cert`).
    pub client_certificate_header_format: String,
    /// PEM certificates of the certificate authorities `tls_client_auth`
    /// certificates must chain to (each entry may hold several). An issuing
    /// intermediate may be listed on its own.
    pub trusted_ca_certificates: Vec<String>,
    /// Bind the tokens `POST /auth/token` issues (the first-party session
    /// client, a public client) to the TLS client certificate the request
    /// presents, when it presents one: the access token carries
    /// `cnf.x5t#S256` and every refresh must present the same certificate
    /// (RFC 8705 §4).
    pub bind_session_tokens: bool,
}

impl Default for MtlsSettingsDocument {
    fn default() -> Self {
        MtlsSettingsDocument {
            enabled: false,
            client_certificate_header: None,
            client_certificate_header_format: CertificateHeaderFormat::Pem.as_str().to_string(),
            trusted_ca_certificates: Vec::new(),
            bind_session_tokens: false,
        }
    }
}

/// Where a trusted proxy puts the client certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardedCertificateHeader {
    pub name: HeaderName,
    pub format: CertificateHeaderFormat,
}

/// The runtime form (part of `TokenSettings`, so every token route sees
/// it).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MtlsConfig {
    pub enabled: bool,
    /// `mtlsBaseUrl`: where the mTLS endpoint aliases live (RFC 8705 §5),
    /// without a trailing slash. `None`: no aliases; mutual TLS is used at
    /// the issuer's own endpoints.
    pub base_url: Option<String>,
    pub header: Option<ForwardedCertificateHeader>,
    pub trust_anchors: TrustAnchors,
    pub bind_session_tokens: bool,
}

impl MtlsSettingsDocument {
    pub(crate) fn validate(&self, base_url: Option<&str>, errors: &mut SettingsErrors) {
        if let Some(name) = &self.client_certificate_header {
            if HeaderName::from_bytes(name.as_bytes()).is_err() {
                errors.push(
                    "mtls.clientCertificateHeader",
                    "must be an HTTP header name",
                );
            }
        }
        if CertificateHeaderFormat::parse(&self.client_certificate_header_format).is_none() {
            errors.push(
                "mtls.clientCertificateHeaderFormat",
                "must be `pem`, `rfc9440` or `xfcc`",
            );
        }
        if self.trusted_ca_certificates.len() > 100 {
            errors.push("mtls.trustedCaCertificates", "at most 100 entries");
        }
        for (index, pem) in self.trusted_ca_certificates.iter().enumerate() {
            if let Err(e) = TrustAnchors::from_pem([pem.as_str()]) {
                errors.push(
                    &format!("mtls.trustedCaCertificates[{index}]"),
                    e.to_string(),
                );
            }
        }
        if base_url.is_some() && !self.enabled {
            errors.push("mtlsBaseUrl", "needs mtls.enabled");
        }
    }

    /// The runtime form. Call only on a validated document.
    pub(crate) fn to_config(&self, base_url: Option<&str>) -> MtlsConfig {
        MtlsConfig {
            enabled: self.enabled,
            base_url: base_url
                .filter(|_| self.enabled)
                .map(|url| url.trim().trim_end_matches('/').to_string()),
            header: self
                .client_certificate_header
                .as_deref()
                .and_then(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
                .map(|name| ForwardedCertificateHeader {
                    name,
                    format: CertificateHeaderFormat::parse(&self.client_certificate_header_format)
                        .unwrap_or_default(),
                }),
            trust_anchors: TrustAnchors::from_pem(
                self.trusted_ca_certificates.iter().map(String::as_str),
            )
            .unwrap_or_default(),
            bind_session_tokens: self.bind_session_tokens,
        }
    }
}
