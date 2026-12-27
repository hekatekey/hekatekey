//! A client certificate as a TLS-terminating proxy forwards it in a request
//! header. Believe it only when the request's TCP peer is one of the
//! deployment's proxies (see [`crate::proxy::TrustedProxies`]) — anyone
//! else can send any header.
//!
//! Formats ([`CertificateHeaderFormat`]):
//!
//! - `pem` — the certificate in PEM, URL-encoded or not: nginx
//!   `$ssl_client_escaped_cert`, AWS ALB `X-Amzn-Mtls-Clientcert`, HAProxy,
//!   Traefik. Line breaks may have become spaces or tabs; the `BEGIN`/`END`
//!   lines may be missing (bare base64 DER). Several PEM blocks: the first
//!   is the client's certificate, the rest its chain.
//! - `rfc9440` — RFC 9440 `Client-Cert`: the DER as a structured-field byte
//!   sequence, `:base64:`.
//! - `xfcc` — Envoy `x-forwarded-client-cert`: `Hash=…;Cert="…";Chain="…"`
//!   with URL-encoded PEM. Exactly one element: a header listing several
//!   hops (Envoy's `APPEND_FORWARD`) is ambiguous and refused — configure
//!   the proxy that terminates the client's TLS with `SANITIZE_SET`.
//!
//! An empty value (or nginx's `-` / `(null)`) is "no certificate".

use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use serde::{Deserialize, Serialize};

/// The largest header value read.
pub const MAX_FORWARDED_HEADER_BYTES: usize = 64 * 1024;
/// The most certificates a chain may have.
pub const MAX_CHAIN_CERTIFICATES: usize = 10;

/// How the proxy encodes the certificate. See the module doc comment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CertificateHeaderFormat {
    #[default]
    Pem,
    Rfc9440,
    Xfcc,
}

impl CertificateHeaderFormat {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "pem" => Some(CertificateHeaderFormat::Pem),
            "rfc9440" => Some(CertificateHeaderFormat::Rfc9440),
            "xfcc" => Some(CertificateHeaderFormat::Xfcc),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CertificateHeaderFormat::Pem => "pem",
            CertificateHeaderFormat::Rfc9440 => "rfc9440",
            CertificateHeaderFormat::Xfcc => "xfcc",
        }
    }
}

/// Why a forwarded certificate header could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ForwardedCertificateError {
    #[error("the certificate header appears more than once")]
    Repeated,
    #[error("the certificate header is too long")]
    TooLong,
    #[error("the certificate header is malformed: {0}")]
    Malformed(&'static str),
    #[error("the x-forwarded-client-cert header describes several hops")]
    SeveralHops,
    #[error("more than {MAX_CHAIN_CERTIFICATES} certificates")]
    TooMany,
}

/// The certificate chain (leaf first, DER) in the header's `values` (every
/// occurrence of the configured header, in order). `Ok(None)`: the header
/// is absent or empty.
pub fn parse_forwarded_certificate(
    values: &[&str],
    format: CertificateHeaderFormat,
) -> Result<Option<Vec<Vec<u8>>>, ForwardedCertificateError> {
    let value = match values {
        [] => return Ok(None),
        [one] => one.trim(),
        _ => return Err(ForwardedCertificateError::Repeated),
    };
    if value.len() > MAX_FORWARDED_HEADER_BYTES {
        return Err(ForwardedCertificateError::TooLong);
    }
    if value.is_empty() || value == "-" || value == "(null)" {
        return Ok(None);
    }
    let chain = match format {
        CertificateHeaderFormat::Pem => pem_or_base64(value)?,
        CertificateHeaderFormat::Rfc9440 => {
            let inner = value
                .strip_prefix(':')
                .and_then(|rest| rest.strip_suffix(':'))
                .ok_or(ForwardedCertificateError::Malformed(
                    "an RFC 9440 value is a byte sequence, :base64:",
                ))?;
            vec![STANDARD
                .decode(inner)
                .map_err(|_| ForwardedCertificateError::Malformed("bad base64"))?]
        }
        CertificateHeaderFormat::Xfcc => xfcc(value)?,
    };
    if chain.is_empty() {
        return Ok(None);
    }
    if chain.len() > MAX_CHAIN_CERTIFICATES {
        return Err(ForwardedCertificateError::TooMany);
    }
    Ok(Some(chain))
}

/// Every `CERTIFICATE` block of a PEM text (whitespace inside a block,
/// including line breaks turned into spaces, is ignored).
pub fn pem_certificates(text: &str) -> Result<Vec<Vec<u8>>, ForwardedCertificateError> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(BEGIN) {
        let after = &rest[start + BEGIN.len()..];
        let end = after.find(END).ok_or(ForwardedCertificateError::Malformed(
            "unterminated PEM block",
        ))?;
        let body: String = after[..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        out.push(
            STANDARD
                .decode(body)
                .map_err(|_| ForwardedCertificateError::Malformed("bad base64 in a PEM block"))?,
        );
        if out.len() > MAX_CHAIN_CERTIFICATES {
            return Err(ForwardedCertificateError::TooMany);
        }
        rest = &after[end + END.len()..];
    }
    Ok(out)
}

fn percent_decode(value: &str) -> Result<String, ForwardedCertificateError> {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = value
                .get(i + 1..i + 3)
                .ok_or(ForwardedCertificateError::Malformed("bad percent-encoding"))?;
            out.push(
                u8::from_str_radix(hex, 16)
                    .map_err(|_| ForwardedCertificateError::Malformed("bad percent-encoding"))?,
            );
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ForwardedCertificateError::Malformed("not UTF-8"))
}

fn pem_or_base64(value: &str) -> Result<Vec<Vec<u8>>, ForwardedCertificateError> {
    let decoded = if value.contains('%') {
        percent_decode(value)?
    } else {
        value.to_string()
    };
    if decoded.contains("-----BEGIN") {
        return pem_certificates(&decoded);
    }
    let compact: String = decoded.chars().filter(|c| !c.is_whitespace()).collect();
    let der = STANDARD
        .decode(&compact)
        .or_else(|_| URL_SAFE.decode(&compact))
        .or_else(|_| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(compact.trim_end_matches('='))
        })
        .map_err(|_| ForwardedCertificateError::Malformed("neither PEM nor base64 DER"))?;
    Ok(vec![der])
}

/// Split `value` on `separator` outside double quotes, rejecting unclosed
/// quotes or trailing escapes.
fn split_unquoted(value: &str, separator: char) -> Result<Vec<&str>, ForwardedCertificateError> {
    let mut parts = Vec::new();
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, c) in value.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match c {
            '\\' if quoted => escaped = true,
            '"' => quoted = !quoted,
            c if c == separator && !quoted => {
                parts.push(&value[start..index]);
                start = index + c.len_utf8();
            }
            _ => {}
        }
    }
    if quoted || escaped {
        return Err(ForwardedCertificateError::Malformed(
            "unclosed quote in x-forwarded-client-cert",
        ));
    }
    parts.push(&value[start..]);
    Ok(parts)
}

fn unquote(value: &str) -> Result<String, ForwardedCertificateError> {
    let value = value.trim();
    if let Some(rest) = value.strip_prefix('"') {
        let Some(inner) = rest.strip_suffix('"') else {
            return Err(ForwardedCertificateError::Malformed(
                "unclosed quote in x-forwarded-client-cert value",
            ));
        };
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(ForwardedCertificateError::Malformed(
                            "trailing escape in x-forwarded-client-cert value",
                        ));
                    };
                    out.push(next);
                }
                '"' => {
                    return Err(ForwardedCertificateError::Malformed(
                        "unexpected quote in x-forwarded-client-cert value",
                    ));
                }
                c => out.push(c),
            }
        }
        Ok(out)
    } else {
        if value.contains('"') {
            return Err(ForwardedCertificateError::Malformed(
                "unexpected quote in x-forwarded-client-cert value",
            ));
        }
        Ok(value.to_string())
    }
}

fn xfcc(value: &str) -> Result<Vec<Vec<u8>>, ForwardedCertificateError> {
    let elements: Vec<&str> = split_unquoted(value, ',')?
        .into_iter()
        .filter(|element| !element.trim().is_empty())
        .collect();
    let element = match elements.as_slice() {
        [] => return Ok(Vec::new()),
        [one] => *one,
        _ => return Err(ForwardedCertificateError::SeveralHops),
    };
    let mut cert = None;
    let mut chain = None;
    for pair in split_unquoted(element, ';')? {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((key, raw)) = pair.split_once('=') else {
            return Err(ForwardedCertificateError::Malformed(
                "malformed field in x-forwarded-client-cert",
            ));
        };
        let decoded_value = unquote(raw)?;
        match key.trim().to_ascii_lowercase().as_str() {
            "cert" => {
                if cert.is_some() {
                    return Err(ForwardedCertificateError::Malformed(
                        "duplicate Cert in x-forwarded-client-cert",
                    ));
                }
                cert = Some(percent_decode(&decoded_value)?);
            }
            "chain" => {
                if chain.is_some() {
                    return Err(ForwardedCertificateError::Malformed(
                        "duplicate Chain in x-forwarded-client-cert",
                    ));
                }
                chain = Some(percent_decode(&decoded_value)?);
            }
            _ => {}
        }
    }
    match (cert, chain) {
        (Some(cert), chain) => {
            let mut out = pem_certificates(&cert)?;
            if out.len() != 1 {
                return Err(ForwardedCertificateError::Malformed(
                    "Cert must hold exactly one certificate",
                ));
            }
            if let Some(chain) = chain {
                // Chain starts with the client's own certificate.
                let leaf = out[0].clone();
                out.extend(pem_certificates(&chain)?.into_iter().filter(|c| *c != leaf));
            }
            Ok(out)
        }
        (None, Some(chain)) => pem_certificates(&chain),
        (None, None) => Err(ForwardedCertificateError::Malformed(
            "x-forwarded-client-cert carries no Cert (configure the proxy to forward it)",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xfcc_rejects_unclosed_quotes_appended_hops_and_duplicate_keys() {
        let sample = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----";
        // Unclosed quote followed by an appended hop must be rejected.
        let appended = format!("Cert=\"{sample}\";x=\",By=spiffe://proxy;Cert=\"{sample}\"");
        assert!(matches!(
            xfcc(&appended),
            Err(ForwardedCertificateError::Malformed(_))
        ));
        // Unclosed quote at end of header.
        let unclosed = format!("Cert=\"{sample}");
        assert!(matches!(
            xfcc(&unclosed),
            Err(ForwardedCertificateError::Malformed(_))
        ));
        // Unexpected quote inside an unquoted value.
        let mid_quote = format!("Cert=\"{sample}\";x=a\"b\"c");
        assert!(matches!(
            xfcc(&mid_quote),
            Err(ForwardedCertificateError::Malformed(_))
        ));
        // Duplicate Cert key.
        let dup = format!("Cert=\"{sample}\";Cert=\"{sample}\"");
        assert!(matches!(
            xfcc(&dup),
            Err(ForwardedCertificateError::Malformed(_))
        ));
        // Pair without '='.
        let missing_eq = format!("Cert=\"{sample}\";bare");
        assert!(matches!(
            xfcc(&missing_eq),
            Err(ForwardedCertificateError::Malformed(_))
        ));
    }
}
