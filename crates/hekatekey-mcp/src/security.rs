//! Security validators and secret-redaction helpers for the MCP server.

use std::net::IpAddr;

use url::Url;

use crate::error::McpError;

/// Maximum upstream HTTP response body size accepted by the MCP client (4 MiB).
pub const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum incoming JSON-RPC line size accepted on stdio (4 MiB).
pub const MAX_RPC_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum serialized tool output size written to stdio (4 MiB).
pub const MAX_TOOL_OUTPUT_BYTES: usize = 4 * 1024 * 1024;

/// Maximum byte length allowed for a single path segment identifier.
pub const MAX_SEGMENT_BYTES: usize = 256;

/// Maximum page size allowed for list tools.
pub const MAX_PAGE_SIZE: i64 = 1_000;

/// Validate and normalize the Hekatekey server base URL.
///
/// Enforces:
/// - `https://` for all non-loopback targets unless `allow_insecure_http` is set.
/// - `http://` is permitted by default only for loopback hosts (`localhost`,
///   `127.0.0.1`, `::1`).
/// - Embedded credentials (`user:pass@host`), query strings, and fragments are
///   always rejected.
pub fn validate_base_url(raw: &str, allow_insecure_http: bool) -> Result<String, McpError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(McpError::Config("server URL must not be empty".into()));
    }
    let parsed = Url::parse(trimmed)
        .map_err(|_| McpError::Config("server URL is not a valid URL".into()))?;

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(McpError::Config(
            "server URL must not contain embedded credentials".into(),
        ));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(McpError::Config(
            "server URL must not contain a query string or fragment".into(),
        ));
    }

    let host = parsed
        .host_str()
        .ok_or_else(|| McpError::Config("server URL must include a host".into()))?;

    match parsed.scheme() {
        "https" => {}
        "http" => {
            if !allow_insecure_http && !is_loopback_host(host) {
                return Err(McpError::Config(
                    "refusing plain `http://` for a non-loopback server; use `https://` \
                     or pass `--allow-insecure-http` for local development"
                        .into(),
                ));
            }
        }
        other => {
            return Err(McpError::Config(format!(
                "unsupported URL scheme `{other}`; only `https` and loopback `http` are allowed"
            )));
        }
    }

    let normalized = parsed.as_str().trim_end_matches('/').to_string();
    Ok(normalized)
}

fn is_loopback_host(host: &str) -> bool {
    let unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if unbracketed.eq_ignore_ascii_case("localhost") {
        return true;
    }
    unbracketed
        .parse::<IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// Validate a single URL path segment and return its RFC 3986 percent-encoded
/// representation.
///
/// Rejects path traversal (`..`, `.`), separators (`/`, `\`), query/fragment
/// delimiters (`?`, `#`), raw percent characters (`%` to prevent double-encoded
/// traversal such as `%2f` or `%2e%2e`), NUL bytes, ASCII control characters,
/// empty strings, and excessively long values. Spaces (used in Keycloak built-in
/// authentication flow aliases such as `first broker login`) are percent-encoded
/// safely as `%20`.
pub fn validate_path_segment(field: &str, raw: &str) -> Result<String, McpError> {
    if raw.is_empty() {
        return Err(McpError::InvalidArgument {
            field: field.into(),
            reason: "must not be empty".into(),
        });
    }
    if raw.len() > MAX_SEGMENT_BYTES {
        return Err(McpError::InvalidArgument {
            field: field.into(),
            reason: format!("exceeds maximum length of {MAX_SEGMENT_BYTES} bytes"),
        });
    }
    if raw == "." || raw == ".." || raw.contains("..") {
        return Err(McpError::InvalidArgument {
            field: field.into(),
            reason: "must not contain path traversal segments (`..`)".into(),
        });
    }
    for byte in raw.bytes() {
        if byte == 0 || byte < 0x20 || byte == 0x7f {
            return Err(McpError::InvalidArgument {
                field: field.into(),
                reason: "must not contain NUL or control characters".into(),
            });
        }
        if matches!(byte, b'/' | b'\\' | b'?' | b'#' | b'%') {
            return Err(McpError::InvalidArgument {
                field: field.into(),
                reason: "must not contain path separators, query/fragment delimiters, or `%`"
                    .into(),
            });
        }
    }

    Ok(percent_encode_segment(raw))
}

/// Percent-encode every byte outside RFC 3986 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
fn percent_encode_segment(raw: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

/// Scrub any known secret values from an error or diagnostic string before
/// returning it to an MCP client or logging it to stderr.
pub fn redact_secrets(input: &str, secrets: &[&str]) -> String {
    let mut output = input.to_string();
    for secret in secrets {
        if !secret.is_empty() && output.contains(secret) {
            output = output.replace(secret, "[REDACTED]");
        }
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base_url_accepts_https_and_loopback_http() {
        assert_eq!(
            validate_base_url("https://auth.example.com/", false).unwrap(),
            "https://auth.example.com"
        );
        assert_eq!(
            validate_base_url("http://127.0.0.1:8080/", false).unwrap(),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            validate_base_url("http://localhost:8080", false).unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            validate_base_url("http://[::1]:8080/", false).unwrap(),
            "http://[::1]:8080"
        );
    }

    #[test]
    fn base_url_rejects_non_loopback_http_by_default() {
        let err = validate_base_url("http://10.0.0.5:8080", false).unwrap_err();
        assert!(err.to_string().contains("non-loopback"), "{err}");

        let err = validate_base_url("http://auth.example.com", false).unwrap_err();
        assert!(err.to_string().contains("non-loopback"), "{err}");

        // Explicitly opting in works for local development.
        assert_eq!(
            validate_base_url("http://10.0.0.5:8080/", true).unwrap(),
            "http://10.0.0.5:8080"
        );
    }

    #[test]
    fn base_url_rejects_credentials_query_fragment_and_bad_schemes() {
        assert!(validate_base_url("https://user:pass@auth.example.com", false).is_err());
        assert!(validate_base_url("https://auth.example.com?foo=bar", false).is_err());
        assert!(validate_base_url("https://auth.example.com#frag", false).is_err());
        assert!(validate_base_url("file:///etc/passwd", true).is_err());
        assert!(validate_base_url("ftp://example.com", true).is_err());
        assert!(validate_base_url("", true).is_err());
    }

    #[test]
    fn path_segment_rejects_traversal_and_smuggling() {
        for bad in [
            "",
            ".",
            "..",
            "../master",
            "acme/../../master",
            "acme\\master",
            "acme%2fmaster",
            "acme%2Fmaster",
            "acme%2e%2e",
            "acme?foo=bar",
            "acme#frag",
            "acme\0bad",
            "acme\r\nX-Injected: 1",
            &"a".repeat(MAX_SEGMENT_BYTES + 1),
        ] {
            assert!(
                validate_path_segment("realm", bad).is_err(),
                "expected `{bad:?}` to be rejected"
            );
        }
    }

    #[test]
    fn path_segment_encodes_spaces_in_flow_aliases() {
        assert_eq!(
            validate_path_segment("flow_alias", "first broker login").unwrap(),
            "first%20broker%20login"
        );
        assert_eq!(
            validate_path_segment("realm", "acme-prod_01").unwrap(),
            "acme-prod_01"
        );
    }

    #[test]
    fn redact_secrets_replaces_all_occurrences() {
        let out = redact_secrets(
            "failed with bearer tok_secret_123 and secret sec_456 (tok_secret_123)",
            &["tok_secret_123", "sec_456", ""],
        );
        assert_eq!(
            out,
            "failed with bearer [REDACTED] and secret [REDACTED] ([REDACTED])"
        );
    }
}
