//! Reading the access token off a request: RFC 6750 §2 for `Bearer`, RFC
//! 9449 §7.1 for `DPoP`.
//!
//! Only the `Authorization` header is accepted. The form-encoded body
//! method (RFC 6750 §2.2) is not supported — reading it would mean
//! consuming the body before the application sees it — and the URI query
//! method (§2.3) is refused outright: RFC 9700 §4.3.2 forbids access tokens
//! in URIs (they end up in logs and `Referer` headers). A request carrying
//! an `access_token` query parameter is `invalid_request`, with or without
//! an `Authorization` header, so a client learns why instead of seeing an
//! unexplained 401.

use crate::challenge::AuthScheme;

/// An access token as presented.
#[derive(Clone, PartialEq, Eq)]
pub struct PresentedToken {
    pub scheme: AuthScheme,
    pub token: String,
}

impl std::fmt::Debug for PresentedToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Access tokens are secrets (RFC 9700 §4.9.3): never in a log line.
        f.debug_struct("PresentedToken")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

/// Why the request's credentials could not be read. Always
/// `invalid_request` (400).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    #[error("more than one Authorization header")]
    MultipleHeaders,
    #[error("access tokens are not accepted in the URI query")]
    TokenInQuery,
    #[error("the access token is sent by more than one method")]
    MultipleMethods,
    #[error("the Authorization header is malformed")]
    Malformed,
}

/// RFC 6750 §2.1 `b64token`: `1*( ALPHA / DIGIT / "-" / "." / "_" / "~" /
/// "+" / "/" ) *"="`.
pub fn is_b64token(value: &str) -> bool {
    let body = value.trim_end_matches('=');
    !body.is_empty()
        && body.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'+' | b'/')
        })
}

fn query_has_access_token(uri: &http::Uri) -> bool {
    uri.query().is_some_and(|query| {
        query
            .split('&')
            .any(|pair| pair.split('=').next() == Some("access_token"))
    })
}

/// The token the request presents, if any. Schemes other than `Bearer` and
/// `DPoP` (e.g. `Basic`) are not access tokens and read as none.
pub fn extract(
    uri: &http::Uri,
    headers: &http::HeaderMap,
) -> Result<Option<PresentedToken>, CredentialError> {
    let mut values = headers.get_all(http::header::AUTHORIZATION).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err(CredentialError::MultipleHeaders);
    }
    let in_query = query_has_access_token(uri);
    let Some(value) = first else {
        return if in_query {
            Err(CredentialError::TokenInQuery)
        } else {
            Ok(None)
        };
    };
    let value = value.to_str().map_err(|_| CredentialError::Malformed)?;
    let Some((scheme, rest)) = value.trim().split_once(' ') else {
        return if value.trim().eq_ignore_ascii_case("bearer")
            || value.trim().eq_ignore_ascii_case("dpop")
        {
            Err(CredentialError::Malformed)
        } else if in_query {
            Err(CredentialError::TokenInQuery)
        } else {
            Ok(None)
        };
    };
    let scheme = if scheme.eq_ignore_ascii_case("bearer") {
        AuthScheme::Bearer
    } else if scheme.eq_ignore_ascii_case("dpop") {
        AuthScheme::Dpop
    } else if in_query {
        return Err(CredentialError::TokenInQuery);
    } else {
        return Ok(None);
    };
    if in_query {
        return Err(CredentialError::MultipleMethods);
    }
    let rest = rest.trim();
    // RFC 9449 §7.1: unknown auth-params after the token68 are ignored for
    // the DPoP scheme. A Bearer credential is the token and nothing else.
    let token = match scheme {
        AuthScheme::Dpop => rest.split(',').next().unwrap_or("").trim(),
        AuthScheme::Bearer => rest,
    };
    if !is_b64token(token) {
        return Err(CredentialError::Malformed);
    }
    Ok(Some(PresentedToken {
        scheme,
        token: token.to_string(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(values: &[&str]) -> http::HeaderMap {
        let mut map = http::HeaderMap::new();
        for value in values {
            map.append(http::header::AUTHORIZATION, value.parse().unwrap());
        }
        map
    }

    fn uri(raw: &str) -> http::Uri {
        raw.parse().unwrap()
    }

    // req: fapi2-sp-5.3.4-a
    // req: rfc6750-2.1-a
    #[test]
    fn bearer_and_dpop_authorization_headers_are_read() {
        let token = extract(&uri("/x"), &headers(&["Bearer mF_9.B5f-4.1JqM"]))
            .unwrap()
            .unwrap();
        assert_eq!(token.scheme, AuthScheme::Bearer);
        assert_eq!(token.token, "mF_9.B5f-4.1JqM");
        let token = extract(&uri("/x"), &headers(&["bearer abc="]))
            .unwrap()
            .unwrap();
        assert_eq!(token.token, "abc=");
        let token = extract(
            &uri("/x"),
            &headers(&["DPoP Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU"]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(token.scheme, AuthScheme::Dpop);
        assert!(extract(&uri("/x"), &headers(&["Basic dXNlcjpwYXNz"]))
            .unwrap()
            .is_none());
        assert!(extract(&uri("/x"), &http::HeaderMap::new())
            .unwrap()
            .is_none());
    }

    // req: rfc9449-7.1-e
    #[test]
    fn unknown_auth_params_after_a_dpop_token_are_ignored() {
        let token = extract(&uri("/x"), &headers(&["DPoP abc.def.ghi, foo=\"bar\""]))
            .unwrap()
            .unwrap();
        assert_eq!(token.token, "abc.def.ghi");
    }

    // req: rfc6750-2.1-b
    #[test]
    fn credentials_outside_the_b64token_grammar_are_malformed() {
        for bad in [
            "Bearer a b",
            "Bearer a\"b",
            "Bearer ",
            "Bearer",
            "Bearer =abc",
            "Bearer a=b",
        ] {
            assert_eq!(
                extract(&uri("/x"), &headers(&[bad])),
                Err(CredentialError::Malformed),
                "{bad}"
            );
        }
        assert!(is_b64token("a+/=="));
        assert!(!is_b64token("=="));
    }

    // req: fapi2-sp-5.3.4-b
    // req: rfc6750-2-a, rfc9700-4.3.2-a, rfc6750-5.3-c
    #[test]
    fn tokens_in_the_query_are_refused_and_two_methods_are_invalid() {
        assert_eq!(
            extract(&uri("/x?access_token=abc"), &http::HeaderMap::new()),
            Err(CredentialError::TokenInQuery)
        );
        assert_eq!(
            extract(&uri("/x?a=1&access_token=abc"), &headers(&["Bearer abc"])),
            Err(CredentialError::MultipleMethods)
        );
        assert_eq!(
            extract(&uri("/x"), &headers(&["Bearer abc", "Bearer def"])),
            Err(CredentialError::MultipleHeaders)
        );
        assert!(
            extract(&uri("/x?not_access_token=1"), &http::HeaderMap::new())
                .unwrap()
                .is_none()
        );
    }

    // req: rfc9700-4.9.3-c
    #[test]
    fn a_presented_token_never_prints() {
        let token = PresentedToken {
            scheme: AuthScheme::Bearer,
            token: "secret-value".to_string(),
        };
        assert!(!format!("{token:?}").contains("secret-value"));
    }
}
