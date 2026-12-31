//! Web origins (RFC 6454), as CORS and client policies name them.

/// Keycloak's `+`: include the origins of the client's redirect URIs
/// (`Constants.INCLUDE_REDIRECTS`). It is not an origin and not a wildcard.
pub const INCLUDE_REDIRECTS: &str = "+";

/// Keycloak `WebOriginsUtils.resolveValidWebOrigins`. Redirect origins are
/// added only when `web_origins` contains [`INCLUDE_REDIRECTS`], and only
/// for `http` and `https` redirect URIs. Explicit origins follow, in the
/// order they were stored. `+` itself is left out. Duplicates drop.
pub fn resolve_web_origins(redirect_uris: &[String], web_origins: &[String]) -> Vec<String> {
    let mut resolved = Vec::new();
    if web_origins.iter().any(|origin| origin == INCLUDE_REDIRECTS) {
        for uri in redirect_uris {
            if let Some(origin) = crate::session_management::origin_of(uri) {
                push_origin(&mut resolved, origin);
            }
        }
    }
    for origin in web_origins {
        if origin == INCLUDE_REDIRECTS || origin.is_empty() {
            continue;
        }
        push_origin(&mut resolved, origin.to_ascii_lowercase());
    }
    resolved
}

fn push_origin(resolved: &mut Vec<String>, origin: String) {
    if !resolved.contains(&origin) {
        resolved.push(origin);
    }
}

/// Whether `raw` is an origin: `scheme://host[:port]`, `https` unless it is a
/// loopback one.
pub fn is_origin(raw: &str) -> bool {
    let has_at_in_authority = raw
        .split_once("://")
        .map(|(_, rest)| rest.split(['/', '?', '#']).next().unwrap_or(""))
        .is_some_and(|authority| authority.contains('@'));
    if has_at_in_authority {
        return false;
    }
    url::Url::parse(raw).is_ok_and(|url| {
        let Some(host) = url.host() else {
            return false;
        };
        let loopback = match host {
            url::Host::Domain(domain) => domain.eq_ignore_ascii_case("localhost"),
            url::Host::Ipv4(ip) => ip.is_loopback(),
            url::Host::Ipv6(ip) => ip.is_loopback(),
        };
        (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            && url.username().is_empty()
            && url.password().is_none()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !raw.ends_with('/')
    })
}

#[cfg(test)]
mod tests {
    use super::{is_origin, resolve_web_origins};

    #[test]
    fn origins_allow_https_and_loopback_without_userinfo() {
        for good in [
            "https://app.example.com",
            "https://app.example.com:8443",
            "http://localhost:3000",
            "http://127.0.0.1:8080",
            "http://[::1]:8080",
        ] {
            assert!(is_origin(good), "{good}");
        }
        for bad in [
            "http://app.example.com",
            "https://user:pass@app.example.com",
            "https://@app.example.com",
            "https://app.example.com/",
            "https://app.example.com/path",
            "https://app.example.com?x=1",
            "https://app.example.com#frag",
        ] {
            assert!(!is_origin(bad), "{bad}");
        }
    }

    #[test]
    fn plus_includes_redirect_origins_and_an_explicit_list_does_not() {
        let redirects = vec![
            "https://app.example.test/callback".to_string(),
            "https://app.example.test/other".to_string(),
            "https://App.example.test:443/cb".to_string(),
            "com.example.app:/callback".to_string(),
        ];
        assert_eq!(
            resolve_web_origins(&redirects, &["https://other.example.test".to_string()]),
            vec!["https://other.example.test".to_string()]
        );
        assert_eq!(
            resolve_web_origins(&redirects, &["+".to_string()]),
            vec!["https://app.example.test".to_string()]
        );
        assert_eq!(
            resolve_web_origins(
                &redirects,
                &[
                    "+".to_string(),
                    "https://other.example.test".to_string(),
                    "https://app.example.test".to_string(),
                ]
            ),
            vec![
                "https://app.example.test".to_string(),
                "https://other.example.test".to_string(),
            ]
        );
        assert!(resolve_web_origins(&redirects, &[]).is_empty());
    }
}
