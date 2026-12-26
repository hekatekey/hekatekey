//! Web origins (RFC 6454), as CORS and client policies name them.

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
    use super::is_origin;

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
}
