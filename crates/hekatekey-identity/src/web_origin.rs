//! Web origins (RFC 6454), as CORS and client policies name them.

/// Whether `raw` is an origin: `scheme://host[:port]`, `https` unless it is a
/// loopback one.
pub fn is_origin(raw: &str) -> bool {
    url::Url::parse(raw).is_ok_and(|url| {
        let loopback = url.host_str().is_some_and(|host| {
            host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        });
        (url.scheme() == "https" || (url.scheme() == "http" && loopback))
            && url.host_str().is_some()
            && url.path() == "/"
            && url.query().is_none()
            && url.fragment().is_none()
            && !raw.ends_with('/')
    })
}
