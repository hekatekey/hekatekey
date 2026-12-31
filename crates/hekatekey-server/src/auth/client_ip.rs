//! Which address a request really came from — the one place rate limits,
//! audit events and session records get it.
//!
//! **The TCP peer, unless it is one of our own proxies.** The peer address
//! (from axum's `ConnectInfo`, which `hekatekey serve` serves with) cannot be forged
//! by the client. `X-Forwarded-For` can: anyone can send one. So forwarded
//! headers are consulted only when the peer is inside [`TrustedProxies`] —
//! the deployment's own load balancers — and even then the header is read
//! from the RIGHT: each of our proxies appends the address it received the
//! connection from, so walking right to left, skipping entries that are
//! themselves our proxies, the first address that is not one is the real
//! client. Everything to the left of it was written by the client and is
//! ignored — taking the leftmost entry would let any caller pick its own
//! address, which is exactly how a per-address rate limit gets switched off
//! and an audit trail gets poisoned.
//!
//! [`TrustedProxies::default`] is empty: the peer address, always, and
//! forwarded headers are ignored entirely. A deployment behind a proxy lists
//! the proxy's networks; one that is reachable directly must not, since
//! then anyone connecting from inside a listed range could forge the header.
//!
//! Only `X-Forwarded-For` is read. RFC 7239 `Forwarded` is deliberately not:
//! a proxy that appends only one of the two leaves the other entirely
//! client-written, and reading both would let a client inject whichever one
//! the proxy does not touch.

use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
pub use hekatekey_identity::proxy::{Cidr, TrustedProxies};

/// The forwarded header this module reads.
pub const FORWARDED_FOR: &str = "x-forwarded-for";

/// An address as a proxy writes it: bare, `[v6]:port` or `v4:port`.
fn parse_entry(entry: &[u8]) -> Option<IpAddr> {
    let entry = std::str::from_utf8(entry).ok()?.trim();
    entry
        .parse::<IpAddr>()
        .ok()
        .or_else(|| entry.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
        .map(|ip| ip.to_canonical())
}

/// The client address of a request that arrived from `peer` with
/// `headers` — see the module doc comment. Always canonical (an
/// IPv4-mapped IPv6 address comes back as IPv4).
pub fn client_ip(peer: SocketAddr, headers: &HeaderMap, trusted: &TrustedProxies) -> IpAddr {
    let peer = peer.ip().to_canonical();
    if trusted.is_empty() || !trusted.contains(peer) {
        return peer;
    }
    // Several header lines are one list, in order (RFC 9110 §5.3). Split as
    // bytes: a line is never skipped for what the client wrote in it, since
    // what our proxy appended is on the same line.
    let entries: Vec<&[u8]> = headers
        .get_all(FORWARDED_FOR)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .collect();
    let mut last_trusted = peer;
    for entry in entries.iter().rev() {
        let Some(ip) = parse_entry(entry) else {
            // Garbage in the chain: nothing to its left can be trusted to
            // mean anything, so stop at the last hop we know is ours.
            return last_trusted;
        };
        if !trusted.contains(ip) {
            return ip;
        }
        last_trusted = ip;
    }
    last_trusted
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::net::Ipv4Addr;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for value in values {
            map.append(FORWARDED_FOR, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    fn peer(ip: &str) -> SocketAddr {
        SocketAddr::new(ip.parse().unwrap(), 41_000)
    }

    fn ip(raw: &str) -> IpAddr {
        raw.parse().unwrap()
    }

    fn trusted(list: &str) -> TrustedProxies {
        TrustedProxies::parse_list(list).unwrap()
    }

    // req: rfc9700-4.13-a
    #[test]
    fn with_no_trusted_proxies_a_spoofed_header_is_ignored() {
        let spoofed = headers(&["203.0.113.50"]);
        assert_eq!(
            client_ip(peer("198.51.100.9"), &spoofed, &TrustedProxies::default()),
            ip("198.51.100.9")
        );
    }

    // req: rfc9700-4.13-a
    #[test]
    fn an_untrusted_peer_is_the_client_whatever_it_forwards() {
        let map = headers(&["203.0.113.50, 10.0.0.2"]);
        assert_eq!(
            client_ip(peer("198.51.100.9"), &map, &trusted("10.0.0.0/8")),
            ip("198.51.100.9")
        );
    }

    #[test]
    fn behind_trusted_proxies_the_first_untrusted_entry_from_the_right_wins() {
        // The client wrote "spoof"; our edge proxy appended "real"; our
        // inner proxy appended the edge's address and connected to us.
        let map = headers(&["192.0.2.66, 203.0.113.50, 10.0.0.2"]);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("203.0.113.50"),
            "never the leftmost, client-written entry"
        );
    }

    #[test]
    fn bytes_that_are_not_text_do_not_hide_what_the_proxy_appended() {
        let mut map = headers(&["192.0.2.66"]);
        let line = HeaderValue::from_bytes(b"\x80\xff, 203.0.113.50").unwrap();
        map.append(FORWARDED_FOR, line);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("203.0.113.50")
        );

        // On its own such an entry ends the walk, like any other garbage.
        let mut map = headers(&["192.0.2.66"]);
        let line = HeaderValue::from_bytes(b"\x80, 10.0.0.2").unwrap();
        map.append(FORWARDED_FOR, line);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("10.0.0.2")
        );

        // Single header with obs-text prefix followed by proxy-appended client IP.
        let mut map = HeaderMap::new();
        map.append(
            FORWARDED_FOR,
            HeaderValue::from_bytes(b"\x80, 203.0.113.9").unwrap(),
        );
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("203.0.113.9")
        );
    }

    #[test]
    fn several_header_lines_are_one_list() {
        let map = headers(&["192.0.2.66", "203.0.113.50"]);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("203.0.113.50")
        );
    }

    #[test]
    fn a_malformed_entry_stops_the_walk_at_the_last_trusted_hop() {
        let map = headers(&["203.0.113.50, garbage, 10.0.0.2"]);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("10.0.0.2")
        );
        let map = headers(&["203.0.113.50, unknown"]);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("10.0.0.3"),
            "garbage right at the end: the peer"
        );
    }

    #[test]
    fn a_chain_of_only_trusted_hops_or_no_header_gives_the_outermost_hop() {
        let map = headers(&["10.0.0.1, 10.0.0.2"]);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("10.0.0.1")
        );
        assert_eq!(
            client_ip(peer("10.0.0.3"), &HeaderMap::new(), &trusted("10.0.0.0/8")),
            ip("10.0.0.3")
        );
    }

    #[test]
    fn entries_with_ports_and_ipv6_are_understood() {
        let map = headers(&["[2001:db8::7]:443, 203.0.113.50:5000"]);
        assert_eq!(
            client_ip(peer("10.0.0.3"), &map, &trusted("10.0.0.0/8")),
            ip("203.0.113.50")
        );
        let map = headers(&["2001:db8::7, fd00::2"]);
        assert_eq!(
            client_ip(peer("fd00::1"), &map, &trusted("fd00::/8")),
            ip("2001:db8::7")
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_is_normalized_everywhere() {
        // A dual-stack listener reports an IPv4 peer as ::ffff:a.b.c.d.
        let mapped_peer = SocketAddr::new(
            IpAddr::V6(Ipv4Addr::new(10, 0, 0, 3).to_ipv6_mapped()),
            41_000,
        );
        let map = headers(&["::ffff:203.0.113.50"]);
        assert_eq!(
            client_ip(mapped_peer, &map, &trusted("10.0.0.0/8")),
            ip("203.0.113.50")
        );
        assert_eq!(
            client_ip(mapped_peer, &HeaderMap::new(), &TrustedProxies::default()),
            ip("10.0.0.3")
        );
        // A mapped network in the list matches plain IPv4 peers.
        assert!(trusted("::ffff:10.0.0.0/104").contains(ip("10.1.2.3")));
    }

    #[test]
    fn networks_parse_strictly_and_match_by_prefix() {
        let net = Cidr::parse("172.16.0.0/12").unwrap();
        assert!(net.contains(ip("172.31.255.255")));
        assert!(!net.contains(ip("172.32.0.0")));
        assert!(!net.contains(ip("2001:db8::1")), "families never mix");
        assert!(Cidr::parse("10.0.0.1").unwrap().contains(ip("10.0.0.1")));
        assert!(!Cidr::parse("10.0.0.1").unwrap().contains(ip("10.0.0.2")));
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains(ip("8.8.8.8")));
        for bad in [
            "10.0.0.0/33",
            "10.0.0/8",
            "fd00::/129",
            "nope",
            "10.0.0.0/x",
        ] {
            assert_eq!(Cidr::parse(bad), None, "{bad}");
        }
        assert_eq!(
            TrustedProxies::parse_list("10.0.0.0/8, oops"),
            Err("oops".to_string())
        );
        assert!(TrustedProxies::parse_list(" ").unwrap().is_empty());
    }
}
