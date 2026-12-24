//! Which network addresses a server-side fetch of a client-supplied URL
//! (a client ID metadata document, a `jwks_uri`, a `request_uri`, a
//! `sector_identifier_uri`) must never reach: every special-purpose block
//! of the IANA registries RFC 6890 set up — loopback, private, link-local
//! (including the cloud metadata address `169.254.169.254`), carrier-grade
//! NAT, documentation, benchmarking, multicast, reserved — for IPv4 and
//! IPv6, with IPv4-mapped, IPv4-compatible, NAT64 and 6to4 IPv6 forms
//! judged by the IPv4 address they embed.
//!
//! This is only the address rule. Applying it where it counts — to the
//! address actually connected to, after DNS resolution, so a name that
//! resolves differently the second time (DNS rebinding) cannot slip
//! through — is the fetcher's job (see the server's `clients::fetch`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn v4_in(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn v6_in(ip: Ipv6Addr, net: [u16; 8], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    (u128::from(ip) & mask) == (u128::from(Ipv6Addr::from(net)) & mask)
}

/// Whether `ip` is in an IPv4 special-purpose block (RFC 6890 and its
/// successors in the IANA registry) — nothing on the public Internet.
pub fn is_special_use_v4(ip: Ipv4Addr) -> bool {
    const BLOCKS: [([u8; 4], u32); 17] = [
        ([0, 0, 0, 0], 8),       // "this network"
        ([10, 0, 0, 0], 8),      // private
        ([100, 64, 0, 0], 10),   // carrier-grade NAT
        ([127, 0, 0, 0], 8),     // loopback
        ([169, 254, 0, 0], 16),  // link-local, cloud metadata
        ([172, 16, 0, 0], 12),   // private
        ([192, 0, 0, 0], 24),    // IETF protocol assignments
        ([192, 0, 2, 0], 24),    // TEST-NET-1
        ([192, 31, 196, 0], 24), // AS112
        ([192, 52, 193, 0], 24), // AMT
        ([192, 88, 99, 0], 24),  // 6to4 relay anycast
        ([192, 168, 0, 0], 16),  // private
        ([192, 175, 48, 0], 24), // direct delegation AS112
        ([198, 18, 0, 0], 15),   // benchmarking
        ([198, 51, 100, 0], 24), // TEST-NET-2
        ([203, 0, 113, 0], 24),  // TEST-NET-3
        ([224, 0, 0, 0], 3),     // multicast, reserved, broadcast
    ];
    BLOCKS.iter().any(|(net, prefix)| v4_in(ip, *net, *prefix))
}

/// Whether `ip` is in an IPv6 special-purpose block, or embeds an IPv4
/// address that is.
pub fn is_special_use_v6(ip: Ipv6Addr) -> bool {
    // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96, deprecated):
    // judge the embedded address.
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_special_use_v4(v4);
    }
    const BLOCKS: [([u16; 8], u32); 13] = [
        ([0, 0, 0, 0, 0, 0, 0, 0], 96), // unspecified, loopback, v4-compatible
        ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96), // NAT64 well-known prefix
        ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48), // local-use NAT64
        ([0x100, 0, 0, 0, 0, 0, 0, 0], 64), // discard-only
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23), // IETF protocol assignments (Teredo, ORCHID, ...)
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // documentation
        ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 6to4
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20), // documentation (RFC 9637)
        ([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16), // segment routing SIDs
        ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7), // unique local
        ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10), // link-local
        ([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10), // site-local (deprecated)
        ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8), // multicast
    ];
    BLOCKS.iter().any(|(net, prefix)| v6_in(ip, *net, *prefix))
}

/// Whether a server-side fetch must refuse to connect to `ip`.
pub fn is_special_use(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_special_use_v4(v4),
        IpAddr::V6(v6) => is_special_use_v6(v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: cimd-8.6-a
    #[test]
    fn special_use_addresses_are_refused_and_public_ones_are_not() {
        for blocked in [
            "127.0.0.1",
            "127.255.0.9",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "192.0.2.10",
            "198.18.0.1",
            "198.51.100.7",
            "203.0.113.9",
            "224.0.0.1",
            "239.1.1.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2001:db8::1",
            "2001::1",
            "2002:7f00:1::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "fec0::1",
            "100::1",
        ] {
            assert!(is_special_use(blocked.parse().unwrap()), "{blocked}");
        }
        for public in [
            "93.184.216.34",
            "8.8.8.8",
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700:4700::1111",
            "2a00:1450:4001::200e",
            "::ffff:8.8.8.8",
        ] {
            assert!(!is_special_use(public.parse().unwrap()), "{public}");
        }
    }
}
