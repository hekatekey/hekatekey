//! Which network addresses a server-side fetch of a client-supplied URL
//! (a client ID metadata document, a `jwks_uri`, a `request_uri`, a
//! `sector_identifier_uri`) must never reach: every special-purpose block
//! of the IANA registries RFC 6890 set up — loopback, private, link-local
//! (including the cloud metadata address `169.254.169.254`), carrier-grade
//! NAT, documentation, benchmarking, multicast, reserved — for IPv4 and
//! IPv6, where everything outside global unicast is refused too.
//! IPv4-mapped and NAT64 addresses are judged by the IPv4 address they
//! embed; the other forms that embed one (IPv4-compatible,
//! IPv4-translated, 6to4, Teredo) are always refused.
//!
//! [`PrivateHosts`] is the operator's list of exceptions.
//!
//! This is only the address rule. Applying it where it counts — to the
//! address actually connected to, after DNS resolution, so a name that
//! resolves differently the second time (DNS rebinding) cannot slip
//! through — is the job of the server's `outbound` module.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::proxy::Cidr;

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
    const BLOCKS: [([u8; 4], u32); 18] = [
        ([0, 0, 0, 0], 8),        // "this network"
        ([10, 0, 0, 0], 8),       // private
        ([100, 64, 0, 0], 10),    // carrier-grade NAT
        ([127, 0, 0, 0], 8),      // loopback
        ([169, 254, 0, 0], 16),   // link-local, cloud metadata
        ([168, 63, 129, 16], 32), // Azure's host endpoint: public range, not public
        ([172, 16, 0, 0], 12),    // private
        ([192, 0, 0, 0], 24),     // IETF protocol assignments
        ([192, 0, 2, 0], 24),     // TEST-NET-1
        ([192, 31, 196, 0], 24),  // AS112
        ([192, 52, 193, 0], 24),  // AMT
        ([192, 88, 99, 0], 24),   // 6to4 relay anycast
        ([192, 168, 0, 0], 16),   // private
        ([192, 175, 48, 0], 24),  // direct delegation AS112
        ([198, 18, 0, 0], 15),    // benchmarking
        ([198, 51, 100, 0], 24),  // TEST-NET-2
        ([203, 0, 113, 0], 24),   // TEST-NET-3
        ([224, 0, 0, 0], 3),      // multicast, reserved, broadcast
    ];
    BLOCKS.iter().any(|(net, prefix)| v4_in(ip, *net, *prefix))
}

/// Whether `ip` is an IPv6 address off the public Internet: outside the
/// global unicast space IANA allocates from (`2000::/3`), or in one of its
/// special-purpose blocks. IPv4-mapped and NAT64 (`64:ff9b::/96`) addresses
/// are judged by the IPv4 address they embed.
pub fn is_special_use_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_special_use_v4(v4);
    }
    if v6_in(ip, NAT64, 96) {
        return is_special_use_v4(low_v4(ip));
    }
    const BLOCKS: [([u16; 8], u32); 4] = [
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23), // IETF protocol assignments (Teredo, ORCHID, ...)
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // documentation
        ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 6to4
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20), // documentation (RFC 9637)
    ];
    !v6_in(ip, [0x2000, 0, 0, 0, 0, 0, 0, 0], 3)
        || BLOCKS.iter().any(|(net, prefix)| v6_in(ip, *net, *prefix))
}

/// The well-known NAT64 prefix (RFC 6052), a `/96`.
const NAT64: [u16; 8] = [0x64, 0xff9b, 0, 0, 0, 0, 0, 0];

/// The last 32 bits.
fn low_v4(ip: Ipv6Addr) -> Ipv4Addr {
    Ipv4Addr::from(u128::from(ip) as u32)
}

/// Whether a server-side fetch must refuse to connect to `ip`.
pub fn is_special_use(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_special_use_v4(v4),
        IpAddr::V6(v6) => is_special_use_v6(v6),
    }
}

/// The IPv4 address an IPv6 one stands for: IPv4-mapped, IPv4-compatible,
/// IPv4-translated, NAT64 (well-known and local-use prefixes) and 6to4.
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    if v6_in(ip, [0x2002, 0, 0, 0, 0, 0, 0, 0], 16) {
        return Some(Ipv4Addr::from((u128::from(ip) >> 80) as u32));
    }
    const LAST_32_BITS: [([u16; 8], u32); 5] = [
        ([0, 0, 0, 0, 0, 0xffff, 0, 0], 96), // mapped
        ([0, 0, 0, 0, 0, 0, 0, 0], 96),      // compatible (deprecated)
        ([0, 0, 0, 0, 0xffff, 0, 0, 0], 96), // translated
        (NAT64, 96),
        ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48), // local-use NAT64
    ];
    LAST_32_BITS
        .iter()
        .any(|(net, prefix)| v6_in(ip, *net, *prefix))
        .then(|| low_v4(ip))
}

/// Whether only an entry naming this very address opens it: link-local
/// addresses and the instance metadata and credential endpoints of the
/// clouds (some live in private ranges an operator may well allow), the
/// unspecified address (another spelling of loopback), multicast and
/// reserved space.
fn needs_exact_entry(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            const BLOCKS: [([u8; 4], u32); 6] = [
                ([0, 0, 0, 0], 8),          // "this host"
                ([100, 100, 100, 200], 32), // Alibaba Cloud metadata
                ([168, 63, 129, 16], 32),   // Azure
                ([169, 254, 0, 0], 16),     // link-local, metadata
                ([192, 0, 0, 192], 32),     // Oracle Cloud metadata
                ([224, 0, 0, 0], 3),        // multicast, reserved, broadcast
            ];
            BLOCKS.iter().any(|(net, prefix)| v4_in(v4, *net, *prefix))
        }
        IpAddr::V6(v6) => {
            const BLOCKS: [([u16; 8], u32); 7] = [
                ([0, 0, 0, 0, 0, 0, 0, 0], 128),
                ([0xfd00, 0xec2, 0, 0, 0, 0, 0, 0], 32), // AWS metadata, credentials
                ([0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254], 128), // Google Cloud metadata
                ([0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe], 128), // Oracle Cloud metadata
                ([0xfd00, 0x42, 0, 0, 0, 0, 0, 0x42], 128), // Scaleway metadata
                ([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),     // link-local
                ([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),      // multicast
            ];
            // `::1` embeds 0.0.0.1, but is loopback and nothing else.
            BLOCKS.iter().any(|(net, prefix)| v6_in(v6, *net, *prefix))
                || (!v6.is_loopback()
                    && embedded_v4(v6).is_some_and(|v4| needs_exact_entry(IpAddr::V4(v4))))
        }
    }
}

/// The private destinations the operator lets outbound connections reach, plus
/// any explicitly hard-blocked hosts or addresses (such as the AWS Lambda
/// Runtime API or cloud metadata endpoints) that are refused even if an
/// allowlist entry would otherwise permit them.
/// Empty by default: no private destinations are permitted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrivateHosts {
    names: HashSet<String>,
    addresses: HashSet<IpAddr>,
    networks: Vec<Cidr>,
    blocked_names: HashSet<String>,
    blocked_addresses: HashSet<IpAddr>,
}

/// A host name as allowances compare it: lower case, no root dot.
fn normalized(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

fn is_host_name(name: &str) -> bool {
    name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        // `10.0.1` and `0x7f.1` are addresses to some resolvers, not names.
        && !name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_digit()))
}

impl PrivateHosts {
    /// Entries are host names (exact: no wildcard), addresses, or networks
    /// in CIDR form.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<Self, String> {
        let mut hosts = PrivateHosts::default();
        for (index, entry) in entries.iter().enumerate() {
            let entry = entry.as_ref().trim();
            if let Ok(ip) = entry.parse::<IpAddr>() {
                hosts.addresses.insert(ip.to_canonical());
            } else if let Some(network) = entry.contains('/').then(|| Cidr::parse(entry)).flatten()
            {
                hosts.networks.push(network);
            } else if is_host_name(&normalized(entry)) {
                hosts.names.insert(normalized(entry));
            } else {
                // Not repeated: a misplaced URL may carry a password.
                return Err(format!(
                    "entry {index} is not a host name, an IP address or a network (CIDR)"
                ));
            }
        }
        Ok(hosts)
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty() && self.addresses.is_empty() && self.networks.is_empty()
    }

    /// Unconditionally block a host, IP address, or `host:port` / `[ipv6]:port`
    /// endpoint from all outbound fetches, overriding any allowlist entry.
    pub fn block_host(&mut self, host_or_endpoint: &str) {
        let trimmed = host_or_endpoint.trim();
        if trimmed.is_empty() {
            return;
        }
        // Strip scheme if accidentally passed (e.g. "http://127.0.0.1:9001").
        let authority = trimmed
            .split_once("://")
            .map(|(_, rest)| rest)
            .unwrap_or(trimmed);
        let authority = authority.split('/').next().unwrap_or(authority);
        if let Ok(sock) = authority.parse::<std::net::SocketAddr>() {
            self.blocked_addresses.insert(sock.ip().to_canonical());
            return;
        }
        let host = if let Some(bracketed) = authority.strip_prefix('[') {
            bracketed.split(']').next().unwrap_or(bracketed)
        } else if let Some((h, port)) = authority.rsplit_once(':') {
            if port.chars().all(|c| c.is_ascii_digit()) && !h.contains(':') {
                h
            } else {
                authority
            }
        } else {
            authority
        };
        if let Ok(ip) = host.parse::<IpAddr>() {
            self.blocked_addresses.insert(ip.to_canonical());
        } else {
            let norm = normalized(host);
            if !norm.is_empty() {
                self.blocked_names.insert(norm);
            }
        }
    }

    /// Hard-block AWS IMDS, ECS task metadata, loopback, and the AWS Lambda
    /// Runtime API endpoint (including any custom `AWS_LAMBDA_RUNTIME_API`
    /// host:port) so no outbound SSRF can reach them even if an allowlist
    /// includes private ranges.
    pub fn block_lambda_metadata_and_runtime(&mut self, runtime_api: Option<&str>) {
        for fixed in [
            "169.254.169.254",
            "169.254.170.2",
            "fd00:ec2::254",
            "127.0.0.1",
            "::1",
            "localhost",
        ] {
            self.block_host(fixed);
        }
        if let Some(api) = runtime_api {
            self.block_host(api);
        }
    }

    /// Whether `host` is on the hard-block list.
    pub fn is_blocked_name(&self, host: &str) -> bool {
        let norm = normalized(host);
        if self.blocked_names.contains(&norm) {
            return true;
        }
        if let Ok(ip) = norm.parse::<IpAddr>() {
            return self.blocked_addresses.contains(&ip.to_canonical());
        }
        false
    }

    /// Whether `host` is allowed by its name.
    pub fn names(&self, host: &str) -> bool {
        !self.is_blocked_name(host) && self.names.contains(&normalized(host))
    }

    /// Whether a connection to `host`, at the address `ip`, may be made:
    /// `ip` is public, or an entry allows it, AND neither `host` nor `ip` is
    /// on the hard-block list. Neither a host name nor a network opens
    /// link-local and metadata addresses, whoever controls that name's DNS:
    /// only an entry with the address itself does.
    pub fn permits(&self, host: &str, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if self.blocked_addresses.contains(&ip) || self.is_blocked_name(host) {
            return false;
        }
        if !is_special_use(ip) || self.addresses.contains(&ip) {
            return true;
        }
        !needs_exact_entry(ip)
            && (self.names(host) || self.networks.iter().any(|network| network.contains(ip)))
    }
}

/// Whether `host` can only be a name of a private network — a single
/// label, or under a top-level domain reserved for local use (RFC 6761,
/// RFC 6762, RFC 8375, ICANN's `.internal`) — so no public address is
/// behind it even when it does not resolve here.
pub fn is_private_name(host: &str) -> bool {
    let host = normalized(host);
    !host.contains('.')
        || [".localhost", ".local", ".internal", ".home.arpa"]
            .iter()
            .any(|suffix| host.ends_with(suffix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed(entries: &[&str], host: &str, ip: &str) -> bool {
        PrivateHosts::parse(entries)
            .unwrap()
            .permits(host, ip.parse().unwrap())
    }

    #[test]
    fn private_addresses_need_an_entry() {
        assert!(!allowed(&[], "idp.corp", "10.1.2.3"));
        assert!(!allowed(&[], "localhost", "127.0.0.1"));
        assert!(allowed(&[], "idp.example", "93.184.216.34"));
        // By name: that name only, whatever the case or a root dot.
        assert!(allowed(&["IdP.corp"], "idp.CORP.", "10.1.2.3"));
        assert!(allowed(&["localhost"], "localhost", "::1"));
        assert!(!allowed(&["idp.corp"], "sub.idp.corp", "10.1.2.3"));
        assert!(!allowed(&["idp.corp"], "idp.corp.evil.example", "10.1.2.3"));
        // By network or address: any name there.
        assert!(allowed(&["10.1.0.0/16"], "x.example", "10.1.2.3"));
        assert!(allowed(&["10.1.0.0/16"], "x.example", "::ffff:10.1.2.3"));
        assert!(!allowed(&["10.1.0.0/16"], "x.example", "10.2.0.1"));
        assert!(allowed(&["fd12::/16"], "x.example", "fd12::7"));
        assert!(allowed(&["10.1.2.3"], "x.example", "10.1.2.3"));
        assert!(!allowed(&["10.1.2.3"], "x.example", "10.1.2.4"));
    }

    #[test]
    fn metadata_and_link_local_addresses_need_their_own_entry() {
        let broad = ["0.0.0.0/0", "::/0", "fc00::/7", "metadata.corp"];
        for ip in [
            "169.254.169.254",
            "169.254.170.2",
            "::ffff:169.254.169.254",
            "64:ff9b::a9fe:a9fe",
            "2002:a9fe:a9fe::",
            "::a9fe:a9fe",
            "fd00:ec2::254",
            "fd20:ce::254",
            "fd00:c1::a9fe:a9fe",
            "fd00:42::42",
            "::ffff:0:169.254.169.254",
            "64:ff9b:1::a9fe:a9fe",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.0.192",
            "fe80::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
        ] {
            assert!(!allowed(&broad, "metadata.corp", ip), "{ip}");
            assert!(allowed(&[ip], "metadata.corp", ip), "{ip}");
        }
        assert!(allowed(&broad, "x", "10.0.0.1"));
        assert!(allowed(&broad, "x", "::1"));
        assert!(allowed(&broad, "x", "100.64.0.1"));
        // A network of one address is a network, not the address.
        assert!(!allowed(&["169.254.169.254/32"], "x", "169.254.169.254"));
    }

    #[test]
    fn entries_that_are_no_host_are_refused() {
        for bad in [
            "",
            "*.corp",
            "https://idp.corp",
            "idp.corp:443",
            "10.0.0.0/33",
            "10.0.1",
            "Bad Host",
            "a..b",
        ] {
            assert!(PrivateHosts::parse(&[bad]).is_err(), "{bad}");
        }
    }

    #[test]
    fn names_that_can_only_be_private() {
        for private in [
            "localhost",
            "idp",
            "metadata.google.internal",
            "printer.local.",
            "printer.local..",
            "x.LOCALHOST",
            "nas.home.arpa",
        ] {
            assert!(is_private_name(private), "{private}");
        }
        assert!(!is_private_name("idp.example.com"));
        assert!(!is_private_name("internal.example.com"));
    }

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
            "168.63.129.16",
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
            "5f00::1",
            "3fff::1",
            "::8.8.8.8",
            "::ffff:0:8.8.8.8",
            "::ffff:0:10.0.0.1",
            "64:ff9b::10.0.0.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b:1::8.8.8.8",
            "2002:808:808::1",
            "1fff:ffff::1",
            "4000::1",
            "8000::1",
            "e000::1",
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
            "64:ff9b::8.8.8.8",
            "2000::1",
            "2003::1",
        ] {
            assert!(!is_special_use(public.parse().unwrap()), "{public}");
        }
    }

    #[test]
    fn lambda_metadata_and_runtime_api_are_always_blocked_even_if_allowlisted() {
        let mut hosts = PrivateHosts::parse(&[
            "127.0.0.1",
            "::1",
            "169.254.169.254",
            "169.254.170.2",
            "fd00:ec2::254",
            "10.0.0.0/8",
            "localhost",
            "runtime.lambda.internal",
        ])
        .unwrap();
        hosts.block_lambda_metadata_and_runtime(Some("10.1.2.3:9001"));
        hosts.block_host("runtime.lambda.internal:9001");
        hosts.block_host("[fd00:1234::9]:9001");

        for (host, ip) in [
            ("169.254.169.254", "169.254.169.254"),
            ("169.254.170.2", "169.254.170.2"),
            ("imds", "fd00:ec2::254"),
            ("localhost", "127.0.0.1"),
            ("localhost", "::1"),
            ("127.0.0.1", "::ffff:127.0.0.1"),
            ("10.1.2.3", "10.1.2.3"),
            ("runtime.lambda.internal", "93.184.216.34"),
            ("v6-runtime", "fd00:1234::9"),
        ] {
            assert!(
                !hosts.permits(host, ip.parse().unwrap()),
                "must block {host} ({ip})"
            );
        }
        // Unrelated public and allowlisted private hosts remain permitted.
        assert!(hosts.permits("idp.example.com", "93.184.216.34".parse().unwrap()));
        assert!(hosts.permits("corp.internal", "10.2.3.4".parse().unwrap()));
    }
}
