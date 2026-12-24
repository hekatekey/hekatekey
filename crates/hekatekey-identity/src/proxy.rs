//! This deployment's own reverse proxies: networks ([`Cidr`]) and the set
//! of them a deployment trusts ([`TrustedProxies`]).
//!
//! A request's TCP peer cannot be forged; anything a request carries in
//! its headers can. Headers that only a proxy should write — the client
//! address (`X-Forwarded-For`), the client's TLS certificate — are
//! therefore believed only when the peer is in [`TrustedProxies`].
//! The server's `client_ip` and the mutual-TLS certificate extraction of
//! the server and of `hekatekey-resource` all decide with this one type.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One network, `address/prefix`. A bare address is a single host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// Parse `10.0.0.0/8`, `2001:db8::/32` or a bare address. IPv4-mapped
    /// IPv6 networks are normalized to IPv4 (their prefix shifted by 96),
    /// so they match the IPv4 peers they describe.
    pub fn parse(raw: &str) -> Option<Cidr> {
        let raw = raw.trim();
        let (address, prefix) = match raw.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix.parse::<u8>().ok()?)),
            None => (raw, None),
        };
        let address: IpAddr = address.parse().ok()?;
        let (address, prefix) = match (address, address.to_canonical()) {
            (IpAddr::V6(_), IpAddr::V4(v4)) => {
                let prefix = prefix.unwrap_or(128);
                (IpAddr::V4(v4), prefix.checked_sub(96)?)
            }
            (_, canonical) => (canonical, prefix.unwrap_or(max_prefix(canonical))),
        };
        if prefix > max_prefix(address) {
            return None;
        }
        Some(Cidr {
            network: mask(address, prefix),
            prefix,
        })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        ip.is_ipv4() == self.network.is_ipv4() && mask(ip, self.prefix) == self.network
    }
}

fn max_prefix(ip: IpAddr) -> u8 {
    if ip.is_ipv4() {
        32
    } else {
        128
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4(Ipv4Addr::from(bits & mask))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6(Ipv6Addr::from(bits & mask))
        }
    }
}

/// The deployment's own reverse proxies. Empty by default — see the module
/// doc comment.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies {
    networks: Vec<Cidr>,
}

impl TrustedProxies {
    pub fn new(networks: Vec<Cidr>) -> Self {
        TrustedProxies { networks }
    }

    /// Parse a comma-separated list of networks (`10.0.0.0/8,
    /// 172.16.0.0/12`). The first malformed entry is returned as the error,
    /// so a typo is refused rather than silently trusting less (or more)
    /// than intended.
    pub fn parse_list(raw: &str) -> Result<Self, String> {
        let networks = raw
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| Cidr::parse(entry).ok_or_else(|| entry.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(TrustedProxies { networks })
    }

    pub fn is_empty(&self) -> bool {
        self.networks.is_empty()
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        self.networks.iter().any(|network| network.contains(ip))
    }
}
