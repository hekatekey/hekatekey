//! The host name whose requests are an organization's: `customDomain` in its
//! settings. One organization has it, which every
//! [`SettingsStore`](crate::storage::SettingsStore) keeps true.

use hekatekey_core::Error;

/// The setting that names it.
pub const CUSTOM_DOMAIN: &str = "customDomain";

/// `host`, a `Host` header or a custom domain, as names are compared:
/// without a port and the root's dot, in lower case.
pub fn host_name(host: &str) -> String {
    let name = host
        .rsplit_once(':')
        .filter(|(_, port)| port.chars().all(|c| c.is_ascii_digit()))
        .map_or(host, |(name, _)| name);
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

/// The refusal of a write that gives an organization the custom domain of
/// another.
pub fn taken() -> Error {
    Error::invalid(
        CUSTOM_DOMAIN,
        "another organization already uses this domain",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_compare_without_port_final_dot_and_case() {
        for host in [
            "login.acme.test",
            "LOGIN.Acme.test",
            "login.acme.test.",
            "login.acme.test:8443",
            "Login.acme.test.:443",
        ] {
            assert_eq!(host_name(host), "login.acme.test", "{host}");
        }
        assert_ne!(host_name("login.acme.test.."), "login.acme.test");
        assert_ne!(host_name("a.login.acme.test"), "login.acme.test");
    }
}
