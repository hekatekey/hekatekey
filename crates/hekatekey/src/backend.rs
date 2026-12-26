//! Opening the storage backend. The only place that names one: everything
//! else works on the [`Storage`] it returns.
//!
//! The scheme of `database_url` chooses the backend.

use std::str::FromStr;

use hekatekey_identity::storage::Storage;
use hekatekey_postgres::PgConnectOptions;
use hekatekey_server::outbound::{to_pem, Outbound};

/// The schemes [`open`] understands.
const SUPPORTED: &str = "postgres://";

/// Connect to the backend `url` names, trusting the certificate authorities of
/// `outbound` too. Writes nothing.
pub async fn open(url: &str, max_connections: u32, outbound: &Outbound) -> Result<Storage, String> {
    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("postgres" | "postgresql") => postgres(url, max_connections, outbound).await,
        // The URL may carry a password: name the scheme only.
        Some(scheme) => Err(format!(
            "no storage backend for `{scheme}://`: the database URL must start with {SUPPORTED}"
        )),
        None => Err(format!(
            "the database URL has no scheme: it must start with {SUPPORTED}"
        )),
    }
}

/// The driver's options for `url`, trusting the certificate authorities of
/// `outbound` besides the public roots and the URL's own `sslrootcert`.
/// Whether the certificate is checked at all stays the URL's `sslmode`.
fn connect_options(url: &str, outbound: &Outbound) -> Result<PgConnectOptions, String> {
    // The error would repeat the URL, and with it the password.
    let options = PgConnectOptions::from_str(url)
        .map_err(|_| "the database URL is not a valid postgres:// URL".to_string())?;
    if outbound.trusted_cas().is_empty() {
        return Ok(options);
    }
    let mut pem = to_pem(outbound.trusted_cas());
    // The driver holds one source of authorities: merge the URL's into it.
    let own = url::Url::parse(url).ok().and_then(|url| {
        url.query_pairs()
            .filter(|(key, _)| matches!(&**key, "sslrootcert" | "ssl-root-cert" | "ssl-ca"))
            .last()
            .map(|(_, value)| value.into_owned())
    });
    if let Some(own) = own {
        if own.trim_start().starts_with("-----BEGIN") {
            pem.push_str(&own);
        } else {
            pem.push_str(
                &std::fs::read_to_string(&own)
                    .map_err(|e| format!("reading the database URL's sslrootcert {own}: {e}"))?,
            );
        }
    }
    Ok(options.ssl_root_cert_from_pem(pem.into_bytes()))
}

async fn postgres(url: &str, max_connections: u32, outbound: &Outbound) -> Result<Storage, String> {
    let pool = hekatekey_postgres::PgPoolOptions::new()
        .max_connections(max_connections)
        .connect_with(connect_options(url, outbound)?)
        .await
        .map_err(|e| format!("connecting to the database: {e}"))?;
    Ok(hekatekey_postgres::storage(pool))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unknown_scheme_is_refused_without_showing_the_url() {
        let outbound = Outbound::default();
        let error = open("mysql://root:hunter2@localhost/db", 1, &outbound)
            .await
            .unwrap_err();
        assert!(error.contains("mysql://"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");

        let error = open("root:hunter2@localhost", 1, &outbound)
            .await
            .unwrap_err();
        assert!(!error.contains("hunter2"), "{error}");
    }
}
