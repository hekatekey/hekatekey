//! Opening the storage backend. The only place that names one: everything
//! else works on the [`Storage`] it returns.
//!
//! The scheme of `database_url` chooses the backend.

use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::str::FromStr;

use hekatekey_identity::storage::Storage;
use hekatekey_postgres::PgConnectOptions;
use hekatekey_server::outbound::{to_pem, Outbound};
use uuid::Uuid;

/// The schemes [`open`] understands.
const SUPPORTED: &str = "postgres://, mongodb://, mongodb+srv://, firestore://, or dynamodb://";

/// Connect to the backend `url` names, trusting the certificate authorities of
/// `outbound` too. Writes nothing.
pub async fn open(url: &str, max_connections: u32, outbound: &Outbound) -> Result<Storage, String> {
    match url
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase())
    {
        Some(scheme) if matches!(scheme.as_str(), "postgres" | "postgresql") => {
            postgres(url, max_connections, outbound).await
        }
        Some(scheme) if matches!(scheme.as_str(), "mongodb" | "mongodb+srv") => {
            mongodb(url, max_connections, outbound).await
        }
        Some(scheme) if scheme == "firestore" => native_firestore(url, max_connections).await,
        Some(scheme) if scheme == "dynamodb" => dynamodb(url).await,
        // The URL may carry a password: name the scheme only.
        Some(scheme) => Err(format!(
            "no storage backend for `{scheme}://`: the database URL must start with {SUPPORTED}"
        )),

        None => Err(format!(
            "the database URL has no scheme: it must start with {SUPPORTED}"
        )),
    }
}

/// If `url` targets DynamoDB, ensure the table exists (creating it if absent
/// with on-demand billing, GSIs, and TTL). For custom local endpoints,
/// deletion protection and PITR are disabled automatically because DynamoDB
/// Local does not support them.
pub async fn ensure_dynamodb_table(url: &str) -> Result<(), String> {
    let target = hekatekey_dynamodb::connect::parse_url(url).map_err(|e| e.to_string())?;
    let table = hekatekey_dynamodb::connect::open_target(&target)
        .await
        .map_err(|e| format!("connecting to DynamoDB: {e}"))?;
    let options = if target.endpoint_url.is_some() {
        hekatekey_dynamodb::schema::TableOptions {
            deletion_protection: false,
            point_in_time_recovery: false,
        }
    } else {
        hekatekey_dynamodb::schema::TableOptions::default()
    };
    hekatekey_dynamodb::connect::ensure_table(&table, options)
        .await
        .map_err(|e| format!("preparing DynamoDB table: {e}"))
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

struct TempCaFile(PathBuf);

impl Drop for TempCaFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn mongodb_options(
    url: &str,
    max_connections: u32,
    outbound: &Outbound,
) -> Result<
    (
        hekatekey_mongodb::connect::ClientOptions,
        Option<TempCaFile>,
    ),
    String,
> {
    let mut options = hekatekey_mongodb::connect::options(url, max_connections)
        .await
        .map_err(|e| e.to_string())?;
    if outbound.trusted_cas().is_empty() {
        return Ok((options, None));
    }
    let Some(existing_ca) = hekatekey_mongodb::connect::tls_ca_file(&options) else {
        return Ok((options, None));
    };
    let mut pem = String::new();
    match existing_ca {
        Some(path) => {
            let own = std::fs::read_to_string(path).map_err(|e| {
                format!(
                    "reading the database URL's tlsCAFile {}: {e}",
                    path.display()
                )
            })?;
            pem.push_str(&own);
        }
        None => {
            // Setting `ca_file_path` on the MongoDB driver replaces its default
            // public root store, so include the system public CA roots first.
            let native = rustls_native_certs::load_native_certs();
            if native.certs.is_empty() {
                let detail = native
                    .errors
                    .first()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default();
                return Err(format!(
                    "loading system root certificates for MongoDB TLS{detail}"
                ));
            }
            pem.push_str(&to_pem(&native.certs));
        }
    }
    if !pem.is_empty() && !pem.ends_with('\n') {
        pem.push('\n');
    }
    pem.push_str(&to_pem(outbound.trusted_cas()));

    let temp_path = std::env::temp_dir().join(format!("hekatekey-mongo-ca-{}.pem", Uuid::new_v4()));
    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    open_opts.mode(0o600);
    let mut file = open_opts
        .open(&temp_path)
        .map_err(|e| format!("creating merged MongoDB CA bundle: {e}"))?;
    file.write_all(pem.as_bytes())
        .map_err(|e| format!("writing merged MongoDB CA bundle: {e}"))?;
    hekatekey_mongodb::connect::set_tls_ca_file(&mut options, temp_path.clone());
    Ok((options, Some(TempCaFile(temp_path))))
}

async fn mongodb(url: &str, max_connections: u32, outbound: &Outbound) -> Result<Storage, String> {
    let (options, _ca_guard) = mongodb_options(url, max_connections, outbound).await?;
    let db = hekatekey_mongodb::connect::open(options)
        .await
        .map_err(|e| format!("connecting to the database: {e}"))?;
    Ok(hekatekey_mongodb::storage(db))
}

async fn native_firestore(url: &str, max_connections: u32) -> Result<Storage, String> {
    let options = hekatekey_firestore::connect::options(url, max_connections)
        .await
        .map_err(|error| error.to_string())?;
    let db = hekatekey_firestore::connect::open(options)
        .await
        .map_err(|error| format!("connecting to native Firestore: {error}"))?;
    Ok(hekatekey_firestore::storage(db))
}

async fn dynamodb(url: &str) -> Result<Storage, String> {
    let table = hekatekey_dynamodb::connect::open(url)
        .await
        .map_err(|e| e.to_string())?;
    Ok(hekatekey_dynamodb::storage(table))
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

    #[tokio::test]
    async fn dynamodb_urls_are_dispatched_without_leaking_credentials() {
        let outbound = Outbound::default();
        let error = open("dynamodb://user:hunter2@us-east-1/hekatekey", 1, &outbound)
            .await
            .unwrap_err();
        assert!(!error.contains("hunter2"), "{error}");

        let error = open("dynamodb://", 1, &outbound).await.unwrap_err();
        assert!(error.contains("table"), "{error}");
    }

    #[tokio::test]
    async fn firestore_urls_are_validated_without_leaking_passwords() {
        let outbound = Outbound::default();
        let error = open(
            "firestore://user:hunter2@project/database?retryWrites=true",
            1,
            &outbound,
        )
        .await
        .unwrap_err();
        assert!(error.contains("firestore://"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");

        let error = open("firestore://project/", 1, &outbound)
            .await
            .unwrap_err();
        assert!(error.contains("database ID"), "{error}");
        assert!(!error.contains("//project"), "{error}");
    }

    #[tokio::test]
    async fn an_invalid_mongodb_url_is_refused_without_showing_the_password() {
        let outbound = Outbound::default();
        let error = open("mongodb://user:hunter2@localhost", 1, &outbound)
            .await
            .unwrap_err();
        assert!(error.contains("name a database"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");

        let error = open(
            "mongodb://user:hunter2@localhost/db?retryWrites=true",
            1,
            &outbound,
        )
        .await
        .unwrap_err();
        assert!(error.contains("retryWrites"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");
    }

    #[tokio::test]
    async fn mongodb_options_merges_public_roots_and_outbound_cas_when_tls_enabled() {
        let (ca_der, _acceptor) = hekatekey_server::testing::tls::acceptor(&["db.internal"], false);
        let expected_custom_pem =
            to_pem(&[rustls::pki_types::CertificateDer::from(ca_der.clone())]);
        let outbound = hekatekey_server::testing::tls::outbound(&ca_der, &[]);

        let (options, guard) = mongodb_options("mongodb://localhost/db?tls=true", 4, &outbound)
            .await
            .expect("mongodb options with tls=true and outbound CA");
        let guard = guard.expect("merged temp CA file should be created");
        let ca_path = hekatekey_mongodb::connect::tls_ca_file(&options)
            .expect("TLS enabled")
            .expect("ca_file_path populated");
        assert_eq!(ca_path, guard.0.as_path());

        let merged = std::fs::read_to_string(ca_path).expect("read merged CA file");
        let cert_count = merged.matches("-----BEGIN CERTIFICATE-----").count();
        assert!(
            cert_count >= 2,
            "merged CA bundle must contain system public roots plus the custom CA, got {cert_count}"
        );
        assert!(
            merged.ends_with(&expected_custom_pem),
            "custom outbound CA must be appended after public roots"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(ca_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let path_copy = guard.0.clone();
        drop(guard);
        assert!(!path_copy.exists(), "temp CA file must be removed on drop");
    }
}
