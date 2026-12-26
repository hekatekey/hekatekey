//! Opening the storage backend. The only place that names one: everything
//! else works on the [`Storage`] it returns.
//!
//! The scheme of `database_url` chooses the backend.

use hekatekey_identity::storage::Storage;

/// The schemes [`open`] understands.
const SUPPORTED: &str = "postgres://";

/// Connect to the backend `url` names. Writes nothing.
pub async fn open(url: &str, max_connections: u32) -> Result<Storage, String> {
    match url.split_once("://").map(|(scheme, _)| scheme) {
        Some("postgres" | "postgresql") => postgres(url, max_connections).await,
        // The URL may carry a password: name the scheme only.
        Some(scheme) => Err(format!(
            "no storage backend for `{scheme}://`: the database URL must start with {SUPPORTED}"
        )),
        None => Err(format!(
            "the database URL has no scheme: it must start with {SUPPORTED}"
        )),
    }
}

async fn postgres(url: &str, max_connections: u32) -> Result<Storage, String> {
    let pool = hekatekey_postgres::PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(url)
        .await
        .map_err(|e| format!("connecting to the database: {e}"))?;
    Ok(hekatekey_postgres::storage(pool))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_unknown_scheme_is_refused_without_showing_the_url() {
        let error = open("mysql://root:hunter2@localhost/db", 1)
            .await
            .unwrap_err();
        assert!(error.contains("mysql://"), "{error}");
        assert!(!error.contains("hunter2"), "{error}");

        let error = open("root:hunter2@localhost", 1).await.unwrap_err();
        assert!(!error.contains("hunter2"), "{error}");
    }
}
