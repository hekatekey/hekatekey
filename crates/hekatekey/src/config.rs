//! `hekatekey.toml`: process-level connection configuration.
//!
//! Every identity setting lives in PostgreSQL. The file holds only what
//! cannot live in the database:
//!
//! ```toml
//! database_url = "postgres://..."
//!
//! [smtp]                              # optional outbound email relay
//! host = "smtp.example.com"
//! port = 587
//! from = "Hekatekey <no-reply@example.com>"
//! username = "smtp-user"
//! password_file = "smtp-password.txt"
//! tls = "starttls"                    # starttls | tls | none
//! ```

use std::path::{Path, PathBuf};

use serde::Deserialize;

/// The default local configuration file.
pub const CONFIG_FILE: &str = "hekatekey.toml";

/// `hekatekey.toml`.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    #[serde(default)]
    pub database_url: Option<String>,
    #[serde(default)]
    pub smtp: Option<SmtpSection>,
}

impl std::fmt::Debug for ConfigFile {
    // The database URL may carry a password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigFile")
            .field("database_url", &self.database_url.as_ref().map(|_| ".."))
            .field("smtp", &self.smtp)
            .finish()
    }
}

/// `[smtp]`: outbound email delivery for invitations, password resets and
/// CIBA approval notices.
#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct SmtpSection {
    /// SMTP server hostname (e.g. `smtp.example.com` or `127.0.0.1`).
    pub host: String,
    /// SMTP port; defaults to 587 (`starttls`), 465 (`tls`), or 25 (`none`).
    #[serde(default)]
    pub port: Option<u16>,
    /// Sender address (`no-reply@example.com` or `Hekatekey <no-reply@example.com>`).
    pub from: String,
    /// Optional SMTP authentication username.
    #[serde(default)]
    pub username: Option<String>,
    /// Path to a file holding the SMTP password (relative to `hekatekey.toml`).
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Transport security: `starttls` (default), `tls`, or `none`.
    #[serde(default)]
    pub tls: Option<String>,
    /// Per-send timeout in seconds (default 10).
    #[serde(default)]
    pub timeout_seconds: Option<u64>,
}

pub fn parse_config_file(raw: &str) -> Result<ConfigFile, String> {
    toml::from_str(raw).map_err(|e| {
        format!(
            "{e}(the configuration file may only contain `database_url` and `[smtp]`; \
             every other setting lives in the database)"
        )
    })
}

/// The configuration file: `path` when given, else `./hekatekey.toml`
/// when it exists, else an empty one. Relative paths in it are resolved
/// against its directory.
pub fn load(path: Option<&Path>) -> Result<(Option<PathBuf>, ConfigFile), String> {
    let path = match path {
        Some(path) => path.to_path_buf(),
        None => {
            let default = PathBuf::from(CONFIG_FILE);
            if !default.exists() {
                return Ok((None, ConfigFile::default()));
            }
            default
        }
    };
    let raw =
        std::fs::read_to_string(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let config = parse_config_file(&raw).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((Some(path), config))
}

/// The database URL: the flag wins over the file.
pub fn database_url(flag: Option<&str>, config: &ConfigFile) -> Result<String, String> {
    if let Some(url) = flag {
        return Ok(url.to_string());
    }
    config.database_url.clone().ok_or_else(|| {
        format!(
            "no database: pass --database-url, or put a `database_url = \"postgres://...\"` \
             line in {CONFIG_FILE}"
        )
    })
}

/// `path` relative to the directory of the configuration file `base`.
pub fn relative_to_config(base: Option<&Path>, path: &Path) -> PathBuf {
    match base.and_then(Path::parent) {
        Some(dir) if !path.is_absolute() => dir.join(path),
        _ => path.to_path_buf(),
    }
}

pub fn read_secret_file(path: &Path, what: &str) -> Result<String, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("reading the {what} file {}: {e}", path.display()))?;
    Ok(raw.trim_end_matches(['\n', '\r']).to_string())
}

pub async fn connect(url: &str, max_connections: u32) -> Result<sqlx::PgPool, String> {
    sqlx::postgres::PgPoolOptions::new()
        .max_connections(max_connections)
        .connect(url)
        .await
        .map_err(|e| format!("connecting to the database: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_database_and_smtp_only() {
        let ok = parse_config_file(
            r#"
database_url = "postgres://localhost/hekatekey"

[smtp]
host = "127.0.0.1"
port = 1025
from = "no-reply@example.com"
tls = "none"
"#,
        )
        .unwrap();
        assert!(ok.database_url.is_some());
        assert_eq!(ok.smtp.unwrap().host, "127.0.0.1");

        let bad = parse_config_file("issuer = \"https://id.example.com\"\n");
        assert!(bad.is_err());
    }
}
