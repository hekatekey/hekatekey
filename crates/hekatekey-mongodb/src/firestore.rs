//! Firestore Enterprise with MongoDB compatibility: URL normalization and
//! IAM authentication with short-lived Google OAuth 2.0 access tokens.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RsaKeyPair, RSA_PKCS1_SHA256};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use futures_util::FutureExt;
use hekatekey_core::Error;
use mongodb::bson::doc;
use mongodb::options::oidc::{Callback, IdpServerResponse};
use mongodb::options::{AuthMechanism, ClientOptions, Credential, Tls, TlsOptions};
use serde::Deserialize;
use tokio::sync::Mutex;

const OAUTH_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
const METADATA_TOKEN_URL: &str =
    "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";
const DATASTORE_SCOPE: &str = "https://www.googleapis.com/auth/datastore";
const REFRESH_MARGIN: Duration = Duration::from_secs(60);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(20);
const METADATA_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_TOKEN_BODY: usize = 64 * 1024;

fn install_crypto_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

fn refused(message: impl Into<String>) -> Error {
    Error::bad_request(message)
}

/// Where a Firestore IAM access token comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FirestoreAuthMode {
    /// Application Default Credentials (`GOOGLE_APPLICATION_CREDENTIALS` or the
    /// standard gcloud file), refreshed over OAuth 2.0. For local development
    /// and workloads running outside Google Cloud.
    Adc,
    /// The Cloud Run / Compute Engine instance metadata server, using the
    /// runtime service account.
    Metadata,
}

/// Firestore-specific settings extracted from a database URL.
#[derive(Clone, Copy, Debug)]
pub struct FirestoreConfig {
    pub auth_mode: FirestoreAuthMode,
    /// `true` when the driver authenticates with `MONGODB-OIDC` using a token
    /// provider; `false` when the URL carries explicit credentials of its own.
    pub iam: bool,
}

/// Whether `url` names a Firestore MongoDB compatibility endpoint: a
/// `firestore://` scheme, a `*.firestore.goog` host, or `firestoreCompatibility=true`.
pub fn is_firestore_url(url: &str) -> bool {
    prepare(url).map(|(_, fs)| fs.is_some()).unwrap_or(false)
}

/// Rewrite a Firestore URL to a canonical `mongodb://` URL that the driver
/// accepts (custom query parameters removed, `firestore://` mapped to
/// `mongodb://`), and describe its Firestore authentication. Non-Firestore URLs
/// are returned unchanged. No error ever includes the URL or its credentials.
pub fn prepare(url: &str) -> Result<(String, Option<FirestoreConfig>), Error> {
    let Some((scheme, after_scheme)) = url.split_once("://") else {
        return Ok((url.to_string(), None));
    };
    let scheme_lower = scheme.to_ascii_lowercase();
    if !matches!(
        scheme_lower.as_str(),
        "mongodb" | "mongodb+srv" | "firestore"
    ) {
        return Ok((url.to_string(), None));
    }

    let without_fragment = after_scheme.split('#').next().unwrap_or(after_scheme);
    let (authority_and_path, query_str) = without_fragment
        .split_once('?')
        .map_or((without_fragment, ""), |(head, q)| (head, q));
    let (authority, db_path) = authority_and_path
        .split_once('/')
        .map_or((authority_and_path, ""), |(a, p)| (a, p));

    let host_part = authority
        .rsplit_once('@')
        .map_or(authority, |(_, hosts)| hosts);
    let host_is_firestore = host_part.split(',').any(|entry| {
        let host = entry.trim().to_ascii_lowercase();
        let bare = if let Some(rest) = host.strip_prefix('[') {
            rest.split(']').next().unwrap_or(rest).to_string()
        } else {
            host.split(':').next().unwrap_or("").to_string()
        };
        bare == "firestore.goog" || bare.ends_with(".firestore.goog")
    });

    let mut compat_flag: Option<bool> = None;
    let mut auth_mode: Option<FirestoreAuthMode> = None;
    let mut mechanism: Option<String> = None;
    let mut kept: Vec<(String, String)> = Vec::new();
    let mut touched = false;

    for (key, value) in url::form_urlencoded::parse(query_str.as_bytes()) {
        if key.eq_ignore_ascii_case("firestoreCompatibility") {
            touched = true;
            let parsed = match value.as_ref() {
                "true" => true,
                "false" => false,
                _ => return Err(refused("firestoreCompatibility must be `true` or `false`")),
            };
            if compat_flag.is_some_and(|prev| prev != parsed) {
                return Err(refused(
                    "firestoreCompatibility is set more than once with conflicting values",
                ));
            }
            compat_flag = Some(parsed);
        } else if key.eq_ignore_ascii_case("firestoreAuth")
            || key.eq_ignore_ascii_case("authSourceMode")
        {
            touched = true;
            let mode = if value.eq_ignore_ascii_case("adc") {
                FirestoreAuthMode::Adc
            } else if value.eq_ignore_ascii_case("metadata") {
                FirestoreAuthMode::Metadata
            } else {
                return Err(refused("firestoreAuth must be `adc` or `metadata`"));
            };
            if auth_mode.is_some_and(|prev| prev != mode) {
                return Err(refused(
                    "firestoreAuth is set more than once with conflicting values",
                ));
            }
            auth_mode = Some(mode);
        } else {
            if key.eq_ignore_ascii_case("authMechanism") {
                mechanism = Some(value.to_ascii_uppercase());
            }
            kept.push((key.into_owned(), value.into_owned()));
        }
    }

    let scheme_is_firestore = scheme_lower == "firestore";
    let is_fs = scheme_is_firestore || host_is_firestore || compat_flag == Some(true);
    if !is_fs {
        if auth_mode.is_some() {
            return Err(refused(
                "firestoreAuth requires a Firestore URL (`.firestore.goog` host or `firestore://` scheme)",
            ));
        }
        if !touched {
            return Ok((url.to_string(), None));
        }
        return Ok((rebuild_url("mongodb", authority, db_path, &kept), None));
    }

    if compat_flag == Some(false) && (scheme_is_firestore || host_is_firestore) {
        return Err(refused(
            "firestoreCompatibility=false cannot be combined with a Firestore endpoint URL",
        ));
    }
    if scheme_lower == "mongodb+srv" {
        return Err(refused(
            "Firestore URLs use `mongodb://` (or `firestore://`) with `tls=true&loadBalanced=true`, not `mongodb+srv://`",
        ));
    }
    let db_clean = db_path.trim_matches('/');
    if db_clean.is_empty() || db_clean.contains('/') {
        return Err(refused(
            "the Firestore database URL path must be the Firestore database ID",
        ));
    }

    let explicit_password = authority.split_once('@').is_some_and(|(userinfo, _)| {
        userinfo
            .split_once(':')
            .is_some_and(|(_, pw)| !pw.is_empty())
    });
    let iam = !explicit_password || mechanism.as_deref() == Some("MONGODB-OIDC");

    if iam {
        kept.retain(|(key, _)| {
            !key.eq_ignore_ascii_case("authMechanism")
                && !key.eq_ignore_ascii_case("authMechanismProperties")
                && !key.eq_ignore_ascii_case("authSource")
        });
    }

    let authority_out = if iam { host_part } else { authority };
    Ok((
        rebuild_url("mongodb", authority_out, db_clean, &kept),
        Some(FirestoreConfig {
            auth_mode: auth_mode.unwrap_or(FirestoreAuthMode::Adc),
            iam,
        }),
    ))
}

fn rebuild_url(scheme: &str, authority: &str, db_path: &str, query: &[(String, String)]) -> String {
    let mut out = format!("{scheme}://{authority}/{db_path}");
    if !query.is_empty() {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.extend_pairs(query.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        out.push('?');
        out.push_str(&ser.finish());
    }
    out
}

/// Apply Firestore guarantees to parsed driver options and attach the OIDC
/// machine callback when IAM authentication is used.
pub fn apply_client_options(options: &mut ClientOptions, fs: FirestoreConfig) -> Result<(), Error> {
    if options.load_balanced == Some(false) {
        return Err(refused(
            "Firestore requires loadBalanced=true in the database URL",
        ));
    }
    if matches!(options.tls, Some(Tls::Disabled)) {
        return Err(refused(
            "Firestore requires TLS; remove tls=false from the database URL",
        ));
    }
    if options.direct_connection == Some(true) {
        return Err(refused(
            "Firestore uses loadBalanced=true and cannot use directConnection=true",
        ));
    }
    options.load_balanced = Some(true);
    if options.tls.is_none() {
        options.tls = Some(Tls::Enabled(TlsOptions::default()));
    }
    options
        .server_selection_timeout
        .get_or_insert(Duration::from_secs(30));

    if fs.iam {
        let provider = Arc::new(TokenProvider::new(fs.auth_mode)?);
        let callback = Callback::machine(move |_ctx| {
            let provider = provider.clone();
            async move {
                match provider.access_token().await {
                    Ok(issued) => Ok(IdpServerResponse::builder()
                        .access_token(issued.token)
                        .expires(issued.expires)
                        .build()),
                    Err(message) => Err(mongodb::error::Error::custom(FirestoreAuthError(message))),
                }
            }
            .boxed()
        });
        let credential = options.credential.get_or_insert_with(Credential::default);
        credential.mechanism = Some(AuthMechanism::MongoDbOidc);
        credential.source = Some("$external".to_string());
        credential.username = None;
        credential.password = None;
        credential.mechanism_properties = Some(doc! { "ALLOWED_HOSTS": ["*.firestore.goog"] });
        credential.oidc_callback = callback;
    }
    Ok(())
}

#[derive(Debug)]
struct FirestoreAuthError(String);

impl fmt::Display for FirestoreAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FirestoreAuthError {}

struct IssuedToken {
    token: String,
    expires: Option<Instant>,
}

impl fmt::Debug for IssuedToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssuedToken")
            .field("token", &"REDACTED")
            .field("expires", &self.expires)
            .finish()
    }
}

struct CachedToken {
    token: String,
    refresh_at: Instant,
    expires_at: Instant,
}

impl Clone for CachedToken {
    fn clone(&self) -> Self {
        Self {
            token: self.token.clone(),
            refresh_at: self.refresh_at,
            expires_at: self.expires_at,
        }
    }
}

enum TokenSource {
    RefreshToken {
        token_uri: String,
        client_id: String,
        client_secret: String,
        refresh_token: String,
    },
    ServiceAccount {
        token_uri: String,
        client_email: String,
        key: RsaKeyPair,
    },
    Metadata {
        url: String,
    },
}

/// Supplies fresh Google OAuth 2.0 access tokens, cached until shortly before
/// expiry. The mutex guards only this token cache, never domain state.
pub struct TokenProvider {
    source: TokenSource,
    http: reqwest::Client,
    cache: Mutex<Option<CachedToken>>,
}

impl fmt::Debug for TokenProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenProvider").finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct AdcFile {
    #[serde(rename = "type")]
    kind: String,
    client_id: Option<String>,
    client_secret: Option<String>,
    refresh_token: Option<String>,
    client_email: Option<String>,
    private_key: Option<String>,
    token_uri: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

impl TokenProvider {
    pub fn new(mode: FirestoreAuthMode) -> Result<Self, Error> {
        match mode {
            FirestoreAuthMode::Metadata => {
                install_crypto_provider();
                let client = reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(METADATA_TIMEOUT)
                    .build()
                    .map_err(|_| refused("building the GCP metadata HTTP client failed"))?;
                Ok(Self {
                    source: TokenSource::Metadata {
                        url: format!(
                            "{METADATA_TOKEN_URL}?scopes={}",
                            url::form_urlencoded::byte_serialize(DATASTORE_SCOPE.as_bytes())
                                .collect::<String>()
                        ),
                    },
                    http: client,
                    cache: Mutex::new(None),
                })
            }
            FirestoreAuthMode::Adc => Self::from_adc_path(&adc_path()?),
        }
    }

    fn from_adc_path(path: &Path) -> Result<Self, Error> {
        let raw = std::fs::read_to_string(path).map_err(|_| {
            refused(format!(
                "reading Application Default Credentials at {}: set GOOGLE_APPLICATION_CREDENTIALS or run `gcloud auth application-default login`",
                path.display()
            ))
        })?;
        Self::from_adc_json(&raw)
    }

    pub(crate) fn from_adc_json(raw: &str) -> Result<Self, Error> {
        let file: AdcFile = serde_json::from_str(raw)
            .map_err(|_| refused("Application Default Credentials file is not valid JSON"))?;
        Self::from_adc_fields(&file, None)
    }

    fn from_adc_fields(file: &AdcFile, token_uri_override: Option<&str>) -> Result<Self, Error> {
        install_crypto_provider();
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(TOKEN_TIMEOUT)
            .build()
            .map_err(|_| refused("building the OAuth token HTTP client failed"))?;
        let default_uri = || OAUTH_TOKEN_URL.to_string();
        let source = match file.kind.as_str() {
            "authorized_user" => {
                let (Some(client_id), Some(client_secret), Some(refresh_token)) = (
                    file.client_id.as_ref().filter(|s| !s.is_empty()),
                    file.client_secret.as_ref().filter(|s| !s.is_empty()),
                    file.refresh_token.as_ref().filter(|s| !s.is_empty()),
                ) else {
                    return Err(refused(
                        "authorized_user ADC needs client_id, client_secret and refresh_token",
                    ));
                };
                let token_uri = token_uri_override
                    .map(str::to_string)
                    .or_else(|| file.token_uri.clone().filter(|s| !s.is_empty()))
                    .unwrap_or_else(default_uri);
                TokenSource::RefreshToken {
                    token_uri,
                    client_id: client_id.clone(),
                    client_secret: client_secret.clone(),
                    refresh_token: refresh_token.clone(),
                }
            }
            "service_account" => {
                let (Some(email), Some(pem)) = (
                    file.client_email.as_deref().filter(|s| !s.is_empty()),
                    file.private_key.as_deref().filter(|s| !s.is_empty()),
                ) else {
                    return Err(refused("service_account ADC needs client_email and private_key"));
                };
                let der = pem_der(pem).ok_or_else(|| {
                    refused("service_account private_key is not a valid PEM key")
                })?;
                let key = RsaKeyPair::from_pkcs8(&der)
                    .or_else(|_| RsaKeyPair::from_der(&der))
                    .map_err(|_| refused("service_account private_key is not a valid RSA key"))?;
                let token_uri = token_uri_override
                    .map(str::to_string)
                    .or_else(|| file.token_uri.clone().filter(|s| !s.is_empty()))
                    .unwrap_or_else(default_uri);
                TokenSource::ServiceAccount {
                    token_uri,
                    client_email: email.to_string(),
                    key,
                }
            }
            _ => {
                return Err(refused(
                    "unsupported Application Default Credentials `type`: expected `authorized_user` or `service_account`",
                ))
            }
        };
        Ok(Self {
            source,
            http,
            cache: Mutex::new(None),
        })
    }

    async fn access_token(&self) -> Result<IssuedToken, String> {
        let mut guard = self.cache.lock().await;
        let now = Instant::now();
        if let Some(cached) = guard.as_ref() {
            if now < cached.refresh_at {
                return Ok(IssuedToken {
                    token: cached.token.clone(),
                    expires: Some(cached.expires_at),
                });
            }
        }
        let body = self.token_request_body()?;
        let builder = match &self.source {
            TokenSource::Metadata { url } => self.http.get(url).header("Metadata-Flavor", "Google"),
            TokenSource::RefreshToken { token_uri, .. }
            | TokenSource::ServiceAccount { token_uri, .. } => self
                .http
                .post(token_uri)
                .header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                )
                .body(body.unwrap_or_default()),
        };
        let mut response = builder.send().await.map_err(|e| {
            if e.is_timeout() {
                "timed out fetching a Google access token".to_string()
            } else {
                "could not reach the Google token endpoint".to_string()
            }
        })?;
        let status = response.status();
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "reading Google token response failed".to_string())?
        {
            if bytes.len().saturating_add(chunk.len()) > MAX_TOKEN_BODY {
                return Err("Google token response exceeded size limit".to_string());
            }
            bytes.extend_from_slice(&chunk);
        }
        if !status.is_success() {
            return Err(format!(
                "Google token endpoint returned HTTP {status}: {}",
                oauth_error_code(&bytes)
            ));
        }
        let parsed: TokenResponse = serde_json::from_slice(&bytes)
            .map_err(|_| "Google token endpoint returned malformed JSON".to_string())?;
        if parsed.access_token.is_empty() {
            return Err("Google token endpoint returned an empty access_token".to_string());
        }
        let ttl = Duration::from_secs(parsed.expires_in);
        let refresh_at = Instant::now() + ttl.saturating_sub(REFRESH_MARGIN);
        let expires_at = Instant::now() + ttl;
        *guard = Some(CachedToken {
            token: parsed.access_token.clone(),
            refresh_at,
            expires_at,
        });
        Ok(IssuedToken {
            token: parsed.access_token,
            expires: Some(expires_at),
        })
    }

    fn token_request_body(&self) -> Result<Option<String>, String> {
        let pairs: Vec<(&str, String)> = match &self.source {
            TokenSource::RefreshToken {
                client_id,
                client_secret,
                refresh_token,
                ..
            } => vec![
                ("grant_type", "refresh_token".to_string()),
                ("client_id", client_id.clone()),
                ("client_secret", client_secret.clone()),
                ("refresh_token", refresh_token.clone()),
            ],
            TokenSource::ServiceAccount {
                token_uri,
                client_email,
                key,
            } => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_err(|_| "system clock is before 1970".to_string())?
                    .as_secs();
                let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#);
                let claims = serde_json::json!({
                    "iss": client_email,
                    "scope": DATASTORE_SCOPE,
                    "aud": token_uri,
                    "iat": now,
                    "exp": now + 3600,
                });
                let claims_bytes = serde_json::to_vec(&claims)
                    .map_err(|_| "encoding service account claims failed".to_string())?;
                let signing_input = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims_bytes));
                let mut sig = vec![0u8; key.public_modulus_len()];
                key.sign(
                    &RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    signing_input.as_bytes(),
                    &mut sig,
                )
                .map_err(|_| "signing service account assertion failed".to_string())?;
                let assertion = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig));
                vec![
                    (
                        "grant_type",
                        "urn:ietf:params:oauth:grant-type:jwt-bearer".to_string(),
                    ),
                    ("assertion", assertion),
                ]
            }
            TokenSource::Metadata { .. } => return Ok(None),
        };
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        ser.extend_pairs(pairs);
        Ok(Some(ser.finish()))
    }
}

fn adc_path() -> Result<PathBuf, Error> {
    if let Some(path) = std::env::var_os("GOOGLE_APPLICATION_CREDENTIALS").filter(|p| !p.is_empty())
    {
        return Ok(PathBuf::from(path));
    }
    if let Some(config) = std::env::var_os("CLOUDSDK_CONFIG").filter(|p| !p.is_empty()) {
        return Ok(PathBuf::from(config).join("application_default_credentials.json"));
    }
    let home = std::env::var_os("HOME")
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            refused("HOME is not set: set GOOGLE_APPLICATION_CREDENTIALS to the ADC file")
        })?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("gcloud")
        .join("application_default_credentials.json"))
}

fn pem_der(pem: &str) -> Option<Vec<u8>> {
    let body: String = pem
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("-----"))
        .collect();
    STANDARD.decode(body).ok()
}

fn oauth_error_code(body: &[u8]) -> String {
    serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| {
            v.get("error")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string)
        })
        .filter(|code| {
            code.len() <= 64
                && code
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
        })
        .unwrap_or_else(|| "request refused".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[test]
    fn non_firestore_urls_are_untouched() {
        for url in [
            "mongodb://localhost:27017/hekatekey",
            "mongodb://u:p@host1:27017,host2:27017/db?replicaSet=rs0&retryWrites=false",
            "mongodb+srv://cluster.example.net/db?retryWrites=false",
        ] {
            let (clean, fs) = prepare(url).unwrap();
            assert_eq!(clean, url);
            assert!(fs.is_none());
            assert!(!is_firestore_url(url));
        }
    }

    #[test]
    fn firestore_alias_and_params_are_normalized() {
        let (clean, fs) = prepare(
            "firestore://abc.us-central1.firestore.goog:443/my-db?firestoreAuth=metadata&firestoreCompatibility=true&appName=hk",
        )
        .unwrap();
        let fs = fs.unwrap();
        assert_eq!(fs.auth_mode, FirestoreAuthMode::Metadata);
        assert!(fs.iam);
        assert!(clean.starts_with("mongodb://abc.us-central1.firestore.goog:443/my-db?"));
        assert!(clean.contains("appName=hk"));
        assert!(!clean.contains("firestoreAuth"));
        assert!(!clean.contains("firestoreCompatibility"));
        assert!(is_firestore_url("firestore://host/my-db"));
        assert!(!clean.contains("authSource"));
    }

    #[test]
    fn oidc_url_mechanism_is_handled_programmatically() {
        let (clean, fs) = prepare(
            "mongodb://abc.us-central1.firestore.goog:443/my-db?authMechanism=MONGODB-OIDC&authMechanismProperties=ENVIRONMENT:gcp,TOKEN_RESOURCE:FIRESTORE&authSource=admin",
        )
        .unwrap();
        assert!(fs.unwrap().iam);
        assert_eq!(clean, "mongodb://abc.us-central1.firestore.goog:443/my-db");
    }

    #[test]
    fn explicit_token_password_keeps_url_auth() {
        let (clean, fs) = prepare(
            "mongodb://access_token:tok123@abc.us-central1.firestore.goog:443/my-db?authMechanism=PLAIN&authSource=%24external",
        )
        .unwrap();
        assert!(!fs.unwrap().iam);
        assert!(clean.contains("access_token:tok123@"));
        assert!(clean.contains("authMechanism=PLAIN"));
    }

    #[test]
    fn invalid_firestore_params_are_refused_without_echoing_values() {
        for url in [
            "mongodb://u:hunter2@abc.firestore.goog/db?firestoreAuth=supersecret",
            "mongodb://localhost/db?authSourceMode=supersecret",
            "firestore://abc.firestore.goog/?firestoreCompatibility=false",
            "mongodb://abc.firestore.goog?x=1",
        ] {
            let msg = prepare(url).unwrap_err().to_string();
            assert!(!msg.contains("hunter2"), "{url}: {msg}");
            assert!(!msg.contains("supersecret"), "{msg}");
        }
    }

    fn adc_json(uri: &str) -> String {
        serde_json::json!({
            "type": "authorized_user",
            "client_id": "cid-secret",
            "client_secret": "csecret-secret",
            "refresh_token": "rtok-secret",
            "token_uri": uri,
        })
        .to_string()
    }

    async fn mock_oauth_server(
        replies: Vec<(u16, String)>,
    ) -> (
        String,
        Arc<std::sync::Mutex<Vec<String>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let bodies = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = bodies.clone();
        let handle = tokio::spawn(async move {
            for (status, body) in replies {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = vec![0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let resp = format!(
                    "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        (format!("http://{addr}/token"), bodies, handle)
    }

    #[tokio::test]
    async fn refresh_tokens_are_cached_until_near_expiry() {
        let replies = vec![
            (
                200,
                r#"{"access_token":"at-one","expires_in":3600}"#.to_string(),
            ),
            (
                200,
                r#"{"access_token":"at-two","expires_in":3600}"#.to_string(),
            ),
        ];
        let (uri, seen, server) = mock_oauth_server(replies).await;
        let provider = TokenProvider::from_adc_fields(
            &serde_json::from_str::<AdcFile>(&adc_json(&uri)).unwrap(),
            Some(&uri),
        )
        .unwrap();

        let first = provider.access_token().await.unwrap();
        let second = provider.access_token().await.unwrap();
        assert_eq!(first.token, "at-one");
        assert_eq!(second.token, "at-one");
        assert_eq!(seen.lock().unwrap().len(), 1);
        let request = {
            let recorded = seen.lock().unwrap();
            recorded[0].clone()
        };
        assert!(request.starts_with("POST /token HTTP/1.1"), "{request}");
        assert!(
            request.contains("application/x-www-form-urlencoded"),
            "{request}"
        );
        server.abort();

        let short_lived = vec![
            (
                200,
                r#"{"access_token":"at-one","expires_in":30}"#.to_string(),
            ),
            (
                200,
                r#"{"access_token":"at-two","expires_in":3600}"#.to_string(),
            ),
        ];
        let (uri2, seen2, server2) = mock_oauth_server(short_lived).await;
        let provider2 = TokenProvider::from_adc_fields(
            &serde_json::from_str::<AdcFile>(&adc_json(&uri2)).unwrap(),
            Some(&uri2),
        )
        .unwrap();
        assert_eq!(provider2.access_token().await.unwrap().token, "at-one");
        assert_eq!(provider2.access_token().await.unwrap().token, "at-two");
        assert_eq!(seen2.lock().unwrap().len(), 2);
        server2.abort();
    }

    #[tokio::test]
    async fn token_errors_never_expose_credentials_or_response_tokens() {
        let replies = vec![(
            401,
            r#"{"error":"invalid_grant","error_description":"Token leaked-secret-xyz refused"}"#
                .to_string(),
        )];
        let (uri, _seen, server) = mock_oauth_server(replies).await;
        let provider = TokenProvider::from_adc_fields(
            &serde_json::from_str::<AdcFile>(&adc_json(&uri)).unwrap(),
            Some(&uri),
        )
        .unwrap();
        let err = provider.access_token().await.unwrap_err();
        assert!(err.contains("401"), "{err}");
        assert!(err.contains("invalid_grant"), "{err}");
        assert!(!err.contains("csecret-secret"), "{err}");
        assert!(!err.contains("rtok-secret"), "{err}");
        assert!(!err.contains("leaked-secret-xyz"), "{err}");
        server.abort();
    }

    #[test]
    fn invalid_adc_files_are_refused_cleanly() {
        assert!(TokenProvider::from_adc_json("not json").is_err());
        assert!(TokenProvider::from_adc_json(
            r#"{"type":"authorized_user","client_id":"a","refresh_token":"rt-secret"}"#
        )
        .unwrap_err()
        .to_string()
        .find("rt-secret")
        .is_none());
    }
}
