//! Environment-variable configuration for the AWS Lambda Web Function runtime.
//!
//! Secrets (`HEKATEKEY_ROOT_KEY_PASSPHRASE`, `HEKATEKEY_ML_KEM_SEED_HEX` /
//! `HEKATEKEY_ML_KEM_SEED`, `HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD`) are wrapped
//! in [`Zeroizing`], zeroed on drop, and redacted from [`Debug`] and error
//! messages.

use std::fmt;

use hekatekey_identity::otp_channel::OtpChannel;
use hekatekey_identity::proxy::TrustedProxies;
use hekatekey_identity::seal::{
    HybridMlKem768KeyProvider, KeyProvider, MlKem768Keypair, PassphraseKdfParams,
    PassphraseKeyProvider,
};
use hekatekey_identity::signing_key::SigningAlgorithm;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// Default token signing algorithm for serverless deployments: NIST FIPS 204
/// post-quantum ML-DSA-65.
pub const DEFAULT_SIGNING_ALGORITHM: &str = "ML-DSA-65";

/// Default organization name created on idempotent first-boot auto-init.
pub const DEFAULT_BOOTSTRAP_ORG_NAME: &str = "Default";

/// Root-key sealing provider selected by `HEKATEKEY_ROOT_KEY_PROVIDER`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RootKeyProviderConfig {
    /// Classical Argon2id + AES-256-GCM passphrase sealing.
    Passphrase,
    /// Post-quantum hybrid FIPS 203 ML-KEM-768 + Argon2id + AES-256-GCM sealing.
    HybridMlKem768,
}

impl RootKeyProviderConfig {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "passphrase" => Ok(Self::Passphrase),
            "hybrid-ml-kem-768" | "hybrid-ml-kem-768-passphrase" | "ml-kem-768" => {
                Ok(Self::HybridMlKem768)
            }
            other => Err(format!(
                "invalid HEKATEKEY_ROOT_KEY_PROVIDER `{other}`: expected `passphrase` or `hybrid-ml-kem-768`"
            )),
        }
    }
}

/// Optional SMTP configuration parsed from `HEKATEKEY_SMTP_*` environment variables.
pub struct LambdaSmtpConfig {
    pub host: String,
    pub port: Option<u16>,
    pub from: String,
    pub username: Option<String>,
    pub password: Option<Zeroizing<String>>,
    pub tls: Option<String>,
}

impl fmt::Debug for LambdaSmtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LambdaSmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("from", &self.from)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "[REDACTED]"))
            .field("tls", &self.tls)
            .finish()
    }
}

/// Optional Twilio OTP configuration parsed from `HEKATEKEY_OTP_TWILIO_*` env vars.
pub struct LambdaTwilioOtpConfig {
    pub account_sid: String,
    pub auth_token: Zeroizing<String>,
    pub sms_from: Option<String>,
    pub whatsapp_from: Option<String>,
    pub whatsapp_content_sid: Option<String>,
    pub api_base_url: Option<String>,
}

impl fmt::Debug for LambdaTwilioOtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LambdaTwilioOtpConfig")
            .field("account_sid", &self.account_sid)
            .field("auth_token", &"[REDACTED]")
            .field("sms_from", &self.sms_from)
            .field("whatsapp_from", &self.whatsapp_from)
            .field("whatsapp_content_sid", &self.whatsapp_content_sid)
            .field("api_base_url", &self.api_base_url)
            .finish()
    }
}

/// Optional Webhook OTP configuration parsed from `HEKATEKEY_OTP_WEBHOOK_*` env vars.
pub struct LambdaWebhookOtpConfig {
    pub url: String,
    pub signing_secret: Zeroizing<String>,
    pub channels: Vec<OtpChannel>,
}

impl fmt::Debug for LambdaWebhookOtpConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LambdaWebhookOtpConfig")
            .field("url", &self.url)
            .field("signing_secret", &"[REDACTED]")
            .field("channels", &self.channels)
            .finish()
    }
}

/// Complete Lambda runtime configuration parsed from environment variables.
pub struct LambdaConfig {
    pub database_url: String,
    pub issuer: Option<String>,
    pub public_url: Option<String>,
    pub root_key_provider: RootKeyProviderConfig,
    pub root_key_passphrase: Zeroizing<String>,
    pub ml_kem_seed: Option<Zeroizing<String>>,
    pub auto_init: bool,
    pub create_table: bool,
    pub bootstrap_admin_email: Option<String>,
    pub bootstrap_admin_password: Option<Zeroizing<String>>,
    pub bootstrap_org_name: String,
    pub signing_algorithm: String,
    pub secure_cookies: Option<bool>,
    pub trusted_proxies: Vec<String>,
    pub allowed_private_hosts: Vec<String>,
    pub log_level: String,
    pub smtp: Option<LambdaSmtpConfig>,
    pub otp_email_enabled: Option<bool>,
    pub otp_twilio: Option<LambdaTwilioOtpConfig>,
    pub otp_webhook: Option<LambdaWebhookOtpConfig>,
    /// Optional KDF override (used only in tests; production always uses OWASP defaults).
    pub kdf_params: PassphraseKdfParams,
}

impl ZeroizeOnDrop for LambdaConfig {}

impl fmt::Debug for LambdaConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let db_scheme = self
            .database_url
            .split_once("://")
            .map(|(s, _)| s)
            .unwrap_or("unknown");
        f.debug_struct("LambdaConfig")
            .field("database_scheme", &db_scheme)
            .field("issuer", &self.issuer)
            .field("public_url", &self.public_url)
            .field("root_key_provider", &self.root_key_provider)
            .field("root_key_passphrase", &"[REDACTED]")
            .field(
                "ml_kem_seed",
                &self.ml_kem_seed.as_ref().map(|_| "[REDACTED]"),
            )
            .field("auto_init", &self.auto_init)
            .field("create_table", &self.create_table)
            .field("bootstrap_admin_email", &self.bootstrap_admin_email)
            .field(
                "bootstrap_admin_password",
                &self.bootstrap_admin_password.as_ref().map(|_| "[REDACTED]"),
            )
            .field("bootstrap_org_name", &self.bootstrap_org_name)
            .field("signing_algorithm", &self.signing_algorithm)
            .field("secure_cookies", &self.secure_cookies)
            .field("trusted_proxies", &self.trusted_proxies)
            .field("allowed_private_hosts", &self.allowed_private_hosts)
            .field("log_level", &self.log_level)
            .field("smtp", &self.smtp)
            .field("otp_email_enabled", &self.otp_email_enabled)
            .field("otp_twilio", &self.otp_twilio)
            .field("otp_webhook", &self.otp_webhook)
            .finish()
    }
}

fn parse_bool(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => Err(format!(
            "invalid boolean value `{other}` for {name}: expected true or false"
        )),
    }
}

fn parse_csv(raw: Option<String>) -> Vec<String> {
    raw.unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn non_empty(val: Option<String>) -> Option<String> {
    val.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

fn non_empty_secret(val: Option<String>) -> Option<Zeroizing<String>> {
    val.map(Zeroizing::new).and_then(|v| {
        let trimmed = v.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(Zeroizing::new(trimmed.to_string()))
        }
    })
}

impl LambdaConfig {
    /// Load configuration from process environment variables.
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Load configuration from an arbitrary environment lookup function (for
    /// deterministic unit tests without mutating global process state).
    pub fn from_lookup<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let database_url = non_empty(get("HEKATEKEY_DATABASE_URL"))
            .ok_or_else(|| "HEKATEKEY_DATABASE_URL is required".to_string())?;
        // Validate the URL shape immediately (without echoing sensitive parts).
        hekatekey_dynamodb::connect::parse_url(&database_url)
            .map_err(|e| format!("HEKATEKEY_DATABASE_URL: {e}"))?;

        let issuer = non_empty(get("HEKATEKEY_ISSUER"));
        let public_url = non_empty(get("HEKATEKEY_PUBLIC_URL"));

        let root_key_passphrase = non_empty_secret(get("HEKATEKEY_ROOT_KEY_PASSPHRASE"))
            .ok_or_else(|| "HEKATEKEY_ROOT_KEY_PASSPHRASE is required".to_string())?;

        let ml_kem_seed = non_empty_secret(get("HEKATEKEY_ML_KEM_SEED_HEX"))
            .or_else(|| non_empty_secret(get("HEKATEKEY_ML_KEM_SEED")));

        let root_key_provider = match non_empty(get("HEKATEKEY_ROOT_KEY_PROVIDER")) {
            Some(raw) => RootKeyProviderConfig::parse(&raw)?,
            None if ml_kem_seed.is_some() => RootKeyProviderConfig::HybridMlKem768,
            None => RootKeyProviderConfig::Passphrase,
        };

        if root_key_provider == RootKeyProviderConfig::HybridMlKem768 && ml_kem_seed.is_none() {
            return Err(
                "hybrid-ml-kem-768 root key provider requires HEKATEKEY_ML_KEM_SEED_HEX or HEKATEKEY_ML_KEM_SEED"
                    .to_string(),
            );
        }
        if root_key_provider == RootKeyProviderConfig::Passphrase && ml_kem_seed.is_some() {
            return Err(
                "HEKATEKEY_ROOT_KEY_PROVIDER=passphrase cannot be combined with HEKATEKEY_ML_KEM_SEED_HEX/HEKATEKEY_ML_KEM_SEED"
                    .to_string(),
            );
        }

        let auto_init = match non_empty(get("HEKATEKEY_AUTO_INIT")) {
            Some(raw) => parse_bool("HEKATEKEY_AUTO_INIT", &raw)?,
            None => false,
        };
        let create_table = match non_empty(get("HEKATEKEY_CREATE_TABLE")) {
            Some(raw) => parse_bool("HEKATEKEY_CREATE_TABLE", &raw)?,
            None => false,
        };

        let bootstrap_admin_email = non_empty(get("HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL"));
        let bootstrap_admin_password = non_empty_secret(get("HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD"));
        let bootstrap_org_name = non_empty(get("HEKATEKEY_BOOTSTRAP_ORG_NAME"))
            .unwrap_or_else(|| DEFAULT_BOOTSTRAP_ORG_NAME.to_string());

        if auto_init {
            if issuer.is_none() && public_url.is_none() {
                return Err(
                    "HEKATEKEY_AUTO_INIT=true requires HEKATEKEY_ISSUER or HEKATEKEY_PUBLIC_URL"
                        .to_string(),
                );
            }
            if bootstrap_admin_email.is_none() || bootstrap_admin_password.is_none() {
                return Err(
                    "HEKATEKEY_AUTO_INIT=true requires HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL and HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD"
                        .to_string(),
                );
            }
        }

        let signing_algorithm = non_empty(get("HEKATEKEY_SIGNING_ALGORITHM"))
            .unwrap_or_else(|| DEFAULT_SIGNING_ALGORITHM.to_string());
        let parsed_alg = SigningAlgorithm::parse(&signing_algorithm).ok_or_else(|| {
            format!(
                "invalid HEKATEKEY_SIGNING_ALGORITHM `{signing_algorithm}`: expected ML-DSA-65, ML-DSA-87, ES256, PS256, or RS256"
            )
        })?;
        let signing_algorithm = parsed_alg.as_str().to_string();

        let secure_cookies = match non_empty(get("HEKATEKEY_SECURE_COOKIES")) {
            Some(raw) => Some(parse_bool("HEKATEKEY_SECURE_COOKIES", &raw)?),
            None => None,
        };

        let trusted_proxies = parse_csv(get("HEKATEKEY_TRUSTED_PROXIES"));
        if !trusted_proxies.is_empty() {
            let joined = trusted_proxies.join(",");
            TrustedProxies::parse_list(&joined)
                .map_err(|bad| format!("invalid CIDR/IP `{bad}` in HEKATEKEY_TRUSTED_PROXIES"))?;
        }

        let allowed_private_hosts = parse_csv(get("HEKATEKEY_ALLOWED_PRIVATE_HOSTS"));
        let log_level = non_empty(get("HEKATEKEY_LOG_LEVEL")).unwrap_or_else(|| "info".to_string());

        let smtp = match non_empty(get("HEKATEKEY_SMTP_HOST")) {
            Some(host) => {
                let from = non_empty(get("HEKATEKEY_SMTP_FROM")).ok_or_else(|| {
                    "HEKATEKEY_SMTP_FROM is required when HEKATEKEY_SMTP_HOST is set".to_string()
                })?;
                let port = match non_empty(get("HEKATEKEY_SMTP_PORT")) {
                    Some(raw) => Some(
                        raw.parse::<u16>()
                            .map_err(|_| format!("invalid HEKATEKEY_SMTP_PORT `{raw}`"))?,
                    ),
                    None => None,
                };
                Some(LambdaSmtpConfig {
                    host,
                    port,
                    from,
                    username: non_empty(get("HEKATEKEY_SMTP_USERNAME")),
                    password: non_empty_secret(get("HEKATEKEY_SMTP_PASSWORD")),
                    tls: non_empty(get("HEKATEKEY_SMTP_TLS")),
                })
            }
            None => None,
        };

        let otp_email_enabled = match non_empty(get("HEKATEKEY_OTP_EMAIL_ENABLED")) {
            Some(raw) => Some(parse_bool("HEKATEKEY_OTP_EMAIL_ENABLED", &raw)?),
            None => None,
        };

        let otp_twilio = match non_empty(get("HEKATEKEY_OTP_TWILIO_ACCOUNT_SID")) {
            Some(account_sid) => {
                let auth_token = non_empty_secret(get("HEKATEKEY_OTP_TWILIO_AUTH_TOKEN"))
                    .ok_or_else(|| {
                        "HEKATEKEY_OTP_TWILIO_AUTH_TOKEN is required when HEKATEKEY_OTP_TWILIO_ACCOUNT_SID is set"
                            .to_string()
                    })?;
                let sms_from = non_empty(get("HEKATEKEY_OTP_TWILIO_SMS_FROM"));
                let whatsapp_from = non_empty(get("HEKATEKEY_OTP_TWILIO_WHATSAPP_FROM"));
                if sms_from.is_none() && whatsapp_from.is_none() {
                    return Err(
                        "HEKATEKEY_OTP_TWILIO_SMS_FROM or HEKATEKEY_OTP_TWILIO_WHATSAPP_FROM is required"
                            .to_string(),
                    );
                }
                Some(LambdaTwilioOtpConfig {
                    account_sid,
                    auth_token,
                    sms_from,
                    whatsapp_from,
                    whatsapp_content_sid: non_empty(get(
                        "HEKATEKEY_OTP_TWILIO_WHATSAPP_CONTENT_SID",
                    )),
                    api_base_url: non_empty(get("HEKATEKEY_OTP_TWILIO_API_BASE_URL")),
                })
            }
            None => None,
        };

        let otp_webhook = match non_empty(get("HEKATEKEY_OTP_WEBHOOK_URL")) {
            Some(url) => {
                let signing_secret = non_empty_secret(get("HEKATEKEY_OTP_WEBHOOK_SIGNING_SECRET"))
                    .ok_or_else(|| {
                        "HEKATEKEY_OTP_WEBHOOK_SIGNING_SECRET is required when HEKATEKEY_OTP_WEBHOOK_URL is set"
                            .to_string()
                    })?;
                let raw_channels = parse_csv(get("HEKATEKEY_OTP_WEBHOOK_CHANNELS"));
                let mut channels = Vec::with_capacity(raw_channels.len());
                for ch_str in raw_channels {
                    let ch: OtpChannel = ch_str.parse().map_err(|e: hekatekey_core::Error| {
                        format!("HEKATEKEY_OTP_WEBHOOK_CHANNELS: {e}")
                    })?;
                    if !channels.contains(&ch) {
                        channels.push(ch);
                    }
                }
                if channels.is_empty() {
                    return Err(
                        "HEKATEKEY_OTP_WEBHOOK_CHANNELS must specify at least one channel (e.g. sms,whatsapp)"
                            .to_string(),
                    );
                }
                Some(LambdaWebhookOtpConfig {
                    url,
                    signing_secret,
                    channels,
                })
            }
            None => None,
        };

        if let (Some(tw), Some(wh)) = (&otp_twilio, &otp_webhook) {
            if tw.sms_from.is_some() && wh.channels.contains(&OtpChannel::Sms) {
                return Err(
                    "OTP channel `sms` cannot be configured in both HEKATEKEY_OTP_TWILIO_* and HEKATEKEY_OTP_WEBHOOK_*"
                        .to_string(),
                );
            }
            if tw.whatsapp_from.is_some() && wh.channels.contains(&OtpChannel::WhatsApp) {
                return Err(
                    "OTP channel `whatsapp` cannot be configured in both HEKATEKEY_OTP_TWILIO_* and HEKATEKEY_OTP_WEBHOOK_*"
                        .to_string(),
                );
            }
        }

        let cfg = LambdaConfig {
            database_url,
            issuer,
            public_url,
            root_key_provider,
            root_key_passphrase,
            ml_kem_seed,
            auto_init,
            create_table,
            bootstrap_admin_email,
            bootstrap_admin_password,
            bootstrap_org_name,
            signing_algorithm,
            secure_cookies,
            trusted_proxies,
            allowed_private_hosts,
            log_level,
            smtp,
            otp_email_enabled,
            otp_twilio,
            otp_webhook,
            kdf_params: PassphraseKdfParams::default(),
        };
        // Validate root key provider material eagerly before doing any I/O.
        let _ = cfg.build_key_provider()?;
        Ok(cfg)
    }

    /// Construct the configured [`KeyProvider`] (either classical passphrase or
    /// FIPS 203 ML-KEM-768 hybrid).
    pub fn build_key_provider(&self) -> Result<Box<dyn KeyProvider>, String> {
        match self.root_key_provider {
            RootKeyProviderConfig::Passphrase => {
                let provider = PassphraseKeyProvider::new(&self.root_key_passphrase)
                    .map_err(|e| e.to_string())?
                    .with_params(self.kdf_params);
                Ok(Box::new(provider))
            }
            RootKeyProviderConfig::HybridMlKem768 => {
                let seed_raw = self.ml_kem_seed.as_ref().ok_or_else(|| {
                    "HEKATEKEY_ML_KEM_SEED_HEX or HEKATEKEY_ML_KEM_SEED is required".to_string()
                })?;
                let keypair =
                    MlKem768Keypair::from_seed_str(seed_raw).map_err(|e| e.to_string())?;
                let provider =
                    HybridMlKem768KeyProvider::new(self.root_key_passphrase.as_str(), keypair)
                        .map_err(|e| e.to_string())?
                        .with_params(self.kdf_params);
                Ok(Box::new(provider))
            }
        }
    }

    /// Effective initial global settings document used when `auto_init` runs on
    /// an uninitialized table.
    pub fn initial_settings_document(&self) -> serde_json::Value {
        let effective_issuer = self
            .issuer
            .as_deref()
            .or(self.public_url.as_deref())
            .unwrap_or_default();
        let effective_public_url = self
            .public_url
            .as_deref()
            .or(self.issuer.as_deref())
            .unwrap_or_default();
        let secure_cookies = self
            .secure_cookies
            .unwrap_or_else(|| effective_issuer.starts_with("https://"));

        let mut doc = serde_json::json!({
            "issuer": effective_issuer,
            "publicUrl": effective_public_url,
            "secureCookies": secure_cookies,
            "tokens": {
                "signingAlgorithm": self.signing_algorithm,
            },
        });
        if !self.trusted_proxies.is_empty() {
            doc["trustedProxies"] = serde_json::json!(self.trusted_proxies);
        }
        doc
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |k: &str| map.get(k).cloned()
    }

    #[test]
    fn parses_passphrase_and_hybrid_ml_kem_768_configs_and_redacts_secrets() {
        let kp = MlKem768Keypair::generate();
        let seed_hex = kp.seed_hex();
        let cfg = LambdaConfig::from_lookup(lookup(&[
            ("HEKATEKEY_DATABASE_URL", "dynamodb://us-east-1/hekatekey"),
            ("HEKATEKEY_ISSUER", "https://auth.example.com"),
            (
                "HEKATEKEY_ROOT_KEY_PASSPHRASE",
                "super-secret-passphrase-123",
            ),
            ("HEKATEKEY_ML_KEM_SEED_HEX", seed_hex.as_str()),
            ("HEKATEKEY_AUTO_INIT", "true"),
            ("HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL", "admin@example.com"),
            (
                "HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD",
                "BootstrapPass!2026#Secret",
            ),
            ("HEKATEKEY_SIGNING_ALGORITHM", "ML-DSA-87"),
            ("HEKATEKEY_TRUSTED_PROXIES", "10.0.0.0/8, 198.51.100.1"),
        ]))
        .unwrap();

        assert_eq!(cfg.root_key_provider, RootKeyProviderConfig::HybridMlKem768);
        assert_eq!(cfg.signing_algorithm, "ML-DSA-87");
        assert!(cfg.auto_init);
        assert_eq!(
            cfg.build_key_provider().unwrap().kind(),
            hekatekey_identity::seal::HYBRID_ML_KEM_768_PROVIDER
        );

        let dbg = format!("{cfg:?}");
        assert!(dbg.contains("[REDACTED]"), "{dbg}");
        assert!(!dbg.contains("super-secret-passphrase-123"), "{dbg}");
        assert!(!dbg.contains(seed_hex.as_str()), "{dbg}");
        assert!(!dbg.contains("BootstrapPass!2026#Secret"), "{dbg}");

        let settings = cfg.initial_settings_document();
        assert_eq!(settings["issuer"], "https://auth.example.com");
        assert_eq!(settings["secureCookies"], true);
        assert_eq!(settings["tokens"]["signingAlgorithm"], "ML-DSA-87");
        assert_eq!(settings["trustedProxies"][0], "10.0.0.0/8");
    }

    #[test]
    fn defaults_to_ml_dsa_65_and_validates_errors() {
        let cfg = LambdaConfig::from_lookup(lookup(&[
            ("HEKATEKEY_DATABASE_URL", "dynamodb://us-east-1/hekatekey"),
            (
                "HEKATEKEY_ROOT_KEY_PASSPHRASE",
                "correct horse battery staple",
            ),
        ]))
        .unwrap();
        assert_eq!(cfg.signing_algorithm, "ML-DSA-65");
        assert_eq!(cfg.root_key_provider, RootKeyProviderConfig::Passphrase);

        // Missing admin credentials when auto_init=true is rejected.
        assert!(LambdaConfig::from_lookup(lookup(&[
            ("HEKATEKEY_DATABASE_URL", "dynamodb://us-east-1/hekatekey"),
            ("HEKATEKEY_ISSUER", "https://auth.example.com"),
            (
                "HEKATEKEY_ROOT_KEY_PASSPHRASE",
                "correct horse battery staple",
            ),
            ("HEKATEKEY_AUTO_INIT", "true"),
        ]))
        .is_err());

        // Unsupported signing algorithm is rejected.
        assert!(LambdaConfig::from_lookup(lookup(&[
            ("HEKATEKEY_DATABASE_URL", "dynamodb://us-east-1/hekatekey"),
            (
                "HEKATEKEY_ROOT_KEY_PASSPHRASE",
                "correct horse battery staple",
            ),
            ("HEKATEKEY_SIGNING_ALGORITHM", "HS256"),
        ]))
        .is_err());

        // Explicit hybrid provider without seed is rejected.
        let hybrid_provider = "hybrid-ml-kem-768";
        assert!(LambdaConfig::from_lookup(lookup(&[
            ("HEKATEKEY_DATABASE_URL", "dynamodb://us-east-1/hekatekey"),
            (
                "HEKATEKEY_ROOT_KEY_PASSPHRASE",
                "correct horse battery staple",
            ),
            ("HEKATEKEY_ROOT_KEY_PROVIDER", hybrid_provider),
        ]))
        .is_err());
    }

    #[test]
    fn parses_smtp_and_otp_env_vars_and_redacts_secrets() {
        let cfg = LambdaConfig::from_lookup(lookup(&[
            ("HEKATEKEY_DATABASE_URL", "dynamodb://us-east-1/hekatekey"),
            ("HEKATEKEY_ROOT_KEY_PASSPHRASE", "passphrase-for-test"),
            ("HEKATEKEY_SMTP_HOST", "smtp.example.com"),
            ("HEKATEKEY_SMTP_PORT", "587"),
            ("HEKATEKEY_SMTP_FROM", "Hekatekey <no-reply@example.com>"),
            ("HEKATEKEY_SMTP_USERNAME", "smtp-user"),
            ("HEKATEKEY_SMTP_PASSWORD", "smtp-secret-999"),
            ("HEKATEKEY_OTP_EMAIL_ENABLED", "true"),
            ("HEKATEKEY_OTP_TWILIO_ACCOUNT_SID", "AC123456"),
            ("HEKATEKEY_OTP_TWILIO_AUTH_TOKEN", "twilio-secret-999"),
            ("HEKATEKEY_OTP_TWILIO_SMS_FROM", "+15551234567"),
            ("HEKATEKEY_OTP_WEBHOOK_URL", "https://otp.example.com/hook"),
            ("HEKATEKEY_OTP_WEBHOOK_SIGNING_SECRET", "webhook-secret-999"),
            ("HEKATEKEY_OTP_WEBHOOK_CHANNELS", "whatsapp"),
        ]))
        .unwrap();

        assert!(cfg.smtp.is_some());
        assert_eq!(cfg.otp_email_enabled, Some(true));
        assert!(cfg.otp_twilio.is_some());
        assert_eq!(
            cfg.otp_webhook.as_ref().unwrap().channels,
            vec![OtpChannel::WhatsApp]
        );
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("smtp-secret-999"), "{dbg}");
        assert!(!dbg.contains("twilio-secret-999"), "{dbg}");
        assert!(!dbg.contains("webhook-secret-999"), "{dbg}");

        // Overlapping channels between Twilio and Webhook are rejected fail-fast.
        assert!(LambdaConfig::from_lookup(lookup(&[
            ("HEKATEKEY_DATABASE_URL", "dynamodb://us-east-1/hekatekey"),
            ("HEKATEKEY_ROOT_KEY_PASSPHRASE", "passphrase-for-test"),
            ("HEKATEKEY_OTP_TWILIO_ACCOUNT_SID", "AC123456"),
            ("HEKATEKEY_OTP_TWILIO_AUTH_TOKEN", "twilio-secret-999"),
            ("HEKATEKEY_OTP_TWILIO_SMS_FROM", "+15551234567"),
            ("HEKATEKEY_OTP_WEBHOOK_URL", "https://otp.example.com/hook"),
            ("HEKATEKEY_OTP_WEBHOOK_SIGNING_SECRET", "webhook-secret-999"),
            ("HEKATEKEY_OTP_WEBHOOK_CHANNELS", "sms"),
        ]))
        .is_err());
    }
}
