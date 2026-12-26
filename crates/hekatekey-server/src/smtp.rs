//! Built-in SMTP [`Mailer`] for production and self-hosted deployments.
//!
//! Uses `lettre` over `tokio` + `rustls` (the same TLS stack the rest of
//! Hekatekey links), supporting `starttls` (default, port 587), `tls`
//! (implicit TLS / SMTPS, port 465), and `none` (unencrypted local relay
//! such as Mailpit/MailHog for development, port 1025).

use std::time::Duration;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::mailer::{EmailMessage, Mailer};
use lettre::message::{header::ContentType, Mailbox, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Certificate, Tls, TlsParameters};
use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};
use rustls::pki_types::CertificateDer;

/// Transport security mode for [`SmtpMailer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SmtpTls {
    /// Opportunistic/required STARTTLS upgrade (default; typically port 587).
    #[default]
    StartTls,
    /// Implicit TLS from byte 0 (SMTPS; typically port 465).
    Wrapper,
    /// Plain TCP without TLS (local development relays like Mailpit/MailHog).
    None,
}

impl SmtpTls {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "starttls" => Ok(Self::StartTls),
            "tls" | "smtps" | "wrapper" => Ok(Self::Wrapper),
            "none" | "plain" => Ok(Self::None),
            other => Err(format!(
                "invalid SMTP tls mode `{other}`: expected `starttls`, `tls`, or `none`"
            )),
        }
    }

    pub fn default_port(self) -> u16 {
        match self {
            Self::StartTls => 587,
            Self::Wrapper => 465,
            Self::None => 25,
        }
    }
}

/// Configuration for [`SmtpMailer`].
#[derive(Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub from: String,
    pub username: Option<String>,
    pub password: Option<String>,
    pub tls: SmtpTls,
    pub timeout: Duration,
    /// Certificate authorities trusted besides the public Web PKI roots
    /// (see `crate::outbound`).
    pub trusted_cas: Vec<CertificateDer<'static>>,
}

impl std::fmt::Debug for SmtpConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmtpConfig")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("from", &self.from)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| ".."))
            .field("tls", &self.tls)
            .field("timeout", &self.timeout)
            .field("trusted_cas", &self.trusted_cas.len())
            .finish()
    }
}

/// An SMTP-backed [`Mailer`].
#[derive(Clone)]
pub struct SmtpMailer {
    from: Mailbox,
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl SmtpMailer {
    /// Validate `config` and construct an [`AsyncSmtpTransport`].
    pub fn new(config: SmtpConfig) -> Result<Self, String> {
        if config.host.trim().is_empty() {
            return Err("SMTP host must not be empty".to_string());
        }
        let from: Mailbox = config
            .from
            .trim()
            .parse()
            .map_err(|e| format!("invalid SMTP `from` address `{}`: {e}", config.from))?;

        let tls_parameters = || {
            let mut parameters = TlsParameters::builder(config.host.clone());
            for certificate in &config.trusted_cas {
                let certificate = Certificate::from_der(certificate.to_vec())
                    .map_err(|e| format!("SMTP certificate authority: {e}"))?;
                parameters = parameters.add_root_certificate(certificate);
            }
            parameters
                .build()
                .map_err(|e| format!("SMTP TLS parameters: {e}"))
        };
        let tls = match config.tls {
            SmtpTls::StartTls => Tls::Required(tls_parameters()?),
            SmtpTls::Wrapper => Tls::Wrapper(tls_parameters()?),
            SmtpTls::None => Tls::None,
        };

        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&config.host)
            .port(config.port)
            .tls(tls)
            .timeout(Some(config.timeout));

        match (config.username, config.password) {
            (Some(user), Some(pass)) => {
                builder = builder.credentials(Credentials::new(user, pass));
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err("SMTP username and password must be provided together".to_string());
            }
            (None, None) => {}
        }

        Ok(Self {
            from,
            transport: builder.build(),
        })
    }
}

#[async_trait]
impl Mailer for SmtpMailer {
    async fn send(&self, message: &EmailMessage) -> Result<(), Error> {
        let to: Mailbox = message
            .to
            .trim()
            .parse()
            .map_err(|e| Error::Internal(format!("invalid recipient mailbox: {e}")))?;

        let builder = Message::builder()
            .from(self.from.clone())
            .to(to)
            .subject(message.subject.clone());

        let email = match &message.html_body {
            Some(html) => builder
                .multipart(MultiPart::alternative_plain_html(
                    message.text_body.clone(),
                    html.clone(),
                ))
                .map_err(|e| Error::Internal(format!("building multipart email: {e}")))?,
            None => builder
                .header(ContentType::TEXT_PLAIN)
                .body(message.text_body.clone())
                .map_err(|e| Error::Internal(format!("building email: {e}")))?,
        };

        self.transport
            .send(email)
            .await
            .map(|_| ())
            .map_err(|e| Error::Internal(format!("SMTP send failed: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_tls_modes_and_default_ports() {
        assert_eq!(SmtpTls::parse("starttls").unwrap(), SmtpTls::StartTls);
        assert_eq!(SmtpTls::parse("TLS").unwrap(), SmtpTls::Wrapper);
        assert_eq!(SmtpTls::parse("smtps").unwrap(), SmtpTls::Wrapper);
        assert_eq!(SmtpTls::parse("none").unwrap(), SmtpTls::None);
        assert!(SmtpTls::parse("bogus").is_err());
        assert_eq!(SmtpTls::StartTls.default_port(), 587);
        assert_eq!(SmtpTls::Wrapper.default_port(), 465);
        assert_eq!(SmtpTls::None.default_port(), 25);
    }

    #[test]
    fn validates_smtp_config_upfront() {
        let ok = SmtpMailer::new(SmtpConfig {
            host: "localhost".into(),
            port: 1025,
            from: "Hekatekey <no-reply@example.com>".into(),
            username: None,
            password: None,
            tls: SmtpTls::None,
            timeout: Duration::from_secs(10),
            trusted_cas: Vec::new(),
        });
        assert!(ok.is_ok());

        let bad_from = SmtpMailer::new(SmtpConfig {
            host: "localhost".into(),
            port: 1025,
            from: "not-an-email".into(),
            username: None,
            password: None,
            tls: SmtpTls::None,
            timeout: Duration::from_secs(10),
            trusted_cas: Vec::new(),
        });
        assert!(bad_from.is_err());

        let half_creds = SmtpMailer::new(SmtpConfig {
            host: "localhost".into(),
            port: 1025,
            from: "no-reply@example.com".into(),
            username: Some("user".into()),
            password: None,
            tls: SmtpTls::None,
            timeout: Duration::from_secs(10),
            trusted_cas: Vec::new(),
        });
        assert!(half_creds.is_err());
    }
}
