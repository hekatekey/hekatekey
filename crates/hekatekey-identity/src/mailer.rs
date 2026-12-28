//! Outbound email: the [`Mailer`] trait boundary a host implements over its
//! own delivery provider, a [`LogMailer`] for development, and [`compose`],
//! which lays out what the identity flows send.
//!
//! **Why a trait and not a provider.** Which service actually delivers mail
//! (an SMTP relay, a transactional-email HTTP API, a queue another process
//! drains) is a deployment decision with credentials, retry and bounce
//! handling this crate has no business owning — the same split
//! [`crate::session::SessionStore`] makes for storage. This module only
//! fixes the shape of a message and what the identity flows put in it.
//!
//! **A message can carry a live credential.** A password-reset or
//! invitation email contains a single-use token that is, until it expires,
//! as good as a password for the account it names. An implementation must
//! therefore never write a message body to a log, a metrics label or an
//! error string at a level a production deployment keeps. [`LogMailer`]
//! follows that rule: at `info` it records only a redacted recipient and
//! the subject; the full body (link and token included) is written only at
//! `debug`, which exists for local development and must stay off in
//! production.

use async_trait::async_trait;
use hekatekey_core::Error;

/// One email. The sender address, reply-to and any provider-specific
/// headers are the [`Mailer`] implementation's configuration, not part of
/// the message: every identity email goes out from the deployment's single
/// configured sender.
///
/// Deliberately not `Debug`: the body may carry a single-use token.
#[derive(Clone, PartialEq, Eq)]
pub struct EmailMessage {
    pub to: String,
    pub subject: String,
    /// Always present — every client can render plain text.
    pub text_body: String,
    /// An optional HTML alternative of the same content.
    pub html_body: Option<String>,
}

/// What a host implements to deliver [`EmailMessage`]s.
#[async_trait]
pub trait Mailer: Send + Sync {
    /// Hand `message` to the delivery provider. Returning `Ok` means the
    /// provider accepted it, not that it reached an inbox. An error must
    /// not embed the message body (see this module's doc comment).
    async fn send(&self, message: &EmailMessage) -> Result<(), Error>;

    /// Whether what it accepts goes to someone. A page that waits for a
    /// message says so when it does not.
    fn delivers(&self) -> bool {
        true
    }
}

/// Development mailer: writes to the `tracing` log instead of sending.
///
/// At `info` it logs the redacted recipient (see [`redact_email`]) and the
/// subject only. The full text body — **including any reset or invitation
/// link and its token** — is logged only at `debug`, so a developer can
/// click through a flow locally. Never run a production deployment with
/// `debug` enabled for this module's target while using this mailer.
#[derive(Clone, Copy, Debug, Default)]
pub struct LogMailer;

#[async_trait]
impl Mailer for LogMailer {
    async fn send(&self, message: &EmailMessage) -> Result<(), Error> {
        tracing::info!(
            to = %redact_email(&message.to),
            subject = %message.subject,
            "email not sent (log mailer); body logged at debug level only"
        );
        tracing::debug!(
            to = %message.to,
            body = %message.text_body,
            "log mailer message body (contains live tokens, development only)"
        );
        Ok(())
    }

    fn delivers(&self) -> bool {
        false
    }
}

/// A mailer that accepts and drops everything — for a deployment that has
/// no delivery configured and does not want even a log line per message.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopMailer;

#[async_trait]
impl Mailer for NoopMailer {
    async fn send(&self, _message: &EmailMessage) -> Result<(), Error> {
        Ok(())
    }

    fn delivers(&self) -> bool {
        false
    }
}

/// `ada@example.com` -> `a***@example.com`: enough to correlate a log line
/// with a support request, not enough to harvest addresses from logs.
pub fn redact_email(email: &str) -> String {
    match email.split_once('@') {
        Some((local, domain)) => {
            let first: String = local.chars().take(1).collect();
            format!("{first}***@{domain}")
        }
        None => "***".to_string(),
    }
}

/// Joins a configured public base URL (`https://app.example.com`, with or
/// without a trailing slash) and an absolute path.
///
/// The base URL must come from deployment configuration, never from the
/// request's `Host` header: a link built from a header an attacker controls
/// sends the victim's token to the attacker's host.
pub fn public_link(base_url: &str, path: &str) -> String {
    format!(
        "{}/{}",
        base_url.trim_end_matches('/'),
        path.trim_start_matches('/')
    )
}

/// How a message looks: whose it is, in which language, and its colors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Look {
    /// The BCP 47 tag of the language it is written in.
    pub language: String,
    /// Shown at the top, and instead of the logo where images are off.
    pub name: String,
    /// An absolute URL.
    pub logo_url: Option<String>,
    /// The button and the text on it: `#rrggbb`.
    pub primary: String,
    pub on_primary: String,
}

impl Default for Look {
    fn default() -> Self {
        Look {
            language: "en".to_string(),
            name: "Hekatekey".to_string(),
            logo_url: None,
            primary: "#1f3f8f".to_string(),
            on_primary: "#ffffff".to_string(),
        }
    }
}

/// A part of a message, in plain text: [`compose`] escapes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Text(String),
    /// A link to press; in the text message, the label and the whole link.
    Link {
        label: String,
        url: String,
    },
    /// A code to type.
    Code(String),
    List(Vec<String>),
}

/// The message to `to` that says `parts`, in text and in HTML that loads
/// nothing but the logo.
pub fn compose(to: &str, look: &Look, subject: &str, parts: &[Part]) -> EmailMessage {
    let mut text = Vec::new();
    let mut html = String::new();
    for part in parts {
        match part {
            Part::Text(said) => {
                text.push(said.clone());
                html += &format!("<p style=\"margin:0 0 16px\">{}</p>", html_escape(said));
            }
            Part::Link { label, url } => {
                text.push(format!("{label}:\n{url}"));
                html += &format!(
                    "<p style=\"margin:24px 0\"><a href=\"{}\" style=\"display:inline-block;\
                     padding:12px 20px;border-radius:8px;text-decoration:none;font-weight:600;\
                     background:{};color:{}\">{}</a></p>",
                    html_escape(url),
                    html_escape(&look.primary),
                    html_escape(&look.on_primary),
                    html_escape(label)
                );
            }
            Part::Code(code) => {
                text.push(code.clone());
                html += &format!(
                    "<p style=\"margin:24px 0;font-size:24px;letter-spacing:4px\">\
                     <strong>{}</strong></p>",
                    html_escape(code)
                );
            }
            Part::List(items) => {
                let lines: Vec<String> = items.iter().map(|item| format!("- {item}")).collect();
                text.push(lines.join("\n"));
                let items = items.iter().map(|item| html_escape(item));
                let items: String = items.map(|item| format!("<li>{item}</li>")).collect();
                html += &format!("<ul style=\"margin:0 0 16px;padding-left:20px\">{items}</ul>");
            }
        }
    }
    let name = html_escape(&look.name);
    let header = match &look.logo_url {
        Some(logo) => format!(
            "<img src=\"{}\" alt=\"{name}\" height=\"40\" style=\"height:40px;border:0\">",
            html_escape(logo)
        ),
        None => format!("<strong>{name}</strong>"),
    };
    let html = format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title></head>\
         <body style=\"margin:0;padding:24px;font-family:system-ui,'Segoe UI',Roboto,Arial,\
         sans-serif;font-size:16px;line-height:1.5\"><div style=\"max-width:560px;margin:0 auto\">\
         <p style=\"margin:0 0 24px\">{header}</p>{html}</div></body></html>",
        html_escape(&look.language),
        html_escape(subject)
    );
    EmailMessage {
        to: to.to_string(),
        // One line: a subject is a header.
        subject: subject
            .split(|c: char| c.is_control())
            .collect::<Vec<_>>()
            .join(" "),
        text_body: text.join("\n\n"),
        html_body: Some(html),
    }
}

/// Escape text for an HTML email body.
pub fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emails_are_redacted_to_first_letter_and_domain() {
        assert_eq!(redact_email("ada@example.com"), "a***@example.com");
        assert_eq!(redact_email("@example.com"), "***@example.com");
        assert_eq!(redact_email("not-an-email"), "***");
    }

    #[test]
    fn links_join_base_and_path_with_exactly_one_slash() {
        assert_eq!(
            public_link("https://app.example.com/", "/reset-password#token=x"),
            "https://app.example.com/reset-password#token=x"
        );
        assert_eq!(
            public_link("https://app.example.com", "invite/x"),
            "https://app.example.com/invite/x"
        );
    }

    fn parts() -> Vec<Part> {
        vec![
            Part::Text("<Acme & Co> has an account for you.".to_string()),
            Part::Link {
                label: "Open \"it\"".to_string(),
                url: "https://a.example/r?a=1&token=t".to_string(),
            },
            Part::Code("ABCD".to_string()),
            Part::List(vec!["<one>".to_string(), "two".to_string()]),
        ]
    }

    #[test]
    fn a_message_says_the_same_in_text_and_in_html() {
        let message = compose("ada@example.com", &Look::default(), "Hello", &parts());
        assert_eq!(
            (&*message.to, &*message.subject),
            ("ada@example.com", "Hello")
        );
        assert_eq!(
            message.text_body,
            "<Acme & Co> has an account for you.\n\nOpen \"it\":\nhttps://a.example/r?a=1&token=t\
             \n\nABCD\n\n- <one>\n- two"
        );
        let html = message.html_body.unwrap();
        for said in [
            "&lt;Acme &amp; Co&gt; has",
            "href=\"https://a.example/r?a=1&amp;token=t\"",
            "Open &quot;it&quot;</a>",
            "<strong>ABCD</strong>",
            "<li>&lt;one&gt;</li><li>two</li>",
            "<strong>Hekatekey</strong>",
        ] {
            assert!(html.contains(said), "{said}: {html}");
        }
        assert!(!html.contains("<Acme") && !html.contains("<img"));
    }

    #[test]
    fn a_message_has_its_senders_look() {
        let look = Look {
            language: "pt-BR".to_string(),
            name: "Acme \"&\"".to_string(),
            logo_url: Some("https://id.example/ui/assets/1".to_string()),
            primary: "#123456".to_string(),
            on_primary: "#fedcba".to_string(),
        };
        let message = compose("a@b.test", &look, "One\r\nBcc: x@y.test", &parts());
        assert!(!message.subject.contains(['\r', '\n']));
        let html = message.html_body.unwrap();
        for said in [
            "<html lang=\"pt-BR\">",
            "src=\"https://id.example/ui/assets/1\" alt=\"Acme &quot;&amp;&quot;\"",
            "background:#123456;color:#fedcba",
        ] {
            assert!(html.contains(said), "{said}: {html}");
        }
    }

    #[tokio::test]
    async fn the_log_and_noop_mailers_accept_every_message() {
        let message = compose("ada@example.com", &Look::default(), "Hello", &parts());
        LogMailer.send(&message).await.unwrap();
        NoopMailer.send(&message).await.unwrap();
    }
}
