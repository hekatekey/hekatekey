//! Outbound email: the [`Mailer`] trait boundary a host implements over its
//! own delivery provider, a [`LogMailer`] for development, and the plain
//! templates identity flows send (password reset, invitation).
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

/// The password-reset email. `link` already carries the token.
pub fn password_reset_email(to: &str, link: &str, ttl_minutes: i64) -> EmailMessage {
    let text_body = format!(
        "Someone asked to reset the password of this account.\n\n\
         Choose a new password here:\n{link}\n\n\
         This link works once and expires in {ttl_minutes} minutes. Using it \
         signs the account out everywhere.\n\n\
         If you did not ask for this, ignore this email: your password stays \
         the same."
    );
    let html_link = html_escape(link);
    let html_body = format!(
        "<p>Someone asked to reset the password of this account.</p>\
         <p><a href=\"{html_link}\">Choose a new password</a></p>\
         <p>This link works once and expires in {ttl_minutes} minutes. Using it \
         signs the account out everywhere.</p>\
         <p>If you did not ask for this, ignore this email: your password stays \
         the same.</p>"
    );
    EmailMessage {
        to: to.to_string(),
        subject: "Reset your password".to_string(),
        text_body,
        html_body: Some(html_body),
    }
}

/// The link with which an administrator gives an account its first password.
pub fn first_password_email(
    to: &str,
    organization_name: &str,
    link: &str,
    ttl_minutes: i64,
) -> EmailMessage {
    let text_body = format!(
        "{organization_name} has an account for you.\n\n\
         Choose its password here:\n{link}\n\n\
         This link works once and expires in {ttl_minutes} minutes."
    );
    let html_body = format!(
        "<p>{} has an account for you.</p>\
         <p><a href=\"{}\">Choose its password</a></p>\
         <p>This link works once and expires in {ttl_minutes} minutes.</p>",
        html_escape(organization_name),
        html_escape(link)
    );
    EmailMessage {
        to: to.to_string(),
        subject: "Choose the password of your account".to_string(),
        text_body,
        html_body: Some(html_body),
    }
}

/// The email with the code that proves an address.
pub fn verification_email(to: &str, code: &str, ttl_minutes: i64) -> EmailMessage {
    let text_body = format!(
        "Your verification code is {code}\n\n\
         Type it on the page that asked for it. It expires in {ttl_minutes} minutes.\n\n\
         If you did not ask for this, ignore this email."
    );
    let html_body = format!(
        "<p>Your verification code is <strong>{}</strong></p>\
         <p>Type it on the page that asked for it. It expires in {ttl_minutes} minutes.</p>\
         <p>If you did not ask for this, ignore this email.</p>",
        html_escape(code)
    );
    EmailMessage {
        to: to.to_string(),
        subject: "Verify your email".to_string(),
        text_body,
        html_body: Some(html_body),
    }
}

/// What an organization asks of a member, `actions` as they read, when they
/// next sign in; and a link to choose a new password, good for some minutes,
/// if it asks for one.
pub fn required_actions_email(
    to: &str,
    organization_name: &str,
    actions: &[&str],
    new_password: Option<(&str, i64)>,
) -> EmailMessage {
    let text_list: String = actions.iter().map(|a| format!("- {a}\n")).collect();
    let html_list: String = actions
        .iter()
        .map(|a| format!("<li>{}</li>", html_escape(a)))
        .collect();
    let text_body = format!(
        "{organization_name} asks you to complete the following the next time you sign in \
         to one of its applications:\n\n{text_list}"
    );
    let html_body = format!(
        "<p>{} asks you to complete the following the next time you sign in to one of its \
         applications:</p><ul>{html_list}</ul>",
        html_escape(organization_name)
    );
    let (text_link, html_link) = match new_password {
        None => Default::default(),
        Some((link, minutes)) => (
            format!(
                "\nIt also asks you to choose a new password here:\n{link}\n\n\
                 This link works once and expires in {minutes} minutes. Using it signs the \
                 account out everywhere.\n"
            ),
            format!(
                "<p>It also asks you to <a href=\"{}\">choose a new password</a>.</p>\
                 <p>This link works once and expires in {minutes} minutes. Using it signs the \
                 account out everywhere.</p>",
                html_escape(link)
            ),
        ),
    };
    let (text_body, html_body) = (text_body + &text_link, html_body + &html_link);
    EmailMessage {
        to: to.to_string(),
        subject: "Your account needs your attention".to_string(),
        text_body,
        html_body: Some(html_body),
    }
}

/// The invitation email. `link` already carries the token.
pub fn invitation_email(
    to: &str,
    organization_name: &str,
    link: &str,
    ttl_days: i64,
) -> EmailMessage {
    let text_body = format!(
        "You have been invited to join {organization_name}.\n\n\
         Accept the invitation here:\n{link}\n\n\
         This invitation expires in {ttl_days} days."
    );
    let html_body = format!(
        "<p>You have been invited to join {}.</p>\
         <p><a href=\"{}\">Accept the invitation</a></p>\
         <p>This invitation expires in {ttl_days} days.</p>",
        html_escape(organization_name),
        html_escape(link),
    );
    EmailMessage {
        to: to.to_string(),
        subject: format!("You have been invited to join {organization_name}"),
        text_body,
        html_body: Some(html_body),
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

    #[test]
    fn the_reset_email_carries_the_link_in_both_bodies() {
        let message = password_reset_email("ada@example.com", "https://a.example/r#token=t", 60);
        assert_eq!(message.to, "ada@example.com");
        assert!(message.text_body.contains("https://a.example/r#token=t"));
        assert!(message.text_body.contains("60 minutes"));
        assert!(message
            .html_body
            .as_deref()
            .unwrap()
            .contains("https://a.example/r#token=t"));
    }

    #[test]
    fn the_invitation_email_escapes_the_organization_name_in_html() {
        let message = invitation_email("b@example.com", "<Acme & Co>", "https://a.example/i", 7);
        let html = message.html_body.unwrap();
        assert!(html.contains("&lt;Acme &amp; Co&gt;"));
        assert!(!html.contains("<Acme"));
        assert!(message.text_body.contains("<Acme & Co>"));
    }

    #[tokio::test]
    async fn the_log_and_noop_mailers_accept_every_message() {
        let message = password_reset_email("ada@example.com", "https://a.example/r", 60);
        LogMailer.send(&message).await.unwrap();
        NoopMailer.send(&message).await.unwrap();
    }
}
