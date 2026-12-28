//! Which [`Mailer`] the server uses, and the emails account flows send.
//!
//! The `mailer` setting picks a built-in implementation (see
//! [`MailerKind`]); `HekatekeyState::with_mailer` replaces it with any other
//! [`Mailer`]. Links in emails are built from the `publicUrl` setting,
//! never from the request's `Host` header — a link built from a header the
//! requester controls would deliver the recipient's token to the
//! requester's host. Without a public URL no link can be built, so no email
//! is sent.
//!
//! Every send here runs on a detached task: a slow or failing provider must
//! neither delay the response nor change it (for password reset, the
//! response must not reveal whether an email went out at all).

use std::sync::Arc;

use hekatekey_identity::invitation::DEFAULT_INVITATION_TTL_DAYS;
use hekatekey_identity::mailer::{public_link, redact_email, LogMailer, Mailer, NoopMailer};
use uuid::Uuid;

use super::HekatekeyState;
use crate::settings::EffectiveSettings;

/// The `mailer` setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MailerKind {
    /// `log` (default): write each email to the log instead of sending it
    /// — recipient redacted at `info`, full body (links and tokens
    /// included) only at `debug`. For development.
    #[default]
    Log,
    /// `none`: drop every email silently.
    None,
}

impl MailerKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "log" => Some(MailerKind::Log),
            "none" | "off" | "disabled" => Some(MailerKind::None),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            MailerKind::Log => "log",
            MailerKind::None => "none",
        }
    }

    pub fn build(self) -> Arc<dyn Mailer> {
        match self {
            MailerKind::Log => Arc::new(LogMailer),
            MailerKind::None => Arc::new(NoopMailer),
        }
    }
}

/// A `publicUrl`/`issuer` setting, accepted only as an absolute `http(s)`
/// URL without credentials; returned without a trailing slash.
pub(crate) fn parse_public_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    // A URL parser forgives these; whoever compares or concatenates the text
    // does not.
    let rest = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let spelled = !authority.is_empty()
        && !authority.contains('@')
        && !trimmed.contains(|c: char| c == '\\' || c.is_whitespace() || c.is_control());
    let url = url::Url::parse(trimmed).ok().filter(|_| spelled)?;
    let bare = url.has_host() && url.username().is_empty() && url.password().is_none();
    bare.then(|| trimmed.to_string())
}

/// Emails an invitation link to the invitee, in the background. A no-op
/// when no public URL is configured: the inviter still gets the token in
/// the API response and can share the link themselves, as before.
pub(crate) fn send_invitation_email(
    auth: &HekatekeyState,
    settings: &EffectiveSettings,
    to: &str,
    org_id: Uuid,
    token: &str,
) {
    let Some(base) = settings.auth.public_url.clone() else {
        return;
    };
    let auth = auth.clone();
    let settings = settings.clone();
    let to = to.to_string();
    let link = public_link(&base, &format!("/invite/{token}"));
    tokio::spawn(async move {
        let organization_name = match auth.orgs.get_organization(org_id).await {
            Ok(organization) => organization.name,
            Err(e) => {
                tracing::warn!(error = %e, %org_id, "invitation email: loading the organization");
                return;
            }
        };
        let locale = crate::ui::letters::language_of(&auth, &settings, None).await;
        let message = crate::ui::letters::Letters::of(&auth, Some(org_id), locale)
            .await
            .invitation(&to, &organization_name, &link, DEFAULT_INVITATION_TTL_DAYS);
        let sent = match crate::keycloak::mail::mailer_of(&auth, org_id, &settings).await {
            Ok(mailer) => mailer.send(&message).await,
            Err(e) => Err(e),
        };
        if let Err(e) = sent {
            tracing::warn!(error = %e, to = %redact_email(&to), "invitation email not sent");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mailer_kinds_parse_their_names() {
        assert_eq!(MailerKind::parse(" LOG "), Some(MailerKind::Log));
        assert_eq!(MailerKind::parse("none"), Some(MailerKind::None));
        assert_eq!(MailerKind::parse("smtp"), None);
        assert_eq!(MailerKind::default(), MailerKind::Log);
    }

    #[test]
    fn public_urls_must_be_absolute_http() {
        assert_eq!(
            parse_public_url(" https://app.example.com/ ").as_deref(),
            Some("https://app.example.com")
        );
        assert_eq!(
            parse_public_url("http://localhost:8080").as_deref(),
            Some("http://localhost:8080")
        );
        assert_eq!(parse_public_url("app.example.com"), None);
        assert_eq!(parse_public_url("https://"), None);
        assert_eq!(parse_public_url("javascript:alert(1)"), None);
        assert_eq!(parse_public_url("https://a b.example"), None);
        assert_eq!(parse_public_url("https://a.example@b.example"), None);
        assert_eq!(parse_public_url("https://@example.com"), None);
        assert_eq!(parse_public_url("https:///example.com"), None);
        assert_eq!(parse_public_url("https://a.example\\b"), None);
        assert_eq!(parse_public_url("https://a.example:port"), None);
    }
}
