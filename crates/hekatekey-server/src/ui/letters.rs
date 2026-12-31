//! What the emails say, in the languages of the hosted pages and with the
//! name, logo and colors of whose they are.
//!
//! The text has string keys (`email.*`, see [`super::i18n`]), which a theme
//! may override as it does a page's; `{organization}` and the like stand for
//! what is known only when the message is sent. Links and codes are parts of
//! their own, which no override can leave out.
//!
//! An organization's own text goes out through its own mail server only: the
//! deployment does not send, as itself, what an organization writes.

use std::collections::BTreeMap;

use hekatekey_identity::languages::Languages;
use hekatekey_identity::mailer::{compose, public_link, EmailMessage, Look, Part};
use hekatekey_identity::required_actions::{RealmAction, RequiredAction};
use serde_json::json;
use uuid::Uuid;

use super::email_templates::{apply_override, EmailTemplateKind, RealmEmailTemplates};
use super::i18n::{self, Locale};
use super::render;
use crate::keycloak::mail;
use crate::settings::EffectiveSettings;
use crate::HekatekeyState;

/// The sender of a message, and its language.
pub(crate) struct Letters {
    locale: Locale,
    look: Look,
    strings: BTreeMap<String, String>,
    templates: RealmEmailTemplates,
}

/// The language `org_id` writes to `user_id` in, who is not there to ask:
/// theirs, if the organization has it, or its own.
pub(crate) async fn language_of(
    state: &HekatekeyState,
    settings: &EffectiveSettings,
    user_id: Option<Uuid>,
) -> Locale {
    let profile = match user_id {
        Some(user_id) => state.storage.oidc.user_profile(user_id).await,
        None => Ok(None),
    };
    let theirs = profile.ok().flatten().and_then(|profile| profile.locale);
    in_language(&settings.languages, theirs.as_deref())
}

fn in_language(languages: &Languages, theirs: Option<&str>) -> Locale {
    let offered: Vec<Locale> = languages.offered().filter_map(Locale::from_tag).collect();
    theirs
        .and_then(|tag| Locale::match_offered(&offered, tag))
        .or_else(|| languages.otherwise().and_then(Locale::from_tag))
        .unwrap_or(Locale::En)
}

/// `text` with each `{name}` that `values` has replaced, once: what comes in
/// with a value is not read again.
fn fill(text: &str, values: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let named = values.iter().find_map(|(name, value)| {
            let after = rest[1..].strip_prefix(name)?.strip_prefix('}')?;
            Some((value, after))
        });
        match named {
            Some((value, after)) => {
                out.push_str(value);
                rest = after;
            }
            None => {
                out.push('{');
                rest = &rest[1..];
            }
        }
    }
    out + rest
}

impl Letters {
    /// The messages of `org`, or with `None` of the deployment.
    pub(crate) async fn of(state: &HekatekeyState, org: Option<Uuid>, locale: Locale) -> Self {
        let theme = render::theme_for(state, org).await;
        let global = render::theme_for(state, None).await;
        let standard = Look::default();
        let name = match (&theme.display_name, org) {
            (Some(name), _) => name.clone(),
            (None, Some(org)) => match state.orgs.get_organization(org).await {
                Ok(organization) => organization.name,
                Err(_) => standard.name,
            },
            (None, None) => standard.name,
        };
        // Where the server says it is, never where a request came to.
        let issuer = match state.global_settings().await {
            Ok(settings) => settings.issuer.clone(),
            Err(_) => None,
        };
        let own_text = match org {
            Some(org) => mail::has_own(state, org).await,
            None => false,
        };
        let layers = match own_text {
            true => vec![&global.text, &theme.text],
            false => vec![&global.text],
        };
        let logo = issuer.as_deref().zip(theme.logo_asset_id);
        let templates = match (org, state.storage.keycloak.as_deref()) {
            (Some(org_id), Some(kc)) => {
                let default_locale = state
                    .org_settings(org_id)
                    .await
                    .ok()
                    .and_then(|s| s.languages.fallback.clone());
                match kc.realm_document(org_id).await {
                    Ok(doc) => RealmEmailTemplates::from_realm_document(
                        &doc,
                        locale,
                        default_locale.as_deref(),
                    ),
                    Err(_) => RealmEmailTemplates::default(),
                }
            }
            _ => RealmEmailTemplates::default(),
        };
        Letters {
            locale,
            strings: i18n::strings(locale, &layers),
            templates,
            look: Look {
                language: locale.tag().to_string(),
                name,
                logo_url: logo.map(|(base, id)| public_link(base, &format!("/ui/assets/{id}"))),
                primary: theme.colors.primary.unwrap_or(standard.primary),
                on_primary: theme.colors.on_primary.unwrap_or(standard.on_primary),
            },
        }
    }

    fn say(&self, key: &str, values: &[(&str, &str)]) -> String {
        fill(self.strings.get(key).map_or(key, String::as_str), values)
    }

    fn text(&self, key: &str, values: &[(&str, &str)]) -> Part {
        Part::Text(self.say(key, values))
    }

    fn link(&self, key: &str, url: &str) -> Part {
        Part::Link {
            label: self.say(key, &[]),
            url: url.to_string(),
        }
    }

    /// The link to choose a new password.
    pub(crate) fn password_reset(&self, to: &str, link: &str, minutes: i64) -> EmailMessage {
        let minutes = minutes.to_string();
        let parts = [
            self.text("email.reset.why", &[]),
            self.link("email.reset.link", link),
            self.text("email.reset.once", &[("minutes", &minutes)]),
            self.text("email.reset.ignore", &[]),
        ];
        compose(
            to,
            &self.look,
            &self.say("email.reset.subject", &[]),
            &parts,
        )
    }

    /// The single-use link that confirms a new account email.
    pub(crate) fn update_email(&self, to: &str, link: &str, minutes: i64) -> EmailMessage {
        let minutes_str = minutes.to_string();
        let parts = [
            self.text("email.update.why", &[]),
            self.link("email.update.link", link),
            self.text("email.update.once", &[("minutes", &minutes_str)]),
            self.text("email.update.ignore", &[]),
        ];
        let fallback = compose(
            to,
            &self.look,
            &self.say("email.update.subject", &[]),
            &parts,
        );
        let context = json!({
            "organization": self.look.name,
            "realmName": self.look.name,
            "locale": self.locale.tag(),
            "email": to,
            "newEmail": to,
            "link": link,
            "minutes": minutes,
            "linkExpiration": minutes,
        });
        apply_override(
            self.templates
                .get(EmailTemplateKind::EmailUpdateConfirmation),
            &context,
            fallback,
            &self.look,
        )
    }

    /// The single-use link that verifies an account's email address
    /// (`email-verification`).
    #[allow(dead_code)]
    pub(crate) fn email_verification(&self, to: &str, link: &str, minutes: i64) -> EmailMessage {
        let minutes_str = minutes.to_string();
        let parts = [
            self.text("email.verify.subject", &[]),
            self.link("email.verify.subject", link),
            self.text("email.link_once", &[("minutes", &minutes_str)]),
            self.text("email.ignore", &[]),
        ];
        let fallback = compose(
            to,
            &self.look,
            &self.say("email.verify.subject", &[]),
            &parts,
        );
        let context = json!({
            "organization": self.look.name,
            "realmName": self.look.name,
            "locale": self.locale.tag(),
            "email": to,
            "link": link,
            "minutes": minutes,
            "linkExpiration": minutes,
        });
        apply_override(
            self.templates.get(EmailTemplateKind::EmailVerification),
            &context,
            fallback,
            &self.look,
        )
    }

    /// The single-use link that confirms linking an external identity provider
    /// account (`identity-provider-link` / `IdpVerifyAccountLink`).
    pub(crate) fn identity_provider_link(
        &self,
        to: &str,
        provider_name: &str,
        link: &str,
        minutes: i64,
    ) -> EmailMessage {
        let minutes_str = minutes.to_string();
        let (subject, why, link_label, once) = match self.locale {
            Locale::PtBr | Locale::Pt => (
                format!("Vincular conta {provider_name}"),
                format!(
                    "Alguém solicitou vincular sua conta em {} com o provedor de identidade {}.",
                    self.look.name, provider_name
                ),
                "Confirmar vinculação de conta".to_string(),
                format!("Este link é de uso único e expira em {minutes_str} minutos."),
            ),
            _ => (
                format!("Link {provider_name} account"),
                format!(
                    "Someone requested to link your {} account with the {} identity provider.",
                    self.look.name, provider_name
                ),
                "Confirm account link".to_string(),
                format!("This link can be used once and expires in {minutes_str} minutes."),
            ),
        };
        let parts = [
            Part::Text(why),
            Part::Link {
                label: link_label,
                url: link.to_string(),
            },
            Part::Text(once),
            self.text("email.ignore", &[]),
        ];
        let fallback = compose(to, &self.look, &subject, &parts);
        let context = json!({
            "organization": self.look.name,
            "realmName": self.look.name,
            "locale": self.locale.tag(),
            "email": to,
            "providerName": provider_name,
            "identityProviderDisplayName": provider_name,
            "link": link,
            "minutes": minutes,
            "linkExpiration": minutes,
        });
        apply_override(
            self.templates.get(EmailTemplateKind::IdentityProviderLink),
            &context,
            fallback,
            &self.look,
        )
    }

    /// The link with which an administrator gives an account its first
    /// password.
    pub(crate) fn first_password(
        &self,
        to: &str,
        organization: &str,
        link: &str,
        minutes: i64,
    ) -> EmailMessage {
        let minutes_str = minutes.to_string();
        let parts = [
            self.text("email.first.why", &[("organization", organization)]),
            self.link("email.first.link", link),
            self.text("email.link_once", &[("minutes", &minutes_str)]),
        ];
        let fallback = compose(
            to,
            &self.look,
            &self.say("email.first.subject", &[]),
            &parts,
        );
        let action_label = self.action(&RealmAction::initial(RequiredAction::UpdatePassword));
        let context = json!({
            "organization": organization,
            "realmName": organization,
            "locale": self.locale.tag(),
            "email": to,
            "actions": [action_label.clone()],
            "requiredActions": action_label,
            "link": link,
            "minutes": minutes,
            "linkExpiration": minutes,
        });
        apply_override(
            self.templates.get(EmailTemplateKind::ExecuteActions),
            &context,
            fallback,
            &self.look,
        )
    }

    /// The code that proves an address.
    pub(crate) fn verification(&self, to: &str, code: &str, minutes: i64) -> EmailMessage {
        let minutes_str = minutes.to_string();
        let parts = [
            self.text("email.verify.why", &[]),
            Part::Code(code.to_string()),
            self.text("email.verify.how", &[("minutes", &minutes_str)]),
            self.text("email.ignore", &[]),
        ];
        let fallback = compose(
            to,
            &self.look,
            &self.say("email.verify.subject", &[]),
            &parts,
        );
        let context = json!({
            "organization": self.look.name,
            "realmName": self.look.name,
            "locale": self.locale.tag(),
            "email": to,
            "code": code,
            "minutes": minutes,
            "linkExpiration": minutes,
        });
        let ov = self
            .templates
            .get(EmailTemplateKind::EmailVerificationWithCode)
            .or_else(|| self.templates.get(EmailTemplateKind::EmailVerification));
        apply_override(ov, &context, fallback, &self.look)
    }

    /// What an organization asks of a member when they next sign in; and a
    /// link to choose a new password, good for some minutes, if it asks for
    /// one.
    pub(crate) fn required_actions(
        &self,
        to: &str,
        organization: &str,
        actions: &[&RealmAction],
        new_password: Option<(&str, i64)>,
    ) -> EmailMessage {
        let action_names: Vec<String> = actions.iter().map(|own| self.action(own)).collect();
        let mut parts = vec![
            self.text("email.actions.why", &[("organization", organization)]),
            Part::List(action_names.clone()),
        ];
        if let Some((link, minutes)) = new_password {
            let minutes = minutes.to_string();
            parts.push(self.text("email.actions.password", &[]));
            parts.push(self.link("email.reset.link", link));
            parts.push(self.text("email.reset.once", &[("minutes", &minutes)]));
        }
        let subject = self.say("email.actions.subject", &[]);
        let fallback = compose(to, &self.look, &subject, &parts);
        let (link, minutes) = match new_password {
            Some((link, mins)) => (link, Some(mins)),
            None => ("", None),
        };
        let context = json!({
            "organization": organization,
            "realmName": organization,
            "locale": self.locale.tag(),
            "email": to,
            "actions": action_names,
            "requiredActions": action_names.join(", "),
            "link": link,
            "minutes": minutes,
            "linkExpiration": minutes,
        });
        apply_override(
            self.templates.get(EmailTemplateKind::ExecuteActions),
            &context,
            fallback,
            &self.look,
        )
    }

    /// The name an administrator gave the action, or else its page's.
    fn action(&self, own: &RealmAction) -> String {
        let action: RequiredAction = own.action;
        let named = own.name != RealmAction::initial(action).name;
        if named || self.locale == Locale::En {
            return own.name.clone();
        }
        self.say(&format!("action.{}.heading", action.alias()), &[])
    }

    /// The invitation to an organization.
    pub(crate) fn invitation(
        &self,
        to: &str,
        organization: &str,
        link: &str,
        days: i64,
    ) -> EmailMessage {
        let days = days.to_string();
        let of = [("organization", organization)];
        let parts = [
            self.text("email.invitation.why", &of),
            self.link("email.invitation.link", link),
            self.text("email.invitation.until", &[("days", &days)]),
        ];
        let subject = self.say("email.invitation.subject", &of);
        compose(to, &self.look, &subject, &parts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn letters(locale: Locale) -> Letters {
        Letters {
            locale,
            look: Look::default(),
            strings: i18n::strings(locale, &[]),
            templates: RealmEmailTemplates::default(),
        }
    }

    #[test]
    fn a_value_is_not_read_again() {
        let values = [("organization", "{minutes}"), ("minutes", "5")];
        assert_eq!(
            fill("{organization} in {minutes}, {other} {", &values),
            "{minutes} in 5, {other} {"
        );
    }

    #[test]
    fn every_message_is_complete_in_every_language() {
        let verify = RealmAction::initial(RequiredAction::VerifyEmail);
        for locale in Locale::ALL {
            let letters = letters(locale);
            let link = "https://id.example/x?token=t";
            let to = "a@b.test";
            for (message, said) in [
                (letters.password_reset(to, link, 60), &[link, "60"][..]),
                (
                    letters.first_password(to, "Acme", link, 60),
                    &["Acme", link],
                ),
                (letters.verification(to, "ABCD", 15), &["ABCD", "15"]),
                (
                    letters.required_actions(to, "Acme", &[&verify], Some((link, 60))),
                    &["Acme", link, "60"],
                ),
                (
                    letters.invitation(to, "Acme", link, 7),
                    &["Acme", link, "7"],
                ),
            ] {
                let untranslated =
                    |text: &str| i18n::KEYS.iter().any(|(key, _, _)| text.contains(key));
                assert!(!untranslated(&message.subject), "{}", message.subject);
                let html = message.html_body.unwrap();
                for body in [&message.text_body, &html] {
                    assert!(!untranslated(body), "{body}");
                    assert!(!body.contains(['{', '}']), "{body}");
                    assert!(said.iter().all(|said| body.contains(said)), "{body}");
                }
            }
        }
    }

    #[test]
    fn an_action_is_named_in_the_messages_language_unless_it_has_a_name() {
        let mut own = RealmAction::initial(RequiredAction::VerifyEmail);
        assert_eq!(letters(Locale::En).action(&own), "Verify Email");
        assert_eq!(letters(Locale::PtBr).action(&own), "Verificar seu e-mail");
        own.name = "Prove it".to_string();
        assert_eq!(letters(Locale::PtBr).action(&own), "Prove it");
    }

    #[test]
    fn a_message_is_in_a_language_the_organization_has() {
        let own = |enabled, supported: &[&str], fallback: &str| Languages {
            enabled,
            supported: supported.iter().map(|tag| tag.to_string()).collect(),
            fallback: Some(fallback.to_string()),
        };
        let both = own(true, &["en", "pt-BR"], "pt-BR");
        assert_eq!(in_language(&both, Some("en-GB")), Locale::En);
        assert_eq!(in_language(&both, Some("de")), Locale::PtBr);
        assert_eq!(in_language(&both, None), Locale::PtBr);
        let one = own(true, &["en"], "en");
        assert_eq!(in_language(&one, Some("pt-BR")), Locale::En);
        assert_eq!(
            in_language(&own(false, &["pt-BR"], "pt-BR"), None),
            Locale::En
        );
    }
}
