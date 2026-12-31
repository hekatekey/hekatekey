//! Customizable per-realm HTML and plain-text email templates.
//!
//! Realms may override the subject, HTML body, and plain-text body of built-in
//! transactional emails through either `localizationTexts` (per locale, via
//! `/admin/realms/{realm}/localization/{locale}`) or realm `attributes`
//! (locale-independent fallback), using keys of the form:
//!
//! - `emailTemplate.<name>.subject`
//! - `emailTemplate.<name>.html`
//! - `emailTemplate.<name>.text`
//!
//! where `<name>` is one of:
//!
//! - `email-verification`
//! - `email-verification-with-code`
//! - `email-update-confirmation`
//! - `executeActions`
//! - `identity-provider-link`
//!
//! Every template is validated on write and rendered through the sandboxed
//! [`super::template_language`] engine with strict `AutoEscape::Html` for HTML
//! bodies (no `|safe` filter, no `{% autoescape %}`), bounded fuel and output
//! size, and HTML element/attribute/URL sanitization to prevent XSS and
//! template injection.

use std::collections::BTreeMap;

use hekatekey_identity::mailer::{html_escape, EmailMessage, Look};
use minijinja::AutoEscape;
use scraper::Html;
use serde_json::{Map, Value};

use super::i18n::Locale;
use super::template_language;

/// Key prefix in `localizationTexts` and realm `attributes`.
pub const KEY_PREFIX: &str = "emailTemplate.";

/// Maximum length of a subject template source in bytes.
pub const MAX_EMAIL_SUBJECT_BYTES: usize = 512;

/// Maximum length of an HTML or plain-text template source in bytes.
pub const MAX_EMAIL_TEMPLATE_BYTES: usize = 8192;

/// Maximum rendered email body size in bytes.
const MAX_RENDERED_EMAIL_BYTES: usize = 64 * 1024;

/// Instruction budget per rendered email template part.
const EMAIL_RENDER_FUEL: u64 = 10_000;

/// Built-in transactional email templates that a realm may customize.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EmailTemplateKind {
    EmailVerification,
    EmailVerificationWithCode,
    EmailUpdateConfirmation,
    ExecuteActions,
    IdentityProviderLink,
}

impl EmailTemplateKind {
    pub const ALL: [Self; 5] = [
        Self::EmailVerification,
        Self::EmailVerificationWithCode,
        Self::EmailUpdateConfirmation,
        Self::ExecuteActions,
        Self::IdentityProviderLink,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::EmailVerification => "email-verification",
            Self::EmailVerificationWithCode => "email-verification-with-code",
            Self::EmailUpdateConfirmation => "email-update-confirmation",
            Self::ExecuteActions => "executeActions",
            Self::IdentityProviderLink => "identity-provider-link",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.name() == raw)
    }
}

/// Which part of an email template a key customizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EmailTemplatePart {
    Subject,
    Html,
    Text,
}

impl EmailTemplatePart {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "subject" => Some(Self::Subject),
            "html" => Some(Self::Html),
            "text" => Some(Self::Text),
            _ => None,
        }
    }
}

/// Whether `key` is a realm email-template customization key.
pub fn is_email_template_key(key: &str) -> bool {
    key.starts_with(KEY_PREFIX)
}

/// Parse an `emailTemplate.<name>.<part>` key.
pub fn parse_key(key: &str) -> Option<(EmailTemplateKind, EmailTemplatePart)> {
    let rest = key.strip_prefix(KEY_PREFIX)?;
    let (name, part) = rest.split_once('.')?;
    Some((
        EmailTemplateKind::parse(name)?,
        EmailTemplatePart::parse(part)?,
    ))
}

/// Validate an `emailTemplate.*` key/value entry before persisting it in
/// `localizationTexts` or realm `attributes`. Non-template keys pass through.
pub fn validate_entry(key: &str, value: &str) -> Result<(), String> {
    if !is_email_template_key(key) {
        return Ok(());
    }
    let Some((_, part)) = parse_key(key) else {
        return Err(format!(
            "invalid email template key `{key}`: expected `emailTemplate.<name>.<part>` where \
             <name> is one of email-verification, email-verification-with-code, \
             email-update-confirmation, executeActions, identity-provider-link and <part> is \
             subject, html, or text"
        ));
    };
    if value.contains('\0') {
        return Err(format!("{key}: NUL bytes are not allowed"));
    }
    let max_len = match part {
        EmailTemplatePart::Subject => MAX_EMAIL_SUBJECT_BYTES,
        EmailTemplatePart::Html | EmailTemplatePart::Text => MAX_EMAIL_TEMPLATE_BYTES,
    };
    if value.len() > max_len {
        return Err(format!("{key}: template must be at most {max_len} bytes"));
    }
    if part == EmailTemplatePart::Subject && value.chars().any(is_subject_forbidden_char) {
        return Err(format!(
            "{key}: subject template must not contain control or line-break characters"
        ));
    }
    template_language::check_inline(value).map_err(|e| format!("{key}: {e}"))?;
    if part == EmailTemplatePart::Html {
        validate_email_html(value, true).map_err(|e| format!("{key}: {e}"))?;
    }
    Ok(())
}

/// Validate any `emailTemplate.*` keys present inside a realm's `attributes`
/// JSON object.
pub fn validate_attributes_map(attributes: &Map<String, Value>) -> Result<(), String> {
    for (key, value) in attributes {
        if !is_email_template_key(key) {
            continue;
        }
        let Some(text) = value.as_str() else {
            return Err(format!("{key}: email template attribute must be a string"));
        };
        validate_entry(key, text)?;
    }
    Ok(())
}

/// Elements forbidden inside custom HTML email templates.
const FORBIDDEN_HTML_TAGS: &[&str] = &[
    "script", "iframe", "frame", "frameset", "object", "embed", "applet", "base", "meta", "link",
    "form", "input", "button", "textarea", "select", "option", "svg", "math", "style", "audio",
    "video", "source", "track", "portal", "template",
];

fn normalize_url_value(raw: &str) -> String {
    raw.trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

fn allowed_email_url(raw: &str, allow_template_expr: bool) -> bool {
    let normalized = normalize_url_value(raw);
    if normalized.is_empty() {
        return true;
    }
    if allow_template_expr && normalized.starts_with("{{") && normalized.ends_with("}}") {
        return true;
    }
    let end = normalized
        .find([':', '/', '?', '#'])
        .unwrap_or(normalized.len());
    if !normalized[end..].starts_with(':') {
        return false;
    }
    let scheme = &normalized[..end];
    ["https", "http", "mailto"]
        .iter()
        .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
}

fn allowed_inline_style(raw: &str) -> bool {
    let compact: String = raw
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && !c.is_control())
        .flat_map(char::to_lowercase)
        .collect();
    ![
        "expression",
        "javascript:",
        "vbscript:",
        "behavior:",
        "@import",
        "url(",
        "data:",
    ]
    .iter()
    .any(|needle| compact.contains(needle))
}

/// Validate HTML source (or rendered HTML output) for safe email delivery:
/// forbids scripts, frames, forms, inline event handlers, unsafe URL schemes,
/// and unsafe CSS constructs.
pub fn validate_email_html(html: &str, allow_template_expr: bool) -> Result<(), String> {
    let document = Html::parse_fragment(html);
    for node in document.tree.nodes() {
        let Some(element) = node.value().as_element() else {
            continue;
        };
        let tag = element.name.local.as_ref();
        if FORBIDDEN_HTML_TAGS
            .iter()
            .any(|bad| bad.eq_ignore_ascii_case(tag))
        {
            return Err(format!(
                "HTML element `<{tag}>` is not allowed in email templates"
            ));
        }
        for (name, value) in element.attrs() {
            let lower = name.to_ascii_lowercase();
            if lower.starts_with("on")
                || matches!(
                    lower.as_str(),
                    "srcdoc" | "formaction" | "xmlns" | "xlink:href"
                )
            {
                return Err(format!(
                    "HTML attribute `{name}` is not allowed in email templates"
                ));
            }
            if matches!(
                lower.as_str(),
                "href" | "src" | "action" | "background" | "poster" | "cite"
            ) && !allowed_email_url(value, allow_template_expr)
            {
                return Err(format!(
                    "URL attribute `{name}` must use https, http, or mailto"
                ));
            }
            if lower == "style" && !allowed_inline_style(value) {
                return Err("unsafe CSS construct in `style` attribute".to_string());
            }
        }
    }
    Ok(())
}

/// Per-template overrides resolved for a single realm and locale.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TemplateOverride {
    pub subject: Option<String>,
    pub html: Option<String>,
    pub text: Option<String>,
}

impl TemplateOverride {
    pub fn is_empty(&self) -> bool {
        self.subject.is_none() && self.html.is_none() && self.text.is_none()
    }
}

/// All resolved email template overrides for a realm in a chosen locale.
#[derive(Clone, Debug, Default)]
pub struct RealmEmailTemplates {
    overrides: BTreeMap<EmailTemplateKind, TemplateOverride>,
}

impl RealmEmailTemplates {
    /// Extract locale-resolved overrides from a Keycloak realm document
    /// (`localizationTexts` first, then realm `attributes` fallback).
    pub fn from_realm_document(doc: &Value, locale: Locale, default_locale: Option<&str>) -> Self {
        let mut overrides: BTreeMap<EmailTemplateKind, TemplateOverride> = BTreeMap::new();

        // 1. Lowest priority: locale-independent realm `attributes`.
        if let Some(attrs) = doc.get("attributes").and_then(Value::as_object) {
            apply_map(&mut overrides, attrs);
        }

        // 2. `localizationTexts` layers in ascending precedence:
        //    "en" -> realm defaultLocale -> requested locale.
        if let Some(locales) = doc.get("localizationTexts").and_then(Value::as_object) {
            let mut candidates: Vec<String> = Vec::new();
            candidates.push("en".to_string());
            if let Some(def) = default_locale
                .or_else(|| doc.get("defaultLocale").and_then(Value::as_str))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                push_locale_variants(&mut candidates, def);
            }
            push_locale_variants(&mut candidates, locale.tag());

            for tag in candidates {
                if let Some(entries) = locales.get(&tag).and_then(Value::as_object) {
                    apply_map(&mut overrides, entries);
                }
            }
        }

        Self { overrides }
    }

    /// Look up overrides for `kind`.
    pub fn get(&self, kind: EmailTemplateKind) -> Option<&TemplateOverride> {
        self.overrides.get(&kind).filter(|ov| !ov.is_empty())
    }
}

fn push_locale_variants(out: &mut Vec<String>, tag: &str) {
    let underscore = tag.replace('-', "_");
    let hyphen = tag.replace('_', "-");
    for candidate in [underscore, hyphen, tag.to_string()] {
        if !candidate.is_empty() && !out.iter().any(|existing| existing == &candidate) {
            out.push(candidate);
        }
    }
}

fn apply_map(
    overrides: &mut BTreeMap<EmailTemplateKind, TemplateOverride>,
    entries: &Map<String, Value>,
) {
    for (key, value) in entries {
        let Some((kind, part)) = parse_key(key) else {
            continue;
        };
        let Some(text) = value.as_str().filter(|s| !s.trim().is_empty()) else {
            continue;
        };
        if validate_entry(key, text).is_err() {
            continue;
        }
        let slot = overrides.entry(kind).or_default();
        match part {
            EmailTemplatePart::Subject => slot.subject = Some(text.to_string()),
            EmailTemplatePart::Html => slot.html = Some(text.to_string()),
            EmailTemplatePart::Text => slot.text = Some(text.to_string()),
        }
    }
}

fn render_part(
    source: &str,
    context: &Value,
    auto_escape: AutoEscape,
    max_bytes: usize,
) -> Result<String, String> {
    template_language::check_inline(source)?;
    let mut env = template_language::environment(EMAIL_RENDER_FUEL);
    env.set_auto_escape_callback(move |_| auto_escape);
    env.set_recursion_limit(16);
    env.add_template("email", source)
        .map_err(|e| e.to_string())?;
    let template = env.get_template("email").map_err(|e| e.to_string())?;
    template_language::render(&template, context, max_bytes)
}

fn is_subject_forbidden_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{0085}' | '\u{2028}' | '\u{2029}')
}

fn sanitize_subject(raw: &str) -> String {
    raw.split(is_subject_forbidden_char)
        .flat_map(str::split_whitespace)
        .collect::<Vec<_>>()
        .join(" ")
}

fn wrap_html_if_fragment(rendered: &str, look: &Look, subject: &str) -> String {
    let trimmed = rendered.trim_start();
    let lower_prefix: String = trimmed
        .chars()
        .take(15)
        .flat_map(char::to_lowercase)
        .collect();
    if lower_prefix.starts_with("<!doctype") || lower_prefix.starts_with("<html") {
        return rendered.to_string();
    }
    format!(
        "<!doctype html><html lang=\"{}\"><head><meta charset=\"utf-8\"><title>{}</title></head>\
         <body style=\"margin:0;padding:24px;font-family:system-ui,'Segoe UI',Roboto,Arial,\
         sans-serif;font-size:16px;line-height:1.5\"><div style=\"max-width:560px;margin:0 auto\">\
         {rendered}</div></body></html>",
        html_escape(&look.language),
        html_escape(subject),
    )
}

/// Apply `override_tpl` to `fallback`, rendering each customized part through
/// the sandboxed template engine and falling back cleanly on error.
pub fn apply_override(
    override_tpl: Option<&TemplateOverride>,
    context: &Value,
    fallback: EmailMessage,
    look: &Look,
) -> EmailMessage {
    let Some(ov) = override_tpl else {
        return fallback;
    };
    let subject = match ov.subject.as_deref() {
        Some(src) => match render_part(src, context, AutoEscape::None, MAX_EMAIL_SUBJECT_BYTES * 2)
        {
            Ok(rendered) => {
                let clean = sanitize_subject(&rendered);
                if clean.is_empty() {
                    fallback.subject
                } else {
                    clean
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "custom email subject failed to render; using default");
                fallback.subject
            }
        },
        None => fallback.subject,
    };

    let text_body = match ov.text.as_deref() {
        Some(src) => match render_part(src, context, AutoEscape::None, MAX_RENDERED_EMAIL_BYTES) {
            Ok(rendered) if !rendered.trim().is_empty() => rendered,
            Ok(_) => fallback.text_body,
            Err(err) => {
                tracing::warn!(error = %err, "custom text email template failed to render; using default");
                fallback.text_body
            }
        },
        None => fallback.text_body,
    };

    let html_body = match ov.html.as_deref() {
        Some(src) => match render_part(src, context, AutoEscape::Html, MAX_RENDERED_EMAIL_BYTES) {
            Ok(rendered) if !rendered.trim().is_empty() => {
                match validate_email_html(&rendered, false) {
                    Ok(()) => Some(wrap_html_if_fragment(&rendered, look, &subject)),
                    Err(err) => {
                        tracing::warn!(
                            error = %err,
                            "rendered custom HTML email failed safety check; using default"
                        );
                        fallback.html_body
                    }
                }
            }
            Ok(_) => fallback.html_body,
            Err(err) => {
                tracing::warn!(error = %err, "custom HTML email template failed to render; using default");
                fallback.html_body
            }
        },
        None => fallback.html_body,
    };

    EmailMessage {
        to: fallback.to,
        subject,
        text_body,
        html_body,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hekatekey_identity::mailer::{compose, Part};
    use serde_json::json;

    #[test]
    fn validates_all_five_template_names_and_rejects_unknown_or_oversized() {
        for kind in EmailTemplateKind::ALL {
            for part in ["subject", "html", "text"] {
                let key = format!("emailTemplate.{}.{part}", kind.name());
                assert!(
                    validate_entry(&key, "Hello {{ organization }}").is_ok(),
                    "{key}"
                );
            }
        }
        assert!(validate_entry("emailTemplate.unknown.html", "<p>hi</p>").is_err());
        assert!(validate_entry("emailTemplate.executeActions.css", "body{}").is_err());
        assert!(validate_entry(
            "emailTemplate.email-verification.subject",
            &"x".repeat(MAX_EMAIL_SUBJECT_BYTES + 1)
        )
        .is_err());
        assert!(validate_entry(
            "emailTemplate.email-verification.subject",
            "Hello\r\nBcc: evil@example.test"
        )
        .is_err());
        assert!(validate_entry(
            "emailTemplate.email-verification.html",
            &"x".repeat(MAX_EMAIL_TEMPLATE_BYTES + 1)
        )
        .is_err());
        // Non-template localization keys pass through untouched.
        assert!(validate_entry("loginTitle", "Welcome").is_ok());
    }

    #[test]
    fn rejects_template_injection_and_dangerous_html() {
        for bad in [
            "{% autoescape false %}{{ organization }}{% endautoescape %}",
            "{{ organization | safe }}",
            "{% set x = 1 %}{{ x }}",
            "{% include 'other.html' %}",
        ] {
            assert!(
                validate_entry("emailTemplate.email-verification.html", bad).is_err(),
                "must reject template injection: {bad}"
            );
        }
        for bad_html in [
            "<script>alert(1)</script><p>{{ organization }}</p>",
            "<img src=\"https://ok.test/x.png\" onerror=\"alert(1)\">",
            "<a href=\"javascript:alert(1)\">click</a>",
            "<a href=\"data:text/html,<script>alert(1)</script>\">click</a>",
            "<iframe src=\"https://evil.test\"></iframe>",
            "<p style=\"background:url(https://evil.test/track)\">hi</p>",
            "<form action=\"https://evil.test\"><input name=\"x\"></form>",
        ] {
            assert!(
                validate_entry("emailTemplate.identity-provider-link.html", bad_html).is_err(),
                "must reject dangerous HTML: {bad_html}"
            );
        }
        // Safe HTML with template URLs and clean inline styles passes.
        assert!(validate_entry(
            "emailTemplate.identity-provider-link.html",
            "<p style=\"color:#111\">Link <strong>{{ providerName }}</strong>: <a href=\"{{ link }}\">Confirm</a></p>"
        )
        .is_ok());
    }

    #[test]
    fn autoescapes_html_variables_and_sanitizes_subject_headers() {
        let doc = json!({
            "localizationTexts": {
                "en": {
                    "emailTemplate.identity-provider-link.subject": "Link {{ providerName }} on {{ organization }}",
                    "emailTemplate.identity-provider-link.html": "<p>Link <strong>{{ providerName }}</strong> for {{ organization }}: <a href=\"{{ link }}\">Confirm</a></p>",
                    "emailTemplate.identity-provider-link.text": "Link {{ providerName }} for {{ organization }}: {{ link }}"
                }
            }
        });
        let templates = RealmEmailTemplates::from_realm_document(&doc, Locale::En, None);
        let fallback = compose(
            "ada@acme.test",
            &Look::default(),
            "Default subject",
            &[Part::Text("Default body".into())],
        );
        let xss = "<script>alert('xss')</script>\" onclick=\"evil()";
        let context = json!({
            "organization": format!("Acme\r\nBcc: evil@test {xss}"),
            "providerName": xss,
            "link": "https://id.acme.test/login/broker-verify-link?token=abc&x=1",
            "minutes": 15,
        });
        let rendered = apply_override(
            templates.get(EmailTemplateKind::IdentityProviderLink),
            &context,
            fallback,
            &Look::default(),
        );
        assert!(!rendered.subject.contains(['\r', '\n']));
        assert!(rendered
            .text_body
            .contains("https://id.acme.test/login/broker-verify-link?token=abc&x=1"));
        let html = rendered.html_body.expect("html body");
        assert!(!html.contains("<script>"), "raw script tag leaked: {html}");
        assert!(
            !html.contains("\" onclick=\""),
            "attribute breakout leaked: {html}"
        );
        assert!(
            html.contains("&lt;script&gt;alert(&#x27;xss&#x27;)&lt;&#x2f;script&gt;"),
            "expected HTML-escaped payload: {html}"
        );
        assert!(
            html.contains("token=abc&amp;x=1")
                && (html.contains("href=\"https://id.acme.test/login/broker-verify-link?token=abc&amp;x=1\"")
                    || html.contains("href=\"https:&#x2f;&#x2f;id.acme.test&#x2f;login&#x2f;broker-verify-link?token=abc&amp;x=1\"")),
            "expected escaped link href: {html}"
        );
    }

    #[test]
    fn locale_precedence_falls_back_from_locale_to_default_to_en_to_attributes() {
        let doc = json!({
            "defaultLocale": "pt-BR",
            "attributes": {
                "emailTemplate.email-verification-with-code.subject": "Attr subject",
                "emailTemplate.email-verification-with-code.text": "Attr code {{ code }}"
            },
            "localizationTexts": {
                "en": {
                    "emailTemplate.email-verification-with-code.subject": "EN subject"
                },
                "pt-BR": {
                    "emailTemplate.email-verification-with-code.subject": "PT subject"
                },
                "es": {
                    "emailTemplate.email-verification-with-code.subject": "ES subject"
                }
            }
        });
        let es = RealmEmailTemplates::from_realm_document(&doc, Locale::Es, Some("pt-BR"));
        let ov_es = es
            .get(EmailTemplateKind::EmailVerificationWithCode)
            .unwrap();
        assert_eq!(ov_es.subject.as_deref(), Some("ES subject"));
        assert_eq!(ov_es.text.as_deref(), Some("Attr code {{ code }}"));

        let fr = RealmEmailTemplates::from_realm_document(&doc, Locale::Fr, Some("pt-BR"));
        let ov_fr = fr
            .get(EmailTemplateKind::EmailVerificationWithCode)
            .unwrap();
        assert_eq!(ov_fr.subject.as_deref(), Some("PT subject"));
    }

    #[test]
    fn sanitize_subject_strips_crlf_and_unicode_line_breaks() {
        assert_eq!(
            sanitize_subject("Hello\r\nBcc: attacker@evil.test\nSubject: Spoofed\u{2028}Line"),
            "Hello Bcc: attacker@evil.test Subject: Spoofed Line"
        );
        assert!(validate_entry(
            "emailTemplate.executeActions.subject",
            "Reset\r\nBcc: evil@test"
        )
        .is_err());
        assert!(validate_entry(
            "emailTemplate.executeActions.subject",
            "Reset\u{2028}Bcc: evil@test"
        )
        .is_err());
    }
}
