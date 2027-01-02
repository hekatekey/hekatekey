//! Runtime templates for the hosted pages.
//!
//! The pages are rendered by `minijinja` (a sandboxed Jinja: no file
//! system, no network, no code execution beyond the part of the template
//! language in [`template_language`]), from templates resolved in
//! three layers: an organization's overrides, then the global overrides,
//! then the built-in templates shipped in the binary. Any page — and the
//! `base.html` layout they all extend — can be overridden per scope without
//! recompiling; see `docs/ui-customization.md` for the context each page
//! receives.
//!
//! **The contract.** The OpenID conformance suite and the browser tests
//! drive the pages by the selectors in `docs/ui-contract.md`, and the pages'
//! security depends on a few invariants (a CSRF token in every form, no
//! script, no third-party resources). An override is accepted only after
//! [`validate_override`] rendered every page it affects with fixture data
//! and checked the output against [`contract`]: the required elements are
//! there, every form posts back here with the CSRF token and interaction id,
//! and nothing loads from elsewhere or runs script. A template that breaks
//! the contract is refused with the list of what is wrong.
//!
//! What a template produces depends on the values it is given, so
//! [`serve`] checks a page an override has a part in again, against the
//! values it was rendered with, each time it is shown.
//!
//! The `form_post` response page is deliberately not overridable: it is the
//! one page that carries a script (auto-submit) and posts to a client.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};

use minijinja::{AutoEscape, Environment};
use scraper::{Html, Selector};
use serde_json::{json, Value};

use super::css::is_local_paint;
use super::template_language;

/// Template instructions a page render may spend; generous for any sane
/// page, fatal for nested loops that multiply.
const RENDER_FUEL: u64 = 50_000;

/// Largest page a template may produce.
const MAX_PAGE_BYTES: usize = 512 * 1024;

/// Largest template source accepted.
pub const MAX_TEMPLATE_BYTES: usize = 64 * 1024;

/// The built-in templates.
pub const BUILT_IN: &[(&str, &str)] = &[
    ("base.html", include_str!("../../templates/base.html")),
    (
        "base_builtin.html",
        include_str!("../../templates/base.html"),
    ),
    ("login.html", include_str!("../../templates/login.html")),
    (
        "login_otp.html",
        include_str!("../../templates/login_otp.html"),
    ),
    (
        "login_x509_info.html",
        include_str!("../../templates/login_x509_info.html"),
    ),
    (
        "register.html",
        include_str!("../../templates/register.html"),
    ),
    ("mfa.html", include_str!("../../templates/mfa.html")),
    (
        "organization.html",
        include_str!("../../templates/organization.html"),
    ),
    ("consent.html", include_str!("../../templates/consent.html")),
    ("error.html", include_str!("../../templates/error.html")),
    ("device.html", include_str!("../../templates/device.html")),
    ("approve.html", include_str!("../../templates/approve.html")),
    ("result.html", include_str!("../../templates/result.html")),
    (
        "required_action.html",
        include_str!("../../templates/required_action.html"),
    ),
    (
        "reset_password.html",
        include_str!("../../templates/reset_password.html"),
    ),
    (
        "update_email.html",
        include_str!("../../templates/update_email.html"),
    ),
    (
        "broker_review.html",
        include_str!("../../templates/broker_review.html"),
    ),
    (
        "broker_confirm_link.html",
        include_str!("../../templates/broker_confirm_link.html"),
    ),
    (
        "broker_verify_link.html",
        include_str!("../../templates/broker_verify_link.html"),
    ),
    ("account.html", include_str!("../../templates/account.html")),
    (
        "account_login.html",
        include_str!("../../templates/account_login.html"),
    ),
    (
        "form_post.html",
        include_str!("../../templates/form_post.html"),
    ),
    ("logout.html", include_str!("../../templates/logout.html")),
    (
        "logged_out.html",
        include_str!("../../templates/logged_out.html"),
    ),
    (
        "frontchannel_logout.html",
        include_str!("../../templates/frontchannel_logout.html"),
    ),
];

/// A hosted page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Page {
    Login,
    OtpLogin,
    LoginX509Info,
    Register,
    Mfa,
    Organization,
    Consent,
    Error,
    /// The `response_mode=form_post` auto-submitting page.
    FormPost,
    /// RFC 8628 verification: enter the code a device shows.
    Device,
    /// CIBA: approve or decline a backchannel request.
    Approve,
    /// The outcome of a device or backchannel decision.
    Result,
    /// The end-session endpoint's confirmation (RP-Initiated Logout).
    Logout,
    /// Signed out (or, after "stay signed in", still signed in).
    LoggedOut,
    /// Signed out, with one iframe per RP's front-channel logout URI and
    /// a script that continues to the RP once they loaded. Not
    /// overridable: it is the one page that frames other origins.
    FrontchannelLogout,
    /// A Keycloak application-initiated action (`kc_action`).
    RequiredAction,
    /// Asking for a password reset link, or choosing a password from one.
    Reset,
    /// Confirming a new account email without changing it on the link's GET.
    UpdateEmail,
    /// First broker login: review and complete user profile before provisioning.
    BrokerReview,
    /// First broker login: confirm linking to an existing local account.
    BrokerConfirmLink,
    /// First broker login: confirm account link from signed email action token.
    BrokerVerifyLink,
    /// Hosted Keycloak-compatible Account Console.
    Account,
    /// Direct sign-in form for the hosted Account Console.
    AccountLogin,
}

impl Page {
    /// Pages a scope may override (plus `base.html`, the layout).
    pub const OVERRIDABLE: [Page; 10] = [
        Page::Login,
        Page::Mfa,
        Page::Organization,
        Page::Consent,
        Page::Error,
        Page::Logout,
        Page::LoggedOut,
        Page::Device,
        Page::Approve,
        Page::Result,
    ];

    pub fn template(self) -> &'static str {
        match self {
            Page::Login => "login.html",
            Page::OtpLogin => "login_otp.html",
            Page::LoginX509Info => "login_x509_info.html",
            Page::Register => "register.html",
            Page::Mfa => "mfa.html",
            Page::Organization => "organization.html",
            Page::Consent => "consent.html",
            Page::Error => "error.html",
            Page::FormPost => "form_post.html",
            Page::Device => "device.html",
            Page::Approve => "approve.html",
            Page::Result => "result.html",
            Page::Logout => "logout.html",
            Page::LoggedOut => "logged_out.html",
            Page::FrontchannelLogout => "frontchannel_logout.html",
            Page::RequiredAction => "required_action.html",
            Page::Reset => "reset_password.html",
            Page::UpdateEmail => "update_email.html",
            Page::BrokerReview => "broker_review.html",
            Page::BrokerConfirmLink => "broker_confirm_link.html",
            Page::BrokerVerifyLink => "broker_verify_link.html",
            Page::Account => "account.html",
            Page::AccountLogin => "account_login.html",
        }
    }

    /// The `page` value in the template context.
    pub fn name(self) -> &'static str {
        match self {
            Page::Login => "login",
            Page::OtpLogin => "otp_login",
            Page::LoginX509Info => "login_x509_info",
            Page::Register => "register",
            Page::Mfa => "mfa",
            Page::Organization => "organization",
            Page::Consent => "consent",
            Page::Error => "error",
            Page::FormPost => "form_post",
            Page::Device => "device",
            Page::Approve => "approve",
            Page::Result => "result",
            Page::Logout => "logout",
            Page::LoggedOut => "logged_out",
            Page::FrontchannelLogout => "frontchannel_logout",
            Page::RequiredAction => "required_action",
            Page::Reset => "reset_password",
            Page::UpdateEmail => "update_email",
            Page::BrokerReview => "broker_review",
            Page::BrokerConfirmLink => "broker_confirm_link",
            Page::BrokerVerifyLink => "broker_verify_link",
            Page::Account => "account",
            Page::AccountLogin => "account_login",
        }
    }
}

/// The template names an override may replace.
pub fn overridable_template(name: &str) -> bool {
    name == "base.html" || Page::OVERRIDABLE.iter().any(|page| page.template() == name)
}

/// One layer of overrides: template name → source.
pub type Overrides = Vec<(String, String)>;

/// The compiled templates of a scope, and which of them are overrides.
pub struct PageTemplates {
    env: Environment<'static>,
    overridden: HashSet<String>,
}

impl PageTemplates {
    /// Whether an override has a part in `page`: its own template, or the
    /// layout every page that can be customized extends.
    fn customizes(&self, page: Page) -> bool {
        let extends_layout = !matches!(
            page,
            Page::FormPost
                | Page::FrontchannelLogout
                | Page::RequiredAction
                | Page::Reset
                | Page::UpdateEmail
                | Page::BrokerReview
                | Page::BrokerConfirmLink
                | Page::BrokerVerifyLink
                | Page::Account
                | Page::AccountLogin
                | Page::OtpLogin
                | Page::LoginX509Info
        );
        self.overridden.contains(page.template())
            || (extends_layout && self.overridden.contains("base.html"))
    }
}

/// Compile the templates: built-ins, then each layer in order.
pub fn environment(layers: &[&Overrides]) -> Result<PageTemplates, String> {
    let mut env = template_language::environment(RENDER_FUEL);
    env.set_auto_escape_callback(|_| AutoEscape::Html);
    env.set_recursion_limit(64);
    for (name, source) in BUILT_IN {
        env.add_template(name, source)
            .map_err(|e| format!("built-in {name}: {e}"))?;
    }
    let mut overridden = HashSet::new();
    for layer in layers {
        for (name, source) in layer.iter() {
            if !overridable_template(name) {
                return Err(format!("{name} cannot be overridden"));
            }
            template_language::check(source).map_err(|e| format!("{name}: {e}"))?;
            env.add_template_owned(name.clone(), source.clone())
                .map_err(|e| format!("{name}: {e}"))?;
            overridden.insert(name.clone());
        }
    }
    Ok(PageTemplates { env, overridden })
}

/// Render `page` with `context`, unchecked.
pub fn render(templates: &PageTemplates, page: Page, context: &Value) -> Result<String, String> {
    templates
        .env
        .get_template(page.template())
        .map_err(|e| e.to_string())
        .and_then(|template| template_language::render(&template, context, MAX_PAGE_BYTES))
        .map_err(|e| format!("{}: {e}", page.template()))
}

/// Render `page` with `context` to be shown: a page an override has a part
/// in must keep the contract with these values too. `Err` lists what is
/// wrong with it.
pub fn serve(
    templates: &PageTemplates,
    page: Page,
    context: &Value,
) -> Result<String, Vec<String>> {
    let html = render(templates, page, context).map_err(|e| vec![e])?;
    if templates.customizes(page) {
        let problems = check_output(page, &html, context);
        if !problems.is_empty() {
            return Err(problems);
        }
    }
    Ok(html)
}

/// The built-in templates alone.
pub static BUILT_IN_PAGES: LazyLock<PageTemplates> =
    LazyLock::new(|| environment(&[]).expect("built-in templates compile"));

/// Compiled environments per scope chain, keyed by a fingerprint of the
/// customizations they were built from.
#[derive(Default)]
pub struct TemplateCache {
    entries: Mutex<HashMap<String, (String, Arc<PageTemplates>)>>,
}

impl TemplateCache {
    /// The cached environment for `key`, if built from `fingerprint`.
    pub fn get(&self, key: &str, fingerprint: &str) -> Option<Arc<PageTemplates>> {
        self.entries
            .lock()
            .expect("template cache")
            .get(key)
            .filter(|(cached, _)| cached == fingerprint)
            .map(|(_, env)| env.clone())
    }

    /// Cache `env` for `key` as built from `fingerprint`.
    pub fn insert(&self, key: &str, fingerprint: &str, env: Arc<PageTemplates>) {
        self.entries
            .lock()
            .expect("template cache")
            .insert(key.to_string(), (fingerprint.to_string(), env));
    }

    /// The environment for `key` if its fingerprint is still `fingerprint`,
    /// else one built by `build` (and cached).
    pub fn get_or_build(
        &self,
        key: &str,
        fingerprint: &str,
        build: impl FnOnce() -> Result<PageTemplates, String>,
    ) -> Result<Arc<PageTemplates>, String> {
        if let Some((cached, env)) = self.entries.lock().expect("template cache").get(key) {
            if cached == fingerprint {
                return Ok(env.clone());
            }
        }
        let env = Arc::new(build()?);
        self.entries
            .lock()
            .expect("template cache")
            .insert(key.to_string(), (fingerprint.to_string(), env.clone()));
        Ok(env)
    }
}

// ── the contract ─────────────────────────────────────────────────────────

/// The CSRF token and interaction id the fixture renders with.
pub const FIXTURE_CSRF: &str = "fixture-csrf-7bN2kQ";
pub const FIXTURE_INTERACTION: &str = "0190f1e2-0000-7000-8000-00000000f1c7";

/// The device code, binding message and authorization details the fixture
/// renders with: a consent or approval page must show all of them.
pub const FIXTURE_USER_CODE: &str = "BCDF-GHJK";
pub const FIXTURE_BINDING_MESSAGE: &str = "W4SC";
pub const FIXTURE_DETAIL_TITLE: &str = "Pay BRL 500.00 to Supplier Y";

fn fixture_details() -> Value {
    json!([{
        "type": "https://hekatekey.dev/rar/payment-initiation",
        "name": "Payment",
        "title": FIXTURE_DETAIL_TITLE,
        "fields": [{"label": "Account", "value": "BR15 0000 0000"}],
    }])
}

/// A realistic context for `page`, the shape the real pages get.
pub fn fixture_context(page: Page) -> Value {
    let mut context = json!({
        "page": page.name(),
        "locale": "en",
        "locale_dir": "ltr",
        "t": super::i18n::strings(super::i18n::Locale::En, &[]),
        "theme": {
            "name": "Fixture Co",
            "layout": "centered",
            "logo_url": "/ui/assets/0190f1e2-7a2b-7c3d-8e4f-5a6b7c8d9e0f",
            "logo_dark_url": null,
            "favicon_url": null,
            "footer_links": [{"label": "Terms", "url": "https://fixture.example/terms"}],
            "social_proof": "Trusted by fixtures everywhere.",
        },
        "urls": {
            "stylesheets": ["/ui/hekatekey.css", "/ui/theme.css?scope=global&v=fixture"],
            "action": format!("/{}", page.name()),
            "restart": "/login?interaction=fixture",
        },
        "interaction": FIXTURE_INTERACTION,
        "csrf": FIXTURE_CSRF,
        "client": {
            "name": "Fixture App",
            "domain": "app.fixture.example",
            "logo_url": null,
            "uri": "https://app.fixture.example",
            "policy_uri": "https://app.fixture.example/privacy",
            "tos_uri": null,
        },
    });
    let extra = match page {
        Page::Login => {
            json!({
                "form": {"email": "ada@fixture.example", "error": "Wrong username or password."},
                "sign_in_with": "username_or_email",
                "password_enabled": true,
                "login_step": "combined",
                "change_user_url": "/login?interaction=0190f1e2-0000-7000-8000-000000000000&restart_user=1",
                "identity_providers": [
                    {
                        "alias": "google",
                        "display_name": "Google",
                        "preset": "google",
                        "icon": super::provider_icons::icon_json("google", "google"),
                        "href": "/oauth/broker/0190f1e2-0000-7000-8000-000000000001/google?interaction=0190f1e2-0000-7000-8000-000000000000",
                    }
                ],
            })
        }
        Page::OtpLogin => json!({
            "form": {"identifier": "ada@fixture.example", "error": null},
            "otp_channels": [
                {"channel": "email", "label": "Email"},
                {"channel": "sms", "label": "SMS"},
                {"channel": "whatsapp", "label": "WhatsApp"},
                {"channel": "telegram", "label": "Telegram"},
            ],
            "selected_channel": "email",
            "otp_pending": null,
            "urls": {
                "action": "/login/otp",
                "verify_action": "/login/otp/verify",
                "restart": "/login?interaction=fixture",
            },
        }),
        Page::LoginX509Info => json!({
            "form": {"error": null},
            "x509": {
                "title": "X.509 Certificate Sign-In",
                "heading": "Confirm certificate sign-in",
                "subtitle": "Review your client certificate details before continuing.",
                "user_label": "Account",
                "user_identity": "ada@fixture.example",
                "subject_label": "Subject",
                "subject_dn": "CN=ada@fixture.example,O=Fixture",
                "issuer_label": "Issuer",
                "issuer_dn": "CN=Fixture CA,O=Fixture",
                "thumbprint_label": "SHA-256 Thumbprint",
                "thumbprint": "fixture-thumbprint",
                "continue_label": "Continue",
                "cancel_label": "Try another way",
                "allow_cancel": true,
            },
            "urls": {
                "action": "/login/x509",
                "restart": "/login?interaction=fixture",
            },
        }),
        Page::Register => json!({
            "form": {"username": "ada", "error": null},
            "email_as_username": false,
            "password_required": true,
        }),
        Page::Mfa => json!({"form": {"error": null}, "totp": true}),
        Page::Organization => json!({
            "form": {"error": null},
            "organizations": [
                {"id": "0190f1e2-0000-7000-8000-000000000001", "name": "Fixture One", "role": "owner"},
                {"id": "0190f1e2-0000-7000-8000-000000000002", "name": "Fixture Two", "role": "member"},
            ],
        }),
        Page::Consent => json!({
            "user": {"email": "ada@fixture.example", "account": "ada@fixture.example", "name": "Ada"},
            "organization": {"name": "Fixture One"},
            "scopes": [
                {"name": "openid", "description": "Confirm your identity"},
                {"name": "email", "description": "See your email address"},
            ],
            "device": {"user_code": FIXTURE_USER_CODE},
            "authorization_details": fixture_details(),
        }),
        Page::Device => json!({
            "form": {"error": null},
            "user_code": FIXTURE_USER_CODE,
            "confirm": true,
        }),
        Page::Approve => json!({
            "user": {"email": "ada@fixture.example", "account": "ada@fixture.example"},
            "organization": {"name": "Fixture One"},
            "agent": {"name": "Fixture Agent", "description": "pays suppliers"},
            "binding_message": FIXTURE_BINDING_MESSAGE,
            "scopes": [{"name": "openid", "description": "Confirm your identity"}],
            "authorization_details": fixture_details(),
            "expires_at": "2026-01-01 12:00 UTC",
            "form": {"error": null},
        }),
        Page::Result => json!({
            "result": {"kind": "device", "outcome": "approved"},
        }),
        Page::Error => json!({
            "error": {"code": "invalid_request", "description": "The application sent an invalid request."},
        }),
        Page::FormPost => {
            json!({"form_post": {"action": "https://app.fixture.example/cb", "fields": [], "nonce": "n"}})
        }
        Page::Logout => json!({
            "user": {"email": "ada@fixture.example", "account": "ada@fixture.example"},
            "problem": "The application's sign-out request could not be verified.",
        }),
        Page::LoggedOut => json!({"cancelled": false, "problem": null}),
        Page::FrontchannelLogout => json!({
            "cancelled": false,
            "problem": null,
            "frontchannel": {
                "frames": ["https://app.fixture.example/fc?iss=x&sid=y"],
                "continue": "https://app.fixture.example/bye?state=s",
                "nonce": "n",
            },
        }),
        Page::RequiredAction => json!({
            "form": {"error": null},
            "action": {"alias": "UPDATE_PASSWORD"},
        }),
        Page::Reset => json!({
            "form": {"error": null, "name": null},
            "reset": {"mode": "choose", "allowed": true, "email": "ada@fixture.example", "token": "t"},
        }),
        Page::UpdateEmail => json!({
            "update_email": {"token": "t"},
        }),
        Page::BrokerReview => json!({
            "form": {"error": null},
            "broker": {
                "provider_name": "Corp IdP",
                "email_as_username": false,
                "username": "ada",
                "email": "ada@fixture.example",
                "first_name": "Ada",
                "last_name": "Lovelace",
            },
        }),
        Page::BrokerConfirmLink => json!({
            "form": {"error": null},
            "broker": {
                "provider_name": "Corp IdP",
                "email": "ada@fixture.example",
                "has_password": true,
                "override_link": false,
                "email_verification_available": true,
                "requires_totp": false,
                "accepts_code": false,
                "webauthn": null,
            },
        }),
        Page::BrokerVerifyLink => json!({
            "broker_verify": {
                "token": "t",
                "provider_name": "Corp IdP",
                "email": "ada@fixture.example",
                "override_link": false,
                "completed": false,
            },
        }),
        Page::Account => json!({
            "account": {
                "tab": "personal-info",
                "user_label": "ada@fixture.example",
                "referrer": null,
                "error": null,
                "notice": null,
                "urls": {
                    "personal_info": "/realms/acme/account/personal-info",
                    "signing_in": "/realms/acme/account/signing-in",
                    "device_activity": "/realms/acme/account/device-activity",
                    "linked_accounts": "/realms/acme/account/linked-accounts",
                    "change_password": "/realms/acme/account/signing-in/password",
                    "setup_totp": "/realms/acme/account/signing-in/totp/setup",
                    "confirm_totp": "/realms/acme/account/signing-in/totp/confirm",
                    "disable_totp": "/realms/acme/account/signing-in/totp/disable",
                    "rename_totp": "/realms/acme/account/signing-in/totp/rename",
                    "delete_passkey": "/realms/acme/account/signing-in/passkeys/delete",
                    "sign_out_one": "/realms/acme/account/device-activity/sign-out",
                    "sign_out_all": "/realms/acme/account/device-activity/sign-out-all",
                    "unlink": "/realms/acme/account/linked-accounts/unlink",
                    "logout": "/realms/acme/account/logout",
                },
                "profile": {
                    "username": "ada",
                    "username_editable": false,
                    "email": "ada@fixture.example",
                    "first_name": "Ada",
                    "last_name": "Lovelace",
                },
                "credentials": {
                    "has_password": true,
                    "totp_enabled": false,
                    "otp_devices": [],
                    "passkeys": [],
                },
                "sessions": [],
                "linked_accounts": [],
            },
        }),
        Page::AccountLogin => json!({
            "form": {"error": null, "email": "ada@fixture.example"},
            "account_login": {
                "return_to": "/realms/acme/account",
                "sign_in_with": "username_or_email",
                "mfa_challenge_id": null,
            },
        }),
    };
    if let (Some(base), Some(extra)) = (context.as_object_mut(), extra.as_object()) {
        for (key, value) in extra {
            base.insert(key.clone(), value.clone());
        }
    }
    context
}

/// The elements a page must contain (CSS selectors), from
/// `docs/ui-contract.md`.
pub fn contract(page: Page) -> &'static [&'static str] {
    match page {
        Page::Login => &[
            "input[name=email]",
            "input[name=password]",
            "button#login-submit",
        ],
        Page::OtpLogin => &["form#otp-send-form", "button#otp-send-submit"],
        Page::LoginX509Info => &["form#x509-confirm-form", "button#x509-confirm-submit"],
        Page::Register => &[
            "input[name=email]",
            "input[name=password]",
            "button#register-submit",
        ],
        Page::Mfa => &["input[name=code]", "button#mfa-submit"],
        Page::Organization => &["button[name=organization_id]", "#organization-first"],
        Page::Consent => &["button#consent-approve", "button#consent-deny"],
        Page::Error => &["#error"],
        Page::FormPost => &["form[method=post]"],
        Page::Device => &["input[name=user_code]", "button#device-submit"],
        Page::Approve => &["button#approve", "button#deny"],
        Page::Result => &["#result"],
        Page::Logout => &["button#logout-confirm", "button#logout-cancel"],
        Page::LoggedOut => &["#logged-out"],
        Page::FrontchannelLogout => &["#logged-out", "iframe"],
        Page::RequiredAction => &[".ws-title"],
        Page::Reset => &[".ws-title"],
        Page::UpdateEmail => &["#update-email-confirmation", "button#update-email-submit"],
        Page::BrokerReview => &[
            "input[name=email]",
            "input[name=firstName]",
            "input[name=lastName]",
            "button#broker-review-submit",
        ],
        Page::BrokerConfirmLink => &["input[name=password]", "button#broker-confirm-link-submit"],
        Page::BrokerVerifyLink => &[
            "#broker-verify-link-heading",
            "button#broker-verify-link-submit",
        ],
        Page::Account => &["#nav-personal-info", "#personal-info-submit"],
        Page::AccountLogin => &["#account-login-form", "button#account-login-submit"],
    }
}

fn selector(raw: &str) -> Selector {
    Selector::parse(raw).expect("contract selectors parse")
}

/// `value` as a browser reads a URL: without the control characters and spaces
/// around it, nor the tabs and line breaks anywhere in it.
fn normalize_url(value: &str) -> String {
    value
        .trim_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect()
}

/// Whether a browser on one of these pages resolves `value` to this origin
/// (an absolute path) or to the page itself (nothing). It reads `\\` as `/`.
fn same_origin(value: &str) -> bool {
    let value = normalize_url(value);
    value.is_empty()
        || (value.starts_with('/') && !value.starts_with("//") && !value.contains('\\'))
}

/// The first word of `value` as HTML separates words: by the white space of
/// ASCII, which has no vertical tab.
fn first_word(value: &str) -> Option<&str> {
    value
        .split(|c: char| c.is_ascii_whitespace())
        .find(|word| !word.is_empty())
}

/// Whether `value` may be the target of a link: a relative URL, or one of a
/// scheme that opens a page, a message, a call or an authenticator.
fn linkable(value: &str) -> bool {
    let value = normalize_url(value);
    let end = value.find([':', '/', '?', '#']).unwrap_or(value.len());
    let scheme = &value[..end];
    !value[end..].starts_with(':')
        || ["https", "http", "mailto", "tel", "otpauth"]
            .iter()
            .any(|allowed| scheme.eq_ignore_ascii_case(allowed))
}

/// The elements a page may have: text, forms, images and still drawings.
const ELEMENTS: &[&str] = &[
    // The document.
    "html",
    "head",
    "meta",
    "title",
    "link",
    "body",
    // Sections and text.
    "header",
    "footer",
    "main",
    "nav",
    "aside",
    "section",
    "article",
    "div",
    "p",
    "span",
    "h1",
    "h2",
    "h3",
    "h4",
    "h5",
    "h6",
    "hgroup",
    "a",
    "br",
    "hr",
    "wbr",
    "strong",
    "em",
    "b",
    "i",
    "u",
    "s",
    "small",
    "sub",
    "sup",
    "mark",
    "abbr",
    "cite",
    "q",
    "blockquote",
    "code",
    "pre",
    "kbd",
    "samp",
    "var",
    "time",
    "del",
    "ins",
    "bdi",
    "bdo",
    "address",
    "details",
    "summary",
    // Lists and tables.
    "ul",
    "ol",
    "li",
    "dl",
    "dt",
    "dd",
    "table",
    "caption",
    "colgroup",
    "col",
    "thead",
    "tbody",
    "tfoot",
    "tr",
    "th",
    "td",
    // Forms.
    "form",
    "fieldset",
    "legend",
    "label",
    "input",
    "button",
    "select",
    "optgroup",
    "option",
    "datalist",
    "textarea",
    "output",
    "progress",
    "meter",
    // Images.
    "figure",
    "figcaption",
    "picture",
    "source",
    "img",
    // SVG.
    "svg",
    "g",
    "defs",
    "symbol",
    "use",
    "desc",
    "path",
    "circle",
    "ellipse",
    "rect",
    "line",
    "polyline",
    "polygon",
    "text",
    "tspan",
    "lineargradient",
    "radialgradient",
    "stop",
    "clippath",
    "mask",
    "pattern",
];

/// The attributes an element may have, besides `aria-*` and `data-*`. Those
/// that hold a URL are checked further.
const ATTRIBUTES: &[&str] = &[
    "id",
    "class",
    "lang",
    "dir",
    "title",
    "role",
    "hidden",
    "tabindex",
    "translate",
    // The head.
    "charset",
    "name",
    "content",
    "rel",
    "type",
    "media",
    // Links and images.
    "href",
    "hreflang",
    "target",
    "src",
    "srcset",
    "sizes",
    "alt",
    "width",
    "height",
    "loading",
    "decoding",
    // Forms.
    "action",
    "method",
    "novalidate",
    "autocomplete",
    "autocapitalize",
    "autocorrect",
    "spellcheck",
    "inputmode",
    "enterkeyhint",
    "autofocus",
    "required",
    "readonly",
    "disabled",
    "checked",
    "selected",
    "multiple",
    "placeholder",
    "pattern",
    "min",
    "max",
    "step",
    "low",
    "high",
    "optimum",
    "minlength",
    "maxlength",
    "size",
    "rows",
    "cols",
    "wrap",
    "list",
    "label",
    "value",
    "for",
    "form",
    "formaction",
    "formmethod",
    "formnovalidate",
    // Text and tables.
    "open",
    "datetime",
    "start",
    "reversed",
    "colspan",
    "rowspan",
    "headers",
    "scope",
    "span",
    // SVG.
    "xmlns",
    "xlink",
    "version",
    "viewbox",
    "preserveaspectratio",
    "focusable",
    "d",
    "cx",
    "cy",
    "r",
    "rx",
    "ry",
    "x",
    "y",
    "x1",
    "y1",
    "x2",
    "y2",
    "dx",
    "dy",
    "fx",
    "fy",
    "points",
    "pathlength",
    "transform",
    "fill",
    "fill-opacity",
    "fill-rule",
    "stroke",
    "stroke-width",
    "stroke-linecap",
    "stroke-linejoin",
    "stroke-miterlimit",
    "stroke-dasharray",
    "stroke-dashoffset",
    "stroke-opacity",
    "opacity",
    "color",
    "stop-color",
    "stop-opacity",
    "offset",
    "gradientunits",
    "gradienttransform",
    "spreadmethod",
    "clip-path",
    "clip-rule",
    "clippathunits",
    "mask",
    "maskunits",
    "maskcontentunits",
    "patternunits",
    "patterncontentunits",
    "patterntransform",
    "text-anchor",
    "dominant-baseline",
    "font-family",
    "font-size",
    "font-weight",
    "vector-effect",
];

/// The entry of `list` that `name` is.
fn listed(list: &[&'static str], name: &str) -> Option<&'static str> {
    list.iter()
        .find(|entry| entry.eq_ignore_ascii_case(name))
        .copied()
}

/// `text` with every run of white space as one space.
fn collapsed(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What `body` must show of the `authorization_details` of `context`: of
/// each entry its title (the type's name without one) and its fields.
fn shows_details(body: &str, context: &Value) -> bool {
    let shown = |value: &Value| body.contains(&collapsed(value.as_str().unwrap_or_default()));
    let entries = context["authorization_details"].as_array();
    entries.into_iter().flatten().all(|entry| {
        let title = match &entry["title"] {
            Value::Null => &entry["name"],
            title => title,
        };
        let fields = entry["fields"].as_array();
        shown(title) && fields.into_iter().flatten().all(|f| shown(&f["value"]))
    })
}

/// Every contract and safety problem in `html`, rendered for `page` from
/// `context`. A problem says what is wrong, never a value of the context.
pub fn check_output(page: Page, html: &str, context: &Value) -> Vec<String> {
    let document = Html::parse_document(html);
    let mut problems = Vec::new();
    for required in contract(page) {
        if page == Page::Login {
            let password_enabled = context["password_enabled"].as_bool().unwrap_or(true);
            let login_step = context["login_step"].as_str().unwrap_or("combined");
            if !password_enabled
                && matches!(
                    *required,
                    "input[name=email]" | "input[name=password]" | "button#login-submit"
                )
            {
                continue;
            }
            if login_step == "username"
                && matches!(*required, "input[name=password]" | "button#login-submit")
            {
                continue;
            }
        }
        if document.select(&selector(required)).next().is_none() {
            problems.push(format!("missing required element `{required}`"));
        }
    }
    let given = |pointer: &str| context.pointer(pointer).and_then(Value::as_str);
    match page {
        Page::Error => {
            let text: String = document
                .select(&selector("#error"))
                .next()
                .map(|element| element.text().collect::<String>())
                .unwrap_or_default();
            if text.trim() != given("/error/code").unwrap_or_default() {
                problems.push("`#error` must contain exactly the error code".to_string());
            }
        }
        Page::Organization => {
            let organizations: Vec<_> = context["organizations"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|organization| organization["id"].as_str())
                .collect();
            let buttons: Vec<_> = document
                .select(&selector("button[name=organization_id]"))
                .filter_map(|button| button.value().attr("value"))
                .collect();
            if buttons != organizations {
                problems.push(
                    "one `button[name=organization_id]` per organization, in order, with the id as value"
                        .to_string(),
                );
            }
            let first = document
                .select(&selector("#organization-first"))
                .next()
                .and_then(|element| element.value().attr("value"));
            if first != organizations.first().copied() {
                problems.push(
                    "`#organization-first` must be the first organization's button".to_string(),
                );
            }
        }
        Page::Consent | Page::Approve => {
            let body = collapsed(&document.root_element().text().collect::<String>());
            let shows =
                |pointer: &str| given(pointer).is_none_or(|value| body.contains(&collapsed(value)));
            let what = if page == Page::Consent {
                "the consent page"
            } else {
                "the approval page"
            };
            if !shows("/client/name") {
                problems.push(format!("{what} must show the client's name"));
            }
            if !shows("/client/domain") {
                problems.push(format!("{what} must show the client's domain"));
            }
            // RFC 9396 §3.1: the details are part of the question.
            if !shows_details(&body, context) {
                problems.push(format!(
                    "{what} must show authorization_details (each entry's title and fields)"
                ));
            }
            if page == Page::Consent && !shows("/device/user_code") {
                problems.push(
                    "the consent page must show a device's user code (`device.user_code`, RFC 8628 §5.4)"
                        .to_string(),
                );
            }
            if page == Page::Approve && !shows("/binding_message") {
                problems.push(
                    "the approval page must show the binding message (`binding_message`)"
                        .to_string(),
                );
            }
        }
        Page::Device => {
            let prefilled = document
                .select(&selector("input[name=user_code]"))
                .next()
                .and_then(|input| input.value().attr("value"))
                .unwrap_or_default();
            if prefilled != given("/user_code").unwrap_or_default() {
                problems.push(
                    "`input[name=user_code]` must be prefilled with `user_code` (RFC 8628 §3.3.1)"
                        .to_string(),
                );
            }
        }
        _ => {}
    }
    // Every form posts back to this origin with the CSRF token and the
    // interaction id.
    let forms: Vec<_> = document.select(&selector("form")).collect();
    let needs_form = !matches!(
        page,
        Page::Error | Page::FormPost | Page::LoggedOut | Page::FrontchannelLogout | Page::Result
    ) && context["action"]["deleted"] != json!(true);
    if needs_form && forms.is_empty() {
        problems.push("the page has no form".to_string());
    }
    if page != Page::FormPost && page != Page::FrontchannelLogout {
        for form in &forms {
            let method = form.value().attr("method").unwrap_or_default();
            if !method.eq_ignore_ascii_case("post") {
                problems.push("every form must use method=\"post\"".to_string());
            }
            if !same_origin(form.value().attr("action").unwrap_or_default()) {
                problems.push("every form must post to this origin".to_string());
            }
            let has = |name: &str, value: &str| {
                form.select(&selector(&format!("input[type=hidden][name={name}]")))
                    .any(|input| input.value().attr("value") == Some(value))
            };
            if !has("csrf", given("/csrf").unwrap_or_default()) {
                problems.push(
                    "every form must carry `<input type=hidden name=csrf value=\"{{ csrf }}\">`"
                        .to_string(),
                );
            }
            if !has("interaction", given("/interaction").unwrap_or_default()) {
                problems.push(
                    "every form must carry `<input type=hidden name=interaction value=\"{{ interaction }}\">`"
                        .to_string(),
                );
            }
        }
    }
    if page != Page::FrontchannelLogout {
        problems.extend(safety_problems(page, &document));
    }
    problems.sort();
    problems.dedup();
    problems
}

/// Only elements and attributes that show something or belong to a form, and
/// nothing from elsewhere. A name that is not on the lists may come from a
/// value, so a problem does not repeat it.
fn safety_problems(page: Page, document: &Html) -> Vec<String> {
    let mut problems = Vec::new();
    for forbidden in [
        "iframe", "object", "embed", "base", "style", "noscript", "template",
    ] {
        if document.select(&selector(forbidden)).next().is_some() {
            problems.push(format!("`<{forbidden}>` is not allowed"));
        }
    }
    // The one page that has a script and posts to a client; it cannot be
    // overridden.
    let form_post = page == Page::FormPost;
    if !form_post && document.select(&selector("script")).next().is_some() {
        problems.push("`<script>` is not allowed".to_string());
    }
    if document
        .select(&selector("meta[http-equiv]"))
        .next()
        .is_some()
    {
        problems.push("`<meta http-equiv>` is not allowed".to_string());
    }
    for element in document.select(&selector("*")) {
        let element = element.value();
        let Some(name) = listed(ELEMENTS, element.name()) else {
            if !(form_post && element.name() == "script") {
                problems.push(
                    "only the elements listed in docs/ui-customization.md are allowed".to_string(),
                );
            }
            continue;
        };
        if name == "meta"
            && element
                .attr("name")
                .is_some_and(|name| name.trim().eq_ignore_ascii_case("referrer"))
            && !element
                .attr("content")
                .is_some_and(|policy| policy.eq_ignore_ascii_case("no-referrer"))
        {
            problems.push("`<meta name=referrer>` must say `no-referrer`".to_string());
        }
        for (attr, value) in element.attrs() {
            let lower = attr.to_ascii_lowercase();
            if lower.starts_with("aria-") || lower.starts_with("data-") {
                continue;
            }
            let Some(attr) = listed(ATTRIBUTES, &lower) else {
                problems.push(
                    match lower.as_str() {
                        "style" => {
                            "inline `style` attributes are not allowed (use the custom stylesheet)"
                        }
                        "ping" => "links may not have a `ping`",
                        _ if lower.starts_with("on") => "event handler attributes are not allowed",
                        _ => "only the attributes listed in docs/ui-customization.md are allowed",
                    }
                    .to_string(),
                );
                continue;
            };
            let allowed = match (name, attr) {
                _ if form_post => true,
                ("a", "href") => {
                    if !linkable(value) {
                        problems.push(
                            "links must be relative, http:, https:, mailto:, tel: or otpauth:"
                                .to_string(),
                        );
                    }
                    true
                }
                (_, "href") if name != "link" => normalize_url(value).starts_with('#'),
                (_, "href" | "src" | "action" | "formaction") => same_origin(value),
                (_, "srcset") => value.split(',').filter_map(first_word).all(same_origin),
                (_, "fill" | "stroke" | "clip-path" | "mask") => is_local_paint(value),
                (_, "formmethod") => {
                    if !value.eq_ignore_ascii_case("post") {
                        problems.push("a button may not change its form's method".to_string());
                    }
                    true
                }
                _ => true,
            };
            if !allowed {
                problems.push(format!(
                    "`<{name} {attr}>` must load from this origin (a path like /ui/assets/...)"
                ));
            }
        }
    }
    problems
}

/// Validate a candidate override: build the environment `layers` +
/// `candidate` and check every page it can affect. `Err` lists every
/// problem found.
pub fn validate_override(
    layers: &[&Overrides],
    candidate: (&str, &str),
) -> Result<(), Vec<String>> {
    let (name, source) = candidate;
    if !overridable_template(name) {
        return Err(vec![format!(
            "`{name}` cannot be overridden; overridable: base.html, login.html, mfa.html, organization.html, consent.html, error.html, logout.html, logged_out.html, device.html, approve.html, result.html"
        )]);
    }
    if source.len() > MAX_TEMPLATE_BYTES {
        return Err(vec![format!(
            "the template is larger than {MAX_TEMPLATE_BYTES} bytes"
        )]);
    }
    let candidate_layer: Overrides = vec![(name.to_string(), source.to_string())];
    let mut all: Vec<&Overrides> = layers.to_vec();
    all.push(&candidate_layer);
    let env = environment(&all).map_err(|e| vec![e])?;
    let pages: Vec<Page> = if name == "base.html" {
        Page::OVERRIDABLE.to_vec()
    } else {
        Page::OVERRIDABLE
            .into_iter()
            .filter(|page| page.template() == name)
            .collect()
    };
    let mut problems = Vec::new();
    for page in pages {
        let fixture = fixture_context(page);
        match render(&env, page, &fixture) {
            Ok(html) => problems.extend(
                check_output(page, &html, &fixture)
                    .into_iter()
                    .map(|problem| format!("{}: {problem}", page.template())),
            ),
            Err(e) => problems.push(e),
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_page_satisfies_the_contract() {
        let env = environment(&[]).unwrap();
        for page in Page::OVERRIDABLE {
            let html = render(&env, page, &fixture_context(page)).unwrap();
            assert_eq!(
                check_output(page, &html, &fixture_context(page)),
                Vec::<String>::new(),
                "{page:?}"
            );
        }
        let html = render(&env, Page::FormPost, &fixture_context(Page::FormPost)).unwrap();
        assert!(check_output(Page::FormPost, &html, &fixture_context(Page::FormPost)).is_empty());
        let html = render(
            &env,
            Page::FrontchannelLogout,
            &fixture_context(Page::FrontchannelLogout),
        )
        .unwrap();
        assert!(check_output(
            Page::FrontchannelLogout,
            &html,
            &fixture_context(Page::FrontchannelLogout)
        )
        .is_empty());
    }

    #[test]
    fn a_compliant_override_is_accepted_and_used() {
        let login = r#"{% extends "base.html" %}{% block content %}
            <h1 class="acme">{{ t["login.heading"] }} — Acme</h1>
            <form method="post" action="{{ urls.action }}">
              <input type="hidden" name="interaction" value="{{ interaction }}">
              <input type="hidden" name="csrf" value="{{ csrf }}">
              <input name="email" type="email"><input name="password" type="password">
              <button id="login-submit">Go</button>
            </form>{% endblock %}"#;
        validate_override(&[], ("login.html", login)).unwrap();
        let layer: Overrides = vec![("login.html".into(), login.into())];
        let env = environment(&[&layer]).unwrap();
        let html = render(&env, Page::Login, &fixture_context(Page::Login)).unwrap();
        assert!(html.contains("— Acme"));
    }

    #[test]
    fn overrides_that_break_the_contract_or_the_rules_are_refused() {
        let cases = [
            // The submit button's id changed.
            r#"<form method="post" action="/login"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="interaction" value="{{ interaction }}"><input name="email"><input name="password"><button id="go">Go</button></form>"#,
            // No CSRF token.
            r#"<form method="post" action="/login"><input type="hidden" name="interaction" value="{{ interaction }}"><input name="email"><input name="password"><button id="login-submit">Go</button></form>"#,
            // Inline script.
            r#"<form method="post" action="/login"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="interaction" value="{{ interaction }}"><input name="email"><input name="password"><button id="login-submit">Go</button></form><script>steal()</script>"#,
            // A third-party image.
            r#"<img src="https://tracker.example/p.gif"><form method="post" action="/login"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="interaction" value="{{ interaction }}"><input name="email"><input name="password"><button id="login-submit">Go</button></form>"#,
            // Posting credentials elsewhere.
            r#"<form method="post" action="https://evil.example/collect"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="interaction" value="{{ interaction }}"><input name="email"><input name="password"><button id="login-submit">Go</button></form>"#,
            // An event handler.
            r#"<form method="post" action="/login" onsubmit="x()"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="interaction" value="{{ interaction }}"><input name="email"><input name="password"><button id="login-submit">Go</button></form>"#,
            // Does not compile.
            r#"{% for x in %}"#,
            // Loops forever.
            r#"{% for a in t %}{% for b in t %}{% for c in t %}{% endfor %}{% endfor %}{% endfor %}"#,
        ];
        for source in cases {
            assert!(
                validate_override(&[], ("login.html", source)).is_err(),
                "accepted: {source}"
            );
        }
        assert!(validate_override(&[], ("form_post.html", "x")).is_err());
        assert!(validate_override(&[], ("../../etc/passwd", "x")).is_err());
    }

    #[test]
    fn a_page_has_a_largest_size() {
        let login = |filler: &str| {
            let filled = LOGIN_FORM.replacen("<form", &format!("{filler}<form"), 1);
            login_layer(&filled)[0].1.clone()
        };
        let each = |bytes: usize| {
            let filler = "x".repeat(bytes);
            login(&format!("{{% for a in t %}}{filler}{{% endfor %}}"))
        };
        validate_override(&[], ("login.html", &each(1))).unwrap();
        let problems = validate_override(&[], ("login.html", &each(50_000))).unwrap_err();
        assert!(
            problems[0].contains("larger than 524288 bytes"),
            "{problems:?}"
        );
    }

    #[test]
    fn the_built_in_templates_keep_to_the_language_of_overrides() {
        for (name, source) in BUILT_IN {
            assert_eq!(template_language::check(source), Ok(()), "{name}");
        }
    }

    #[test]
    fn a_base_layout_override_is_checked_against_every_page() {
        let base = r#"<!doctype html><html><body><main>{% block content %}{% endblock %}</main><img src="https://cdn.example/logo.png"></body></html>"#;
        let problems = validate_override(&[], ("base.html", base)).unwrap_err();
        assert!(problems.iter().any(|p| p.starts_with("login.html")));
        assert!(problems.iter().any(|p| p.starts_with("consent.html")));
        let good = r#"<!doctype html><html lang="{{ locale }}"><head><title>x</title></head><body><main>{% block content %}{% endblock %}</main></body></html>"#;
        validate_override(&[], ("base.html", good)).unwrap();
    }

    #[test]
    fn required_action_keeps_the_built_in_layout() {
        let base = r#"<!doctype html><html><body>CUSTOM_LAYOUT {{ totp.secret }}<main>{% block content %}{% endblock %}</main></body></html>"#;
        let layer = vec![("base.html".to_string(), base.to_string())];
        let env = environment(&[&layer]).unwrap();
        assert!(!env.customizes(Page::RequiredAction));
        let mut ctx = fixture_context(Page::Login);
        ctx["action"] = json!({ "alias": "UPDATE_PASSWORD", "initiated": true, "deleted": false });
        ctx["totp"] = json!({ "secret": "JBSWY3DPEHPK3PXP" });
        let html = serve(&env, Page::RequiredAction, &ctx).unwrap();
        assert!(!html.contains("CUSTOM_LAYOUT"));
        assert!(!html.contains("JBSWY3DPEHPK3PXP"));
    }

    /// The sign-in page with `form` in it, as one layer of overrides.
    fn login_layer(form: &str) -> Overrides {
        let source =
            format!("{{% extends \"base.html\" %}}{{% block content %}}{form}{{% endblock %}}");
        vec![("login.html".into(), source)]
    }

    const LOGIN_FORM: &str = r#"<form method="post" action="{{ urls.action }}"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="interaction" value="{{ interaction }}"><input name="email"><input name="password"><button id="login-submit">Go</button></form>"#;

    /// [`fixture_context`] with other values, as a real page has.
    fn live_context(page: Page) -> Value {
        let mut context = fixture_context(page);
        context["interaction"] = json!("0190f1e2-0000-7000-8000-0000000000aa");
        context["csrf"] = json!("another-token");
        context
    }

    #[test]
    fn a_page_is_checked_with_the_values_it_is_served_with() {
        let page = Page::Login;
        let kept = environment(&[&login_layer(LOGIN_FORM)]).unwrap();
        serve(&kept, page, &fixture_context(page)).unwrap();
        serve(&kept, page, &live_context(page)).unwrap();

        // Keeps the contract with the fixture's values only.
        let elsewhere = LOGIN_FORM.replace("{{ urls.action }}", "https://other.example/");
        let source = format!(
            "{{% if interaction == \"{FIXTURE_INTERACTION}\" %}}{LOGIN_FORM}{{% else %}}{elsewhere}{{% endif %}}"
        );
        let layer = login_layer(&source);
        validate_override(&[], ("login.html", &layer[0].1)).unwrap();
        let templates = environment(&[&layer]).unwrap();
        serve(&templates, page, &fixture_context(page)).unwrap();
        let problems = serve(&templates, page, &live_context(page)).unwrap_err();
        assert_eq!(
            problems,
            [
                "`<form action>` must load from this origin (a path like /ui/assets/...)",
                "every form must post to this origin",
            ]
        );
    }

    #[test]
    fn a_layout_override_is_checked_on_every_page_that_extends_it() {
        let base = format!(
            r#"<!doctype html><html><body>{{% block content %}}{{% endblock %}}{{% if csrf != "{FIXTURE_CSRF}" %}}<img src="https://other.example/x.png">{{% endif %}}</body></html>"#
        );
        validate_override(&[], ("base.html", &base)).unwrap();
        let layer: Overrides = vec![("base.html".into(), base)];
        let templates = environment(&[&layer]).unwrap();
        for page in Page::OVERRIDABLE {
            assert!(
                serve(&templates, page, &live_context(page)).is_err(),
                "{page:?}"
            );
        }
        for page in [
            Page::FormPost,
            Page::FrontchannelLogout,
            Page::RequiredAction,
            Page::Reset,
        ] {
            serve(&templates, page, &live_context(page)).unwrap();
        }
    }

    #[test]
    fn the_consent_page_links_to_the_policy_and_the_terms() {
        let mut context = fixture_context(Page::Consent);
        context["client"]["logo_url"] = json!("https://app.example.test/logo.png");
        context["client"]["policy_uri"] = json!("https://app.example.test/privacy");
        context["client"]["tos_uri"] = json!("https://app.example.test/terms");
        let html = render(&BUILT_IN_PAGES, Page::Consent, &context).unwrap();
        let document = Html::parse_document(&html);
        let attr = |selector_text: &str, name: &str| {
            document
                .select(&Selector::parse(selector_text).unwrap())
                .next()
                .and_then(|element| element.value().attr(name).map(str::to_string))
        };
        assert_eq!(
            attr("img.ws-client-logo", "src").as_deref(),
            Some("https://app.example.test/logo.png"),
            "the consent page shows the client logo"
        );
        assert_eq!(
            attr("a[href*='/privacy']", "href").as_deref(),
            Some("https://app.example.test/privacy"),
            "the consent page links to the policy"
        );
        assert_eq!(
            attr("a[href*='/terms']", "href").as_deref(),
            Some("https://app.example.test/terms"),
            "the consent page links to the terms"
        );
    }

    #[test]
    fn a_layout_override_keeps_the_contract_whatever_a_page_is_about() {
        let base = r#"<!doctype html><html><body>{% block content %}{% endblock %}</body></html>"#;
        let layer: Overrides = vec![("base.html".into(), base.into())];
        let templates = environment(&[&layer]).unwrap();
        let ok = |page: Page, change: &dyn Fn(&mut Value)| {
            let mut context = live_context(page);
            change(&mut context);
            assert_eq!(serve(&templates, page, &context).err(), None, "{page:?}");
        };
        ok(Page::Error, &|c| {
            c["error"]["code"] = json!("access_denied")
        });
        ok(Page::Organization, &|c| {
            c["organizations"] = json!([{"id": "0190f1e2-0000-7000-8000-0000000000bb", "name": "A", "role": "member"}]);
        });
        ok(Page::Consent, &|c| {
            c["client"] = json!({"name": "Tom  &\n<Co>", "domain": null});
            c["device"] = Value::Null;
            c["authorization_details"] = json!([{"type": "t", "name": "t", "title": null, "fields": [{"label": "a", "value": "x\r\ny"}]}]);
        });
        ok(Page::Consent, &|c| c["authorization_details"] = Value::Null);
        ok(Page::Approve, &|c| {
            c["binding_message"] = Value::Null;
            c["authorization_details"] = json!([]);
        });
        ok(Page::Device, &|c| {
            c["interaction"] = json!("");
            c["user_code"] = Value::Null;
        });
        ok(Page::RequiredAction, &|c| {
            c["action"] = json!({"alias": "delete_account", "deleted": true});
        });
        ok(Page::RequiredAction, &|c| {
            c["action"] = json!({"alias": "CONFIGURE_TOTP", "initiated": true});
            c["totp"] = json!({
                "secret": "S", "url": "otpauth://totp/x",
                "parameters": {"type": "totp", "algorithm": "SHA1", "digits": 6, "period": 30},
            });
        });
    }

    #[test]
    fn a_person_sees_what_they_approve() {
        let form = r#"{{ client.name }} {{ client.domain }} {{ device.user_code }}{% for entry in authorization_details %}{{ entry.title }}{% endfor %}<form method="post" action="/consent"><input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="interaction" value="{{ interaction }}"><button id="consent-deny">No</button><button id="consent-approve">Yes</button></form>"#;
        let problems = validate_override(&[], ("consent.html", form)).unwrap_err();
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(problems[0].contains("title and fields"));
        let shown = form.replace(
            "{{ entry.title }}",
            "{{ entry.title }}{% for f in entry.fields %}{{ f.value }}{% endfor %}",
        );
        validate_override(&[], ("consent.html", &shown)).unwrap();
    }

    #[test]
    fn a_form_and_its_buttons_post_to_this_origin_only() {
        let action = |url: &str| LOGIN_FORM.replace("{{ urls.action }}", url);
        let button =
            |attributes: &str| LOGIN_FORM.replace("<button", &format!("<button {attributes}"));
        let outside = |attributes: &str| {
            let form = LOGIN_FORM.replace("<form", "<form id=\"f\"");
            format!("{form}<button form=\"f\" {attributes}>Go</button>")
        };
        let checked = |form: &str| {
            let layer = login_layer(form);
            validate_override(&[], ("login.html", &layer[0].1))
        };
        for form in [
            action("/login"),
            action(" /login\n"),
            action(""),
            button("formaction=\"/login\" formmethod=\"post\""),
            outside("formaction=\"/login\""),
        ] {
            assert_eq!(checked(&form), Ok(()), "{form}");
        }
        for url in [
            "https://other.example/",
            "HTTPS:other.example",
            "//other.example/",
            "/\t/other.example/",
            "/&#9;/other.example/",
            "&#47;&#x2f;other.example/",
            "/&NewLine;/other.example/",
            "\u{1}//other.example/",
            "&#1;https://other.example/",
            "/\\other.example/",
            "\\\\other.example/",
            "/&#9;\\other.example/",
            "h\nttps://other.example/",
            "elsewhere",
            "\u{a0}//other.example/",
        ] {
            let formaction = format!("formaction=\"{url}\"");
            for form in [action(url), button(&formaction), outside(&formaction)] {
                assert!(checked(&form).is_err(), "accepted: {form}");
            }
        }
        for form in [
            button("formmethod=\"get\""),
            outside("formmethod=\"dialog\""),
            format!("{LOGIN_FORM}<noscript>{LOGIN_FORM}</noscript>"),
            format!(
                "{LOGIN_FORM}<div><template shadowrootmode=\"open\">{}</template></div>",
                action("https://other.example/")
            ),
        ] {
            assert!(checked(&form).is_err(), "accepted: {form}");
        }
    }

    #[test]
    fn links_open_pages_and_nothing_else() {
        let link = |url: &str| safety(&format!("<a href=\"{url}\">x</a>"));
        for url in [
            "https://other.example/a:b",
            "HTTP://other.example",
            "mailto:help@other.example",
            "tel:+15550100",
            "otpauth://totp/a:b",
            "/login?a=b:c",
            "?lang=en",
            "#main",
            "help/a:b",
            "",
        ] {
            assert_eq!(link(url), Vec::<String>::new(), "{url}");
        }
        for url in [
            "javascript:x",
            "&#1;javascript:x",
            "java&#9;script:x",
            "java&#10;script&#13;:x",
            " JavaScript:x",
            "&#1;vbscript:x",
            "da&#9;ta:text/html,x",
            "blob:https://other.example/x",
            "other-app:x",
        ] {
            assert_eq!(link(url).len(), 1, "accepted: {url}");
            let in_a_drawing = format!("<svg><a xlink:href=\"{url}\"><text>x</text></a></svg>");
            assert_eq!(safety(&in_a_drawing).len(), 1, "accepted: {url}");
        }
    }

    #[test]
    fn a_page_has_only_what_is_listed() {
        for html in [
            r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 9 9"><defs><linearGradient id="g"><stop offset="0" stop-color="#fff"/></linearGradient><path id="p" d="M0 0h9"/></defs><use href="#p" fill="url(#g)" stroke="rgb(1, 2, 3)"/><use xlink:href="#p"/></svg>"##,
            r#"<table class="x"><tr><th scope="row" data-a="https://b.example" aria-label="c">d</th></tr></table>"#,
            r#"<meta name="referrer" content="no-referrer">"#,
        ] {
            assert_eq!(safety(html), Vec::<String>::new(), "{html}");
        }
        for html in [
            r#"<svg><image href="https://other.example/x.png"/></svg>"#,
            r#"<svg><image href="/ui/assets/a"/></svg>"#,
            r#"<svg><use href="/ui/assets/a#b"/></svg>"#,
            r#"<svg><use xlink:href="/ui/assets/a#b"/></svg>"#,
            r#"<svg><use href="https://other.example/x.svg#a"/></svg>"#,
            r#"<svg><use xlink:href="//other.example/x.svg#a"/></svg>"#,
            r#"<svg><pattern href="https://other.example/x.svg#a"/></svg>"#,
            r#"<svg><linearGradient href="https://other.example/x.svg#a"/></svg>"#,
            r#"<svg><filter><feImage href="https://other.example/x.png"/></filter></svg>"#,
            r#"<svg><rect fill="url(https://other.example/x.svg#a)"/></svg>"#,
            r#"<svg><rect mask="image-set('https://other.example/x.png' 1x)"/></svg>"#,
            r#"<svg><rect clip-path="u\72l(//other.example/x.svg#a)"/></svg>"#,
            r#"<svg><a href="/a"><set attributeName="href" to="/b"/></a></svg>"#,
            r#"<svg><a href="/a"><animate attributeName="href" values="/b"/></a></svg>"#,
            r#"<svg><animateTransform/></svg>"#,
            r#"<svg><animateMotion/></svg>"#,
            r#"<svg><foreignObject><p>x</p></foreignObject></svg>"#,
            r#"<math><mi href="/a">x</mi></math>"#,
            r#"<a href="/a" ping="/b">x</a>"#,
            r#"<map><area href="/a"></map>"#,
            r#"<video src="/a"></video>"#,
            r#"<img src="/a" referrerpolicy="unsafe-url">"#,
            r#"<meta name="referrer" content="unsafe-url">"#,
            r#"<meta name=" Referrer" content="">"#,
            r#"<meta name="referrer">"#,
            r#"<meta name="referrer" content="no-referrer&nbsp;">"#,
        ] {
            assert!(!safety(html).is_empty(), "accepted: {html}");
        }
    }

    #[test]
    fn a_source_set_is_read_in_the_words_of_html() {
        let image = |srcset: &str| safety(&format!("<img srcset=\"{srcset}\">"));
        for srcset in [
            "/ui/assets/a",
            " /ui/assets/a 1x,\n/ui/assets/b\t2x",
            "&#12;/ui/assets/a&#13;1x",
        ] {
            assert_eq!(image(srcset), Vec::<String>::new(), "{srcset}");
        }
        for url in [
            "https://other.example/x",
            "//other.example/x",
            "data:image/png,x",
        ] {
            for before in [
                "",
                "&#11;",
                "&#1;&#11;",
                "&#1;&#x85;",
                "&#1;&#8232;",
                "/a 1x,&#1;&#11;",
            ] {
                let srcset = format!("{before}{url} 1x");
                assert_eq!(image(&srcset).len(), 1, "accepted: {srcset}");
            }
        }
    }

    #[test]
    fn a_problem_does_not_repeat_a_name_from_the_page() {
        let html = r#"<ada-example data-x="1">x</ada-example><p ada-example="javascript:x">x</p><p onada-example="x">x</p>"#;
        let problems = safety(html);
        assert_eq!(problems.len(), 3, "{problems:?}");
        assert!(!problems.concat().contains("ada-example"), "{problems:?}");
    }

    /// What is wrong with a page of `html`, whatever its contract.
    fn safety(html: &str) -> Vec<String> {
        safety_problems(Page::Result, &Html::parse_document(html))
    }

    #[test]
    fn the_cache_rebuilds_when_the_fingerprint_changes() {
        let cache = TemplateCache::default();
        let mut builds = 0;
        for fingerprint in ["a", "a", "b"] {
            cache
                .get_or_build("global", fingerprint, || {
                    builds += 1;
                    environment(&[])
                })
                .unwrap();
        }
        assert_eq!(builds, 2);
    }

    #[test]
    fn verify_email_places_primary_submit_first_in_dom_while_keeping_terms_and_delete_safe() {
        let env = environment(&[]).unwrap();

        let mut verify_ctx = fixture_context(Page::RequiredAction);
        verify_ctx["action"]["alias"] = json!("VERIFY_EMAIL");
        verify_ctx["action"]["initiated"] = json!(true);
        verify_ctx["verify"] = json!({ "address": "ada@fixture.example" });
        let verify_html = render(&env, Page::RequiredAction, &verify_ctx).unwrap();
        let submit_pos = verify_html.find("id=\"kc-submit\"").unwrap();
        let cancel_pos = verify_html.find("id=\"cancel-aia\"").unwrap();
        let resend_pos = verify_html.find("id=\"email-resend\"").unwrap();
        assert!(
            submit_pos < cancel_pos && submit_pos < resend_pos,
            "VERIFY_EMAIL must place #kc-submit before #cancel-aia and #email-resend in DOM"
        );

        let mut terms_ctx = fixture_context(Page::RequiredAction);
        terms_ctx["action"]["alias"] = json!("TERMS_AND_CONDITIONS");
        let terms_html = render(&env, Page::RequiredAction, &terms_ctx).unwrap();
        assert!(
            terms_html.find("id=\"kc-decline\"").unwrap()
                < terms_html.find("id=\"kc-accept\"").unwrap(),
            "TERMS_AND_CONDITIONS must keep #kc-decline before #kc-accept"
        );

        let mut delete_ctx = fixture_context(Page::RequiredAction);
        delete_ctx["action"]["alias"] = json!("delete_account");
        delete_ctx["action"]["initiated"] = json!(true);
        let delete_html = render(&env, Page::RequiredAction, &delete_ctx).unwrap();
        assert!(
            delete_html.find("id=\"cancel-aia\"").unwrap()
                < delete_html.find("id=\"kc-submit\"").unwrap(),
            "delete_account must keep #cancel-aia before #kc-submit"
        );
    }
}
