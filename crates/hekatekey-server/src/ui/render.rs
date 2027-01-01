//! Rendering a hosted page: the template context, the layered templates of
//! the page's scope, and the security headers every page carries.
//!
//! **Headers.** `Content-Security-Policy: default-src 'self'; script-src
//! 'none'; style-src 'self'; img-src 'self' data:; font-src 'self';
//! object-src 'none'; base-uri 'none'; frame-ancestors 'none'` (only
//! `form_post`, front-channel logout and passkey registration run a script of
//! ours, by nonce),
//! `X-Frame-Options: DENY` for older browsers, `X-Content-Type-Options:
//! nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`
//! (a page carries a CSRF token). An organization may have others for its
//! pages ([`hekatekey_identity::browser_headers`]): a page can be framed by
//! whom it says, and its content security policy comes on top of this one.
//! `form-action` is deliberately not
//! restricted: a form posts here, and the answer redirects to the client,
//! which browsers would check against `form-action` too. That every form
//! posts here is checked on the page itself: one a customized template has a
//! part in is shown only if it keeps the contract with the values it was
//! rendered with ([`templates::serve`]), and is the built-in one otherwise.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use hekatekey_identity::browser_headers::BrowserHeaders;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use super::i18n::{self, Locale};
use super::templates::{self, Overrides, Page, PageTemplates};
use super::theme::{theme_css, ThemeSettings};
use crate::auth::HekatekeyState;

/// The default brand name.
pub const DEFAULT_NAME: &str = "Hekatekey";

/// The stylesheet every page loads first.
pub const BASE_STYLESHEET: &str = include_str!("../../static/hekatekey.css");

/// Has the browser make the passkey that the page's `#webauthn-options`
/// describe, when its form is sent, and fills the form with the answer.
const PASSKEY_SCRIPT: &str = include_str!("../../static/passkey-register.js");
const MFA_WEBAUTHN_SCRIPT: &str = include_str!("../../static/mfa-webauthn.js");
const LOGIN_PASSKEY_SCRIPT: &str = include_str!("../../static/login-passkey.js");

/// Keycloak's locale cookie (`CookieType.LOCALE`). A session cookie: no
/// `Max-Age`. The path is `/realms/{realm}/`.
pub const LOCALE_COOKIE: &str = "KEYCLOAK_LOCALE";

/// The page locale: an explicit choice (`lang` on a page, or an accepted
/// `kc_locale`), then `ui_locales`, then [`LOCALE_COOKIE`] when it is exactly
/// a supported locale and internationalization is on, then `Accept-Language`.
/// Under a realm, only its languages, and its default for none of them.
pub fn locale_for(headers: &HeaderMap, ui_locales: &[String], explicit: Option<&str>) -> Locale {
    let offered = offered_locales();
    if let Some(locale) = explicit.and_then(|tag| Locale::match_offered(&offered, tag)) {
        return locale;
    }
    if let Some(locale) = i18n::negotiate(&offered, ui_locales, None) {
        return locale;
    }
    if let Some(locale) = selected_kc_locale(crate::auth::cookie_value(headers, LOCALE_COOKIE)) {
        return locale;
    }
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|value| value.to_str().ok());
    i18n::negotiate(&offered, &[], accept).unwrap_or_else(otherwise)
}

fn locale_cookie_suffix(secure: bool) -> &'static str {
    if secure {
        "; Secure; SameSite=None"
    } else {
        "; SameSite=Lax"
    }
}

/// `Set-Cookie` for [`LOCALE_COOKIE`] when `tag` was already accepted.
pub(crate) fn locale_cookie(secure: bool, tag: &str) -> Option<HeaderValue> {
    let realm = crate::keycloak::current()?;
    HeaderValue::from_str(&format!(
        "{LOCALE_COOKIE}={tag}; Path=/realms/{}/; HttpOnly{}",
        realm.name,
        locale_cookie_suffix(secure)
    ))
    .ok()
}

/// `Set-Cookie` that removes [`LOCALE_COOKIE`]. The caller sends it only when
/// the request already carried the cookie.
pub(crate) fn clear_locale_cookie(secure: bool) -> Option<HeaderValue> {
    let realm = crate::keycloak::current()?;
    HeaderValue::from_str(&format!(
        "{LOCALE_COOKIE}=; Path=/realms/{}/; HttpOnly; Max-Age=0{}",
        realm.name,
        locale_cookie_suffix(secure)
    ))
    .ok()
}

/// Attach [`LOCALE_COOKIE`] when `tag` is exactly a supported locale and
/// internationalization is on. Any other tag leaves the response alone.
pub(crate) async fn with_chosen_locale_cookie(
    state: &HekatekeyState,
    response: Response,
    tag: Option<&str>,
) -> Response {
    let Some(picked) = selected_kc_locale(tag) else {
        return response;
    };
    let Ok(settings) = state.global_settings().await else {
        return response;
    };
    let Some(cookie) = locale_cookie(settings.auth.secure_cookies, picked.tag()) else {
        return response;
    };
    crate::oauth::interaction::with_cookies(response, vec![cookie])
}

/// Keycloak's `kc_locale` on a link. The page locale when this realm has
/// internationalization on and `value` is exactly one supported locale the
/// pages are written in. A native route, a switched-off realm, `pt` when
/// the supported tag is `pt-BR`, and any other value are ignored.
pub fn selected_kc_locale(value: Option<&str>) -> Option<Locale> {
    let value = value.filter(|value| !value.is_empty())?;
    let realm = crate::keycloak::current()?;
    if !realm.languages.enabled {
        return None;
    }
    if !realm.languages.supported.iter().any(|tag| tag == value) {
        return None;
    }
    let locale = Locale::parse_exact(value)?;
    offered_locales().contains(&locale).then_some(locale)
}

/// The language of a page for a browser that asks for none it comes in.
fn otherwise() -> Locale {
    let own = crate::keycloak::current().and_then(|realm| {
        let tag = realm.languages.otherwise()?;
        Locale::from_tag(tag)
    });
    own.unwrap_or(Locale::En)
}

/// The languages pages come in, asked for or not.
pub fn page_locales() -> Vec<Locale> {
    let offered = offered_locales();
    match offered.is_empty() {
        true => vec![otherwise()],
        false => offered,
    }
}

/// The languages a page can be asked for in: the current realm's, or all.
pub fn offered_locales() -> Vec<Locale> {
    match crate::keycloak::current() {
        None => Locale::ALL.to_vec(),
        Some(realm) => {
            let own: Vec<Locale> = realm
                .languages
                .offered()
                .filter_map(Locale::from_tag)
                .collect();
            let mut offered = Locale::ALL.to_vec();
            offered.retain(|locale| own.contains(locale));
            offered
        }
    }
}

/// The links that show a page in another language, `href` making each one's;
/// none where there is no choice.
pub fn language_links(current: Locale, href: impl Fn(Locale) -> String) -> Vec<Value> {
    let offered = offered_locales();
    if offered.len() < 2 {
        return Vec::new();
    }
    let link = |option: Locale| {
        json!({
            "tag": option.tag(),
            "label": option.native_name(),
            "href": href(option),
            "current": option == current,
        })
    };
    offered.into_iter().map(link).collect()
}

/// `global` or `org:<uuid>`: the storage scope of customizations.
pub fn scope_key(org: Option<Uuid>) -> String {
    match org {
        Some(org) => format!("org:{org}"),
        None => "global".to_string(),
    }
}

/// The path prefix the issuer is served under (`/tenant` for
/// `https://id.example.com/tenant`), empty for none: every page URL starts
/// with it.
pub async fn base_path(state: &HekatekeyState) -> String {
    match crate::auth::token_routes::token_config(state, None).await {
        Ok(Some(config)) => url::Url::parse(&config.issuer)
            .map(|url| url.path().trim_end_matches('/').to_string())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// The effective theme of `org` (its theme over the global one).
pub async fn theme_for(state: &HekatekeyState, org: Option<Uuid>) -> ThemeSettings {
    match org {
        Some(org) => state.org_settings(org).await.map(|s| s.theme.clone()),
        None => state.global_settings().await.map(|s| s.theme.clone()),
    }
    .unwrap_or_default()
}

async fn active_overrides(state: &HekatekeyState, scope: &str) -> Result<Overrides, String> {
    Ok(state
        .provider
        .ui
        .active_templates(scope)
        .await
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|(page, _, source)| (page, source))
        .collect())
}

async fn fingerprint(state: &HekatekeyState, scope: &str) -> String {
    state
        .provider
        .ui
        .customization_fingerprint(scope)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(error = %e, "reading UI customizations");
            String::new()
        })
}

/// The template environment for `org`: built-ins, global overrides, the
/// organization's overrides. A broken layer (it passed validation, so this
/// means storage was edited by hand) falls back to the layers below it.
pub async fn environment_for(state: &HekatekeyState, org: Option<Uuid>) -> Arc<PageTemplates> {
    let key = scope_key(org);
    let global_print = fingerprint(state, "global").await;
    let org_print = match org {
        Some(_) => fingerprint(state, &key).await,
        None => String::new(),
    };
    let print = format!("{global_print}/{org_print}");
    if let Some(env) = state.provider.templates.get(&key, &print) {
        return env;
    }
    let global = active_overrides(state, "global").await.unwrap_or_default();
    let own = match org {
        Some(_) => active_overrides(state, &key).await.unwrap_or_default(),
        None => Vec::new(),
    };
    let env = templates::environment(&[&global, &own])
        .or_else(|e| {
            tracing::error!(error = %e, scope = %key, "stored template overrides do not compile; using the global ones");
            templates::environment(&[&global])
        })
        .or_else(|_| templates::environment(&[]))
        .expect("the built-in templates compile");
    let env = Arc::new(env);
    state.provider.templates.insert(&key, &print, env.clone());
    env
}

/// The organization's display name, for a theme without one.
async fn org_name(state: &HekatekeyState, org: Option<Uuid>) -> Option<String> {
    state.orgs.get_organization(org?).await.ok().map(|o| o.name)
}

/// The shared part of every page's context: `page`, `locale`, `t`,
/// `theme` and `urls.stylesheets`.
pub async fn base_context(
    state: &HekatekeyState,
    org: Option<Uuid>,
    locale: Locale,
    page: Page,
) -> Map<String, Value> {
    let theme = theme_for(state, org).await;
    let global_theme = theme_for(state, None).await;
    let base = base_path(state).await;
    let asset = |id: Option<Uuid>| id.map(|id| format!("{base}/ui/assets/{id}"));
    let strings = i18n::strings(locale, &[&global_theme.text, &theme.text]);
    let name = match &theme.display_name {
        Some(name) => name.clone(),
        None => org_name(state, org)
            .await
            .unwrap_or_else(|| DEFAULT_NAME.to_string()),
    };
    let scope = scope_key(org);
    let version = theme_version(state, org, &theme).await;
    let mut context = Map::new();
    context.insert("page".into(), json!(page.name()));
    context.insert("locale".into(), json!(locale.tag()));
    context.insert("locale_dir".into(), json!(locale.dir()));
    context.insert("t".into(), json!(strings));
    context.insert(
        "theme".into(),
        json!({
            "name": name,
            "layout": theme.layout(),
            "logo_url": asset(theme.logo_asset_id),
            "logo_dark_url": asset(theme.logo_dark_asset_id),
            "favicon_url": asset(theme.favicon_asset_id),
            "background_url": asset(theme.background_asset_id),
            "footer_links": theme.footer_links.clone().unwrap_or_default(),
            "social_proof": theme.social_proof,
        }),
    );
    context.insert(
        "urls".into(),
        json!({
            "stylesheets": [
                format!("{base}/ui/hekatekey.css"),
                format!("{base}/ui/theme.css?scope={scope}&v={version}"),
            ],
            "languages": [],
        }),
    );
    context
}

/// A short hash of what the theme stylesheet is built from, so a change
/// busts caches.
async fn theme_version(state: &HekatekeyState, org: Option<Uuid>, theme: &ThemeSettings) -> String {
    let mut hasher = Sha256::new();
    hasher.update(theme_css(theme).as_bytes());
    hasher.update(fingerprint(state, "global").await.as_bytes());
    if org.is_some() {
        hasher.update(fingerprint(state, &scope_key(org)).await.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Merge `extra` into `context` (one level deep for `urls`).
fn merge(context: &mut Map<String, Value>, extra: Value) {
    let Value::Object(extra) = extra else { return };
    for (key, value) in extra {
        match (context.get_mut(&key), value) {
            (Some(Value::Object(existing)), Value::Object(more)) if key == "urls" => {
                existing.extend(more);
            }
            (_, value) => {
                context.insert(key, value);
            }
        }
    }
}

/// The security headers of a page that frames `frame_origins` (see the module
/// doc comment), with those the organization has of its `own`.
fn secure_page(
    mut response: Response,
    own: &BrowserHeaders,
    script_nonce: Option<&str>,
    frame_origins: &[String],
) -> Response {
    let script = match script_nonce {
        Some(nonce) => format!("'nonce-{nonce}'"),
        None => "'none'".to_string(),
    };
    let policy = format!(
        "default-src 'self'; script-src {script}; style-src 'self'; img-src 'self' data:; \
         font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'"
    );
    let headers = response.headers_mut();
    for (name, value) in own.page(&policy, frame_origins, script_nonce) {
        // Checked when they were written.
        if let Ok(value) = HeaderValue::from_str(&value) {
            headers.append(HeaderName::from_static(name), value);
        }
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
}

/// Render `page` for `org`'s scope with `extra` context and `status`.
pub async fn render_page(
    state: &HekatekeyState,
    org: Option<Uuid>,
    locale: Locale,
    page: Page,
    extra: Value,
    status: StatusCode,
) -> Response {
    render_with(state, org, locale, page, extra, status, &[]).await
}

/// The front-channel logout page (`frontchannel.frames`, the iframe URLs;
/// `frontchannel.continue`, where to go once they loaded), allowed to
/// frame exactly `frame_origins`.
pub async fn render_frontchannel_page(
    state: &HekatekeyState,
    org: Option<Uuid>,
    locale: Locale,
    extra: Value,
    frame_origins: &[String],
) -> Response {
    render_with(
        state,
        org,
        locale,
        Page::FrontchannelLogout,
        extra,
        StatusCode::OK,
        frame_origins,
    )
    .await
}

async fn render_with(
    state: &HekatekeyState,
    org: Option<Uuid>,
    locale: Locale,
    page: Page,
    extra: Value,
    status: StatusCode,
    frame_origins: &[String],
) -> Response {
    let mut context = base_context(state, org, locale, page).await;
    merge(&mut context, extra);
    let passkey = matches!(page, Page::RequiredAction | Page::Mfa | Page::Login)
        && context
            .get("webauthn")
            .is_some_and(|webauthn| !webauthn.is_null());
    let scripted = passkey || matches!(page, Page::FormPost | Page::FrontchannelLogout);
    let nonce = scripted.then(super::super::oauth::interaction::random_token);
    if let Some(nonce) = &nonce {
        for key in ["form_post", "frontchannel"] {
            if let Some(Value::Object(object)) = context.get_mut(key) {
                object.insert("nonce".into(), json!(nonce));
            }
        }
    }
    let context = Value::Object(context);
    let built_in = || match templates::render(&templates::BUILT_IN_PAGES, page, &context) {
        Ok(html) => Ok(html),
        Err(e) => {
            tracing::error!(error = %e, "the built-in template failed to render");
            Err((StatusCode::INTERNAL_SERVER_ERROR, "internal error").into_response())
        }
    };
    let html = if Page::OVERRIDABLE.contains(&page) {
        let env = environment_for(state, org).await;
        match templates::serve(&env, page, &context) {
            Ok(html) => html,
            Err(problems) => {
                tracing::error!(
                    page = page.name(),
                    scope = %scope_key(org),
                    ?problems,
                    "a customized page failed to render or breaks the contract; using the built-in one"
                );
                match built_in() {
                    Ok(html) => html,
                    Err(response) => return response,
                }
            }
        }
    } else {
        match built_in() {
            Ok(html) => html,
            Err(response) => return response,
        }
    };
    // Added here, for a template cannot carry a script.
    let html = match &nonce {
        Some(nonce) if passkey => {
            let source = match page {
                Page::Mfa => MFA_WEBAUTHN_SCRIPT,
                Page::Login => LOGIN_PASSKEY_SCRIPT,
                _ => PASSKEY_SCRIPT,
            };
            let script = format!("<script nonce=\"{nonce}\">{source}</script>");
            match html.rfind("</body>") {
                Some(at) => format!("{}{script}{}", &html[..at], &html[at..]),
                None => html + &script,
            }
        }
        _ => html,
    };
    // A page about no organization in particular is still its realm's.
    let own = match org.or_else(|| crate::keycloak::current().map(|realm| realm.org_id)) {
        Some(org) => state.org_settings(org).await,
        None => state.global_settings().await,
    };
    let own = own.map(|settings| settings.security_headers.clone());
    secure_page(
        (status, html).into_response(),
        &own.unwrap_or_default(),
        nonce.as_deref(),
        frame_origins,
    )
}

/// The error page: `#error` holds `code`; the description is the UI
/// string `description_key` (or the generic one).
pub async fn error_page(
    state: &HekatekeyState,
    headers: &HeaderMap,
    org: Option<Uuid>,
    locale: Locale,
    code: &str,
    description_key: &str,
) -> Response {
    error_page_with_back(state, headers, org, locale, code, description_key, None).await
}

/// Like [`error_page`], with an optional validated "Back to application" URL
/// (strictly `http:`, `https:`, or a single-slash same-origin relative path).
pub async fn error_page_with_back(
    state: &HekatekeyState,
    _headers: &HeaderMap,
    org: Option<Uuid>,
    locale: Locale,
    code: &str,
    description_key: &str,
    back_url: Option<&str>,
) -> Response {
    let strings = i18n::strings(
        locale,
        &[
            &theme_for(state, None).await.text,
            &theme_for(state, org).await.text,
        ],
    );
    let description = strings
        .get(description_key)
        .or_else(|| strings.get(&format!("error.{code}")))
        .or_else(|| strings.get("error.invalid_request"))
        .cloned()
        .unwrap_or_default();
    let safe_back = back_url.and_then(safe_error_back_url);
    render_page(
        state,
        org,
        locale,
        Page::Error,
        json!({ "error": { "code": code, "description": description, "back_url": safe_back } }),
        StatusCode::BAD_REQUEST,
    )
    .await
}

fn safe_error_back_url(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) || trimmed.contains('\\') {
        return None;
    }
    if trimmed.starts_with('/') && !trimmed.starts_with("//") {
        return Some(trimmed);
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    matches!(parsed.scheme(), "http" | "https").then_some(trimmed)
}

/// The `response_mode=form_post` page: an auto-submitting form to the
/// client's redirect URI (OAuth 2.0 Form Post Response Mode §2).
pub async fn form_post(
    state: &HekatekeyState,
    _headers: &HeaderMap,
    org: Option<Uuid>,
    locale: Locale,
    action: &str,
    fields: &[(&str, String)],
) -> Response {
    let fields: Vec<Value> = fields
        .iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();
    render_page(
        state,
        org,
        locale,
        Page::FormPost,
        json!({ "form_post": { "action": action, "fields": fields } }),
        StatusCode::OK,
    )
    .await
}

// ── stylesheets ──────────────────────────────────────────────────────────

fn css_response(css: String, cache: &'static str) -> Response {
    let mut response = css.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/css; charset=utf-8"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static(cache));
    response
}

/// The default stylesheet.
pub async fn base_stylesheet() -> Response {
    css_response(BASE_STYLESHEET.to_string(), "public, max-age=3600")
}

#[derive(Deserialize)]
pub struct ThemeQuery {
    /// `global` or `org:<uuid>`.
    pub scope: Option<String>,
}

/// Parse a scope key back into an organization.
pub fn parse_scope(raw: &str) -> Option<Option<Uuid>> {
    match raw {
        "global" => Some(None),
        other => other
            .strip_prefix("org:")
            .and_then(|id| Uuid::parse_str(id).ok())
            .map(Some),
    }
}

/// The theme stylesheet of a scope: the theme's custom properties, then
/// the global custom stylesheet, then the organization's.
pub async fn theme_stylesheet(
    State(state): State<HekatekeyState>,
    Query(query): Query<ThemeQuery>,
) -> Response {
    let org = query.scope.as_deref().and_then(parse_scope).unwrap_or(None);
    let theme = theme_for(&state, org).await;
    let mut css = theme_css(&theme);
    for scope in std::iter::once("global".to_string()).chain(org.map(|o| scope_key(Some(o)))) {
        if let Ok(Some(sheet)) = state.provider.ui.active_stylesheet(&scope).await {
            css.push_str(&format!("\n/* custom: {scope} v{} */\n", sheet.version));
            css.push_str(&sheet.source);
        }
    }
    css_response(css, "public, max-age=60")
}

/// An uploaded asset.
pub async fn asset(State(state): State<HekatekeyState>, Path(id): Path<Uuid>) -> Response {
    match state.provider.ui.asset(id).await {
        Ok(Some((meta, bytes))) => super::assets::serve(&meta.content_type, bytes),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => crate::internal_error("loading an asset", e).into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // req: oauth-2.1-7.11-a, oidc-core-3.1.2.3-e
    #[test]
    fn pages_forbid_framing_scripts_and_caching() {
        let own = BrowserHeaders::default();
        let response = secure_page("<p>x</p>".into_response(), &own, None, &[]);
        let headers = response.headers();
        let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("script-src 'none'"));
        assert!(csp.contains("style-src 'self'"));
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::CACHE_CONTROL], "no-store");
        let with_nonce = secure_page("<p>x</p>".into_response(), &own, Some("abc"), &[]);
        assert!(with_nonce.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("script-src 'nonce-abc'"));
    }

    #[test]
    fn scope_keys_round_trip() {
        let org = Uuid::now_v7();
        assert_eq!(parse_scope(&scope_key(Some(org))), Some(Some(org)));
        assert_eq!(parse_scope("global"), Some(None));
        assert_eq!(parse_scope("org:nope"), None);
    }
}
