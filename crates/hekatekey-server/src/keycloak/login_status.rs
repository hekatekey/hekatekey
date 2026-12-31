//! Keycloak's login status iframe, the one keycloak-js frames by default
//! (`checkLoginIframe: true`) at
//! `{realm}/protocol/openid-connect/login-status-iframe.html`
//! (`OIDCLoginProtocolService.java:182`, `LoginStatusIframeEndpoint.java`).
//!
//! Its protocol is Keycloak's, not OpenID Connect Session Management's
//! salted hash: keycloak-js posts `client_id + " " + sid` (the access
//! token's `sid`); the iframe first asks `…/init?client_id=&origin=` whether
//! the client may embed it from that origin (`204` or `403`), then answers
//! `unchanged` when the `KEYCLOAK_SESSION` cookie is the SHA-384 of that
//! `sid` (base64url, Keycloak 26.1+), `changed` when it is not (or when
//! there is no cookie and the `sid` is not empty), and `error` otherwise
//! (`login-status-iframe.ftl`). Under a realm the authorization response's
//! `session_state` is the session's `sid`, as Keycloak's is.
//!
//! The access token's `sid` is the session, so keycloak-js hashes it and the
//! cookie matches. A token issued before that still carries the refresh
//! family as `sid`, and `…/session?sid=` still resolves that family. The
//! answers keycloak-js sees are Keycloak's.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::oauth_client::ClientSource;
use sha2::{Digest, Sha384};
use uuid::Uuid;

use crate::auth::{AuthConfig, HekatekeyState};

/// The cookie the iframe reads (`AuthenticationManager.KEYCLOAK_SESSION_COOKIE`).
pub const KEYCLOAK_SESSION_COOKIE: &str = "KEYCLOAK_SESSION";

/// The `sid` of `session_id`'s tokens, which keycloak-js sends the iframe.
pub(crate) fn sid(session_id: Uuid) -> String {
    session_ref(session_id).to_string()
}

/// The `KEYCLOAK_SESSION` value for `sid`: base64url(SHA-384(sid)), as the
/// iframe's `hashString` computes it.
pub fn session_cookie_value(sid: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha384::digest(sid.as_bytes()))
}

fn attributes(config: &AuthConfig) -> &'static str {
    // Script-readable (the iframe reads it) and sent to the iframe framed
    // in the application's site.
    if config.secure_cookies {
        "; SameSite=None; Secure"
    } else {
        "; SameSite=Lax"
    }
}

/// `Set-Cookie` for the session `session_id` signed in under a realm.
pub fn session_cookie(
    config: &AuthConfig,
    session_id: Uuid,
    lasting: Option<chrono::Duration>,
) -> Option<HeaderValue> {
    let realm = crate::keycloak::current()?;
    let encoded = crate::keycloak::realm_path_segment(&realm.name);
    HeaderValue::from_str(&format!(
        "{KEYCLOAK_SESSION_COOKIE}={}; Path=/realms/{}{}{}",
        session_cookie_value(&sid(session_id)),
        encoded,
        crate::auth::max_age(lasting),
        attributes(config)
    ))
    .ok()
}

/// `Set-Cookie` removing it (signed out) on the current realm path (if any) or `/`.
pub fn clear_session_cookie(config: &AuthConfig) -> HeaderValue {
    if let Some(realm) = crate::keycloak::current() {
        let encoded = crate::keycloak::realm_path_segment(&realm.name);
        if let Ok(value) = HeaderValue::from_str(&format!(
            "{KEYCLOAK_SESSION_COOKIE}=; Path=/realms/{}; Max-Age=0{}",
            encoded,
            attributes(config)
        )) {
            return value;
        }
    }
    HeaderValue::from_str(&format!(
        "{KEYCLOAK_SESSION_COOKIE}=; Path=/; Max-Age=0{}",
        attributes(config)
    ))
    .expect("a static cookie")
}

/// `Set-Cookie` headers removing `KEYCLOAK_SESSION` across both the realm's
/// scoped path (`/realms/{realm}`) and the legacy `/` path, so signing out via
/// `/auth/logout` or `/oauth/logout` always invalidates realm-scoped cookies.
pub(crate) async fn clear_session_cookies(
    state: &HekatekeyState,
    config: &AuthConfig,
    org_id: Option<Uuid>,
) -> Vec<HeaderValue> {
    let mut cookies = Vec::with_capacity(2);
    let realm_name = match crate::keycloak::current() {
        Some(realm) => Some(realm.name),
        None => match org_id {
            Some(org_id) => state
                .storage
                .oidc
                .organization_slug(org_id)
                .await
                .ok()
                .flatten(),
            None => None,
        },
    };
    if let Some(name) = realm_name {
        let encoded = crate::keycloak::realm_path_segment(&name);
        if let Ok(value) = HeaderValue::from_str(&format!(
            "{KEYCLOAK_SESSION_COOKIE}=; Path=/realms/{encoded}; Max-Age=0{}",
            attributes(config)
        )) {
            cookies.push(value);
        }
    }
    cookies.push(
        HeaderValue::from_str(&format!(
            "{KEYCLOAK_SESSION_COOKIE}=; Path=/; Max-Age=0{}",
            attributes(config)
        ))
        .expect("a static cookie"),
    );
    cookies
}

/// The iframe's script: `login-status-iframe.ftl` without the web-crypto
/// shim (browsers have `crypto.subtle` on the secure origins keycloak-js
/// needs anyway).
const SCRIPT: &str = r#"
window.addEventListener("message", onMessage);
async function onMessage(event) {
  if (typeof event.data !== "string") return;
  const data = event.data.split(" ");
  if (data.length !== 2) return;
  const [clientId, sessionState] = data;
  const status = await checkState(clientId, event.origin, sessionState);
  event.source.postMessage(status, event.origin);
}
let init;
let preventAdditionalRequests = false;
async function checkState(clientId, origin, sessionState) {
  if (!(await hasStorageAccess())) return "error";
  if (!init) {
    if (preventAdditionalRequests) return "error";
    preventAdditionalRequests = true;
    const url = new URL(location.origin + location.pathname + "/init");
    url.searchParams.set("client_id", clientId);
    url.searchParams.set("origin", origin);
    const response = await fetch(url);
    if (!response.ok) return "error";
    init = { clientId, origin };
  }
  if (clientId !== init.clientId || origin !== init.origin) return "error";
  const cookie = getCookie("KEYCLOAK_SESSION");
  if (!cookie) return sessionState !== "" ? "changed" : "unchanged";
  if ((await hashString(sessionState)) === cookie) return "unchanged";
  return (await sessionOf(sessionState)) === cookie ? "unchanged" : "changed";
}
const sessions = new Map();
async function sessionOf(sid) {
  if (!sessions.has(sid)) {
    const url = new URL(location.origin + location.pathname + "/session");
    url.searchParams.set("sid", sid);
    const response = await fetch(url);
    sessions.set(sid, response.ok ? (await response.json()).session : null);
  }
  return sessions.get(sid);
}
async function hasStorageAccess() {
  if (!("hasStorageAccess" in document)) return true;
  if (await document.hasStorageAccess()) return true;
  try { await document.requestStorageAccess(); return true; } catch (e) { return false; }
}
function getCookie(name) {
  for (const cookie of document.cookie.split(";")) {
    const [key, value] = cookie.split("=").map((v) => v.trim());
    if (key === name) {
      return value.startsWith('"') && value.endsWith('"') ? value.slice(1, -1) : value;
    }
  }
  return null;
}
async function hashString(text) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-384", new TextEncoder().encode(text)));
  return btoa(String.fromCodePoint(...digest)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}
"#;

/// keycloak-js's third-party-cookie check, run before it frames the
/// iframe (`3p-cookies/step1.html` sets two test cookies, `step2.html`
/// reads them and posts `supported` or `unsupported` to the parent;
/// `ThirdPartyCookiesIframeEndpoint.java`, `3p-cookies-step1.html`,
/// `3p-cookies-step2.html`).
const STEP1_SCRIPT: &str = r#"
(async function () {
  let access = true;
  if ("hasStorageAccess" in document && !(await document.hasStorageAccess())) {
    try { await document.requestStorageAccess(); } catch (e) { access = false; }
  }
  if (!access) { window.parent.postMessage("unsupported", "*"); return; }
  document.cookie = "KEYCLOAK_3P_COOKIE_SAMESITE=supported; Max-Age=60; SameSite=None; Secure";
  document.cookie = "KEYCLOAK_3P_COOKIE=supported; Max-Age=60";
  window.location = "step2.html";
})();
"#;

const STEP2_SCRIPT: &str = r#"
const hasAccess = document.cookie.includes("KEYCLOAK_3P_COOKIE");
if (hasAccess) {
  document.cookie = "KEYCLOAK_3P_COOKIE_SAMESITE=; Max-Age=0";
  document.cookie = "KEYCLOAK_3P_COOKIE=; Max-Age=0";
}
window.parent.postMessage(hasAccess ? "supported" : "unsupported", "*");
"#;

/// The page for `tail` under `…/3p-cookies/`, `None` for no such page.
pub(crate) fn third_party_cookies(tail: &str, query: Option<&str>) -> Option<Response> {
    let script = match tail {
        "step1.html" => STEP1_SCRIPT,
        "step2.html" => STEP2_SCRIPT,
        _ => return None,
    };
    Some(framable(script, query))
}

/// `GET …/login-status-iframe.html`.
pub(crate) fn iframe(query: Option<&str>) -> Response {
    framable(SCRIPT, query)
}

/// A page any site may frame that runs `script` as a module
/// (`IframeUtil.returnIframe`: `allowAnyFrameAncestor`, `no-cache`). A
/// `?version=` other than the server's resources version is `404` there;
/// Hekatekey has no resource versions, so any `version` is `404`.
fn framable(script: &str, query: Option<&str>) -> Response {
    let versioned = query.is_some_and(|q| {
        url::form_urlencoded::parse(q.as_bytes()).any(|(name, _)| name == "version")
    });
    if versioned {
        return StatusCode::NOT_FOUND.into_response();
    }
    let nonce = crate::oauth::interaction::random_token();
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>\
         <script type=\"module\" nonce=\"{nonce}\">{script}</script></body></html>"
    );
    let mut response = (StatusCode::OK, html).into_response();
    let headers = response.headers_mut();
    let csp = format!(
        "default-src 'none'; script-src 'nonce-{nonce}'; connect-src 'self'; base-uri 'none'; \
         form-action 'none'; frame-ancestors *"
    );
    if let Ok(value) = HeaderValue::from_str(&csp) {
        headers.insert(header::CONTENT_SECURITY_POLICY, value);
    }
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

/// `GET …/login-status-iframe.html/init?client_id=&origin=`: `204` when
/// the enabled client `client_id` (already resolved to Hekatekey's id)
/// belongs to `org_id` (or `all_organizations`) and allows `origin`. An
/// admin client allows a resolved web origin (`+` expands redirect URIs)
/// or the server's own origin. A dynamic client also allows each redirect
/// origin. Otherwise `403` (`LoginStatusIframeEndpoint.preCheck`).
pub(crate) async fn init(
    state: &HekatekeyState,
    org_id: Uuid,
    issuer: &str,
    client_id: Option<&str>,
    origin: Option<&str>,
) -> Response {
    let (Some(client_id), Some(origin)) = (client_id, origin) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let Ok(Some(client)) = state.oauth.store.get(client_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !client.enabled {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(policy) = state.provider.oidc.client_policy(&client.client_id).await else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if client.org_id != Some(org_id) && !policy.all_organizations {
        return StatusCode::FORBIDDEN.into_response();
    }
    let own_origin = hekatekey_identity::session_management::origin_of(issuer);
    // An admin client uses the same resolution as the token claim, plus the
    // issuer origin (`LoginStatusIframeEndpoint.preCheck`). A dynamic client
    // keeps every redirect origin: keycloak-js registers one that way.
    let allowed = if client.source == ClientSource::Admin {
        let mut resolved = hekatekey_identity::web_origin::resolve_web_origins(
            &client.metadata.redirect_uris,
            &policy.web_origins,
        );
        if let Some(own) = own_origin {
            if !resolved.iter().any(|item| item.eq_ignore_ascii_case(&own)) {
                resolved.push(own);
            }
        }
        resolved
            .iter()
            .any(|item| item.eq_ignore_ascii_case(origin))
    } else {
        let redirect_allowed = client
            .metadata
            .redirect_uris
            .iter()
            .filter_map(|uri| hekatekey_identity::session_management::origin_of(uri))
            .any(|allowed| allowed.eq_ignore_ascii_case(origin));
        let web_origin_allowed = policy
            .web_origins
            .iter()
            .filter(|allowed| allowed.as_str() != "+")
            .any(|allowed| allowed.eq_ignore_ascii_case(origin));
        own_origin
            .as_deref()
            .is_some_and(|own| own.eq_ignore_ascii_case(origin))
            || redirect_allowed
            || web_origin_allowed
    };
    if allowed {
        StatusCode::NO_CONTENT.into_response()
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

/// `GET …/login-status-iframe.html/session?sid=`: the `KEYCLOAK_SESSION`
/// value of the session a refresh family belongs to, for a token whose
/// `sid` is still that family. `404` for none. It reveals no more than the
/// ID token's `sid` does: a one-way hash of it.
pub(crate) async fn session_of(
    state: &HekatekeyState,
    org_id: Uuid,
    sid: Option<&str>,
) -> Response {
    let Some(family) = sid.and_then(|sid| Uuid::parse_str(sid).ok()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let session = match state.tokens.refresh.family_status(family).await {
        Ok(Some(status)) if status.family.org_id == org_id => status.family.session_id,
        Ok(_) => return StatusCode::NOT_FOUND.into_response(),
        Err(e) => return crate::internal_error("token family lookup", e).into_response(),
    };
    let mut response = axum::Json(serde_json::json!({
        "session": session_cookie_value(&self::sid(session)),
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cookie_is_the_iframes_hash_of_the_sid() {
        // base64url(SHA-384("abc")), the FIPS 180-2 test vector.
        assert_eq!(
            session_cookie_value("abc"),
            "ywB1P0WjXou1oD1pmsZQBycsMqsO3tFjGotgWkP_W-2AhgcroefMI1i67KE0yCWn"
        );
    }

    #[test]
    fn a_versioned_iframe_is_not_found() {
        assert_eq!(iframe(Some("version=abc")).status(), StatusCode::NOT_FOUND);
        let page = iframe(None);
        assert_eq!(page.status(), StatusCode::OK);
        let csp = page.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("frame-ancestors *"));
    }
}
