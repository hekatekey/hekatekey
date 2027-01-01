//! OpenID Connect Session Management 1.0 (see
//! `hekatekey_identity::session_management` for the computation):
//!
//! - every successful authentication response carries `session_state`
//!   ([`authorization_session_state`]) and sets the OP browser state cookie
//!   ([`browser_state_cookie`]); signing out clears it
//!   ([`clear_browser_state_cookie`]), so the state changes with every
//!   sign-in and sign-out;
//! - `GET /oauth/check_session` is the OP iframe (`check_session_iframe`):
//!   a page RPs frame (`frame-ancestors *`, its only difference from every
//!   other page) whose one script answers each `postMessage` of
//!   `client_id + " " + session_state` with `unchanged`, `changed` or
//!   `error`. It answers `error` to a malformed message and to any origin
//!   that is not one of the client's registered redirect origins (§3.2, §6),
//!   which it reads from `GET /oauth/check_session/origins`.
//!
//! The cookie is readable by script (the iframe computes with it), holds
//! only a one-way hash of the session id, and is `SameSite=None; Secure`
//! behind https (the iframe runs in the RP's site; without it, browsers
//! would not show it the cookie) — `SameSite=Lax` on a plain-http
//! development issuer, where `None` is not allowed.

use axum::extract::{Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::cimd::is_metadata_document_client_id;
use hekatekey_identity::oauth_client::ApplicationType;
use hekatekey_identity::session_management::{
    new_salt, op_browser_state, origin_of, session_state, OP_BROWSER_STATE_COOKIE,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::auth::login_hardening::ClientContext;
use crate::auth::{AuthConfig, HekatekeyState};

fn cookie_attributes(config: &AuthConfig) -> &'static str {
    if config.secure_cookies {
        "; SameSite=None; Secure"
    } else {
        "; SameSite=Lax"
    }
}

/// `Set-Cookie` for the OP browser state of `session_id`.
pub fn browser_state_cookie(
    config: &AuthConfig,
    session_id: Uuid,
    lasting: Option<chrono::Duration>,
) -> Option<HeaderValue> {
    HeaderValue::from_str(&format!(
        "{OP_BROWSER_STATE_COOKIE}={}; Path=/{}{}",
        op_browser_state(session_id),
        crate::auth::max_age(lasting),
        cookie_attributes(config)
    ))
    .ok()
}

/// `Set-Cookie` removing the OP browser state (signed out).
pub fn clear_browser_state_cookie(config: &AuthConfig) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{OP_BROWSER_STATE_COOKIE}=; Path=/; Max-Age=0{}",
        cookie_attributes(config)
    ))
    .expect("a static cookie")
}

/// `session_state` for a successful authentication response of
/// `client_id` at `redirect_uri` in `session_id` (§2). `None` for a
/// redirect URI without a web origin (a native app's private-use scheme).
pub fn authorization_session_state(
    client_id: &str,
    redirect_uri: &str,
    session_id: Uuid,
) -> Option<String> {
    let origin = origin_of(redirect_uri)?;
    Some(session_state(
        client_id,
        &origin,
        &op_browser_state(session_id),
        &new_salt(),
    ))
}

/// The OP iframe's script. `ORIGINS` is replaced by the origins route.
const CHECK_SESSION_SCRIPT: &str = r#"(function () {
  "use strict";
  var K = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ];
  function rotr(x, n) { return (x >>> n) | (x << (32 - n)); }
  function sha256(text) {
    var bytes = unescape(encodeURIComponent(text));
    var length = bytes.length;
    var words = [];
    var i;
    for (i = 0; i < length; i++) {
      words[i >> 2] |= (bytes.charCodeAt(i) & 0xff) << (24 - (i % 4) * 8);
    }
    words[length >> 2] |= 0x80 << (24 - (length % 4) * 8);
    var total = (((length + 8) >> 6) + 1) * 16;
    for (i = 0; i < total; i++) { words[i] = words[i] | 0; }
    words[total - 1] = length * 8;
    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    for (var block = 0; block < total; block += 16) {
      var w = words.slice(block, block + 16);
      var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
      for (var t = 0; t < 64; t++) {
        if (t >= 16) {
          var s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >>> 3);
          var s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >>> 10);
          w[t] = (w[t - 16] + s0 + w[t - 7] + s1) | 0;
        }
        var t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[t] + w[t]) | 0;
        var t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
      }
      H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
      H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
    }
    var hex = "";
    for (i = 0; i < 8; i++) { hex += ("00000000" + (H[i] >>> 0).toString(16)).slice(-8); }
    return hex;
  }
  function browserState() {
    var parts = document.cookie ? document.cookie.split("; ") : [];
    for (var i = 0; i < parts.length; i++) {
      var at = parts[i].indexOf("=");
      if (parts[i].substring(0, at) === "OPBS_COOKIE") { return parts[i].substring(at + 1); }
    }
    return "";
  }
  var known = Object.create(null);
  function originsOf(clientId, done) {
    if (Object.prototype.hasOwnProperty.call(known, clientId)) { done(known[clientId]); return; }
    var request = new XMLHttpRequest();
    request.open("GET", document.body.getAttribute("data-origins") + "?client_id=" + encodeURIComponent(clientId));
    request.onload = function () {
      var origins = [];
      try { origins = JSON.parse(request.responseText).origins || []; } catch (ignored) { origins = []; }
      known[clientId] = origins;
      done(origins);
    };
    request.onerror = function () { done([]); };
    request.send();
  }
  function allowed(origins, origin) {
    for (var i = 0; i < origins.length; i++) {
      var o = origins[i];
      if (o === origin) { return true; }
      if (o.slice(-2) === ":*" && (origin === o.slice(0, -2) || (origin.indexOf(o.slice(0, -1)) === 0 && /^[0-9]+$/.test(origin.slice(o.length - 1))))) { return true; }
    }
    return false;
  }
  window.addEventListener("message", function (event) {
    var source = event.source, origin = event.origin;
    if (!source || typeof event.data !== "string") { return; }
    var data = event.data;
    var space = data.lastIndexOf(" ");
    var clientId = space > 0 ? data.substring(0, space) : "";
    var state = space > 0 ? data.substring(space + 1) : "";
    var dot = state.lastIndexOf(".");
    var salt = dot >= 0 ? state.substring(dot + 1) : "";
    if (!clientId || !salt) { source.postMessage("error", origin); return; }
    originsOf(clientId, function (origins) {
      if (!allowed(origins, origin)) { source.postMessage("error", origin); return; }
      var expected = sha256(clientId + " " + origin + " " + browserState() + " " + salt) + "." + salt;
      source.postMessage(expected === state ? "unchanged" : "changed", origin);
    });
  }, false);
})();"#;

/// The OP iframe (`check_session_iframe`, Session Management §3.2).
#[utoipa::path(get, path = "/oauth/check_session", security(()), tag = "oauth",
    responses((status = 200, description = "The OP iframe page (text/html)")))]
pub async fn check_session_iframe(State(state): State<HekatekeyState>) -> Response {
    let base = crate::ui::render::base_path(&state).await;
    let nonce = crate::oauth::interaction::random_token();
    let script = CHECK_SESSION_SCRIPT.replace("OPBS_COOKIE", OP_BROWSER_STATE_COOKIE);
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"robots\" content=\"noindex\">\
         <title>check_session</title></head><body data-origins=\"{base}/oauth/check_session/origins\">\
         <script nonce=\"{nonce}\">{script}</script></body></html>"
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
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[derive(Deserialize)]
pub struct OriginsQuery {
    pub client_id: String,
}

/// The origins the OP iframe accepts messages from for a client.
#[derive(Serialize, ToSchema)]
pub struct CheckSessionOrigins {
    /// The web origins of the client's redirect URIs (`http://127.0.0.1:*`
    /// for a loopback redirect URI, which matches any port). Empty for an
    /// unknown client.
    pub origins: Vec<String>,
}

/// The organization bound to this request via an active realm or custom domain
/// `Host` header.
async fn scoped_org(
    state: &HekatekeyState,
    headers: &HeaderMap,
) -> Result<Option<Uuid>, crate::ApiError> {
    if let Some(realm) = crate::keycloak::current() {
        return Ok(Some(realm.org_id));
    }
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return Ok(None);
    };
    Ok(state.settings().await?.org_for_host(host))
}

/// The redirect origins of a client, for the OP iframe.
#[utoipa::path(get, path = "/oauth/check_session/origins", security(()), tag = "oauth",
    params(("client_id" = String, Query, description = "The client")),
    responses((status = 200, description = "The client's redirect origins", body = CheckSessionOrigins)))]
pub async fn check_session_origins(
    State(state): State<HekatekeyState>,
    context: ClientContext,
    headers: HeaderMap,
    Query(query): Query<OriginsQuery>,
) -> Response {
    if let Some(limited) = crate::auth::login_hardening::enforce_oauth_rate_limit(
        &state,
        "check-session-origins",
        &context,
    )
    .await
    {
        return limited;
    }
    let org_id = match scoped_org(&state, &headers).await {
        Ok(org_id) => org_id,
        Err(e) => return e.into_response(),
    };
    let resolved_id = match crate::keycloak::client_ids::resolve(&query.client_id).await {
        Ok(id) => id,
        Err(e) => {
            tracing::error!(error = %e, "failed to resolve client id for check_session_origins");
            return crate::ApiError::new(
                StatusCode::INTERNAL_SERVER_ERROR,
                "failed to resolve client",
            )
            .into_response();
        }
    };
    let client = if let Some(resolved) = resolved_id {
        crate::clients::lookup_client(&state, &resolved, org_id)
            .await
            .ok()
    } else if is_metadata_document_client_id(&query.client_id) {
        let settings = match org_id {
            Some(org) => state.org_settings(org).await,
            None => state.global_settings().await,
        };
        match settings {
            Ok(settings) => {
                let policy = crate::clients::self_registration_policy(&settings, None);
                state
                    .oauth
                    .documents
                    .resolve_cached(
                        &settings.clients,
                        &policy,
                        &settings.clients.metadata_document_domains,
                        &query.client_id,
                    )
                    .ok()
                    .flatten()
            }
            Err(_) => None,
        }
    } else {
        crate::clients::lookup_client(&state, &query.client_id, org_id)
            .await
            .ok()
    };
    let origins = match client {
        Some(client) => redirect_origins(
            &client.metadata.redirect_uris,
            client.metadata.application_type() == ApplicationType::Native,
        ),
        None => Vec::new(),
    };
    let mut response = Json(CheckSessionOrigins { origins }).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Web origins of `redirect_uris`: for native apps, a loopback IP literal
/// without a port matches any port (RFC 8252 §7.3), as `scheme://ip:*`.
fn redirect_origins(redirect_uris: &[String], native_loopback_any_port: bool) -> Vec<String> {
    let mut origins: Vec<String> = Vec::new();
    for uri in redirect_uris {
        let Some(origin) = origin_of(uri) else {
            continue;
        };
        let loopback_any_port = native_loopback_any_port
            && url::Url::parse(uri).is_ok_and(|url| {
                let loopback = match url.host() {
                    Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                    Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                    _ => false,
                };
                url.scheme() == "http" && url.port().is_none() && loopback
            });
        let origin = if loopback_any_port {
            format!("{origin}:*")
        } else {
            origin
        };
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    origins
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_redirects_match_any_port_for_native_and_exact_for_web() {
        let uris = [
            "https://rp.example/cb".into(),
            "https://rp.example/other".into(),
            "http://127.0.0.1/cb".into(),
            "http://127.0.0.1:8000/cb".into(),
            "com.example.app:/cb".into(),
        ];
        assert_eq!(
            redirect_origins(&uris, true),
            vec![
                "https://rp.example",
                "http://127.0.0.1:*",
                "http://127.0.0.1:8000"
            ]
        );
        assert_eq!(
            redirect_origins(&uris, false),
            vec![
                "https://rp.example",
                "http://127.0.0.1",
                "http://127.0.0.1:8000"
            ]
        );
    }

    #[test]
    fn the_browser_state_cookie_is_script_readable_and_cross_site_behind_https() {
        let mut config = AuthConfig {
            secure_cookies: true,
            ..AuthConfig::default()
        };
        let session = Uuid::now_v7();
        let cookie = browser_state_cookie(&config, session, None).unwrap();
        let text = cookie.to_str().unwrap();
        assert!(text.starts_with(&format!(
            "{OP_BROWSER_STATE_COOKIE}={}",
            op_browser_state(session)
        )));
        assert!(!text.contains("HttpOnly"));
        assert!(text.contains("SameSite=None; Secure"));
        config.secure_cookies = false;
        assert!(clear_browser_state_cookie(&config)
            .to_str()
            .unwrap()
            .contains("Max-Age=0; SameSite=Lax"));
    }
}
