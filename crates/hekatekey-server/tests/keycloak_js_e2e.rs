//! keycloak-js's front channel under a realm, as Keycloak serves it:
//! `response_mode=fragment` (keycloak-js's default), the login status
//! iframe and its `/init` origin check, the third-party-cookie check,
//! `register()` (`…/registrations`, and `prompt=create`) and the
//! `clients-registrations/openid-connect` path of RFC 7591/7592.
//!
//! The HTTP tests need `HEKATEKEY_TEST_DATABASE_URL`. With the
//! `browser-tests` feature, [`browser`] runs the real keycloak-js 26.2.5
//! (vendored in `tests/fixtures/keycloak-js`, Apache 2.0) in headless
//! Chrome against the server.

use hekatekey_server::testing;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha384};
use testing::oidc::*;
use testing::{database, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

/// An owner of the organization with slug `realm`, and a confidential client.
async fn realm(app: &App, email: &str, realm: &str) -> (User, String, String) {
    let user = signup(app, email, realm).await;
    let response = user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": realm }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let (client_id, secret) = register(app, &user, web_client(REDIRECT)).await;
    (user, client_id, secret.unwrap())
}

fn fragment_params(url: &str) -> Vec<(String, String)> {
    let (_, fragment) = url.split_once('#').expect("a fragment");
    form_urlencoded::parse(fragment.as_bytes())
        .into_owned()
        .collect()
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn claims(jwt: &str) -> Value {
    let payload = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

// req: keycloak-js-response-mode-fragment, keycloak-js-session-state
#[tokio::test(flavor = "multi_thread")]
async fn the_code_comes_back_in_the_fragment_with_the_sid_as_session_state() {
    let Some(db) = database("kcjs_fragment").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (user, client_id, secret) = realm(&app, "ada@example.com", "acme").await;
    let base = app.url("/realms/acme");

    // Discovery advertises Keycloak's response modes
    // (`OIDCWellKnownProvider.java:83`).
    let discovery: Value = reqwest::get(format!("{base}/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        discovery["response_modes_supported"],
        json!([
            "query",
            "fragment",
            "form_post",
            "query.jwt",
            "fragment.jwt",
            "form_post.jwt",
            "jwt"
        ])
    );

    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT)
        .set("scope", "openid profile")
        .set("response_mode", "fragment")
        .set("state", "st-1");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let (landing, query) = browser.approve(&consent).await.client();
    assert!(query.is_empty(), "nothing in the query: {landing}");
    assert!(landing.starts_with(&format!("{REDIRECT}#")), "{landing}");
    let params = fragment_params(&landing);
    assert_eq!(param(&params, "state"), Some("st-1"));
    assert_eq!(param(&params, "iss"), Some(base.as_str()));
    let code = param(&params, "code").expect("a code");
    let session_state = param(&params, "session_state").expect("a session_state");

    let response = reqwest::Client::new()
        .post(format!("{base}/protocol/openid-connect/token"))
        .basic_auth(&client_id, Some(&secret))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let tokens: Value = response.json().await.unwrap();
    // Keycloak's `session_state` is the session's id, the ID token's `sid`.
    assert_eq!(tokens["session_state"], session_state);
    assert_eq!(
        claims(tokens["id_token"].as_str().unwrap())["sid"],
        session_state
    );
    // keycloak-js posts the access token's `sid` and hashes it. That sid is
    // the session, so the hash is the `KEYCLOAK_SESSION` cookie.
    let access = claims(tokens["access_token"].as_str().unwrap());
    assert_eq!(access["sid"], session_state);
    let iframe = format!("{base}/protocol/openid-connect/login-status-iframe.html");
    let unknown = reqwest::get(format!("{iframe}/session?sid={}", uuid::Uuid::nil()))
        .await
        .unwrap();
    assert_eq!(unknown.status().as_u16(), 404);

    // A fragment error carries the error in the fragment too.
    let refused = Browser::new(&app)
        .open(
            &Authorize::new(&client_id, REDIRECT)
                .set("response_mode", "fragment")
                .set("prompt", "none")
                .set("state", "st-2")
                .url(&base)
                .replace("/oauth/authorize?", "/protocol/openid-connect/auth?"),
        )
        .await;
    let (landing, _) = refused.client();
    let params = fragment_params(&landing);
    assert_eq!(param(&params, "error"), Some("login_required"));
    assert_eq!(param(&params, "state"), Some("st-2"));
    db.cleanup().await;
}

// req: keycloak-js-login-status-iframe, keycloak-js-3p-cookies
#[tokio::test(flavor = "multi_thread")]
async fn the_login_status_iframe_and_its_origin_check_are_keycloaks() {
    let Some(db) = database("kcjs_iframe").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (_user, client_id, _) = realm(&app, "ada@example.com", "acme").await;
    let oidc = app.url("/realms/acme/protocol/openid-connect");
    let http = reqwest::Client::new();

    // The page any site may frame (`IframeUtil.returnIframe`).
    let page = http
        .get(format!("{oidc}/login-status-iframe.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(page.status().as_u16(), 200);
    let csp = page.headers()["content-security-policy"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(csp.contains("frame-ancestors *"), "{csp}");
    assert_eq!(page.headers()["cache-control"], "no-cache");
    let body = page.text().await.unwrap();
    assert!(body.contains("KEYCLOAK_SESSION") && body.contains("SHA-384"));
    let versioned = http
        .get(format!("{oidc}/login-status-iframe.html?version=abc"))
        .send()
        .await
        .unwrap();
    assert_eq!(versioned.status().as_u16(), 404);
    let posted = http
        .post(format!("{oidc}/login-status-iframe.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status().as_u16(), 405);
    // Hekatekey's own iframe path is not served under the realm.
    let hekatekey = http
        .get(app.url("/realms/acme/oauth/check_session"))
        .send()
        .await
        .unwrap();
    assert_eq!(hekatekey.status().as_u16(), 404);

    // `/init`: 204 for a resolved web origin or the server's own origin,
    // else 403 (`LoginStatusIframeEndpoint.preCheck`). This client has no
    // `webOrigins`, so `+` is absent and the redirect origin is not allowed.
    let init = |client: &str, origin: &str| {
        let url = format!(
            "{oidc}/login-status-iframe.html/init?{}",
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs([("client_id", client), ("origin", origin)])
                .finish()
        );
        let http = http.clone();
        async move { http.get(url).send().await.unwrap().status().as_u16() }
    };
    assert_eq!(init(&client_id, "https://app.example.test").await, 403);
    assert_eq!(init(&client_id, "https://evil.example.test").await, 403);
    assert_eq!(init("wsc_unknown", "https://app.example.test").await, 403);
    assert_eq!(
        init(&client_id, app.base.trim_end_matches('/')).await,
        204,
        "the server's own origin"
    );
    let missing = http
        .get(format!("{oidc}/login-status-iframe.html/init"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status().as_u16(), 403);

    // The third-party-cookie check (`ThirdPartyCookiesIframeEndpoint`).
    for (step, marker) in [
        ("step1.html", "KEYCLOAK_3P_COOKIE=supported"),
        ("step2.html", "\"supported\" : \"unsupported\""),
    ] {
        let page = http
            .get(format!("{oidc}/3p-cookies/{step}"))
            .send()
            .await
            .unwrap();
        assert_eq!(page.status().as_u16(), 200, "{step}");
        assert!(page.text().await.unwrap().contains(marker), "{step}");
    }
    let unknown = http
        .get(format!("{oidc}/3p-cookies/step3.html"))
        .send()
        .await
        .unwrap();
    assert_eq!(unknown.status().as_u16(), 404);
    db.cleanup().await;
}

// req: keycloak-js-session-cookie
#[tokio::test(flavor = "multi_thread")]
async fn signing_in_sets_the_keycloak_session_cookie_the_iframe_reads() {
    let Some(db) = database("kcjs_cookie").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (user, client_id, _) = realm(&app, "ada@example.com", "acme").await;
    let base = app.url("/realms/acme");
    let jar = std::sync::Arc::new(reqwest::cookie::Jar::default());
    let browser = Browser {
        http: reqwest::Client::builder()
            .cookie_provider(jar.clone())
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap(),
        ..Browser::new(&app)
    };
    let url = Authorize::new(&client_id, REDIRECT)
        .set("response_mode", "fragment")
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    let sid = fragment_params(&landing.client().0)
        .into_iter()
        .find(|(k, _)| k == "session_state")
        .unwrap()
        .1;
    use reqwest::cookie::CookieStore;
    let cookies = jar
        .cookies(&base.parse().unwrap())
        .expect("cookies")
        .to_str()
        .unwrap()
        .to_string();
    let cookie = cookies
        .split("; ")
        .find_map(|c| c.strip_prefix("KEYCLOAK_SESSION="))
        .expect("a KEYCLOAK_SESSION cookie");
    assert_eq!(
        cookie,
        URL_SAFE_NO_PAD.encode(Sha384::digest(sid.as_bytes()))
    );
    db.cleanup().await;
}

// req: keycloak-js-register, oidc-prompt-create
#[tokio::test(flavor = "multi_thread")]
async fn registration_is_refused_as_keycloak_refuses_it_without_self_registration() {
    let Some(db) = database("kcjs_register").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (_user, client_id, _) = realm(&app, "ada@example.com", "acme").await;
    let base = app.url("/realms/acme");
    let browser = Browser::new(&app);

    // keycloak-js's register(): `…/registrations` with the login request.
    let url = Authorize::new(&client_id, REDIRECT).url(&base).replace(
        "/oauth/authorize?",
        "/protocol/openid-connect/registrations?",
    );
    let page = browser.open(&url).await.page();
    assert_eq!(page.status, 400);
    assert!(
        page.body.contains("Registration is not allowed"),
        "{}",
        page.body
    );

    // prompt=create on the authorization endpoint: the same page, not a
    // redirect to the client (`AuthorizationEndpoint.java:248-251`).
    let url = Authorize::new(&client_id, REDIRECT)
        .set("prompt", "create")
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let page = browser.open(&url).await.page();
    assert_eq!(page.status, 400);
    assert!(
        page.body.contains("Registration is not allowed"),
        "{}",
        page.body
    );
    db.cleanup().await;
}

// req: keycloak-clients-registrations
#[tokio::test(flavor = "multi_thread")]
async fn dynamic_registration_is_served_at_keycloaks_path() {
    let Some(db) = database("kcjs_dcr").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (user, _, _) = realm(&app, "ada@example.com", "acme").await;
    let base = app.url("/realms/acme");
    let endpoint = format!("{base}/clients-registrations/openid-connect");
    let token: Value = user
        .api
        .post(app.url(&format!(
            "/admin/organizations/{}/initial-access-tokens",
            user.org
        )))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = token["token"].as_str().expect("an initial access token");

    let discovery: Value = reqwest::get(format!("{base}/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    if !discovery["registration_endpoint"].is_null() {
        assert_eq!(discovery["registration_endpoint"], endpoint);
    }

    let http = reqwest::Client::new();
    let response = http
        .post(&endpoint)
        .bearer_auth(token)
        .json(&json!({
            "client_name": "Keycloak-registered",
            "redirect_uris": [REDIRECT],
        }))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let created: Value = response.json().await.unwrap();
    assert_eq!(status, 201, "{created}");
    let client_id = created["client_id"].as_str().unwrap();
    assert_eq!(
        created["registration_client_uri"],
        format!("{endpoint}/{client_id}")
    );
    let read = http
        .get(created["registration_client_uri"].as_str().unwrap())
        .bearer_auth(created["registration_access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    let status = read.status().as_u16();
    let body = read.text().await.unwrap();
    assert_eq!(status, 200, "{body}");
    // Another realm registers no client of this one, nor configures it.
    realm(&app, "bob@example.com", "globex").await;
    let elsewhere = app.url("/realms/globex/clients-registrations/openid-connect");
    let response = http
        .post(&elsewhere)
        .bearer_auth(token)
        .json(&json!({ "redirect_uris": [REDIRECT] }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
    let response = http
        .get(format!("{elsewhere}/{client_id}"))
        .bearer_auth(created["registration_access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 401);
    // Hekatekey's path is not served under the realm: one URL per endpoint.
    let hekatekey = http
        .post(format!("{base}/oauth/register"))
        .bearer_auth(token)
        .json(&json!({ "redirect_uris": [REDIRECT] }))
        .send()
        .await
        .unwrap();
    assert_eq!(hekatekey.status().as_u16(), 404);
    db.cleanup().await;
}

/// The real keycloak-js in headless Chrome.
#[cfg(feature = "browser-tests")]
mod browser {
    use super::*;

    use std::time::Duration;

    use axum::http::header;
    use axum::response::{Html, IntoResponse};
    use chromiumoxide::browser::{Browser as Chromium, BrowserConfig};
    use futures_util::StreamExt;

    const KEYCLOAK_JS: &str = include_str!("fixtures/keycloak-js/keycloak.js");
    const DEPRECATIONS_JS: &str = include_str!("fixtures/keycloak-js/deprecations.js");

    /// An application page using keycloak-js with its defaults
    /// (`responseMode: 'fragment'`, `checkLoginIframe: true`), on its own
    /// loopback origin.
    /// What the page reported to `POST /events` (keycloak-js's callbacks:
    /// the page itself may be gone by the time the test looks).
    type Events = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

    async fn spa(
        server: &str,
        client_id_slot: std::sync::Arc<std::sync::OnceLock<String>>,
        events: Events,
    ) -> u16 {
        let server = server.trim_end_matches('/').to_string();
        let js = |body: &'static str| {
            move || async move { ([(header::CONTENT_TYPE, "text/javascript")], body).into_response() }
        };
        let app = axum::Router::new()
            .route(
                "/events",
                axum::routing::post(move |body: String| {
                    let events = events.clone();
                    async move {
                        events.lock().unwrap().push(body);
                    }
                }),
            )
            .route("/js/keycloak.js", axum::routing::get(js(KEYCLOAK_JS)))
            .route("/js/deprecations.js", axum::routing::get(js(DEPRECATIONS_JS)))
            .route(
                "/app",
                axum::routing::get(move || {
                    let server = server.clone();
                    let client_id = client_id_slot.get().cloned().unwrap_or_default();
                    async move {
                        Html(format!(
                            r#"<!doctype html><title>spa</title><pre id="out">loading</pre>
<script type="module">
// Every request keycloak-js makes, for the failure message.
const send = window.fetch;
window.requests = [];
window.fetch = async (...args) => {{
  try {{
    const response = await send(...args);
    window.requests.push(`${{args[0]}} ${{response.status}}`);
    return response;
  }} catch (e) {{
    window.requests.push(`${{args[0]}} ${{e}}`);
    throw e;
  }}
}};
import Keycloak from "/js/keycloak.js";
const kc = new Keycloak({{ url: "{server}", realm: "acme", clientId: "{client_id}" }});
window.kc = kc;
kc.onAuthLogout = () => navigator.sendBeacon("/events", "logout");
kc.init({{ onLoad: "login-required", pkceMethod: "S256", checkLoginIframeInterval: 1 }})
  .then((ok) => {{ document.getElementById("out").textContent = ok ? "authenticated" : "anonymous"; }},
        (e) => {{ document.getElementById("out").textContent = "error " + e; }});
</script>"#
                        ))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        port
    }

    /// `script`'s value; `null` while a navigation replaces the page.
    async fn eval(page: &chromiumoxide::Page, script: &str) -> Value {
        match page.evaluate(script).await {
            Ok(result) => result.into_value().unwrap_or(Value::Null),
            Err(_) => Value::Null,
        }
    }

    async fn wait_for(page: &chromiumoxide::Page, script: &str, what: &str) -> Value {
        for _ in 0..150 {
            let value = eval(page, script).await;
            if value.as_bool() == Some(true) {
                return value;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let out = eval(
            page,
            "(document.body ? document.body.innerText : '') + ' ' + JSON.stringify(window.requests || [])",
        )
        .await;
        let url = page.url().await.unwrap().unwrap_or_default();
        panic!("timed out waiting for {what} at {url}: {out}");
    }

    // req: keycloak-js-response-mode-fragment, keycloak-js-login-status-iframe
    #[tokio::test(flavor = "multi_thread")]
    async fn keycloak_js_signs_in_watches_the_session_and_sees_the_logout() {
        let Some(db) = database("kcjs_browser").await else {
            return;
        };
        let app = spawn(&db, json!({})).await;
        let (user, _, _) = realm(&app, "ada@example.com", "acme").await;
        let slot = std::sync::Arc::new(std::sync::OnceLock::new());
        let events = Events::default();
        let port = spa(&app.base, slot.clone(), events.clone()).await;
        let spa_url = format!("http://127.0.0.1:{port}/app");
        let (client_id, _) = register(
            &app,
            &user,
            json!({
                "client_name": "Keycloak SPA",
                "application_type": "native",
                "token_endpoint_auth_method": "none",
                "redirect_uris": [spa_url],
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "scope": "openid profile",
            }),
        )
        .await;
        make_operator(&app, &user).await;
        let policy = user
            .api
            .put(app.url(&format!("/admin/oauth-clients/{client_id}/policy")))
            .json(&json!({ "webOrigins": ["+"] }))
            .send()
            .await
            .unwrap();
        assert_eq!(policy.status().as_u16(), 200);
        slot.set(client_id.clone()).unwrap();

        let profile = std::env::temp_dir().join(format!("hekatekey-kcjs-{}", uuid::Uuid::new_v4()));
        let mut config = BrowserConfig::builder()
            .user_data_dir(&profile)
            .request_timeout(Duration::from_secs(30));
        if let Ok(path) = std::env::var("CHROME") {
            config = config.chrome_executable(path);
        }
        let (mut chrome, mut handler) = Chromium::launch(config.build().unwrap())
            .await
            .expect("launch Chrome (install it, or set CHROME)");
        tokio::spawn(async move { while handler.next().await.is_some() {} });
        let page = chrome.new_page(spa_url.as_str()).await.unwrap();

        // login-required: keycloak-js sends the browser to the realm.
        wait_for(
            &page,
            "!!document.querySelector('input[name=email]')",
            "the sign-in page",
        )
        .await;
        let url = page.url().await.unwrap().unwrap_or_default();
        assert!(url.contains("/realms/acme/"), "{url}");
        for (selector, value) in [
            ("input[name=email]", user.email.as_str()),
            ("input[name=password]", PASSWORD),
        ] {
            page.find_element(selector)
                .await
                .unwrap()
                .click()
                .await
                .unwrap()
                .type_str(value)
                .await
                .unwrap();
        }
        page.find_element("button#login-submit")
            .await
            .unwrap()
            .click()
            .await
            .unwrap();
        wait_for(
            &page,
            "!!document.querySelector('button#consent-approve')",
            "the consent page",
        )
        .await;
        page.find_element("button#consent-approve")
            .await
            .unwrap()
            .click()
            .await
            .unwrap();

        // Back with the code in the fragment; keycloak-js exchanges it.
        wait_for(
            &page,
            "document.getElementById('out')?.textContent === 'authenticated'",
            "keycloak-js to authenticate",
        )
        .await;
        assert_eq!(eval(&page, "kc.responseMode").await, "fragment");
        assert_eq!(
            eval(&page, "location.hash").await,
            "",
            "the fragment is consumed"
        );
        assert_eq!(eval(&page, "kc.subject").await, user.user_id.as_str());
        let sid = eval(&page, "kc.sessionId").await;
        assert!(sid.as_str().is_some_and(|s| !s.is_empty()), "{sid}");
        // register(): Keycloak's registrations URL.
        let register = eval(&page, "kc.createRegisterUrl()").await;
        assert!(
            register.as_str().is_some_and(|url| url
                .starts_with(&app.url("/realms/acme/protocol/openid-connect/registrations?"))),
            "{register}"
        );
        // The login status iframe is framed and keeps answering
        // "unchanged": keycloak-js keeps the session.
        wait_for(
            &page,
            "[...document.querySelectorAll('iframe')].some(f => f.src.endsWith('/realms/acme/protocol/openid-connect/login-status-iframe.html'))",
            "the login status iframe",
        )
        .await;
        tokio::time::sleep(Duration::from_millis(3500)).await;
        assert!(events.lock().unwrap().is_empty());
        assert_eq!(eval(&page, "kc.authenticated").await, true);
        // A refresh through the realm's token endpoint.
        assert_eq!(
            eval(&page, "kc.updateToken(-1).then(() => true, () => false)").await,
            true
        );

        // Signed out in another tab: the iframe reports "changed".
        let other = chrome
            .new_page(app.url("/oauth/logout").as_str())
            .await
            .unwrap();
        wait_for(
            &other,
            "!!document.querySelector('button#logout-confirm')",
            "the logout page",
        )
        .await;
        other
            .find_element("button#logout-confirm")
            .await
            .unwrap()
            .click()
            .await
            .unwrap();
        wait_for(
            &other,
            "!!document.querySelector('#logged-out')",
            "the logged-out page",
        )
        .await;
        for _ in 0..100 {
            if !events.lock().unwrap().is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert_eq!(*events.lock().unwrap(), ["logout"], "onAuthLogout");

        let _ = chrome.close().await;
        let _ = chrome.wait().await;
        let _ = std::fs::remove_dir_all(&profile);
        db.cleanup().await;
    }
}
