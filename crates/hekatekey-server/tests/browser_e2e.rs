//! The hosted pages in a real browser: headless Chrome (through the
//! DevTools protocol) signs in, answers the second factor, picks an
//! organization, consents or declines, and lands on a client's loopback
//! callback — with the pages' real CSS, CSP and the `form_post` script.
//! Every page it sees is saved to `target/ui-screenshots/`.
//!
//! Needs the `browser-tests` feature, a Chrome or Chromium on the machine
//! (found where chromiumoxide looks; set `CHROME` to override) and
//! `HEKATEKEY_TEST_DATABASE_URL`:
//!
//! ```sh
//! HEKATEKEY_TEST_DATABASE_URL=postgres://localhost/hekatekey_test \
//!   cargo test -p hekatekey-server --features browser-tests --test browser_e2e
//! ```

use hekatekey_server::testing;

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Query, RawForm};
use axum::response::Html;
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::emulation::MediaFeature;
use chromiumoxide::error::CdpError;
use chromiumoxide::page::ScreenshotParams;
use chromiumoxide::Page;
use futures_util::StreamExt;
use serde_json::{json, Value};
use testing::oidc::{
    decode_jwt, make_operator, pkce, register, set_policy, signup, User, PASSWORD,
};
use testing::{isolated_pool, spawn, App};

// ── harness ──────────────────────────────────────────────────────────────

/// Where screenshots go: `<workspace>/target/ui-screenshots/`.
fn screenshot_dir() -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/ui-screenshots");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A headless Chrome of its own (its own profile: its own cookies).
struct Chrome {
    browser: Browser,
    page: Page,
    _profile: tempdir::Dir,
}

mod tempdir {
    /// A directory removed on drop.
    pub struct Dir(pub std::path::PathBuf);
    impl Dir {
        pub fn new(label: &str) -> Dir {
            let path = std::env::temp_dir().join(format!(
                "hekatekey-browser-{label}-{}",
                uuid::Uuid::new_v4()
            ));
            std::fs::create_dir_all(&path).unwrap();
            Dir(path)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

impl Chrome {
    async fn launch(label: &str) -> Chrome {
        let profile = tempdir::Dir::new(label);
        let mut config = BrowserConfig::builder()
            .window_size(1100, 900)
            .user_data_dir(&profile.0)
            .request_timeout(Duration::from_secs(30));
        if let Ok(path) = std::env::var("CHROME") {
            config = config.chrome_executable(path);
        }
        let (browser, mut handler) = Browser::launch(config.build().unwrap())
            .await
            .expect("launch Chrome (install it, or set CHROME)");
        tokio::spawn(async move { while handler.next().await.is_some() {} });
        let page = browser.new_page("about:blank").await.unwrap();
        page.emulate_media_features(vec![MediaFeature {
            name: "prefers-color-scheme".into(),
            value: "light".into(),
        }])
        .await
        .unwrap();
        Chrome {
            browser,
            page,
            _profile: profile,
        }
    }

    async fn goto(&self, url: &str) {
        self.page.goto(url).await.unwrap();
        self.page.wait_for_navigation().await.unwrap();
    }

    async fn url(&self) -> String {
        self.page.url().await.unwrap().unwrap_or_default()
    }

    /// Wait until the current URL satisfies `done`.
    async fn wait_for_url(&self, done: impl Fn(&str) -> bool) -> String {
        for _ in 0..100 {
            let url = self.url().await;
            if done(&url) {
                return url;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("timed out; still at {}", self.url().await);
    }

    /// Whether `selector` appears within a few seconds (a click's
    /// navigation may still be under way).
    async fn has(&self, selector: &str) -> bool {
        for _ in 0..50 {
            if self.page.find_element(selector).await.is_ok() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }

    /// Render with the light or dark color scheme.
    async fn color_scheme(&self, scheme: &str) {
        self.page
            .emulate_media_features(vec![MediaFeature {
                name: "prefers-color-scheme".into(),
                value: scheme.into(),
            }])
            .await
            .unwrap();
    }

    /// Repeat `step` until it succeeds. A navigation can replace the document
    /// between finding an element and reaching it; Chrome then answers that
    /// the node is gone, and it has to be found again.
    async fn settled<T, F: Future<Output = Result<T, CdpError>>>(
        &self,
        what: &str,
        step: impl Fn() -> F,
    ) -> T {
        let mut attempts = 0;
        loop {
            match step().await {
                Ok(done) => return done,
                Err(e) if attempts == 50 => panic!("{what}: {e}"),
                Err(_) => attempts += 1,
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn text(&self, selector: &str) -> String {
        self.settled(selector, || async {
            self.page.find_element(selector).await?.inner_text().await
        })
        .await
        .unwrap_or_default()
    }

    async fn attribute(&self, selector: &str, name: &str) -> Option<String> {
        self.settled(selector, || async {
            self.page
                .find_element(selector)
                .await?
                .attribute(name)
                .await
        })
        .await
    }

    async fn count(&self, selector: &str) -> usize {
        self.settled(selector, || self.page.find_elements(selector))
            .await
            .len()
    }

    /// Click `selector` on the current document.
    async fn press(&self, selector: &str) -> chromiumoxide::Element {
        self.settled(selector, || async {
            let element = self.page.find_element(selector).await?;
            element.click().await?;
            Ok(element)
        })
        .await
    }

    async fn fill(&self, selector: &str, value: &str) {
        let field = self.press(selector).await;
        // Clear what the page prefilled (the email after a failed sign-in).
        self.page
            .evaluate(format!(
                "document.querySelector({}).value = ''",
                serde_json::to_string(selector).unwrap()
            ))
            .await
            .unwrap();
        field.type_str(value).await.unwrap();
    }

    async fn click(&self, selector: &str) {
        self.press(selector).await;
        // Let the navigation the click started finish.
        let _ =
            tokio::time::timeout(Duration::from_secs(10), self.page.wait_for_navigation()).await;
    }

    /// Wait until the current document is loaded and laid out: its URL is
    /// known before that.
    async fn drawn(&self) {
        const DRAWN: &str = "document.readyState === 'complete' && \
            document.body.getBoundingClientRect().width > 0 && \
            document.body.getBoundingClientRect().height > 0";
        let ready = async {
            loop {
                // Fails while one document takes the place of another.
                let drawn = self.page.evaluate(DRAWN).await;
                if drawn.is_ok_and(|drawn| drawn.into_value().unwrap_or(false)) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        if tokio::time::timeout(Duration::from_secs(30), ready)
            .await
            .is_err()
        {
            panic!("never drawn: {}", self.url().await);
        }
    }

    async fn shot(&self, name: &str) {
        self.drawn().await;
        let path = screenshot_dir().join(format!("{name}.png"));
        self.page
            .save_screenshot(ScreenshotParams::builder().full_page(true).build(), &path)
            .await
            .unwrap();
    }

    async fn sign_in(&self, email: &str, password: &str) {
        self.fill("input[name=email]", email).await;
        self.fill("input[name=password]", password).await;
        self.click("button#login-submit").await;
    }

    async fn close(mut self) {
        let _ = self.browser.close().await;
        let _ = self.browser.wait().await;
    }
}

/// What reached the callback: method and parameters, in order.
type Received = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

/// A client's loopback callback: records what arrives, by GET or POST.
struct Callback {
    port: u16,
    received: Received,
}

impl Callback {
    async fn start() -> Callback {
        let received: Received = Arc::default();
        let (get_log, post_log) = (received.clone(), received.clone());
        let app = axum::Router::new().route(
            "/callback",
            axum::routing::get(move |Query(params): Query<Vec<(String, String)>>| {
                let log = get_log.clone();
                async move {
                    log.lock().unwrap().push(("GET".into(), params));
                    Html("<!doctype html><title>client</title><h1 id=done>client callback</h1>")
                }
            })
            .post(move |RawForm(body): RawForm| {
                let log = post_log.clone();
                async move {
                    let params = form_urlencoded::parse(&body).into_owned().collect();
                    log.lock().unwrap().push(("POST".into(), params));
                    Html("<!doctype html><title>client</title><h1 id=done>client callback</h1>")
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Callback { port, received }
    }

    fn uri(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.port)
    }

    fn last(&self) -> (String, Vec<(String, String)>) {
        self.received
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("a callback")
    }

    fn param(&self, name: &str) -> Option<String> {
        self.last()
            .1
            .into_iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value)
    }
}

/// A native (public, loopback) client of `user`'s organization.
async fn native_client(app: &App, user: &User) -> String {
    let (client_id, _) = register(
        app,
        user,
        json!({
            "client_name": "Acme Desktop",
            "application_type": "native",
            "token_endpoint_auth_method": "none",
            "redirect_uris": ["http://127.0.0.1/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid profile email offline_access",
        }),
    )
    .await;
    client_id
}

/// An authorization request URL, and its PKCE verifier.
fn authorize(
    app: &App,
    client_id: &str,
    callback: &Callback,
    extra: &[(&str, &str)],
) -> (String, String) {
    let (verifier, challenge) = pkce();
    let mut params: Vec<(String, String)> = vec![
        ("response_type".into(), "code".into()),
        ("client_id".into(), client_id.into()),
        ("redirect_uri".into(), callback.uri()),
        ("scope".into(), "openid profile email".into()),
        ("state".into(), "st-1".into()),
        ("nonce".into(), "n-1".into()),
        ("code_challenge".into(), challenge),
        ("code_challenge_method".into(), "S256".into()),
    ];
    for (key, value) in extra {
        params.retain(|(k, _)| k != key);
        params.push((key.to_string(), value.to_string()));
    }
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(&params)
        .finish();
    (format!("{}/oauth/authorize?{query}", app.base), verifier)
}

async fn redeem(
    app: &App,
    client_id: &str,
    callback: &Callback,
    code: &str,
    verifier: &str,
) -> Value {
    let response = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", &callback.uri()),
            ("code_verifier", verifier),
            ("client_id", client_id),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    response.json().await.unwrap()
}

// ── flows ────────────────────────────────────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn sign_in_consent_code_tokens_and_userinfo() {
    let Some((pool, db)) = isolated_pool("browser_happy").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;
    let chrome = Chrome::launch("happy").await;

    let (url, verifier) = authorize(&app, &client_id, &callback, &[]);
    chrome.goto(&url).await;
    assert!(chrome.url().await.contains("/login?interaction="));
    chrome.shot("01-login").await;
    // A wrong password: the form again, with the message.
    chrome.sign_in(&user.email, "not the password").await;
    assert!(chrome.has("#login-error").await);
    chrome.shot("02-login-error").await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    assert_eq!(chrome.text(".ws-client-name").await, "Acme Desktop");
    chrome.shot("03-consent").await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("state").as_deref(), Some("st-1"));
    assert_eq!(callback.param("iss").as_deref(), Some(app.base.as_str()));
    let code = callback.param("code").expect("a code");

    let tokens = redeem(&app, &client_id, &callback, &code, &verifier).await;
    let (_, id) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(id["nonce"], "n-1");
    let userinfo: Value = reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(tokens["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(userinfo["email"], "ada@example.com");

    // Signed in and consented: prompt=none answers without a page...
    let (url, _) = authorize(&app, &client_id, &callback, &[("prompt", "none")]);
    chrome.goto(&url).await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert!(callback.param("code").is_some());
    // ...prompt=login and max_age=0 ask for the password again.
    for extra in [("prompt", "login"), ("max_age", "0")] {
        let (url, _) = authorize(&app, &client_id, &callback, &[extra]);
        chrome.goto(&url).await;
        assert!(chrome.url().await.contains("/login"), "{extra:?}");
        assert_eq!(
            chrome
                .attribute("input[name=email]", "value")
                .await
                .as_deref(),
            Some(user.email.as_str()),
            "the account is suggested"
        );
        if extra.0 == "prompt" {
            chrome.shot("04-login-again").await;
        }
        chrome.sign_in(&user.email, PASSWORD).await;
        chrome
            .wait_for_url(|u| u.starts_with(&callback.uri()))
            .await;
        assert!(callback.param("code").is_some());
    }
    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn prompt_none_without_a_session_and_a_declined_consent_go_back_to_the_client() {
    let Some((pool, db)) = isolated_pool("browser_errors").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;
    let chrome = Chrome::launch("errors").await;

    let (url, _) = authorize(&app, &client_id, &callback, &[("prompt", "none")]);
    chrome.goto(&url).await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("error").as_deref(), Some("login_required"));

    let (url, _) = authorize(&app, &client_id, &callback, &[]);
    chrome.goto(&url).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-deny").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("error").as_deref(), Some("access_denied"));

    // An unregistered redirect URI: an error page, never a redirect.
    let (url, _) = authorize(
        &app,
        &client_id,
        &callback,
        &[("redirect_uri", "https://evil.example/cb")],
    );
    chrome.goto(&url).await;
    assert!(chrome.url().await.starts_with(&app.base));
    assert_eq!(chrome.text("#error").await, "invalid_request");
    chrome.shot("05-error-page").await;
    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_and_the_organization_picker() {
    let Some((pool, db)) = isolated_pool("browser_mfa").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    make_operator(&app, &user).await;
    let client_id = native_client(&app, &user).await;
    set_policy(&app, &user, &client_id, json!({ "allOrganizations": true })).await;
    let created = user
        .api
        .post(app.url("/organizations"))
        .json(&json!({ "name": "Beta Labs" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let enrollment: Value = user
        .api
        .post(app.url("/auth/mfa/enroll"))
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = enrollment["secret"].as_str().unwrap().to_string();
    let now =
        hekatekey_identity::mfa::generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    let confirmed = user
        .api
        .post(app.url("/auth/mfa/confirm"))
        .json(&json!({ "code": now }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirmed.status().as_u16(), 200);

    let callback = Callback::start().await;
    let chrome = Chrome::launch("mfa").await;
    let (url, verifier) = authorize(&app, &client_id, &callback, &[]);
    chrome.goto(&url).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/login/mfa")).await;
    chrome.shot("06-second-factor").await;
    let next = hekatekey_identity::mfa::generate_current_totp_code(
        &secret,
        chrono::Utc::now() + chrono::Duration::seconds(30),
    )
    .unwrap();
    chrome.fill("input[name=code]", &next).await;
    chrome.click("button#mfa-submit").await;
    chrome
        .wait_for_url(|u| u.contains("/login/organization"))
        .await;
    assert_eq!(chrome.count("button[name=organization_id]").await, 2);
    chrome.shot("07-organization-picker").await;
    chrome.click("#organization-first").await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    let tokens = redeem(
        &app,
        &client_id,
        &callback,
        &callback.param("code").unwrap(),
        &verifier,
    )
    .await;
    let (_, id) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(id["amr"], json!(["pwd", "otp", "mfa"]));
    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn form_post_delivers_the_response_with_its_script() {
    let Some((pool, db)) = isolated_pool("browser_form_post").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;
    let chrome = Chrome::launch("form-post").await;
    let (url, _) = authorize(
        &app,
        &client_id,
        &callback,
        &[("response_mode", "form_post")],
    );
    chrome.goto(&url).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    // The auto-submitting page posts to the client under the CSP nonce.
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    let (method, _) = callback.last();
    assert_eq!(method, "POST");
    assert!(callback.param("code").is_some());
    assert_eq!(callback.param("state").as_deref(), Some("st-1"));
    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_organizations_theme_and_stylesheet_are_what_the_browser_renders() {
    let Some((pool, db)) = isolated_pool("browser_theme").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = native_client(&app, &user).await;
    let scope = format!("/admin/ui/{}", user.org);
    let theme = user
        .api
        .put(app.url(&format!("{scope}/theme")))
        .json(&json!({
            "displayName": "Acme Cloud",
            "colors": { "primary": "#e11d48", "background": "#fff1f2" },
            "darkColors": { "primary": "#fb7185" },
            "borderRadius": 14,
            "layout": "split",
            "socialProof": "Trusted by rocket makers.",
            "footerLinks": [{ "label": "Status", "url": "https://status.acme.test" }],
            "text": { "en": { "login.heading": "Welcome to Acme Cloud" } }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        theme.status().as_u16(),
        200,
        "{}",
        theme.text().await.unwrap()
    );
    let css = user
        .api
        .put(app.url(&format!("{scope}/css")))
        .header("content-type", "text/css")
        .body(".ws-title { letter-spacing: 0.08em; text-transform: uppercase; }")
        .send()
        .await
        .unwrap();
    assert_eq!(css.status().as_u16(), 200, "{}", css.text().await.unwrap());

    let callback = Callback::start().await;
    let chrome = Chrome::launch("theme").await;
    chrome.color_scheme("light").await;
    let (url, _) = authorize(&app, &client_id, &callback, &[]);
    chrome.goto(&url).await;
    let heading = chrome.text("h1").await;
    assert!(
        heading.to_lowercase().contains("welcome to acme cloud"),
        "{heading}"
    );
    let style = |expression: &str| {
        let page = &chrome.page;
        let expression = expression.to_string();
        async move {
            page.evaluate(expression)
                .await
                .unwrap()
                .into_value::<String>()
                .unwrap()
        }
    };
    let button =
        style("getComputedStyle(document.querySelector('#login-submit')).backgroundColor").await;
    assert_eq!(button, "rgb(225, 29, 72)", "the theme's primary color");
    let transform =
        style("getComputedStyle(document.querySelector('.ws-title')).textTransform").await;
    assert_eq!(transform, "uppercase", "the custom stylesheet applies");
    chrome.shot("08-themed-login").await;
    chrome.color_scheme("dark").await;
    // The button fades between colors.
    let mut dark = String::new();
    for _ in 0..50 {
        dark = style("getComputedStyle(document.querySelector('#login-submit')).backgroundColor")
            .await;
        if dark == "rgb(251, 113, 133)" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(dark, "rgb(251, 113, 133)", "the dark palette");
    chrome.shot("09-themed-login-dark").await;
    chrome.close().await;
    db.cleanup().await;
}

/// Push `extra` over the defaults for a public client; the `request_uri`
/// and the PKCE verifier.
async fn push_request(
    app: &App,
    client_id: &str,
    callback: &Callback,
    extra: &[(&str, &str)],
) -> (String, String) {
    let (url, verifier) = authorize(app, client_id, callback, extra);
    let query = url.split_once('?').unwrap().1.to_string();
    let response = reqwest::Client::new()
        .post(app.url("/oauth/par"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(query)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    let body: Value = response.json().await.unwrap();
    (body["request_uri"].as_str().unwrap().to_string(), verifier)
}

fn pushed_url(app: &App, client_id: &str, request_uri: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([("client_id", client_id), ("request_uri", request_uri)])
        .finish();
    format!("{}/oauth/authorize?{query}", app.base)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pushed_request_signs_in_once_and_a_foreign_request_uri_shows_the_error_page() {
    let Some((pool, db)) = isolated_pool("browser_par").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = native_client(&app, &user).await;
    let other_id = native_client(&app, &user).await;
    let callback = Callback::start().await;
    let chrome = Chrome::launch("par").await;

    let (request_uri, verifier) =
        push_request(&app, &client_id, &callback, &[("state", "pushed")]).await;
    chrome
        .goto(&pushed_url(&app, &client_id, &request_uri))
        .await;
    assert!(chrome.url().await.contains("/login?interaction="));
    chrome.shot("par-01-login").await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("state").as_deref(), Some("pushed"));
    let code = callback.param("code").expect("a code");
    redeem(&app, &client_id, &callback, &code, &verifier).await;

    // Used once: back at the client with invalid_request_uri.
    chrome
        .goto(&pushed_url(&app, &client_id, &request_uri))
        .await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(
        callback.param("error").as_deref(),
        Some("invalid_request_uri")
    );

    // Another client's request_uri: the error page, in English and
    // Portuguese, never a redirect.
    let (foreign, _) = push_request(&app, &client_id, &callback, &[]).await;
    chrome.goto(&pushed_url(&app, &other_id, &foreign)).await;
    assert!(chrome.has("#error").await);
    assert_eq!(chrome.text("#error").await, "invalid_request_uri");
    assert!(chrome
        .text("body")
        .await
        .contains("expired, was already used, or belongs to another application"));
    chrome.shot("par-02-invalid-request-uri").await;
    chrome
        .goto(&format!(
            "{}&ui_locales=pt-BR",
            pushed_url(&app, &other_id, &foreign)
        ))
        .await;
    assert!(chrome
        .text("body")
        .await
        .contains("pertence a outro aplicativo"));
    chrome.shot("par-03-invalid-request-uri-pt").await;
    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn form_post_jwt_delivers_a_signed_response_with_its_script() {
    let Some((pool, db)) = isolated_pool("browser_jarm").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;
    let chrome = Chrome::launch("jarm").await;
    let (url, _) = authorize(
        &app,
        &client_id,
        &callback,
        &[("response_mode", "form_post.jwt")],
    );
    chrome.goto(&url).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    chrome.shot("jarm-01-form-post-jwt-delivered").await;
    let (method, params) = callback.last();
    assert_eq!(method, "POST");
    assert_eq!(
        params.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        vec!["response"]
    );
    let (_, claims) = decode_jwt(&callback.param("response").unwrap());
    assert_eq!(claims["state"], "st-1");
    assert_eq!(claims["aud"], client_id);
    assert!(claims["code"].is_string());
    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fapi_client_is_asked_for_consent_on_every_authorization() {
    use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
    let Some((pool, db)) = isolated_pool("browser_fapi").await else {
        return;
    };
    let app = spawn(&pool, json!({ "fapiProfile": "fapi2-security" })).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let callback = Callback::start().await;
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let (client_id, _) = register(
        &app,
        &user,
        json!({
            "client_name": "Acme Banking",
            "application_type": "native",
            "token_endpoint_auth_method": "private_key_jwt",
            "jwks": { "keys": [key.public_jwk("k1").unwrap()] },
            "redirect_uris": ["http://127.0.0.1/callback"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid profile email",
        }),
    )
    .await;
    let push = |state: &'static str| {
        let (app, callback, client_id, key) = (&app, &callback, client_id.clone(), &key);
        async move {
            let (url, _) = authorize(app, &client_id, callback, &[("state", state)]);
            let mut form: Vec<(String, String)> =
                form_urlencoded::parse(url.split_once('?').unwrap().1.as_bytes())
                    .into_owned()
                    .collect();
            let now = chrono::Utc::now().timestamp();
            let assertion = key
                .sign(
                    &json!({ "kid": "k1" }),
                    &json!({ "iss": client_id, "sub": client_id, "aud": app.base, "iat": now,
                             "exp": now + 60, "jti": uuid::Uuid::new_v4().to_string() }),
                )
                .unwrap();
            form.push((
                "client_assertion_type".into(),
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".into(),
            ));
            form.push(("client_assertion".into(), assertion));
            let response = reqwest::Client::new()
                .post(app.url("/oauth/par"))
                .form(&form)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 201);
            let body: Value = response.json().await.unwrap();
            pushed_url(app, &client_id, body["request_uri"].as_str().unwrap())
        }
    };
    let chrome = Chrome::launch("fapi").await;
    chrome.goto(&push("first").await).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert!(callback.param("code").is_some());
    // Signed in and consented before: under FAPI the consent page again,
    // and the user may decline this time.
    chrome.goto(&push("second").await).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    assert_eq!(chrome.text(".ws-client-name").await, "Acme Banking");
    chrome.shot("fapi-01-consent-every-time").await;
    chrome.click("button#consent-deny").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("error").as_deref(), Some("access_denied"));
    assert_eq!(callback.param("state").as_deref(), Some("second"));
    chrome.close().await;
    db.cleanup().await;
}

// ── logout ───────────────────────────────────────────────────────────────

/// Requests an RP's logout routes received, in order: (path, query).
type Hits = Arc<Mutex<Vec<(String, Vec<(String, String)>)>>>;

/// An RP on loopback with a callback, a front-channel logout page and a
/// post-logout landing page, recording every request.
async fn logout_rp() -> (u16, Hits) {
    let hits: Hits = Arc::default();
    let record = |hits: Hits, path: &'static str| {
        move |Query(params): Query<Vec<(String, String)>>| {
            let hits = hits.clone();
            async move {
                hits.lock().unwrap().push((path.to_string(), params));
                Html(format!(
                    "<!doctype html><title>rp</title><h1 id=done>rp {path}</h1>"
                ))
            }
        }
    };
    let app = axum::Router::new()
        .route(
            "/callback",
            axum::routing::get(record(hits.clone(), "/callback")),
        )
        .route("/fc", axum::routing::get(record(hits.clone(), "/fc")))
        .route("/bye", axum::routing::get(record(hits.clone(), "/bye")));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, hits)
}

/// Sign in (or reuse the session) and return the ID token.
async fn id_token_for(
    app: &App,
    chrome: &Chrome,
    client_id: &str,
    rp: u16,
    hits: &Hits,
    user: &User,
) -> String {
    let (verifier, challenge) = pkce();
    let callback = format!("http://127.0.0.1:{rp}/callback");
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client_id),
            ("redirect_uri", callback.as_str()),
            ("scope", "openid profile"),
            ("state", "st"),
            ("nonce", "n"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    chrome
        .goto(&format!("{}/oauth/authorize?{query}", app.base))
        .await;
    if chrome.url().await.contains("/login") {
        chrome.sign_in(&user.email, PASSWORD).await;
    }
    if chrome.has("button#consent-approve").await && chrome.url().await.contains("/consent") {
        chrome.click("button#consent-approve").await;
    }
    chrome.wait_for_url(|u| u.starts_with(&callback)).await;
    let code = hits
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(path, _)| path == "/callback")
        .and_then(|(_, params)| params.iter().find(|(k, _)| k == "code").cloned())
        .map(|(_, v)| v)
        .expect("a code");
    let tokens: Value = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", callback.as_str()),
            ("code_verifier", verifier.as_str()),
            ("client_id", client_id),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    tokens["id_token"]
        .as_str()
        .expect("an ID token")
        .to_string()
}

#[tokio::test(flavor = "multi_thread")]
async fn logout_confirms_frames_the_rps_and_returns() {
    let Some((pool, db)) = isolated_pool("browser_logout").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (rp, hits) = logout_rp().await;
    let (client_id, _) = register(
        &app,
        &user,
        json!({
            "client_name": "Acme Desktop",
            "application_type": "native",
            "token_endpoint_auth_method": "none",
            "redirect_uris": [format!("http://127.0.0.1:{rp}/callback")],
            "post_logout_redirect_uris": [format!("http://127.0.0.1:{rp}/bye")],
            "frontchannel_logout_uri": format!("http://127.0.0.1:{rp}/fc"),
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "scope": "openid profile",
        }),
    )
    .await;
    let chrome = Chrome::launch("logout").await;

    // RP-initiated logout with a return address: the question, then the
    // front-channel iframe, then back to the RP with state.
    let id_token = id_token_for(&app, &chrome, &client_id, rp, &hits, &user).await;
    let (_, claims) = decode_jwt(&id_token);
    let sid = claims["sid"].as_str().unwrap().to_string();
    let bye = format!("http://127.0.0.1:{rp}/bye");
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("id_token_hint", id_token.as_str()),
            ("post_logout_redirect_uri", bye.as_str()),
            ("state", "st-bye"),
        ])
        .finish();
    chrome
        .goto(&format!("{}/oauth/logout?{query}", app.base))
        .await;
    assert!(chrome.has("button#logout-confirm").await);
    assert!(chrome.has("button#logout-cancel").await);
    assert!(chrome.text(".ws-subtitle").await.contains("Acme Desktop"));
    chrome.shot("10-logout-confirm").await;
    chrome.click("button#logout-confirm").await;
    chrome.wait_for_url(|u| u.starts_with(&bye)).await;
    let recorded = hits.lock().unwrap().clone();
    let fc = recorded
        .iter()
        .position(|(path, _)| path == "/fc")
        .expect("the front-channel iframe loaded");
    let back = recorded
        .iter()
        .position(|(path, _)| path == "/bye")
        .expect("back at the RP");
    assert!(fc < back, "the RP was framed before the redirect");
    assert_eq!(
        recorded[fc].1,
        vec![
            ("iss".to_string(), app.base.clone()),
            ("sid".to_string(), sid)
        ]
    );
    assert_eq!(
        recorded[back].1,
        vec![("state".to_string(), "st-bye".to_string())]
    );

    // Without a return address the front-channel page stays.
    let id_token = id_token_for(&app, &chrome, &client_id, rp, &hits, &user).await;
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("id_token_hint", &id_token)
        .finish();
    chrome
        .goto(&format!("{}/oauth/logout?{query}", app.base))
        .await;
    chrome.click("button#logout-confirm").await;
    assert!(chrome.has("#logged-out").await);
    assert!(chrome.has("iframe.ws-frontchannel").await);
    chrome.shot("11-logout-frontchannel").await;

    // Nothing to sign out of: the signed-out page.
    chrome.goto(&format!("{}/oauth/logout", app.base)).await;
    assert!(chrome.has("#logged-out").await);
    chrome.shot("12-logged-out").await;

    // "Stay signed in" keeps the session; an unverifiable request says so.
    id_token_for(&app, &chrome, &client_id, rp, &hits, &user).await;
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("post_logout_redirect_uri", &bye)
        .finish();
    chrome
        .goto(&format!("{}/oauth/logout?{query}", app.base))
        .await;
    assert!(chrome.has("#logout-problem").await);
    chrome.shot("13-logout-unverified").await;
    chrome.click("button#logout-cancel").await;
    assert!(chrome.has(".ws-logout-cancelled").await);
    assert!(chrome.text("h1").await.contains("still signed in"));
    chrome.shot("14-logout-cancelled").await;
    chrome.close().await;
    db.cleanup().await;
}

/// An RP page framing the OP iframe (`check_session_iframe`), with `ask()`
/// posting a message to it and every answer appended to `#out`.
async fn session_rp(app_origin: String) -> (u16, Hits) {
    let hits: Hits = Arc::default();
    let callback_hits = hits.clone();
    let page = format!(
        r#"<!doctype html><title>rp</title>
<iframe id="op" src="{app_origin}/oauth/check_session"></iframe>
<pre id="out"></pre>
<script>
  var answers = [];
  window.addEventListener("message", function (e) {{
    if (e.origin !== "{app_origin}") {{ return; }}
    answers.push(e.data);
    document.getElementById("out").textContent = answers.join(",");
  }});
  function ask(message) {{
    document.getElementById("op").contentWindow.postMessage(message, "{app_origin}");
  }}
</script>"#
    );
    let app = axum::Router::new()
        .route(
            "/callback",
            axum::routing::get(move |Query(params): Query<Vec<(String, String)>>| {
                let hits = callback_hits.clone();
                async move {
                    hits.lock().unwrap().push(("/callback".into(), params));
                    Html("<!doctype html><title>rp</title><h1 id=done>rp</h1>".to_string())
                }
            }),
        )
        .route(
            "/rp",
            axum::routing::get(move || {
                let page = page.clone();
                async move { Html(page) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (port, hits)
}

// req: oidc-session-management-3.2-a, oidc-session-management-3.2-b, oidc-session-management-3.2-c
// req: oidc-session-management-3.2-d, oidc-session-management-3.2-e, oidc-session-management-3.2-f
// req: oidc-session-management-4-a, oidc-session-management-6-a
#[tokio::test(flavor = "multi_thread")]
async fn the_op_iframe_tells_the_rp_whether_the_session_changed() {
    let Some((pool, db)) = isolated_pool("browser_check_session").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (rp, hits) = session_rp(app.base.clone()).await;
    let (stranger, _) = session_rp(app.base.clone()).await;
    let (client_id, _) = register(
        &app,
        &user,
        json!({
            "client_name": "Acme Desktop",
            "application_type": "native",
            "token_endpoint_auth_method": "none",
            "redirect_uris": [format!("http://127.0.0.1:{rp}/callback")],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "scope": "openid",
        }),
    )
    .await;
    let chrome = Chrome::launch("check-session").await;
    // Sign in; the RP keeps the session_state of the response.
    let (_, challenge) = pkce();
    let callback = format!("http://127.0.0.1:{rp}/callback");
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", callback.as_str()),
            ("scope", "openid"),
            ("nonce", "n"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ])
        .finish();
    chrome
        .goto(&format!("{}/oauth/authorize?{query}", app.base))
        .await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome.wait_for_url(|u| u.starts_with(&callback)).await;
    let state = hits
        .lock()
        .unwrap()
        .last()
        .and_then(|(_, params)| params.iter().find(|(k, _)| k == "session_state").cloned())
        .map(|(_, v)| v)
        .expect("a session_state");

    async fn ask(chrome: &Chrome, messages: &[String]) -> String {
        chrome.wait_for_url(|u| u.ends_with("/rp")).await;
        // Let the OP iframe load.
        tokio::time::sleep(Duration::from_millis(500)).await;
        // One at a time: answers to different clients may come back in
        // any order (the first message for a client fetches its origins).
        for (sent, message) in messages.iter().enumerate() {
            chrome
                .page
                .evaluate(format!("ask({})", serde_json::to_string(message).unwrap()))
                .await
                .unwrap();
            for _ in 0..50 {
                let out = chrome.text("#out").await;
                if out.split(',').filter(|s| !s.is_empty()).count() > sent {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
        chrome.text("#out").await
    }

    let good = format!("{client_id} {state}");
    let (hash, salt) = state.split_once('.').unwrap();
    let tampered = format!(
        "{client_id} {}{}.{salt}",
        &hash[..63],
        if hash.ends_with('0') { '1' } else { '0' }
    );
    chrome.goto(&format!("http://127.0.0.1:{rp}/rp")).await;
    let answers = ask(
        &chrome,
        &[
            good.clone(),
            tampered,
            "no-state-here".to_string(),
            format!("wsc_unknown {state}"),
        ],
    )
    .await;
    assert_eq!(answers, "unchanged,changed,error,error");
    // Another origin, with the RP's own message: refused.
    chrome
        .goto(&format!("http://127.0.0.1:{stranger}/rp"))
        .await;
    assert_eq!(ask(&chrome, std::slice::from_ref(&good)).await, "error");
    // Signed out: changed.
    chrome.goto(&format!("{}/oauth/logout", app.base)).await;
    chrome.click("button#logout-confirm").await;
    assert!(chrome.has("#logged-out").await);
    chrome.goto(&format!("http://127.0.0.1:{rp}/rp")).await;
    assert_eq!(ask(&chrome, &[good]).await, "changed");
    chrome.close().await;
    db.cleanup().await;
}

// ── device authorization (RFC 8628) and backchannel approval (CIBA) ──────

/// A public device client of `user`'s organization.
async fn device_client(app: &App, user: &User) -> String {
    let (client_id, _) = register(
        app,
        user,
        json!({
            "client_name": "Living Room TV",
            "client_uri": "https://tv.example.test",
            "token_endpoint_auth_method": "none",
            "grant_types": [testing::grants::DEVICE_GRANT],
            "response_types": [],
            "scope": "openid profile",
        }),
    )
    .await;
    client_id
}

async fn device_poll(app: &App, client_id: &str, device_code: &str) -> (u16, Value) {
    let (status, _, body) = testing::grants::post_form(
        app,
        "/oauth/token",
        &[
            ("grant_type", testing::grants::DEVICE_GRANT),
            ("device_code", device_code),
            ("client_id", client_id),
        ],
        None,
    )
    .await;
    (status, body)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_code_is_entered_approved_and_redeemed() {
    let Some((pool, db)) = isolated_pool("browser_device").await else {
        return;
    };
    let app = spawn(&pool, testing::grants::settings(false)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = device_client(&app, &user).await;
    let details = json!([testing::grants::payment("500.00")]).to_string();
    let (status, _, started) = testing::grants::post_form(
        &app,
        "/oauth/device_authorization",
        &[
            ("client_id", client_id.as_str()),
            ("scope", "openid profile"),
            ("authorization_details", details.as_str()),
        ],
        None,
    )
    .await;
    assert_eq!(status, 200, "{started}");
    let user_code = started["user_code"].as_str().unwrap().to_string();
    let chrome = Chrome::launch("device").await;

    // Typing the code (in lower case, as people do).
    chrome
        .goto(&format!("{}/device?lang=pt-BR", app.base))
        .await;
    assert_eq!(chrome.text("h1").await, "Conectar um dispositivo");
    chrome.shot("36-device-code-pt-br").await;
    chrome.goto(&format!("{}/device", app.base)).await;
    chrome.shot("30-device-code").await;
    chrome.fill("input[name=user_code]", "zzzz-zzzz").await;
    chrome.click("button#device-submit").await;
    assert!(chrome.has("#device-error").await);
    chrome.shot("31-device-code-wrong").await;
    chrome
        .fill("input[name=user_code]", &user_code.to_lowercase())
        .await;
    chrome.click("button#device-submit").await;
    chrome
        .wait_for_url(|u| u.contains("/login?interaction="))
        .await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    assert_eq!(chrome.text("#device-code").await, user_code);
    assert_eq!(
        chrome.text(".ws-detail-title").await,
        "Pay BRL 500.00 to Supplier Y"
    );
    chrome.shot("32-device-consent").await;
    chrome.click("button#consent-approve").await;
    assert!(chrome.has("#result[data-outcome=approved]").await);
    chrome.shot("33-device-approved").await;
    let (status, tokens) =
        device_poll(&app, &client_id, started["device_code"].as_str().unwrap()).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(
        tokens["authorization_details"][0]["creditorName"],
        "Supplier Y"
    );

    // verification_uri_complete: the code is shown to compare; declining.
    let (_, _, second) = testing::grants::post_form(
        &app,
        "/oauth/device_authorization",
        &[("client_id", client_id.as_str()), ("scope", "openid")],
        None,
    )
    .await;
    chrome
        .goto(second["verification_uri_complete"].as_str().unwrap())
        .await;
    assert!(chrome.has("#device-warning").await);
    chrome.shot("34-device-confirm-code").await;
    chrome.click("button#device-submit").await;
    // Signed in already: straight to consent.
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-deny").await;
    assert!(chrome.has("#result[data-outcome=denied]").await);
    chrome.shot("35-device-denied").await;
    let (status, denied) =
        device_poll(&app, &client_id, second["device_code"].as_str().unwrap()).await;
    assert_eq!(
        (status, denied["error"].as_str()),
        (400, Some("access_denied"))
    );
    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_agents_payment_is_approved_on_the_approval_page() {
    let Some((pool, db)) = isolated_pool("browser_ciba").await else {
        return;
    };
    let mailer = testing::grants::CapturingMailer::new();
    let app =
        testing::spawn_with_mailer(&pool, testing::grants::settings(true), mailer.clone()).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let key = testing::oauth::DpopKey::generate();
    let agent = testing::oauth::create_agent(
        &app,
        &user.api,
        &key,
        json!({"name": "Payments bot", "description": "pays approved supplier invoices"}),
    )
    .await;
    let agent_client = agent["clientId"].as_str().unwrap().to_string();
    let request = |binding: &'static str| {
        let form = vec![
            (
                "client_assertion_type".to_string(),
                testing::oauth::JWT_BEARER.to_string(),
            ),
            (
                "client_assertion".to_string(),
                key.assertion(&agent_client, &app.base),
            ),
            ("scope".to_string(), "openid reports:read".to_string()),
            ("login_hint".to_string(), "ada@example.com".to_string()),
            ("binding_message".to_string(), binding.to_string()),
            (
                "authorization_details".to_string(),
                json!([testing::grants::payment("500.00")]).to_string(),
            ),
        ];
        let url = app.url("/oauth/bc-authorize");
        async move {
            let response = reqwest::Client::new()
                .post(url)
                .form(&form)
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body: Value = response.json().await.unwrap();
            (status, body)
        }
    };
    let (status, started) = request("PAY-4821").await;
    assert_eq!(status, 200, "{started}");
    let link = mailer.approve_link("ada@example.com").await;
    let chrome = Chrome::launch("ciba").await;
    chrome.goto(&link).await;
    chrome
        .wait_for_url(|u| u.contains("/login?interaction="))
        .await;
    chrome.shot("40-approve-sign-in").await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/approve/")).await;
    assert!(chrome.has("button#approve").await && chrome.has("button#deny").await);
    assert_eq!(chrome.text("#binding-message").await, "PAY-4821");
    assert_eq!(chrome.text("#approve-agent strong").await, "Payments bot");
    assert_eq!(
        chrome.text(".ws-detail-title").await,
        "Pay BRL 500.00 to Supplier Y"
    );
    chrome.shot("41-approve").await;
    chrome.click("button#approve").await;
    assert!(chrome.has("#result[data-outcome=approved]").await);
    chrome.shot("42-approve-approved").await;
    let assertion = key.assertion(&agent_client, &app.base);
    let auth_req_id = started["auth_req_id"].as_str().unwrap().to_string();
    let (status, _, body) = testing::grants::post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", testing::grants::CIBA_GRANT),
            ("auth_req_id", &auth_req_id),
            ("client_assertion_type", testing::oauth::JWT_BEARER),
            ("client_assertion", &assertion),
        ],
        None,
    )
    .await;
    // An agent's tokens need its DPoP proof: the grant is there, waiting.
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );

    // Declining in dark mode.
    request("PAY-7730").await;
    let link = loop {
        let link = mailer.approve_link("ada@example.com").await;
        if !chrome
            .url()
            .await
            .ends_with(link.rsplit('/').next().unwrap())
        {
            break link;
        }
    };
    chrome.color_scheme("dark").await;
    chrome.goto(&link).await;
    assert_eq!(chrome.text("#binding-message").await, "PAY-7730");
    chrome.shot("43-approve-dark").await;
    chrome.click("button#deny").await;
    assert!(chrome.has("#result[data-outcome=denied]").await);
    chrome.shot("44-approve-declined-dark").await;
    chrome.close().await;
    db.cleanup().await;
}

/// The browser makes the passkey: the page's script asks for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_demanded_passkey_is_registered_by_the_browser() {
    use chromiumoxide::cdp::browser_protocol::web_authn::{
        AddVirtualAuthenticatorParams, AuthenticatorProtocol, AuthenticatorTransport, EnableParams,
        VirtualAuthenticatorOptions,
    };
    use hekatekey_identity::required_actions::RequiredAction;

    let Some((pool, db)) = isolated_pool("browser_passkey").await else {
        return;
    };
    // An address cannot have passkeys; a name can.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://localhost:{}", listener.local_addr().unwrap().port());
    testing::store_settings(&pool, &testing::merged_settings(&base, &json!({}))).await;
    let state =
        hekatekey_server::HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()));
    state.install_root_key(&hekatekey_identity::seal::RootKey::generate());
    let app = testing::serve(state, listener, base);
    let user = signup(&app, "ada@example.com", "Acme").await;
    let client_id = native_client(&app, &user).await;
    let id = |id: &str| uuid::Uuid::parse_str(id).unwrap();
    let actions = app.state.storage().required_actions.clone().unwrap();
    actions
        .change_demanded(
            id(&user.org),
            id(&user.user_id),
            &[RequiredAction::WebAuthnRegister],
            &[],
        )
        .await
        .unwrap();

    let callback = Callback::start().await;
    let chrome = Chrome::launch("passkey").await;
    chrome.page.execute(EnableParams::default()).await.unwrap();
    let mut device = VirtualAuthenticatorOptions::new(
        AuthenticatorProtocol::Ctap2,
        AuthenticatorTransport::Internal,
    );
    device.has_resident_key = Some(true);
    device.has_user_verification = Some(true);
    device.is_user_verified = Some(true);
    device.automatic_presence_simulation = Some(true);
    let device = AddVirtualAuthenticatorParams::new(device);
    chrome.page.execute(device).await.unwrap();

    let (url, _) = authorize(&app, &client_id, &callback, &[]);
    chrome.goto(&url).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    assert!(
        chrome
            .has("#kc-action[data-action=webauthn-register]")
            .await
    );
    chrome.shot("30-passkey").await;
    chrome.click("button#kc-submit").await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert!(callback.param("code").is_some());
    let passkeys = "SELECT count(*) FROM hekatekey_webauthn_credentials";
    let passkeys: i64 = sqlx::query_scalar(passkeys).fetch_one(&pool).await.unwrap();
    assert_eq!(passkeys, 1);
    chrome.close().await;
    db.cleanup().await;
}
