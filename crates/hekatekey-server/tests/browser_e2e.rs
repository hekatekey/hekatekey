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
use chromiumoxide::cdp::browser_protocol::web_authn::{
    AddVirtualAuthenticatorParams, AuthenticatorProtocol, AuthenticatorTransport,
    EnableParams as WebAuthnEnableParams, VirtualAuthenticatorOptions,
};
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

    /// Click `selector` on the current document (scrolling every ancestor
    /// container to center the control before clicking).
    async fn press(&self, selector: &str) -> chromiumoxide::Element {
        let sel_js = serde_json::to_string(selector).unwrap();
        self.settled(selector, || {
            let sel_js = sel_js.clone();
            async move {
                let element = self.page.find_element(selector).await?;
                let _ = self
                    .page
                    .evaluate(format!(
                        "(() => {{ const el = document.querySelector({sel_js}); if (el) el.scrollIntoView({{ block: 'center', inline: 'center' }}); }})()"
                    ))
                    .await;
                element.click().await?;
                Ok(element)
            }
        })
        .await
    }

    async fn fill(&self, selector: &str, value: &str) {
        let field = self.press(selector).await;
        // Ensure focus & clear what the page prefilled (e.g. email after failed sign-in,
        // or inputs scrolled near the viewport edge).
        self.page
            .evaluate(format!(
                "(() => {{ const el = document.querySelector({0}); if (el) {{ el.scrollIntoView({{ block: 'center' }}); el.focus(); el.value = ''; }} }})()",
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

    /// Wait until a JS expression evaluates to `true`.
    async fn wait_for_js(&self, expr: &str) {
        for _ in 0..100 {
            if let Ok(eval) = self.page.evaluate(expr).await {
                if eval.into_value::<bool>().unwrap_or(false) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let diag = self
            .page
            .evaluate(
                r#"(() => ({
                    url: location.href,
                    toasts: document.getElementById('toast-region')?.textContent || '',
                    resources: document.getElementById('resources-table')?.textContent || '',
                    resUrlVal: document.getElementById('resource-url')?.value || '',
                    resNameVal: document.getElementById('resource-name')?.value || '',
                    brandHtml: document.querySelector('.ws-brand')?.outerHTML || '',
                    mark: (() => {
                        const i = document.querySelector('img.ws-brand-mark');
                        return i ? { src: i.getAttribute('src'), complete: i.complete, w: i.naturalWidth } : null;
                    })(),
                }))()"#,
            )
            .await
            .ok()
            .and_then(|v| v.into_value::<Value>().ok());
        panic!("timed out waiting for JS predicate: {expr}\ndiag={diag:?}");
    }

    async fn shot(&self, name: &str) {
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

    /// Attach a headless Chrome CTAP2 virtual platform authenticator with resident-key
    /// and user-verification support for real WebAuthn/Passkey browser ceremonies.
    async fn enable_virtual_authenticator(&self) {
        self.page
            .execute(WebAuthnEnableParams::builder().enable_ui(false).build())
            .await
            .unwrap();
        let options = VirtualAuthenticatorOptions::builder()
            .protocol(AuthenticatorProtocol::Ctap2)
            .transport(AuthenticatorTransport::Internal)
            .has_resident_key(true)
            .has_user_verification(true)
            .is_user_verified(true)
            .automatic_presence_simulation(true)
            .build()
            .unwrap();
        self.page
            .execute(AddVirtualAuthenticatorParams::new(options))
            .await
            .unwrap();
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

// ── required actions (TOTP QR SVG, WebAuthn register with nonce CSP) ─────

/// Spawn a server whose `issuer` and WebAuthn Relying Party use `localhost`
/// (Chrome requires a domain name like `localhost`, not an IP literal, for
/// `navigator.credentials.create()`).
async fn spawn_localhost(pool: &sqlx::PgPool) -> App {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://localhost:{port}");
    let settings = testing::merged_settings(
        &base,
        &json!({
            "publicUrl": base,
            "webauthn": {
                "rpId": "localhost",
                "rpName": "Hekatekey",
                "allowedOrigins": [base],
            }
        }),
    );
    testing::store_settings(pool, &settings).await;
    let state = hekatekey_server::HekatekeyState::new(pool.clone());
    state.install_root_key(&hekatekey_identity::seal::RootKey::generate());
    testing::serve(state, listener, base)
}

fn realm_authorize(
    app: &App,
    realm: &str,
    client_id: &str,
    callback: &Callback,
    extra: &[(&str, &str)],
) -> String {
    let (_, challenge) = pkce();
    let mut params: Vec<(String, String)> = vec![
        ("response_type".into(), "code".into()),
        ("client_id".into(), client_id.into()),
        ("redirect_uri".into(), callback.uri()),
        ("scope".into(), "openid profile email".into()),
        ("state".into(), "kc-act".into()),
        ("nonce".into(), "kc-nonce".into()),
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
    format!(
        "{}/realms/{realm}/protocol/openid-connect/auth?{query}",
        app.base
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn required_action_totp_qr_code_and_webauthn_register_work_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_required_actions").await else {
        return;
    };
    let app = spawn_localhost(&pool).await;
    let user = signup(&app, "ada@example.com", "Hekatekey").await;
    let slug = user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug.status().as_u16(), 200);
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;
    let chrome = Chrome::launch("required-actions").await;

    // 1. CONFIGURE_TOTP: unified brand mark + Warm Limestone / Obsidian Vault tokens + inline SVG QR code.
    let url = realm_authorize(
        &app,
        "acme",
        &client_id,
        &callback,
        &[("kc_action", "CONFIGURE_TOTP")],
    );
    chrome.goto(&url).await;
    assert!(chrome.url().await.contains("/login?interaction="));

    // Verify official brand mark and light/dark canvas tokens match docs/brand.html.
    chrome
        .wait_for_js(
            "(() => { const img = document.querySelector('img.ws-brand-mark'); return !!(img && img.complete && img.naturalWidth > 0); })()",
        )
        .await;
    let light_bg: String = chrome
        .page
        .evaluate("getComputedStyle(document.body).backgroundColor")
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert_eq!(light_bg, "rgb(247, 244, 238)", "Warm Limestone light canvas");
    chrome.color_scheme("dark").await;
    let dark_bg: String = chrome
        .page
        .evaluate("getComputedStyle(document.body).backgroundColor")
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert_eq!(dark_bg, "rgb(13, 13, 15)", "Obsidian Vault dark canvas");
    chrome.color_scheme("light").await;

    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/login/action")).await;
    assert_eq!(
        chrome.attribute("#kc-action", "data-action").await.as_deref(),
        Some("CONFIGURE_TOTP")
    );
    assert!(chrome.has("svg#totp-qr").await);
    let qr_check: Value = chrome
        .page
        .evaluate(
            r#"(() => {
              const svg = document.querySelector('svg#totp-qr');
              const path = svg && svg.querySelector('path');
              const rect = svg && svg.getBoundingClientRect();
              return {
                viewBox: svg ? svg.getAttribute('viewBox') : null,
                pathLen: path ? (path.getAttribute('d') || '').length : 0,
                width: rect ? rect.width : 0,
                height: rect ? rect.height : 0,
              };
            })()"#,
        )
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert!(
        qr_check["viewBox"].as_str().is_some_and(|v| v.starts_with("0 0 ")),
        "QR SVG viewBox: {qr_check}"
    );
    assert!(
        qr_check["pathLen"].as_u64().unwrap_or(0) > 200,
        "QR SVG path should draw modules: {qr_check}"
    );
    assert!(
        qr_check["width"].as_f64().unwrap_or(0.0) >= 150.0
            && qr_check["height"].as_f64().unwrap_or(0.0) >= 150.0,
        "QR SVG should be visibly rendered: {qr_check}"
    );
    chrome.shot("50-totp-qr-setup").await;
    chrome.color_scheme("dark").await;
    chrome.shot("51-totp-qr-setup-dark").await;
    chrome.color_scheme("light").await;

    let secret = chrome.text("#totp-secret").await.trim().to_string();
    assert!(!secret.is_empty());
    let totp_code =
        hekatekey_identity::mfa::generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    chrome.fill("input[name=totp]", &totp_code).await;
    chrome.click("button#kc-submit").await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("kc_action").as_deref(), Some("CONFIGURE_TOTP"));
    assert_eq!(callback.param("kc_action_status").as_deref(), Some("success"));

    // 2. webauthn-register: real Chrome CTAP2 virtual authenticator under strict nonce CSP.
    chrome.enable_virtual_authenticator().await;
    let url = realm_authorize(
        &app,
        "acme",
        &client_id,
        &callback,
        &[("kc_action", "webauthn-register")],
    );
    chrome.goto(&url).await;
    chrome.wait_for_url(|u| u.contains("/login/action")).await;
    assert_eq!(
        chrome.attribute("#kc-action", "data-action").await.as_deref(),
        Some("webauthn-register")
    );
    chrome.fill("input[name=label]", "MacBook Touch ID").await;
    chrome.shot("52-webauthn-register").await;
    chrome.click("button#kc-submit").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(
        callback.param("kc_action").as_deref(),
        Some("webauthn-register")
    );
    assert_eq!(
        callback.param("kc_action_status").as_deref(),
        Some("success")
    );

    let passkeys: Value = user
        .api
        .get(app.url("/auth/passkeys"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let list = passkeys["passkeys"].as_array().expect("passkeys array");
    assert_eq!(list.len(), 1, "{passkeys}");
    assert_eq!(list[0]["label"], "MacBook Touch ID");

    // 3. UPDATE_PROFILE + TERMS_AND_CONDITIONS + UPDATE_PASSWORD (cancel then complete).
    let url = realm_authorize(
        &app,
        "acme",
        &client_id,
        &callback,
        &[("kc_action", "UPDATE_PROFILE")],
    );
    chrome.goto(&url).await;
    chrome.wait_for_url(|u| u.contains("/login/action")).await;
    chrome.fill("input[name=firstName]", "Ada").await;
    chrome.fill("input[name=lastName]", "Lovelace").await;
    chrome.click("button#kc-submit").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("kc_action").as_deref(), Some("UPDATE_PROFILE"));
    assert_eq!(callback.param("kc_action_status").as_deref(), Some("success"));

    let url = realm_authorize(
        &app,
        "acme",
        &client_id,
        &callback,
        &[("kc_action", "TERMS_AND_CONDITIONS")],
    );
    chrome.goto(&url).await;
    chrome.wait_for_url(|u| u.contains("/login/action")).await;
    chrome.click("button#kc-accept").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(
        callback.param("kc_action").as_deref(),
        Some("TERMS_AND_CONDITIONS")
    );
    assert_eq!(callback.param("kc_action_status").as_deref(), Some("success"));

    // Cancel UPDATE_PASSWORD via #cancel-aia.
    let url = realm_authorize(
        &app,
        "acme",
        &client_id,
        &callback,
        &[("kc_action", "UPDATE_PASSWORD")],
    );
    chrome.goto(&url).await;
    chrome.wait_for_url(|u| u.contains("/login/action")).await;
    chrome.click("button#cancel-aia").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(
        callback.param("kc_action").as_deref(),
        Some("UPDATE_PASSWORD")
    );
    assert_eq!(
        callback.param("kc_action_status").as_deref(),
        Some("cancelled")
    );

    chrome.close().await;
    db.cleanup().await;
}

// ── Admin Console (/console) end-to-end flows & Hosted UI Studio ────────

#[tokio::test(flavor = "multi_thread")]
async fn admin_console_end_to_end_flows_deep_links_and_passkey_login_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_console_e2e").await else {
        return;
    };
    let app = spawn_localhost(&pool).await;
    let user = signup(&app, "ada@example.com", "Acme Corp").await;
    make_operator(&app, &user).await;
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;

    // Seed an AI agent so the Agents tab & Kill Switch can be verified in Chrome.
    let dpop_key = testing::oauth::DpopKey::generate();
    let _agent = testing::oauth::create_agent(
        &app,
        &user.api,
        &dpop_key,
        json!({"name": "Billing Assistant", "description": "reconciles invoices"}),
    )
    .await;

    let chrome = Chrome::launch("console-e2e").await;

    // 1. Deep-link sanitization: unknown section falls back to overview; unavailable realm shows safe text notice without opening wrong org's section.
    chrome
        .goto(&format!(
            "{}/console#section=bogus-invalid&realm=<img src=x onerror=alert(1)>",
            app.base
        ))
        .await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden")
        .await;
    let brand_loaded: bool = chrome
        .page
        .evaluate(
            "(() => { const img = document.querySelector('#auth-view img.hk-brand-icon'); return !!(img && img.complete && img.naturalWidth > 0); })()",
        )
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert!(brand_loaded, "official brand icon should load on /console auth view");
    let light_bg: String = chrome
        .page
        .evaluate("getComputedStyle(document.body).backgroundColor")
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert_eq!(light_bg, "rgb(247, 244, 238)", "Warm Limestone light canvas");
    chrome.shot("60-console-auth").await;

    // Toggle PT-BR on auth screen and verify localized title.
    chrome.press("#auth-lang-toggle").await;
    chrome
        .wait_for_js("document.querySelector('.hk-auth-title').textContent.includes('Entrar no Console')")
        .await;
    chrome.press("#auth-lang-toggle").await;
    chrome
        .wait_for_js("document.querySelector('.hk-auth-title').textContent.includes('Sign in to Console')")
        .await;

    // 2. Password sign-in into /console.
    chrome.fill("#login-email", &user.email).await;
    chrome.fill("#login-password", PASSWORD).await;
    chrome.press("#console-login-submit").await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && !document.getElementById('tab-overview').hidden")
        .await;
    chrome
        .wait_for_js("!document.getElementById('section-error-banner').hidden && document.getElementById('section-error-text').textContent.includes('not available')")
        .await;
    chrome
        .wait_for_js("document.getElementById('kpi-members').textContent.trim() === '1'")
        .await;
    chrome
        .wait_for_js("document.getElementById('kpi-agents').textContent.trim() === '1'")
        .await;
    assert_eq!(chrome.text("#seal-badge").await.trim(), "Unsealed");
    chrome.shot("61-console-overview").await;

    // Dark mode token check via theme toggle.
    chrome.press("#theme-toggle").await;
    chrome
        .wait_for_js("document.documentElement.getAttribute('data-theme') === 'dark'")
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    let dark_bg: String = chrome
        .page
        .evaluate("getComputedStyle(document.body).backgroundColor")
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert_eq!(dark_bg, "rgb(13, 13, 15)", "Obsidian Vault dark canvas");
    chrome.shot("62-console-overview-dark").await;
    chrome.press("#theme-toggle").await; // light
    chrome.press("#theme-toggle").await; // auto

    // 3. Unified deep-links: `#section=security&sub=aiAgents`, `#section=security&sub=auditKeys`,
    // `#section=access&sub=clientRoles`, plus split-pane layout & JWKS rotation inside Audit & Keys!
    chrome
        .page
        .evaluate("window.location.hash = '#section=security&sub=aiAgents'")
        .await
        .unwrap();
    chrome
        .wait_for_js("!document.getElementById('tab-agents').hidden && !document.getElementById('module-subnav').hidden && document.getElementById('agents-table').textContent.includes('Billing Assistant')")
        .await;
    // Verify split-pane layout keeps the sidebar at left and does NOT stack vertically at laptop widths.
    let split_ok: Value = chrome
        .page
        .evaluate(
            r#"(() => {
              const sb = document.querySelector('aside.hk-sidebar').getBoundingClientRect();
              const mn = document.querySelector('main.hk-main').getBoundingClientRect();
              return { sbLeft: sb.left, sbRight: sb.right, mnLeft: mn.left, vw: window.innerWidth };
            })()"#,
        )
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert!(
        split_ok["mnLeft"].as_f64().unwrap_or(0.0) >= split_ok["sbRight"].as_f64().unwrap_or(999.0) - 2.0,
        "sidebar and main canvas must stay side-by-side in desktop/laptop viewport: {split_ok}"
    );
    chrome
        .page
        .evaluate("window.location.hash = '#section=security&sub=auditKeys'")
        .await
        .unwrap();
    chrome
        .wait_for_js("!document.getElementById('tab-security-audit').hidden && !document.getElementById('audit-rotate-keys-btn').hidden")
        .await;
    chrome.press("#audit-rotate-keys-btn").await;
    chrome
        .wait_for_js("document.getElementById('audit-signing-keys-list').textContent.includes('ES256') || document.getElementById('audit-signing-keys-list').textContent.includes('RS256') || document.getElementById('audit-signing-keys-list').textContent.includes('PS256') || document.getElementById('audit-signing-keys-list').textContent.includes('ML-DSA')")
        .await;
    chrome
        .page
        .evaluate("window.location.hash = '#section=access&sub=clientRoles'")
        .await
        .unwrap();
    chrome
        .wait_for_js("!document.getElementById('tab-clients').hidden")
        .await;

    // 4. Realms & Settings tab: realm slug + operator settings JSON loaded.
    chrome.press("button.hk-nav-item[data-tab='realms']").await;
    chrome
        .wait_for_js("!document.getElementById('tab-realms').hidden && document.getElementById('settings-json').value.includes('publicUrl')")
        .await;
    chrome.fill("#org-slug-input", "acme-console").await;
    chrome.press("#org-slug-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('toast-region').textContent.includes('Realm slug updated')")
        .await;

    // 5. Users & Members: create invitation -> one-time secret banner shown.
    chrome.press("button.hk-nav-item[data-tab='users']").await;
    chrome
        .wait_for_js("!document.getElementById('tab-users').hidden && document.getElementById('members-table').textContent.includes('ada@example.com')")
        .await;
    chrome.fill("#invite-email", "bob@example.com").await;
    chrome.press("#invite-form button[type='submit']").await;
    chrome
        .wait_for_js("!document.getElementById('secret-banner').hidden && document.getElementById('secret-banner-value').textContent.trim().length > 10")
        .await;
    chrome
        .wait_for_js("document.getElementById('invitations-table').textContent.includes('bob@example.com')")
        .await;

    // 6. Clients & Protected Resources: Desktop PKCE preset + create confidential client + RFC 8707 resource.
    chrome.press("button.hk-nav-item[data-tab='clients']").await;
    chrome
        .wait_for_js("!document.getElementById('tab-clients').hidden")
        .await;
    chrome.press("#desktop-client-preset-btn").await;
    chrome
        .wait_for_js("document.getElementById('client-name').value === 'Hekatekey Desktop' && document.getElementById('client-auth').value === 'none' && document.getElementById('client-app-type').value === 'native' && document.getElementById('client-scopes').value.includes('realm-admin')")
        .await;
    chrome.press("#client-form button[type='submit']").await;
    chrome
        .wait_for_js("!document.getElementById('secret-banner').hidden && document.getElementById('secret-banner-value').textContent.startsWith('wsc_') && document.getElementById('clients-table').textContent.includes('Hekatekey Desktop')")
        .await;
    chrome.press("#secret-banner-close").await;
    chrome.fill("#client-name", "Console Test WebApp").await;
    chrome
        .page
        .evaluate("document.getElementById('client-auth').value = 'client_secret_basic'; document.getElementById('client-app-type').value = 'web'; document.getElementById('client-scopes').value = 'openid profile email offline_access';")
        .await
        .unwrap();
    chrome
        .fill("#client-redirects", "https://app.example.test/cb")
        .await;
    chrome.press("#client-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('clients-table').textContent.includes('Console Test WebApp')")
        .await;
    assert!(
        !chrome.text("#secret-banner-value").await.trim().is_empty(),
        "new confidential client secret should appear in one-time banner"
    );
    chrome
        .fill("#resource-url", "https://orders.example.test")
        .await;
    chrome.fill("#resource-name", "Orders API").await;
    chrome.press("#resource-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('resources-table').textContent.includes('Orders API')")
        .await;

    // 7. Audit & Sessions tab.
    chrome
        .press("button.hk-nav-item[data-tab='security-audit']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('tab-security-audit').hidden && document.getElementById('sessions-table').querySelectorAll('tbody tr').length >= 1")
        .await;

    // 8. Integrations via Security secondary workspace views rail: API Key + SCIM Token + SSF keys card.
    chrome
        .press("button.hk-subnav-item[data-tab='integrations']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('tab-integrations').hidden")
        .await;
    chrome.fill("#apikey-name", "CI Deploy Key").await;
    chrome.press("#apikey-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('apikeys-table').textContent.includes('CI Deploy Key')")
        .await;
    chrome.fill("#scim-name", "Okta Provisioner").await;
    chrome.press("#scim-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('scim-table').textContent.includes('Okta Provisioner')")
        .await;

    // Verify PT-BR inside authenticated console.
    chrome.press("#lang-toggle").await;
    chrome
        .wait_for_js("document.getElementById('page-title').textContent.includes('API Keys, SCIM e SSF')")
        .await;
    chrome.shot("63-console-pt-br").await;
    chrome.press("#lang-toggle").await;

    // 9. Secret banner MUST be cleared on tab switch AND on sign-out, and password input MUST be empty after logout.
    assert!(
        !chrome.text("#secret-banner-value").await.trim().is_empty(),
        "secret banner still holds SCIM token before tab switch"
    );
    chrome.press("button.hk-nav-item[data-tab='overview']").await;
    chrome
        .wait_for_js("document.getElementById('secret-banner').hidden && document.getElementById('secret-banner-value').textContent === ''")
        .await;
    chrome.press("#logout-btn").await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden")
        .await;
    let cleared: bool = chrome
        .page
        .evaluate(
            "document.getElementById('secret-banner').hidden && document.getElementById('secret-banner-value').textContent === '' && document.getElementById('login-password').value === ''",
        )
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert!(cleared, "one-time secret banner and password field must be cleared on sign-out");

    // 10. Passkey sign-in on /console using real Chrome CTAP2 virtual authenticator.
    chrome.enable_virtual_authenticator().await;
    let reg_url = realm_authorize(
        &app,
        "acme-console",
        &client_id,
        &callback,
        &[("kc_action", "webauthn-register")],
    );
    chrome.goto(&reg_url).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/login/action")).await;
    chrome.fill("input[name=label]", "Console Passkey").await;
    chrome.click("button#kc-submit").await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;
    assert_eq!(callback.param("kc_action_status").as_deref(), Some("success"));

    // Sign out of browser session, then return to /console and sign in via Passkey button.
    chrome.goto(&format!("{}/console", app.base)).await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden")
        .await;
    chrome.press("#logout-btn").await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden")
        .await;
    chrome.fill("#login-email", &user.email).await;
    chrome.press("#passkey-login-btn").await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && document.getElementById('user-email').textContent.includes('ada@example.com')")
        .await;

    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_console_hosted_ui_studio_full_workflow_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_console_ui_studio").await else {
        return;
    };
    let app = spawn_localhost(&pool).await;
    let user = signup(&app, "ada@example.com", "Acme Studio").await;
    make_operator(&app, &user).await;

    let chrome = Chrome::launch("console-studio").await;
    chrome
        .goto(&format!("{}/console#section=ui-studio", app.base))
        .await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden")
        .await;
    chrome.fill("#login-email", &user.email).await;
    chrome.fill("#login-password", PASSWORD).await;
    chrome.press("#console-login-submit").await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && !document.getElementById('tab-ui-studio').hidden")
        .await;
    chrome
        .wait_for_js("document.getElementById('preview-frame').srcdoc.includes('Sign in')")
        .await;

    // 1. Texts (i18n) sub-tab: add an override and verify live preview reflects it.
    chrome.press("button.hk-subtab[data-studio-tab='i18n']").await;
    chrome
        .wait_for_js("!document.getElementById('studio-panel-i18n').hidden")
        .await;
    chrome.fill("#i18n-key-input", "login.heading").await;
    chrome
        .fill("#i18n-val-input", "Welcome Acme Builders")
        .await;
    chrome.press("#i18n-add-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('i18n-overrides-table').textContent.includes('Welcome Acme Builders')")
        .await;
    chrome
        .wait_for_js("document.getElementById('preview-frame').srcdoc.includes('Welcome Acme Builders')")
        .await;

    // 2. Theme sub-tab: update colors, display name, social proof, footer link -> must preserve i18n override!
    chrome.press("button.hk-subtab[data-studio-tab='theme']").await;
    chrome
        .wait_for_js("!document.getElementById('studio-panel-theme').hidden")
        .await;
    chrome.fill("#theme-display-name", "Acme Builders").await;
    chrome.fill("#theme-social-proof", "Post-quantum trust.").await;
    // Unset color pickers show visual `.is-unset` state until a hex value is chosen.
    chrome
        .wait_for_js("document.getElementById('color-light-pick-accent').classList.contains('is-unset') && document.getElementById('color-light-clear-accent').hidden")
        .await;
    chrome.fill("#color-light-primary", "#1d4ed8").await;
    chrome
        .wait_for_js("!document.getElementById('color-light-pick-primary').classList.contains('is-unset') && !document.getElementById('color-light-clear-primary').hidden")
        .await;
    chrome.fill("#color-dark-primary", "#60a5fa").await;
    chrome.fill("#footer-link-label", "Status").await;
    chrome
        .fill("#footer-link-url", "https://status.acme.test")
        .await;
    chrome.press("#add-footer-link-btn").await;
    chrome.press("#theme-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('preview-frame').srcdoc.includes('Post-quantum trust.') && document.getElementById('preview-frame').srcdoc.includes('Welcome Acme Builders')")
        .await;
    chrome.shot("64-console-ui-studio").await;

    // 3. Assets sub-tab: upload a valid 1x1 PNG via DataTransfer and verify gallery + delete.
    chrome.press("button.hk-subtab[data-studio-tab='assets']").await;
    chrome
        .wait_for_js("!document.getElementById('studio-panel-assets').hidden")
        .await;
    chrome
        .page
        .evaluate(
            r#"(() => {
              const pngBytes = Uint8Array.from(atob("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8/5+hHgAHggJ/PchI7wAAAABJRU5ErkJggg=="), c => c.charCodeAt(0));
              const file = new File([pngBytes], "logo.png", { type: "image/png" });
              const dt = new DataTransfer();
              dt.items.add(file);
              document.getElementById("asset-file").files = dt.files;
            })()"#,
        )
        .await
        .unwrap();
    chrome.press("#asset-upload-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('assets-table').textContent.includes('image/png')")
        .await;

    // 4. Custom CSS sub-tab: rejected CSS shows #css-error, valid CSS saves v1, reset clears.
    chrome.press("button.hk-subtab[data-studio-tab='css']").await;
    chrome
        .wait_for_js("!document.getElementById('studio-panel-css').hidden")
        .await;
    chrome
        .fill("#css-editor", "@import url('https://evil.test/x.css');")
        .await;
    chrome.press("#css-form button[type='submit']").await;
    chrome
        .wait_for_js("!document.getElementById('css-error').hidden && document.getElementById('css-error').textContent.length > 0")
        .await;
    chrome
        .fill("#css-editor", ".ws-title { letter-spacing: 0.06em; }")
        .await;
    chrome.press("#css-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('css-error').hidden && document.getElementById('css-versions-table').textContent.includes('v1')")
        .await;
    chrome.press("#css-reset-btn").await;
    chrome
        .wait_for_js("document.getElementById('css-editor').value === ''")
        .await;

    // 5. Templates sub-tab: invalid override displays TemplateRejection problems; valid override saves; reset restores built-in.
    chrome
        .press("button.hk-subtab[data-studio-tab='templates']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('studio-panel-templates').hidden && document.getElementById('template-editor').value.length > 50")
        .await;
    // Select login.html explicitly.
    chrome
        .page
        .evaluate(
            "(() => { const s = document.getElementById('template-select'); s.value = 'login.html'; s.dispatchEvent(new Event('change')); })()",
        )
        .await
        .unwrap();
    chrome
        .wait_for_js("document.getElementById('template-editor').value.includes('login-submit')")
        .await;
    let original_login_tpl: String = chrome
        .page
        .evaluate("document.getElementById('template-editor').value")
        .await
        .unwrap()
        .into_value()
        .unwrap();
    chrome
        .page
        .evaluate("document.getElementById('template-editor').value = '<p>broken</p>'")
        .await
        .unwrap();
    chrome.press("#template-form button[type='submit']").await;
    chrome
        .wait_for_js("!document.getElementById('template-problems').hidden && document.querySelectorAll('#template-problems li').length > 0")
        .await;

    // Valid override (harmless HTML comment appended to built-in template).
    let valid_override = format!("{original_login_tpl}\n<!-- studio-verified -->");
    chrome
        .page
        .evaluate(format!(
            "document.getElementById('template-editor').value = {}",
            serde_json::to_string(&valid_override).unwrap()
        ))
        .await
        .unwrap();
    chrome.press("#template-form button[type='submit']").await;
    chrome
        .wait_for_js("document.getElementById('template-problems').hidden && document.getElementById('template-versions-table').textContent.includes('v1')")
        .await;
    chrome.press("#template-reset-btn").await;
    chrome
        .wait_for_js("document.getElementById('toast-region').textContent.includes('reset to default')")
        .await;

    // Dark mode UI Studio screenshot.
    chrome.press("button.hk-subtab[data-studio-tab='theme']").await;
    chrome.press("#theme-toggle").await;
    chrome
        .wait_for_js("document.documentElement.getAttribute('data-theme') === 'dark'")
        .await;
    tokio::time::sleep(Duration::from_millis(250)).await;
    chrome.shot("65-console-ui-studio-dark").await;

    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_console_inspectors_and_structured_realm_settings_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_console_inspectors").await else {
        return;
    };
    let app = spawn_localhost(&pool).await;
    let user = signup(&app, "ada@example.com", "Acme Inspectors").await;
    make_operator(&app, &user).await;
    let _client_id = native_client(&app, &user).await;

    let chrome = Chrome::launch("console-inspectors").await;
    chrome
        .goto(&format!("{}/console#section=realms", app.base))
        .await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden")
        .await;
    chrome.fill("#login-email", &user.email).await;
    chrome.fill("#login-password", PASSWORD).await;
    chrome.press("#console-login-submit").await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && !document.getElementById('tab-realms').hidden && !document.getElementById('org-ov-custom-domain').disabled")
        .await;

    // 1. Structured Organization / Realm overrides form.
    chrome.fill("#org-ov-custom-domain", "login.acme.test").await;
    chrome
        .page
        .evaluate(
            r#"(() => {
              document.getElementById('org-ov-fapi').value = 'fapi2-security';
              document.getElementById('org-ov-reg-policy').value = 'disabled';
              document.getElementById('org-ov-token-exchange').value = 'true';
            })()"#,
        )
        .await
        .unwrap();
    chrome.fill("#org-ov-access-ttl", "600").await;
    chrome.press("#org-settings-save").await;
    chrome
        .wait_for_js("document.getElementById('org-settings-version').textContent.trim() === 'v1' && document.getElementById('org-settings-json').value.includes('login.acme.test') && document.getElementById('org-settings-json').value.includes('fapi2-security')")
        .await;
    // Clear fapiProfile back to inherit so Step 2 can edit a standard public PKCE client.
    chrome
        .page
        .evaluate("document.getElementById('org-ov-fapi').value = ''")
        .await
        .unwrap();
    chrome.press("#org-settings-save").await;
    chrome
        .wait_for_js("document.getElementById('org-settings-version').textContent.trim() === 'v2'")
        .await;

    // 2. Client Detail & Edit Inspector (Settings + Provider Policy + Scopes & Roles).
    chrome.press("button.hk-nav-item[data-tab='clients']").await;
    chrome
        .wait_for_js("!document.getElementById('tab-clients').hidden && document.querySelectorAll('#clients-table tbody tr').length >= 1")
        .await;
    chrome
        .press("#clients-table tbody tr button.hk-btn-secondary")
        .await;
    chrome
        .wait_for_js("!document.getElementById('client-inspector').hidden && document.getElementById('edit-client-name').value.length > 0")
        .await;
    chrome.fill("#edit-client-name", "Renamed Portal").await;
    chrome
        .fill("#edit-client-post-logout", "http://127.0.0.1/bye")
        .await;
    chrome.press("#client-edit-save").await;
    chrome
        .wait_for_js("document.getElementById('clients-table').textContent.includes('Renamed Portal')")
        .await;
    chrome.shot("66-console-client-inspector").await;

    // Provider Policy sub-tab
    chrome
        .press("button.hk-client-subtab[data-client-tab='policy']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('client-panel-policy').hidden && !document.getElementById('client-policy-save').disabled")
        .await;
    chrome.press("#policy-first-party").await;
    chrome
        .fill("#policy-web-origins", "https://portal.acme.test")
        .await;
    chrome.press("#client-policy-save").await;
    chrome
        .wait_for_js("document.getElementById('toast-region').textContent.includes('Provider policy saved')")
        .await;

    // Scopes & Roles sub-tab: create and delete a client role.
    chrome
        .press("button.hk-client-subtab[data-client-tab='scopes']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('client-panel-scopes').hidden")
        .await;
    chrome.fill("#client-role-name", "billing-admin").await;
    chrome
        .press("#client-role-form button[type='submit']")
        .await;
    chrome
        .wait_for_js("document.getElementById('client-roles-table').textContent.includes('billing-admin')")
        .await;
    chrome
        .press("#client-roles-table tbody tr button.hk-btn-danger")
        .await;
    chrome
        .wait_for_js("!document.getElementById('client-roles-table').textContent.includes('billing-admin')")
        .await;

    // 3. Realm Users Directory + Create User + Help-Desk Inspector.
    chrome.press("button.hk-nav-item[data-tab='users']").await;
    chrome
        .wait_for_js("!document.getElementById('tab-users').hidden && document.getElementById('directory-users-table').textContent.includes('ada@example.com')")
        .await;
    chrome
        .page
        .evaluate("document.querySelector('#tab-users details').open = true")
        .await
        .unwrap();
    chrome.fill("#new-user-username", "grace").await;
    chrome.fill("#new-user-email", "grace@example.com").await;
    chrome.fill("#new-user-first", "Grace").await;
    chrome.fill("#new-user-last", "Hopper").await;
    chrome.fill("#new-user-password", "GracePass!2026#Secure").await;
    chrome.press("#new-user-verified").await;
    chrome.press("#create-user-submit").await;
    chrome
        .wait_for_js("document.getElementById('directory-users-table').textContent.includes('grace@example.com')")
        .await;

    // Search for grace and open User Inspector.
    chrome.fill("#users-search", "grace").await;
    chrome.press("#users-search-btn").await;
    chrome
        .wait_for_js("document.querySelectorAll('#directory-users-table tbody tr').length === 1 && document.getElementById('directory-users-table').textContent.includes('grace')")
        .await;
    chrome
        .press("#directory-users-table tbody tr button.hk-btn-secondary")
        .await;
    chrome
        .wait_for_js("!document.getElementById('user-inspector').hidden && document.getElementById('edit-user-email').value === 'grace@example.com'")
        .await;

    // Edit profile.
    chrome.fill("#edit-user-last", "Murray Hopper").await;
    chrome.press("#user-edit-save").await;
    chrome
        .wait_for_js("document.getElementById('directory-users-table').textContent.includes('Murray Hopper')")
        .await;
    chrome.shot("67-console-user-inspector").await;

    // Credentials & Recovery sub-tab: verify password credential listed and reset password.
    chrome
        .press("button.hk-user-subtab[data-user-tab='credentials']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('user-panel-credentials').hidden && document.getElementById('user-credentials-table').textContent.includes('password')")
        .await;
    chrome
        .fill("#user-reset-password-val", "GraceNewPass!2026#Ok")
        .await;
    chrome.press("#user-reset-password-submit").await;
    chrome
        .wait_for_js("document.getElementById('toast-region').textContent.includes('Password updated')")
        .await;

    // Sessions sub-tab: force sign out all sessions.
    chrome
        .press("button.hk-user-subtab[data-user-tab='sessions']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('user-panel-sessions').hidden")
        .await;
    chrome.press("#user-force-logout-btn").await;
    chrome
        .wait_for_js("document.getElementById('toast-region').textContent.includes('User sessions revoked')")
        .await;

    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn admin_console_groups_roles_scopes_and_federation_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_console_federation").await else {
        return;
    };
    let app = spawn_localhost(&pool).await;
    let user = signup(&app, "ada@example.com", "Acme Federation").await;
    make_operator(&app, &user).await;

    let chrome = Chrome::launch("console-federation").await;
    chrome
        .goto(&format!("{}/console#section=groups-roles", app.base))
        .await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden")
        .await;
    chrome.fill("#login-email", &user.email).await;
    chrome.fill("#login-password", PASSWORD).await;
    chrome.press("#console-login-submit").await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && !document.getElementById('tab-groups-roles').hidden")
        .await;

    // 1. Groups Hierarchy + Realm Roles + Group Inspector role assignment.
    chrome.fill("#group-name", "Engineering").await;
    chrome.press("#group-submit").await;
    chrome
        .wait_for_js("document.getElementById('groups-table').textContent.includes('/Engineering')")
        .await;
    chrome
        .page
        .evaluate("document.getElementById('group-parent').selectedIndex = 1")
        .await
        .unwrap();
    chrome.fill("#group-name", "Platform").await;
    chrome.press("#group-submit").await;
    chrome
        .wait_for_js("document.getElementById('groups-table').textContent.includes('/Engineering/Platform')")
        .await;

    chrome.fill("#realm-role-name", "auditor").await;
    chrome.fill("#realm-role-desc", "Read-only compliance auditor").await;
    chrome.press("#realm-role-submit").await;
    chrome
        .wait_for_js("document.getElementById('realm-roles-table').textContent.includes('auditor')")
        .await;

    // Open Group Inspector and assign the `auditor` role to `/Engineering`.
    chrome
        .press("#groups-table tbody tr button.hk-btn-secondary")
        .await;
    chrome
        .wait_for_js("!document.getElementById('group-inspector').hidden && document.getElementById('group-add-role-select').options.length > 1")
        .await;
    chrome
        .page
        .evaluate("document.getElementById('group-add-role-select').value = 'auditor'")
        .await
        .unwrap();
    chrome.press("#group-add-role-btn").await;
    chrome
        .wait_for_js("document.getElementById('group-roles-table').textContent.includes('auditor')")
        .await;
    chrome.shot("68-console-groups-roles").await;

    // 2. Client Scopes via Platform -> Clients secondary workspace views rail.
    chrome
        .press("button.hk-nav-item[data-module='clients']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('module-subnav').hidden && !document.getElementById('subnav-clients').hidden")
        .await;
    chrome
        .press("button.hk-subnav-item[data-tab='client-scopes']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('tab-client-scopes').hidden && document.getElementById('client-scopes-list-table').textContent.includes('profile')")
        .await;
    chrome.fill("#scope-name", "reports:read").await;
    chrome.fill("#scope-desc", "Read financial reports").await;
    chrome.press("#scope-submit").await;
    chrome
        .wait_for_js("document.getElementById('client-scopes-list-table').textContent.includes('reports:read')")
        .await;

    // 3. Identity Providers (Google preset + toggle + delete) & SAML 2.0 SP Client via secondary rail.
    chrome
        .press("button.hk-subnav-item[data-tab='identity-providers']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('tab-identity-providers').hidden")
        .await;
    chrome.fill("#idp-alias", "google-corp").await;
    chrome.fill("#idp-display-name", "Google Workspace").await;
    chrome.fill("#idp-client-id", "goog-client-123").await;
    chrome.fill("#idp-client-secret", "goog-secret-456").await;
    chrome.press("#idp-submit").await;
    chrome
        .wait_for_js("document.getElementById('idps-table').textContent.includes('google-corp') && document.getElementById('idp-client-secret').value === ''")
        .await;

    // Register a SAML 2.0 downstream SP client.
    chrome
        .fill("#saml-sp-entity", "https://sp.acme.test/metadata")
        .await;
    chrome
        .fill("#saml-sp-acs", "https://sp.acme.test/saml/acs")
        .await;
    chrome.press("#saml-sp-submit").await;
    chrome
        .wait_for_js("document.getElementById('saml-sps-table').textContent.includes('https://sp.acme.test/metadata')")
        .await;
    chrome.shot("69-console-identity-providers").await;

    // Toggle OIDC IdP disabled then delete it.
    chrome
        .press("#idps-table tbody tr button.hk-btn-secondary")
        .await;
    chrome
        .wait_for_js("document.getElementById('idps-table').textContent.includes('disabled')")
        .await;

    chrome.close().await;
    db.cleanup().await;
}

// ── Self-Service Account Console (/account & /realms/{realm}/account) ───

#[tokio::test(flavor = "multi_thread")]
async fn account_console_full_self_service_workflow_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_account_console").await else {
        return;
    };
    let app = spawn_localhost(&pool).await;
    let user = signup(&app, "ada@example.com", "Acme Account").await;
    let slug = user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug.status().as_u16(), 200);
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;

    // Seed non-form ProfileDocument attributes (`nickname`, `website`) so we can
    // prove Account Console performs a non-destructive merge on `PUT /auth/profile`.
    let seed_profile = user
        .api
        .put(app.url("/auth/profile"))
        .json(&json!({
            "nickname": "Countess",
            "website": "https://ada.example.test"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(seed_profile.status().as_u16(), 200);

    let chrome = Chrome::launch("account-console").await;

    // 1. Grant consent to a client first so Connected Applications has a real entry.
    let auth_url = realm_authorize(&app, "acme", &client_id, &callback, &[]);
    chrome.goto(&auth_url).await;
    chrome.sign_in(&user.email, PASSWORD).await;
    chrome.wait_for_url(|u| u.contains("/consent")).await;
    chrome.click("button#consent-approve").await;
    chrome
        .wait_for_url(|u| u.starts_with(&callback.uri()))
        .await;

    // Verify Account Console API responses carry strict anti-caching headers.
    let apps_resp = user
        .api
        .get(app.url("/account/api/applications"))
        .send()
        .await
        .unwrap();
    assert_eq!(apps_resp.status().as_u16(), 200);
    assert_eq!(
        apps_resp
            .headers()
            .get("cache-control")
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(
        apps_resp
            .headers()
            .get("pragma")
            .and_then(|v| v.to_str().ok()),
        Some("no-cache")
    );
    assert_eq!(
        apps_resp
            .headers()
            .get("x-content-type-options")
            .and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );

    // 2. Navigate to Keycloak-compatible `/realms/acme/account` in real Chrome.
    chrome
        .goto(&format!("{}/realms/acme/account", app.base))
        .await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && document.getElementById('prof-email').value === 'ada@example.com' && document.getElementById('realm-mismatch-banner').hidden")
        .await;
    // Verify split-pane sidebar stays to the left of main content and `#hash` navigation works live.
    let ac_split: Value = chrome
        .page
        .evaluate(
            r#"(() => {
              const sb = document.querySelector('aside.ac-sidebar').getBoundingClientRect();
              const mn = document.querySelector('main.ac-main').getBoundingClientRect();
              return { sbRight: sb.right, mnLeft: mn.left, vw: window.innerWidth };
            })()"#,
        )
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert!(
        ac_split["mnLeft"].as_f64().unwrap_or(0.0) >= ac_split["sbRight"].as_f64().unwrap_or(999.0) - 2.0,
        "Account Console sidebar and main canvas must stay side-by-side in desktop/laptop viewport: {ac_split}"
    );
    chrome
        .page
        .evaluate("window.location.hash = '#sessions'")
        .await
        .unwrap();
    chrome
        .wait_for_js("!document.getElementById('tab-sessions').hidden")
        .await;
    chrome
        .page
        .evaluate("window.location.hash = '#profile'")
        .await
        .unwrap();
    chrome
        .wait_for_js("!document.getElementById('tab-profile').hidden")
        .await;
    let light_bg: String = chrome
        .page
        .evaluate("getComputedStyle(document.body).backgroundColor")
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert_eq!(light_bg, "rgb(247, 244, 238)", "Warm Limestone light canvas");

    // 3. Personal Info: edit profile fields and verify non-destructive persistence.
    chrome.fill("#prof-given", "Ada").await;
    chrome.fill("#prof-family", "Lovelace").await;
    chrome.fill("#prof-username", "adalovelace").await;
    chrome.fill("#prof-locale", "pt-BR").await;
    chrome.press("#profile-save-btn").await;
    chrome
        .wait_for_js("document.getElementById('toast-region').textContent.includes('Profile updated')")
        .await;
    let saved_profile: Value = user
        .api
        .get(app.url("/auth/profile"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(saved_profile["givenName"], "Ada");
    assert_eq!(saved_profile["familyName"], "Lovelace");
    assert_eq!(
        saved_profile["nickname"], "Countess",
        "Account Console profile save must preserve non-form ProfileDocument fields"
    );
    assert_eq!(saved_profile["website"], "https://ada.example.test");
    chrome.shot("70-account-profile").await;

    // 4. Account Security: TOTP enrollment with vector QR SVG + confirm + backup codes.
    chrome.press("button.ac-nav-item[data-tab='security']").await;
    chrome
        .wait_for_js("!document.getElementById('tab-security').hidden && !document.getElementById('totp-enroll-form').hidden")
        .await;
    chrome.fill("#totp-enroll-password", PASSWORD).await;
    chrome.press("#totp-enroll-btn").await;
    chrome
        .wait_for_js("!document.getElementById('totp-confirm-panel').hidden && document.getElementById('totp-manual-secret').textContent.trim().length > 8")
        .await;
    let qr_check: Value = chrome
        .page
        .evaluate(
            r#"(() => {
              const svg = document.querySelector('svg#account-totp-qr');
              const path = svg && svg.querySelector('path');
              const rect = svg && svg.getBoundingClientRect();
              return {
                viewBox: svg ? svg.getAttribute('viewBox') : null,
                pathLen: path ? (path.getAttribute('d') || '').length : 0,
                width: rect ? rect.width : 0,
                height: rect ? rect.height : 0,
              };
            })()"#,
        )
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert!(
        qr_check["pathLen"].as_u64().unwrap_or(0) > 200
            && qr_check["width"].as_f64().unwrap_or(0.0) >= 150.0,
        "Account Console TOTP QR SVG should render cleanly: {qr_check}"
    );
    chrome.shot("71-account-security-totp").await;

    let secret = chrome.text("#totp-manual-secret").await.trim().to_string();
    let code =
        hekatekey_identity::mfa::generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    chrome.fill("#totp-confirm-code", &code).await;
    chrome.press("#totp-confirm-btn").await;
    chrome
        .wait_for_js("!document.getElementById('backup-codes-banner').hidden && document.getElementById('backup-codes-value').textContent.trim().length > 20 && document.getElementById('totp-status-badge').textContent.trim() === 'Enabled'")
        .await;

    // 5. Register Passkey via real Chrome CTAP2 virtual authenticator.
    chrome.enable_virtual_authenticator().await;
    chrome.fill("#passkey-label-input", "Account Touch ID").await;
    chrome.press("#passkey-register-btn").await;
    chrome
        .wait_for_js("document.getElementById('passkeys-table').textContent.includes('Account Touch ID')")
        .await;

    // 6. Change Password + Disable TOTP with the new password.
    let new_pw = "NewAccountPass!2026#Strong";
    chrome.fill("#pw-current", PASSWORD).await;
    chrome.fill("#pw-new", new_pw).await;
    chrome.press("#password-save-btn").await;
    chrome
        .wait_for_js("document.getElementById('toast-region').textContent.includes('Password updated') && document.getElementById('pw-current').value === '' && document.getElementById('pw-new').value === ''")
        .await;

    let disable_code =
        hekatekey_identity::mfa::generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    chrome
        .page
        .evaluate("window.__lastConfirm = ''; window.confirm = (msg) => { window.__lastConfirm = msg; return true; };")
        .await
        .unwrap();
    chrome.fill("#totp-manage-password", new_pw).await;
    chrome.fill("#totp-manage-code", &disable_code).await;
    chrome.press("#totp-disable-btn").await;
    chrome
        .wait_for_js("document.getElementById('totp-status-badge').textContent.trim() === 'Not enabled' && window.__lastConfirm.includes('TOTP')")
        .await;

    // 7. Device Activity / Sessions (switching tabs also clears one-time backup codes).
    chrome.press("button.ac-nav-item[data-tab='sessions']").await;
    chrome
        .wait_for_js("!document.getElementById('tab-sessions').hidden && document.getElementById('sessions-table').textContent.includes('Current device') && document.getElementById('backup-codes-banner').hidden")
        .await;

    // 8. Connected Applications: verify consented app listed and revoke access via JSON POST.
    chrome
        .press("button.ac-nav-item[data-tab='applications']")
        .await;
    chrome
        .wait_for_js("!document.getElementById('tab-applications').hidden && document.getElementById('applications-table').textContent.includes('Acme Desktop')")
        .await;
    chrome
        .press("#applications-table tbody tr button.ac-btn-danger")
        .await;
    chrome
        .wait_for_js("document.getElementById('applications-table').textContent.includes('No connected applications yet.') && window.__lastConfirm.includes('Acme Desktop')")
        .await;

    // Verify PT-BR localization updates headings, theme button, and dynamic empty states.
    chrome.press("#lang-toggle").await;
    chrome
        .wait_for_js("document.getElementById('page-title').textContent.trim() === 'Aplicativos' && document.getElementById('theme-toggle').textContent.trim() === 'Escuro' && document.getElementById('applications-table').textContent.includes('Nenhum aplicativo conectado.')")
        .await;
    chrome.press("#lang-toggle").await;
    chrome
        .wait_for_js("document.getElementById('page-title').textContent.trim() === 'Applications'")
        .await;

    // Dark mode screenshot.
    chrome.press("#theme-toggle").await;
    chrome
        .wait_for_js("document.documentElement.getAttribute('data-theme') === 'dark'")
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    chrome.shot("72-account-dark").await;

    // 9. Opening a different existing realm that this user does not belong to displays
    // the realm-mismatch alert and pauses application management.
    let other_user = signup(&app, "bob@example.com", "Beta Corp").await;
    let beta_slug = other_user
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "beta" }))
        .send()
        .await
        .unwrap();
    assert_eq!(beta_slug.status().as_u16(), 200);
    chrome
        .goto(&format!("{}/realms/beta/account", app.base))
        .await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && !document.getElementById('realm-mismatch-banner').hidden && document.getElementById('realm-mismatch-text').textContent.includes('beta')")
        .await;
    chrome
        .press("button.ac-nav-item[data-tab='applications']")
        .await;
    chrome
        .wait_for_js("document.getElementById('applications-table').textContent.includes('paused')")
        .await;

    // 10. Sign out from mismatch banner & sign back in via Passkey on `/account`.
    chrome.goto(&format!("{}/account", app.base)).await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && document.getElementById('realm-mismatch-banner').hidden")
        .await;
    chrome.press("#logout-btn").await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden && document.getElementById('login-password').value === ''")
        .await;
    chrome.fill("#login-email", &user.email).await;
    chrome.press("#passkey-login-btn").await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && document.getElementById('user-email').textContent.includes('ada@example.com')")
        .await;

    chrome.close().await;
    db.cleanup().await;
}

// ── PR 6: Hosted Password Recovery (/forgot-password & /reset-password) ─

#[tokio::test(flavor = "multi_thread")]
async fn hosted_password_recovery_forgot_and_reset_flow_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_password_recovery").await else {
        return;
    };
    let mailer = testing::grants::CapturingMailer::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://localhost:{port}");
    let settings = testing::merged_settings(&base, &json!({ "publicUrl": base }));
    testing::store_settings(&pool, &settings).await;
    let state = hekatekey_server::HekatekeyState::new(pool.clone()).with_mailer(mailer.clone());
    state.install_root_key(&hekatekey_identity::seal::RootKey::generate());
    let app = testing::serve(state, listener, base);
    let user = signup(&app, "ada@example.com", "Acme Recovery").await;
    let client_id = native_client(&app, &user).await;
    let callback = Callback::start().await;

    let chrome = Chrome::launch("password-recovery").await;

    // 1. Hosted /login page displays the "Forgot your password?" link and navigates to /forgot-password.
    let (auth_url, _) = authorize(&app, &client_id, &callback, &[]);
    chrome.goto(&auth_url).await;
    chrome
        .wait_for_js("document.getElementById('forgot-password-link')?.getAttribute('href') === '/forgot-password'")
        .await;
    chrome.click("#forgot-password-link").await;
    chrome
        .wait_for_url(|u| u.ends_with("/forgot-password"))
        .await;
    chrome.shot("80-forgot-password").await;

    // 2. Non-existent account returns identical generic message (no account enumeration).
    chrome.fill("#forgot-email", "nobody@example.com").await;
    chrome.press("#forgot-submit").await;
    chrome
        .wait_for_js("!document.getElementById('forgot-result').hidden")
        .await;
    let unknown_msg = chrome.text("#forgot-result").await;

    // 3. Real account receives the identical generic confirmation AND an email with `/reset-password#token=...`.
    chrome
        .goto(&format!("{}/forgot-password", app.base))
        .await;
    chrome.fill("#forgot-email", &user.email).await;
    chrome.press("#forgot-submit").await;
    chrome
        .wait_for_js("!document.getElementById('forgot-result').hidden")
        .await;
    let known_msg = chrome.text("#forgot-result").await;
    assert_eq!(
        unknown_msg, known_msg,
        "forgot-password confirmation must be identical whether or not the account exists"
    );

    // Wait for the detached background mailer to capture the reset link.
    let reset_link = {
        let mut found = None;
        for _ in 0..100 {
            let link = mailer
                .sent
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|m| m.to == user.email && m.text_body.contains("/reset-password#token="))
                .and_then(|m| {
                    m.text_body
                        .split_whitespace()
                        .find(|w| w.contains("/reset-password#token="))
                        .map(str::to_string)
                });
            if link.is_some() {
                found = link;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        found.expect("password reset email with /reset-password#token= link")
    };

    // 4. Open reset link -> token MUST be scrubbed from window.location.hash/search immediately on load.
    chrome.goto(&reset_link).await;
    chrome
        .wait_for_js("!document.getElementById('reset-form').hidden && window.location.hash === '' && window.location.search === ''")
        .await;
    chrome.shot("81-reset-password").await;

    // Mismatched confirmation shows client error without consuming the token.
    let new_pw = "RecoveredPass!2026#Safe";
    chrome.fill("#reset-password", new_pw).await;
    chrome.fill("#reset-confirm", "DifferentPass!2026#No").await;
    chrome.press("#reset-submit").await;
    chrome
        .wait_for_js("!document.getElementById('reset-error').hidden && document.getElementById('reset-error').textContent.includes('match')")
        .await;

    // Matching confirmation succeeds, hides form, clears inputs.
    chrome.fill("#reset-confirm", new_pw).await;
    chrome.press("#reset-submit").await;
    chrome
        .wait_for_js("!document.getElementById('reset-success').hidden && document.getElementById('reset-password').value === '' && document.getElementById('reset-confirm').value === ''")
        .await;

    // Dark mode screenshot of completed reset page.
    chrome.press("#pw-theme-toggle").await;
    chrome
        .wait_for_js("document.documentElement.getAttribute('data-theme') === 'dark'")
        .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    chrome.shot("82-reset-password-dark").await;

    // 5. Reusing the single-use reset link is rejected by the server (leave /reset-password
    // first so Chrome performs a real document load rather than a same-document hashchange).
    chrome.goto(&format!("{}/forgot-password", app.base)).await;
    chrome.goto(&reset_link).await;
    chrome
        .wait_for_js("!document.getElementById('reset-form').hidden && window.location.hash === ''")
        .await;
    chrome.fill("#reset-password", "AnotherPass!2026#Safe").await;
    chrome.fill("#reset-confirm", "AnotherPass!2026#Safe").await;
    chrome.press("#reset-submit").await;
    chrome
        .wait_for_js("!document.getElementById('reset-error').hidden && document.getElementById('reset-error').textContent.toLowerCase().includes('invalid')")
        .await;

    // 6. Verify the new password actually signs in on `/console`!
    chrome.goto(&format!("{}/console", app.base)).await;
    chrome
        .wait_for_js("!document.getElementById('auth-view').hidden")
        .await;
    chrome.fill("#login-email", &user.email).await;
    chrome.fill("#login-password", new_pw).await;
    chrome.press("#console-login-submit").await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && document.getElementById('user-email').textContent.includes('ada@example.com')")
        .await;

    chrome.close().await;
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn hosted_invitation_accept_and_idp_icons_in_chrome() {
    let Some((pool, db)) = isolated_pool("browser_invite_and_idp").await else {
        return;
    };
    let mailer = testing::grants::CapturingMailer::new();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port");
    let port = listener.local_addr().unwrap().port();
    let base = format!("http://localhost:{port}");
    let settings = testing::merged_settings(&base, &json!({ "publicUrl": base }));
    testing::store_settings(&pool, &settings).await;
    let state = hekatekey_server::HekatekeyState::new(pool.clone()).with_mailer(mailer.clone());
    state.install_root_key(&hekatekey_identity::seal::RootKey::generate());
    let app = testing::serve(state, listener, base);

    let owner = signup(&app, "owner@example.com", "Acme Invite").await;
    let client_id = native_client(&app, &owner).await;
    let callback = Callback::start().await;

    // Register two enabled IdPs (Google + GitHub) on the organization so `/login`
    // renders crisp monochrome SVG preset icons (`.ws-idp-icon`).
    for (alias, provider, display) in [
        ("google-corp", "google", "Google Workspace"),
        ("github-eng", "github", "GitHub"),
    ] {
        let res = owner
            .api
            .post(app.url(&format!(
                "/admin/realms/{}/identity-provider/instances",
                owner.org
            )))
            .json(&json!({
                "alias": alias,
                "providerId": provider,
                "displayName": display,
                "enabled": true,
                "config": {
                    "clientId": format!("{alias}-id"),
                    "clientSecret": format!("{alias}-secret"),
                }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status().as_u16(), 201, "create idp {alias}");
    }

    // Invite a brand-new member so the mailer emits `{publicUrl}/invite/{token}`.
    let inv_res = owner
        .api
        .post(app.url("/organizations/current/invitations"))
        .json(&json!({ "email": "newbie@example.com", "role": "member" }))
        .send()
        .await
        .unwrap();
    assert_eq!(inv_res.status().as_u16(), 201);

    let invite_link = {
        let mut found = None;
        for _ in 0..100 {
            let link = mailer
                .sent
                .lock()
                .unwrap()
                .iter()
                .rev()
                .find(|m| m.to == "newbie@example.com" && m.text_body.contains("/invite/"))
                .and_then(|m| {
                    m.text_body
                        .split_whitespace()
                        .find(|w| w.contains("/invite/"))
                        .map(str::to_string)
                });
            if link.is_some() {
                found = link;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        found.expect("invitation email with /invite/{token} link")
    };

    let chrome = Chrome::launch("invite-and-idp").await;

    // 1. Hosted `/login` displays monochrome SVG icons for Google and GitHub presets.
    let (auth_url, _) = authorize(&app, &client_id, &callback, &[]);
    chrome.goto(&auth_url).await;
    chrome
        .wait_for_js("document.querySelectorAll('.ws-idp-button svg.ws-idp-icon').length === 2")
        .await;
    let icon_check: Value = chrome
        .page
        .evaluate(
            r#"(() => ({
              google: !!document.querySelector('#idp-google-corp svg.ws-idp-icon path'),
              github: !!document.querySelector('#idp-github-eng svg.ws-idp-icon path'),
            }))()"#,
        )
        .await
        .unwrap()
        .into_value()
        .unwrap();
    assert_eq!(icon_check["google"], true);
    assert_eq!(icon_check["github"], true);
    chrome.shot("83-login-idp-icons").await;

    // 2. Hosted error page carries `#error` and safe `#error-account-link`.
    chrome
        .goto(&format!(
            "{}/login?interaction=00000000-0000-0000-0000-000000000000",
            app.base
        ))
        .await;
    chrome
        .wait_for_js("document.getElementById('error')?.textContent.trim() === 'invalid_request' && document.getElementById('error-account-link')?.getAttribute('href') === '/account'")
        .await;

    // 3. Open `/invite/{token}` -> token is scrubbed immediately from URL to `/invite`.
    chrome.goto(&invite_link).await;
    chrome
        .wait_for_js("!document.getElementById('invite-password-form').hidden && window.location.pathname === '/invite' && window.location.hash === '' && window.location.search === ''")
        .await;
    chrome.shot("84-hosted-invite").await;

    // Create password and accept the invitation.
    let invited_pw = "InvitedUser!2026#Safe";
    chrome.fill("#invite-password", invited_pw).await;
    chrome.press("#invite-submit").await;
    chrome
        .wait_for_js("!document.getElementById('invite-success').hidden && document.getElementById('invite-success').textContent.includes('Acme Invite') && !document.getElementById('invite-done-actions').hidden && document.getElementById('invite-password').value === ''")
        .await;

    // 4. Invited user is now signed in and can immediately open `/account`.
    chrome.goto(&format!("{}/account", app.base)).await;
    chrome
        .wait_for_js("!document.getElementById('app-view').hidden && document.getElementById('user-email').textContent.includes('newbie@example.com')")
        .await;

    // 5. Re-opening the single-use `/invite/{token}` while signed in fails cleanly on accept.
    chrome.goto(&invite_link).await;
    chrome
        .wait_for_js("!document.getElementById('invite-signedin-panel').hidden && window.location.pathname === '/invite'")
        .await;
    chrome.press("#invite-accept-signedin").await;
    chrome
        .wait_for_js("!document.getElementById('invite-error').hidden")
        .await;

    // 6. Malformed/traversal invite tokens (`..`) are rejected client-side before any API call.
    chrome.goto(&format!("{}/forgot-password", app.base)).await;
    chrome.goto(&format!("{}/invite#token=..", app.base)).await;
    chrome
        .wait_for_js("!document.getElementById('invite-error').hidden && document.getElementById('invite-password-form').hidden && document.getElementById('invite-signedin-panel').hidden")
        .await;

    chrome.close().await;
    db.cleanup().await;
}
