//! A scripted browser for the OpenID Provider tests: it keeps cookies,
//! follows redirects that stay on the server, reads the hosted pages'
//! forms and submits them — the same things the conformance suite's
//! browser does, without a real browser.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use reqwest::header::HeaderMap;
use scraper::{Html, Selector};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::App;

pub const PASSWORD: &str = "correct horse battery staple";

/// A response the browser got.
#[derive(Debug, Clone)]
pub struct Page {
    pub status: u16,
    pub url: String,
    pub headers: HeaderMap,
    pub body: String,
}

impl Page {
    pub fn html(&self) -> Html {
        Html::parse_document(&self.body)
    }

    /// Whether an element matches `selector`.
    pub fn has(&self, selector: &str) -> bool {
        self.html()
            .select(&Selector::parse(selector).unwrap())
            .next()
            .is_some()
    }

    /// The text of the first element matching `selector`.
    pub fn text(&self, selector: &str) -> Option<String> {
        self.html()
            .select(&Selector::parse(selector).unwrap())
            .next()
            .map(|e| e.text().collect::<String>().trim().to_string())
    }

    /// An attribute of the first element matching `selector`.
    pub fn attr(&self, selector: &str, attr: &str) -> Option<String> {
        self.html()
            .select(&Selector::parse(selector).unwrap())
            .next()
            .and_then(|e| e.value().attr(attr).map(str::to_string))
    }

    pub fn location(&self) -> Option<String> {
        self.headers
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    }

    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or(Value::Null)
    }
}

/// Where following a flow ended.
#[derive(Debug, Clone)]
pub enum Landing {
    /// A page of the server (login, consent, error, …).
    Page(Page),
    /// A redirect to the client (the authorization response), with its
    /// query parameters.
    Client {
        url: String,
        params: Vec<(String, String)>,
    },
}

impl Landing {
    pub fn page(self) -> Page {
        match self {
            Landing::Page(page) => page,
            Landing::Client { url, .. } => panic!("expected a page, got a redirect to {url}"),
        }
    }

    pub fn client(self) -> (String, Vec<(String, String)>) {
        match self {
            Landing::Client { url, params } => (url, params),
            Landing::Page(page) => panic!(
                "expected a redirect to the client, got {} {}: {}",
                page.status,
                page.url,
                &page.body[..page.body.len().min(600)]
            ),
        }
    }

    /// The value of response parameter `name` (for [`Landing::Client`]).
    pub fn param(&self, name: &str) -> Option<String> {
        match self {
            Landing::Client { params, .. } => params
                .iter()
                .find(|(k, _)| k == name)
                .map(|(_, v)| v.clone()),
            Landing::Page(_) => None,
        }
    }
}

pub fn query_params(url: &str) -> Vec<(String, String)> {
    url::Url::parse(url)
        .map(|u| u.query_pairs().into_owned().collect())
        .unwrap_or_default()
}

/// A scripted browser.
pub struct Browser {
    pub http: reqwest::Client,
    pub base: String,
    pub accept_language: Option<String>,
    /// Another name of this server (a configured issuer the test does not
    /// listen on): redirects there are followed here.
    pub alias: Option<String>,
}

impl Browser {
    pub fn new(app: &App) -> Self {
        Browser {
            http: reqwest::Client::builder()
                .cookie_store(true)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            base: app.base.clone(),
            accept_language: None,
            alias: None,
        }
    }

    async fn page(&self, url: &str, response: reqwest::Response) -> Page {
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body = response.text().await.unwrap_or_default();
        Page {
            status,
            url: url.to_string(),
            headers,
            body,
        }
    }

    fn absolute(&self, url: &str) -> String {
        if url.starts_with("http://")
            || url.starts_with("https://")
            || url.contains(':') && !url.starts_with('/')
        {
            url.to_string()
        } else {
            format!("{}{}", self.base, url)
        }
    }

    pub async fn get(&self, url: &str) -> Page {
        let url = self.absolute(url);
        let mut request = self.http.get(&url);
        if let Some(lang) = &self.accept_language {
            request = request.header(reqwest::header::ACCEPT_LANGUAGE, lang);
        }
        let response = request.send().await.expect("GET");
        self.page(&url, response).await
    }

    pub async fn post_form(&self, url: &str, fields: &[(String, String)]) -> Page {
        let url = self.absolute(url);
        let response = self
            .http
            .post(&url)
            .header("sec-fetch-site", "same-origin")
            .form(fields)
            .send()
            .await
            .expect("POST");
        self.page(&url, response).await
    }

    /// Follow redirects that stay on the server; stop at a page or at a
    /// redirect to anywhere else (the client).
    pub async fn follow(&self, mut page: Page) -> Landing {
        for _ in 0..20 {
            if !(300..400).contains(&page.status) {
                return Landing::Page(page);
            }
            // RFC 9700 §4.12: never 307/308 (a POST body with credentials
            // would be replayed to the next hop).
            assert!(
                page.status != 307 && page.status != 308,
                "{} redirected with {}",
                page.url,
                page.status
            );
            let location = page.location().expect("a redirect has a Location");
            let mut target = self.absolute(&location);
            if let Some(alias) = self.alias.as_deref().filter(|a| target.starts_with(a)) {
                target = format!("{}{}", self.base, &target[alias.len()..]);
            }
            if !target.starts_with(&self.base) {
                return Landing::Client {
                    params: query_params(&target),
                    url: target,
                };
            }
            page = self.get(&target).await;
        }
        panic!("too many redirects");
    }

    /// GET `url` and follow.
    pub async fn open(&self, url: &str) -> Landing {
        let page = self.get(url).await;
        self.follow(page).await
    }

    /// Submit the first form of `page` that contains `selector`, with its
    /// hidden inputs, `fields`, and the button `button` (name, value).
    pub async fn submit(
        &self,
        page: &Page,
        fields: &[(&str, &str)],
        button: Option<(&str, &str)>,
    ) -> Landing {
        let html = page.html();
        let form = html
            .select(&Selector::parse("form").unwrap())
            .next()
            .expect("the page has a form");
        let action = form.value().attr("action").unwrap_or(&page.url).to_string();
        let mut data: Vec<(String, String)> = form
            .select(&Selector::parse("input[type=hidden]").unwrap())
            .filter_map(|input| {
                Some((
                    input.value().attr("name")?.to_string(),
                    input.value().attr("value").unwrap_or_default().to_string(),
                ))
            })
            .collect();
        for (name, value) in fields {
            data.retain(|(k, _)| k != name);
            data.push((name.to_string(), value.to_string()));
        }
        if let Some((name, value)) = button {
            data.push((name.to_string(), value.to_string()));
        }
        let response = self.post_form(&action, &data).await;
        self.follow(response).await
    }

    /// Sign in on a login page.
    pub async fn login(&self, page: &Page, email: &str, password: &str) -> Landing {
        assert!(
            page.has("input[name=email]"),
            "not a login page: {}",
            page.url
        );
        self.submit(page, &[("email", email), ("password", password)], None)
            .await
    }

    /// Approve on a consent page.
    pub async fn approve(&self, page: &Page) -> Landing {
        assert!(
            page.has("button#consent-approve"),
            "not a consent page: {}",
            page.url
        );
        self.submit(page, &[], Some(("decision", "approve"))).await
    }
}

/// A PKCE pair: (verifier, S256 challenge).
pub fn pkce() -> (String, String) {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let verifier = URL_SAFE_NO_PAD.encode(bytes);
    let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

/// An authorization request.
#[derive(Clone, Debug)]
pub struct Authorize {
    pub params: Vec<(String, String)>,
    pub verifier: Option<String>,
}

impl Authorize {
    /// `response_type=code`, `scope=openid`, a state, a nonce and PKCE.
    pub fn new(client_id: &str, redirect_uri: &str) -> Self {
        let (verifier, challenge) = pkce();
        Authorize {
            params: vec![
                ("response_type".into(), "code".into()),
                ("client_id".into(), client_id.into()),
                ("redirect_uri".into(), redirect_uri.into()),
                ("scope".into(), "openid".into()),
                ("state".into(), "st-123".into()),
                ("nonce".into(), "n-456".into()),
                ("code_challenge".into(), challenge),
                ("code_challenge_method".into(), "S256".into()),
            ],
            verifier: Some(verifier),
        }
    }

    pub fn set(mut self, name: &str, value: &str) -> Self {
        self.params.retain(|(k, _)| k != name);
        self.params.push((name.into(), value.into()));
        self
    }

    pub fn add(mut self, name: &str, value: &str) -> Self {
        self.params.push((name.into(), value.into()));
        self
    }

    pub fn remove(mut self, name: &str) -> Self {
        self.params.retain(|(k, _)| k != name);
        if name == "code_challenge" {
            self.verifier = None;
        }
        self
    }

    pub fn url(&self, base: &str) -> String {
        let mut query = form_urlencoded::Serializer::new(String::new());
        for (k, v) in &self.params {
            query.append_pair(k, v);
        }
        format!("{base}/oauth/authorize?{}", query.finish())
    }
}

/// A test user: the signed-up account and its organization.
pub struct User {
    pub email: String,
    pub user_id: String,
    pub org: String,
    pub api: reqwest::Client,
}

/// Sign up `email` (open sign-up in tests) with a new organization.
pub async fn signup(app: &App, email: &str, organization: &str) -> User {
    let api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let response = api
        .post(app.url("/auth/signup"))
        .json(&json!({ "email": email, "password": PASSWORD, "organizationName": organization }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 201);
    let me: Value = response.json().await.unwrap();
    User {
        email: email.to_string(),
        user_id: me["user"]["userId"].as_str().unwrap().to_string(),
        org: me["organization"]["organizationId"]
            .as_str()
            .unwrap()
            .to_string(),
        api,
    }
}

/// Register a client in `user`'s organization; returns (id, secret).
pub async fn register(app: &App, user: &User, metadata: Value) -> (String, Option<String>) {
    let response = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&metadata)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let created: Value = response.json().await.unwrap();
    assert_eq!(status, 201, "{created}");
    (
        created["clientId"].as_str().unwrap().to_string(),
        created["clientSecret"].as_str().map(str::to_string),
    )
}

/// A confidential web client for `redirect`.
pub fn web_client(redirect: &str) -> Value {
    json!({
        "client_name": "Reports App",
        "redirect_uris": [redirect],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "openid profile email address phone offline_access reports:read",
        "client_uri": "https://app.example.test",
    })
}

/// Make `user` a platform operator (the policy routes need one).
pub async fn make_operator(app: &App, user: &User) {
    app.state
        .storage()
        .admin
        .grant_platform_admin(uuid::Uuid::parse_str(&user.user_id).unwrap())
        .await
        .unwrap();
}

/// Set a client's provider policy through the operator route.
pub async fn set_policy(app: &App, operator: &User, client_id: &str, policy: Value) {
    let response = operator
        .api
        .put(app.url(&format!("/admin/oauth-clients/{client_id}/policy")))
        .json(&policy)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "{body}");
}

/// Set the settings of `operator`'s organization.
pub async fn set_organization(app: &App, operator: &User, settings: Value) {
    let path = format!("/admin/organizations/{}/settings", operator.org);
    let response = operator.api.put(app.url(&path)).json(&settings);
    let response = response.send().await.unwrap();
    let status = response.status().as_u16();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "{body}");
}

/// Exchange a code at the token endpoint with HTTP Basic.
pub async fn exchange(
    app: &App,
    client_id: &str,
    secret: Option<&str>,
    code: &str,
    redirect_uri: &str,
    verifier: Option<&str>,
    extra: &[(&str, &str)],
) -> (u16, HeaderMap, Value) {
    let mut form: Vec<(String, String)> = vec![
        ("grant_type".into(), "authorization_code".into()),
        ("code".into(), code.into()),
        ("redirect_uri".into(), redirect_uri.into()),
    ];
    if let Some(verifier) = verifier {
        form.push(("code_verifier".into(), verifier.into()));
    }
    for (k, v) in extra {
        form.push((k.to_string(), v.to_string()));
    }
    let mut request = reqwest::Client::new().post(app.url("/oauth/token"));
    match secret {
        Some(secret) => request = request.basic_auth(client_id, Some(secret)),
        None => form.push(("client_id".into(), client_id.into())),
    }
    let response = request.form(&form).send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body: Value = response.json().await.unwrap_or(Value::Null);
    (status, headers, body)
}

/// Decode a JWT's header and payload (no verification).
pub fn decode_jwt(token: &str) -> (Value, Value) {
    let mut parts = token.split('.');
    let decode = |part: &str| -> Value {
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
    };
    let header = decode(parts.next().unwrap());
    let payload = decode(parts.next().unwrap());
    (header, payload)
}

/// Verify a JWT against the server's JWKS.
pub async fn verify_with_jwks(app: &App, token: &str) -> Value {
    let jwks: hekatekey_identity::signing_key::Jwks =
        reqwest::get(app.url("/.well-known/jwks.json"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
    let verified = hekatekey_identity::token::verify_jws(token, &jwks).expect("signature verifies");
    serde_json::from_slice(&verified.payload).unwrap()
}
