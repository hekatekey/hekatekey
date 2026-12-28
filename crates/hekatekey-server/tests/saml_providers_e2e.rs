//! SAML identity providers on the hosted sign-in page, and what an
//! administrator decides about them: linking by email, sign-in without a
//! request, groups, and metadata by URL.

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::saml::xmldsig::sign_enveloped_xml;
use hekatekey_identity::saml::{
    build_signed_saml_response, certificate_fingerprint, generate_idp_metadata, generate_saml_id,
    parse_authn_request_redirect, ParsedAuthnRequest, SamlAttribute, SamlResponseBuildParams,
    SamlXmlSigner, AUTHN_CONTEXT_PASSWORD_PROTECTED, NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_PERSISTENT,
    NAMEID_FORMAT_TRANSIENT, NAMEID_FORMAT_UNSPECIFIED,
};
use hekatekey_server::testing::oauth::{add_member, call};
use hekatekey_server::testing::oidc::{
    decode_jwt, exchange, make_operator, register, signup, web_client, Authorize, Browser, Landing,
    Page, PASSWORD,
};
use hekatekey_server::testing::saml::{signer, SamlRealm, Sp};
use hekatekey_server::testing::scim::{bearer, send};
use hekatekey_server::testing::tls::{Route, TestHttps};
use hekatekey_server::testing::App;
use serde_json::{json, Value};
use uuid::Uuid;

const PROVIDERS: &str = "/organizations/current/saml/providers";
const REDIRECT: &str = "https://app.example.test/callback";

/// The identity provider `corp` of realm `acme`.
struct Corp {
    realm: SamlRealm,
    key: Arc<SamlXmlSigner>,
    id: String,
}

fn describe(entity_id: &str, sso: &str, keys: &[&SamlXmlSigner]) -> String {
    let certificates: Vec<&str> = keys.iter().map(|k| k.cert_pem()).collect();
    generate_idp_metadata(entity_id, sso, None, false, &certificates).unwrap()
}

const IDP: &str = "https://idp.corp.test";
const SSO: &str = "https://idp.corp.test/sso";

fn fingerprint(key: &SamlXmlSigner) -> String {
    certificate_fingerprint(key.cert_pem()).unwrap()
}

impl Corp {
    async fn new(label: &str) -> Option<Self> {
        let realm = SamlRealm::new(label).await?;
        let mut corp = Corp {
            realm,
            key: signer("corp"),
            id: String::new(),
        };
        let mut body = corp.settings(json!({}));
        body["alias"] = json!("corp");
        let (status, created) = corp.owner("POST", PROVIDERS, body).await;
        assert_eq!(status, 201, "{created}");
        // Nothing is trusted that nobody turned on.
        assert_eq!(created["linkByEmail"], false);
        assert_eq!(created["allowIdpInitiated"], false);
        assert_eq!(created["groupMappings"], json!([]));
        corp.id = created["id"].as_str().unwrap().to_string();
        let audited = corp.audited("saml_provider_created").await.remove(0);
        for (name, value) in [
            ("enabled", json!(true)),
            ("entityId", json!(IDP)),
            ("ssoUrl", json!(SSO)),
            ("certificateSha256", json!([fingerprint(&corp.key)])),
            ("wantAssertionsSigned", json!(true)),
            ("jitProvisioning", json!(true)),
            ("linkByEmail", json!(false)),
            ("allowIdpInitiated", json!(false)),
            ("groupMappings", json!([])),
            ("principalType", json!("subject")),
        ] {
            assert_eq!(audited[name], value, "{name}");
        }
        Some(corp)
    }

    /// The provider's settings, `patch` over the usual ones.
    fn settings(&self, patch: Value) -> Value {
        let mut body = json!({
            "displayName": "Corp",
            "entityId": IDP,
            "ssoUrl": SSO,
            "x509CertsPem": [self.key.cert_pem()],
        });
        for (name, value) in patch.as_object().unwrap() {
            body[name] = value.clone();
        }
        body
    }

    async fn owner(&self, method: &str, path: &str, body: Value) -> (u16, Value) {
        let url = self.realm.app.url(path);
        let api = &self.realm.owner.api;
        let request = api.request(method.parse().unwrap(), url).json(&body);
        let (status, _, answer) = call(request).await;
        (status, answer)
    }

    async fn put(&self, patch: Value) -> (u16, Value) {
        let path = format!("{PROVIDERS}/{}", self.id);
        self.owner("PUT", &path, self.settings(patch)).await
    }

    async fn configure(&self, patch: Value) {
        let (status, answer) = self.put(patch).await;
        assert_eq!(status, 200, "{answer}");
    }

    fn respond(&self, says: &Says) -> String {
        self.signed(&self.key, says)
    }

    fn signed(&self, key: &SamlXmlSigner, says: &Says) -> String {
        let (sp, acs) = self.names();
        build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: IDP,
                sp_entity_id: &sp,
                acs_url: &acs,
                in_response_to: says.request.as_deref(),
                name_id: &says.name_id,
                name_id_format: says.format,
                session_index: "_s",
                email: says.email.as_deref(),
                groups: &says.groups,
                attributes: &says.attributes,
                sign_response: true,
                sign_assertion: true,
                now: Utc::now(),
                authn_instant: says.authenticated,
                omit_authn_statement: says.no_statement,
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            key,
        )
        .unwrap()
        .base64
    }

    /// This server's entity id and ACS URL, as the provider knows them.
    fn names(&self) -> (String, String) {
        let base = format!("{}/saml/{}", self.realm.app.base, self.realm.owner.org);
        (format!("{base}/metadata"), format!("{base}/corp/acs"))
    }

    async fn post(&self, browser: &Browser, response: &str, relay: &str) -> Page {
        let fields = [
            ("SAMLResponse".to_string(), response.to_string()),
            ("RelayState".to_string(), relay.to_string()),
        ];
        browser.post_form("/saml/acme/corp/acs", &fields).await
    }

    /// Answer the request `page` sent the browser to the provider with.
    async fn answer(&self, browser: &Browser, page: &Page, says: Says) -> Page {
        let request = request_of(page);
        let (sp, acs) = self.names();
        assert_eq!((request.issuer, request.acs_url), (sp, Some(acs)));
        let response = self.respond(&says.to(&request.id));
        self.post(browser, &response, "").await
    }

    /// A whole sign-in of its own in a new browser.
    async fn sign_in(&self, says: Says) -> (Browser, Page) {
        let browser = Browser::new(&self.realm.app);
        let started = browser.get("/saml/acme/corp/login").await;
        let page = self.answer(&browser, &started, says).await;
        (browser, page)
    }

    async fn audited(&self, event: &str) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT metadata FROM hekatekey_audit_events WHERE event_type = $1 ORDER BY created_at, event_id",
        )
        .bind(event)
        .fetch_all(&self.realm.pool)
        .await
        .unwrap()
    }
}

/// The request in the redirect `page` to the provider.
fn request_of(page: &Page) -> ParsedAuthnRequest {
    assert_eq!(page.status, 303, "{}", page.body);
    let location = url::Url::parse(&page.location().unwrap()).unwrap();
    assert_eq!(location.host_str(), Some("idp.corp.test"), "{location}");
    let (_, request) = location
        .query_pairs()
        .find(|(name, _)| name == "SAMLRequest")
        .unwrap();
    parse_authn_request_redirect(&request).unwrap()
}

/// What the provider says about the user.
struct Says {
    request: Option<String>,
    name_id: String,
    format: &'static str,
    email: Option<String>,
    attributes: Vec<SamlAttribute>,
    groups: Vec<String>,
    authenticated: DateTime<Utc>,
    no_statement: bool,
}

fn user(email: &str) -> Says {
    Says {
        request: None,
        name_id: email.into(),
        format: NAMEID_FORMAT_EMAIL,
        email: Some(email.into()),
        attributes: Vec::new(),
        groups: Vec::new(),
        authenticated: Utc::now(),
        no_statement: false,
    }
}

impl Says {
    fn to(mut self, request: &str) -> Self {
        self.request = Some(request.into());
        self
    }

    /// Only a NameID of `format`, no email attribute.
    fn named_as(mut self, format: &'static str) -> Self {
        self.format = format;
        self.email = None;
        self
    }

    /// The user signed in to the provider that long ago.
    fn ago(mut self, ago: Duration) -> Self {
        self.authenticated = Utc::now() - ago;
        self
    }

    fn groups(mut self, groups: &[&str]) -> Self {
        self.groups = groups.iter().map(|g| g.to_string()).collect();
        self
    }
}

async fn signed_in_as(browser: &Browser) -> Value {
    browser.get("/auth/me").await.json()["user"]["email"].clone()
}

/// The application gets a code, through the consent page if there is one.
async fn code(browser: &Browser, landing: Landing) -> String {
    let landing = match landing {
        Landing::Page(page) => browser.approve(&page).await,
        landing => landing,
    };
    let (url, params) = landing.client();
    assert!(url.starts_with(REDIRECT), "{url}");
    let get = |name: &str| params.iter().find(|(n, _)| n == name).map(|p| p.1.clone());
    assert_eq!(get("state").as_deref(), Some("the-state"), "{url}");
    get("code").unwrap()
}

async fn application(realm: &SamlRealm) -> Authorize {
    let (client, _) = register(&realm.app, &realm.owner, web_client(REDIRECT)).await;
    Authorize::new(&client, REDIRECT).set("state", "the-state")
}

const AUTHORIZE: [&str; 2] = ["", "/realms/acme/protocol/openid-connect/auth"];

/// The authorization request at the native endpoint, or the realm's.
fn authorize_url(realm: &SamlRealm, request: &Authorize, endpoint: &str) -> String {
    let url = request.url(&realm.app.base);
    match endpoint {
        "" => url,
        _ => format!("{endpoint}?{}", url.split_once('?').unwrap().1),
    }
}

#[tokio::test]
async fn the_sign_in_page_offers_the_provider_and_resumes_the_application() {
    let Some(corp) = Corp::new("saml_idp_page").await else {
        return;
    };
    let mut off = corp.settings(json!({ "enabled": false }));
    off["alias"] = json!("off");
    assert_eq!(corp.owner("POST", PROVIDERS, off).await.0, 201);
    let request = application(&corp.realm).await;

    for endpoint in AUTHORIZE {
        let browser = Browser::new(&corp.realm.app);
        let url = authorize_url(&corp.realm, &request, endpoint);
        let page = browser.open(&url).await.page();
        let label = page.text("a#idp-corp").unwrap();
        assert!(label.contains("Corp"), "{label}");
        assert!(!page.has("a#idp-off"));

        let href = page.attr("a#idp-corp", "href").unwrap();
        let started = browser.get(&href).await;
        // Nothing about the application's request leaves this server.
        assert!(!started.location().unwrap().contains("RelayState"));
        let done = corp.answer(&browser, &started, user("ada@acme.test")).await;
        assert_eq!(done.status, 303, "{}", done.body);
        let prefix = if endpoint.is_empty() {
            ""
        } else {
            "/realms/acme"
        };
        let resume = done.location().unwrap();
        assert!(
            resume.starts_with(&format!("{prefix}/oauth/authorize/resume?interaction=")),
            "{resume}"
        );
        code(&browser, browser.follow(done).await).await;
        assert_eq!(signed_in_as(&browser).await, "ada@acme.test");
    }
    let logins = corp.audited("saml_login_succeeded").await;
    assert_eq!(logins[0]["resolution"], "jit_provisioned");
    assert_eq!(logins[1]["resolution"], "existing_link");
    assert_eq!(logins[1]["idpInitiated"], false);

    corp.realm.finish().await;
}

/// What the organization demands has its page in the application's request.
#[tokio::test]
async fn a_required_action_comes_before_the_session() {
    let Some(corp) = Corp::new("saml_idp_actions").await else {
        return;
    };
    let realm = &corp.realm;
    let token = send(realm.owner.api.post(realm.app.url("/auth/token"))).await;
    let admin = bearer(token.body["access_token"].as_str().unwrap());
    let api = async |method: &str, path: &str, body: Value| {
        let url = realm.app.url(&format!("/admin/realms/acme{path}"));
        let request = admin.request(method.parse().unwrap(), url).json(&body);
        send(request).await
    };
    let terms = "/authentication/required-actions/TERMS_AND_CONDITIONS";
    let default = json!({ "enabled": true, "defaultAction": true });
    assert_eq!(api("PUT", terms, default).await.status, 204);

    let request = application(realm).await;
    let url = authorize_url(realm, &request, AUTHORIZE[1]);
    let through = async |email: &str| {
        let browser = Browser::new(&realm.app);
        let page = browser.open(&url).await.page();
        let href = page.attr("a#idp-corp", "href").unwrap();
        let started = browser.get(&href).await;
        let done = corp.answer(&browser, &started, user(email)).await;
        let landing = browser.follow(done).await;
        (browser, landing)
    };
    let (browser, landing) = through("ada@acme.test").await;
    let page = landing.page();
    let action = page.attr("#kc-action", "data-action");
    assert_eq!(action.as_deref(), Some("TERMS_AND_CONDITIONS"));
    assert_eq!(browser.get("/auth/me").await.status, 401);
    let accepted = browser.submit(&page, &[], Some(("accept", "on"))).await;
    code(&browser, accepted).await;
    assert_eq!(signed_in_as(&browser).await, "ada@acme.test");

    // With no application there is no page for it, and no session.
    let (other, refused) = corp.sign_in(user("eve@acme.test")).await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(other.get("/auth/me").await.status, 401);

    // Who has no password here is not asked for a new one, and whoever
    // demands it is told that it waits.
    let ada = api("GET", "/users?email=ada@acme.test", json!({})).await;
    let ada = format!("/users/{}", ada.body[0]["id"].as_str().unwrap());
    let demanded = json!({ "requiredActions": ["UPDATE_PASSWORD"] });
    assert_eq!(api("PUT", &ada, demanded).await.status, 204);
    let waiting = corp.audited("required_actions_not_asked").await;
    assert_eq!(waiting.len(), 1);
    let why = json!([{
        "action": "UPDATE_PASSWORD",
        "reason": "the user has no password or passkey here",
    }]);
    assert_eq!(waiting[0]["actions"], why);
    let (browser, landing) = through("ada@acme.test").await;
    code(&browser, landing).await;
    let kept = api("GET", &ada, json!({})).await;
    assert_eq!(kept.body["requiredActions"], json!(["UPDATE_PASSWORD"]));

    // One made for them with the same request does not wait.
    let bob = json!({ "username": "bob", "email": "bob@acme.test", "enabled": true });
    let bob = api("POST", "/users", bob).await;
    let bob = bob.header("location").unwrap();
    let bob = format!("/users/{}", bob.rsplit('/').next().unwrap());
    corp.configure(json!({ "linkByEmail": true })).await;
    let (_, landing) = through("bob@acme.test").await;
    landing.page();
    let before = corp.audited("required_actions_not_asked").await.len();
    let first = json!({ "type": "password", "value": PASSWORD, "temporary": true });
    let done = api("PUT", &format!("{bob}/reset-password"), first.clone()).await;
    assert_eq!(done.status, 204, "{}", done.text);
    let done = api("PUT", &bob, json!({ "credentials": [first] })).await;
    assert_eq!(done.status, 204, "{}", done.text);
    let after = corp.audited("required_actions_not_asked").await.len();
    assert_eq!(before, after);
    corp.realm.finish().await;
}

/// A sign-in that waits at a page is as good as the provider that vouched for
/// it.
#[tokio::test]
async fn a_sign_in_waiting_at_a_page_ends_with_its_provider() {
    let Some(corp) = Corp::new("saml_idp_unfinished").await else {
        return;
    };
    let request = application(&corp.realm).await;
    let url = authorize_url(&corp.realm, &request, AUTHORIZE[1]);
    let (earlier, _) = corp.sign_in(user("ada@acme.test")).await;
    let storage = corp.realm.app.state.storage();
    for event in ["disabled", "unlinked", "signed out"] {
        let browser = Browser::new(&corp.realm.app);
        let page = browser.open(&url).await.page();
        let href = page.attr("a#idp-corp", "href").unwrap();
        let started = browser.get(&href).await;
        let done = corp.answer(&browser, &started, user("ada@acme.test")).await;
        let consent = browser.follow(done).await.page();
        assert!(consent.has("button#consent-approve"), "{}", consent.body);
        let account = "SELECT user_id FROM hekatekey_users WHERE email = 'ada@acme.test'";
        let account: uuid::Uuid = sqlx::query_scalar(account)
            .fetch_one(&corp.realm.pool)
            .await
            .unwrap();
        match event {
            "disabled" => corp.configure(json!({ "enabled": false })).await,
            "unlinked" => {
                let unlink = "DELETE FROM hekatekey_saml_federated_identities";
                sqlx::query(unlink).execute(&corp.realm.pool).await.unwrap();
            }
            _ => {
                let ended = storage.sessions.revoke_all_sessions_for_user(account);
                ended.await.unwrap();
            }
        }
        let answer = browser.approve(&consent).await;
        assert!(answer.param("code").is_none(), "{event}");
        let page = answer.page();
        assert!(page.has("input[name=password]"), "{event}: {}", page.body);
        // The session it had started is over; one from before is not, unless
        // that was the event.
        assert!(signed_in_as(&browser).await.is_null(), "{event}");
        let kept = event != "signed out";
        assert_eq!(signed_in_as(&earlier).await.is_string(), kept, "{event}");
        corp.configure(json!({ "linkByEmail": true })).await;
    }
    corp.realm.finish().await;
}

/// The provider is disabled while its answer is being read.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_disabled_meanwhile_signs_nobody_in() {
    let Some(corp) = Corp::new("saml_idp_meanwhile").await else {
        return;
    };
    corp.sign_in(user("ada@acme.test")).await;
    let request = application(&corp.realm).await;
    let url = authorize_url(&corp.realm, &request, AUTHORIZE[1]);
    let browser = Browser::new(&corp.realm.app);
    let page = browser.open(&url).await.page();
    let href = page.attr("a#idp-corp", "href").unwrap();
    let started = browser.get(&href).await;

    let mut held = corp.realm.pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM hekatekey_saml_auth_requests FOR UPDATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let answered = corp.answer(&browser, &started, user("ada@acme.test"));
    let disabled = async {
        let blocked = "SELECT count(*) FROM pg_stat_activity \
                       WHERE datname = current_database() AND wait_event_type = 'Lock'";
        while sqlx::query_scalar::<_, i64>(blocked)
            .fetch_one(&corp.realm.pool)
            .await
            .unwrap()
            == 0
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        corp.configure(json!({ "enabled": false })).await;
        held.rollback().await.unwrap();
    };
    let (_, ()) = tokio::join!(answered, disabled);
    assert!(signed_in_as(&browser).await.is_null());
    corp.realm.finish().await;
}

/// `name=value` of the cookies `page` sets, and whether each is `Lax`.
fn set_cookies(page: &Page) -> Vec<(String, bool)> {
    page.headers
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap())
        .map(|v| {
            let pair = v.split(';').next().unwrap().to_string();
            (pair, v.contains("SameSite=Lax"))
        })
        .collect()
}

#[tokio::test]
async fn the_answer_needs_no_cookie_that_a_cross_site_form_lacks() {
    let Some(corp) = Corp::new("saml_idp_cookies").await else {
        return;
    };
    let request = application(&corp.realm).await;
    let browser = Browser::new(&corp.realm.app);
    let first = browser.get(&request.url(&corp.realm.app.base)).await;
    let binding = set_cookies(&first);
    assert!(binding
        .iter()
        .any(|(c, _)| c.starts_with("hekatekey_browser=")));
    let page = browser.follow(first).await.page();
    let href = page.attr("a#idp-corp", "href").unwrap();
    let started = browser.get(&href).await;

    // The provider's page submits the form: only the cookies that are not
    // `SameSite=Lax` come along.
    let crossing: Vec<String> = set_cookies(&started)
        .into_iter()
        .filter_map(|(cookie, lax)| (!lax).then_some(cookie))
        .collect();
    assert_eq!(crossing.len(), 1);
    let request = request_of(&started).id;
    let response = corp.respond(&user("ada@acme.test").to(&request));
    let bare = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let done = bare
        .post(corp.realm.app.url("/saml/acme/corp/acs"))
        .header("origin", IDP)
        .header("sec-fetch-site", "cross-site")
        .header("cookie", crossing.join("; "))
        .form(&[("SAMLResponse", &response)])
        .send()
        .await
        .unwrap();
    assert_eq!(done.status(), 303);
    let resume = done.headers()["location"].to_str().unwrap().to_string();
    let session = done.headers()["set-cookie"].to_str().unwrap();
    let session = session.split(';').next().unwrap().to_string();
    assert!(session.starts_with("hekatekey_session="));

    // The session alone, without this browser's binding, resumes nothing.
    let resumed = |cookies: String| {
        let request = bare.get(corp.realm.app.url(&resume));
        async move { request.header("cookie", cookies).send().await.unwrap() }
    };
    assert_eq!(resumed(session.clone()).await.status(), 400);
    let resumed = resumed(format!("{session}; {}", binding[0].0)).await;
    assert_eq!(resumed.status(), 303);

    corp.realm.finish().await;
}

#[tokio::test]
async fn a_hint_goes_straight_to_the_provider_once() {
    let Some(corp) = Corp::new("saml_idp_hint").await else {
        return;
    };
    let request = application(&corp.realm).await;
    for endpoint in AUTHORIZE {
        let hinted = request.clone().set("kc_idp_hint", "Corp");
        let browser = Browser::new(&corp.realm.app);
        let mut page = browser
            .get(&authorize_url(&corp.realm, &hinted, endpoint))
            .await;
        let login = page.location().unwrap();
        assert!(login.contains("/corp/login?interaction="), "{login}");
        page = browser.get(&login).await;
        let done = corp.answer(&browser, &page, user("ada@acme.test")).await;
        code(&browser, browser.follow(done).await).await;

        // Whoever returns without having signed in there chooses again.
        let browser = Browser::new(&corp.realm.app);
        let page = browser
            .get(&authorize_url(&corp.realm, &hinted, endpoint))
            .await;
        let login = page.location().unwrap();
        let (_, interaction) = login.rsplit_once("interaction=").unwrap();
        let resume = format!("/oauth/authorize/resume?interaction={interaction}");
        assert!(browser.open(&resume).await.page().has("a#idp-corp"));

        let unknown = request.clone().set("kc_idp_hint", "nobody");
        let url = authorize_url(&corp.realm, &unknown, endpoint);
        let page = Browser::new(&corp.realm.app).open(&url).await.page();
        assert!(page.has("input[name=password]"), "{}", page.body);
    }

    // No page may be shown, the provider's included.
    let silent = request.set("kc_idp_hint", "corp").set("prompt", "none");
    let browser = Browser::new(&corp.realm.app);
    let landing = browser.open(&silent.url(&corp.realm.app.base)).await;
    assert_eq!(landing.param("error").as_deref(), Some("login_required"));

    corp.realm.finish().await;
}

#[tokio::test]
async fn a_service_provider_gets_its_assertion_through_the_provider() {
    let Some(corp) = Corp::new("saml_idp_for_sp").await else {
        return;
    };
    let sp = Sp::new("reports");
    corp.realm.client(sp.client(json!({}))).await;

    // From the page.
    let browser = Browser::new(&corp.realm.app);
    let (id, xml) = sp.authn(&corp.realm.app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let url = sp.redirect(&corp.realm.app, &xml, None);
    let page = browser.open(&url).await.page();
    let started = browser.get(&page.attr("a#idp-corp", "href").unwrap()).await;
    let done = corp.answer(&browser, &started, user("ada@acme.test")).await;
    let page = browser.follow(done).await.page();
    let assertion = corp.realm.assertion(&page, &sp, Some(&id)).await;
    assert_eq!(assertion.name_id, "ada@acme.test");

    // By a hint in the URL, with either binding.
    for posted in [false, true] {
        let browser = Browser::new(&corp.realm.app);
        let (id, xml) = sp.authn(&corp.realm.app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
        let landing = if posted {
            let endpoint = "/realms/acme/protocol/saml?kc_idp_hint=corp";
            let page = browser.post_form(endpoint, &sp.post(&id, &xml)).await;
            browser.follow(page).await
        } else {
            let url = sp.redirect(&corp.realm.app, &xml, None);
            browser.open(&format!("{url}&kc_idp_hint=corp")).await
        };
        let (url, _) = landing.client();
        assert!(url.starts_with(SSO), "{url}");
        let started = Page {
            status: 303,
            url: String::new(),
            headers: [(
                "location".parse().unwrap(),
                url.parse::<reqwest::header::HeaderValue>().unwrap(),
            )]
            .into_iter()
            .collect(),
            body: String::new(),
        };
        let done = corp.answer(&browser, &started, user("ada@acme.test")).await;
        let page = browser.follow(done).await.page();
        corp.realm.assertion(&page, &sp, Some(&id)).await;
    }

    // Another organization's provider does not answer for this one's client.
    let other = signup(&corp.realm.app, "owner@globex.test", "Globex").await;
    let mut body = corp.settings(json!({}));
    body["alias"] = json!("globex");
    let created = other.api.post(corp.realm.app.url(PROVIDERS)).json(&body);
    assert_eq!(call(created).await.0, 201);
    let browser = Browser::new(&corp.realm.app);
    let (_, xml) = sp.authn(&corp.realm.app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
    let url = sp.redirect(&corp.realm.app, &xml, None);
    let page = browser.open(&url).await.page();
    assert!(!page.has("a#idp-globex"));
    let (_, interaction) = page.url.split_once("interaction=").unwrap();
    let elsewhere = format!(
        "/auth/broker/{}/globex/login?interaction={interaction}",
        other.org
    );
    assert_eq!(browser.get(&elsewhere).await.status, 400);

    corp.realm.finish().await;
}

#[tokio::test]
async fn another_browser_neither_starts_nor_finishes_the_sign_in() {
    let Some(corp) = Corp::new("saml_idp_browser").await else {
        return;
    };
    let request = application(&corp.realm).await;
    let (mine, theirs) = (Browser::new(&corp.realm.app), Browser::new(&corp.realm.app));
    let page = mine.open(&request.url(&corp.realm.app.base)).await.page();
    let href = page.attr("a#idp-corp", "href").unwrap();
    assert_eq!(theirs.get(&href).await.status, 400);

    let started = mine.get(&href).await;
    let response = corp.respond(&user("ada@acme.test").to(&request_of(&started).id));
    let refused = corp.post(&theirs, &response, "").await;
    assert_eq!(refused.status, 400, "{}", refused.body);
    assert_eq!(theirs.get("/auth/me").await.status, 401);

    // The request is still the first browser's, once: again it is refused
    // with the cookie the first answer took away.
    let binding = set_cookies(&started);
    let done = corp.post(&mine, &response, "").await;
    assert_eq!(done.status, 303, "{}", done.body);
    code(&mine, mine.follow(done).await).await;
    let again = reqwest::Client::new()
        .post(corp.realm.app.url("/saml/acme/corp/acs"))
        .header("cookie", &binding[0].0)
        .form(&[("SAMLResponse", &response)])
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 400);
    let reason = again.text().await.unwrap();
    assert!(reason.contains("already"), "{reason}");

    // The application's request ran out before the answer came.
    let page = theirs.open(&request.url(&corp.realm.app.base)).await.page();
    let started = theirs.get(&page.attr("a#idp-corp", "href").unwrap()).await;
    sqlx::query("UPDATE hekatekey_interactions SET expires_at = now() - interval '1 minute'")
        .execute(&corp.realm.pool)
        .await
        .unwrap();
    let late = corp.answer(&theirs, &started, user("ada@acme.test")).await;
    assert_eq!(late.status, 400, "{}", late.body);
    assert_eq!(theirs.get("/auth/me").await.status, 401);

    corp.realm.finish().await;
}

/// Neither an account nor a link, of somebody new or of a member the
/// provider's email would link.
#[tokio::test]
async fn a_refused_sign_in_leaves_nothing() {
    let Some(corp) = Corp::new("saml_idp_nothing").await else {
        return;
    };
    corp.configure(json!({ "linkByEmail": true })).await;
    let (app, owner) = (&corp.realm.app, &corp.realm.owner.api);
    add_member(app, owner, "member@acme.test", "member").await;
    let request = application(&corp.realm).await;
    let left = || async {
        sqlx::query_scalar::<_, i64>(
            "SELECT (SELECT count(*) FROM hekatekey_users) \
                  + (SELECT count(*) FROM hekatekey_saml_federated_identities)",
        )
        .fetch_one(&corp.realm.pool)
        .await
        .unwrap()
    };
    let before = left().await;
    for email in ["ada@acme.test", "member@acme.test"] {
        for old in [false, true] {
            let request = match old {
                true => request.clone().set("prompt", "login"),
                false => request.clone(),
            };
            let browser = Browser::new(&corp.realm.app);
            let page = browser.open(&request.url(&corp.realm.app.base)).await;
            let href = page.page().attr("a#idp-corp", "href").unwrap();
            let started = browser.get(&href).await;
            let mut says = user(email);
            if old {
                says = says.ago(Duration::minutes(10));
            } else {
                sqlx::query("DELETE FROM hekatekey_interactions")
                    .execute(&corp.realm.pool)
                    .await
                    .unwrap();
            }
            let answered = corp.answer(&browser, &started, says).await;
            assert_eq!(answered.status, 400, "{email}, {old}: {}", answered.body);
            assert_eq!(left().await, before, "{email}, {old}");
        }
    }
    corp.realm.finish().await;
}

#[tokio::test]
async fn a_response_nobody_asked_for_is_accepted_only_where_allowed() {
    let Some(corp) = Corp::new("saml_idp_initiated").await else {
        return;
    };
    let browser = Browser::new(&corp.realm.app);
    let sent = Utc::now();
    let unasked = corp.respond(&user("ada@acme.test"));
    let refused = corp.post(&browser, &unasked, "/reports").await;
    assert_eq!(refused.status, 400, "{}", refused.body);

    corp.configure(json!({ "allowIdpInitiated": true })).await;
    let done = corp.post(&browser, &unasked, "/reports").await;
    assert_eq!(done.location().as_deref(), Some("/reports"));
    assert_eq!(signed_in_as(&browser).await, "ada@acme.test");
    let logins = corp.audited("saml_login_succeeded").await;
    assert_eq!(logins[0]["idpInitiated"], true);

    // Its id is remembered for longer than the 5 minutes it lasts and the
    // clock skew it is still accepted with.
    let forgotten: DateTime<Utc> = sqlx::query_scalar(
        "SELECT expires_at FROM hekatekey_saml_auth_requests WHERE kind = 'assertion_replay'",
    )
    .fetch_one(&corp.realm.pool)
    .await
    .unwrap();
    assert!(forgotten > sent + Duration::minutes(5) + Duration::seconds(60));

    // Once, and only to a path of this server.
    let browser = Browser::new(&corp.realm.app);
    assert_eq!(corp.post(&browser, &unasked, "").await.status, 400);
    let again = corp.respond(&user("ada@acme.test"));
    let done = corp.post(&browser, &again, "https://evil.test/").await;
    assert_eq!(done.location().as_deref(), Some("/"));

    // An answer to a request still needs the browser that made it.
    let stray = corp.respond(&user("ada@acme.test").to(&generate_saml_id()));
    assert_eq!(corp.post(&browser, &stray, "").await.status, 400);

    corp.realm.finish().await;
}

#[tokio::test]
async fn an_email_links_only_where_allowed_and_never_an_operator() {
    let Some(corp) = Corp::new("saml_idp_linking").await else {
        return;
    };
    let app = &corp.realm.app;
    add_member(app, &corp.realm.owner.api, "bob@acme.test", "member").await;
    signup(app, "eve@globex.test", "Globex").await;
    let operator = signup(app, "ops@hekatekey.test", "Operators").await;
    make_operator(app, &operator).await;
    corp.realm
        .app
        .state
        .storage()
        .orgs
        .add_member(
            corp.realm.owner.org.parse().unwrap(),
            operator.user_id.parse().unwrap(),
            hekatekey_identity::role::Role::Member,
            hekatekey_identity::role::MemberStatus::Active,
        )
        .await
        .unwrap();

    let refused = |email: &'static str| {
        let corp = &corp;
        async move {
            let (browser, page) = corp.sign_in(user(email)).await;
            assert_eq!(page.status, 403, "{email}: {}", page.body);
            assert_eq!(browser.get("/auth/me").await.status, 401);
        }
    };
    refused("bob@acme.test").await;
    refused("owner@acme.test").await;

    corp.configure(json!({ "linkByEmail": true })).await;
    let (browser, page) = corp.sign_in(user("bob@acme.test")).await;
    assert_eq!(page.status, 303, "{}", page.body);
    assert_eq!(signed_in_as(&browser).await, "bob@acme.test");
    refused("ops@hekatekey.test").await;
    refused("eve@globex.test").await;
    assert_eq!(corp.audited("broker_identity_linked").await.len(), 1);

    // A NameID is an email only when its format says so.
    let persistent = || user("cat@acme.test").named_as(NAMEID_FORMAT_PERSISTENT);
    add_member(app, &corp.realm.owner.api, "cat@acme.test", "member").await;
    assert_eq!(corp.sign_in(persistent()).await.1.status, 400);
    corp.configure(json!({ "linkByEmail": false })).await;
    let nobody = user("dan@acme.test").named_as(NAMEID_FORMAT_PERSISTENT);
    assert_eq!(corp.sign_in(nobody).await.1.status, 400);
    corp.configure(json!({ "linkByEmail": true })).await;
    let by_name = user("cat@acme.test").named_as(NAMEID_FORMAT_EMAIL);
    assert_eq!(corp.sign_in(by_name).await.1.status, 303);
    // Linked, the format does not matter any more.
    assert_eq!(corp.sign_in(persistent()).await.1.status, 303);

    // The links go with the provider: the next one of the same entity id
    // starts without any.
    let path = format!("{PROVIDERS}/{}", corp.id);
    assert_eq!(corp.owner("DELETE", &path, Value::Null).await.0, 204);
    let mut body = corp.settings(json!({}));
    body["alias"] = json!("corp");
    assert_eq!(corp.owner("POST", PROVIDERS, body).await.0, 201);
    refused("bob@acme.test").await;

    corp.realm.finish().await;
}

#[tokio::test]
async fn the_provider_decides_about_the_mapped_groups_only() {
    let Some(corp) = Corp::new("saml_idp_groups").await else {
        return;
    };
    let org: Uuid = corp.realm.owner.org.parse().unwrap();
    let storage = corp.realm.app.state.storage().clone();
    let group = |name: &'static str, parent: Option<Uuid>| {
        let groups = storage.groups.clone();
        async move {
            groups
                .create_group(org, name, parent)
                .await
                .unwrap()
                .group_id
        }
    };
    let engineering = group("engineering", None).await;
    let support = group("support", None).await;
    let unmapped = group("unmapped", None).await;
    let admins = group("admins", None).await;
    let night = group("night shift", Some(admins)).await;
    let promoted = group("promoted", None).await;
    let leads = group("leads", None).await;
    const REALM: &str = "/admin/realms/acme";
    let get = |path: String| {
        let realm = &corp.realm;
        async move { realm.call("GET", &path, Value::Null).await }
    };
    let management = get(format!("{REALM}/clients?clientId=realm-management")).await;
    let management = management.body[0]["id"].as_str().unwrap().to_string();
    let role = get(format!("{REALM}/clients/{management}/roles/manage-users")).await;
    let make_admin = |id: Uuid| {
        let path = format!("{REALM}/groups/{id}/role-mappings/clients/{management}");
        let (corp, role) = (&corp, json!([role.body]));
        async move {
            let mapped = corp.realm.call("POST", &path, role).await;
            assert_eq!(mapped.status, 204, "{}", mapped.text);
        }
    };
    make_admin(admins).await;
    // By a composite role.
    let post = |path: String, body: Value| {
        let realm = &corp.realm;
        async move { realm.call("POST", &path, body).await.status }
    };
    let lead = format!("{REALM}/roles/lead");
    assert_eq!(
        post(format!("{REALM}/roles"), json!({ "name": "lead" })).await,
        201
    );
    assert_eq!(
        post(format!("{lead}/composites"), json!([role.body])).await,
        204
    );
    let composite = get(lead).await.body;
    let mapping = format!("{REALM}/groups/{leads}/role-mappings/realm");
    assert_eq!(post(mapping, json!([composite])).await, 204);

    let mapped = |pairs: &[(&str, Uuid)]| {
        let mappings: Vec<Value> = pairs
            .iter()
            .map(|(value, id)| json!({ "value": value, "groupId": id }))
            .collect();
        json!({ "groupMappings": mappings })
    };
    // A group that administers the realm, by its own role, its parent's or a
    // composite one, a group that is nobody's, and a mapping of nothing.
    for bad in [
        ("a", admins),
        ("a", night),
        ("a", leads),
        ("a", Uuid::now_v7()),
        ("", support),
    ] {
        let (status, answer) = corp.put(mapped(&[bad])).await;
        assert_eq!(status, 400, "{answer}");
    }
    corp.configure(mapped(&[
        ("eng", engineering),
        ("eng-oncall", engineering),
        ("sup", support),
        ("boss", promoted),
    ]))
    .await;

    let ada = |groups: &[&str]| user("ada@acme.test").groups(groups);
    let (browser, page) = corp
        .sign_in(ada(&["eng", "unmapped", "unheard of", "boss"]))
        .await;
    assert_eq!(page.status, 303, "{}", page.body);
    let me = browser.get("/auth/me").await.json();
    let ada_id: Uuid = me["user"]["userId"].as_str().unwrap().parse().unwrap();
    let member_of = || async {
        let mut groups: Vec<Uuid> = storage
            .groups
            .list_groups_for_user(org, ada_id)
            .await
            .unwrap()
            .into_iter()
            .map(|g| g.group_id)
            .collect();
        groups.sort();
        groups
    };
    assert_eq!(member_of().await, [engineering, promoted]);

    // Out of what is no longer asserted; a group given by hand stays.
    let groups = &storage.groups;
    groups
        .add_group_member(org, unmapped, ada_id)
        .await
        .unwrap();
    corp.sign_in(ada(&["eng-oncall", "sup", "boss"])).await;
    let mut expected = vec![engineering, support, unmapped, promoted];
    expected.sort();
    assert_eq!(member_of().await, expected);

    // A mapped group that administers the realm by now is left alone, both
    // ways, and that is on record.
    make_admin(promoted).await;
    corp.sign_in(ada(&["sup"])).await;
    let mut expected = vec![support, unmapped, promoted];
    expected.sort();
    assert_eq!(member_of().await, expected);
    let last = corp
        .audited("saml_groups_synchronized")
        .await
        .pop()
        .unwrap();
    assert_eq!(last["removed"], json!([engineering]));
    assert_eq!(last["refusedAdministering"], json!([promoted]));
    corp.sign_in(user("eve@acme.test").groups(&["boss"])).await;
    let members = groups.list_group_members(org, promoted).await.unwrap();
    assert_eq!(members, [ada_id]);

    // It stops no other change, but no new mapping names it.
    let kept = [("eng", engineering), ("boss", promoted)];
    let mut off = mapped(&kept);
    off["enabled"] = json!(false);
    let (status, answer) = corp.put(off).await;
    assert_eq!(
        (status, &answer["enabled"]),
        (200, &json!(false)),
        "{answer}"
    );
    let (status, answer) = corp.put(mapped(&[("chief", promoted)])).await;
    assert_eq!(status, 400, "{answer}");

    // No group was made for a name nobody mapped.
    let all = groups.list_groups_for_org(org).await.unwrap();
    assert_eq!(all.len(), 7);

    corp.realm.finish().await;
}

/// A provider whose metadata is read from a server of the test.
struct ByUrl {
    corp: Corp,
    server: TestHttps,
}

const DOCUMENT: &str = "/metadata";

impl ByUrl {
    async fn new(label: &str) -> Option<Self> {
        let server = TestHttps::start().await;
        let realm = SamlRealm::reaching(label, Some(&server)).await?;
        let corp = Corp {
            realm,
            key: signer("corp"),
            id: String::new(),
        };
        Some(ByUrl { corp, server })
    }

    fn publish(&self, document: &str) {
        let route = Route::text(document, "application/samlmetadata+xml");
        self.server.set(DOCUMENT, route);
    }

    fn body(&self, patch: Value) -> Value {
        let mut body = json!({
            "displayName": "Corp",
            "metadataUrl": self.server.url(DOCUMENT),
        });
        for (name, value) in patch.as_object().unwrap() {
            body[name] = value.clone();
        }
        body
    }

    async fn create(&mut self, patch: Value) -> (u16, Value) {
        let mut body = self.body(patch);
        body["alias"] = json!("corp");
        let (status, created) = self.corp.owner("POST", PROVIDERS, body).await;
        if status == 201 {
            self.corp.id = created["id"].as_str().unwrap().to_string();
        }
        (status, created)
    }

    /// Nothing is created, for `reason`.
    async fn refused(&mut self, patch: Value, reason: &str) {
        let (status, answer) = self.create(patch.clone()).await;
        assert_eq!(status, 400, "{patch}: {answer}");
        let told = answer["error"].as_str().unwrap();
        assert!(told.contains(reason), "{patch}: {told}");
    }

    async fn view(&self) -> Value {
        let path = format!("{PROVIDERS}/{}", self.corp.id);
        self.corp.owner("GET", &path, Value::Null).await.1
    }

    /// The time to read the metadata again has come.
    async fn due(&self) {
        sqlx::query(
            "UPDATE hekatekey_saml_identity_providers \
                SET metadata_refresh_at = now() - interval '1 minute'",
        )
        .execute(&self.corp.realm.pool)
        .await
        .unwrap();
    }

    /// That much time goes by for the metadata.
    async fn elapse(&self, time: Duration) {
        sqlx::query(
            "UPDATE hekatekey_saml_identity_providers \
                SET metadata_refresh_at = metadata_refresh_at - make_interval(secs => $1), \
                    metadata_valid_until = metadata_valid_until - make_interval(secs => $1)",
        )
        .bind(time.num_seconds() as f64)
        .execute(&self.corp.realm.pool)
        .await
        .unwrap();
    }

    async fn start(&self) -> Page {
        Browser::new(&self.corp.realm.app)
            .get("/saml/acme/corp/login")
            .await
    }

    async fn signs_in_with(&self, key: &SamlXmlSigner) -> bool {
        let browser = Browser::new(&self.corp.realm.app);
        let started = browser.get("/saml/acme/corp/login").await;
        let says = user("ada@acme.test").to(&request_of(&started).id);
        let response = self.corp.signed(key, &says);
        self.corp.post(&browser, &response, "").await.status == 303
    }

    async fn finish(self) {
        self.corp.realm.finish().await;
    }
}

/// `document` with an `ID`, `attributes`, and signed by `key`.
fn signed(document: &str, attributes: &str, key: Option<&SamlXmlSigner>) -> String {
    let named = document.replacen(
        "<md:EntityDescriptor ",
        &format!("<md:EntityDescriptor ID=\"_doc\" {attributes} "),
        1,
    );
    match key {
        Some(key) => sign_enveloped_xml(&named, "_doc", key).unwrap(),
        None => named,
    }
}

#[tokio::test]
async fn metadata_is_read_from_its_url_within_limits() {
    let Some(mut by_url) = ByUrl::new("saml_idp_metadata").await else {
        return;
    };
    let key = by_url.corp.key.clone();
    let good = describe(IDP, SSO, &[&key]);

    // What cannot be used creates nothing.
    let past = "validUntil=\"2020-01-01T00:00:00Z\"";
    let huge = format!("{good}<!--{}-->", "x".repeat(300 * 1024));
    for (document, reason) in [
        ("<nothing/>", "EntityDescriptor"),
        (&huge, "larger than allowed"),
        (&signed(&good, past, None), "it has expired"),
    ] {
        by_url.publish(document);
        by_url.refused(json!({}), reason).await;
    }
    by_url
        .server
        .set(DOCUMENT, Route::text(&good, "text/xml").status(503));
    by_url.refused(json!({}), "status was 503").await;

    by_url.publish(&good);
    // The document at its other names: no scheme but https, and no address
    // but a public one, unless the operator allowed the host.
    let port = url::Url::parse(&by_url.server.url(DOCUMENT)).unwrap();
    let port = port.port().unwrap();
    let connections = by_url.server.connections();
    for (url, reason) in [
        (
            by_url.server.url(DOCUMENT).replace("https://", "http://"),
            "only https",
        ),
        (
            format!("https://127.0.0.1:{port}{DOCUMENT}"),
            "does not fetch",
        ),
        (format!("https://[::1]:{port}{DOCUMENT}"), "does not fetch"),
        (format!("https://10.0.0.1{DOCUMENT}"), "does not fetch"),
        (
            format!("https://169.254.169.254{DOCUMENT}"),
            "does not fetch",
        ),
    ] {
        by_url.refused(json!({ "metadataUrl": url }), reason).await;
    }
    assert_eq!(by_url.server.connections(), connections);
    let pem = key.cert_pem();
    for (patch, reason) in [
        (json!({ "metadataXml": good }), "metadataXml"),
        (json!({ "ssoUrl": SSO }), "ssoUrl"),
        (json!({ "x509CertsPem": [pem] }), "x509CertsPem"),
        (json!({ "entityId": "https://other.test" }), "entityId"),
        (
            json!({ "metadataCertificatePem": "not a certificate" }),
            "invalid X.509 certificate",
        ),
        (
            json!({ "metadataCertificatePem": pem }),
            "not signed by the metadata certificate",
        ),
        (
            json!({ "metadataUrl": null, "metadataCertificatePem": pem }),
            "metadataUrl",
        ),
    ] {
        by_url.refused(patch, reason).await;
    }

    let future = "validUntil=\"2099-01-01T00:00:00Z\"";
    by_url.publish(&signed(&good, future, None));
    let (status, created) = by_url.create(json!({ "entityId": IDP })).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["entityId"], IDP);
    assert_eq!(created["ssoUrl"], SSO);
    assert_eq!(created["metadataUrl"], by_url.server.url(DOCUMENT));
    assert_eq!(created["metadataValidUntil"], "2099-01-01T00:00:00Z");
    assert!(by_url.signs_in_with(&key).await);

    // Read again when due, once.
    let before = by_url.server.hits(DOCUMENT);
    by_url.start().await;
    assert_eq!(by_url.server.hits(DOCUMENT), before);
    by_url.due().await;
    by_url.start().await;
    by_url.start().await;
    assert_eq!(by_url.server.hits(DOCUMENT), before + 1);

    // Unreachable, it goes on with what it knows until that expires.
    by_url
        .server
        .set(DOCUMENT, Route::text("", "text/plain").status(500));
    by_url.due().await;
    assert!(by_url.signs_in_with(&key).await);
    assert_eq!(by_url.corp.audited("saml_metadata_refused").await.len(), 1);
    sqlx::query(
        "UPDATE hekatekey_saml_identity_providers \
            SET metadata_valid_until = now() - interval '1 minute'",
    )
    .execute(&by_url.corp.realm.pool)
    .await
    .unwrap();
    assert_eq!(by_url.start().await.status, 503);
    by_url.publish(&good);
    by_url.due().await;
    assert_eq!(by_url.start().await.status, 303);

    by_url.finish().await;
}

#[tokio::test]
async fn new_keys_are_taken_only_from_a_document_somebody_known_vouches_for() {
    let Some(mut by_url) = ByUrl::new("saml_idp_rollover").await else {
        return;
    };
    let old = by_url.corp.key.clone();
    let (new, evil) = (signer("new"), signer("evil"));
    by_url.publish(&describe(IDP, SSO, &[&old]));
    assert_eq!(by_url.create(json!({})).await.0, 201);

    // Over TLS, but signed by nobody, or by the key it brings.
    let both = describe(IDP, SSO, &[&old, &new]);
    let moved = describe(IDP, "https://evil.test/sso", &[&old]);
    let replaced = describe(IDP, SSO, &[&evil]);
    let other = describe("https://other.test", SSO, &[&old]);
    for document in [
        both.clone(),
        moved.clone(),
        signed(&replaced, "", Some(&evil)),
        signed(&other, "", Some(&old)),
    ] {
        by_url.publish(&document);
        by_url.due().await;
        assert!(by_url.signs_in_with(&old).await);
        assert!(!by_url.signs_in_with(&new).await);
        assert!(!by_url.signs_in_with(&evil).await);
    }
    assert_eq!(by_url.view().await["ssoUrl"], SSO);
    assert_eq!(by_url.corp.audited("saml_metadata_refused").await.len(), 4);
    // Saving something else does not take them either.
    by_url.publish(&both);
    let path = format!("{PROVIDERS}/{}", by_url.corp.id);
    let body = by_url.body(json!({ "displayName": "Corp SSO" }));
    let (status, view) = by_url.corp.owner("PUT", &path, body).await;
    assert_eq!(status, 200, "{view}");
    assert_eq!(view["x509CertsPem"].as_array().unwrap().len(), 1);

    // Signed by the key in use: the provider announces its next one, and
    // later drops the old.
    by_url.publish(&signed(&both, "", Some(&old)));
    by_url.due().await;
    assert!(by_url.signs_in_with(&new).await);
    assert!(by_url.signs_in_with(&old).await);
    let next = describe(IDP, SSO, &[&new]);
    by_url.publish(&signed(&next, "", Some(&new)));
    by_url.due().await;
    assert!(by_url.signs_in_with(&new).await);
    assert!(!by_url.signs_in_with(&old).await);

    // Since a signed one, an unsigned document says nothing: not even until
    // when the certificates hold.
    let refusals = by_url.corp.audited("saml_metadata_refused").await.len();
    let until = "validUntil=\"2099-01-01T00:00:00Z\"";
    for unsigned in [next.clone(), signed(&next, until, None)] {
        by_url.publish(&unsigned);
        by_url.due().await;
        assert!(by_url.signs_in_with(&new).await);
        assert_eq!(by_url.view().await["metadataValidUntil"], Value::Null);
    }
    assert_eq!(
        by_url.corp.audited("saml_metadata_refused").await.len(),
        refusals + 2
    );
    by_url.publish(&signed(&next, until, Some(&new)));
    by_url.due().await;
    by_url.start().await;
    assert_eq!(
        by_url.view().await["metadataValidUntil"],
        "2099-01-01T00:00:00Z"
    );

    // An administrator may take what is there now, and that is on record.
    by_url.publish(&describe(IDP, SSO, &[&old]));
    let refresh = format!("{path}/metadata");
    let (status, view) = by_url.corp.owner("POST", &refresh, Value::Null).await;
    assert_eq!(status, 200, "{view}");
    let updates = by_url.corp.audited("saml_provider_updated").await;
    let last = updates.last().unwrap();
    assert_eq!(last["vouched"], true);
    assert_eq!(last["source"], "metadata");
    assert_eq!(last["certificateSha256"], json!([fingerprint(&old)]));
    assert!(by_url.signs_in_with(&old).await);
    assert!(!by_url.signs_in_with(&new).await);

    // With a certificate for the metadata, only it vouches.
    let pinned = signer("metadata");
    by_url.publish(&signed(&both, "", Some(&pinned)));
    let body = by_url.body(json!({ "metadataCertificatePem": pinned.cert_pem() }));
    let (status, view) = by_url.corp.owner("PUT", &path, body).await;
    assert_eq!(status, 200, "{view}");
    by_url.publish(&signed(&describe(IDP, SSO, &[&evil]), "", Some(&old)));
    by_url.due().await;
    assert!(!by_url.signs_in_with(&evil).await);
    assert_eq!(
        by_url.corp.owner("POST", &refresh, Value::Null).await.0,
        400
    );

    // A member neither reads nor refreshes it.
    let app = &by_url.corp.realm.app;
    let owner = &by_url.corp.realm.owner.api;
    let (member, _) = add_member(app, owner, "bob@acme.test", "member").await;
    assert_eq!(call(member.post(app.url(&refresh))).await.0, 403);
    // One without a URL has nothing to refresh.
    let mut body = by_url.corp.settings(json!({}));
    body["alias"] = json!("manual");
    let (_, manual) = by_url.corp.owner("POST", PROVIDERS, body).await;
    let manual = format!("{PROVIDERS}/{}/metadata", manual["id"].as_str().unwrap());
    assert_eq!(by_url.corp.owner("POST", &manual, Value::Null).await.0, 400);

    by_url.finish().await;
}

#[tokio::test]
async fn an_alias_names_one_provider_of_either_protocol() {
    let Some(corp) = Corp::new("saml_idp_alias").await else {
        return;
    };
    let oidc = json!({
        "alias": "corp",
        "displayName": "OIDC",
        "providerPreset": "generic_oidc",
        "issuerUrl": "https://op.test",
        "authorizationEndpoint": "https://op.test/authorize",
        "tokenEndpoint": "https://op.test/token",
        "jwksUri": "https://op.test/jwks",
        "clientId": "hekatekey",
        "discover": false,
    });
    let path = "/organizations/current/identity-providers";
    let (status, answer) = corp.owner("POST", path, oidc.clone()).await;
    assert_eq!(status, 409, "{answer}");
    let mut other = oidc;
    other["alias"] = json!("op");
    let (status, answer) = corp.owner("POST", path, other.clone()).await;
    assert_eq!(status, 201, "{answer}");
    let mut body = corp.settings(json!({}));
    body["alias"] = json!("op");
    let (status, answer) = corp.owner("POST", PROVIDERS, body).await;
    assert_eq!(status, 400, "{answer}");

    // From before the two shared the names: neither is picked.
    let rename = "UPDATE hekatekey_identity_providers SET alias = 'corp' WHERE alias = 'op'";
    let pool = &corp.realm.pool;
    sqlx::query(rename).execute(pool).await.unwrap();
    let request = application(&corp.realm).await.set("kc_idp_hint", "corp");
    let browser = Browser::new(&corp.realm.app);
    let page = browser.open(&request.url(&corp.realm.app.base)).await;
    let page = page.page();
    assert!(page.has("input[name=password]"), "{}", page.body);
    let href = page.attr("a#idp-corp", "href").unwrap();
    assert_eq!(browser.get(&href).await.status, 409);
    // Until one is disabled.
    other["alias"] = json!("corp");
    other["enabled"] = json!(false);
    let (status, answer) = corp.owner("PUT", &format!("{path}/corp"), other).await;
    assert_eq!(status, 200, "{answer}");
    request_of(&browser.get(&href).await);

    corp.realm.finish().await;
}

/// The claims of the ID token for the code in `landing`.
async fn id_token(
    browser: &Browser,
    landing: Landing,
    (request, secret): (&Authorize, &str),
    app: &App,
) -> Value {
    let code = code(browser, landing).await;
    let (_, client) = &request.params.iter().find(|p| p.0 == "client_id").unwrap();
    let verifier = request.verifier.as_deref();
    let (status, _, answer) =
        exchange(app, client, Some(secret), &code, REDIRECT, verifier, &[]).await;
    assert_eq!(status, 200, "{answer}");
    decode_jwt(answer["id_token"].as_str().unwrap()).1
}

#[tokio::test]
async fn a_sign_in_is_as_old_as_the_provider_says() {
    let Some(corp) = Corp::new("saml_idp_age").await else {
        return;
    };
    let app = &corp.realm.app;
    let base = &app.base;
    let (client, secret) = register(app, &corp.realm.owner, web_client(REDIRECT)).await;
    let secret = secret.unwrap();
    let request = Authorize::new(&client, REDIRECT).set("state", "the-state");
    let ada = |ago| user("ada@acme.test").ago(ago);
    let started = |request: Authorize| {
        let corp = &corp;
        async move {
            let browser = Browser::new(&corp.realm.app);
            let page = browser.open(&request.url(base)).await.page();
            let started = browser.get(&page.attr("a#idp-corp", "href").unwrap()).await;
            (browser, started)
        }
    };

    // Any sign-in will do: one of long ago too, and this session starts now.
    let (browser, page) = started(request.clone()).await;
    assert!(!request_of(&page).force_authn);
    let signed_in = ada(Duration::days(400));
    let auth_time = signed_in.authenticated.timestamp();
    let done = corp.answer(&browser, &page, signed_in).await;
    let landing = browser.follow(done).await;
    let claims = id_token(&browser, landing, (&request, &secret), app).await;
    assert_eq!(claims["auth_time"], auth_time);
    assert_eq!(signed_in_as(&browser).await, "ada@acme.test");

    // Not for this session either, when the application wants a recent one.
    let recent = request.clone().set("max_age", "3600");
    let page = browser.open(&recent.url(base)).await.page();
    assert!(page.has("a#idp-corp"));

    let (hour, minute) = (Duration::hours(1), Duration::minutes(1));
    for (wanted, too_old, recent_enough) in [
        (recent, hour + minute * 2, hour - minute),
        (
            request.clone().set("prompt", "login"),
            minute * 2,
            Duration::zero(),
        ),
        (
            request.clone().set("max_age", "0"),
            minute * 2,
            Duration::zero(),
        ),
    ] {
        let (browser, page) = started(wanted.clone()).await;
        assert!(request_of(&page).force_authn);
        let refused = corp.answer(&browser, &page, ada(too_old)).await;
        assert_eq!(refused.status, 400, "{}", refused.body);
        assert_eq!(browser.get("/auth/me").await.status, 401);

        let (browser, page) = started(wanted.clone()).await;
        let signed_in = ada(recent_enough);
        let auth_time = signed_in.authenticated.timestamp();
        let done = corp.answer(&browser, &page, signed_in).await;
        let landing = browser.follow(done).await;
        let claims = id_token(&browser, landing, (&wanted, &secret), app).await;
        assert_eq!(claims["auth_time"], auth_time);
    }

    // A service provider's ForceAuthn is asked of the provider too.
    let sp = Sp::new("reports");
    corp.realm.client(sp.client(json!({}))).await;
    for (ago, status) in [(minute * 2, 400), (Duration::zero(), 303)] {
        let (_, xml) = sp.authn(&corp.realm.app, Utc::now(), NAMEID_FORMAT_UNSPECIFIED);
        let xml = xml.replacen(
            "<samlp:AuthnRequest ",
            "<samlp:AuthnRequest ForceAuthn=\"true\" ",
            1,
        );
        let browser = Browser::new(&corp.realm.app);
        let page = browser
            .open(&sp.redirect(&corp.realm.app, &xml, None))
            .await;
        let href = page.page().attr("a#idp-corp", "href").unwrap();
        let page = browser.get(&href).await;
        assert!(request_of(&page).force_authn);
        let answered = corp.answer(&browser, &page, ada(ago)).await;
        assert_eq!(answered.status, status, "{}", answered.body);
    }

    // The provider must say when.
    let mut silent = user("ada@acme.test");
    silent.no_statement = true;
    assert_eq!(corp.sign_in(silent).await.1.status, 400);

    corp.realm.finish().await;
}

#[tokio::test]
async fn metadata_is_read_again_before_it_expires() {
    let Some(mut by_url) = ByUrl::new("saml_idp_expiry").await else {
        return;
    };
    let key = by_url.corp.key.clone();
    let publish = |by_url: &ByUrl| {
        let until = Utc::now() + Duration::hours(23);
        let times = format!(
            "cacheDuration=\"PT24H\" validUntil=\"{}\"",
            until.format("%Y-%m-%dT%H:%M:%SZ")
        );
        let document = signed(&describe(IDP, SSO, &[&key]), &times, Some(&key));
        by_url.publish(&document);
    };
    publish(&by_url);
    assert_eq!(by_url.create(json!({})).await.0, 201);
    let hits = by_url.server.hits(DOCUMENT);
    by_url.elapse(Duration::hours(22)).await;
    assert!(by_url.signs_in_with(&key).await);
    assert_eq!(by_url.server.hits(DOCUMENT), hits);

    // What is around the signed descriptor sets no limit to it.
    let next = signer("next");
    let both = signed(&describe(IDP, SSO, &[&key, &next]), "", Some(&key));
    let soon = Utc::now() + Duration::minutes(10);
    by_url.publish(&format!(
        "<md:EntitiesDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" \
         validUntil=\"{}\">{}</md:EntitiesDescriptor>",
        soon.format("%Y-%m-%dT%H:%M:%SZ"),
        both.split_once("?>").unwrap().1
    ));
    by_url.due().await;
    assert!(by_url.signs_in_with(&next).await);
    assert_eq!(by_url.view().await["metadataValidUntil"], Value::Null);
    publish(&by_url);
    by_url.due().await;
    by_url.start().await;
    let hits = by_url.server.hits(DOCUMENT);
    by_url.elapse(Duration::hours(22)).await;

    // Shortly before the end, though it could be kept for longer.
    publish(&by_url);
    by_url.elapse(Duration::minutes(57)).await;
    assert!(by_url.signs_in_with(&key).await);
    assert_eq!(by_url.server.hits(DOCUMENT), hits + 1);

    // Nobody signed in for days: the first who does gets the newer document.
    publish(&by_url);
    by_url.elapse(Duration::days(3)).await;
    assert!(by_url.signs_in_with(&key).await);

    // There was none, and five minutes later there is.
    let down = Route::text("", "text/plain").status(500);
    by_url.server.set(DOCUMENT, down);
    by_url.elapse(Duration::days(3)).await;
    assert_eq!(by_url.start().await.status, 503);
    publish(&by_url);
    assert_eq!(by_url.start().await.status, 503);
    by_url.elapse(Duration::minutes(5)).await;
    assert!(by_url.signs_in_with(&key).await);

    by_url.finish().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_provider_saved_meanwhile_is_not_overwritten() {
    let Some(mut by_url) = ByUrl::new("saml_idp_race").await else {
        return;
    };
    let key = by_url.corp.key.clone();
    let document = describe(IDP, SSO, &[&key]);
    by_url.publish(&document);
    assert_eq!(by_url.create(json!({})).await.0, 201);

    // Somebody saves the provider while the document at a new URL is read.
    let (answer, answered) = std::sync::mpsc::channel::<()>();
    let answered = std::sync::Mutex::new(answered);
    by_url.server.on("/new", move |_| {
        tokio::task::block_in_place(|| answered.lock().unwrap().recv().unwrap());
        Route::text(&document, "application/samlmetadata+xml")
    });
    let path = format!("{PROVIDERS}/{}", by_url.corp.id);
    let slow = by_url.body(json!({ "metadataUrl": by_url.server.url("/new") }));
    let slow = by_url.corp.owner("PUT", &path, slow);
    let quick = async {
        while by_url.server.hits("/new") == 0 {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let body = by_url.body(json!({ "displayName": "Renamed" }));
        let saved = by_url.corp.owner("PUT", &path, body).await;
        answer.send(()).unwrap();
        saved
    };
    let ((status, refused), (saved, view)) = tokio::join!(slow, quick);
    assert_eq!(saved, 200, "{view}");
    assert_eq!(status, 409, "{refused}");
    assert_eq!(by_url.view().await, view);

    by_url.finish().await;
}

#[tokio::test]
async fn the_provider_knows_the_organization_by_one_name() {
    let Some(corp) = Corp::new("saml_idp_names").await else {
        return;
    };
    let app = &corp.realm.app;
    let org = &corp.realm.owner.org;
    let (sp, acs) = corp.names();
    let browser = Browser::new(app);
    let knows = |slug: String| {
        let (sp, acs, browser) = (&sp, &acs, &browser);
        async move {
            let page = browser
                .get(&format!("/saml/{slug}/metadata?alias=corp"))
                .await;
            assert!(
                page.body.contains(&format!("entityID=\"{sp}\"")),
                "{}",
                page.body
            );
            assert!(page.body.contains(acs), "{}", page.body);
            let request = request_of(&browser.get(&format!("/saml/{slug}/corp/login")).await);
            assert_eq!(request.issuer, *sp);
            assert_eq!(request.acs_url.as_ref(), Some(acs));
        }
    };
    knows("acme".into()).await;
    knows(org.clone()).await;

    // Another slug, and the sign-in under way ends where it was going.
    let started = browser.get("/saml/acme/corp/login").await;
    let slug = json!({ "slug": "acme-corp" });
    let (status, answer) = corp.owner("PUT", "/organizations/current/slug", slug).await;
    assert_eq!(status, 200, "{answer}");
    knows("acme-corp".into()).await;
    let response = corp.respond(&user("ada@acme.test").to(&request_of(&started).id));
    let fields = [("SAMLResponse".to_string(), response)];
    let done = browser.post_form(&acs, &fields).await;
    assert_eq!(done.status, 303, "{}", done.body);

    corp.realm.finish().await;
}

#[tokio::test]
async fn an_owners_operations_need_a_direct_sign_in() {
    let Some(corp) = Corp::new("saml_idp_owner").await else {
        return;
    };
    let app = &corp.realm.app;
    let owner = &corp.realm.owner;
    let (_, bob) = add_member(app, &owner.api, "bob@acme.test", "admin").await;
    let (_, cat) = add_member(app, &owner.api, "cat@acme.test", "member").await;
    let (bob, cat) = (&bob["user"]["userId"], &cat["user"]["userId"]);
    let member = |id: &Value| format!("/organizations/current/members/{}", id.as_str().unwrap());
    // Two owners, so that one can go.
    let (status, answer) = corp
        .owner("PATCH", &member(cat), json!({ "role": "owner" }))
        .await;
    assert_eq!(status, 204, "{answer}");

    corp.configure(json!({ "linkByEmail": true })).await;
    let (browser, page) = corp.sign_in(user(&owner.email)).await;
    assert_eq!(page.status, 303, "{}", page.body);
    let send = |method: &str, path: String, body: Value| {
        let request = browser
            .http
            .request(method.parse().unwrap(), app.url(&path));
        async move { call(request.json(&body)).await }
    };
    for (method, path, body) in [
        (
            "POST",
            "/organizations/current/transfer-ownership".to_string(),
            json!({ "userId": bob }),
        ),
        ("PATCH", member(bob), json!({ "role": "owner" })),
        ("PATCH", member(cat), json!({ "role": "member" })),
        ("DELETE", member(cat), Value::Null),
        (
            "PUT",
            "/organizations/current/slug".to_string(),
            json!({ "slug": "mine" }),
        ),
        ("DELETE", "/admin/realms/acme".to_string(), Value::Null),
    ] {
        let (status, _, answer) = send(method, path.clone(), body).await;
        assert_eq!(status, 403, "{method} {path}: {answer}");
    }
    // What an administrator does too stays open.
    let role = json!({ "role": "viewer" });
    let (status, _, answer) = send("PATCH", member(bob), role).await;
    assert_eq!(status, 204, "{answer}");
    // Signed in directly, the same owner may.
    let role = json!({ "role": "member" });
    let (status, answer) = corp.owner("PATCH", &member(cat), role).await;
    assert_eq!(status, 204, "{answer}");

    corp.realm.finish().await;
}

#[tokio::test]
async fn a_locked_account_does_not_come_in_by_the_provider() {
    let Some(corp) = Corp::new("saml_idp_lockout").await else {
        return;
    };
    let app = &corp.realm.app;
    add_member(app, &corp.realm.owner.api, "bob@acme.test", "member").await;
    corp.configure(json!({ "linkByEmail": true })).await;
    make_operator(app, &corp.realm.owner).await;
    let locks = json!({
        "bruteForceProtected": true, "failureFactor": 2, "waitIncrementSeconds": 600,
        "maxFailureWaitSeconds": 1200, "maxDeltaTimeSeconds": 3600,
        "quickLoginCheckMilliSeconds": 0, "minimumQuickLoginWaitSeconds": 0,
    });
    let set = corp.realm.call("PUT", "/admin/realms/acme", locks).await;
    assert_eq!(set.status, 204, "{}", set.text);
    let bob = || corp.sign_in(user("bob@acme.test"));
    assert_eq!(bob().await.1.status, 303);

    for _ in 0..2 {
        let wrong = json!({ "email": "bob@acme.test", "password": "wrong" });
        let login = reqwest::Client::new().post(app.url("/auth/login"));
        assert_eq!(call(login.json(&wrong)).await.0, 401);
    }
    let (browser, page) = bob().await;
    assert_eq!(page.status, 403, "{}", page.body);
    assert_eq!(browser.get("/auth/me").await.status, 401);

    let path = "/admin/realms/acme/attack-detection/brute-force/users";
    let cleared = corp.realm.call("DELETE", path, Value::Null).await;
    assert_eq!(cleared.status, 204, "{}", cleared.text);
    assert_eq!(bob().await.1.status, 303);

    corp.realm.finish().await;
}

/// A lock that comes while a sign-in waits at a page: by a password it ends
/// it, by the provider only a permanent one does.
#[tokio::test]
async fn a_lock_during_the_sign_in_counts_by_how_it_was_made() {
    let Some(corp) = Corp::new("saml_idp_late_lock").await else {
        return;
    };
    let realm = &corp.realm;
    let app = &realm.app;
    corp.configure(json!({ "linkByEmail": true })).await;
    make_operator(app, &realm.owner).await;
    for name in ["ann@acme.test", "bob@acme.test", "eve@acme.test"] {
        add_member(app, &realm.owner.api, name, "member").await;
    }
    let terms = "/admin/realms/acme/authentication/required-actions/TERMS_AND_CONDITIONS";
    let enabled = json!({ "enabled": true, "defaultAction": false });
    assert_eq!(realm.call("PUT", terms, enabled).await.status, 204);
    let url = authorize_url(realm, &application(realm).await, AUTHORIZE[1]);
    for (name, permanent, by_provider, goes_on) in [
        ("ann@acme.test", false, true, true),
        ("bob@acme.test", true, true, false),
        ("eve@acme.test", false, false, false),
    ] {
        let locks = json!({
            "bruteForceProtected": true, "failureFactor": 2, "waitIncrementSeconds": 600,
            "maxFailureWaitSeconds": 1200, "maxDeltaTimeSeconds": 3600,
            "quickLoginCheckMilliSeconds": 0, "minimumQuickLoginWaitSeconds": 0,
            "permanentLockout": permanent,
        });
        let set = realm.call("PUT", "/admin/realms/acme", locks).await;
        assert_eq!(set.status, 204, "{name}: {}", set.text);
        let query = format!("/admin/realms/acme/users?email={name}");
        let found = realm.call("GET", &query, Value::Null).await;
        let id = found.body[0]["id"].as_str().unwrap();
        let demanded = json!({ "requiredActions": ["TERMS_AND_CONDITIONS"] });
        let user_path = format!("/admin/realms/acme/users/{id}");
        assert_eq!(realm.call("PUT", &user_path, demanded).await.status, 204);
        let browser = Browser::new(app);
        let login = browser.open(&url).await.page();
        let page = if by_provider {
            let started = browser
                .get(&login.attr("a#idp-corp", "href").unwrap())
                .await;
            let done = corp.answer(&browser, &started, user(name)).await;
            browser.follow(done).await.page()
        } else {
            browser.login(&login, name, PASSWORD).await.page()
        };
        let action = page.attr("#kc-action", "data-action");
        assert_eq!(action.as_deref(), Some("TERMS_AND_CONDITIONS"), "{name}");
        for _ in 0..2 {
            let wrong = json!({ "email": name, "password": "wrong" });
            let login = reqwest::Client::new().post(app.url("/auth/login"));
            assert_eq!(call(login.json(&wrong)).await.0, 401);
        }
        let landing = browser.submit(&page, &[], Some(("accept", "on"))).await;
        if goes_on {
            code(&browser, landing).await;
        } else {
            let error = landing.param("error");
            assert_eq!(error.as_deref(), Some("access_denied"), "{name}");
            assert_eq!(browser.get("/auth/me").await.status, 401);
        }
    }
    corp.realm.finish().await;
}

#[tokio::test]
async fn requests_that_expired_are_deleted() {
    let Some(corp) = Corp::new("saml_idp_purge").await else {
        return;
    };
    let app = &corp.realm.app;
    let browser = Browser::new(app);
    let count = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM hekatekey_saml_auth_requests")
            .fetch_one(&corp.realm.pool)
            .await
            .unwrap()
    };
    browser.get("/saml/acme/corp/login").await;
    sqlx::query("UPDATE hekatekey_saml_auth_requests SET expires_at = now() - interval '1 minute'")
        .execute(&corp.realm.pool)
        .await
        .unwrap();
    browser.get("/saml/acme/corp/login").await;
    assert_eq!(count().await, 2);
    app.state.run_logout_worker_once().await.unwrap();
    assert_eq!(count().await, 1);

    corp.realm.finish().await;
}

#[tokio::test]
async fn a_user_is_known_by_the_attribute_the_administrator_chose() {
    let Some(corp) = Corp::new("saml_principal").await else {
        return;
    };
    // Their NameID is another at every sign-in.
    let employee = |email: &str, numbers: &[&str]| {
        let mut says = user(email);
        says.name_id = generate_saml_id();
        says.format = NAMEID_FORMAT_TRANSIENT;
        says.attributes = vec![SamlAttribute {
            name: "urn:corp:number".into(),
            friendly_name: Some("number".into()),
            name_format: None,
            values: numbers.iter().map(|n| n.to_string()).collect(),
        }];
        says
    };
    let named = |kind: &str, name: &str| {
        json!({
            "nameIdFormat": NAMEID_FORMAT_TRANSIENT,
            "principalType": kind,
            "principalAttribute": name,
        })
    };
    for refused in [
        json!({ "nameIdFormat": NAMEID_FORMAT_TRANSIENT }),
        json!({ "principalType": "attribute" }),
        json!({ "principalType": "friendly_attribute", "principalAttribute": " " }),
        json!({ "principalAttribute": "urn:corp:number" }),
    ] {
        let (status, answer) = corp.put(refused).await;
        assert_eq!(status, 400, "{answer}");
    }

    let mut resolutions = Vec::new();
    let long = "x".repeat(1025);
    for (kind, name, first, second) in [
        (
            "attribute",
            "urn:corp:number",
            "ada@acme.test",
            "ada.new@acme.test",
        ),
        (
            "friendly_attribute",
            "number",
            "grace@acme.test",
            "grace.new@acme.test",
        ),
    ] {
        corp.configure(named(kind, name)).await;
        // The email may change: the number is the same.
        // Switching principal drops earlier links, so the second pass
        // does not match Ada's account with the same attribute value.
        for email in [first, second] {
            let (browser, done) = corp.sign_in(employee(email, &["7"])).await;
            assert_eq!(done.status, 303, "{}", done.body);
            assert_eq!(signed_in_as(&browser).await, first);
        }
        for numbers in [&[][..], &[" "], &[long.as_str()], &["7", "8"]] {
            let (_, refused) = corp.sign_in(employee("eve@acme.test", numbers)).await;
            assert_eq!(refused.status, 400, "{}", refused.body);
        }
        // One name is not the other.
        let other = if kind == "attribute" {
            "number"
        } else {
            "urn:corp:number"
        };
        corp.configure(named(kind, other)).await;
        let (_, refused) = corp.sign_in(employee("ada@acme.test", &["7"])).await;
        assert_eq!(refused.status, 400, "{}", refused.body);
    }
    for login in corp.audited("saml_login_succeeded").await {
        resolutions.push(login["resolution"].as_str().unwrap().to_string());
    }
    let linked = "existing_link";
    assert_eq!(
        resolutions,
        ["jit_provisioned", linked, "jit_provisioned", linked]
    );
    let updated = corp.audited("saml_provider_updated").await;
    assert_eq!(updated[0]["principalType"], "attribute");
    assert_eq!(updated[0]["principalAttribute"], "urn:corp:number");
    corp.realm.finish().await;
}

/// What the realm's mappers and the client's scope say of a user who came by
/// a provider; and nothing the server decides by.
#[tokio::test]
async fn mappers_and_scope_mappings_apply_to_a_providers_user() {
    let Some(corp) = Corp::new("saml_idp_mappers").await else {
        return;
    };
    let app = &corp.realm.app;
    let (client, secret) = register(app, &corp.realm.owner, web_client(REDIRECT)).await;
    let secret = secret.unwrap();
    let admin = |method: &'static str, path: String, body: Value| {
        let corp = &corp;
        async move {
            let answer = corp
                .realm
                .call(method, &format!("/admin/realms/acme{path}"), body)
                .await;
            assert!(answer.status < 300, "{path}: {}", answer.text);
            answer.body
        }
    };
    // The user is known from an earlier sign-in, and holds two roles.
    corp.sign_in(user("ada@acme.test")).await;
    let found = admin("GET", "/users?email=ada@acme.test".into(), Value::Null).await;
    let ada = found[0]["id"].as_str().unwrap().to_string();
    let mut roles = Vec::new();
    for role in ["seller", "auditor"] {
        admin("POST", "/roles".into(), json!({ "name": role })).await;
        roles.push(admin("GET", format!("/roles/{role}"), Value::Null).await);
    }
    let held = format!("/users/{ada}/role-mappings/realm");
    admin("POST", held, json!(roles)).await;

    let found = admin("GET", format!("/clients?clientId={client}"), Value::Null).await;
    let path = format!("/clients/{}", found[0]["id"].as_str().unwrap());
    let mapper = |name: &str, kind: &str, config: Value| {
        json!({ "name": name, "protocol": "openid-connect", "protocolMapper": kind,
                "config": config })
    };
    let narrow = json!({
        "fullScopeAllowed": false,
        "protocolMappers": [
            mapper("origin", "oidc-hardcoded-claim-mapper", json!({
                "claim.name": "origin", "claim.value": "corp", "jsonType.label": "String",
                "id.token.claim": "true", "access.token.claim": "true" })),
            mapper("roles", "oidc-usermodel-realm-role-mapper", json!({
                "claim.name": "roles", "jsonType.label": "String", "multivalued": "true",
                "id.token.claim": "true" })),
            mapper("administrator", "oidc-hardcoded-role-mapper", json!({
                "role": "realm-management.realm-admin" })),
        ],
    });
    admin("PUT", path.clone(), narrow).await;
    let in_scope = format!("{path}/scope-mappings/realm");
    admin("POST", in_scope, json!([roles[0]])).await;

    let request = Authorize::new(&client, REDIRECT).set("state", "the-state");
    let browser = Browser::new(app);
    let url = authorize_url(&corp.realm, &request, AUTHORIZE[1]);
    let page = browser.open(&url).await.page();
    let started = browser.get(&page.attr("a#idp-corp", "href").unwrap()).await;
    let signed_in = user("ada@acme.test").ago(Duration::minutes(10));
    let auth_time = signed_in.authenticated.timestamp();
    let done = corp.answer(&browser, &started, signed_in).await;
    let code = code(&browser, browser.follow(done).await).await;
    let answer = reqwest::Client::new()
        .post(app.url("/realms/acme/protocol/openid-connect/token"))
        .basic_auth(&client, Some(&secret))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ]);
    let (status, _, answer) = call(answer).await;
    assert_eq!(status, 200, "{answer}");
    let id = decode_jwt(answer["id_token"].as_str().unwrap()).1;
    assert_eq!(id["origin"], "corp");
    assert_eq!(id["roles"], json!(["seller"]));
    // Still as old as the provider says.
    assert_eq!(id["auth_time"], auth_time);

    // The claim says administrator; the server does not.
    let token = answer["access_token"].as_str().unwrap();
    let access = decode_jwt(token).1;
    assert_eq!(
        access["resource_access"]["realm-management"]["roles"],
        json!(["realm-admin"])
    );
    let users = reqwest::Client::new()
        .get(app.url("/admin/realms/acme/users"))
        .bearer_auth(token);
    let (status, _, refused) = call(users).await;
    assert!([401, 403].contains(&status), "{refused}");

    corp.realm.finish().await;
}
