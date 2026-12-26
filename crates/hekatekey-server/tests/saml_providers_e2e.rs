//! SAML identity providers on the hosted sign-in page, and what an
//! administrator decides about them: linking by email, sign-in without a
//! request, groups, and metadata by URL.

use std::sync::Arc;

use chrono::{Duration, Utc};
use hekatekey_identity::saml::xmldsig::sign_enveloped_xml;
use hekatekey_identity::saml::{
    build_signed_saml_response, generate_idp_metadata, generate_saml_id,
    parse_authn_request_redirect, ParsedAuthnRequest, SamlResponseBuildParams, SamlXmlSigner,
    AUTHN_CONTEXT_PASSWORD_PROTECTED, NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_UNSPECIFIED,
};
use hekatekey_server::testing::oauth::{add_member, call};
use hekatekey_server::testing::oidc::{
    make_operator, register, signup, web_client, Authorize, Browser, Landing, Page,
};
use hekatekey_server::testing::saml::{signer, SamlRealm, Sp};
use hekatekey_server::testing::tls::{Route, TestHttps};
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
        let base = format!("{}/saml/acme", self.realm.app.base);
        build_signed_saml_response(
            &SamlResponseBuildParams {
                idp_entity_id: IDP,
                sp_entity_id: &format!("{base}/metadata"),
                acs_url: &format!("{base}/corp/acs"),
                in_response_to: says.request.as_deref(),
                name_id: &says.name_id,
                name_id_format: NAMEID_FORMAT_EMAIL,
                session_index: "_s",
                email: Some(&says.email),
                groups: &says.groups,
                sign_response: true,
                sign_assertion: true,
                now: Utc::now(),
                authn_instant: Utc::now(),
                authn_context: AUTHN_CONTEXT_PASSWORD_PROTECTED,
                assertion_ttl: Duration::minutes(5),
                ..SamlResponseBuildParams::default()
            },
            key,
        )
        .unwrap()
        .base64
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
        let base = &self.realm.app.base;
        assert_eq!(request.issuer, format!("{base}/saml/acme/metadata"));
        assert_eq!(
            request.acs_url.as_deref(),
            Some(format!("{base}/saml/acme/corp/acs").as_str())
        );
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
    email: String,
    groups: Vec<String>,
}

fn user(email: &str) -> Says {
    Says {
        request: None,
        name_id: email.into(),
        email: email.into(),
        groups: Vec::new(),
    }
}

impl Says {
    fn to(mut self, request: &str) -> Self {
        self.request = Some(request.into());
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

    // The request is still the first browser's, once.
    let done = corp.post(&mine, &response, "").await;
    assert_eq!(done.status, 303, "{}", done.body);
    code(&mine, mine.follow(done).await).await;
    assert_eq!(corp.post(&mine, &response, "").await.status, 400);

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

#[tokio::test]
async fn a_response_nobody_asked_for_is_accepted_only_where_allowed() {
    let Some(corp) = Corp::new("saml_idp_initiated").await else {
        return;
    };
    let browser = Browser::new(&corp.realm.app);
    let unasked = corp.respond(&user("ada@acme.test"));
    let refused = corp.post(&browser, &unasked, "/reports").await;
    assert_eq!(refused.status, 400, "{}", refused.body);

    corp.configure(json!({ "allowIdpInitiated": true })).await;
    let done = corp.post(&browser, &unasked, "/reports").await;
    assert_eq!(done.location().as_deref(), Some("/reports"));
    assert_eq!(signed_in_as(&browser).await, "ada@acme.test");
    let logins = corp.audited("saml_login_succeeded").await;
    assert_eq!(logins[0]["idpInitiated"], true);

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
    for document in ["<nothing/>", &huge, &signed(&good, past, None)] {
        by_url.publish(document);
        let (status, answer) = by_url.create(json!({})).await;
        assert_eq!(status, 400, "{answer}");
    }
    by_url
        .server
        .set(DOCUMENT, Route::text(&good, "text/xml").status(503));
    assert_eq!(by_url.create(json!({})).await.0, 400);
    by_url.publish(&good);
    let plain = by_url.server.url(DOCUMENT).replace("https://", "http://");
    for patch in [
        json!({ "metadataUrl": plain }),
        json!({ "metadataUrl": "https://10.0.0.1/metadata" }),
        json!({ "metadataUrl": "https://169.254.169.254/metadata" }),
        json!({ "metadataXml": good }),
        json!({ "ssoUrl": SSO }),
        json!({ "x509CertsPem": [key.cert_pem()] }),
        json!({ "entityId": "https://other.test" }),
        json!({ "metadataCertificatePem": "not a certificate" }),
        // Not signed by the certificate it must be signed with.
        json!({ "metadataCertificatePem": key.cert_pem() }),
        json!({ "metadataUrl": null, "metadataCertificatePem": key.cert_pem() }),
    ] {
        let (status, answer) = by_url.create(patch.clone()).await;
        assert_eq!(status, 400, "{patch}: {answer}");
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

    // An administrator may take what is there now.
    by_url.publish(&describe(IDP, SSO, &[&old]));
    let refresh = format!("{path}/metadata");
    let (status, view) = by_url.corp.owner("POST", &refresh, Value::Null).await;
    assert_eq!(status, 200, "{view}");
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
    let (status, answer) = corp.owner("POST", path, other).await;
    assert_eq!(status, 201, "{answer}");
    let mut body = corp.settings(json!({}));
    body["alias"] = json!("op");
    let (status, answer) = corp.owner("POST", PROVIDERS, body).await;
    assert_eq!(status, 400, "{answer}");

    corp.realm.finish().await;
}
