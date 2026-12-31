//! Sign-in through each kind of upstream identity provider, against a local
//! stand-in that answers as the provider documents: what is asked of it, who
//! the user is, what is refused, and the tokens it issues.

use std::collections::HashMap;
use std::io::Write;
use std::sync::Arc;
use std::time::Duration;

use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::storage::SettingsScope;
use hekatekey_server::outbound::{Outbound, OutboundConfig, ProxyMappings};
use hekatekey_server::testing::oauth::{
    create_api_key, now, secret_of, ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE,
};
use hekatekey_server::testing::oidc::{
    decode_jwt, query_params, signup, verify_with_jwks, Authorize, Browser, Landing, Page, PASSWORD,
};
use hekatekey_server::testing::realm::{world, world_on, world_reaching, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::tls::{Route, TestHttps, TestProxy};
use hekatekey_server::testing::{isolated_pool, serve, spawn_with_outbound};
use hekatekey_server::HekatekeyState;
use reqwest::Method;
use serde_json::{json, Map, Value};

const PROVIDERS: &str = "/organizations/current/identity-providers";
const INSTANCES: &str = "/identity-provider/instances";
const LOGIN: &str = "/realms/acme/broker/up/login";
const ENDPOINT: &str = "/realms/acme/broker/up/endpoint";
const TOKEN: &str = "/realms/acme/broker/up/token";
const SECRET: &str = "s3cr:t %+";
const PERSONAL: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const CONTOSO: &str = "0f0f0f0f-6c67-4c5b-b112-36a304b66dad";

/// The realm `acme` and the stand-in its provider `up` is.
struct Net {
    world: World,
    up: TestHttps,
    key: JwsSigningKey,
}

fn merge(mut into: Value, patch: Value) -> Value {
    for (name, value) in patch.as_object().unwrap() {
        into[name] = value.clone();
    }
    into
}

impl Net {
    async fn new(label: &str) -> Option<Self> {
        let up = TestHttps::start().await;
        let world = world_reaching(label, json!({}), Some(&up)).await?;
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let jwk = key.public_jwk("k1").unwrap();
        up.set("/jwks", Route::json(&json!({ "keys": [jwk] })));
        Some(Net { world, up, key })
    }

    /// The native API as the owner.
    async fn owner(&self, method: Method, path: &str, body: Value) -> Resp {
        let url = self.world.app.url(path);
        send(self.world.owner.api.request(method, url).json(&body)).await
    }

    /// A provider of kind `preset` whose endpoints are the stand-in's.
    fn described(&self, preset: &str, patch: Value) -> Value {
        merge(
            json!({
                "alias": "up", "displayName": "Up", "providerPreset": preset,
                "issuerUrl": self.up.url(""),
                "authorizationEndpoint": self.up.url("/authorize"),
                "tokenEndpoint": self.up.url("/token"),
                "jwksUri": self.up.url("/jwks"),
                "clientId": "app:1", "clientSecret": SECRET,
                "enabled": true, "jitProvisioning": true, "linkByVerifiedEmail": true,
            }),
            patch,
        )
    }

    async fn create(&self, preset: &str, patch: Value) -> Value {
        let body = self.described(preset, patch);
        let created = self.owner(Method::POST, PROVIDERS, body).await;
        assert_eq!(created.status, 201, "{preset}: {}", created.text);
        created.body
    }

    async fn change(&self, preset: &str, patch: Value) {
        let mut body = self.described(preset, patch);
        body.as_object_mut().unwrap().remove("clientSecret");
        let path = format!("{PROVIDERS}/up");
        let done = self.owner(Method::PUT, &path, body).await;
        assert_eq!(done.status, 200, "{}", done.text);
    }

    async fn delete(&self) {
        let path = format!("{PROVIDERS}/up");
        let done = self.owner(Method::DELETE, &path, Value::Null).await;
        assert_eq!(done.status, 204, "{}", done.text);
    }

    /// A member who is no operator: an operator is never linked by email.
    async fn member(&self) {
        let ada = json!({
            "username": "member", "email": MEMBER, "emailVerified": true, "enabled": true,
        });
        let created = self.world.admin(Method::POST, "/users", ada).await;
        assert_eq!(created.status, 201, "{}", created.text);
    }

    /// What the token endpoint answers from now on.
    fn issues(&self, tokens: Value) {
        self.up.set("/token", Route::json(&tokens));
    }

    /// An ID token for the request `asked`, `claims` over the usual ones.
    fn id_token(&self, asked: &HashMap<String, String>, claims: Value) -> String {
        let mut usual = json!({
            "iss": self.up.url(""), "aud": "app:1", "sub": "u-1",
            "iat": now(), "exp": now() + 300,
        });
        if let Some(nonce) = asked.get("nonce") {
            usual["nonce"] = json!(nonce);
        }
        let mut claims = merge(usual, claims);
        // `null`: the provider does not say it.
        let said = claims.as_object_mut().unwrap();
        said.retain(|_, value| !value.is_null());
        self.key.sign(&json!({ "kid": "k1" }), &claims).unwrap()
    }

    /// Start a sign-in; what the browser is sent to the provider with.
    async fn start(&self, browser: &Browser) -> HashMap<String, String> {
        asked(&browser.get(LOGIN).await)
    }

    async fn answer(&self, browser: &Browser, asked: &HashMap<String, String>) -> Page {
        let (redirect, state) = (&asked["redirect_uri"], &asked["state"]);
        assert_eq!(redirect, &self.world.app.url(ENDPOINT));
        browser
            .get(&format!("{redirect}?code=c0de&state={state}"))
            .await
    }

    /// A sign-in in a new browser with an ID token of `claims`.
    async fn with_claims(&self, claims: Value) -> (Browser, Page) {
        let browser = Browser::new(&self.world.app);
        let asked = self.start(&browser).await;
        let id_token = self.id_token(&asked, claims);
        self.issues(json!({ "access_token": "at", "id_token": id_token }));
        let page = self.answer(&browser, &asked).await;
        (browser, page)
    }

    /// A sign-in in a new browser with a provider that describes the user.
    async fn with_profile(&self) -> (Browser, Page) {
        self.issues(json!({ "access_token": "at", "token_type": "bearer" }));
        let browser = Browser::new(&self.world.app);
        let asked = self.start(&browser).await;
        let page = self.answer(&browser, &asked).await;
        (browser, page)
    }

    /// The realm's representation of the user signed in to `browser`, with
    /// the name the account shows.
    async fn user(&self, browser: &Browser) -> Value {
        let me = browser.get("/auth/me").await;
        assert_eq!(me.status, 200, "{}", me.body);
        let me = me.json()["user"].clone();
        let id = me["userId"].as_str().unwrap();
        let path = format!("/users/{id}");
        let mut user = self.world.admin(Method::GET, &path, Value::Null).await.body;
        user["displayName"] = me["displayName"].clone();
        user
    }

    /// The last request to the token endpoint: its `Authorization` and form.
    fn token_request(&self) -> (Option<String>, HashMap<String, String>) {
        let (head, body) = self.up.requests("/token").pop().unwrap();
        let form = form_urlencoded::parse(&body).into_owned().collect();
        (authorization(&head), form)
    }

    async fn done(self) {
        self.world.done().await;
    }
}

const MEMBER: &str = "member@example.com";

fn authorization(head: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        let found = name.eq_ignore_ascii_case("authorization");
        found.then(|| value.trim().to_string())
    })
}

fn asked(page: &Page) -> HashMap<String, String> {
    assert_eq!(page.status, 303, "{}", page.body);
    let location = page.location().unwrap();
    assert!(location.starts_with("https://localhost:"), "{location}");
    query_params(&location).into_iter().collect()
}

fn signed_in(page: &Page) {
    assert_eq!(page.status, 303, "{}", page.body);
    assert_eq!(page.location().as_deref(), Some("/"));
}

async fn refused(browser: &Browser, page: &Page, status: u16) {
    assert_eq!(page.status, status, "{}", page.body);
    assert_eq!(browser.get("/auth/me").await.status, 401);
}

fn gzip(value: &Value) -> Route {
    let mut packed = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    packed.write_all(value.to_string().as_bytes()).unwrap();
    let mut route = Route::json(value).with_header("content-encoding", "gzip");
    route.body = packed.finish().unwrap();
    route
}

/// A provider that describes its users instead of signing ID tokens.
struct Social {
    preset: &'static str,
    settings: Value,
    /// Where it is asked, query included.
    asks: &'static str,
    profile: Value,
    emails: Option<Value>,
    pkce: bool,
    /// The user name and the email of the account created.
    username: &'static str,
    email: Option<&'static str>,
}

#[tokio::test]
async fn providers_without_id_tokens_describe_their_users() {
    let Some(net) = Net::new("idp_social").await else {
        return;
    };
    let kinds = [
        Social {
            preset: "github",
            settings: json!({}),
            asks: "/user",
            profile: json!({"id": 7, "login": "ada", "name": "Ada", "email": "x@acme.test"}),
            emails: Some(json!([
                {"email": "x@acme.test", "primary": true, "verified": false},
                {"email": "github@acme.test", "primary": false, "verified": true},
            ])),
            pkce: true,
            username: "github@acme.test",
            email: Some("github@acme.test"),
        },
        Social {
            preset: "gitlab",
            settings: json!({}),
            asks: "/user",
            profile: json!({"id": 7, "username": "ada", "name": "Ada", "email": "gitlab@acme.test",
                            "confirmed_at": "2026-01-01T00:00:00Z"}),
            emails: None,
            pkce: true,
            username: "gitlab@acme.test",
            email: Some("gitlab@acme.test"),
        },
        Social {
            preset: "bitbucket",
            settings: json!({}),
            asks: "/user",
            profile: json!({"type": "user", "account_id": "557058:a", "display_name": "Ada"}),
            emails: Some(json!({"values": [
                {"email": "bitbucket@acme.test", "is_primary": true, "is_confirmed": true},
            ]})),
            pkce: false,
            username: "bitbucket@acme.test",
            email: Some("bitbucket@acme.test"),
        },
        Social {
            preset: "facebook",
            settings: json!({"profileFields": "birthday"}),
            asks: "/user?fields=id%2Cname%2Cemail%2Cfirst_name%2Clast_name%2Cbirthday",
            profile: json!({"id": "7", "name": "Ada"}),
            emails: None,
            pkce: false,
            username: "up.7",
            email: None,
        },
        Social {
            preset: "x",
            settings: json!({}),
            asks: "/user?user.fields=confirmed_email",
            profile: json!({"data": {"id": "7", "name": "Ada", "username": "ada_x"}}),
            emails: None,
            pkce: true,
            username: "ada_x",
            email: None,
        },
        Social {
            preset: "paypal",
            settings: json!({}),
            asks: "/user",
            profile: json!({"user_id": "https://paypal.test/7", "name": "Ada",
                            "email": "paypal@acme.test", "email_verified": "true"}),
            emails: None,
            pkce: false,
            username: "paypal@acme.test",
            email: Some("paypal@acme.test"),
        },
        Social {
            preset: "openshift",
            settings: json!({}),
            asks: "/user",
            profile: json!({"metadata": {"name": "ada-os", "uid": "u-7"}, "fullName": "Ada"}),
            emails: None,
            pkce: true,
            username: "ada-os",
            email: None,
        },
        Social {
            preset: "stack_overflow",
            settings: json!({"requestKey": "K"}),
            asks: "/user?access_token=at&key=K",
            profile: json!({"items": [{"user_id": 7, "display_name": "Ada",
                                       "link": "https://stackoverflow.com/users/7/ada-so"}]}),
            emails: None,
            pkce: false,
            username: "ada-so",
            email: None,
        },
        Social {
            preset: "generic_oauth2",
            settings: json!({"claims": {"subject": "user.id", "email": "user.mail", "name": "user.called"}}),
            asks: "/user",
            profile: json!({"user": {"id": 7, "mail": "Generic@acme.test", "called": "Ada"}}),
            emails: None,
            pkce: true,
            username: "generic@acme.test",
            email: Some("generic@acme.test"),
        },
    ];
    for kind in kinds {
        let Social { preset, asks, .. } = kind;
        // Stack Exchange compresses what nobody asked it to.
        let route = match preset {
            "stack_overflow" => gzip(&kind.profile),
            _ => Route::json(&kind.profile),
        };
        net.up.set(asks, route);
        if let Some(emails) = &kind.emails {
            net.up.set("/user/emails", Route::json(emails));
        }
        let userinfo = net.up.url("/user");
        let patch = json!({ "settings": kind.settings, "userinfoEndpoint": userinfo });
        let created = net.create(preset, patch).await;
        assert_eq!(created["jwksUri"], Value::Null, "{preset}");

        let browser = Browser::new(&net.world.app);
        let asked = net.start(&browser).await;
        assert_eq!(asked["client_id"], "app:1", "{preset}");
        assert_eq!(asked.contains_key("code_challenge"), kind.pkce, "{preset}");
        assert!(!asked.contains_key("nonce"), "{preset}");
        net.issues(json!({ "access_token": "at", "token_type": "bearer" }));
        signed_in(&net.answer(&browser, &asked).await);
        let (_, form) = net.token_request();
        assert_eq!(form["grant_type"], "authorization_code");
        assert_eq!(form["code"], "c0de");
        assert_eq!(form["redirect_uri"], asked["redirect_uri"]);
        assert_eq!(form.contains_key("code_verifier"), kind.pkce, "{preset}");
        let (head, _) = net.up.requests(asks).pop().unwrap();
        let bearer = (preset != "stack_overflow").then(|| "Bearer at".to_string());
        assert_eq!(authorization(&head), bearer, "{preset}");

        let user = net.user(&browser).await;
        assert_eq!(user["username"], kind.username, "{preset} {user}");
        assert_eq!(user["email"].as_str(), kind.email, "{preset} {user}");
        assert_eq!(user["displayName"], "Ada", "{preset} {user}");
        // The same person again, by the provider's id.
        let (again, page) = net.with_profile().await;
        signed_in(&page);
        assert_eq!(net.user(&again).await["id"], user["id"], "{preset}");
        net.delete().await;
    }
    net.done().await;
}

#[tokio::test]
async fn an_unverified_email_links_nobody_and_a_taken_name_is_not_shared() {
    let Some(net) = Net::new("idp_unverified").await else {
        return;
    };
    net.member().await;
    let userinfo = net.up.url("/user");
    net.create("gitlab", json!({ "userinfoEndpoint": userinfo }))
        .await;
    let member = |confirmed: Value| json!({"id": 1, "username": "o", "email": MEMBER, "confirmed_at": confirmed});
    net.up.set("/user", Route::json(&member(Value::Null)));
    let (browser, page) = net.with_profile().await;
    refused(&browser, &page, 403).await;
    // A GitLab of one's own confirms emails only if its administrator says so.
    let confirmed = member(json!("2026-01-01T00:00:00Z"));
    net.up.set("/user", Route::json(&confirmed));
    let (browser, page) = net.with_profile().await;
    refused(&browser, &page, 403).await;
    let settings = json!({"confirmsEmails": true});
    net.change(
        "gitlab",
        json!({ "userinfoEndpoint": userinfo, "settings": settings }),
    )
    .await;
    let (browser, page) = net.with_profile().await;
    signed_in(&page);
    assert_eq!(net.user(&browser).await["email"], MEMBER);
    net.delete().await;

    // Two people of one name: the second has the name of their own there.
    net.create("openshift", json!({ "userinfoEndpoint": userinfo }))
        .await;
    let robot = json!({
        "clientId": "robot", "secret": "s", "serviceAccountsEnabled": true,
        "standardFlowEnabled": false,
    });
    let created = net.world.admin(Method::POST, "/clients", robot).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let mut ids = Vec::new();
    for (name, uid, username) in [
        ("ada", "u-1", "ada"),
        ("ada", "u-2", "up.u-2"),
        ("Service-Account-Robot", "u-4", "up.u-4"),
    ] {
        let person = json!({"metadata": {"name": name, "uid": uid}});
        net.up.set("/user", Route::json(&person));
        let (browser, page) = net.with_profile().await;
        signed_in(&page);
        let user = net.user(&browser).await;
        assert_eq!(user["username"], username);
        ids.push(user["id"].clone());
    }
    assert_ne!(ids[0], ids[1]);
    // Nobody is provisioned where only members sign in.
    net.change(
        "openshift",
        json!({ "userinfoEndpoint": userinfo, "jitProvisioning": false }),
    )
    .await;
    let person = json!({"metadata": {"name": "eve", "uid": "u-3"}});
    net.up.set("/user", Route::json(&person));
    let (browser, page) = net.with_profile().await;
    refused(&browser, &page, 403).await;
    net.done().await;
}

#[tokio::test]
async fn the_server_authenticates_as_each_provider_asks() {
    let Some(net) = Net::new("idp_client_auth").await else {
        return;
    };
    let basic = |user: &str, password: &str| {
        use base64::Engine as _;
        let pair = format!("{user}:{password}");
        let pair = base64::engine::general_purpose::STANDARD.encode(pair);
        Some(format!("Basic {pair}"))
    };
    let token_endpoint = net.up.url("/token");
    for (settings, authorization) in [
        (json!({}), None),
        (
            json!({"clientAuth": "client_secret_basic"}),
            basic("app%3A1", "s3cr%3At+%25%2B"),
        ),
        (
            json!({"clientAuth": "client_secret_basic_unencoded"}),
            basic("app:1", SECRET),
        ),
        (
            json!({"clientAuth": "client_secret_jwt", "clientAssertionAlg": "HS512"}),
            None,
        ),
        (
            json!({"clientAuth": "client_secret_jwt", "clientAssertionAlg": "HS512",
                   "clientAssertionAudience": "https://up.test"}),
            None,
        ),
    ] {
        net.create("generic_oidc", json!({ "settings": settings }))
            .await;
        let (_, page) = net
            .with_claims(json!({"email": "c@acme.test", "email_verified": true}))
            .await;
        signed_in(&page);
        let (sent, form) = net.token_request();
        assert_eq!(sent, authorization, "{settings}");
        assert_eq!(form["client_id"], "app:1");
        let method = settings["clientAuth"].as_str().unwrap_or_default();
        let secret = form.get("client_secret").map(String::as_str);
        assert_eq!(secret, method.is_empty().then_some(SECRET), "{settings}");
        let assertion = form.get("client_assertion");
        assert_eq!(assertion.is_some(), method.ends_with("jwt"), "{settings}");
        if let Some(assertion) = assertion {
            let kind = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
            assert_eq!(form["client_assertion_type"], kind);
            let (header, claims) = decode_jwt(assertion);
            assert_eq!(header["alg"], "HS512");
            let key = JwsSigningKey::hmac(JwsAlgorithm::Hs512, SECRET.as_bytes());
            assert_eq!(&key.sign(&header, &claims).unwrap(), assertion);
            let audience = settings["clientAssertionAudience"].as_str();
            assert_eq!(claims["aud"], audience.unwrap_or(&token_endpoint));
            assert_eq!(
                (&claims["iss"], &claims["sub"]),
                (&json!("app:1"), &json!("app:1"))
            );
            assert!(claims["jti"].is_string());
            assert!(claims["exp"].as_i64().unwrap() <= now() + 60);
        }
        net.delete().await;
    }
    // A method that needs a secret is not stored without one.
    let body = net.described(
        "generic_oidc",
        json!({"clientSecret": null, "settings": {"clientAuth": "client_secret_jwt"}}),
    );
    let answer = net.owner(Method::POST, PROVIDERS, body).await;
    assert_eq!(answer.status, 400, "{}", answer.text);
    // What a method would ignore, a method there is no key for, and what
    // nobody knows: it may be a restriction with its name misspelled.
    for patch in [
        json!({"settings": {"clientAssertionAudience": "https://up.test"}}),
        json!({"settings": {"clientAuth": "private_key_jwt"}}),
        json!({"settings": {"hostedDomains": "acme.test"}}),
        json!({"settings": {"claimFilter": {"name": "a", "value": "b", "not": true}}}),
        json!({"hostedDomain": "acme.test"}),
    ] {
        let body = net.described("generic_oidc", patch.clone());
        let answer = net.owner(Method::POST, PROVIDERS, body).await;
        assert!(
            matches!(answer.status, 400 | 422),
            "{patch}: {}",
            answer.text
        );
    }
    net.create("generic_oidc", json!({})).await;
    for patch in [
        json!({"alias": "other"}),
        json!({"settings": {"claimfilter": {"name": "a", "value": "b"}}}),
    ] {
        let mut body = net.described("generic_oidc", patch.clone());
        body.as_object_mut().unwrap().remove("clientSecret");
        let path = format!("{PROVIDERS}/up");
        let answer = net.owner(Method::PUT, &path, body).await;
        assert!(
            matches!(answer.status, 400 | 422),
            "{patch}: {}",
            answer.text
        );
    }
    net.done().await;
}

#[tokio::test]
async fn apple_answers_with_a_form_and_takes_a_signed_secret() {
    let Some(net) = Net::new("idp_apple").await else {
        return;
    };
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let settings = json!({"teamId": "TEAM", "keyId": "KEY"});
    let plain = net.described("apple", json!({ "settings": settings }));
    let answer = net.owner(Method::POST, PROVIDERS, plain).await;
    assert_eq!(answer.status, 400, "a word is no key: {}", answer.text);
    net.create(
        "apple",
        json!({ "settings": settings, "clientSecret": pair.serialize_pem() }),
    )
    .await;

    let start = || async {
        let browser = Browser::new(&net.world.app);
        let asked = net.start(&browser).await;
        assert_eq!(asked["response_mode"], "form_post");
        assert_eq!(asked["scope"], "openid email name");
        let claims = json!({
            "sub": "001.a", "email": "ada@privaterelay.test",
            "email_verified": "true", "is_private_email": "true",
        });
        net.issues(json!({"access_token": "at", "id_token": net.id_token(&asked, claims)}));
        (browser, asked)
    };
    // As a browser posts another site's form.
    let post = |browser: &Browser, fields: Vec<(&'static str, String)>| {
        let request = browser.http.post(net.world.app.url(ENDPOINT));
        let request = request.header("sec-fetch-site", "cross-site");
        send(
            request
                .header("origin", "https://appleid.apple.com")
                .form(&fields),
        )
    };

    let (browser, asked) = start().await;
    let user = json!({"name": {"firstName": "Ada", "lastName": "Byron"}, "email": "x@acme.test"});
    let fields = vec![
        ("code", "c0de".to_string()),
        ("state", asked["state"].clone()),
        ("user", user.to_string()),
    ];
    let elsewhere = post(&Browser::new(&net.world.app), fields.clone()).await;
    assert_eq!(elsewhere.status, 400, "{}", elsewhere.text);
    let done = post(&browser, fields).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let user = net.user(&browser).await;
    assert_eq!(user["email"], "ada@privaterelay.test");
    assert_eq!(user["displayName"], "Ada Byron");

    let (_, form) = net.token_request();
    assert!(!form.contains_key("code_verifier"));
    let (header, claims) = decode_jwt(&form["client_secret"]);
    assert_eq!(
        (&header["alg"], &header["kid"]),
        (&json!("ES256"), &json!("KEY"))
    );
    assert_eq!(claims["iss"], "TEAM");
    assert_eq!(claims["sub"], "app:1");
    assert_eq!(claims["aud"], "https://appleid.apple.com");
    assert!(claims["exp"].as_i64().unwrap() <= now() + 60);

    // The application's request goes on after the form.
    let browser = Browser::new(&net.world.app);
    let (login, _) = net.world.authorize(&browser, "openid").await;
    let href = login.page().attr("a#idp-up", "href").unwrap();
    let asked = asked_with(
        &net,
        &browser,
        &href,
        json!({"sub": "001.a", "email": "ada@privaterelay.test"}),
    )
    .await;
    let fields = vec![
        ("code", "c0de".to_string()),
        ("state", asked["state"].clone()),
    ];
    let done = post(&browser, fields).await;
    assert_eq!(done.status, 303, "{}", done.text);
    let resume = done.header("location").unwrap();
    assert!(
        resume.starts_with("/realms/acme/oauth/authorize/resume?interaction="),
        "{resume}"
    );
    assert!(browser.open(&resume).await.param("code").is_some());

    // Cancelled there, it goes back to the page.
    let browser = Browser::new(&net.world.app);
    let (login, _) = net.world.authorize(&browser, "openid").await;
    let href = login.page().attr("a#idp-up", "href").unwrap();
    let state = asked_with(&net, &browser, &href, json!({})).await["state"].clone();
    let fields = vec![
        ("error", "user_cancelled_authorize".to_string()),
        ("state", state),
    ];
    let back = post(&browser, fields).await;
    assert_eq!(back.status, 303, "{}", back.text);
    let page = browser.open(&back.header("location").unwrap()).await.page();
    assert!(page.body.contains("was cancelled"), "{}", page.body);

    // Only a provider that answers this way may.
    net.delete().await;
    net.create("generic_oidc", json!({})).await;
    let (browser, asked) = {
        let browser = Browser::new(&net.world.app);
        let asked = net.start(&browser).await;
        (browser, asked)
    };
    let fields = vec![
        ("code", "c0de".to_string()),
        ("state", asked["state"].clone()),
    ];
    assert_eq!(post(&browser, fields).await.status, 405);
    net.done().await;
}

/// Follow the page's link to the provider, which then signs `claims`.
async fn asked_with(
    net: &Net,
    browser: &Browser,
    href: &str,
    claims: Value,
) -> HashMap<String, String> {
    let asked = asked(&browser.get(href).await);
    net.issues(json!({"access_token": "at", "id_token": net.id_token(&asked, claims)}));
    asked
}

#[tokio::test]
async fn microsoft_signs_in_the_tenants_allowed() {
    let Some(net) = Net::new("idp_microsoft").await else {
        return;
    };
    let issuer = |tenant: &str| net.up.url(&format!("/{tenant}/v2.0"));
    let oid = |n: i32| format!("00000000-0000-0000-0000-{n:012}");
    let mut n = 0;
    for (tenant, tid, iss, allowed) in [
        ("common", CONTOSO, CONTOSO, true),
        ("common", PERSONAL, PERSONAL, true),
        ("common", CONTOSO, PERSONAL, false),
        ("common", "common", "common", false),
        ("organizations", CONTOSO, CONTOSO, true),
        ("organizations", PERSONAL, PERSONAL, false),
        ("consumers", PERSONAL, PERSONAL, true),
        ("consumers", CONTOSO, CONTOSO, false),
        (CONTOSO, CONTOSO, CONTOSO, true),
        (CONTOSO, PERSONAL, PERSONAL, false),
    ] {
        net.create("microsoft", json!({ "issuerUrl": issuer(tenant) }))
            .await;
        n += 1;
        let email = format!("m{n}@acme.test");
        let claims = json!({"tid": tid, "iss": issuer(iss), "oid": oid(n), "sub": format!("m-{n}"), "email": email});
        let (browser, page) = net.with_claims(claims).await;
        if allowed {
            signed_in(&page);
            assert_eq!(net.user(&browser).await["email"], email);
        } else {
            refused(&browser, &page, 400).await;
        }
        net.delete().await;
    }

    // Any directory can write any address: only `xms_edov` vouches for it.
    net.member().await;
    net.create("microsoft", json!({ "issuerUrl": issuer("common") }))
        .await;
    let member = json!({
        "tid": CONTOSO, "iss": issuer(CONTOSO), "oid": oid(99), "sub": "o",
        "email": MEMBER,
    });
    let claimed = merge(member.clone(), json!({"email_verified": true}));
    let (browser, page) = net.with_claims(claimed).await;
    refused(&browser, &page, 403).await;
    let vouched = merge(member.clone(), json!({"xms_edov": true}));
    let (browser, page) = net.with_claims(vouched).await;
    signed_in(&page);
    assert_eq!(net.user(&browser).await["email"], MEMBER);

    // Known by `oid`, which `sub` stood for before: that link is hers, once.
    let subjects = "SELECT external_subject FROM hekatekey_broker_federated_identities";
    let subjects = || async {
        let all = sqlx::query_scalar::<_, String>(subjects);
        all.fetch_all(&net.world.pool).await.unwrap()
    };
    let known = format!("{CONTOSO}:{}", oid(99));
    assert_eq!(subjects().await, std::slice::from_ref(&known));
    sqlx::query("UPDATE hekatekey_broker_federated_identities SET external_subject = 'o'")
        .execute(&net.world.pool)
        .await
        .unwrap();
    let unverified = merge(member.clone(), json!({"email": null}));
    for _ in 0..2 {
        let (browser, page) = net.with_claims(unverified.clone()).await;
        signed_in(&page);
        assert_eq!(net.user(&browser).await["email"], MEMBER);
    }
    assert_eq!(subjects().await, std::slice::from_ref(&known));
    let renamed = "SELECT metadata -> 'linkRemoved' FROM hekatekey_audit_events \
                   WHERE event_type = 'broker_identity_renamed' ORDER BY created_at";
    let renamed = || async {
        let all = sqlx::query_scalar::<_, Value>(renamed);
        all.fetch_all(&net.world.pool).await.unwrap()
    };
    assert_eq!(renamed().await, [false]);
    // With a link by each, the old one goes: it would come back otherwise.
    sqlx::query(
        "INSERT INTO hekatekey_broker_federated_identities \
             (id, account_id, org_id, provider_id, external_subject) \
         SELECT gen_random_uuid(), account_id, org_id, provider_id, 'o' \
           FROM hekatekey_broker_federated_identities",
    )
    .execute(&net.world.pool)
    .await
    .unwrap();
    let (browser, page) = net.with_claims(unverified.clone()).await;
    signed_in(&page);
    assert_eq!(net.user(&browser).await["email"], MEMBER);
    assert_eq!(subjects().await, [known]);
    assert_eq!(renamed().await, [false, true]);
    let another = merge(member.clone(), json!({"oid": oid(100)}));
    let (browser, page) = net.with_claims(another).await;
    refused(&browser, &page, 403).await;
    let nobody = merge(member, json!({"oid": null}));
    let (browser, page) = net.with_claims(nobody).await;
    refused(&browser, &page, 400).await;
    net.done().await;
}

/// The preset's own addresses, with Microsoft behind a proxy.
#[tokio::test]
async fn a_microsoft_tenant_may_be_named_by_its_domain() {
    let host = "login.microsoftonline.com";
    let up = TestHttps::start_for(&["localhost", host], false).await;
    let proxy = TestProxy::start(Some(up.port)).await;
    let outbound = Outbound::new(OutboundConfig {
        trusted_cas: vec![up.ca_der.clone().into()],
        proxies: ProxyMappings::parse(&[format!(".*;http://127.0.0.1:{}", proxy.port)]).unwrap(),
        ..OutboundConfig::default()
    });
    let Some((pool, db)) = isolated_pool("idp_domain").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn_with_outbound(&pool, json!({}), Arc::new(outbound.unwrap())).await;
    let world = world_on(app, pool, db).await;
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let net = Net { world, up, key };

    let issuer = format!("https://{host}/{CONTOSO}/v2.0");
    let body = json!({
        "alias": "up", "providerPreset": "microsoft", "clientId": "app:1", "clientSecret": SECRET,
        "jitProvisioning": true, "settings": {"tenantId": "contoso.com"},
    });
    let unknown = net.owner(Method::POST, PROVIDERS, body.clone()).await;
    assert_eq!(unknown.status, 400, "{}", unknown.text);
    net.up.set(
        "/contoso.com/v2.0/.well-known/openid-configuration",
        Route::json(&json!({ "issuer": issuer })),
    );
    let created = net.owner(Method::POST, PROVIDERS, body).await;
    assert_eq!(created.status, 201, "{}", created.text);
    assert_eq!(created.body["issuerUrl"], issuer);

    let jwk = net.key.public_jwk("k1").unwrap();
    net.up.set(
        "/contoso.com/discovery/v2.0/keys",
        Route::json(&json!({ "keys": [jwk] })),
    );
    for (tenant, status) in [(CONTOSO, 303), (PERSONAL, 400)] {
        let browser = Browser::new(&net.world.app);
        let location = browser.get(LOGIN).await.location().unwrap();
        let authorize = format!("https://{host}/contoso.com/oauth2/v2.0/authorize?");
        assert!(location.starts_with(&authorize), "{location}");
        let asked: HashMap<String, String> = query_params(&location).into_iter().collect();
        assert_eq!(asked["scope"], "openid email profile");
        let id_token = net.id_token(
            &asked,
            json!({
                "iss": format!("https://{host}/{tenant}/v2.0"), "tid": tenant,
                "oid": "00000000-0000-0000-0000-000000000001", "email": "ada@contoso.com",
            }),
        );
        let tokens = json!({ "access_token": "at", "id_token": id_token });
        net.up
            .set("/contoso.com/oauth2/v2.0/token", Route::json(&tokens));
        let page = net.answer(&browser, &asked).await;
        assert_eq!(page.status, status, "{}", page.body);
    }
    net.done().await;
}

#[tokio::test]
async fn hosted_domains_and_claim_filters_keep_the_others_out() {
    let Some(net) = Net::new("idp_restricted").await else {
        return;
    };
    for (domains, asks, hd, status) in [
        ("acme.test", "acme.test", json!("acme.test"), 303),
        ("acme.test", "acme.test", json!("evil.test"), 403),
        ("acme.test", "acme.test", Value::Null, 403),
        ("a.test, acme.test", "*", json!("acme.test"), 303),
        ("*", "*", json!("any.test"), 303),
        ("*", "*", Value::Null, 403),
    ] {
        let settings = json!({"hostedDomain": domains, "offlineAccess": true});
        net.create("google", json!({ "settings": settings })).await;
        let browser = Browser::new(&net.world.app);
        let asked = net.start(&browser).await;
        assert_eq!(asked["hd"], asks);
        assert_eq!(asked["access_type"], "offline");
        let claims = json!({"sub": "g", "email": "g@acme.test", "email_verified": true, "hd": hd});
        let (browser, page) = net.with_claims(claims).await;
        if status == 303 {
            signed_in(&page);
        } else {
            refused(&browser, &page, status).await;
        }
        net.delete().await;
    }

    let filter = json!({"claimFilter": {"name": "groups", "value": "staff|admin"}});
    net.create("generic_oidc", json!({ "settings": filter }))
        .await;
    for (groups, allowed) in [
        (json!(["x", "staff"]), true),
        (json!(["staffing"]), false),
        (Value::Null, false),
    ] {
        let claims = json!({"sub": "f", "email": "f@acme.test", "groups": groups});
        let (browser, page) = net.with_claims(claims).await;
        if allowed {
            signed_in(&page);
        } else {
            refused(&browser, &page, 403).await;
        }
    }
    net.done().await;
}

#[tokio::test]
async fn an_error_at_the_provider_returns_to_the_sign_in_page() {
    let Some(net) = Net::new("idp_error").await else {
        return;
    };
    net.create("generic_oidc", json!({})).await;
    for (error, says) in [
        ("access_denied", "was cancelled"),
        ("server_error", "could not sign you in"),
    ] {
        let browser = Browser::new(&net.world.app);
        let (login, request) = net.world.authorize(&browser, "openid").await;
        let href = login.page().attr("a#idp-up", "href").unwrap();
        let state = asked(&browser.get(&href).await)["state"].clone();
        let answer = format!("{ENDPOINT}?error={error}&error_description=<b>no&state={state}");
        // Another browser neither ends nor learns of the sign-in.
        let other = Browser::new(&net.world.app).get(&answer).await;
        assert_eq!(other.status, 400, "{}", other.body);
        let page = browser.open(&answer).await.page();
        assert!(
            page.url.contains("/realms/acme/login?interaction="),
            "{}",
            page.url
        );
        assert!(page.body.contains(says), "{}", page.body);
        assert!(!page.body.contains("<b>no"), "{}", page.body);
        assert_eq!(
            browser.get(&answer).await.status,
            400,
            "a state is for once"
        );
        let landing = browser.login(&page, "owner@example.com", PASSWORD).await;
        net.world.redeem(&landing, &request).await;
    }
    // With no page to return to, the answer says it.
    let browser = Browser::new(&net.world.app);
    let state = net.start(&browser).await["state"].clone();
    for query in [
        format!("error=access_denied&state={state}"),
        "error=x".into(),
    ] {
        let page = browser.get(&format!("{ENDPOINT}?{query}")).await;
        refused(&browser, &page, 400).await;
    }
    net.done().await;
}

/// A new or recent sign-in is asked of each provider in the way it has, and
/// is one that the provider dates.
#[tokio::test]
async fn a_new_sign_in_is_one_the_provider_dates() {
    let Some(net) = Net::new("idp_age").await else {
        return;
    };
    let (_, request) = net
        .world
        .authorize(&Browser::new(&net.world.app), "openid")
        .await;
    let url = request.url(&net.world.app.url("/realms/acme"));
    let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let of = |params: &HashMap<String, String>| {
        ["prompt", "max_age", "claims"].map(|name| params.get(name).cloned().unwrap_or_default())
    };
    let essential = r#"{"id_token":{"auth_time":{"essential":true}}}"#;
    let tenant = json!({ "tid": CONTOSO, "oid": CONTOSO,
                         "iss": format!("https://login.microsoftonline.com/{CONTOSO}/v2.0") });

    for (preset, login, max_age) in [
        ("generic_oidc", ["login", "0", ""], ["", "3600", ""]),
        ("microsoft", ["login", "0", ""], ["", "3600", ""]),
        ("google", ["", "", essential], ["", "", essential]),
        ("apple", ["", "", ""], ["", "", ""]),
    ] {
        let microsoft = preset == "microsoft";
        let patch = if microsoft {
            json!({ "issuerUrl": "https://login.microsoftonline.com/common/v2.0" })
        } else {
            json!({})
        };
        net.create(preset, patch).await;
        for (wanted, sent, ago, accepted) in [
            ("", ["", "", ""], None, true),
            ("&prompt=login", login, Some(0), true),
            ("&prompt=login", login, Some(600), false),
            ("&prompt=login", login, None, false),
            ("&max_age=3600", max_age, Some(600), true),
            ("&max_age=3600", max_age, Some(4_000), false),
            ("&max_age=3600", max_age, None, false),
        ] {
            let case = format!("{preset}, {wanted}, {ago:?}");
            let browser = Browser::new(&net.world.app);
            let landing = browser.open(&format!("{url}&kc_idp_hint=up{wanted}")).await;
            let Landing::Client { params, .. } = landing else {
                panic!("{case}: not sent to the provider");
            };
            let asked: HashMap<String, String> = params.into_iter().collect();
            assert_eq!(of(&asked), sent, "{case}");
            let mut claims = json!({
                "sub": preset, "email": format!("{preset}@acme.test"), "email_verified": true,
                "auth_time": ago.map(|ago| now() - ago),
            });
            if microsoft {
                claims = merge(claims, tenant.clone());
            }
            let id_token = net.id_token(&asked, claims);
            net.issues(json!({ "access_token": "at", "id_token": id_token }));
            let page = if preset == "apple" {
                let form = [
                    ("code".to_string(), "c0de".to_string()),
                    ("state".to_string(), asked["state"].clone()),
                ];
                browser.post_form(&asked["redirect_uri"], &form).await
            } else {
                net.answer(&browser, &asked).await
            };
            let status = if accepted { 303 } else { 400 };
            assert_eq!(page.status, status, "{case}: {}", page.body);
            let me = browser.get("/auth/me").await.status;
            assert_eq!(me, if accepted { 200 } else { 401 }, "{case}");
        }
        net.delete().await;
    }

    // Those that do not say are not asked. As the default one, they leave
    // such a request to the sign-in page.
    for preset in [
        "linkedin",
        "github",
        "gitlab",
        "bitbucket",
        "x",
        "paypal",
        "facebook",
        "openshift",
        "stack_overflow",
        "generic_oauth2",
    ] {
        let mut settings = json!({ "defaultProvider": true });
        match preset {
            "stack_overflow" => settings["requestKey"] = json!("K"),
            "generic_oauth2" => settings["claims"] = json!({ "subject": "id" }),
            _ => {}
        }
        let userinfo = net.up.url("/user");
        net.create(
            preset,
            json!({ "settings": settings, "userinfoEndpoint": userinfo }),
        )
        .await;
        let browser = Browser::new(&net.world.app);
        for hint in ["", "&kc_idp_hint=up"] {
            let landing = browser.open(&format!("{url}{hint}")).await;
            assert!(matches!(landing, Landing::Client { .. }), "{preset}{hint}");
        }
        for wanted in ["&prompt=login", "&max_age=3600"] {
            let page = browser.open(&format!("{url}{wanted}")).await.page();
            assert!(page.has("input[name=email]"), "{preset}: {}", page.body);
            let page = browser
                .open(&format!("{url}&kc_idp_hint=up{wanted}"))
                .await
                .page();
            assert_eq!(page.status, 400, "{preset}, {wanted}");
            assert!(page.body.contains("auth_time"), "{}", page.body);
        }
        net.delete().await;
    }

    // An `auth_time` in the description of a user is no ID token's.
    net.up.set(
        "/user",
        Route::json(&json!({ "id": 7, "email": "seven@acme.test", "auth_time": "never" })),
    );
    let settings = json!({ "claims": { "subject": "id", "username": "id" } });
    let userinfo = net.up.url("/user");
    let patch = json!({ "settings": settings, "userinfoEndpoint": userinfo });
    net.create("generic_oauth2", patch).await;
    let (_, page) = net.with_profile().await;
    signed_in(&page);
    net.done().await;
}

/// Whoever signed in to the provider long ago has a session that lasts from
/// now on and approves a device, and is asked again where that has to be
/// recent.
#[tokio::test]
async fn an_old_sign_in_at_the_provider_starts_a_whole_session() {
    let Some(net) = Net::new("idp_old").await else {
        return;
    };
    let world = &net.world;
    net.create("generic_oidc", json!({})).await;
    let days = 40 * 24 * 3600;
    let ada = json!({
        "sub": "ada", "email": "ada@acme.test", "email_verified": true, "auth_time": now() - days,
    });
    let (browser, page) = net.with_claims(ada).await;
    signed_in(&page);
    let told = "SELECT EXTRACT(EPOCH FROM now() - auth_time)::bigint FROM hekatekey_sessions \
                ORDER BY created_at DESC LIMIT 1";
    assert!(world.number(told).await >= days);
    let rest = "SELECT EXTRACT(EPOCH FROM expires_at - now())::bigint FROM hekatekey_sessions \
                ORDER BY created_at DESC LIMIT 1";
    let owners = "SELECT EXTRACT(EPOCH FROM expires_at - now())::bigint FROM hekatekey_sessions \
                  ORDER BY created_at LIMIT 1";
    let (rest, whole) = (world.number(rest).await, world.number(owners).await);
    assert!((whole - 60..=whole + 60).contains(&rest), "{rest}, {whole}");
    assert_eq!(browser.get("/auth/me").await.status, 200);
    let (landing, request) = world.authorize(&browser, "openid").await;
    assert!(landing.param("code").is_some());

    let url = request.url(&world.app.url("/realms/acme"));
    let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    for recent in ["max_age=3600", "kc_action=UPDATE_PROFILE"] {
        let page = browser.open(&format!("{url}&{recent}")).await.page();
        assert!(page.has("input[name=password]"), "{recent}: {}", page.body);
        assert_eq!(browser.get("/auth/me").await.status, 200);
    }

    let device = json!({ "attributes": { "oauth2.device.authorization.grant.enabled": "true" } });
    let done = world.set_client(device).await;
    assert_eq!(done.status, 204, "{}", done.text);
    let started = reqwest::Client::new()
        .post(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/auth/device"),
        )
        .basic_auth("web", Some("web-secret"))
        .form(&[("scope", "openid")]);
    let started = send(started).await;
    assert_eq!(started.status, 200, "{}", started.text);
    let link = started.body["verification_uri_complete"].as_str().unwrap();
    let code = browser.open(link).await.page();
    let typed = [("user_code", started.body["user_code"].as_str().unwrap())];
    let consent = browser.submit(&code, &typed, None).await.page();
    let done = browser.approve(&consent).await.page();
    let outcome = done.attr("#result", "data-outcome");
    assert_eq!(outcome.as_deref(), Some("approved"), "{}", done.body);
    net.done().await;
}

#[tokio::test]
async fn sign_in_goes_straight_to_the_default_provider_once() {
    let Some(net) = Net::new("idp_default").await else {
        return;
    };
    let settings = json!({"defaultProvider": true, "hideOnLogin": true});
    net.create("generic_oidc", json!({ "settings": settings }))
        .await;
    let second = net.described(
        "google",
        json!({"alias": "two", "settings": {"defaultProvider": true}}),
    );
    let answer = net.owner(Method::POST, PROVIDERS, second).await;
    assert_eq!(answer.status, 400, "{}", answer.text);

    let browser = Browser::new(&net.world.app);
    let (landing, request) = net.world.authorize(&browser, "openid").await;
    let Landing::Client { url, params } = landing else {
        panic!("the page was shown");
    };
    assert!(url.starts_with(&net.up.url("/authorize?")), "{url}");
    let asked: HashMap<String, String> = params.into_iter().collect();
    // Coming back without an account shows the page, not the provider again.
    let denied = format!("{ENDPOINT}?error=access_denied&state={}", asked["state"]);
    let page = browser.open(&denied).await.page();
    assert!(page.has("input[name=email]"), "{}", page.body);
    assert!(!page.has("a#idp-up"), "it is hidden");
    let landing = browser.login(&page, "owner@example.com", PASSWORD).await;
    net.world.redeem(&landing, &request).await;

    // An empty hint asks for the page; the hidden provider's name, for it.
    let url = |hint: &str| {
        let url = request.url(&net.world.app.url("/realms/acme"));
        let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        format!("{url}&kc_idp_hint={hint}")
    };
    let page = Browser::new(&net.world.app).open(&url("")).await.page();
    assert!(page.has("input[name=email]"));
    let settings = json!({"hideOnLogin": true});
    net.change("generic_oidc", json!({ "settings": settings }))
        .await;
    let page = Browser::new(&net.world.app).open(&url("none")).await.page();
    assert!(!page.has("a#idp-up"));
    let landing = Browser::new(&net.world.app).open(&url("up")).await;
    assert!(matches!(landing, Landing::Client { .. }));
    net.done().await;
}

impl Net {
    /// The access token of the realm for whoever signs in upstream as
    /// `claims`, which is issued `tokens` there.
    async fn application_token(&self, claims: Value, tokens: Value) -> String {
        let browser = Browser::new(&self.world.app);
        let (login, request) = self.world.authorize(&browser, "openid").await;
        let href = login.page().attr("a#idp-up", "href").unwrap();
        let asked = asked(&browser.get(&href).await);
        let id_token = self.id_token(&asked, claims);
        self.issues(merge(tokens, json!({ "id_token": id_token })));
        let page = self.answer(&browser, &asked).await;
        let landing = browser.follow(page).await;
        let tokens = self.world.redeem(&landing, &request).await;
        tokens["access_token"].as_str().unwrap().to_string()
    }

    async fn stored(&self, access_token: &str) -> Resp {
        send(bearer(access_token).get(self.world.app.url(TOKEN))).await
    }
}

const MADE: &str = "SELECT count(*) FROM hekatekey_users WHERE email = 'ada@acme.test'";

impl Net {
    /// With a provider whose tokens the users it creates may read.
    async fn granting(label: &str) -> Option<Self> {
        let net = Net::new(label).await?;
        let settings =
            json!({"storeTokens": true, "grantReadToken": true, "tokenReaders": ["web"]});
        net.create("generic_oidc", json!({ "settings": settings }))
            .await;
        Some(net)
    }

    async fn run(&self, sql: &str) {
        let done = sqlx::raw_sql(sql).execute(&self.world.pool).await;
        done.unwrap();
    }

    /// Ada signs in to the application, which reads her token.
    async fn ada_reads(&self) {
        let issued = json!({"access_token": "upstream-2", "token_type": "Bearer"});
        let ada = json!({"sub": "ada", "email": "ada@acme.test"});
        let token = self.application_token(ada, issued).await;
        let stored = self.stored(&token).await;
        assert_eq!(stored.status, 200, "{}", stored.text);
    }
}

/// Nothing to read, so no role: and no account that would never get it.
#[tokio::test]
async fn a_first_sign_in_whose_token_is_not_kept_starts_over() {
    let Some(net) = Net::granting("idp_not_kept").await else {
        return;
    };
    let ada = json!({"sub": "ada", "email": "ada@acme.test"});
    for (instead, status) in [("RETURN NULL", 409), ("RAISE EXCEPTION 'no'", 500)] {
        net.run(&format!(
            "CREATE FUNCTION not_kept() RETURNS trigger LANGUAGE plpgsql AS \
             $$ BEGIN {instead}; END $$; \
             CREATE TRIGGER not_kept BEFORE INSERT ON hekatekey_broker_tokens \
             FOR EACH ROW EXECUTE FUNCTION not_kept()"
        ))
        .await;
        let (browser, page) = net.with_claims(ada.clone()).await;
        refused(&browser, &page, status).await;
        assert_eq!(net.world.number(MADE).await, 0, "{instead}");
        net.run("DROP FUNCTION not_kept CASCADE").await;
    }
    net.ada_reads().await;
    net.done().await;
}

#[tokio::test]
async fn a_suspended_organization_gets_no_new_account() {
    let Some(net) = Net::granting("idp_suspended").await else {
        return;
    };
    net.run("UPDATE hekatekey_organizations SET suspended_at = now()")
        .await;
    let ada = json!({"sub": "ada", "email": "ada@acme.test"});
    let (browser, page) = net.with_claims(ada).await;
    refused(&browser, &page, 403).await;
    assert_eq!(net.world.number(MADE).await, 0);
    net.run("UPDATE hekatekey_organizations SET suspended_at = NULL")
        .await;
    net.ada_reads().await;
    net.done().await;
}

/// Neither an account nor a link, nor the provider's token: of somebody new
/// or of a member the provider's email would link.
#[tokio::test]
async fn a_refused_sign_in_leaves_nothing() {
    let Some(net) = Net::granting("idp_nothing").await else {
        return;
    };
    net.member().await;
    let (_, request) = net
        .world
        .authorize(&Browser::new(&net.world.app), "openid")
        .await;
    let url = request.url(&net.world.app.url("/realms/acme"));
    let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let left = "SELECT (SELECT count(*) FROM hekatekey_users) \
                     + (SELECT count(*) FROM hekatekey_broker_federated_identities) \
                     + (SELECT count(*) FROM hekatekey_broker_tokens)";
    let before = net.world.number(left).await;
    let gone = "DELETE FROM hekatekey_interactions";
    for email in ["ada@acme.test", MEMBER] {
        for (wanted, ago, meanwhile) in [("", 0, gone), ("&prompt=login", 600, "SELECT 1")] {
            let case = format!("{email}, {wanted}");
            let browser = Browser::new(&net.world.app);
            let landing = browser.open(&format!("{url}&kc_idp_hint=up{wanted}")).await;
            let Landing::Client { params, .. } = landing else {
                panic!("{case}: not sent to the provider");
            };
            let asked: HashMap<String, String> = params.into_iter().collect();
            let claims = json!({
                "sub": email, "email": email, "email_verified": true, "auth_time": now() - ago,
            });
            let id_token = net.id_token(&asked, claims);
            net.issues(json!({ "access_token": "upstream-1", "id_token": id_token }));
            net.run(meanwhile).await;
            refused(&browser, &net.answer(&browser, &asked).await, 400).await;
            assert_eq!(net.world.number(left).await, before, "{case}");
        }
    }
    // The next one is the first, with the role.
    net.ada_reads().await;
    net.done().await;
}

#[tokio::test]
async fn applications_read_the_tokens_a_provider_issued() {
    let Some(net) = Net::new("idp_tokens").await else {
        return;
    };
    let cors = net.world.set_client(json!({ "webOrigins": ["+"] })).await;
    assert_eq!(cors.status, 204, "{}", cors.text);
    let settings = json!({"storeTokens": true, "grantReadToken": true});
    net.create("generic_oidc", json!({ "settings": settings }))
        .await;
    let keeps = |more: Value| {
        let named = json!({"storeTokens": true, "grantReadToken": true, "tokenReaders": ["web"]});
        json!({ "settings": merge(named, more) })
    };
    let ada = json!({"sub": "ada", "email": "ada@acme.test"});
    let issued = json!({
        "access_token": "upstream-1", "refresh_token": "refresh-1", "expires_in": 300,
        "token_type": "Bearer",
    });
    let token = net.application_token(ada.clone(), issued).await;
    // No application, until an administrator names it.
    assert_eq!(net.stored(&token).await.status, 403);
    net.change("generic_oidc", keeps(json!({"tokenReaders": ["other"]})))
        .await;
    assert_eq!(net.stored(&token).await.status, 403);
    let events = "/events?type=IDENTITY_PROVIDER_RETRIEVE_TOKEN";
    let events = || net.world.admin(Method::GET, events, Value::Null);
    assert_eq!(events().await.body, json!([]));
    net.change("generic_oidc", keeps(json!({}))).await;
    let stored = net.stored(&token).await;
    assert_eq!(stored.status, 200, "{}", stored.text);
    assert_eq!(stored.body.get("refresh_token"), None);
    let read = events().await.body;
    assert_eq!(read.as_array().unwrap().len(), 1, "{read}");
    assert_eq!(read[0]["clientId"], "web");
    net.change("generic_oidc", keeps(json!({"shareRefreshToken": true})))
        .await;
    assert_eq!(net.stored(&token).await.body["refresh_token"], "refresh-1");
    assert_eq!(stored.body["access_token"], "upstream-1");
    assert_eq!(stored.header("cache-control").as_deref(), Some("no-store"));
    let text = "SELECT count(*) FROM hekatekey_broker_tokens t WHERE t::text LIKE '%upstream%'";
    assert_eq!(net.world.number(text).await, 0, "kept sealed");

    // The application's pages may read it; others may not.
    for (origin, allowed) in [
        ("https://app.example.test", true),
        ("https://evil.test", false),
    ] {
        let url = net.world.app.url(TOKEN);
        let request = bearer(&token).get(&url).header("origin", origin);
        let answer = send(request).await;
        let preflight = reqwest::Client::new()
            .request(Method::OPTIONS, &url)
            .header("origin", origin)
            .header("access-control-request-method", "GET");
        for answer in [answer, send(preflight).await] {
            let given = answer.header("access-control-allow-origin");
            assert_eq!(given.as_deref(), allowed.then_some(origin));
        }
    }

    // A token that is not good is no application's.
    let forged = format!("{}.AAAA", token.rsplit_once('.').unwrap().0);
    let request = bearer(&forged).get(net.world.app.url(TOKEN));
    let refused = send(request.header("origin", "https://app.example.test")).await;
    assert_eq!(refused.status, 401);
    assert_eq!(refused.header("access-control-allow-origin"), None);

    // Without the role, or without a token, there is nothing.
    let owner = net
        .world
        .sign_in(&Browser::new(&net.world.app), "openid")
        .await;
    let owner = owner["access_token"].as_str().unwrap().to_string();
    assert_eq!(net.stored(&owner).await.status, 403);
    assert_eq!(net.stored("none").await.status, 401);
    let anonymous = reqwest::Client::new().get(net.world.app.url(TOKEN));
    assert_eq!(send(anonymous).await.status, 401);

    // About to end, it is refreshed, and what the answer leaves out is kept.
    let short =
        json!({"access_token": "upstream-2", "refresh_token": "refresh-1", "expires_in": 1});
    let token = net.application_token(ada.clone(), short).await;
    // By one of those who ask at once.
    let mut slow = Route::json(&json!({"access_token": "upstream-3", "expires_in": 300}));
    slow.delay = Duration::from_millis(300);
    net.up.set("/token", slow);
    let before = net.up.hits("/token");
    let read = || net.stored(&token);
    let (one, two, three) = tokio::join!(read(), read(), read());
    for answer in [one, two, three, read().await] {
        assert_eq!(answer.body["access_token"], "upstream-3", "{}", answer.text);
    }
    assert_eq!(net.up.hits("/token"), before + 1);
    let (_, form) = net.token_request();
    assert_eq!(form["grant_type"], "refresh_token");
    assert_eq!(form["refresh_token"], "refresh-1");
    assert_eq!(form["client_secret"], SECRET);

    // A sealed server knows who asks, and says why it cannot answer.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = format!("http://{}", listener.local_addr().unwrap());
    let storage = hekatekey_postgres::storage(net.world.pool.clone());
    let sealed = serve(HekatekeyState::with_storage(storage), listener, at);
    let answer = send(bearer(&token).get(sealed.url(TOKEN))).await;
    assert_eq!(answer.status, 503, "{}", answer.text);

    // A refresh the provider refuses is its failure.
    let short =
        json!({"access_token": "upstream-4", "refresh_token": "refresh-2", "expires_in": 1});
    let token = net.application_token(ada.clone(), short).await;
    let refusal = Route::json(&json!({"error": "invalid_grant"})).status(400);
    net.up.set("/token", refusal);
    // One asks it, and its failure is that of the others.
    let before = net.up.hits("/token");
    let read = || net.stored(&token);
    let (one, two, three) = tokio::join!(read(), read(), read());
    for failed in [one, two, three, read().await] {
        assert_eq!(failed.status, 502, "{}", failed.text);
        assert!(!failed.text.contains("refresh-2"));
    }
    assert_eq!(net.up.hits("/token"), before + 1);

    // Turned off, nothing is kept.
    let settings = json!({"tokenReaders": ["web"]});
    net.change("generic_oidc", json!({ "settings": settings }))
        .await;
    assert_eq!(net.stored(&token).await.status, 400);
    let kept = "SELECT count(*) FROM hekatekey_broker_tokens";
    assert_eq!(net.world.number(kept).await, 0);
    net.change("generic_oidc", keeps(json!({}))).await;
    assert_eq!(net.stored(&token).await.status, 404);
    net.done().await;
}

#[tokio::test]
async fn the_keycloak_api_reads_and_writes_the_settings() {
    let Some(net) = Net::new("idp_keycloak").await else {
        return;
    };
    let world = &net.world;
    let instance = |provider: &str, top: Value, config: Value| {
        let config = merge(
            json!({
                "clientId": "app", "clientSecret": "s", "authorizationUrl": net.up.url("/authorize"),
                "tokenUrl": net.up.url("/token"), "jwksUrl": net.up.url("/jwks"), "issuer": net.up.url(""),
            }),
            config,
        );
        merge(
            json!({"alias": "up", "providerId": provider, "enabled": true, "config": config}),
            top,
        )
    };
    let at = format!("{INSTANCES}/up");
    let switches = json!({
        "storeToken": true, "addReadTokenRoleOnCreate": true,
        "authenticateByDefault": true, "hideOnLogin": true,
    });
    for (provider, top, config) in [
        (
            "oidc",
            switches,
            json!({"clientAuthMethod": "client_secret_jwt", "clientAssertionSigningAlg": "HS384",
                   "clientAssertionAudience": "https://up.test", "filteredByClaim": "true",
                   "claimFilterName": "groups", "claimFilterValue": "staff",
                   "tokenReaders": "web##other", "shareRefreshToken": "true"}),
        ),
        (
            "microsoft",
            json!({}),
            json!({"tenantId": CONTOSO,
                   "issuer": format!("https://login.microsoftonline.com/{CONTOSO}/v2.0")}),
        ),
        (
            "google",
            json!({}),
            json!({"hostedDomain": "acme.test", "offlineAccess": "true"}),
        ),
        (
            "oauth2",
            json!({}),
            json!({"userInfoUrl": net.up.url("/user"), "userIDClaim": "id",
            "userNameClaim": "login", "emailClaim": "mail", "fullNameClaim": "n",
            "givenNameClaim": "g", "familyNameClaim": "f"}),
        ),
        (
            "github",
            json!({}),
            json!({"baseUrl": "https://git.test", "apiUrl": "https://git.test/api",
                   "confirmsEmails": "true"}),
        ),
        ("facebook", json!({}), json!({"fetchedFields": "birthday"})),
        ("stackoverflow", json!({}), json!({"key": "K"})),
        ("paypal", json!({}), json!({"sandbox": "true"})),
        ("twitter", json!({}), json!({})),
        ("linkedin-openid-connect", json!({}), json!({})),
        ("bitbucket", json!({}), json!({})),
        ("gitlab", json!({}), json!({})),
        (
            "openshift-v4",
            json!({}),
            json!({"baseUrl": "https://api.os.test"}),
        ),
    ] {
        let body = instance(provider, top.clone(), config.clone());
        let created = world.admin(Method::POST, INSTANCES, body).await;
        assert_eq!(created.status, 201, "{provider}: {}", created.text);
        let read = world.admin(Method::GET, &at, Value::Null).await.body;
        assert_eq!(read["providerId"], provider);
        for (name, value) in top.as_object().unwrap() {
            assert_eq!(&read[name], value, "{provider} {name}");
        }
        for (name, value) in config.as_object().unwrap() {
            assert_eq!(&read["config"][name], value, "{provider} {name}");
        }
        // What was read is what may be written back.
        let same = world.admin(Method::PUT, &at, read.clone()).await;
        assert_eq!(same.status, 204, "{provider}: {}", same.text);
        assert_eq!(world.admin(Method::GET, &at, Value::Null).await.body, read);
        world.admin(Method::DELETE, &at, Value::Null).await;
    }

    // Refused, rather than kept without effect.
    for (provider, config) in [
        ("unknown-provider", json!({})),
        ("google", json!({"userIp": "true"})),
        ("oidc", json!({"jwtX509HeadersEnabled": "true"})),
        ("oidc", json!({"clientAuthMethod": "tls_client_auth"})),
        ("oidc", json!({"clientAuthMethod": "private_key_jwt"})),
        ("google", json!({"hostedDomains": "acme.test"})),
        ("google", json!({"hostedDomain": ["acme.test"]})),
        ("oidc", json!({"kc.org.domain": "acme.test"})),
        ("oidc", json!({"filteredByClaim": "yes"})),
        ("oidc", json!({"hostedDomain": "acme.test"})),
        (
            "oidc",
            json!({"filteredByClaim": "true", "claimFilterName": "a", "claimFilterValue": "("}),
        ),
    ] {
        let body = instance(provider, json!({}), config.clone());
        let answer = world.admin(Method::POST, INSTANCES, body).await;
        assert_eq!(answer.status, 400, "{provider} {config}: {}", answer.text);
    }

    let flow = json!({"postBrokerLoginFlowAlias": "otp"});
    let answer = world.admin(Method::POST, INSTANCES, instance("oidc", flow, json!({})));
    let answer = answer.await;
    assert_eq!(answer.status, 400, "{}", answer.text);

    // What Keycloak has, and changes nothing here, is said.
    let extra = json!({
        "guiOrder": "1", "syncMode": "FORCE", "useJwksUrl": true, "pkceEnabled": "true",
        "loginHint": "false",
    });
    let top = json!({"firstBrokerLoginFlowAlias": "ours", "postBrokerLoginFlowAlias": ""});
    let created = world.admin(Method::POST, INSTANCES, instance("oidc", top, extra));
    let created = created.await;
    assert_eq!(created.status, 201, "{}", created.text);
    assert_eq!(
        created.header("hekatekey-without-effect").as_deref(),
        Some("firstBrokerLoginFlowAlias, config.guiOrder")
    );

    // A server without an issuer is known by its address.
    let oauth2 = |authorization: &str| {
        json!({"alias": "plain", "providerId": "oauth2", "config": {
            "clientId": "app", "authorizationUrl": authorization,
            "tokenUrl": "https://one.test/token", "userInfoUrl": "https://one.test/user",
        }})
    };
    let plain = format!("{INSTANCES}/plain");
    let created = world.admin(Method::POST, INSTANCES, oauth2("https://one.test/a"));
    assert_eq!(created.await.status, 201);
    for at in ["https://one.test", "https://two.test"] {
        let body = oauth2(&format!("{at}/a"));
        assert_eq!(world.admin(Method::PUT, &plain, body).await.status, 204);
        let read = world.admin(Method::GET, &plain, Value::Null).await;
        assert_eq!(read.body["config"]["issuer"], at);
    }

    // The kept secret does not go elsewhere, or another way, unseen.
    for config in [
        json!({"tokenUrl": net.up.url("/other")}),
        json!({"clientAuthMethod": "client_secret_basic"}),
    ] {
        let masked = merge(json!({"clientSecret": "**********"}), config.clone());
        let body = instance("oidc", json!({}), masked);
        let answer = world.admin(Method::PUT, &at, body).await;
        assert_eq!(answer.status, 400, "{config}: {}", answer.text);
        let body = instance("oidc", json!({}), config);
        assert_eq!(world.admin(Method::PUT, &at, body).await.status, 204);
    }
    // The realm's `broker` client is its own, as in Keycloak.
    let clients = world
        .admin(Method::GET, "/clients?clientId=broker", Value::Null)
        .await;
    let id = clients.body[0]["id"].as_str().unwrap().to_string();
    let roles = world
        .admin(Method::GET, &format!("/clients/{id}/roles"), Value::Null)
        .await;
    let names: Vec<&Value> = roles
        .body
        .as_array()
        .unwrap()
        .iter()
        .map(|r| &r["name"])
        .collect();
    assert_eq!(names, ["read-token"]);
    let taken = world
        .admin(Method::POST, "/clients", json!({"clientId": "broker"}))
        .await;
    assert_eq!(taken.status, 409, "{}", taken.text);
    let built_in = format!("/clients/{id}");
    let role = format!("{built_in}/roles/read-token");
    let read_token = world.admin(Method::GET, &role, Value::Null).await.body;
    let by_id = format!("/roles-by-id/{}", read_token["id"].as_str().unwrap());
    let more = json!({"name": "more"});
    let created = world.admin(Method::POST, "/roles", more.clone()).await;
    assert_eq!(created.status, 201, "{}", created.text);
    let other = world.admin(Method::GET, "/roles/more", Value::Null).await;
    let renamed = json!({"clientId": "broker", "name": "x"});
    for (method, path, body) in [
        (Method::PUT, built_in.clone(), renamed),
        (Method::DELETE, built_in.clone(), Value::Null),
        (Method::POST, format!("{built_in}/roles"), more.clone()),
        (Method::PUT, role.clone(), more.clone()),
        (Method::PUT, by_id.clone(), more.clone()),
        (
            Method::POST,
            format!("{role}/composites"),
            json!([other.body]),
        ),
        (Method::DELETE, role.clone(), Value::Null),
        (Method::DELETE, by_id, Value::Null),
    ] {
        let refused = world.admin(method.clone(), &path, body).await;
        assert_eq!(refused.status, 400, "{method} {path}: {}", refused.text);
        assert!(refused.text.contains("built in"), "{}", refused.text);
    }
    let same = world.admin(Method::GET, &role, Value::Null).await;
    assert_eq!(same.body, read_token);

    // One an administrator made, before there was that, stays theirs.
    let ours = json!({"clientId": "ours", "secret": "before", "redirectUris": ["https://a.test/"]});
    let created = world.admin(Method::POST, "/clients", ours).await;
    let ours = created.header("location").unwrap();
    let ours = format!("/clients/{}", ours.rsplit('/').next().unwrap());
    for sql in [
        "DELETE FROM hekatekey_oauth_clients WHERE client_id = \
         (SELECT client_id FROM hekatekey_keycloak_clients WHERE keycloak_client_id = 'broker')",
        "UPDATE hekatekey_keycloak_clients SET keycloak_client_id = 'broker' \
         WHERE keycloak_client_id = 'ours'",
    ] {
        sqlx::query(sql).execute(&world.pool).await.unwrap();
    }
    let change = json!({"clientId": "broker", "name": "Ours", "secret": "after"});
    let changed = world.admin(Method::PUT, &ours, change).await;
    assert_eq!(changed.status, 204, "{}", changed.text);
    let read = world.admin(Method::GET, &ours, Value::Null).await.body;
    assert_eq!(
        (&read["clientId"], &read["name"], &read["secret"]),
        (&json!("broker"), &json!("Ours"), &json!("after"))
    );
    let roles = format!("{ours}/roles");
    let role = world.admin(Method::POST, &roles, more).await;
    assert_eq!(role.status, 201, "{}", role.text);
    let gone = world.admin(Method::DELETE, &ours, Value::Null).await;
    assert_eq!(gone.status, 204, "{}", gone.text);
    net.done().await;
}

#[tokio::test]
async fn a_token_answer_is_read_as_the_provider_writes_it() {
    let Some(net) = Net::new("idp_answers").await else {
        return;
    };
    let userinfo = net.up.url("/user");
    net.up.set(
        "/user",
        Route::json(&json!({"id": 1, "login": "ada", "email": "ada@acme.test"})),
    );
    net.create("github", json!({ "userinfoEndpoint": userinfo }))
        .await;
    let form = "application/x-www-form-urlencoded";
    for (answer, status) in [
        (Route::text("access_token=at&scope=user", form), 303),
        (Route::text("error=bad_verification_code", form), 502),
        (Route::json(&json!({"error": "bad_verification_code"})), 502),
        (Route::json(&Value::Object(Map::new())), 400),
        (Route::text("oops", "text/html"), 502),
        (Route::json(&json!({"access_token": "at"})).status(500), 502),
    ] {
        let browser = Browser::new(&net.world.app);
        let asked = net.start(&browser).await;
        net.up.set("/token", answer.clone());
        let page = net.answer(&browser, &asked).await;
        assert_eq!(page.status, status, "{answer:?}: {}", page.body);
    }
    // Without the list of emails the address is not verified, but the
    // account exists already.
    assert_eq!(net.up.hits("/user/emails"), 1);
    net.done().await;
}

#[tokio::test]
async fn linkedin_repeats_no_nonce_and_openshift_says_where_it_signs_in() {
    let Some(net) = Net::new("idp_linkedin").await else {
        return;
    };
    for (preset, claims, status) in [
        ("linkedin", json!({"nonce": null}), 303),
        ("linkedin", json!({"nonce": "of another"}), 400),
        ("generic_oidc", json!({"nonce": null}), 400),
    ] {
        net.create(preset, json!({})).await;
        let person = json!({"sub": "l", "email": "l@acme.test", "email_verified": true});
        let (browser, page) = net.with_claims(merge(person, claims)).await;
        if status == 303 {
            signed_in(&page);
        } else {
            refused(&browser, &page, status).await;
        }
        net.delete().await;
    }

    let metadata = json!({
        "issuer": "https://oauth.os.test",
        "authorization_endpoint": net.up.url("/os/authorize"),
        "token_endpoint": net.up.url("/os/token"),
    });
    let well_known = "/.well-known/oauth-authorization-server";
    net.up.set(well_known, Route::json(&metadata));
    let body = json!({
        "alias": "os", "providerPreset": "openshift", "clientId": "a", "clientSecret": "s",
        "settings": {"baseUrl": net.up.url("")},
    });
    let created = net.owner(Method::POST, PROVIDERS, body).await;
    assert_eq!(created.status, 201, "{}", created.text);
    assert_eq!(created.body["tokenEndpoint"], net.up.url("/os/token"));
    let userinfo = net.up.url("/apis/user.openshift.io/v1/users/~");
    assert_eq!(created.body["userinfoEndpoint"], userinfo);
    net.done().await;
}

/// The document writes its issuer with a slash that the administrator does
/// not: the same body again changes nothing.
#[tokio::test]
async fn a_creation_repeated_keeps_the_links() {
    let Some(net) = Net::new("idp_repeated").await else {
        return;
    };
    let document = json!({
        "issuer": net.up.url("/"), "authorization_endpoint": net.up.url("/authorize"),
        "token_endpoint": net.up.url("/token"), "jwks_uri": net.up.url("/jwks"),
    });
    let well_known = "/.well-known/openid-configuration";
    net.up.set(well_known, Route::json(&document));
    let dropped = "SELECT metadata -> 'linksDropped' FROM hekatekey_audit_events \
                   WHERE event_type = 'identity_provider_updated' ORDER BY created_at";
    let dropped = || async {
        let all = sqlx::query_scalar::<_, Value>(dropped);
        all.fetch_all(&net.world.pool).await.unwrap()
    };
    let links = "SELECT count(*) FROM hekatekey_broker_federated_identities";
    let at = format!("{INSTANCES}/up");
    let own = format!("{PROVIDERS}/up");
    let mut told: Vec<Value> = Vec::new();
    for by_keycloak in [false, true] {
        let body = |issuer: &str, discover: bool| match by_keycloak {
            true => json!({
                "alias": "up", "providerId": "oidc", "enabled": true,
                "config": {"clientId": "app:1", "clientSecret": SECRET,
                           "issuer": net.up.url(issuer), "discover": discover.to_string()},
            }),
            false => json!({
                "alias": "up", "providerPreset": "generic_oidc", "issuerUrl": net.up.url(issuer),
                "discover": discover, "clientId": "app:1", "clientSecret": SECRET,
                "enabled": true, "jitProvisioning": true,
            }),
        };
        let ask = |method: Method, body: Value| {
            let create = method == Method::POST;
            let (net, at, own) = (&net, &at, &own);
            async move {
                let answer = match (by_keycloak, create) {
                    (true, true) => net.world.admin(method, INSTANCES, body).await,
                    (true, false) => net.world.admin(method, at, body).await,
                    (false, true) => net.owner(method, PROVIDERS, body).await,
                    (false, false) => net.owner(method, own, body).await,
                };
                assert!((200..300).contains(&answer.status), "{}", answer.text);
            }
        };
        let ada = json!({
            "iss": net.up.url("/"), "sub": "ada", "email": format!("ada.{by_keycloak}@acme.test"),
        });
        ask(Method::POST, body("", true)).await;
        let (browser, page) = net.with_claims(ada.clone()).await;
        signed_in(&page);
        let user = net.user(&browser).await["id"].clone();

        ask(Method::PUT, body("", true)).await;
        let (again, page) = net.with_claims(ada.clone()).await;
        signed_in(&page);
        assert_eq!(net.user(&again).await["id"], user);
        // Without the document it is as written, and the same provider still.
        ask(Method::PUT, body("", false)).await;
        assert_eq!(net.world.number(links).await, 1);
        let (browser, page) = net.with_claims(ada).await;
        refused(&browser, &page, 400).await;

        ask(Method::PUT, body("/other", false)).await;
        assert_eq!(net.world.number(links).await, 0);
        told.extend([0, 0, 1].map(Value::from));
        assert_eq!(dropped().await, told);
        net.delete().await;
    }
    net.done().await;
}

/// The endpoints are given, so only the slash is asked about.
#[tokio::test]
async fn discovery_corrects_the_slash_of_an_issuer() {
    let Some(net) = Net::new("idp_slash").await else {
        return;
    };
    let document = json!({
        "issuer": net.up.url("/"), "authorization_endpoint": net.up.url("/other"),
        "token_endpoint": net.up.url("/other"), "jwks_uri": net.up.url("/other"),
    });
    let well_known = "/.well-known/openid-configuration";
    net.up.set(well_known, Route::json(&document));
    let ada = json!({"iss": net.up.url("/"), "sub": "ada", "email": "ada@acme.test"});
    net.create("generic_oidc", json!({})).await;
    let (browser, page) = net.with_claims(ada.clone()).await;
    refused(&browser, &page, 400).await;

    let given = json!({"issuerUrl": net.up.url("/"), "discover": true});
    net.change("generic_oidc", given).await;
    assert_eq!(net.up.hits(well_known), 1);
    let (_, page) = net.with_claims(ada.clone()).await;
    signed_in(&page);
    // Written the wrong way again, it stays as the document has it.
    net.change("generic_oidc", json!({ "discover": true }))
        .await;
    let (_, page) = net.with_claims(ada).await;
    signed_in(&page);
    net.done().await;
}

/// The provider changes while a sign-in waits for its answer.
#[tokio::test]
async fn a_provider_that_changes_during_a_sign_in_links_nobody() {
    let Some(net) = Net::new("idp_during").await else {
        return;
    };
    net.create("generic_oidc", json!({})).await;
    let browser = Browser::new(&net.world.app);
    let asked = net.start(&browser).await;
    let ada = json!({"sub": "ada", "email": "ada@acme.test"});
    let id_token = net.id_token(&asked, ada.clone());
    let told = Arc::new(tokio::sync::Notify::new());
    let mut held = Route::json(&json!({"access_token": "at", "id_token": id_token}));
    held.hold = Some(told.clone());
    net.up.set("/token", held);
    let change = async {
        while net.up.hits("/token") == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let elsewhere = json!({ "issuerUrl": net.up.url("/other") });
        net.change("generic_oidc", elsewhere).await;
        told.notify_one();
    };
    let (page, ()) = tokio::join!(net.answer(&browser, &asked), change);
    refused(&browser, &page, 409).await;
    for sql in [
        "SELECT count(*) FROM hekatekey_broker_federated_identities",
        "SELECT count(*) FROM hekatekey_users WHERE email = 'ada@acme.test'",
    ] {
        assert_eq!(net.world.number(sql).await, 0, "{sql}");
    }
    // Nothing of it is in the way of the next one.
    net.change("generic_oidc", json!({})).await;
    let (_, page) = net.with_claims(ada).await;
    signed_in(&page);
    net.done().await;
}

/// A provider disabled while it answers signs nobody in, new or known.
#[tokio::test]
async fn a_provider_disabled_during_a_sign_in_signs_nobody_in() {
    let Some(net) = Net::new("idp_disabled").await else {
        return;
    };
    net.create("generic_oidc", json!({})).await;
    let ada = json!({"sub": "ada", "email": "ada@acme.test"});
    let (_, page) = net.with_claims(ada.clone()).await;
    signed_in(&page);
    let sessions = "SELECT count(*) FROM hekatekey_sessions";
    let before = net.world.number(sessions).await;
    let browser = Browser::new(&net.world.app);
    let asked = net.start(&browser).await;
    let id_token = net.id_token(&asked, ada);
    let told = Arc::new(tokio::sync::Notify::new());
    let mut held = Route::json(&json!({"access_token": "at", "id_token": id_token}));
    held.hold = Some(told.clone());
    let hits = net.up.hits("/token");
    net.up.set("/token", held);
    let change = async {
        while net.up.hits("/token") == hits {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        net.run("UPDATE hekatekey_identity_providers SET enabled = false")
            .await;
        told.notify_one();
    };
    let (page, ()) = tokio::join!(net.answer(&browser, &asked), change);
    refused(&browser, &page, 403).await;
    assert_eq!(net.world.number(sessions).await, before);
    net.done().await;
}

/// The answer to a sign-in at one organization is none at another.
#[tokio::test]
async fn an_answer_is_for_the_organization_that_asked() {
    let Some(net) = Net::new("idp_other_org").await else {
        return;
    };
    let app = &net.world.app;
    net.create("generic_oidc", json!({})).await;
    let eve = signup(app, "eve@globex.test", "Globex").await;
    let slug = eve.api.put(app.url("/organizations/current/slug"));
    let slug = send(slug.json(&json!({ "slug": "globex" }))).await;
    assert_eq!(slug.status, 200, "{}", slug.text);
    let theirs = eve.api.post(app.url(PROVIDERS));
    let theirs = send(theirs.json(&net.described("generic_oidc", json!({})))).await;
    assert_eq!(theirs.status, 201, "{}", theirs.text);

    let browser = Browser::new(app);
    let asked = net.start(&browser).await;
    let id_token = net.id_token(&asked, json!({"sub": "ada", "email": "ada@acme.test"}));
    net.issues(json!({ "access_token": "at", "id_token": id_token }));
    let elsewhere = app.url("/realms/globex/broker/up/endpoint");
    let answer = format!("{elsewhere}?code=c0de&state={}", asked["state"]);
    let page = browser.get(&answer).await;
    refused(&browser, &page, 400).await;
    assert_eq!(net.up.hits("/token"), 0);
    net.done().await;
}

/// With the server's own rules, not those of the other tests, an address
/// inside the network is never asked.
#[tokio::test]
async fn a_provider_inside_the_network_is_not_asked() {
    let up = TestHttps::start().await;
    let Some((pool, db)) = isolated_pool("idp_inside").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn_with_outbound(&pool, json!({}), Arc::default()).await;
    let world = world_on(app, pool, db).await;
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let net = Net { world, up, key };
    for issuer in [
        net.up.url(""),
        format!("https://127.0.0.1:{}", net.up.port),
        format!("https://[::1]:{}", net.up.port),
    ] {
        let body = json!({
            "alias": "up", "providerPreset": "generic_oidc", "issuerUrl": issuer,
            "discover": true, "clientId": "app:1",
        });
        let answer = net.owner(Method::POST, PROVIDERS, body).await;
        assert_eq!(answer.status, 400, "{issuer}: {}", answer.text);
    }
    // Nor does a browser get there with a sign-in.
    net.create("generic_oidc", json!({})).await;
    let browser = Browser::new(&net.world.app);
    refused(&browser, &browser.get(LOGIN).await, 400).await;
    assert_eq!(net.up.connections(), 0);
    net.done().await;
}

/// Consent already given in the sign-in is by who was signed in then.
#[tokio::test]
async fn a_sign_in_with_a_provider_asks_for_consent_again() {
    let Some(net) = Net::granting("idp_consent").await else {
        return;
    };
    let browser = Browser::new(&net.world.app);
    let request = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("prompt", "consent");
    let url = request.url(&net.world.app.url("/realms/acme"));
    let url = url.replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let asked = asked(&browser.get(&login.attr("a#idp-up", "href").unwrap()).await);
    net.run(
        "UPDATE hekatekey_interactions SET state = state \
         || '{\"consented\": true, \"offered_scopes\": [\"openid\"]}'",
    )
    .await;
    let id_token = net.id_token(&asked, json!({"sub": "ada", "email": "ada@acme.test"}));
    net.issues(json!({ "access_token": "at", "id_token": id_token }));
    let page = net.answer(&browser, &asked).await;
    let page = browser.follow(page).await.page();
    assert!(page.has("button#consent-approve"), "{}", page.body);
    net.done().await;
}

fn session_note(name: &str, note: &str) -> Value {
    json!({
        "name": name,
        "protocol": "openid-connect",
        "protocolMapper": "oidc-usersessionmodel-note-mapper",
        "config": {
            "user.session.note": note,
            "claim.name": note,
            "jsonType.label": "String",
            "access.token.claim": "true",
            "id.token.claim": "true",
            "userinfo.token.claim": "true",
            "introspection.token.claim": "true",
        }
    })
}

async fn userinfo(app: &hekatekey_server::testing::App, token: &str) -> Value {
    let answer =
        send(bearer(token).get(app.url("/realms/acme/protocol/openid-connect/userinfo"))).await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

async fn introspect(
    app: &hekatekey_server::testing::App,
    client: (&str, &str),
    token: &str,
) -> Value {
    let answer = send(
        reqwest::Client::new()
            .post(app.url("/realms/acme/protocol/openid-connect/token/introspect"))
            .basic_auth(client.0, Some(client.1))
            .form(&[("token", token)]),
    )
    .await;
    assert_eq!(answer.status, 200, "{}", answer.text);
    answer.body
}

/// A broker sign-in records `identity_provider` and `identity_provider_identity`
/// on the browser session. A session-note mapper puts them on the access token,
/// the ID token, UserInfo, introspection and a refresh. A password sign-in of
/// the same client does not gain them. `FEDERATED_ACCESS_TOKEN` stays refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_broker_sign_in_keeps_the_identity_provider_notes() {
    let Some(net) = Net::new("idp_session_notes").await else {
        return;
    };
    net.create("generic_oidc", json!({})).await;
    let world = &net.world;
    let models = format!("/clients/{}/protocol-mappers/models", world.client);
    for (name, note) in [
        ("provider", "identity_provider"),
        ("upstream", "identity_provider_identity"),
    ] {
        let made = world
            .admin(Method::POST, &models, session_note(name, note))
            .await;
        assert_eq!(made.status, 201, "{note}: {}", made.text);
    }
    let refused = world
        .admin(
            Method::POST,
            &models,
            session_note("federated", "FEDERATED_ACCESS_TOKEN"),
        )
        .await;
    assert_eq!(refused.status, 400, "{}", refused.text);

    let password = world.sign_in(&Browser::new(&world.app), "openid").await;
    let owner = verify_with_jwks(&world.app, password["access_token"].as_str().unwrap()).await;
    assert!(owner.get("identity_provider").is_none(), "{owner}");
    assert!(owner.get("identity_provider_identity").is_none(), "{owner}");

    let ada = json!({
        "sub": "u-up",
        "email": "ada-up@acme.test",
        "email_verified": true,
        "preferred_username": "upstream-ada",
    });
    let (browser, page) = net.with_claims(ada).await;
    signed_in(&page);
    let (landing, request) = world.authorize(&browser, "openid").await;
    let tokens = world.redeem(&landing, &request).await;
    let access_token = tokens["access_token"].as_str().unwrap();
    let access = verify_with_jwks(&world.app, access_token).await;
    let id = verify_with_jwks(&world.app, tokens["id_token"].as_str().unwrap()).await;
    let info = userinfo(&world.app, access_token).await;
    let seen = introspect(&world.app, ("web", "web-secret"), access_token).await;
    for claims in [&access, &id, &info, &seen] {
        assert_eq!(claims["identity_provider"], "up", "{claims}");
        assert_eq!(
            claims["identity_provider_identity"], "upstream-ada",
            "{claims}"
        );
    }

    let again = world.refresh(&tokens).await;
    assert_eq!(again.status, 200, "{}", again.text);
    let refreshed =
        verify_with_jwks(&world.app, again.body["access_token"].as_str().unwrap()).await;
    assert_eq!(refreshed["identity_provider"], "up");
    assert_eq!(refreshed["identity_provider_identity"], "upstream-ada");
    let refreshed_info = userinfo(&world.app, again.body["access_token"].as_str().unwrap()).await;
    assert_eq!(refreshed_info["identity_provider"], "up");
    net.done().await;
}

/// An allowed API-key impersonation records `IMPERSONATOR_CLIENT` (that key's
/// id) on the access token and on introspection. It issues no ID token and no
/// refresh token, and it does not invent an impersonating user.
#[tokio::test(flavor = "multi_thread")]
async fn an_allowed_api_key_impersonation_names_its_client() {
    let Some(world) = world("kc_impersonator_note").await else {
        return;
    };
    let scopes = world
        .admin(Method::GET, "/client-scopes", Value::Null)
        .await;
    assert_eq!(scopes.status, 200, "{}", scopes.text);
    let profile = scopes
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|scope| scope["name"] == "profile")
        .expect("profile");
    let models = format!(
        "/client-scopes/{}/protocol-mappers/models",
        profile["id"].as_str().unwrap()
    );
    let made = world
        .admin(
            Method::POST,
            &models,
            session_note("impersonator", "IMPERSONATOR_CLIENT"),
        )
        .await;
    assert_eq!(made.status, 201, "{}", made.text);

    world
        .app
        .state
        .storage()
        .settings
        .put(
            SettingsScope::Organization(world.owner.org.parse().unwrap()),
            &json!({ "allowImpersonation": true }),
            None,
        )
        .await
        .unwrap();
    world.app.state.reload_settings().await.unwrap();

    let (client_id, key) = create_api_key(&world.app, &world.owner.api, json!([])).await;
    let secret = secret_of(&key);
    let tokens = world.sign_in(&Browser::new(&world.app), "openid").await;
    let subject = tokens["access_token"].as_str().unwrap().to_string();
    let before = userinfo(&world.app, &subject).await;
    assert!(before.get("IMPERSONATOR_CLIENT").is_none(), "{before}");

    let exchanged = world
        .token_as(
            Some((&client_id, &secret)),
            &[
                ("grant_type", TOKEN_EXCHANGE),
                ("subject_token", &subject),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ],
        )
        .await;
    assert_eq!(exchanged.status, 200, "{}", exchanged.text);
    assert!(
        exchanged.body.get("id_token").is_none(),
        "{}",
        exchanged.body
    );
    assert!(
        exchanged.body.get("refresh_token").is_none(),
        "{}",
        exchanged.body
    );
    let access_token = exchanged.body["access_token"].as_str().unwrap();
    let access = verify_with_jwks(&world.app, access_token).await;
    assert_eq!(access["IMPERSONATOR_CLIENT"], client_id);
    assert!(access.get("IMPERSONATOR_ID").is_none(), "{access}");
    assert!(access.get("IMPERSONATOR_USERNAME").is_none(), "{access}");

    let seen = introspect(&world.app, (&client_id, &secret), access_token).await;
    assert_eq!(seen["active"], true);
    assert_eq!(seen["IMPERSONATOR_CLIENT"], client_id);

    let after = userinfo(&world.app, &subject).await;
    assert!(after.get("IMPERSONATOR_CLIENT").is_none(), "{after}");
    world.done().await;
}
