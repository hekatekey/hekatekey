//! End-to-end tests for the built-in social & regional identity provider
//! presets: Amazon (LWA), TikTok (Login Kit v2), Discord, Gov.br, Slack, and
//! Mercado Livre / Mercado Pago.

use std::collections::HashMap;

use hekatekey_identity::broker::{GOVBR_ISSUER, GOVBR_STAGING_ISSUER};
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_server::testing::oauth::now;
use hekatekey_server::testing::oidc::{query_params, Browser, Page};
use hekatekey_server::testing::realm::{world_reaching, World};
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::tls::{Route, TestHttps};
use reqwest::Method;
use serde_json::{json, Value};

const PROVIDERS: &str = "/organizations/current/identity-providers";
const LOGIN: &str = "/realms/acme/broker/up/login";
const ENDPOINT: &str = "/realms/acme/broker/up/endpoint";
const SECRET: &str = "s3cr:t %+";
const MEMBER: &str = "member@example.com";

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

    async fn owner(&self, method: Method, path: &str, body: Value) -> Resp {
        let url = self.world.app.url(path);
        send(self.world.owner.api.request(method, url).json(&body)).await
    }

    fn described(&self, preset: &str, patch: Value) -> Value {
        merge(
            json!({
                "alias": "up",
                "displayName": "Up",
                "providerPreset": preset,
                "issuerUrl": self.up.url(""),
                "authorizationEndpoint": self.up.url("/authorize"),
                "tokenEndpoint": self.up.url("/token"),
                "jwksUri": self.up.url("/jwks"),
                "clientId": "app:1",
                "clientSecret": SECRET,
                "enabled": true,
                "jitProvisioning": true,
                "linkByVerifiedEmail": true,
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

    async fn delete(&self) {
        let path = format!("{PROVIDERS}/up");
        let done = self.owner(Method::DELETE, &path, Value::Null).await;
        assert_eq!(done.status, 204, "{}", done.text);
    }

    async fn member(&self) {
        let user = json!({
            "username": "member",
            "email": MEMBER,
            "emailVerified": true,
            "enabled": true,
        });
        let created = self.world.admin(Method::POST, "/users", user).await;
        assert_eq!(created.status, 201, "{}", created.text);
    }

    fn issues(&self, tokens: Value) {
        self.up.set("/token", Route::json(&tokens));
    }

    fn id_token(&self, asked: &HashMap<String, String>, claims: Value) -> String {
        let mut usual = json!({
            "iss": self.up.url(""),
            "aud": "app:1",
            "sub": "u-1",
            "iat": now(),
            "exp": now() + 300,
        });
        if let Some(nonce) = asked.get("nonce") {
            usual["nonce"] = json!(nonce);
        }
        let mut claims = merge(usual, claims);
        claims
            .as_object_mut()
            .unwrap()
            .retain(|_, value| !value.is_null());
        self.key.sign(&json!({ "kid": "k1" }), &claims).unwrap()
    }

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

    fn token_request(&self) -> (Option<String>, HashMap<String, String>) {
        let (head, body) = self.up.requests("/token").pop().unwrap();
        let form = url::form_urlencoded::parse(&body).into_owned().collect();
        (authorization(&head), form)
    }

    async fn done(self) {
        self.world.done().await;
    }
}

fn authorization(head: &str) -> Option<String> {
    head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        name.eq_ignore_ascii_case("authorization")
            .then(|| value.trim().to_string())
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

#[tokio::test]
async fn amazon_lwa_signs_in_and_never_auto_links_unverified_email() {
    let Some(net) = Net::new("social_amazon").await else {
        return;
    };
    net.member().await;
    let userinfo = net.up.url("/user/profile");
    let created = net
        .create("amazon", json!({ "userinfoEndpoint": userinfo }))
        .await;
    assert_eq!(created["providerPreset"], "amazon");
    assert_eq!(created["scopes"], json!(["profile"]));
    assert_eq!(created["jwksUri"], Value::Null);

    // 1. Fresh user JIT-provisions cleanly.
    net.up.set(
        "/user/profile",
        Route::json(&json!({
            "user_id": "amzn1.account.ADA001",
            "email": "ada.amazon@acme.test",
            "name": "Ada Amazon",
        })),
    );
    net.issues(json!({ "access_token": "lwa-at", "token_type": "bearer" }));
    let browser = Browser::new(&net.world.app);
    let params = net.start(&browser).await;
    assert_eq!(params["client_id"], "app:1");
    assert_eq!(params["scope"], "profile");
    assert_eq!(params["code_challenge_method"], "S256");
    assert!(!params.contains_key("nonce"));

    signed_in(&net.answer(&browser, &params).await);
    let (_, form) = net.token_request();
    assert_eq!(form["client_id"], "app:1");
    assert_eq!(form["client_secret"], SECRET);
    assert!(form.contains_key("code_verifier"));
    let (head, _) = net.up.requests("/user/profile").pop().unwrap();
    assert_eq!(authorization(&head).as_deref(), Some("Bearer lwa-at"));

    let user = net.user(&browser).await;
    assert_eq!(user["email"], "ada.amazon@acme.test");
    assert_eq!(user["displayName"], "Ada Amazon");

    // 2. Existing member email MUST NOT auto-link because Amazon LWA does not
    //    guarantee email verification (even if a payload carries email_verified).
    net.up.set(
        "/user/profile",
        Route::json(&json!({
            "user_id": "amzn1.account.MEMBER",
            "email": MEMBER,
            "name": "Member Spoof",
            "email_verified": true,
        })),
    );
    let browser2 = Browser::new(&net.world.app);
    let params2 = net.start(&browser2).await;
    let page2 = net.answer(&browser2, &params2).await;
    refused(&browser2, &page2, 403).await;

    net.done().await;
}

#[tokio::test]
async fn tiktok_uses_client_key_comma_scopes_pkce_and_provisions_without_email() {
    let Some(net) = Net::new("social_tiktok").await else {
        return;
    };
    let userinfo = net.up.url("/v2/user/info/");
    let created = net
        .create(
            "tiktok",
            json!({
                "userinfoEndpoint": userinfo,
                "scopes": ["user.info.basic,user.info.profile"],
            }),
        )
        .await;
    assert_eq!(created["providerPreset"], "tiktok");
    assert_eq!(
        created["scopes"],
        json!(["user.info.basic", "user.info.profile"])
    );
    assert_eq!(created["jwksUri"], Value::Null);

    let asked_path = "/v2/user/info/?fields=open_id%2Cunion_id%2Cdisplay_name%2Cavatar_url";
    net.up.set(
        asked_path,
        Route::json(&json!({
            "data": {
                "user": {
                    "open_id": "tk-open-001",
                    "union_id": "tk-union-001",
                    "display_name": "Ada TikTok",
                    "avatar_url": "https://cdn.tiktok.test/ada.jpg",
                }
            },
            "error": { "code": "ok", "message": "", "log_id": "log-1" }
        })),
    );
    net.issues(json!({
        "open_id": "tk-open-001",
        "scope": "user.info.basic,user.info.profile",
        "access_token": "tk-at",
        "expires_in": 86400,
        "token_type": "Bearer",
    }));

    let browser = Browser::new(&net.world.app);
    let params = net.start(&browser).await;
    // TikTok Login Kit v2 requires `client_key` instead of `client_id` and
    // comma-separated scopes.
    assert_eq!(params["client_key"], "app:1");
    assert!(!params.contains_key("client_id"));
    assert_eq!(params["scope"], "user.info.basic,user.info.profile");
    assert_eq!(params["code_challenge_method"], "S256");
    assert!(!params.contains_key("nonce"));

    signed_in(&net.answer(&browser, &params).await);
    let (_, form) = net.token_request();
    assert_eq!(form["client_key"], "app:1");
    assert!(!form.contains_key("client_id"));
    assert_eq!(form["client_secret"], SECRET);
    assert!(form.contains_key("code_verifier"));

    let (head, _) = net.up.requests(asked_path).pop().unwrap();
    assert_eq!(authorization(&head).as_deref(), Some("Bearer tk-at"));

    let user = net.user(&browser).await;
    assert_eq!(user["username"], "up.tk-open-001");
    assert_eq!(user["email"], Value::Null);
    assert_eq!(user["displayName"], "Ada TikTok");

    // Returning user resolves to the same local account via open_id.
    let again = Browser::new(&net.world.app);
    let params_again = net.start(&again).await;
    signed_in(&net.answer(&again, &params_again).await);
    assert_eq!(net.user(&again).await["id"], user["id"]);

    // TikTok userinfo error object with non-"ok" code fails closed.
    net.up.set(
        asked_path,
        Route::json(&json!({
            "data": {},
            "error": { "code": "access_token_invalid", "message": "expired" }
        })),
    );
    let err_browser = Browser::new(&net.world.app);
    let err_params = net.start(&err_browser).await;
    let err_page = net.answer(&err_browser, &err_params).await;
    refused(&err_browser, &err_page, 502).await;

    net.done().await;
}

#[tokio::test]
async fn discord_honors_verified_flag_and_maps_global_name_and_username() {
    let Some(net) = Net::new("social_discord").await else {
        return;
    };
    net.member().await;
    let userinfo = net.up.url("/api/users/@me");
    let created = net
        .create("discord", json!({ "userinfoEndpoint": userinfo }))
        .await;
    assert_eq!(created["providerPreset"], "discord");
    assert_eq!(created["scopes"], json!(["identify", "email"]));

    net.issues(json!({ "access_token": "dc-at", "token_type": "Bearer" }));

    // 1. Unverified Discord email MUST NOT auto-link to existing member.
    net.up.set(
        "/api/users/@me",
        Route::json(&json!({
            "id": "80351110224678912",
            "username": "member_dc",
            "global_name": "Member Discord",
            "email": MEMBER,
            "verified": false,
            "avatar": "8342729096ea3675442027381ff50dfe",
        })),
    );
    let browser_unverified = Browser::new(&net.world.app);
    let params = net.start(&browser_unverified).await;
    assert_eq!(params["scope"], "identify email");
    assert_eq!(params["code_challenge_method"], "S256");
    let page = net.answer(&browser_unverified, &params).await;
    refused(&browser_unverified, &page, 403).await;

    // 2. Verified Discord email auto-links to the existing member cleanly.
    net.up.set(
        "/api/users/@me",
        Route::json(&json!({
            "id": "80351110224678912",
            "username": "member_dc",
            "global_name": "Member Discord",
            "email": MEMBER,
            "verified": true,
            "avatar": "8342729096ea3675442027381ff50dfe",
        })),
    );
    let browser_verified = Browser::new(&net.world.app);
    let params = net.start(&browser_verified).await;
    signed_in(&net.answer(&browser_verified, &params).await);
    assert_eq!(net.user(&browser_verified).await["email"], MEMBER);

    // 3. New Discord user without global_name falls back to username for displayName.
    net.up.set(
        "/api/users/@me",
        Route::json(&json!({
            "id": "80351110224678999",
            "username": "ada_discord",
            "global_name": null,
            "email": "ada.discord@acme.test",
            "verified": true,
            "avatar": "a_animated",
        })),
    );
    let browser_new = Browser::new(&net.world.app);
    let params = net.start(&browser_new).await;
    signed_in(&net.answer(&browser_new, &params).await);
    let user = net.user(&browser_new).await;
    assert_eq!(user["email"], "ada.discord@acme.test");
    assert_eq!(user["displayName"], "ada_discord");

    net.done().await;
}

#[tokio::test]
async fn govbr_oidc_supports_discovery_staging_pkce_basic_auth_and_cpf_subject() {
    let Some(net) = Net::new("social_govbr").await else {
        return;
    };
    net.member().await;

    // 1. Default staging endpoints are derived when issuerUrl names Gov.br staging.
    let staging = net
        .owner(
            Method::POST,
            PROVIDERS,
            json!({
                "alias": "govbr-hml",
                "providerPreset": "govbr",
                "issuerUrl": GOVBR_STAGING_ISSUER,
                "clientId": "govbr-app",
                "clientSecret": SECRET,
            }),
        )
        .await;
    assert_eq!(staging.status, 201, "{}", staging.text);
    assert_eq!(
        staging.body["issuerUrl"],
        "https://sso.staging.acesso.gov.br/"
    );
    assert_eq!(staging.body["issuerUrl"], GOVBR_STAGING_ISSUER);
    assert_eq!(
        staging.body["authorizationEndpoint"],
        "https://sso.staging.acesso.gov.br/authorize"
    );
    assert_eq!(
        staging.body["tokenEndpoint"],
        "https://sso.staging.acesso.gov.br/token"
    );
    assert_eq!(
        staging.body["jwksUri"],
        "https://sso.staging.acesso.gov.br/jwk"
    );
    assert_eq!(
        staging.body["userinfoEndpoint"],
        "https://sso.staging.acesso.gov.br/userinfo"
    );
    assert_eq!(
        staging.body["scopes"],
        json!(["openid", "email", "profile", "govbr_confiabilidades"])
    );

    // Production defaults when issuerUrl is omitted.
    let prod = net
        .owner(
            Method::POST,
            PROVIDERS,
            json!({
                "alias": "govbr-prod",
                "providerPreset": "govbr",
                "clientId": "govbr-prod-app",
                "clientSecret": SECRET,
            }),
        )
        .await;
    assert_eq!(prod.status, 201, "{}", prod.text);
    assert_eq!(prod.body["issuerUrl"], "https://sso.acesso.gov.br/");
    assert_eq!(prod.body["issuerUrl"], GOVBR_ISSUER);
    assert_eq!(
        prod.body["authorizationEndpoint"],
        "https://sso.acesso.gov.br/authorize"
    );

    // 2. Full OIDC flow via Discovery against local stand-in.
    net.up.set(
        "/.well-known/openid-configuration",
        Route::json(&json!({
            "issuer": net.up.url(""),
            "authorization_endpoint": net.up.url("/authorize"),
            "token_endpoint": net.up.url("/token"),
            "jwks_uri": net.up.url("/jwks"),
            "userinfo_endpoint": net.up.url("/userinfo"),
        })),
    );
    let discovered = net
        .owner(
            Method::POST,
            PROVIDERS,
            json!({
                "alias": "up",
                "providerPreset": "govbr",
                "issuerUrl": net.up.url(""),
                "discover": true,
                "clientId": "app:1",
                "clientSecret": SECRET,
                "enabled": true,
                "jitProvisioning": true,
                "linkByVerifiedEmail": true,
            }),
        )
        .await;
    assert_eq!(discovered.status, 201, "{}", discovered.text);
    assert_eq!(discovered.body["jwksUri"], net.up.url("/jwks"));

    let browser = Browser::new(&net.world.app);
    let params = net.start(&browser).await;
    assert_eq!(
        params["scope"],
        "openid email profile govbr_confiabilidades"
    );
    assert_eq!(params["code_challenge_method"], "S256");
    assert!(params.contains_key("nonce"));

    let id_token = net.id_token(
        &params,
        json!({
            "sub": "12345678901",
            "email": "cidadao@gov.br.test",
            "email_verified": true,
            "name": "Maria Silva",
            "picture": "https://sso.acesso.gov.br/userinfo/picture",
        }),
    );
    net.issues(json!({
        "access_token": "gov-at",
        "token_type": "Bearer",
        "id_token": id_token,
    }));
    signed_in(&net.answer(&browser, &params).await);

    // Gov.br defaults to client_secret_basic + PKCE code_verifier.
    let (auth_header, form) = net.token_request();
    assert!(
        auth_header
            .as_deref()
            .is_some_and(|h| h.starts_with("Basic ")),
        "expected HTTP Basic auth for Gov.br, got {auth_header:?}"
    );
    assert!(form.contains_key("code_verifier"));
    assert!(!form.contains_key("client_secret"));

    let user = net.user(&browser).await;
    assert_eq!(user["email"], "cidadao@gov.br.test");
    assert_eq!(user["displayName"], "Maria Silva");

    // Unverified Gov.br email refuses auto-linking to existing member.
    let browser_unverified = Browser::new(&net.world.app);
    let params2 = net.start(&browser_unverified).await;
    let id_token2 = net.id_token(
        &params2,
        json!({
            "sub": "99988877766",
            "email": MEMBER,
            "email_verified": false,
            "name": "Unverified Gov User",
        }),
    );
    net.issues(json!({
        "access_token": "gov-at-2",
        "id_token": id_token2,
    }));
    let page2 = net.answer(&browser_unverified, &params2).await;
    refused(&browser_unverified, &page2, 403).await;

    net.delete().await;
    net.done().await;
}

#[tokio::test]
async fn slack_oidc_verifies_id_token_enriches_userinfo_and_rejects_ok_false() {
    let Some(net) = Net::new("social_slack").await else {
        return;
    };
    let userinfo = net.up.url("/api/openid.connect.userInfo");
    let created = net
        .create("slack", json!({ "userinfoEndpoint": userinfo }))
        .await;
    assert_eq!(created["providerPreset"], "slack");
    assert_eq!(created["scopes"], json!(["openid", "email", "profile"]));

    // 1. ID token carries sub; userinfo enriches missing email & name.
    net.up.set(
        "/api/openid.connect.userInfo",
        Route::json(&json!({
            "ok": true,
            "sub": "U0R7JM",
            "email": "ada.slack@acme.test",
            "email_verified": true,
            "name": "Ada Slack",
            "picture": "https://avatars.slack-edge.test/ada.png",
        })),
    );

    let browser = Browser::new(&net.world.app);
    let params = net.start(&browser).await;
    assert_eq!(params["scope"], "openid email profile");
    assert_eq!(params["code_challenge_method"], "S256");
    assert!(params.contains_key("nonce"));

    let id_token = net.id_token(&params, json!({ "sub": "U0R7JM" }));
    net.issues(json!({
        "ok": true,
        "access_token": "xoxp-slack",
        "token_type": "Bearer",
        "id_token": id_token,
    }));
    signed_in(&net.answer(&browser, &params).await);
    let user = net.user(&browser).await;
    assert_eq!(user["email"], "ada.slack@acme.test");
    assert_eq!(user["displayName"], "Ada Slack");

    // 2. Slack HTTP 200 error response (`{"ok": false, "error": "invalid_code"}`) is refused.
    let browser_err = Browser::new(&net.world.app);
    let params_err = net.start(&browser_err).await;
    net.issues(json!({ "ok": false, "error": "invalid_code" }));
    let page_err = net.answer(&browser_err, &params_err).await;
    refused(&browser_err, &page_err, 502).await;

    // 3. Slack userinfo HTTP 200 error response (`{"ok": false}`) is rejected:
    //    it never supplies a spoofed email or enriches display_name.
    net.up.set(
        "/api/openid.connect.userInfo",
        Route::json(&json!({
            "ok": false,
            "error": "invalid_auth",
            "sub": "U0R7JM_ERR",
            "email": "spoof@acme.test",
            "email_verified": true,
            "name": "Spoofed Name",
        })),
    );
    let browser_ui_err = Browser::new(&net.world.app);
    let params_ui_err = net.start(&browser_ui_err).await;
    let id_token_ui_err = net.id_token(&params_ui_err, json!({ "sub": "U0R7JM_ERR" }));
    net.issues(json!({
        "ok": true,
        "access_token": "xoxp-slack-bad",
        "token_type": "Bearer",
        "id_token": id_token_ui_err,
    }));
    let page_ui_err = net.answer(&browser_ui_err, &params_ui_err).await;
    refused(&browser_ui_err, &page_ui_err, 400).await;

    // Even when the ID token carries email, `{"ok": false}` userinfo does not enrich name.
    let browser_ui_name = Browser::new(&net.world.app);
    let params_ui_name = net.start(&browser_ui_name).await;
    let id_token_ui_name = net.id_token(
        &params_ui_name,
        json!({
            "sub": "U0R7JM_ERR",
            "email": "real.slack@acme.test",
            "email_verified": true,
        }),
    );
    net.issues(json!({
        "ok": true,
        "access_token": "xoxp-slack-bad-2",
        "token_type": "Bearer",
        "id_token": id_token_ui_name,
    }));
    signed_in(&net.answer(&browser_ui_name, &params_ui_name).await);
    let user_ui_name = net.user(&browser_ui_name).await;
    assert_eq!(user_ui_name["email"], "real.slack@acme.test");
    assert_ne!(user_ui_name["displayName"], "Spoofed Name");

    net.done().await;
}

#[tokio::test]
async fn mercado_livre_uses_pkce_extracts_profile_and_never_auto_links_unverified_email() {
    let Some(net) = Net::new("social_mercadolivre").await else {
        return;
    };
    net.member().await;
    let userinfo = net.up.url("/users/me");
    let created = net
        .create("mercadolivre", json!({ "userinfoEndpoint": userinfo }))
        .await;
    assert_eq!(created["providerPreset"], "mercadolivre");
    assert_eq!(created["scopes"], json!([]));
    assert_eq!(created["jwksUri"], Value::Null);

    // 1. Fresh user JIT-provisions with numeric id, first_name + last_name, nickname, and email.
    net.up.set(
        "/users/me",
        Route::json(&json!({
            "id": 123456789,
            "email": "ada.ml@acme.test",
            "first_name": "Ada",
            "last_name": "Lovelace",
            "nickname": "ADALOVELACE",
        })),
    );
    net.issues(json!({ "access_token": "ml-at", "token_type": "bearer" }));

    let browser = Browser::new(&net.world.app);
    let params = net.start(&browser).await;
    assert_eq!(params["client_id"], "app:1");
    assert!(!params.contains_key("scope"));
    assert_eq!(params["code_challenge_method"], "S256");
    assert!(!params.contains_key("nonce"));

    signed_in(&net.answer(&browser, &params).await);
    let (_, form) = net.token_request();
    assert_eq!(form["client_id"], "app:1");
    assert_eq!(form["client_secret"], SECRET);
    assert!(form.contains_key("code_verifier"));

    let user = net.user(&browser).await;
    assert_eq!(user["email"], "ada.ml@acme.test");
    assert_eq!(user["displayName"], "Ada Lovelace");

    // 2. Existing member email MUST NOT auto-link because Mercado Livre does not
    //    expose an explicit email verification flag.
    net.up.set(
        "/users/me",
        Route::json(&json!({
            "id": 999999999,
            "email": MEMBER,
            "first_name": "Spoof",
            "last_name": "Member",
            "nickname": "SPOOF",
            "email_verified": true,
        })),
    );
    let browser2 = Browser::new(&net.world.app);
    let params2 = net.start(&browser2).await;
    let page2 = net.answer(&browser2, &params2).await;
    refused(&browser2, &page2, 403).await;

    net.done().await;
}
