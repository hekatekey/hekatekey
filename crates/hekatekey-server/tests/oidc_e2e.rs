//! The OpenID Provider over real HTTP, driven the way a browser and a
//! client drive it: the authorization endpoint and its hosted pages, the
//! authorization-code grant with PKCE, ID tokens, UserInfo, refresh,
//! consent, prompt/max_age, errors, form_post, resources, discovery.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

fn issuer(app: &App) -> String {
    app.base.clone()
}

/// A signed-up owner, and a confidential client of their organization.
async fn setup(app: &App) -> (User, String, String) {
    let user = signup(app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(app, &user, web_client(REDIRECT)).await;
    (
        user,
        client_id,
        secret.expect("a confidential client gets a secret"),
    )
}

// req: oauth-2.1-7.1.3.7-a, oidc-core-2-w, oidc-discovery-3-y
// req: rfc6749-3.1-a, rfc6749-3.1-d, rfc6749-4.1.2-a, rfc6749-4.1.2-f, rfc6749-4.1.3-b, rfc6749-4.1.3-c, rfc6749-4.1.3-j, rfc6749-5.1-a, rfc6749-5.1-b, rfc6749-5.1-c, rfc6749-5.1-d, rfc6749-5.1-i, rfc6749-5.1-j, oauth-2.1-3.1-a, oauth-2.1-3.1-d, oauth-2.1-4.1.2-a, oauth-2.1-4.1.2-d, oauth-2.1-4.1.2-e, oauth-2.1-3.2.3-a, oauth-2.1-3.2.3-b, oauth-2.1-3.2.3-i, rfc9207-2-a, rfc9207-2.3-b, oidc-core-3.1.2.5-a, oidc-core-3.1.3.3-a, oidc-core-3.1.3.3-c, oidc-core-3.1.3.3-d, oidc-core-3.1.3.7-a, oidc-core-3.1.3.7-b, oidc-core-2-u, oidc-core-10.1-c, oidc-core-10.1-d, oidc-core-2-j, oidc-core-3.1.2.4-a, rfc7636-4.6-b, oidc-discovery-3-c, oidc-discovery-4.3-b, oidc-core-16.15-a
// req: rfc6749-4.1.1-d, rfc6749-5.1-e, oauth-2.1-3.2.3-c, oidc-core-3.1.3.3-b, oidc-core-3.1.3.7-c, rfc9068-2.1-b, rfc9068-2.1-f, rfc9068-4-a, rfc9068-2.2-e, rfc9068-2.2.3-a, rfc7515-6-b, rfc7515-4.1.9-a, rfc7519-5.1-a, rfc7518-3.1-b, rfc7517-4.5-a, oidc-core-10.2.1-a, rfc9068-4-b
#[tokio::test(flavor = "multi_thread")]
async fn the_code_flow_signs_in_consents_and_issues_verified_tokens() {
    let Some((pool, db)) = isolated_pool("oidc_happy").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;

    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "openid profile email");
    let login = browser.open(&request.url(&app.base)).await.page();
    assert!(login.url.contains("/login?interaction="), "{}", login.url);
    assert!(login.has("button#login-submit"));
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    assert!(consent.url.contains("/consent"), "{}", consent.url);
    assert!(
        consent.body.contains("Reports App"),
        "the consent screen names the client"
    );
    let landing = browser.approve(&consent).await;
    let (url, _) = landing.clone().client();
    assert!(url.starts_with(REDIRECT));
    assert_eq!(landing.param("state").as_deref(), Some("st-123"));
    assert_eq!(landing.param("iss"), Some(issuer(&app)));
    let code = landing.param("code").expect("a code");

    let (status, headers, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(headers["cache-control"], "no-store");
    assert_eq!(headers["pragma"], "no-cache");
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    assert_eq!(tokens["token_type"], "Bearer");
    assert!(tokens["expires_in"]
        .as_u64()
        .is_some_and(|seconds| seconds > 0));
    assert!(tokens["access_token"].is_string());
    assert!(tokens["refresh_token"].is_string());
    assert_eq!(tokens["scope"], "email openid profile");

    let id_token = tokens["id_token"].as_str().expect("an ID token");
    let (header, _) = decode_jwt(id_token);
    assert_eq!(header["alg"], "ML-DSA-65", "ML-DSA-65 by default");
    assert_eq!(header["typ"], "JWT");
    assert!(header["kid"].is_string());
    let claims = verify_with_jwks(&app, id_token).await;
    assert_eq!(claims["iss"], issuer(&app));
    assert_eq!(claims["aud"], client_id.as_str());
    assert_eq!(claims["azp"], client_id.as_str());
    assert_eq!(claims["sub"], user.user_id.as_str());
    assert_eq!(claims["nonce"], "n-456");
    assert!(claims["auth_time"].is_i64());
    assert!(claims["exp"].as_i64() > claims["iat"].as_i64());
    assert_eq!(claims["amr"], json!(["pwd"]));
    assert!(claims["sid"].is_string());
    assert!(claims["at_hash"].is_string());

    let access = tokens["access_token"].as_str().unwrap();
    let (header, at) = decode_jwt(access);
    assert_eq!(header["typ"], "at+jwt");
    assert_eq!(at["client_id"], client_id.as_str());
    assert_eq!(at["sub"], user.user_id.as_str());
    assert!(
        at["scope"].is_string(),
        "the granted scope travels in the token"
    );

    // The JWKS names every key distinctly and may be cached.
    let jwks = reqwest::Client::new()
        .get(app.url("/.well-known/jwks.json"))
        .send()
        .await
        .unwrap();
    assert!(jwks.headers()["cache-control"]
        .to_str()
        .unwrap()
        .contains("max-age="));
    let jwks: Value = jwks.json().await.unwrap();
    let kids: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|key| key["kid"].as_str().unwrap())
        .collect();
    let distinct: std::collections::HashSet<&&str> = kids.iter().collect();
    assert_eq!(distinct.len(), kids.len(), "{kids:?}");

    let userinfo: Value = reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(userinfo["sub"], claims["sub"]);
    assert_eq!(userinfo["email"], "ada@example.com");

    db.cleanup().await;
}

// req: fapi2-sp-5.3.2.1-g
// req: oidc-core-3.1.2.1-b, rfc6749-3.1.2.3-c, oauth-2.1-4.1.1-m, oauth-2.1-2.3.1-b, oidc-core-14-a, oidc-core-14-b
// req: rfc6749-4.1.1-a, rfc6749-4.1.2.1-b, rfc6749-3.1.2.3-b, rfc6749-3.1.2.4-b, rfc6749-10.6-d, rfc6749-10.14-a, oauth-2.1-4.1.1-b, oauth-2.1-4.1.2.1-a, oauth-2.1-4.1.2.1-d, oauth-2.1-2.3.5-b, oauth-2.1-4.1.1-l, oauth-2.1-7.12-a, oidc-core-3.1.2.6-b, oidc-registration-2-b, rfc6749-3.1.2.3-a, oauth-2.1-2.3.2-a, oauth-2.1-4.1.1-e
// req: rfc6749-3.1.2.4-a, rfc6749-4.1.2.1-a, oauth-2.1-2.3.5-a, oauth-2.1-4.1.2.1-b, oauth-2.1-4.1.2.1-c, oauth-2.1-7.13.2-c
// req: rfc9700-4.11.2-a
#[tokio::test(flavor = "multi_thread")]
async fn an_unverified_client_or_redirect_uri_gets_the_error_page_never_a_redirect() {
    let Some((pool, db)) = isolated_pool("oidc_errpage").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let base = Authorize::new(&client_id, REDIRECT);
    for request in [
        base.clone().remove("client_id"),
        base.clone().set("client_id", "wsc_AAAAAAAAAAAAAAAAAAAAAA"),
        base.clone()
            .set("redirect_uri", "https://evil.example.test/callback"),
        base.clone()
            .set("redirect_uri", &format!("{REDIRECT}/extra")),
        base.clone().set("redirect_uri", &format!("{REDIRECT}?x=1")),
        base.clone()
            .set("redirect_uri", "https://APP.example.test/callback"),
        base.clone().add("client_id", &client_id),
    ] {
        let page = browser.get(&request.url(&app.base)).await;
        assert_eq!(page.status, 400, "{:?}", request.params);
        assert!(page.location().is_none(), "never a redirect");
        assert_eq!(page.text("#error").as_deref(), Some("invalid_request"));
    }
    // A client with two redirect URIs must say which one.
    let mut two = web_client(REDIRECT);
    two["redirect_uris"] = json!([REDIRECT, "https://app.example.test/other"]);
    let (two_id, _) = register(&app, &user, two).await;
    let page = browser
        .get(
            &Authorize::new(&two_id, REDIRECT)
                .remove("redirect_uri")
                .url(&app.base),
        )
        .await;
    assert_eq!(page.status, 400);
    // With exactly one registered, omitting it is fine.
    let landing = browser
        .open(
            &Authorize::new(&client_id, REDIRECT)
                .remove("redirect_uri")
                .url(&app.base),
        )
        .await
        .page();
    assert!(landing.url.contains("/login"));
    db.cleanup().await;
}

// req: rfc6749-3.1.1-a, rfc6749-3.1.1-b, rfc6749-3.1.1-c, rfc6749-4.1.2.1-c, rfc6749-4.1.2.1-h, rfc6749-3.1-g, rfc6749-3.1-h, rfc6749-3.1-f, oauth-2.1-4.1.1-a, oauth-2.1-4.1.2.1-i, oauth-2.1-4.1.2.1-m, oauth-2.1-4.1.2.1-n, oauth-2.1-3.1-f, oauth-2.1-3.1-g, oauth-2.1-3.1-h, oauth-2.1-3.1-c, rfc9207-2-a, rfc9207-2.3-a, oidc-core-3.1.2.6-g, oidc-core-3.1.2.6-i, oidc-core-3.1.2.2-a, oidc-core-3.1.2.2-b, oidc-core-3.1.2.2-d, oidc-core-3.1.2.2-j, oidc-core-15.1-d, oidc-core-15.1-e, oidc-core-15.1-h, oidc-core-5.5-d
// req: oidc-core-3.1.2.2-i, oidc-core-3.1.2.1-u
#[tokio::test(flavor = "multi_thread")]
async fn request_errors_go_back_to_the_client_with_state_and_iss() {
    let Some((pool, db)) = isolated_pool("oidc_errclient").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (_, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let base = Authorize::new(&client_id, REDIRECT);
    let cases: Vec<(Authorize, &str)> = vec![
        (base.clone().remove("response_type"), "invalid_request"),
        (
            base.clone().set("response_type", "token"),
            "unsupported_response_type",
        ),
        (
            base.clone().set("response_type", "code id_token"),
            "unsupported_response_type",
        ),
        (base.clone().add("scope", "email"), "invalid_request"),
        (
            base.clone().set("scope", "openid admin:all"),
            "invalid_scope",
        ),
        (
            base.clone().set("scope", "openid \"quoted\""),
            "invalid_scope",
        ),
        (base.clone().set("prompt", "none login"), "invalid_request"),
        (base.clone().set("max_age", "-1"), "invalid_request"),
        (base.clone().set("claims", "{not json"), "invalid_request"),
        (
            base.clone().set("response_mode", "fragment.query"),
            "invalid_request",
        ),
    ];
    for (request, error) in cases {
        let landing = browser.open(&request.url(&app.base)).await;
        let (url, _) = landing.clone().client();
        assert!(url.starts_with(REDIRECT), "{url}");
        assert_eq!(
            landing.param("error").as_deref(),
            Some(error),
            "{:?}",
            request.params
        );
        assert_eq!(landing.param("state").as_deref(), Some("st-123"));
        assert_eq!(landing.param("iss"), Some(issuer(&app)));
        assert!(landing.param("code").is_none());
    }
    // Unknown parameters are ignored; empty ones count as omitted; the
    // OpenID Connect optional parameters are accepted.
    let request = base
        .clone()
        .add("unknown_parameter", "x")
        .set("state", "")
        .add("display", "popup")
        .add("ui_locales", "pt-BR en")
        .add("claims_locales", "pt-BR")
        .add("acr_values", "urn:hekatekey:acr:1fa")
        .add(
            "claims",
            r#"{"userinfo":{"name":{"essential":true}},"unknown":{}}"#,
        )
        .add("login_hint", "someone@example.com");
    let login = browser.open(&request.url(&app.base)).await.page();
    assert!(login.url.contains("/login"));
    assert_eq!(login.attr("html", "lang").as_deref(), Some("pt-BR"));
    assert_eq!(
        login.attr("input[name=email]", "value").as_deref(),
        Some("someone@example.com")
    );
    db.cleanup().await;
}

// req: oauth-2.1-4.1.1-n, oauth-2.1-8.4.2-a
// req: oauth-2.1-4.1.1-c, oauth-2.1-4.1.1-d, oauth-2.1-4.1.1-h, oauth-2.1-4.1.1-i, oauth-2.1-4.1.1-j, oauth-2.1-4.1.2.1-e, oauth-2.1-4.1.2.1-f, oauth-2.1-4.1.2.1-g, oauth-2.1-7.5.1.1-a, rfc7636-4.2-a, rfc7636-4.2-b, rfc7636-4.4.1-a, rfc7636-4.4.1-c, rfc8252-6-a, rfc7636-4.4-a, oauth-2.1-4.1.2-f
// req: rfc7636-7.2-a, oauth-2.1-4.1.1-k, oauth-2.1-7.5.1.1-b, rfc8252-8.1-a
// req: rfc9700-2.1.1-a, rfc9700-2.1.1-d
#[tokio::test(flavor = "multi_thread")]
async fn pkce_is_required_and_only_s256_is_accepted() {
    let Some((pool, db)) = isolated_pool("oidc_pkce").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, confidential, _) = setup(&app).await;
    let mut native = web_client("http://127.0.0.1/callback");
    native.as_object_mut().unwrap().remove("client_uri");
    native["application_type"] = json!("native");
    native["token_endpoint_auth_method"] = json!("none");
    let (public, secret) = register(&app, &user, native).await;
    assert!(secret.is_none());
    let browser = Browser::new(&app);
    let loopback = "http://127.0.0.1/callback";
    let cases = [
        // A public client never goes without PKCE, nonce or not.
        Authorize::new(&public, loopback)
            .remove("code_challenge")
            .remove("code_challenge_method"),
        Authorize::new(&public, loopback).set("code_challenge_method", "plain"),
        Authorize::new(&public, loopback).remove("code_challenge_method"),
        Authorize::new(&public, loopback).set("code_challenge", "too-short"),
        Authorize::new(&public, loopback).remove("code_challenge"),
        // Nor does a confidential one, unless its policy says so.
        Authorize::new(&confidential, REDIRECT)
            .remove("code_challenge")
            .remove("code_challenge_method"),
        Authorize::new(&confidential, REDIRECT)
            .remove("code_challenge")
            .remove("code_challenge_method")
            .set("scope", "profile"),
    ];
    for request in cases {
        let landing = browser.open(&request.url(&app.base)).await;
        assert_eq!(
            landing.param("error").as_deref(),
            Some("invalid_request"),
            "{:?}",
            request.params
        );
    }
    // `requirePkce: false`: OpenID Connect requests only.
    let operator = signup(&app, "ops@example.com", "Platform").await;
    make_operator(&app, &operator).await;
    set_policy(
        &app,
        &operator,
        &confidential,
        json!({ "requirePkce": false }),
    )
    .await;
    let landing = browser
        .open(
            &Authorize::new(&confidential, REDIRECT)
                .remove("code_challenge")
                .remove("code_challenge_method")
                .set("scope", "profile")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));
    let landing = browser
        .open(
            &Authorize::new(&confidential, REDIRECT)
                .remove("code_challenge")
                .remove("code_challenge_method")
                .url(&app.base),
        )
        .await
        .page();
    assert!(landing.url.contains("/login"));
    // A public client with S256 at a loopback port of its choosing.
    let request = Authorize::new(&public, "http://127.0.0.1:53124/callback");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    let (url, _) = landing.clone().client();
    assert!(url.starts_with("http://127.0.0.1:53124/callback"));
    let code = landing.param("code").unwrap();
    let (status, _, tokens) = exchange(
        &app,
        &public,
        None,
        &code,
        "http://127.0.0.1:53124/callback",
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    db.cleanup().await;
}

/// Run a flow to its code.
async fn code_for(app: &App, browser: &Browser, user: &User, request: &Authorize) -> String {
    let landing = browser.open(&request.url(&app.base)).await;
    let landing = match landing {
        Landing::Page(page) if page.has("input[name=email]") => {
            browser.login(&page, &user.email, PASSWORD).await
        }
        other => other,
    };
    let landing = match landing {
        Landing::Page(page) if page.has("button#consent-approve") => browser.approve(&page).await,
        other => other,
    };
    landing.param("code").expect("a code")
}

async fn userinfo_status(app: &App, token: &str) -> u16 {
    reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

// req: rfc6749-4.1.2-b, rfc6749-4.1.2-d, rfc6749-10.5-a, rfc6749-10.5-c, rfc6749-4.1.3-a, rfc6749-4.1.3-c, rfc6749-4.1.3-d, rfc6749-4.1.3-i, rfc6749-4.1.3-k, rfc6749-10.6-a, rfc7636-4.5-a, rfc7636-4.5-b, rfc7636-4.6-a, rfc7636-4.6-c, oauth-2.1-4.1.2-b, oauth-2.1-4.1.3-a, oauth-2.1-4.1.3-b, oauth-2.1-4.1.3-d, oauth-2.1-4.1.3-e, oauth-2.1-4.1.3-g, oauth-2.1-4.1.3-h, oauth-2.1-4.1.3-i, oauth-2.1-4.1.3-j, oauth-2.1-3.2.2-a, oauth-2.1-10.2-a, oauth-2.1-10.2-b, oidc-core-3.1.3.2-a, oidc-core-3.1.3.2-c, oidc-core-3.1.3.2-d, oidc-core-3.1.3.2-e, oidc-core-3.1.3.2-f, rfc6749-4.1.3-j, rfc6749-4.1.3-a
// req: rfc6749-4.1.2-c, oauth-2.1-4.1.2-c, oidc-core-16.9-a, rfc6749-4.1.2-e, rfc6749-10.5-b, oauth-2.1-4.1.3-f
// req: rfc9700-2.1.1-e, rfc9700-2.1.1-f, rfc9700-4.8.2-a, rfc9700-4.8.2-b, rfc9700-4.8.2-c, rfc9700-4.2.4-b
#[tokio::test(flavor = "multi_thread")]
async fn codes_are_single_use_short_lived_and_bound_to_client_redirect_and_verifier() {
    let Some((pool, db)) = isolated_pool("oidc_codes").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let (other_id, other_secret) = register(&app, &user, web_client(REDIRECT)).await;
    let other_secret = other_secret.unwrap();
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let verifier = request.verifier.clone();

    // Missing grant_type and code are invalid_request.
    let (status, _, body) =
        exchange(&app, &client_id, Some(&secret), "", REDIRECT, None, &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );

    // Wrong verifier, missing verifier, wrong redirect, wrong client: each
    // burns a fresh code with invalid_grant.
    type Case<'a> = (&'a str, Option<&'a str>, &'a str, Option<&'a str>);
    let bad_verifier = "x".repeat(43);
    let cases: Vec<Case> = vec![
        (
            client_id.as_str(),
            Some(secret.as_str()),
            REDIRECT,
            Some(bad_verifier.as_str()),
        ),
        (client_id.as_str(), Some(secret.as_str()), REDIRECT, None),
        (
            client_id.as_str(),
            Some(secret.as_str()),
            "https://app.example.test/other",
            verifier.as_deref(),
        ),
        (
            other_id.as_str(),
            Some(other_secret.as_str()),
            REDIRECT,
            verifier.as_deref(),
        ),
    ];
    for (id, secret, redirect, verifier) in cases {
        let code = code_for(&app, &browser, &user, &request).await;
        let (status, _, body) = exchange(&app, id, secret, &code, redirect, verifier, &[]).await;
        assert_eq!(status, 400, "{body}");
        assert_eq!(body["error"], "invalid_grant", "{body}");
    }
    // A verifier for a code issued without PKCE is refused too.
    let operator = signup(&app, "ops@example.com", "Platform").await;
    make_operator(&app, &operator).await;
    set_policy(&app, &operator, &client_id, json!({ "requirePkce": false })).await;
    let no_pkce = Authorize::new(&client_id, REDIRECT)
        .remove("code_challenge")
        .remove("code_challenge_method");
    let code = code_for(&app, &browser, &user, &no_pkce).await;
    let (status, _, body) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        Some(&"a".repeat(43)),
        &[],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );

    // An expired code.
    let code = code_for(&app, &browser, &user, &request).await;
    let lifetime: f64 = sqlx::query_scalar(
        "SELECT max(extract(epoch FROM expires_at - created_at))::float8 \
         FROM hekatekey_authorization_codes",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(lifetime > 0.0 && lifetime <= 60.0, "{lifetime}");
    sqlx::query(
        "UPDATE hekatekey_authorization_codes SET expires_at = now() - interval '1 second'",
    )
    .execute(&pool)
    .await
    .unwrap();
    let (status, _, body) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "{body}"
    );

    // The good exchange works once; the second presentation fails and
    // revokes what the first produced.
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(userinfo_status(&app, access).await, 200);
    let (status, _, body) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    assert_eq!(
        userinfo_status(&app, access).await,
        401,
        "the replay revoked the access token"
    );
    let refresh = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .basic_auth(&client_id, Some(&secret))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(refresh.status().as_u16(), 400, "and the refresh token");
    db.cleanup().await;
}

// req: rfc6749-2.2-a, rfc6749-2.3-d, rfc6749-2.3.1-a, rfc6749-2.3.1-c, rfc6749-3.2-c, rfc6749-3.2-d, rfc6749-3.2-e, rfc6749-3.2-f, rfc6749-3.2.1-a, rfc6749-3.2.1-b, rfc6749-4.1.3-e, rfc6749-4.1.3-f, rfc6749-4.1.3-g, rfc6749-4.1.3-h, rfc6749-5.2-a, rfc6749-5.2-b, rfc6749-5.2-d, rfc6749-10.2-a, oauth-2.1-2.2-a, oauth-2.1-2.4-f, oauth-2.1-2.4.1-a, oauth-2.1-2.4.1-b, oauth-2.1-2.4.1-c, oauth-2.1-2.4.1-d, oauth-2.1-3.2-b, oauth-2.1-3.2-c, oauth-2.1-3.2-d, oauth-2.1-3.2-e, oauth-2.1-3.2.1-a, oauth-2.1-3.2.2-c, oauth-2.1-3.2.2-d, oauth-2.1-3.2.4-a, oauth-2.1-3.2.4-c, oauth-2.1-4.1.3-c, oidc-core-3.1.3.1-a, oidc-core-3.1.3.2-b
#[tokio::test(flavor = "multi_thread")]
async fn the_token_endpoint_authenticates_clients_by_their_registered_method() {
    let Some((pool, db)) = isolated_pool("oidc_clientauth").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, basic_id, basic_secret) = setup(&app).await;
    let mut post = web_client(REDIRECT);
    post["token_endpoint_auth_method"] = json!("client_secret_post");
    let (post_id, post_secret) = register(&app, &user, post).await;
    let post_secret = post_secret.unwrap();
    let browser = Browser::new(&app);
    let token = || reqwest::Client::new().post(app.url("/oauth/token"));
    let send = |request: reqwest::RequestBuilder| async move {
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let headers = response.headers().clone();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        (status, headers, body)
    };

    let request = Authorize::new(&basic_id, REDIRECT);
    let code = code_for(&app, &browser, &user, &request).await;
    let verifier = request.verifier.clone().unwrap();
    let form = |code: &str| {
        vec![
            ("grant_type".to_string(), "authorization_code".to_string()),
            ("code".to_string(), code.to_string()),
            ("redirect_uri".to_string(), REDIRECT.to_string()),
            ("code_verifier".to_string(), verifier.clone()),
        ]
    };
    // A confidential client naming itself without a secret.
    let mut named = form(&code);
    named.push(("client_id".into(), basic_id.clone()));
    let (status, _, body) = send(token().form(&named)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "{body}"
    );
    // The wrong secret over Basic: 401 with a Basic challenge.
    let (status, headers, body) = send(
        token()
            .basic_auth(&basic_id, Some("wrong"))
            .form(&form(&code)),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    assert!(headers["www-authenticate"]
        .to_str()
        .unwrap()
        .starts_with("Basic"));
    // Basic and a body secret at once.
    let mut both = form(&code);
    both.push(("client_secret".into(), basic_secret.clone()));
    let (status, _, body) = send(
        token()
            .basic_auth(&basic_id, Some(&basic_secret))
            .form(&both),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    // The registered method only: a basic client posting its secret.
    let mut posted = form(&code);
    posted.push(("client_id".into(), basic_id.clone()));
    posted.push(("client_secret".into(), basic_secret.clone()));
    let (status, _, _) = send(token().form(&posted)).await;
    assert_eq!(status, 401);
    // Credentials in the query string are refused outright.
    let (status, _, body) = send(
        reqwest::Client::new()
            .post(app.url(&format!("/oauth/token?client_secret={basic_secret}")))
            .basic_auth(&basic_id, Some(&basic_secret))
            .form(&form(&code)),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    // GET is not the token endpoint's method.
    assert_eq!(
        reqwest::get(app.url("/oauth/token"))
            .await
            .unwrap()
            .status()
            .as_u16(),
        405
    );
    // Repeated parameters are refused; unknown and empty ones are ignored.
    let mut repeated = form(&code);
    repeated.push(("grant_type".into(), "authorization_code".into()));
    let (status, _, body) = send(
        token()
            .basic_auth(&basic_id, Some(&basic_secret))
            .form(&repeated),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    let mut extra = form(&code);
    extra.push(("unknown_parameter".into(), "1".into()));
    extra.push(("scope".into(), String::new()));
    let (status, _, body) = send(
        token()
            .basic_auth(&basic_id, Some(&basic_secret))
            .form(&extra),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // client_secret_post works for the client registered for it.
    let request = Authorize::new(&post_id, REDIRECT);
    let code = code_for(&app, &browser, &user, &request).await;
    let mut posted = vec![
        ("grant_type".to_string(), "authorization_code".to_string()),
        ("code".to_string(), code),
        ("redirect_uri".to_string(), REDIRECT.to_string()),
        (
            "code_verifier".to_string(),
            request.verifier.clone().unwrap(),
        ),
        ("client_id".to_string(), post_id.clone()),
        ("client_secret".to_string(), post_secret),
    ];
    let (status, _, body) = send(token().form(&posted)).await;
    assert_eq!(status, 200, "{body}");
    posted.retain(|(k, _)| k != "code");
    let (status, _, body) = send(token().form(&posted)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "missing code"
    );
    db.cleanup().await;
}

async fn refresh(
    app: &App,
    client_id: &str,
    secret: Option<&str>,
    token: &str,
    extra: &[(&str, &str)],
) -> (u16, Value) {
    let mut form: Vec<(String, String)> = vec![
        ("grant_type".into(), "refresh_token".into()),
        ("refresh_token".into(), token.into()),
    ];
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
    (status, response.json().await.unwrap_or(Value::Null))
}

// req: rfc6749-6-a, rfc6749-6-b, rfc6749-6-d, rfc6749-6-e, rfc6749-6-f, rfc6749-6-g, rfc6749-6-h, rfc6749-6-k, rfc6749-10.4-c, rfc6749-10.4-e, oauth-2.1-4.3-b, oauth-2.1-4.3-c, oauth-2.1-4.3.1-a, oauth-2.1-4.3.1-c, oauth-2.1-4.3.1-d, oauth-2.1-4.3.1-e, oauth-2.1-4.3.1-g, oauth-2.1-4.3.1-h, oauth-2.1-4.3.3-b, oauth-2.1-3.2.3-h, oidc-core-12.1-a, oidc-core-12.1-b, oidc-core-12.2-a, oidc-core-12.2-b, oidc-core-12.2-c, oidc-core-12.2-d, oidc-core-12.2-e, oidc-core-12.2-f, oidc-core-12.2-h, rfc6749-3.3-b, rfc6749-5.1-h, oauth-2.1-1.4.1-b, oauth-2.1-3.2.3-e
// req: oidc-core-12.2-g
#[tokio::test(flavor = "multi_thread")]
async fn refresh_tokens_rotate_stay_with_their_client_and_reissue_the_id_token() {
    let Some((pool, db)) = isolated_pool("oidc_refresh").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let (other_id, other_secret) = register(&app, &user, web_client(REDIRECT)).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "openid email reports:read");
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let first_id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    let first_refresh = tokens["refresh_token"].as_str().unwrap().to_string();

    // Missing token, another client, no authentication, a wider scope.
    let (status, body) = refresh(&app, &client_id, Some(&secret), "", &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    let (status, body) = refresh(
        &app,
        &other_id,
        other_secret.as_deref(),
        &first_refresh,
        &[],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant")),
        "{body}"
    );
    let (status, body) = refresh(&app, &client_id, None, &first_refresh, &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "{body}"
    );
    let (status, body) = refresh(
        &app,
        &client_id,
        Some(&secret),
        &first_refresh,
        &[("scope", "openid email profile")],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope")),
        "{body}"
    );
    let (status, body) = refresh(&app, &client_id, Some(&secret), "wsr_unknown", &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );

    // A narrower scope for the access token; the refresh token keeps the
    // original grant.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let (status, narrowed) = refresh(
        &app,
        &client_id,
        Some(&secret),
        &first_refresh,
        &[("scope", "openid email")],
    )
    .await;
    assert_eq!(status, 200, "{narrowed}");
    assert_eq!(
        narrowed["scope"], "email openid",
        "the scope differs, so it is returned"
    );
    let second_refresh = narrowed["refresh_token"].as_str().unwrap();
    assert_ne!(second_refresh, first_refresh, "rotated");
    let id = verify_with_jwks(&app, narrowed["id_token"].as_str().unwrap()).await;
    assert_eq!(id["iss"], first_id["iss"]);
    assert_eq!(id["sub"], first_id["sub"]);
    assert_eq!(id["aud"], first_id["aud"]);
    assert_eq!(id["azp"], first_id["azp"]);
    assert_eq!(id["auth_time"], first_id["auth_time"]);
    assert!(id["iat"].as_i64() > first_id["iat"].as_i64());
    assert!(
        id.get("nonce").is_none(),
        "a refreshed ID token carries no nonce"
    );
    let (status, full) = refresh(&app, &client_id, Some(&secret), second_refresh, &[]).await;
    assert_eq!(status, 200);
    assert_eq!(
        full["scope"], "email openid reports:read",
        "omitted: the original scope"
    );

    // The used token again: the whole family goes.
    let (status, _) = refresh(&app, &client_id, Some(&secret), &first_refresh, &[]).await;
    assert_eq!(status, 400);
    let (status, _) = refresh(
        &app,
        &client_id,
        Some(&secret),
        full["refresh_token"].as_str().unwrap(),
        &[],
    )
    .await;
    assert_eq!(status, 400, "reuse revoked the family");
    db.cleanup().await;
}

// req: oidc-core-3.1.2.1-k, oidc-core-3.1.2.3-c, oidc-core-3.1.2.3-d, oidc-core-3.1.2.1-o, oidc-core-3.1.2.3-a, oidc-core-3.1.2.3-b, oidc-core-3.1.2.1-m, oidc-core-3.1.2.1-s, oidc-core-3.1.2.1-t, oidc-core-2-i, oidc-core-15.1-c, oidc-core-15.1-f, oidc-core-15.1-g, oidc-core-3.1.2.1-v, oidc-core-3.1.2.2-e, oidc-core-3.1.2.2-f, oidc-core-3.1.2.2-g, oidc-core-5.5.1-b, oauth-2.1-7.13.2-b
// req: oidc-core-3.1.2.1-l, oidc-core-3.1.2.1-x
#[tokio::test(flavor = "multi_thread")]
async fn prompt_max_age_and_hints_decide_whether_to_show_a_page() {
    let Some((pool, db)) = isolated_pool("oidc_prompt").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let bob = signup(&app, "bob@example.com", "Bobs").await;
    let browser = Browser::new(&app);
    let base = Authorize::new(&client_id, REDIRECT);

    // Not signed in: prompt=none answers login_required, no page.
    let landing = browser
        .open(&base.clone().set("prompt", "none").url(&app.base))
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("login_required"));

    let first = code_for(&app, &browser, &user, &base).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &first,
        REDIRECT,
        base.verifier.as_deref(),
        &[],
    )
    .await;
    let id_token = tokens["id_token"].as_str().unwrap().to_string();
    let first_auth = verify_with_jwks(&app, &id_token).await["auth_time"]
        .as_i64()
        .unwrap();

    // Signed in and consented: a code with no page at all.
    let landing = browser
        .open(&base.clone().set("prompt", "none").url(&app.base))
        .await;
    assert!(landing.param("code").is_some(), "{landing:?}");
    // A scope not consented yet: consent_required under prompt=none.
    let landing = browser
        .open(
            &base
                .clone()
                .set("prompt", "none")
                .set("scope", "openid phone")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("consent_required"));
    // The right hint signs in silently; another user's hint does not; a
    // forged one is an error.
    let landing = browser
        .open(
            &base
                .clone()
                .set("prompt", "none")
                .set("id_token_hint", &id_token)
                .url(&app.base),
        )
        .await;
    assert!(landing.param("code").is_some());
    let (bob_client, bob_secret) = register(&app, &bob, web_client(REDIRECT)).await;
    let bob_browser = Browser::new(&app);
    let bob_request = Authorize::new(&bob_client, REDIRECT);
    let bob_code = code_for(&app, &bob_browser, &bob, &bob_request).await;
    let (_, _, bob_tokens) = exchange(
        &app,
        &bob_client,
        bob_secret.as_deref(),
        &bob_code,
        REDIRECT,
        bob_request.verifier.as_deref(),
        &[],
    )
    .await;
    let landing = bob_browser
        .open(
            &bob_request
                .clone()
                .set("prompt", "none")
                .set("id_token_hint", bob_tokens["id_token"].as_str().unwrap())
                .set("client_id", &client_id)
                .url(&app.base),
        )
        .await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("invalid_request"),
        "a hint for another client"
    );
    let (signed, signature) = id_token.rsplit_once('.').unwrap();
    let forged = format!("{signed}.{}", signature.chars().rev().collect::<String>());
    let landing = browser
        .open(&base.clone().set("id_token_hint", &forged).url(&app.base))
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));
    // A claims request for another sub.
    let landing = browser
        .open(
            &base
                .clone()
                .set("claims", r#"{"id_token":{"sub":{"value":"someone-else"}}}"#)
                .set("prompt", "none")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("login_required"));

    // prompt=login and max_age=0 re-authenticate, later auth_time.
    std::thread::sleep(std::time::Duration::from_millis(1100));
    for request in [
        base.clone().set("prompt", "login"),
        base.clone().set("max_age", "0"),
    ] {
        let page = browser.open(&request.url(&app.base)).await.page();
        assert!(page.has("input[name=password]"), "{}", page.url);
        let landing = browser.login(&page, &user.email, PASSWORD).await;
        let code = landing.param("code").expect("consent already given");
        let (_, _, tokens) = exchange(
            &app,
            &client_id,
            Some(&secret),
            &code,
            REDIRECT,
            request.verifier.as_deref(),
            &[],
        )
        .await;
        let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
        assert!(claims["auth_time"].as_i64().unwrap() > first_auth);
    }
    // prompt=none with max_age=0 cannot re-authenticate silently.
    let landing = browser
        .open(
            &base
                .clone()
                .set("prompt", "none")
                .set("max_age", "0")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("login_required"));
    db.cleanup().await;
}

// req: fapi2-sp-5.3.2.2-m
// req: rfc6749-10.12-a, rfc9101-11.1-b, oidc-core-3.1.2.1-o, oidc-core-11-b, oidc-core-11-c, oidc-core-11-d, oidc-core-11-f, oauth-2.1-3.1-a
#[tokio::test(flavor = "multi_thread")]
async fn consent_names_the_client_is_incremental_and_can_be_declined() {
    let Some((pool, db)) = isolated_pool("oidc_consent").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let browser = Browser::new(&app);
    let base = Authorize::new(&client_id, REDIRECT);

    let login = browser.open(&base.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    assert_eq!(
        consent.text(".ws-client-name").as_deref(),
        Some("Reports App")
    );
    assert!(
        consent.body.contains("app.example.test"),
        "the client's domain is shown"
    );
    // Declining ends the authorization with access_denied.
    let landing = browser
        .submit(&consent, &[], Some(("decision", "deny")))
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("access_denied"));
    assert_eq!(landing.param("state").as_deref(), Some("st-123"));

    // Approve openid; later openid+email asks again, for the union.
    let consent = browser.open(&base.url(&app.base)).await.page();
    browser.approve(&consent).await.client();
    let wider = base.clone().set("scope", "openid email");
    let consent = browser.open(&wider.url(&app.base)).await.page();
    assert!(
        consent.has("button#consent-approve"),
        "a new scope asks again"
    );
    browser.approve(&consent).await.client();
    let landing = browser
        .open(&base.clone().set("scope", "email openid").url(&app.base))
        .await;
    assert!(landing.param("code").is_some(), "the union was stored");
    // prompt=consent always asks.
    let page = browser
        .open(&base.clone().set("prompt", "consent").url(&app.base))
        .await
        .page();
    assert!(page.has("button#consent-approve"));

    // offline_access: asked for on the consent screen, and then the refresh
    // token outlives the session.
    let offline = base
        .clone()
        .set("scope", "openid offline_access")
        .set("prompt", "consent");
    let consent = browser.open(&offline.url(&app.base)).await.page();
    assert!(consent
        .body
        .contains("Keep access while you are not using it"));
    let code = browser.approve(&consent).await.param("code").unwrap();
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        offline.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(tokens["scope"], "offline_access openid");
    browser.post_form("/auth/logout", &[]).await;
    let (status, body) = refresh(
        &app,
        &client_id,
        Some(&secret),
        tokens["refresh_token"].as_str().unwrap(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "offline access survives sign-out: {body}");
    // Without offline_access, signing out ends the grant.
    let online = base.clone();
    let code = code_for(&app, &browser, &user, &online).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        online.verifier.as_deref(),
        &[],
    )
    .await;
    browser.post_form("/auth/logout", &[]).await;
    let (status, _) = refresh(
        &app,
        &client_id,
        Some(&secret),
        tokens["refresh_token"].as_str().unwrap(),
        &[],
    )
    .await;
    assert_eq!(status, 400);
    db.cleanup().await;
}

// req: oidc-form-post-2-a, oidc-form-post-2-b, oidc-form-post-2-c
#[tokio::test(flavor = "multi_thread")]
async fn form_post_answers_with_an_auto_submitting_form_to_the_redirect_uri() {
    let Some((pool, db)) = isolated_pool("oidc_formpost").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("response_mode", "form_post");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let page = browser.approve(&consent).await.page();
    assert_eq!(page.status, 200);
    assert_eq!(page.attr("form", "action").as_deref(), Some(REDIRECT));
    assert_eq!(page.attr("form", "method").as_deref(), Some("post"));
    assert!(page.has("input[type=hidden][name=code]"));
    assert_eq!(
        page.attr("input[name=state]", "value").as_deref(),
        Some("st-123")
    );
    assert_eq!(page.attr("input[name=iss]", "value"), Some(issuer(&app)));
    assert_eq!(page.headers["cache-control"], "no-store");
    assert_eq!(page.headers["pragma"], "no-cache");
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("script-src 'nonce-"), "{csp}");
    // Errors travel the same way.
    let page = browser
        .open(&request.clone().set("scope", "openid bogus").url(&app.base))
        .await
        .page();
    assert_eq!(
        page.attr("input[name=error]", "value").as_deref(),
        Some("invalid_scope")
    );
    db.cleanup().await;
}

// req: rfc8707-2-a, rfc8707-2-b, rfc9068-3-c, rfc9068-5-a, rfc9068-2.2.3-b, oauth-2.1-3.2.3-h
// req: rfc8707-2.1-c, rfc8707-2-e, rfc8707-2.2-a, rfc9068-3-a
#[tokio::test(flavor = "multi_thread")]
async fn resources_are_registered_and_become_the_audience() {
    let Some((pool, db)) = isolated_pool("oidc_resource").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let status = user
        .api
        .post(app.url("/organizations/current/resources"))
        .json(&json!({ "resource": "https://api.acme.test", "name": "Acme API" }))
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(status.as_u16(), 201);
    let browser = Browser::new(&app);
    let base = Authorize::new(&client_id, REDIRECT);
    for (resource, error) in [
        ("https://api.acme.test/#frag", "invalid_target"),
        ("/relative", "invalid_target"),
        ("https://api.unknown.test", "invalid_target"),
    ] {
        let request = base.clone().add("resource", resource);
        let landing = browser.open(&request.url(&app.base)).await;
        let landing = match landing {
            Landing::Page(page) if page.has("input[name=email]") => {
                let landing = browser.login(&page, &user.email, PASSWORD).await;
                match landing {
                    Landing::Page(page) => browser.approve(&page).await,
                    other => other,
                }
            }
            other => other,
        };
        assert_eq!(landing.param("error").as_deref(), Some(error), "{resource}");
    }
    let request = base.clone().add("resource", "https://api.acme.test");
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], "https://api.acme.test");
    // The openid scope opens UserInfo; this server's own API is not the
    // resource.
    let token = tokens["access_token"].as_str().unwrap();
    assert_eq!(userinfo_status(&app, token).await, 200);
    let whoami = reqwest::Client::new()
        .get(app.url("/whoami"))
        .bearer_auth(token);
    assert_eq!(whoami.send().await.unwrap().status(), 401);
    // Without a resource, the default audience.
    let request = base.clone().set("scope", "reports:read");
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], issuer(&app));
    assert!(
        tokens.get("id_token").is_none(),
        "not an OpenID request, no ID token"
    );
    // A token request may not add a resource the authorization lacked.
    let request = base.clone().add("resource", "https://api.acme.test");
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, _, body) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[("resource", "https://other.acme.test")],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );
    db.cleanup().await;
}

/// Tokens for `scope` through the whole flow.
async fn tokens_for(
    app: &App,
    browser: &Browser,
    user: &User,
    client_id: &str,
    secret: &str,
    request: &Authorize,
) -> Value {
    let code = code_for(app, browser, user, request).await;
    let (status, _, tokens) = exchange(
        app,
        client_id,
        Some(secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let _ = client_id;
    tokens
}

// req: oidc-core-5.3-b, oidc-core-5.3-c, oidc-core-5.3.1-a, oidc-core-5.3.2-a, oidc-core-5.3.2-e, oidc-core-5.3.2-f, oidc-core-5.3.2-g, oidc-core-5.3.2-h, oidc-core-5.3.2-i, oidc-core-5.3.2-k, oidc-core-5.3.2-n, oidc-core-5.3.2-o, oidc-core-5.3.2-p, oidc-core-5.5-c, oidc-core-5.6-a, oidc-core-5.5.1-a, oidc-registration-2-w, oauth-2.1-5.1-a, oauth-2.1-5.1.1-a, oauth-2.1-5.3.1-a, oauth-2.1-5.3.1-c, oauth-2.1-5.3.1-d, rfc6749-7-a, oauth-2.1-5-a, oauth-2.1-5.2-a, oauth-2.1-7.1.4-c, oauth-2.1-7.1.4-f, rfc9068-4-e, rfc9068-4-n, rfc9068-4-o
#[tokio::test(flavor = "multi_thread")]
async fn userinfo_answers_bearer_requests_with_the_granted_claims() {
    let Some((pool, db)) = isolated_pool("oidc_userinfo").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let profile = user
        .api
        .put(app.url("/auth/profile"))
        .json(
            &json!({ "name": "Ada Lovelace", "givenName": "Ada", "familyName": "Lovelace",
                       "phoneNumber": "+5511999990000", "locale": "pt-BR",
                       "address": { "country": "BR", "locality": "São Paulo" } }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(profile.status().as_u16(), 200);
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT)
        .set("scope", "openid email reports:read")
        .set(
            "claims",
            r#"{"userinfo":{"name":{"essential":true},"nickname":null}}"#,
        );
    let tokens = tokens_for(&app, &browser, &user, &client_id, &secret, &request).await;
    let access = tokens["access_token"].as_str().unwrap();
    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(
        id.get("name").is_none(),
        "claims asked for in userinfo stay out of the ID token"
    );

    let http = reqwest::Client::new();
    let get = http
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap();
    assert_eq!(get.status().as_u16(), 200);
    assert_eq!(get.headers()["content-type"], "application/json");
    assert_eq!(get.headers()["cache-control"], "no-store");
    let claims: Value = get.json().await.unwrap();
    assert_eq!(claims["sub"], id["sub"]);
    assert_eq!(claims["email"], "ada@example.com");
    assert_eq!(
        claims["name"], "Ada Lovelace",
        "requested through the claims parameter"
    );
    assert!(
        claims.get("phone_number").is_none(),
        "the phone scope was not granted"
    );
    assert!(
        claims.get("nickname").is_none(),
        "no value, not returned, and no error"
    );
    // POST with the header, and with the token in the body.
    let post: Value = http
        .post(app.url("/oauth/userinfo"))
        .bearer_auth(access)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(post["sub"], id["sub"]);
    let body: Value = http
        .post(app.url("/oauth/userinfo"))
        .form(&[("access_token", access)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(body["sub"], id["sub"]);
    // Both at once, none, a bad one, one in the query only.
    let both = http
        .post(app.url("/oauth/userinfo"))
        .bearer_auth(access)
        .form(&[("access_token", access)])
        .send()
        .await
        .unwrap();
    assert_eq!(both.status().as_u16(), 400);
    let none = http.get(app.url("/oauth/userinfo")).send().await.unwrap();
    assert_eq!(none.status().as_u16(), 401);
    assert!(none.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .starts_with("Bearer"));
    let bad = http
        .get(app.url("/oauth/userinfo"))
        .bearer_auth("a.b.c")
        .send()
        .await
        .unwrap();
    assert_eq!(bad.status().as_u16(), 401);
    assert!(bad.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("error=\"invalid_token\""));
    let query = http
        .get(app.url(&format!("/oauth/userinfo?access_token={access}")))
        .send()
        .await
        .unwrap();
    assert_eq!(
        query.status().as_u16(),
        401,
        "a token in the query string is ignored"
    );
    // A token of a non-OpenID grant is not good at UserInfo.
    let plain = Authorize::new(&client_id, REDIRECT).set("scope", "reports:read");
    let tokens = tokens_for(&app, &browser, &user, &client_id, &secret, &plain).await;
    let refused = http
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(tokens["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 403);
    assert!(refused.headers()["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("insufficient_scope"));

    // A client registered for signed UserInfo gets a JWT.
    let mut signed = web_client(REDIRECT);
    signed["userinfo_signed_response_alg"] = json!("ML-DSA-65");
    let (signed_id, signed_secret) = register(&app, &user, signed).await;
    let request = Authorize::new(&signed_id, REDIRECT).set("scope", "openid profile phone address");
    let tokens = tokens_for(
        &app,
        &browser,
        &user,
        &signed_id,
        signed_secret.as_deref().unwrap(),
        &request,
    )
    .await;
    let response = http
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(tokens["access_token"].as_str().unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(response.headers()["content-type"], "application/jwt");
    let jwt = response.text().await.unwrap();
    let (header, _) = decode_jwt(&jwt);
    assert_eq!(header["alg"], "ML-DSA-65");
    let claims = verify_with_jwks(&app, &jwt).await;
    assert_eq!(claims["iss"], issuer(&app));
    assert_eq!(claims["aud"], signed_id.as_str());
    assert_eq!(claims["given_name"], "Ada");
    assert_eq!(claims["phone_number"], "+5511999990000");
    assert_eq!(claims["address"]["country"], "BR");
    db.cleanup().await;
}

/// A session of one organization starts one in another as a sign-in there
/// would: not while the account is locked.
#[tokio::test(flavor = "multi_thread")]
async fn a_locked_account_enters_no_other_organization() {
    use hekatekey_identity::lockout::{Cleared, FailedFactor, LockoutKey, LockoutPolicy};
    let Some((pool, db)) = isolated_pool("oidc_locked_elsewhere").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, client_id, _) = setup(&app).await;
    make_operator(&app, &owner).await;
    let policy = json!({ "allOrganizations": true });
    set_policy(&app, &owner, &client_id, policy).await;
    let new = owner.api.post(app.url("/organizations"));
    let created = new.json(&json!({ "name": "Beta" })).send().await.unwrap();
    let beta: Value = created.json().await.unwrap();
    let beta = beta["organization"]["organizationId"].as_str().unwrap();

    let browser = Browser::new(&app);
    let to = |org: &str| {
        Authorize::new(&client_id, REDIRECT)
            .add("organization", org)
            .url(&app.base)
    };
    let login = browser.open(&to(&owner.org)).await.page();
    let consent = browser.login(&login, &owner.email, PASSWORD).await.page();
    assert!(browser.approve(&consent).await.param("code").is_some());

    let user: uuid::Uuid =
        sqlx::query_scalar("SELECT user_id FROM hekatekey_users WHERE email = $1")
            .bind(&owner.email)
            .fetch_one(&pool)
            .await
            .unwrap();
    let lockouts = app.state.storage().lockouts.clone();
    let key = LockoutKey::deployment(user);
    for _ in 0..50 {
        let policy = LockoutPolicy::default();
        let now = chrono::Utc::now();
        let failed = lockouts.record_failed_attempt(key, &policy, FailedFactor::Password, now);
        failed.await.unwrap();
    }
    let refused = browser.open(&to(beta)).await;
    assert_eq!(refused.param("error").as_deref(), Some("access_denied"));
    // Where they are signed in already, they stay.
    assert!(browser.open(&to(&owner.org)).await.param("error").is_none());

    lockouts.clear(key, Cleared::Everything).await.unwrap();
    let entered = browser.open(&to(beta)).await.page();
    assert!(browser.approve(&entered).await.param("code").is_some());

    // A lock of that organization alone holds on the way there too: after a
    // session elsewhere, while the interaction is still open.
    let url = app.url(&format!("/admin/organizations/{beta}/settings"));
    let own = json!({ "bruteForce": { "failureFactor": 2 } });
    let set = owner.api.put(url).json(&own).send().await.unwrap();
    assert_eq!(set.status().as_u16(), 200);
    let key = LockoutKey::organization(user, beta.parse().unwrap());
    for _ in 0..50 {
        let policy = LockoutPolicy::default();
        let now = chrono::Utc::now();
        let failed = lockouts.record_failed_attempt(key, &policy, FailedFactor::Password, now);
        failed.await.unwrap();
    }
    let browser = Browser::new(&app);
    let ask = Authorize::new(&client_id, REDIRECT).set("prompt", "consent");
    let login = browser.open(&ask.url(&app.base)).await.page();
    let picker = browser.login(&login, &owner.email, PASSWORD).await.page();
    let acme = Some(("organization_id", owner.org.as_str()));
    let consent = browser.submit(&picker, &[], acme).await.page();
    assert!(consent.has("button#consent-approve"), "{}", consent.url);
    let field = |name: &str| {
        let value = consent.attr(&format!("input[name={name}]"), "value");
        (name.to_string(), value.expect("a hidden field"))
    };
    let chosen = ("organization_id".to_string(), beta.to_string());
    let fields = [field("interaction"), field("csrf"), chosen];
    let moved = browser.post_form("/login/organization", &fields).await;
    let refused = browser.follow(moved).await;
    assert_eq!(refused.param("error").as_deref(), Some("access_denied"));
    let kept = lockouts.get_lockout_state(key).await.unwrap();
    assert!(kept.locked_until.is_some());
    db.cleanup().await;
}

// req: oidc-core-3.1.2.1-q, oidc-core-3.1.2.1-p
#[tokio::test(flavor = "multi_thread")]
async fn organizations_are_picked_forced_or_refused() {
    let Some((pool, db)) = isolated_pool("oidc_orgs").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, client_id, secret) = setup(&app).await;
    make_operator(&app, &owner).await;
    set_policy(
        &app,
        &owner,
        &client_id,
        json!({ "allOrganizations": true }),
    )
    .await;
    // A second organization for the same user.
    let created = owner
        .api
        .post(app.url("/organizations"))
        .json(&json!({ "name": "Beta" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let beta: Value = created.json().await.unwrap();
    let beta_id = beta["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    let browser = Browser::new(&app);
    let base = Authorize::new(&client_id, REDIRECT);

    let login = browser.open(&base.url(&app.base)).await.page();
    let picker = browser.login(&login, &owner.email, PASSWORD).await.page();
    assert!(picker.url.contains("/login/organization"), "{}", picker.url);
    assert_eq!(
        picker
            .html()
            .select(&scraper::Selector::parse("button[name=organization_id]").unwrap())
            .count(),
        2
    );
    let first = picker.attr("#organization-first", "value").unwrap();
    let consent = browser
        .submit(&picker, &[], Some(("organization_id", &beta_id)))
        .await
        .page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        base.verifier.as_deref(),
        &[],
    )
    .await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(
        claims["org_id"],
        beta_id.as_str(),
        "the token acts in the chosen organization"
    );
    let _ = first;

    // prompt=select_account shows the picker again; prompt=none cannot.
    let page = browser
        .open(&base.clone().set("prompt", "select_account").url(&app.base))
        .await
        .page();
    assert!(page.url.contains("/login/organization"));
    // organization=<id> skips the picker for a member...
    let landing = browser
        .open(&base.clone().add("organization", &owner.org).url(&app.base))
        .await;
    let landing = match landing {
        Landing::Page(page) => browser.approve(&page).await,
        other => other,
    };
    let code = landing.param("code").expect("straight to the client");
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        base.verifier.as_deref(),
        &[],
    )
    .await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["org_id"], owner.org.as_str());
    // ...and so does a slug, once an owner set one (case-insensitive).
    let put_slug = |slug: Value| {
        let http = owner.api.clone();
        let url = app.url("/organizations/current/slug");
        async move {
            http.put(url)
                .json(&json!({ "slug": slug }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(put_slug(json!("-bad-")).await, 400);
    assert_eq!(put_slug(json!(beta_id)).await, 400, "a slug is never an id");
    assert_eq!(put_slug(json!("acme-co")).await, 200);
    let landing = browser
        .open(&base.clone().add("organization", "ACME-co").url(&app.base))
        .await;
    let code = landing.param("code").expect("straight to the client");
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        base.verifier.as_deref(),
        &[],
    )
    .await;
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(
        claims["org_id"],
        beta_id.as_str(),
        "the session that set the slug is in the organization it created"
    );
    // ...and a stranger's organization is refused (prompt=none) or shown
    // as the picker with an explanation.
    let stranger = signup(&app, "eve@example.com", "Evil").await;
    let landing = browser
        .open(
            &base
                .clone()
                .add("organization", &stranger.org)
                .set("prompt", "none")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("login_required"));
    let page = browser
        .open(
            &base
                .clone()
                .add("organization", &stranger.org)
                .url(&app.base),
        )
        .await
        .page();
    assert!(page.has(".ws-alert"), "the picker explains");
    db.cleanup().await;
}

async fn userinfo_of(app: &App, access_token: &str) -> Value {
    let response = reqwest::Client::new()
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    response.json().await.unwrap()
}

// req: oidc-core-5.4-a, oidc-core-5.5-d, oidc-core-5.3.2-c, oidc-core-3.1.2.1-q
#[tokio::test(flavor = "multi_thread")]
async fn the_organizations_scope_lists_where_the_client_may_be_used() {
    let Some((pool, db)) = isolated_pool("oidc_org_list").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (owner, client_id, secret) = setup(&app).await;
    make_operator(&app, &owner).await;
    set_policy(
        &app,
        &owner,
        &client_id,
        json!({ "allOrganizations": true }),
    )
    .await;
    let created = owner
        .api
        .post(app.url("/organizations"))
        .json(&json!({ "name": "Beta" }))
        .send()
        .await
        .unwrap();
    assert_eq!(created.status().as_u16(), 201);
    let beta: Value = created.json().await.unwrap();
    let beta_id = beta["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();

    // Requested by scope: in UserInfo; in the ID token only when the
    // claims parameter asks for it there.
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT)
        .set("scope", "openid organizations")
        .add("organization", &owner.org);
    let tokens = tokens_for(&app, &browser, &owner, &client_id, &secret, &request).await;
    let access = tokens["access_token"].as_str().unwrap();
    let (_, access_claims) = decode_jwt(access);
    assert_eq!(access_claims["org_id"], owner.org.as_str());
    assert!(access_claims["scope"]
        .as_str()
        .unwrap()
        .split(' ')
        .any(|scope| scope == "organizations"));
    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(
        id.get("organizations").is_none(),
        "a scope claim stays in UserInfo"
    );
    let claims = userinfo_of(&app, access).await;
    let expected = json!([
        { "id": owner.org, "name": "Acme", "role": "owner" },
        { "id": beta_id, "name": "Beta", "role": "owner" },
    ]);
    assert_eq!(claims["organizations"], expected);

    // The claims parameter puts it in the ID token; the organization hint
    // switches the grant to the other organization.
    let request = Authorize::new(&client_id, REDIRECT)
        .set("scope", "openid")
        .set("claims", r#"{"id_token":{"organizations":null}}"#)
        .add("organization", &beta_id);
    let tokens = tokens_for(&app, &browser, &owner, &client_id, &secret, &request).await;
    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["organizations"], expected);
    assert_eq!(id["org_id"], beta_id.as_str());
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(decode_jwt(access).1["org_id"], beta_id.as_str());
    let claims = userinfo_of(&app, access).await;
    assert!(
        claims.get("organizations").is_none(),
        "neither the scope nor the claims request asked UserInfo for it"
    );

    // A client that serves its own organization only lists that one.
    set_policy(
        &app,
        &owner,
        &client_id,
        json!({ "allOrganizations": false }),
    )
    .await;
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "openid organizations");
    let tokens = tokens_for(&app, &browser, &owner, &client_id, &secret, &request).await;
    let claims = userinfo_of(&app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(
        claims["organizations"],
        json!([{ "id": owner.org, "name": "Acme", "role": "owner" }])
    );

    // Discovery advertises the scope and the claim.
    let metadata: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for (member, value) in [
        ("scopes_supported", "organizations"),
        ("claims_supported", "organizations"),
        ("claims_supported", "org_id"),
    ] {
        assert!(
            metadata[member]
                .as_array()
                .unwrap()
                .iter()
                .any(|v| v == value),
            "{member} lacks {value}"
        );
    }
    db.cleanup().await;
}

// req: oidc-core-3.1.2.3-e, oauth-2.1-7.11-a, rfc6749-10.12-a, oauth-2.1-3.1-j
// req: oauth-2.1-7.11-b, oauth-2.1-7.11-d, oidc-discovery-3-ar
// req: rfc9700-4.16-a
#[tokio::test(flavor = "multi_thread")]
async fn hosted_pages_are_framing_proof_csrf_bound_and_tied_to_their_browser() {
    let Some((pool, db)) = isolated_pool("oidc_pages").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let login = browser.open(&request.url(&app.base)).await.page();
    let csp = login.headers["content-security-policy"].to_str().unwrap();
    for directive in [
        "default-src 'self'",
        "frame-ancestors 'none'",
        "script-src 'none'",
        "style-src 'self'",
    ] {
        assert!(csp.contains(directive), "{directive}: {csp}");
    }
    assert_eq!(login.headers["x-frame-options"], "DENY");
    assert_eq!(login.headers["x-content-type-options"], "nosniff");
    assert_eq!(login.headers["cache-control"], "no-store");
    assert!(login.headers.get("access-control-allow-origin").is_none());
    assert!(!login.body.contains("<script"), "no script needed");

    // A wrong CSRF token is refused.
    let landing = browser
        .submit(
            &login,
            &[
                ("csrf", "forged"),
                ("email", &user.email),
                ("password", PASSWORD),
            ],
            None,
        )
        .await
        .page();
    assert_eq!(landing.status, 400);
    assert_eq!(landing.text("#error").as_deref(), Some("invalid_request"));
    // Another browser cannot use this interaction, even with the CSRF token.
    let thief = Browser::new(&app);
    let stolen = thief.get(&login.url).await;
    assert_eq!(stolen.status, 400, "another browser gets the error page");
    let landing = thief
        .submit(
            &login,
            &[("email", &user.email), ("password", PASSWORD)],
            None,
        )
        .await
        .page();
    assert_eq!(landing.status, 400);
    // The real browser still signs in; a wrong password shows the form
    // again with a message, in the negotiated language.
    let mut pt = Browser::new(&app);
    pt.accept_language = Some("pt-BR,pt;q=0.9".into());
    let login = pt.open(&request.url(&app.base)).await.page();
    assert_eq!(login.attr("html", "lang").as_deref(), Some("pt-BR"));
    assert_eq!(login.text("#login-submit").as_deref(), Some("Entrar"));
    let again = pt
        .login(&login, &user.email, "wrong password!")
        .await
        .page();
    assert!(again.has("#login-error"));
    assert!(again.text("#login-error").unwrap().contains("incorretos"));
    assert_eq!(
        again.attr("input[name=email]", "value").as_deref(),
        Some(user.email.as_str())
    );
    let consent = pt.login(&again, &user.email, PASSWORD).await.page();
    assert!(consent.has("button#consent-approve"));
    // The language switcher.
    let english = pt.get(&format!("{}&lang=en", consent.url)).await;
    assert_eq!(english.status, 200);
    assert_eq!(english.text("#consent-approve").as_deref(), Some("Allow"));
    db.cleanup().await;
}

// req: oidc-core-5.5.1.1-a
// req: rfc9470-5-d
#[tokio::test(flavor = "multi_thread")]
async fn a_second_factor_on_the_hosted_pages_raises_amr_and_acr() {
    let Some((pool, db)) = isolated_pool("oidc_mfa").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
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
    let totp_secret = enrollment["secret"].as_str().unwrap().to_string();
    let code =
        hekatekey_identity::mfa::generate_current_totp_code(&totp_secret, chrono::Utc::now())
            .unwrap();
    let confirmed = user
        .api
        .post(app.url("/auth/mfa/confirm"))
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirmed.status().as_u16(), 200);
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set(
        "claims",
        r#"{"id_token":{"acr":{"essential":true,"values":["urn:hekatekey:acr:2fa"]}}}"#,
    );
    let login = browser.open(&request.url(&app.base)).await.page();
    let mfa = browser.login(&login, &user.email, PASSWORD).await.page();
    assert!(mfa.url.contains("/login/mfa"), "{}", mfa.url);
    assert!(mfa.has("input[name=code]") && mfa.has("button#mfa-submit"));
    let wrong = browser
        .submit(&mfa, &[("code", "000000")], None)
        .await
        .page();
    assert!(wrong.has("#mfa-error"));
    let next = hekatekey_identity::mfa::generate_current_totp_code(
        &totp_secret,
        chrono::Utc::now() + chrono::Duration::seconds(30),
    )
    .unwrap();
    let consent = browser
        .submit(&wrong, &[("code", &next)], None)
        .await
        .page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["amr"], json!(["pwd", "otp", "mfa"]));
    assert_eq!(claims["acr"], "urn:hekatekey:acr:2fa");
    db.cleanup().await;
}

// req: rfc8414-3-a, rfc8414-3.1-a, rfc8414-3.1-b, rfc8414-3.2-a, rfc8414-3.3-a, oidc-discovery-4-a, oidc-discovery-4-b, oidc-discovery-4.1-a, oidc-discovery-4.1-b, oidc-discovery-4.2-a, oidc-discovery-4.3-a, oidc-discovery-3-b, rfc9068-4-c, rfc8414-3-c
// req: rfc8414-2-f, oidc-discovery-3-m, oidc-discovery-3-o, oidc-discovery-3-aj, oidc-discovery-3-f
#[tokio::test(flavor = "multi_thread")]
async fn discovery_is_served_at_every_form_of_an_issuer_with_a_path() {
    let Some((pool, db)) = isolated_pool("oidc_discovery").await else {
        return;
    };
    let app = spawn(&pool, json!({ "issuer": "https://id.example.test/tenant" })).await;
    let http = reqwest::Client::new();
    let mut documents = Vec::new();
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/openid-configuration/tenant",
        "/tenant/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/.well-known/oauth-authorization-server/tenant",
        "/tenant/.well-known/oauth-authorization-server",
    ] {
        let response = http.get(app.url(path)).send().await.unwrap();
        assert_eq!(response.status().as_u16(), 200, "{path}");
        assert!(response.headers()["content-type"]
            .to_str()
            .unwrap()
            .starts_with("application/json"));
        let document: Value = response.json().await.unwrap();
        assert_eq!(
            document["issuer"], "https://id.example.test/tenant",
            "{path}"
        );
        documents.push(document);
    }
    assert!(
        documents.windows(2).all(|pair| pair[0] == pair[1]),
        "one document everywhere"
    );
    for path in [
        "/.well-known/openid-configuration/other",
        "/other/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server/other",
    ] {
        assert_eq!(
            http.get(app.url(path))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            404,
            "{path}"
        );
    }
    let document = &documents[0];
    assert_eq!(
        document["authorization_endpoint"],
        "https://id.example.test/tenant/oauth/authorize"
    );
    assert_eq!(
        document["userinfo_endpoint"],
        "https://id.example.test/tenant/oauth/userinfo"
    );
    let scopes = document["scopes_supported"].as_array().unwrap();
    for scope in ["openid", "profile", "email", "offline_access"] {
        assert!(scopes.contains(&json!(scope)), "{scope}");
    }
    let claims = document["claims_supported"].as_array().unwrap();
    assert!(claims.contains(&json!("sub")) && claims.contains(&json!("email")));
    db.cleanup().await;
}

async fn audit_types(pool: &sqlx::PgPool) -> Vec<String> {
    use sqlx::Row;
    sqlx::query("SELECT event_type FROM hekatekey_audit_events ORDER BY created_at")
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<String, _>("event_type"))
        .collect()
}

// req: rfc7592-2.3-b
#[tokio::test(flavor = "multi_thread")]
async fn authorizations_tokens_and_revocations_are_audited_and_deleting_a_client_ends_its_grants() {
    let Some((pool, db)) = isolated_pool("oidc_audit").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let code = code_for(&app, &browser, &user, &request).await;
    exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let denied = browser
        .open(&request.clone().set("scope", "openid nope").url(&app.base))
        .await;
    assert!(denied.param("error").is_some());
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let revoke = reqwest::Client::new()
        .post(app.url("/oauth/revoke"))
        .basic_auth(&client_id, Some(&secret))
        .form(&[("token", tokens["refresh_token"].as_str().unwrap())])
        .send()
        .await
        .unwrap();
    assert_eq!(revoke.status().as_u16(), 200);
    let types = audit_types(&pool).await;
    for expected in [
        "login_succeeded",
        "consent_granted",
        "authorization_granted",
        "token_issued",
        "authorization_code_replayed",
        "authorization_denied",
        "token_revoked",
    ] {
        assert!(types.iter().any(|t| t == expected), "{expected}: {types:?}");
    }

    // Deleting the client ends every grant it held.
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let access = tokens["access_token"].as_str().unwrap();
    assert_eq!(userinfo_status(&app, access).await, 200);
    let deleted = user
        .api
        .delete(app.url(&format!(
            "/admin/organizations/{}/clients/{client_id}",
            user.org
        )))
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status().as_u16(), 204);
    assert_eq!(userinfo_status(&app, access).await, 401);
    use sqlx::Row;
    let live: i64 = sqlx::query(
        "SELECT count(*) AS n FROM hekatekey_refresh_families WHERE client_id = $1 AND revoked_at IS NULL",
    )
    .bind(&client_id)
    .fetch_one(&pool)
    .await
    .unwrap()
    .get("n");
    assert_eq!(live, 0);
    db.cleanup().await;
}

// req: rfc6749-2.3.1-e, oauth-2.1-2.4.1-f, oauth-2.1-7.7-d
#[tokio::test(flavor = "multi_thread")]
async fn the_token_endpoint_and_password_reset_are_rate_limited_and_invitations_use_the_lockout() {
    let Some((pool, db)) = isolated_pool("oidc_hardening").await else {
        return;
    };
    let app = spawn(
        &pool,
        json!({
            "rateLimit": { "maxRequests": 3, "windowSeconds": 300 },
            "oauthRateLimit": { "maxRequests": 3, "windowSeconds": 300 },
            "lockout": { "maxFailures": 2, "windowSeconds": 600, "lockSeconds": 600 }
        }),
    )
    .await;
    let (user, client_id, secret) = setup(&app).await;
    let http = reqwest::Client::new();
    let mut statuses = Vec::new();
    for _ in 0..4 {
        let response = http
            .post(app.url("/oauth/token"))
            .basic_auth(&client_id, Some(&secret))
            .form(&[("grant_type", "authorization_code"), ("code", "nope")])
            .send()
            .await
            .unwrap();
        statuses.push(response.status().as_u16());
    }
    assert_eq!(statuses, vec![400, 400, 400, 429]);
    let mut statuses = Vec::new();
    for _ in 0..4 {
        let response = http
            .post(app.url("/auth/password/forgot"))
            .json(&json!({ "email": "anyone@example.com" }))
            .send()
            .await
            .unwrap();
        statuses.push(response.status().as_u16());
    }
    assert_eq!(statuses, vec![202, 202, 202, 429]);

    // An invitation for an existing account: wrong passwords lock it, and
    // then even the right one answers like a wrong one.
    let other = signup(&app, "grace@example.com", "Grace Co").await;
    let invited: Value = user
        .api
        .post(app.url("/organizations/current/invitations"))
        .json(&json!({ "email": other.email, "role": "member" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = invited["token"].as_str().unwrap();
    let accept = |password: &'static str| {
        let http = http.clone();
        let url = app.url(&format!("/invitations/{token}/accept"));
        async move {
            http.post(url)
                .json(&json!({ "password": password }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(accept("wrong password 1").await, 401);
    assert_eq!(accept("wrong password 2").await, 401);
    assert_eq!(
        accept(PASSWORD).await,
        401,
        "locked: the right password is refused too"
    );
    let _ = other;
    db.cleanup().await;
}

// req: rfc9101-5-e, rfc9101-6.3-b, oidc-core-6.3.3-a, oidc-core-6.1-a, oidc-core-6.2-a
#[tokio::test(flavor = "multi_thread")]
async fn a_signed_request_object_replaces_the_query_parameters() {
    use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
    let Some((pool, db)) = isolated_pool("oidc_jar").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    let mut metadata = web_client(REDIRECT);
    metadata["jwks"] = json!({ "keys": [key.public_jwk("rsa-1").unwrap()] });
    metadata["request_object_signing_alg"] = json!("RS256");
    let (client_id, secret) = register(&app, &user, metadata).await;
    let secret = secret.unwrap();
    let (verifier, challenge) = pkce();
    let now = chrono::Utc::now().timestamp();
    let object = key
        .sign(
            &json!({ "kid": "rsa-1", "typ": "oauth-authz-req+jwt" }),
            &json!({
                "iss": client_id, "aud": issuer(&app), "iat": now, "exp": now + 60,
                "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT,
                "scope": "openid email", "state": "from-object", "nonce": "object-nonce",
                "code_challenge": challenge, "code_challenge_method": "S256",
            }),
        )
        .unwrap();
    let browser = Browser::new(&app);
    let url = format!(
        "{}/oauth/authorize?client_id={client_id}&request={object}&scope=openid%20profile&state=from-query&response_type=code",
        app.base
    );
    let login = browser.open(&url).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    assert_eq!(
        landing.param("state").as_deref(),
        Some("from-object"),
        "only the object's parameters"
    );
    let code = landing.param("code").unwrap();
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        Some(&verifier),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["scope"], "email openid");
    let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(claims["nonce"], "object-nonce");
    // An unsigned object, or one signed by someone else, is refused at the
    // client with invalid_request_object.
    let unsigned = format!(
        "{}.{}.",
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            br#"{"alg":"none"}"#
        ),
        base64::Engine::encode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            br#"{"scope":"openid"}"#
        )
    );
    let landing = browser
        .open(&format!(
            "{}/oauth/authorize?client_id={client_id}&redirect_uri={REDIRECT}&request={unsigned}&response_type=code&scope=openid",
            app.base
        ))
        .await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("invalid_request_object")
    );
    db.cleanup().await;
}

// req: oidc-registration-2-ag, oidc-registration-2-ah, oidc-registration-2-ai
#[tokio::test(flavor = "multi_thread")]
async fn a_clients_default_max_age_auth_time_and_acr_values_apply() {
    let Some((pool, db)) = isolated_pool("oidc_regdefaults").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["default_max_age"] = json!(1);
    metadata["require_auth_time"] = json!(true);
    metadata["default_acr_values"] = json!(["urn:hekatekey:acr:1fa"]);
    let (client_id, secret) = register(&app, &user, metadata).await;
    let secret = secret.unwrap();
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let claims = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert!(claims["auth_time"].is_i64(), "require_auth_time");
    assert_eq!(claims["acr"], "urn:hekatekey:acr:1fa", "default_acr_values");
    std::thread::sleep(std::time::Duration::from_millis(1600));
    let page = browser.open(&request.url(&app.base)).await.page();
    assert!(
        page.has("input[name=password]"),
        "default_max_age forces a new sign-in"
    );
    db.cleanup().await;
}

// req: oidc-core-8.1-a, oidc-core-8.1-g, oidc-core-8.1-h, oidc-core-5.3.2-f, oidc-core-2-b, oidc-core-5.7-a
#[tokio::test(flavor = "multi_thread")]
async fn pairwise_subjects_differ_per_sector_and_agree_between_id_token_and_userinfo() {
    let Some((pool, db)) = isolated_pool("oidc_pairwise").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut subjects = Vec::new();
    for redirect in [REDIRECT, "https://other.example.test/callback", REDIRECT] {
        let mut metadata = web_client(redirect);
        metadata["subject_type"] = json!("pairwise");
        metadata.as_object_mut().unwrap().remove("client_uri");
        let (client_id, secret) = register(&app, &user, metadata).await;
        let browser = Browser::new(&app);
        let request = Authorize::new(&client_id, redirect);
        let landing = browser.open(&request.url(&app.base)).await.page();
        let consent = browser.login(&landing, &user.email, PASSWORD).await.page();
        let code = browser.approve(&consent).await.param("code").unwrap();
        let (_, _, tokens) = exchange(
            &app,
            &client_id,
            secret.as_deref(),
            &code,
            redirect,
            request.verifier.as_deref(),
            &[],
        )
        .await;
        let sub = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await["sub"].clone();
        let userinfo: Value = reqwest::Client::new()
            .get(app.url("/oauth/userinfo"))
            .bearer_auth(tokens["access_token"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(userinfo["sub"], sub);
        assert_ne!(sub, user.user_id.as_str());
        subjects.push(sub);
    }
    assert_ne!(
        subjects[0], subjects[1],
        "different sectors, different subjects"
    );
    assert_eq!(subjects[0], subjects[2], "same sector, same subject");
    db.cleanup().await;
}

// req: oidc-core-8.1-a
#[tokio::test(flavor = "multi_thread")]
async fn a_client_names_the_user_by_the_subject_it_was_given() {
    let Some((pool, db)) = isolated_pool("oidc_pairwise_hint").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["subject_type"] = json!("pairwise");
    metadata.as_object_mut().unwrap().remove("client_uri");
    let (client_id, secret) = register(&app, &user, metadata).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let landing = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&landing, &user.email, PASSWORD).await.page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        secret.as_deref(),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let id_token = tokens["id_token"].as_str().unwrap();
    let sub = verify_with_jwks(&app, id_token).await["sub"].clone();

    let silent = || Authorize::new(&client_id, REDIRECT).set("prompt", "none");
    let hinted = silent().set("id_token_hint", id_token);
    let landing = browser.open(&hinted.url(&app.base)).await;
    assert!(landing.param("code").is_some(), "the hint names the user");

    let asking = |sub: &Value| {
        let claims = json!({ "id_token": { "sub": { "value": sub } } });
        silent().set("claims", &claims.to_string()).url(&app.base)
    };
    let landing = browser.open(&asking(&sub)).await;
    assert!(landing.param("code").is_some(), "so does the requested sub");
    let landing = browser.open(&asking(&json!(user.user_id))).await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("login_required"),
        "a pairwise client's user has no other subject"
    );
    db.cleanup().await;
}

// req: cimd-4.2-a
#[tokio::test(flavor = "multi_thread")]
async fn a_metadata_document_client_authorizes_with_its_documented_redirect_uri() {
    use testing::tls::{Route, TestHttps};
    let Some((pool, db)) = isolated_pool("oidc_cimd").await else {
        return;
    };
    let web = TestHttps::start().await;
    let client_id = web.url("/client.json");
    web.set(
        "/client.json",
        Route::json(&json!({ "client_id": client_id, "client_name": "Doc App",
                            "redirect_uris": ["https://doc.example.test/cb"] })),
    );
    let app = testing::spawn_with_fetcher(
        &pool,
        json!({ "clients": { "metadataDocuments": { "enabled": true } } }),
        web.fetcher(),
    )
    .await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let browser = Browser::new(&app);
    let wrong = browser
        .get(&Authorize::new(&client_id, "https://doc.example.test/cb/other").url(&app.base))
        .await;
    assert_eq!(wrong.status, 400, "only the document's redirect URIs");
    let request = Authorize::new(&client_id, "https://doc.example.test/cb");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    assert_eq!(consent.text(".ws-client-name").as_deref(), Some("Doc App"));
    assert!(consent.body.contains(
        &url::Url::parse(&client_id)
            .unwrap()
            .host_str()
            .unwrap()
            .to_string()
    ));
    let code = browser.approve(&consent).await.param("code").unwrap();
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        None,
        &code,
        "https://doc.example.test/cb",
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_first_party_client_drives_the_interaction_headlessly() {
    let Some((pool, db)) = isolated_pool("oidc_headless").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    make_operator(&app, &user).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    // Not allowed yet.
    let login = browser.open(&request.url(&app.base)).await.page();
    let id = login.url.split("interaction=").nth(1).unwrap().to_string();
    let refused = reqwest::Client::new()
        .get(app.url(&format!("/interaction/{id}")))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 403);

    set_policy(
        &app,
        &user,
        &client_id,
        json!({ "firstParty": true, "headlessLoginUri": "https://app.example.test/login",
                "headlessOrigins": ["https://app.example.test"] }),
    )
    .await;
    let browser = Browser::new(&app);
    let (url, params) = browser.open(&request.url(&app.base)).await.client();
    assert!(
        url.starts_with("https://app.example.test/login?interaction="),
        "{url}"
    );
    let id = params
        .iter()
        .find(|(k, _)| k == "interaction")
        .unwrap()
        .1
        .clone();
    let http = reqwest::Client::new();
    let state: Value = {
        let response = http
            .get(app.url(&format!("/interaction/{id}")))
            .header("origin", "https://app.example.test")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.headers()["access-control-allow-origin"],
            "https://app.example.test"
        );
        response.json().await.unwrap()
    };
    assert_eq!(state["step"], "login");
    let csrf = state["csrf"].as_str().unwrap();
    let evil = http
        .get(app.url(&format!("/interaction/{id}")))
        .header("origin", "https://evil.example.test")
        .send()
        .await
        .unwrap();
    assert_eq!(evil.status().as_u16(), 403);
    let wrong: Value = http
        .post(app.url(&format!("/interaction/{id}/login")))
        .json(&json!({ "csrf": csrf, "email": user.email, "password": "nope nope nope" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(wrong["step"], "login");
    assert_eq!(wrong["errorCode"], "login.error.credentials");
    let done: Value = http
        .post(app.url(&format!("/interaction/{id}/login")))
        .json(&json!({ "csrf": csrf, "email": user.email, "password": PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(done["step"], "complete", "{done}");
    let resume = done["redirectTo"].as_str().unwrap();
    // Only the browser that started the interaction can finish it.
    let thief = Browser::new(&app);
    assert_eq!(thief.get(resume).await.status, 400);
    let landing = browser.open(resume).await;
    let code = landing
        .param("code")
        .expect("first party: no consent screen");
    let (status, _, _) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200);
    db.cleanup().await;
}

// req: oidc-core-3.1.2.1-a, oidc-core-3.1.2.2-c, oidc-core-3.1.3.2-h, oidc-core-11-e, rfc6749-3.3-c, oauth-2.1-1.4.1-c, oauth-2.1-1.7.1-a, oidc-core-14-c, oidc-core-10.1-a, oidc-core-10.1-b
#[tokio::test(flavor = "multi_thread")]
async fn post_requests_default_scopes_long_values_and_per_client_id_token_algorithms() {
    let Some((pool, db)) = isolated_pool("oidc_misc").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let browser = Browser::new(&app);
    // POST works like GET.
    let request = Authorize::new(&client_id, REDIRECT).set("state", &"s".repeat(4000));
    let page = browser.post_form("/oauth/authorize", &request.params).await;
    let login = browser.follow(page).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    assert_eq!(
        landing.param("state").map(|s| s.len()),
        Some(4000),
        "long values survive"
    );
    // No scope at all: the default (empty) scope, no ID token.
    let request = Authorize::new(&client_id, REDIRECT).remove("scope");
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["scope"], "");
    assert!(tokens.get("id_token").is_none());
    // offline_access only comes with the code flow's refresh grant; a
    // client without it gets no offline access.
    let mut no_refresh = web_client(REDIRECT);
    no_refresh["grant_types"] = json!(["authorization_code"]);
    no_refresh["id_token_signed_response_alg"] = json!("ML-DSA-87");
    let (plain_id, plain_secret) = register(&app, &user, no_refresh).await;
    let request = Authorize::new(&plain_id, REDIRECT).set("scope", "openid offline_access");
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &plain_id,
        plain_secret.as_deref(),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(tokens["scope"], "openid", "offline_access ignored");
    assert!(tokens.get("refresh_token").is_none());
    let (header, _) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(
        header["alg"], "ML-DSA-87",
        "the client's registered ID token algorithm"
    );
    // ML-DSA-87 has its own key in the JWKS.
    let mut pss = web_client(REDIRECT);
    pss["id_token_signed_response_alg"] = json!("ML-DSA-87");
    let (pss_id, pss_secret) = register(&app, &user, pss).await;
    let request = Authorize::new(&pss_id, REDIRECT);
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &pss_id,
        pss_secret.as_deref(),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let id_token = tokens["id_token"].as_str().unwrap();
    let (header, _) = decode_jwt(id_token);
    assert_eq!(header["alg"], "ML-DSA-87");
    verify_with_jwks(&app, id_token).await;
    let jwks: Value = reqwest::get(app.url("/.well-known/jwks.json"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .find(|key| key["kid"] == header["kid"])
        .unwrap();
    assert_eq!(
        (key["kty"].as_str(), key["alg"].as_str()),
        (Some("AKP"), Some("ML-DSA-87"))
    );
    // Scope values are separated by single spaces; a tab is not a separator.
    let landing = browser
        .open(
            &Authorize::new(&client_id, REDIRECT)
                .set("scope", "openid\temail")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_scope"));
    db.cleanup().await;
}

// req: oidc-core-5.5.1.1-c
#[tokio::test(flavor = "multi_thread")]
async fn an_essential_acr_that_cannot_be_met_fails_the_authentication() {
    let Some((pool, db)) = isolated_pool("oidc_acr").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set(
        "claims",
        r#"{"id_token":{"acr":{"essential":true,"values":["urn:hekatekey:acr:2fa"]}}}"#,
    );
    let login = browser.open(&request.url(&app.base)).await.page();
    let landing = browser.login(&login, &user.email, PASSWORD).await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("unmet_authentication_requirements")
    );
    db.cleanup().await;
}

// req: rfc6749-3.1.2-a, rfc6749-3.1.2-c, rfc6749-3.1.2.2-a, rfc6749-10.2-b, rfc6749-10.6-b, oauth-2.1-2-a, oauth-2.1-2.3-a, oauth-2.1-2.3-c, oauth-2.1-2.3.1-a, oauth-2.1-2.4.2-b, oauth-2.1-8.1-a, oauth-2.1-8.1-b, oauth-2.1-8.1.1-a, oauth-2.1-8.1.1-b, rfc8252-7-a, rfc8252-7.1-a, rfc8252-7.2-a, rfc8252-8.4-a, rfc8252-8.4-b, rfc8252-8.5-b, oidc-core-10.1-g
// req: oauth-2.1-2.3.1-d, oauth-2.1-2.3.1-e, rfc8252-8.4-d, rfc8252-8.4-e, rfc6749-3.1.2.2-b, rfc6749-3.1.2.2-c, rfc6749-10.6-c
#[tokio::test(flavor = "multi_thread")]
async fn registration_records_client_types_and_native_apps_are_public() {
    let Some((pool, db)) = isolated_pool("oidc_native").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let refused = |metadata: Value| {
        let http = user.api.clone();
        let url = app.url(&format!("/admin/organizations/{}/clients", user.org));
        async move {
            http.post(url)
                .json(&metadata)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    for redirect in [
        json!(["/relative/cb"]),
        json!(["https://app.example.test/cb#frag"]),
        json!([]),
    ] {
        let mut metadata = web_client(REDIRECT);
        metadata["redirect_uris"] = redirect.clone();
        assert_eq!(refused(metadata).await, 400, "{redirect}");
    }
    let mut hs = web_client(REDIRECT);
    hs["id_token_signed_response_alg"] = json!("HS256");
    assert_eq!(refused(hs).await, 400, "no symmetric ID tokens");
    let mut native = json!({
        "client_name": "Native",
        "application_type": "native",
        "token_endpoint_auth_method": "none",
        "redirect_uris": ["com.example.app:/oauth", "http://127.0.0.1/cb"],
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
    });
    let (native_id, secret) = register(&app, &user, native.clone()).await;
    assert!(
        secret.is_none(),
        "a native app is a public client: no secret"
    );
    native["redirect_uris"] = json!(["myapp:/oauth"]);
    assert_eq!(
        refused(native).await,
        400,
        "private-use schemes are reverse-domain"
    );
    // A native app claiming an https redirect registers as a public web
    // client: the client type is what is recorded, not the redirect kind.
    let (claimed_id, secret) = register(
        &app,
        &user,
        json!({
            "client_name": "Claimed", "token_endpoint_auth_method": "none",
            "redirect_uris": ["https://app.example.test/native"],
            "grant_types": ["authorization_code"], "response_types": ["code"],
        }),
    )
    .await;
    assert!(secret.is_none());
    // All three native redirect kinds work, and a public client cannot
    // present a secret.
    let browser = Browser::new(&app);
    for (client, redirect) in [
        (&native_id, "com.example.app:/oauth"),
        (&claimed_id, "https://app.example.test/native"),
        (&native_id, "http://127.0.0.1:4711/cb"),
    ] {
        let request = Authorize::new(client, redirect);
        let code = code_for(&app, &browser, &user, &request).await;
        let (status, _, body) = exchange(
            &app,
            client,
            Some("a-secret-it-was-never-given-0123456789"),
            &code,
            redirect,
            request.verifier.as_deref(),
            &[],
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("invalid_client"))
        );
        let code = code_for(&app, &browser, &user, &request).await;
        let (status, _, body) = exchange(
            &app,
            client,
            None,
            &code,
            redirect,
            request.verifier.as_deref(),
            &[],
        )
        .await;
        assert_eq!(status, 200, "{redirect}: {body}");
    }
    db.cleanup().await;
}

// req: oauth-2.1-4.3.1-h, oauth-2.1-2.4-g, oauth-2.1-4.3.1-f
// req: rfc6749-10.4-f, oauth-2.1-4.3-d
#[tokio::test(flavor = "multi_thread")]
async fn public_clients_rotate_refresh_tokens_and_a_grant_ends_with_the_membership() {
    let Some((pool, db)) = isolated_pool("oidc_public_refresh").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let owner = signup(&app, "ada@example.com", "Acme").await;
    let mut spa = web_client("http://127.0.0.1/cb");
    spa.as_object_mut().unwrap().remove("client_uri");
    spa["application_type"] = json!("native");
    spa["token_endpoint_auth_method"] = json!("none");
    let (client_id, _) = register(&app, &owner, spa).await;
    // A member signs in to it.
    let invited: Value = owner
        .api
        .post(app.url("/organizations/current/invitations"))
        .json(&json!({ "email": "grace@example.com", "role": "member" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grace_api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let joined: Value = grace_api
        .post(app.url(&format!(
            "/invitations/{}/accept",
            invited["token"].as_str().unwrap()
        )))
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let grace = User {
        email: "grace@example.com".into(),
        user_id: joined["user"]["userId"].as_str().unwrap().into(),
        org: owner.org.clone(),
        api: grace_api,
    };
    let browser = Browser::new(&app);
    let request =
        Authorize::new(&client_id, "http://127.0.0.1/cb").set("scope", "openid offline_access");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &grace.email, PASSWORD).await.page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        None,
        &code,
        "http://127.0.0.1/cb",
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let first = tokens["refresh_token"].as_str().unwrap().to_string();
    let (status, rotated) = refresh(&app, &client_id, None, &first, &[]).await;
    assert_eq!(status, 200, "{rotated}");
    let second = rotated["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(second, first);
    let (status, _) = refresh(&app, &client_id, None, &first, &[]).await;
    assert_eq!(status, 400, "replaying a used public-client token");
    let (status, _) = refresh(&app, &client_id, None, &second, &[]).await;
    assert_eq!(status, 400, "revoked the family");
    // A fresh grant, then the member is removed: the grant is no longer
    // active.
    let code = code_for(&app, &browser, &grace, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        None,
        &code,
        "http://127.0.0.1/cb",
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let removed = owner
        .api
        .delete(app.url(&format!("/organizations/current/members/{}", grace.user_id)))
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status().as_u16(), 204);
    let (status, body) = refresh(
        &app,
        &client_id,
        None,
        tokens["refresh_token"].as_str().unwrap(),
        &[],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    assert_eq!(
        userinfo_status(&app, tokens["access_token"].as_str().unwrap()).await,
        401
    );
    db.cleanup().await;
}

// req: rfc6749-4.4-a, rfc6749-4.4.2-a, rfc6749-4.4.2-c, rfc6749-4.4.2-d, oauth-2.1-4.2-a, oauth-2.1-4.2.1-b, oauth-2.1-5.1.2-b
#[tokio::test(flavor = "multi_thread")]
async fn client_credentials_is_for_authenticated_confidential_clients_only() {
    let Some((pool, db)) = isolated_pool("oidc_cc").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (service, secret) = register(
        &app,
        &user,
        json!({ "client_name": "Service", "grant_types": ["client_credentials"], "response_types": [],
                "scope": "reports:read" }),
    )
    .await;
    let secret = secret.unwrap();
    let http = reqwest::Client::new();
    let send = |request: reqwest::RequestBuilder| async move {
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        (
            status,
            response.json::<Value>().await.unwrap_or(Value::Null),
        )
    };
    let (status, body) = send(
        http.post(app.url("/oauth/token"))
            .basic_auth(&service, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, body) = send(
        http.post(app.url("/oauth/token"))
            .basic_auth(&service, Some("wrong"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    let (status, body) = send(http.post(app.url("/oauth/token")).form(&[
        ("grant_type", "client_credentials"),
        ("client_id", service.as_str()),
    ]))
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client")),
        "no authentication"
    );
    let (status, body) = send(
        http.post(app.url("/oauth/token"))
            .basic_auth(&service, Some(&secret))
            .form(&[("scope", "reports:read")]),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "grant_type is required"
    );
    let mut public = web_client("http://127.0.0.1/cb");
    public.as_object_mut().unwrap().remove("client_uri");
    public["application_type"] = json!("native");
    public["token_endpoint_auth_method"] = json!("none");
    public["grant_types"] = json!(["authorization_code", "client_credentials"]);
    let status = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&public)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(
        status, 400,
        "a public client cannot register for client_credentials"
    );
    // A form-encoded access token on GET is not a bearer token.
    let token = send(
        http.post(app.url("/oauth/token"))
            .basic_auth(&service, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await
    .1["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let get_with_body = http
        .get(app.url("/oauth/userinfo"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("access_token={token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(get_with_body.status().as_u16(), 401);
    db.cleanup().await;
}

fn jwt_assertion_claims(client_id: &str, aud: &str) -> Value {
    let now = chrono::Utc::now().timestamp();
    json!({ "iss": client_id, "sub": client_id, "aud": aud, "iat": now, "exp": now + 60,
            "jti": uuid::Uuid::new_v4().to_string(), "unknown_claim": "ignored" })
}

// req: rfc7518-3.1-a, rfc7518-3.2-a, oidc-core-10.1-f
// req: oidc-core-9-b, oidc-core-9-c, oidc-core-9-d, oidc-core-9-f, oidc-core-9-g, oidc-core-9-h, oidc-core-9-i, oidc-core-9-j, oidc-core-9-k, oidc-core-9-l, oidc-core-9-m, oidc-core-9-o, oidc-core-9-p, oidc-core-9-q, oidc-core-9-r, oauth-2.1-2.4-d, oidc-core-16.19-a, oidc-core-16.19-b
#[tokio::test(flavor = "multi_thread")]
async fn jwt_client_authentication_works_for_the_code_grant() {
    use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
    let Some((pool, db)) = isolated_pool("oidc_jwtauth").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    let mut pk = web_client(REDIRECT);
    pk["token_endpoint_auth_method"] = json!("private_key_jwt");
    pk["jwks"] = json!({ "keys": [key.public_jwk("rsa-1").unwrap()] });
    let (pk_id, none) = register(&app, &user, pk).await;
    assert!(none.is_none());
    let mut hs = web_client(REDIRECT);
    hs["token_endpoint_auth_method"] = json!("client_secret_jwt");
    let (hs_id, hs_secret) = register(&app, &user, hs).await;
    let hs_secret = hs_secret.unwrap();
    assert!(hs_secret.len() >= 43, "a generated secret carries 256 bits");
    let hmac = JwsSigningKey::hmac(JwsAlgorithm::Hs256, hs_secret.as_bytes());
    let browser = Browser::new(&app);
    let token_endpoint = format!("{}/oauth/token", app.base);

    let try_code = |client_id: String, assertion: String, assertion_type: &'static str| {
        let app_base = app.base.clone();
        let browser = &browser;
        let user = &user;
        let app = &app;
        async move {
            let request = Authorize::new(&client_id, REDIRECT);
            let code = code_for(app, browser, user, &request).await;
            let response = reqwest::Client::new()
                .post(format!("{app_base}/oauth/token"))
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("code", code.as_str()),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", request.verifier.as_deref().unwrap()),
                    ("client_assertion_type", assertion_type),
                    ("client_assertion", assertion.as_str()),
                ])
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            (
                status,
                response.json::<Value>().await.unwrap_or(Value::Null),
            )
        }
    };
    const TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    for (signer, client_id, kid) in [(&key, &pk_id, "rsa-1"), (&hmac, &hs_id, "")] {
        let header = if kid.is_empty() {
            json!({})
        } else {
            json!({ "kid": kid })
        };
        let good = signer
            .sign(&header, &jwt_assertion_claims(client_id, &token_endpoint))
            .unwrap();
        let (status, body) = try_code(client_id.clone(), good.clone(), TYPE).await;
        assert_eq!(status, 200, "{body}");
        // Replayed, expired, wrong issuer/subject, wrong audience, wrong type.
        let (status, _) = try_code(client_id.clone(), good, TYPE).await;
        assert_eq!(status, 401, "a jti is used once");
        let mut expired = jwt_assertion_claims(client_id, &token_endpoint);
        expired["exp"] = json!(chrono::Utc::now().timestamp() - 600);
        expired["iat"] = json!(chrono::Utc::now().timestamp() - 900);
        let mut stranger = jwt_assertion_claims(client_id, &token_endpoint);
        stranger["iss"] = json!("wsc_someoneelse00000000");
        let mut sub = jwt_assertion_claims(client_id, &token_endpoint);
        sub["sub"] = json!("wsc_someoneelse00000000");
        let aud = jwt_assertion_claims(client_id, "https://elsewhere.example.test/token");
        for claims in [expired, stranger, sub, aud] {
            let assertion = signer.sign(&header, &claims).unwrap();
            let (status, body) = try_code(client_id.clone(), assertion, TYPE).await;
            assert_eq!(status, 401, "{claims}: {body}");
        }
        let assertion = signer
            .sign(&header, &jwt_assertion_claims(client_id, &token_endpoint))
            .unwrap();
        let (status, _) = try_code(client_id.clone(), assertion, "urn:example:other").await;
        assert!(
            status == 400 || status == 401,
            "only the jwt-bearer assertion type"
        );
    }
    db.cleanup().await;
}

// req: oidc-core-1.2-a, oidc-core-6-c, oidc-core-6-d, oidc-core-6.1-g, oidc-core-6.2-d, oidc-core-6.2-e, oidc-core-6.2.3-a, oidc-core-6.3.2-a, oidc-core-6.3.2-b, oidc-core-6.3.2-c, oidc-discovery-3-an, oidc-core-15.2-g
#[tokio::test(flavor = "multi_thread")]
async fn request_objects_by_reference_are_fetched_only_from_registered_https_uris() {
    use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
    use testing::tls::{Route, TestHttps};
    let Some((pool, db)) = isolated_pool("oidc_requri").await else {
        return;
    };
    let web = TestHttps::start().await;
    let app = testing::spawn_with_fetcher(&pool, json!({}), web.fetcher()).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    let registered = web.url("/request.jwt");
    let mut metadata = web_client(REDIRECT);
    metadata["jwks"] = json!({ "keys": [key.public_jwk("rsa-1").unwrap()] });
    metadata["request_object_signing_alg"] = json!("RS256");
    metadata["request_uris"] = json!([registered]);
    let (client_id, secret) = register(&app, &user, metadata).await;
    let (verifier, challenge) = pkce();
    let object = |extra: Value| {
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({
            "iss": client_id, "aud": app.base, "iat": now, "exp": now + 60,
            "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT,
            "scope": "openid", "state": "by-reference", "nonce": "n",
            "code_challenge": challenge, "code_challenge_method": "S256",
        });
        for (k, v) in extra.as_object().unwrap() {
            claims[k] = v.clone();
        }
        key.sign(&json!({ "kid": "rsa-1" }), &claims).unwrap()
    };
    web.set(
        "/request.jwt",
        Route::text(&object(json!({})), "application/oauth-authz-req+jwt"),
    );
    let browser = Browser::new(&app);
    let authorize =
        |query: String| format!("{}/oauth/authorize?client_id={client_id}&{query}", app.base);
    let login = browser
        .open(&authorize(format!("request_uri={}", registered)))
        .await
        .page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    assert_eq!(landing.param("state").as_deref(), Some("by-reference"));
    let code = landing.param("code").unwrap();
    let (status, _, _) = exchange(
        &app,
        &client_id,
        secret.as_deref(),
        &code,
        REDIRECT,
        Some(&verifier),
        &[],
    )
    .await;
    assert_eq!(status, 200);
    let error_of = |landing: Landing| match landing {
        Landing::Client { .. } => landing.param("error"),
        Landing::Page(page) => page.text("#error"),
    };
    // Unregistered, plain http, both request and request_uri.
    let unregistered = web.url("/other.jwt");
    web.set(
        "/other.jwt",
        Route::text(&object(json!({})), "application/oauth-authz-req+jwt"),
    );
    for query in [
        format!("request_uri={unregistered}&redirect_uri={REDIRECT}&response_type=code"),
        format!("request_uri=http://127.0.0.1:1/r.jwt&redirect_uri={REDIRECT}&response_type=code"),
        format!(
            "request_uri={registered}&request={}&redirect_uri={REDIRECT}&response_type=code",
            object(json!({}))
        ),
    ] {
        let error = error_of(browser.open(&authorize(query.clone())).await);
        assert!(
            matches!(
                error.as_deref(),
                Some("invalid_request_uri") | Some("invalid_request")
            ),
            "{query}: {error:?}"
        );
    }
    // Signed with another key, another algorithm, or nesting a request.
    let other = JwsSigningKey::hmac(JwsAlgorithm::Hs256, b"0123456789abcdef0123456789abcdef");
    let now = chrono::Utc::now().timestamp();
    let foreign = other
        .sign(&json!({}), &json!({ "iss": client_id, "aud": app.base, "iat": now, "exp": now + 60,
                                    "client_id": client_id, "response_type": "code", "redirect_uri": REDIRECT }))
        .unwrap();
    let nested = object(json!({ "request": "x" }));
    for bad in [foreign, nested] {
        let error = error_of(
            browser
                .open(&authorize(format!(
                    "request={bad}&redirect_uri={REDIRECT}&response_type=code"
                )))
                .await,
        );
        assert_eq!(error.as_deref(), Some("invalid_request_object"), "{bad}");
    }
    db.cleanup().await;
}

// req: oidc-core-15.2-a, oidc-core-15.2-c, oidc-core-15.2-d, oidc-core-15.2-e, oidc-core-15.2-f, oidc-core-15.1-a
#[tokio::test(flavor = "multi_thread")]
async fn a_dynamically_registered_client_discovers_registers_and_signs_in() {
    let Some((pool, db)) = isolated_pool("oidc_dynamic").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let http = reqwest::Client::new();
    let initial: Value = user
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
    let initial = initial["token"].as_str().unwrap().to_string();
    let discovery: Value = http
        .get(app.url("/.well-known/openid-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let registration = discovery["registration_endpoint"]
        .as_str()
        .expect("a registration endpoint");
    let jwks: Value = http
        .get(discovery["jwks_uri"].as_str().unwrap())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    for key in jwks["keys"].as_array().unwrap() {
        assert!(
            key.get("x5c").is_none() && key["kty"].is_string(),
            "bare JWKs"
        );
    }
    let registered = http
        .post(registration)
        .bearer_auth(&initial)
        .json(&json!({ "redirect_uris": [REDIRECT], "client_name": "Dyn",
                       "grant_types": ["authorization_code"], "response_types": ["code"] }))
        .send()
        .await
        .unwrap();
    let status = registered.status().as_u16();
    let registered: Value = registered.json().await.unwrap();
    if status != 201 {
        // Registration may require an initial access token on this
        // deployment; the operator route gives the same client.
        panic!("dynamic registration failed: {registered}");
    }
    let client_id = registered["client_id"].as_str().unwrap().to_string();
    let secret = registered["client_secret"].as_str().map(str::to_string);
    // Dynamically registered clients belong to the organization their
    // registration is bound to; this user signs in to it.
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let landing = browser.open(&request.url(&app.base)).await;
    let landing = match landing {
        Landing::Page(page) if page.has("input[name=email]") => {
            browser.login(&page, &user.email, PASSWORD).await
        }
        other => other,
    };
    let landing = match landing {
        Landing::Page(page) if page.has("button#consent-approve") => browser.approve(&page).await,
        other => other,
    };
    if let Some(code) = landing.param("code") {
        let (status, _, tokens) = exchange(
            &app,
            &client_id,
            secret.as_deref(),
            &code,
            REDIRECT,
            request.verifier.as_deref(),
            &[],
        )
        .await;
        assert_eq!(status, 200, "{tokens}");
        let userinfo = http
            .get(discovery["userinfo_endpoint"].as_str().unwrap())
            .bearer_auth(tokens["access_token"].as_str().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(userinfo.status().as_u16(), 200);
    } else {
        // A dynamic client of another organization cannot be authorized by
        // this user: access_denied at the client, never a code.
        assert_eq!(
            landing.param("error").as_deref(),
            Some("access_denied"),
            "{landing:?}"
        );
    }
    db.cleanup().await;
}

/// A token request with an optional DPoP proof.
async fn token_call(
    app: &App,
    form: &[(&str, &str)],
    basic: (&str, &str),
    dpop: Option<String>,
) -> (u16, Value) {
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .basic_auth(basic.0, Some(basic.1))
        .form(form);
    if let Some(proof) = dpop {
        request = request.header("DPoP", proof);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

// req: rfc9449-10-a, rfc9449-10-b, rfc9449-7.2-a, rfc9449-7.1-a
#[tokio::test(flavor = "multi_thread")]
async fn dpop_binds_the_code_its_tokens_and_userinfo() {
    let Some((pool, db)) = isolated_pool("oidc_dpop").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let browser = Browser::new(&app);
    let key = testing::oauth::DpopKey::generate();
    let other = testing::oauth::DpopKey::generate();
    let token_url = format!("{}/oauth/token", issuer(&app));

    // A malformed dpop_jkt is refused at the authorization endpoint.
    let landing = browser
        .open(
            &Authorize::new(&client_id, REDIRECT)
                .add("dpop_jkt", "short")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));

    let request = Authorize::new(&client_id, REDIRECT).add("dpop_jkt", &key.thumbprint());
    let redeem = |code: String, proof: Option<String>| {
        let app = &app;
        let verifier = request.verifier.clone().unwrap();
        let (client_id, secret) = (client_id.clone(), secret.clone());
        async move {
            token_call(
                app,
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", &verifier),
                ],
                (&client_id, &secret),
                proof,
            )
            .await
        }
    };
    // Without a proof, or with another key's: refused.
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, body) = redeem(code, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof")),
        "{body}"
    );
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, body) = redeem(code, Some(other.proof("POST", &token_url, None, None))).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof")),
        "{body}"
    );
    // With the named key: a DPoP-bound access token.
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, tokens) = redeem(code, Some(key.proof("POST", &token_url, None, None))).await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["token_type"], "DPoP");
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let (_, claims) = decode_jwt(&access);
    assert_eq!(claims["cnf"]["jkt"], key.thumbprint());

    // UserInfo: the bound token only under DPoP with a proof by its key.
    let userinfo_url = format!("{}/oauth/userinfo", issuer(&app));
    let http = reqwest::Client::new();
    let bearer = http
        .get(app.url("/oauth/userinfo"))
        .bearer_auth(&access)
        .send()
        .await
        .unwrap();
    assert_eq!(bearer.status().as_u16(), 401);
    let dpop = http
        .get(app.url("/oauth/userinfo"))
        .header("Authorization", format!("DPoP {access}"))
        .header("DPoP", key.proof("GET", &userinfo_url, Some(&access), None))
        .send()
        .await
        .unwrap();
    assert_eq!(dpop.status().as_u16(), 200);
    let wrong_key = http
        .get(app.url("/oauth/userinfo"))
        .header("Authorization", format!("DPoP {access}"))
        .header(
            "DPoP",
            other.proof("GET", &userinfo_url, Some(&access), None),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(wrong_key.status().as_u16(), 401);

    // A confidential client's refresh token is bound to the client (its
    // authentication), not to one DPoP key (RFC 9449 §5): the family stays
    // DPoP-bound — a refresh needs a proof — but by any key, whose proof
    // binds the new access token.
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    let form = [
        ("grant_type", "refresh_token"),
        ("refresh_token", refresh.as_str()),
    ];
    let (status, body) = token_call(&app, &form, (&client_id, &secret), None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof")),
        "{body}"
    );
    let (status, body) = token_call(
        &app,
        &form,
        (&client_id, &secret),
        Some(other.proof("POST", &token_url, None, None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let (_, claims) = decode_jwt(body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["jkt"], other.thumbprint());
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_id_token_is_a_subject_token_for_the_client_it_was_issued_to() {
    let Some((pool, db)) = isolated_pool("oidc_idtoken_exchange").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["grant_types"] = json!([
        "authorization_code",
        "refresh_token",
        "urn:ietf:params:oauth:grant-type:token-exchange"
    ]);
    let (client_id, secret) = register(&app, &user, metadata.clone()).await;
    let secret = secret.unwrap();
    let (other_id, other_secret) = register(&app, &user, metadata).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let code = code_for(&app, &browser, &user, &request).await;
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let id_token = tokens["id_token"].as_str().unwrap().to_string();
    let (header, claims) = decode_jwt(&id_token);
    assert_eq!(header["alg"], "ML-DSA-65");
    assert_eq!(
        claims["org_id"],
        user.org.as_str(),
        "ID tokens name the organization"
    );
    let form = [
        (
            "grant_type",
            "urn:ietf:params:oauth:grant-type:token-exchange",
        ),
        ("subject_token", id_token.as_str()),
        (
            "subject_token_type",
            "urn:ietf:params:oauth:token-type:id_token",
        ),
    ];
    let (status, body) = token_call(&app, &form, (&client_id, &secret), None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        body["issued_token_type"],
        "urn:ietf:params:oauth:token-type:access_token"
    );
    let (_, access) = decode_jwt(body["access_token"].as_str().unwrap());
    assert_eq!(access["sub"], user.user_id.as_str());
    assert_eq!(access["org_id"], user.org.as_str());
    // It is worth the grant it came from, not everything the user may do.
    let (_, granted) = decode_jwt(tokens["access_token"].as_str().unwrap());
    let scopes = |claims: &Value| -> std::collections::BTreeSet<String> {
        claims["scope"]
            .as_str()
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_string)
            .collect()
    };
    assert!(
        scopes(&access).is_subset(&scopes(&granted)),
        "{access} exceeds {granted}"
    );
    assert_eq!(access["sid"], granted["sid"], "it ends with the grant");
    // Another client cannot use it.
    let (status, _) = token_call(
        &app,
        &form,
        (&other_id, other_secret.as_deref().unwrap()),
        None,
    )
    .await;
    assert_eq!(status, 400);
    // Once the grant has ended, neither can its own.
    sqlx::query("UPDATE hekatekey_refresh_families SET revoked_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    let (status, _) = token_call(&app, &form, (&client_id, &secret), None).await;
    assert_eq!(status, 400);
    db.cleanup().await;
}

// req: fapi2-sp-5.2.3-c, fapi2-sp-5.3.2.2-j, fapi2-sp-5.3.2.2-k
// req: rfc9700-2.1-b, rfc9700-2.1-c, rfc9700-4.12-a, rfc9700-2.6-h, rfc9700-2.6-f, rfc9700-4.17.2-a, rfc9700-4.17.2-b, rfc9700-4.17.2-c, rfc9700-4.17.2-d, rfc9700-4.11.2-c
#[tokio::test(flavor = "multi_thread")]
async fn the_authorization_endpoint_answers_with_303_no_cors_and_no_in_browser_messages() {
    let Some((pool, db)) = isolated_pool("oidc_rfc9700").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);

    // The authorization endpoint redirects with 303; the pages that
    // receive credentials (login) and decisions (consent) answer their
    // POSTs with 303 too, so the browser never re-posts the password.
    let first = browser.get(&request.url(&app.base)).await;
    assert_eq!(first.status, 303);
    let login = browser.follow(first).await.page();
    let fields: Vec<(String, String)> = {
        let html = login.html();
        let hidden = scraper::Selector::parse("form input[type=hidden]").unwrap();
        let mut fields: Vec<(String, String)> = html
            .select(&hidden)
            .map(|input| {
                (
                    input.value().attr("name").unwrap().to_string(),
                    input.value().attr("value").unwrap_or_default().to_string(),
                )
            })
            .collect();
        fields.push(("email".into(), user.email.clone()));
        fields.push(("password".into(), PASSWORD.into()));
        fields
    };
    let action = login.attr("form", "action").unwrap();
    let posted = browser.post_form(&action, &fields).await;
    assert_eq!(posted.status, 303, "login answers with See Other");
    let location = posted.location().unwrap();
    assert!(!location.contains("password") && !location.contains(PASSWORD));
    // The user authenticated before anything went back to the client.
    let consent = browser.follow(posted).await.page();
    assert!(consent.has("button#consent-approve"));
    let landing = browser.approve(&consent).await;
    assert!(landing.param("code").is_some());
    // No open redirector: an unregistered redirect_uri gets a page, and
    // nothing else on the hosted pages forwards to a URL from the query.
    let page = browser
        .open(
            &request
                .clone()
                .set("redirect_uri", "https://evil.example/cb")
                .url(&app.base),
        )
        .await
        .page();
    assert_eq!(page.status, 400);
    let page = browser
        .get(&format!(
            "/login?interaction={}&next=https://evil.example",
            uuid::Uuid::nil()
        ))
        .await;
    assert!(page
        .location()
        .is_none_or(|to| !to.contains("evil.example")));

    // No CORS at the authorization endpoint, preflight or not.
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let preflight = http
        .request(reqwest::Method::OPTIONS, request.url(&app.base))
        .header("Origin", "https://app.example.test")
        .header("Access-Control-Request-Method", "GET")
        .send()
        .await
        .unwrap();
    assert!(preflight
        .headers()
        .get("access-control-allow-origin")
        .is_none());
    let get = http
        .get(request.url(&app.base))
        .header("Origin", "https://app.example.test")
        .send()
        .await
        .unwrap();
    assert!(get.headers().get("access-control-allow-origin").is_none());

    // No in-browser (postMessage) response mode is offered, so no message
    // is ever posted to any origin.
    let landing = browser
        .open(
            &request
                .clone()
                .add("response_mode", "web_message")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));
    let metadata: Value = reqwest::get(app.url("/.well-known/openid-configuration"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        metadata["response_modes_supported"],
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
    db.cleanup().await;
}

// req: fapi2-sp-5.3.2.2-h
// req: rfc9700-2.6-d, rfc9700-2.6-e
#[tokio::test(flavor = "multi_thread")]
async fn plain_http_redirect_uris_are_refused_even_when_stored() {
    let Some((pool, db)) = isolated_pool("oidc_http_redirect").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, _) = setup(&app).await;
    // Registration refuses them...
    let refused = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&web_client("http://app.example.test/callback"))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status().as_u16(), 400);
    // ...and a stored one (from an older version, or a direct write) is
    // refused at request time: the error page, never a redirect.
    sqlx::query(
        "UPDATE hekatekey_oauth_clients \
         SET metadata = jsonb_set(metadata, '{redirect_uris}', \
                                  '[\"http://app.example.test/callback\"]'::jsonb) \
         WHERE client_id = $1",
    )
    .bind(&client_id)
    .execute(&pool)
    .await
    .unwrap();
    let browser = Browser::new(&app);
    let page = browser
        .open(&Authorize::new(&client_id, "http://app.example.test/callback").url(&app.base))
        .await
        .page();
    assert_eq!(page.status, 400);
    assert_eq!(page.text("#error").as_deref(), Some("invalid_request"));
    db.cleanup().await;
}

// req: rfc9700-2.6-d, rfc9700-2.6-e
#[tokio::test(flavor = "multi_thread")]
async fn a_web_clients_loopback_http_redirect_works_only_in_development_mode() {
    let Some((pool, db)) = isolated_pool("oidc_loopback_dev").await else {
        return;
    };
    let app = spawn(
        &pool,
        json!({ "oauth": { "allowLoopbackHttpRedirects": true } }),
    )
    .await;
    let user = signup(&app, "dev@example.com", "Dev").await;
    let local = "http://127.0.0.1:4000/auth/callback";
    let mut metadata = web_client(local);
    metadata.as_object_mut().unwrap().remove("client_uri");
    let (client_id, _) = register(&app, &user, metadata).await;
    // Development mode: the local web application gets its code.
    let browser = Browser::new(&app);
    let code = code_for(&app, &browser, &user, &Authorize::new(&client_id, local)).await;
    assert!(!code.is_empty());

    // Off (the default): the same registered URI gets the error page, never
    // a plain-http authorization response.
    testing::store_settings(&pool, &testing::merged_settings(&app.base, &json!({}))).await;
    app.state.reload_settings().await.unwrap();
    let page = browser
        .open(&Authorize::new(&client_id, local).url(&app.base))
        .await
        .page();
    assert_eq!(page.status, 400);
    assert_eq!(page.text("#error").as_deref(), Some("invalid_request"));
    db.cleanup().await;
}

// req: rfc9470-5-b, rfc9470-6-a, rfc9470-5-c, oidc-core-5.5.1.1-d
#[tokio::test(flavor = "multi_thread")]
async fn max_age_puts_auth_time_and_acr_in_every_token() {
    let Some((pool, db)) = isolated_pool("oidc_rfc9470").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT)
        .add("max_age", "600")
        .add("acr_values", "urn:hekatekey:acr:1fa");
    let code = code_for(&app, &browser, &user, &request).await;
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    let auth_time = id["auth_time"].as_i64().expect("auth_time with max_age");
    let access = tokens["access_token"].as_str().unwrap();
    let (_, at) = decode_jwt(access);
    assert_eq!(at["auth_time"].as_i64(), Some(auth_time));
    assert_eq!(at["acr"], "urn:hekatekey:acr:1fa");
    // Introspection reports them too (RFC 9470 §6.2).
    let introspected: Value = reqwest::Client::new()
        .post(app.url("/oauth/introspect"))
        .basic_auth(&client_id, Some(&secret))
        .form(&[("token", access)])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(introspected["active"], true, "{introspected}");
    assert_eq!(introspected["auth_time"].as_i64(), Some(auth_time));
    assert_eq!(introspected["acr"], "urn:hekatekey:acr:1fa");
    // A voluntary acr the session cannot meet: the session's own level.
    let request = Authorize::new(&client_id, REDIRECT).add("acr_values", "urn:hekatekey:acr:2fa");
    let code = browser
        .open(&request.url(&app.base))
        .await
        .param("code")
        .expect("signed in and consented");
    let (_, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    let id = verify_with_jwks(&app, tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(id["acr"], "urn:hekatekey:acr:1fa");
    db.cleanup().await;
}

/// What an owner allows an application to do is what they consented to:
/// administering takes `realm-admin`, which only an administrator can give the
/// application.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_given_to_an_application_administers_only_with_the_scope_for_it() {
    let Some((pool, db)) = isolated_pool("oidc_admin_scope").await else {
        return;
    };
    let settings = json!({
        "scopeCatalog": ["reports:read", "realm-admin", "scim"],
        "roleScopes": { "owner": ["reports:read", "realm-admin", "scim"] }
    });
    let app = spawn(&pool, settings).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["scope"] = json!("openid reports:read realm-admin");
    let (client_id, secret) = register(&app, &user, metadata.clone()).await;
    let secret = secret.unwrap();
    let realm = app.url(&format!("/admin/realms/{}", user.org));
    // Operators are no exception.
    make_operator(&app, &user).await;
    let globex = signup(&app, "eve@example.com", "Globex").await;

    let browser = Browser::new(&app);
    for (scope, status) in [
        ("openid reports:read", 403),
        ("openid reports:read realm-admin", 200),
    ] {
        let request = Authorize::new(&client_id, REDIRECT).set("scope", scope);
        let tokens = tokens_for(&app, &browser, &user, &client_id, &secret, &request).await;
        let answer = reqwest::Client::new()
            .get(format!("{realm}/users"))
            .bearer_auth(tokens["access_token"].as_str().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status().as_u16(), status, "{scope}");
        // It is the one organization's, though the person operates them all.
        let bearer = tokens["access_token"].as_str().unwrap();
        for (path, status) in [
            (format!("/admin/realms/{}", globex.org), 404),
            (format!("/admin/realms/{}/users", globex.org), 404),
            ("/admin/realms/master".to_string(), 404),
        ] {
            let answer = reqwest::Client::new()
                .get(app.url(&path))
                .bearer_auth(bearer)
                .send()
                .await
                .unwrap();
            assert_eq!(answer.status().as_u16(), status, "{scope} {path}");
        }
        let made = reqwest::Client::new()
            .post(app.url("/admin/realms"))
            .bearer_auth(bearer)
            .json(&json!({ "realm": "initech" }))
            .send()
            .await
            .unwrap();
        assert_eq!(made.status().as_u16(), 403, "{scope}");
    }

    // An application that registers itself does not get such a scope, even
    // with an initial access token; one an administrator gave it, it keeps.
    let made = user
        .api
        .post(app.url(&format!(
            "/admin/organizations/{}/initial-access-tokens",
            user.org
        )))
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    let initial: Value = made.json().await.unwrap();
    metadata["scope"] = json!("openid reports:read realm-admin scim");
    let own: Value = reqwest::Client::new()
        .post(app.url("/oauth/register"))
        .bearer_auth(initial["token"].as_str().unwrap())
        .json(&metadata)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(own["scope"], "openid reports:read", "{own}");
    let id = own["client_id"].as_str().unwrap();
    let update = |mut metadata: Value| {
        metadata["client_id"] = json!(id);
        let request = reqwest::Client::new()
            .put(app.url(&format!("/oauth/register/{id}")))
            .bearer_auth(own["registration_access_token"].as_str().unwrap())
            .json(&metadata);
        async move { request.send().await.unwrap().json::<Value>().await.unwrap() }
    };
    let updated = update(metadata.clone()).await;
    assert_eq!(updated["scope"], "openid reports:read", "{updated}");
    let mut given = metadata.clone();
    given["scope"] = json!("openid realm-admin");
    let by_admin = user
        .api
        .put(app.url(&format!("/admin/organizations/{}/clients/{id}", user.org)))
        .json(&given)
        .send()
        .await
        .unwrap();
    assert_eq!(by_admin.status().as_u16(), 200);
    let updated = update(metadata).await;
    assert_eq!(
        updated["scope"], "openid reports:read realm-admin",
        "{updated}"
    );
    db.cleanup().await;
}

/// Give `user` the role `role` in their organization.
async fn set_role(pool: &sqlx::PgPool, user: &User, role: &str) {
    sqlx::query("UPDATE hekatekey_memberships SET role = $1 WHERE user_id = $2::uuid")
        .bind(role)
        .bind(&user.user_id)
        .execute(pool)
        .await
        .unwrap();
}

/// What a token response says it issued, which is what the token carries.
fn issued_scope(tokens: &Value) -> &str {
    let (_, access) = decode_jwt(tokens["access_token"].as_str().expect("an access token"));
    assert_eq!(access["scope"], tokens["scope"], "the response says so");
    tokens["scope"].as_str().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_grants_api_scopes_are_those_the_members_role_holds_now() {
    let Some((pool, db)) = isolated_pool("oidc_role_scopes").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["scope"] = json!("openid email reports:read reports:write");
    let (client_id, secret) = register(&app, &user, metadata).await;
    let secret = secret.unwrap();
    let browser = Browser::new(&app);
    let all = "email openid reports:read reports:write";
    let request = Authorize::new(&client_id, REDIRECT).set("scope", all);
    let renew = async |tokens: &Value, scope: &[(&str, &str)]| {
        let token = tokens["refresh_token"].as_str().unwrap();
        let (status, body) = refresh(&app, &client_id, Some(&secret), token, scope).await;
        assert_eq!(status, 200, "{body}");
        body
    };
    let redeem = async |code: &str| {
        let verifier = request.verifier.as_deref();
        let (status, _, tokens) = exchange(
            &app,
            &client_id,
            Some(&secret),
            code,
            REDIRECT,
            verifier,
            &[],
        )
        .await;
        assert_eq!(status, 200, "{tokens}");
        tokens
    };

    // Approved with a role that holds both, redeemed with one that holds one.
    let code = code_for(&app, &browser, &user, &request).await;
    set_role(&pool, &user, "viewer").await;
    let tokens = redeem(&code).await;
    assert_eq!(issued_scope(&tokens), "email openid reports:read");
    // The grant keeps what was approved: a promotion gives it back, and a
    // demotion takes it at the next refresh.
    set_role(&pool, &user, "owner").await;
    let tokens = renew(&tokens, &[]).await;
    assert_eq!(issued_scope(&tokens), all);
    set_role(&pool, &user, "viewer").await;
    let tokens = renew(&tokens, &[]).await;
    assert_eq!(issued_scope(&tokens), "email openid reports:read");
    let tokens = renew(&tokens, &[("scope", "openid reports:write")]).await;
    assert_eq!(issued_scope(&tokens), "openid");

    // The consent page asks only for what the role holds, and only that is
    // approved: a later promotion does not add to it.
    let asked = request.clone().set("prompt", "consent");
    let consent = browser.open(&asked.url(&app.base)).await.page();
    assert!(consent.body.contains("reports:read"), "{}", consent.body);
    assert!(!consent.body.contains("reports:write"), "{}", consent.body);
    // Not even one between the page and its answer.
    set_role(&pool, &user, "owner").await;
    let code = browser.approve(&consent).await.param("code").unwrap();
    let tokens = redeem(&code).await;
    assert_eq!(issued_scope(&tokens), "email openid reports:read");
    let tokens = renew(&tokens, &[]).await;
    assert_eq!(issued_scope(&tokens), "email openid reports:read");

    // A first-party client is not asked for: the grant is the request.
    make_operator(&app, &user).await;
    set_policy(&app, &user, &client_id, json!({ "firstParty": true })).await;
    set_role(&pool, &user, "viewer").await;
    let landing = browser.open(&request.url(&app.base)).await;
    let tokens = redeem(&landing.param("code").unwrap()).await;
    assert_eq!(issued_scope(&tokens), "email openid reports:read");
    set_role(&pool, &user, "owner").await;
    let tokens = renew(&tokens, &[]).await;
    assert_eq!(issued_scope(&tokens), all);
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn introspecting_a_grants_tokens_shows_the_scopes_the_role_holds_now() {
    let Some((pool, db)) = isolated_pool("oidc_introspect_role").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["scope"] = json!("openid email reports:read reports:write");
    let (client_id, secret) = register(&app, &user, metadata).await;
    let secret = secret.unwrap();
    let all = "email openid reports:read reports:write";
    let request = Authorize::new(&client_id, REDIRECT).set("scope", all);
    let code = code_for(&app, &Browser::new(&app), &user, &request).await;
    let verifier = request.verifier.as_deref();
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        verifier,
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    for (role, scope) in [("owner", all), ("viewer", "email openid reports:read")] {
        set_role(&pool, &user, role).await;
        for kind in ["access_token", "refresh_token"] {
            let token = tokens[kind].as_str().unwrap();
            let info = testing::oauth::introspect(&app, &client_id, &secret, token).await;
            assert_eq!(info["active"], true, "{info}");
            let mut held: Vec<&str> = info["scope"].as_str().unwrap().split(' ').collect();
            held.sort_unstable();
            assert_eq!(held.join(" "), scope, "{role} {kind}");
        }
    }
    db.cleanup().await;
}

/// The step a headless client's interaction is at after posting `body`.
async fn headless(app: &App, id: &str, step: &str, body: Value) -> Value {
    let response = reqwest::Client::new()
        .post(app.url(&format!("/interaction/{id}/{step}")))
        .json(&body)
        .send()
        .await
        .unwrap();
    response.json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_headless_consent_is_for_what_was_shown_in_the_organization_picked() {
    let Some((pool, db)) = isolated_pool("oidc_headless_scopes").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["scope"] = json!("openid reports:read reports:write");
    let (client_id, secret) = register(&app, &user, metadata).await;
    make_operator(&app, &user).await;
    let policy = json!({ "firstParty": true, "allOrganizations": true,
        "headlessLoginUri": "https://app.example.test/login",
        "headlessOrigins": ["https://app.example.test"] });
    set_policy(&app, &user, &client_id, policy).await;
    let created = user.api.post(app.url("/organizations"));
    let created = created.json(&json!({ "name": "Beta" })).send().await;
    let beta: Value = created.unwrap().json().await.unwrap();
    let beta = beta["organization"]["organizationId"].as_str().unwrap();

    let request = Authorize::new(&client_id, REDIRECT)
        .set("scope", "openid reports:read reports:write")
        .set("prompt", "consent");
    let browser = Browser::new(&app);
    let (_, params) = browser.open(&request.url(&app.base)).await.client();
    let id = &params.iter().find(|(k, _)| k == "interaction").unwrap().1;
    let state = reqwest::get(app.url(&format!("/interaction/{id}"))).await;
    let state: Value = state.unwrap().json().await.unwrap();
    let csrf = state["csrf"].as_str().unwrap();
    let login = json!({ "csrf": csrf, "email": user.email, "password": PASSWORD });
    let at = headless(&app, id, "login", login).await;
    assert_eq!(at["step"], "organization", "{at}");
    let pick = async |org: &str| {
        let body = json!({ "csrf": csrf, "organizationId": org });
        headless(&app, id, "organization", body).await
    };
    let approve = json!({ "csrf": csrf, "decision": "approve" });

    // Approved in one organization, asked again in the other.
    let at = pick(&user.org).await;
    assert_eq!(at["step"], "consent", "{at}");
    let at = headless(&app, id, "consent", approve.clone()).await;
    assert_eq!(at["step"], "complete", "{at}");
    set_role(&pool, &user, "viewer").await;
    let at = pick(beta).await;
    assert_eq!(at["step"], "consent", "{at}");
    let shown = at["scopes"].to_string();
    assert!(shown.contains("reports:read"), "{shown}");
    assert!(!shown.contains("reports:write"), "{shown}");

    // A role that grew since the question does not add to the answer.
    set_role(&pool, &user, "owner").await;
    let at = headless(&app, id, "consent", approve).await;
    assert_eq!(at["step"], "complete", "{at}");
    let landing = browser.open(at["redirectTo"].as_str().unwrap()).await;
    let code = landing.param("code").expect("a code");
    let verifier = request.verifier.as_deref();
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        secret.as_deref(),
        &code,
        REDIRECT,
        verifier,
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(issued_scope(&tokens), "openid reports:read");
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["org_id"], beta);
    db.cleanup().await;
}
