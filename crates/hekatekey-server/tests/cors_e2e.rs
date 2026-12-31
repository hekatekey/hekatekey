//! CORS over real HTTP: metadata and the JWKS for any origin; the token,
//! PAR, UserInfo, introspection and revocation endpoints for the origins
//! of the calling client (its redirect URIs' and its policy's
//! `webOrigins`); the authorization endpoint for none. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::{database, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";
const APP: &str = "https://app.example.test";
const SPA: &str = "https://spa.example.test";
const EVIL: &str = "https://evil.example.test";

async fn preflight(app: &App, path: &str, origin: &str, method: &str) -> HeaderMap {
    let response = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, app.url(path))
        .header("origin", origin)
        .header("access-control-request-method", method)
        .header("access-control-request-headers", "authorization, dpop")
        .send()
        .await
        .unwrap();
    assert!(
        response.status().is_success(),
        "{path}: {}",
        response.status()
    );
    response.headers().clone()
}

fn allowed(headers: &HeaderMap) -> Option<String> {
    headers
        .get("access-control-allow-origin")
        .map(|v| v.to_str().unwrap().to_string())
}

// req: oidc-discovery-4-c, oidc-discovery-3-aq, rfc9700-2.6-g
#[tokio::test(flavor = "multi_thread")]
async fn metadata_and_keys_answer_any_origin() {
    let Some(db) = database("cors_public").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/.well-known/jwks.json",
    ] {
        let response = reqwest::Client::new()
            .get(app.url(path))
            .header("origin", EVIL)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(allowed(response.headers()).as_deref(), Some("*"), "{path}");
        let headers = preflight(&app, path, EVIL, "GET").await;
        assert_eq!(allowed(&headers).as_deref(), Some("*"), "{path}");
    }
    db.cleanup().await;
}

// req: oidc-discovery-3-aq, oidc-core-5.3-d, rfc7009-2.3-a, rfc9700-2.6-g
// req: fapi2-sp-5.2.3-c, oauth-2.1-3.1-j, rfc9700-2.6-h, oidc-discovery-3-ar
#[tokio::test(flavor = "multi_thread")]
async fn client_endpoints_answer_the_clients_own_origins() {
    let Some(db) = database("cors_client").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    make_operator(&app, &user).await;
    let (client_id, secret) = register(&app, &user, web_client(REDIRECT)).await;
    let secret = secret.unwrap();

    // Preflights: an origin some client uses gets the methods and headers
    // a client needs; an unknown one gets nothing.
    for path in [
        "/oauth/token",
        "/oauth/par",
        "/oauth/introspect",
        "/oauth/revoke",
        "/oauth/device_authorization",
        "/oauth/userinfo",
    ] {
        let headers = preflight(&app, path, APP, "POST").await;
        assert_eq!(allowed(&headers).as_deref(), Some(APP), "{path}");
        let allow = headers["access-control-allow-headers"].to_str().unwrap();
        assert!(
            allow.contains("authorization") && allow.contains("dpop"),
            "{allow}"
        );
        assert!(headers.get("access-control-allow-credentials").is_none());
        let headers = preflight(&app, path, EVIL, "POST").await;
        assert_eq!(allowed(&headers), None, "{path}");
    }

    // The code flow, then each endpoint read from the client's origin.
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT);
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let code = browser.approve(&consent).await.param("code").unwrap();
    let token_call = |origin: &'static str, form: Vec<(&'static str, String)>| {
        let app = &app;
        let (id, secret) = (client_id.clone(), secret.clone());
        async move {
            let response = reqwest::Client::new()
                .post(app.url("/oauth/token"))
                .header("origin", origin)
                .basic_auth(&id, Some(&secret))
                .form(&form)
                .send()
                .await
                .unwrap();
            let headers = response.headers().clone();
            (headers, response.json::<Value>().await.unwrap())
        }
    };
    let (headers, tokens) = token_call(
        APP,
        vec![
            ("grant_type", "authorization_code".into()),
            ("code", code),
            ("redirect_uri", REDIRECT.into()),
            ("code_verifier", request.verifier.clone().unwrap()),
        ],
    )
    .await;
    assert_eq!(allowed(&headers).as_deref(), Some(APP), "{tokens}");
    assert!(headers["access-control-expose-headers"]
        .to_str()
        .unwrap()
        .contains("DPoP-Nonce"));
    assert!(headers["vary"].to_str().unwrap().contains("Origin"));
    let access = tokens["access_token"].as_str().unwrap().to_string();
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    // Another origin: answered, but not readable by that page.
    let (headers, body) = token_call(
        EVIL,
        vec![
            ("grant_type", "refresh_token".into()),
            ("refresh_token", refresh.clone()),
        ],
    )
    .await;
    assert_eq!(allowed(&headers), None, "{body}");

    // UserInfo: the token's client decides.
    for (origin, expected) in [(APP, Some(APP)), (EVIL, None)] {
        let response = reqwest::Client::new()
            .get(app.url("/oauth/userinfo"))
            .header("origin", origin)
            .bearer_auth(&access)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        assert_eq!(allowed(response.headers()).as_deref(), expected);
    }
    // A refused token is no client's: the page of any origin reads why.
    let forged = format!("{}.AAAA", access.rsplit_once('.').unwrap().0);
    for origin in [APP, EVIL] {
        let refused = reqwest::Client::new()
            .get(app.url("/oauth/userinfo"))
            .header("origin", origin)
            .bearer_auth(&forged)
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status().as_u16(), 401);
        assert_eq!(allowed(refused.headers()).as_deref(), Some(origin));
        let exposed = &refused.headers()["access-control-expose-headers"];
        assert!(exposed.to_str().unwrap().contains("WWW-Authenticate"));
    }
    // In the body of a POST it is the same token.
    for (token, origin, status, expected) in [
        (&access, APP, 200, Some(APP)),
        (&access, EVIL, 200, None),
        (&forged, EVIL, 401, Some(EVIL)),
    ] {
        let response = reqwest::Client::new()
            .post(app.url("/oauth/userinfo"))
            .header("origin", origin)
            .form(&[("access_token", token)])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(allowed(response.headers()).as_deref(), expected);
    }
    // Introspection, revocation and PAR: the authenticating client.
    let pairs = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    for (path, form) in [
        ("/oauth/introspect", pairs(&[("token", &access)])),
        (
            "/oauth/par",
            Authorize::new(&client_id, REDIRECT).params.clone(),
        ),
        ("/oauth/revoke", pairs(&[("token", &refresh)])),
    ] {
        let response = reqwest::Client::new()
            .post(app.url(path))
            .header("origin", APP)
            .basic_auth(&client_id, Some(&secret))
            .form(&form)
            .send()
            .await
            .unwrap();
        assert!(
            response.status().is_success(),
            "{path}: {}",
            response.status()
        );
        assert_eq!(allowed(response.headers()).as_deref(), Some(APP), "{path}");
    }

    // The policy's webOrigins add origins; the authorization endpoint
    // never answers CORS.
    set_policy(&app, &user, &client_id, json!({ "webOrigins": [SPA] })).await;
    let headers = preflight(&app, "/oauth/token", SPA, "POST").await;
    assert_eq!(allowed(&headers).as_deref(), Some(SPA));
    let response = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .header("origin", SPA)
        .basic_auth(&client_id, Some(&secret))
        .form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", "unknown"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(allowed(response.headers()).as_deref(), Some(SPA));
    let response = reqwest::Client::new()
        .request(reqwest::Method::OPTIONS, app.url("/oauth/authorize"))
        .header("origin", APP)
        .header("access-control-request-method", "GET")
        .send()
        .await
        .unwrap();
    assert!(response
        .headers()
        .get("access-control-allow-origin")
        .is_none());
    let response = reqwest::Client::new()
        .get(Authorize::new(&client_id, REDIRECT).url(&app.base))
        .header("origin", APP)
        .send()
        .await
        .unwrap();
    assert!(response
        .headers()
        .get("access-control-allow-origin")
        .is_none());
    // webOrigins are validated.
    let response = user
        .api
        .put(app.url(&format!("/admin/oauth-clients/{client_id}/policy")))
        .json(&json!({ "webOrigins": ["http://evil.example.test", "https://x.test/path"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400);
    db.cleanup().await;
}

/// Organization `acme` as a realm, and its owner's session token.
async fn acme(app: &App) -> (User, String) {
    let owner = signup(app, "owner@example.com", "Acme").await;
    let slug = owner
        .api
        .put(app.url("/organizations/current/slug"))
        .json(&json!({ "slug": "acme" }))
        .send()
        .await
        .unwrap();
    assert_eq!(slug.status().as_u16(), 200);
    let session = owner.api.post(app.url("/auth/token")).send().await.unwrap();
    let session: Value = session.json().await.unwrap();
    let token = session["access_token"].as_str().unwrap().to_string();
    (owner, token)
}

/// What a page of `origin` gets for `method` `path` with `token`: the status
/// and the headers.
async fn from_page(
    app: &App,
    request: (&str, &str),
    origin: &str,
    token: &str,
    body: Value,
) -> (u16, HeaderMap) {
    from_page_accepting(app, request, origin, token, body, true).await
}

async fn from_page_accepting(
    app: &App,
    (method, path): (&str, &str),
    origin: &str,
    token: &str,
    body: Value,
    accepts_json: bool,
) -> (u16, HeaderMap) {
    let mut request = reqwest::Client::new()
        .request(method.parse().unwrap(), app.url(path))
        .header("origin", origin)
        .bearer_auth(token);
    if method == "GET" {
        assert_eq!(body, json!({}), "a GET has no body");
    } else {
        request = request.json(&body);
    }
    if accepts_json {
        request = request.header("accept", "application/json");
    }
    let response = request.send().await.unwrap();
    let varies = response.headers().get_all("vary");
    assert!(varies.iter().any(|v| v == "Origin"), "{method} {path}");
    (response.status().as_u16(), response.headers().clone())
}

#[tokio::test(flavor = "multi_thread")]
async fn the_account_api_answers_the_origins_of_the_tokens_client() {
    let Some(db) = database("cors_kc_account").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (owner, _) = acme(&app).await;
    make_operator(&app, &owner).await;
    let (client_id, secret) = register(&app, &owner, web_client(REDIRECT)).await;
    set_policy(&app, &owner, &client_id, json!({ "webOrigins": ["+"] })).await;

    for path in ["/realms/acme/account", "/realms/acme/account/sessions"] {
        let headers = preflight(&app, path, APP, "DELETE").await;
        assert_eq!(allowed(&headers).as_deref(), Some(APP), "{path}");
        assert_eq!(headers["access-control-allow-credentials"], "true");
        let methods = headers["access-control-allow-methods"].to_str().unwrap();
        for method in ["GET", "POST", "PUT", "DELETE"] {
            assert!(methods.contains(method), "{methods}");
        }
    }
    // It says nothing of clients or realms: the token decides.
    let anyone = preflight(&app, "/realms/acme/account", EVIL, "GET").await;
    let no_realm = preflight(&app, "/realms/nowhere/account", EVIL, "GET").await;
    for headers in [anyone, no_realm] {
        assert_eq!(allowed(&headers).as_deref(), Some(EVIL));
        assert_eq!(headers["vary"], "Origin");
    }

    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "openid profile email");
    let url = request
        .url(&app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let mut landing = browser.login(&login, &owner.email, PASSWORD).await;
    if let Landing::Page(consent) = &landing {
        landing = browser.approve(consent).await;
    }
    let tokens: Value = reqwest::Client::new()
        .post(app.url("/realms/acme/protocol/openid-connect/token"))
        .basic_auth(&client_id, secret.as_deref())
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", &landing.param("code").unwrap()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = tokens["access_token"].as_str().unwrap();

    // The endpoints under the realm that a page calls as its client.
    let realm = "/realms/acme/protocol/openid-connect";
    for path in ["auth/device", "logout"] {
        let path = format!("{realm}/{path}");
        for (origin, expected) in [(APP, Some(APP)), (EVIL, None)] {
            let headers = preflight(&app, &path, origin, "POST").await;
            assert_eq!(allowed(&headers).as_deref(), expected, "{path}");
            if expected.is_some() {
                assert_eq!(headers["access-control-allow-credentials"], "true");
                let methods = headers["access-control-allow-methods"].to_str().unwrap();
                assert!(methods.contains("POST"), "{methods}");
            }
        }
    }
    let secret = secret.unwrap();
    let from = |path: &str, origin: &str, field: (&str, &str)| {
        let request = reqwest::Client::new()
            .post(app.url(&format!("{realm}/{path}")))
            .header("origin", origin)
            .basic_auth(&client_id, Some(&secret))
            .form(&[field]);
        async move {
            let response = request.send().await.unwrap();
            (response.status().as_u16(), allowed(response.headers()))
        }
    };
    let device = from("auth/device", APP, ("scope", "openid")).await;
    assert_eq!(device.1.as_deref(), Some(APP));
    let device = from("auth/device", EVIL, ("scope", "openid")).await;
    assert_eq!(device.1, None);

    let profile = ("GET", "/realms/acme/account");
    let (status, headers) = from_page(&app, profile, APP, token, json!({})).await;
    assert_eq!(status, 200);
    assert_eq!(allowed(&headers).as_deref(), Some(APP));
    assert_eq!(headers["access-control-allow-credentials"], "true");
    let (status, headers) = from_page(&app, profile, EVIL, token, json!({})).await;
    assert_eq!((status, allowed(&headers)), (200, None));
    // The page can read why it was refused, but not with a token that is not
    // good.
    let unknown = ("GET", "/realms/acme/account/nothing");
    let (status, headers) = from_page(&app, unknown, APP, token, json!({})).await;
    assert_eq!((status, allowed(&headers).as_deref()), (404, Some(APP)));
    let forged = format!("{}.AAAA", token.rsplit_once('.').unwrap().0);
    let (status, headers) = from_page(&app, profile, APP, &forged, json!({})).await;
    assert_eq!((status, allowed(&headers)), (401, None));
    // Nor one that nobody looked at.
    for token in [token, &forged] {
        let asked = from_page_accepting(&app, profile, APP, token, json!({}), false).await;
        assert_eq!((asked.0, allowed(&asked.1)), (404, None));
        for realm in ["nowhere", "Not_A_Realm"] {
            let path = format!("/realms/{realm}/account");
            let (status, headers) = from_page(&app, ("GET", &path), APP, token, json!({})).await;
            assert_eq!((status, allowed(&headers)), (404, None), "{realm}");
        }
    }
    // Signing out with the refresh token, which the page learns has worked.
    let refresh = ("refresh_token", tokens["refresh_token"].as_str().unwrap());
    let logout = from("logout", EVIL, refresh).await;
    assert_eq!(logout, (204, None));
    let logout = from("logout", APP, refresh).await;
    assert_eq!(logout, (204, Some(APP.to_string())));

    // keycloak-js sends the browser's cookies along: the session they name
    // has no say in what a client asks with its own credentials.
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "openid");
    let url = request
        .url(&app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let code = browser.open(&url).await.param("code").expect("a code");
    let token = |fields: Vec<(&'static str, String)>| {
        let request = reqwest::Client::new()
            .post(app.url(&format!("{realm}/token")))
            .basic_auth(&client_id, Some(&secret))
            .form(&fields);
        async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            (status, response.json::<Value>().await.unwrap())
        }
    };
    let (status, tokens) = token(vec![
        ("grant_type", "authorization_code".into()),
        ("code", code),
        ("redirect_uri", REDIRECT.into()),
        ("code_verifier", request.verifier.clone().unwrap()),
    ])
    .await;
    assert_eq!(status, 200, "{tokens}");
    let refresh = tokens["refresh_token"].as_str().unwrap().to_string();
    let response = browser
        .http
        .post(app.url(&format!("{realm}/logout")))
        .header("origin", APP)
        .header("sec-fetch-site", "cross-site")
        .basic_auth(&client_id, Some(&secret))
        .form(&[("refresh_token", &refresh)])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 204);
    assert_eq!(allowed(response.headers()).as_deref(), Some(APP));
    let (status, refused) = token(vec![
        ("grant_type", "refresh_token".into()),
        ("refresh_token", refresh),
    ])
    .await;
    assert_eq!((status, &refused["error"]), (400, &json!("invalid_grant")));
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_keycloak_admin_api_answers_the_origins_of_the_tokens_client() {
    const SECRET: &str = "robot-secret-0123456789abcdef0123456789ab";
    const REALM: &str = "/admin/realms/acme";
    let Some(db) = database("cors_kc_admin").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (owner, session) = acme(&app).await;
    let get = |path: String| {
        let (app, session) = (&app, &session);
        async move {
            let response = reqwest::Client::new()
                .get(app.url(&format!("{REALM}{path}")))
                .bearer_auth(session)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 200, "{path}");
            response.json::<Value>().await.unwrap()
        }
    };

    // A client whose service account administers the realm's users.
    let robot = json!({
        "clientId": "robot", "secret": SECRET, "standardFlowEnabled": false,
        "serviceAccountsEnabled": true, "webOrigins": [SPA]
    });
    let clients = format!("{REALM}/clients");
    let (status, made) = from_page(&app, ("POST", &clients), EVIL, &session, robot).await;
    assert_eq!((status, allowed(&made)), (201, None), "no client's token");
    let robot = made["location"].to_str().unwrap().rsplit('/').next();
    let account = get(format!("/clients/{}/service-account-user", robot.unwrap())).await;
    let management = get("/clients?clientId=realm-management".into()).await;
    let management = management[0]["id"].as_str().unwrap();
    let role = get(format!("/clients/{management}/roles/manage-users")).await;
    let mappings = format!(
        "{REALM}/users/{}/role-mappings/clients/{management}",
        account["id"].as_str().unwrap()
    );
    let (status, _) = from_page(&app, ("POST", &mappings), EVIL, &session, json!([role])).await;
    assert_eq!(status, 204);
    let token: Value = reqwest::Client::new()
        .post(app.url("/realms/acme/protocol/openid-connect/token"))
        .basic_auth("robot", Some(SECRET))
        .form(&[("grant_type", "client_credentials")])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = token["access_token"].as_str().unwrap();

    // The console's session cookie is good here too, so a page is never told
    // that it may send credentials.
    let users = format!("{REALM}/users");
    for path in ["/admin/serverinfo", "/admin/realms", &users] {
        let headers = preflight(&app, path, SPA, "PUT").await;
        assert_eq!(allowed(&headers).as_deref(), Some(SPA), "{path}");
        let methods = headers["access-control-allow-methods"].to_str().unwrap();
        assert!(methods.contains("PUT"), "{methods}");
        assert!(headers.get("access-control-allow-credentials").is_none());
    }
    for path in [users.as_str(), "/admin/realms/nowhere/users"] {
        let headers = preflight(&app, path, EVIL, "PUT").await;
        assert_eq!(allowed(&headers).as_deref(), Some(EVIL), "{path}");
        assert!(headers.get("access-control-allow-credentials").is_none());
    }
    let bob = json!({ "username": "bob", "email": "bob@example.com" });
    let (status, headers) = from_page(&app, ("POST", &users), SPA, token, bob).await;
    assert_eq!(status, 201);
    assert_eq!(allowed(&headers).as_deref(), Some(SPA));
    let exposed = headers["access-control-expose-headers"].to_str().unwrap();
    assert!(exposed.contains("Location"), "{exposed}");
    assert!(headers.get("access-control-allow-credentials").is_none());
    let (status, headers) = from_page(&app, ("GET", &users), EVIL, token, json!({})).await;
    assert_eq!((status, allowed(&headers)), (200, None));

    // The page reads a refusal, but not one of the token itself.
    let roles = format!("{REALM}/roles");
    let role = json!({ "name": "clerk" });
    let (status, headers) = from_page(&app, ("POST", &roles), SPA, token, role).await;
    assert_eq!((status, allowed(&headers).as_deref()), (403, Some(SPA)));
    let forged = format!("{}.AAAA", token.rsplit_once('.').unwrap().0);
    let (status, headers) = from_page(&app, ("GET", &users), SPA, &forged, json!({})).await;
    assert_eq!((status, allowed(&headers)), (401, None));
    let missing = format!("{users}/00000000-0000-4000-8000-000000000000");
    let (status, headers) = from_page(&app, ("GET", &missing), SPA, token, json!({})).await;
    assert_eq!((status, allowed(&headers).as_deref()), (404, Some(SPA)));
    // No route, so nobody looked at the token.
    let nothing = format!("{REALM}/does-not-exist");
    for token in [token, &forged] {
        let (status, headers) = from_page(&app, ("GET", &nothing), SPA, token, json!({})).await;
        assert_eq!((status, allowed(&headers)), (404, None));
    }

    // A request with the session cookie alone is no client's.
    let with_cookie = owner
        .api
        .get(app.url(&users))
        .header("origin", SPA)
        .send()
        .await
        .unwrap();
    assert_eq!(with_cookie.status().as_u16(), 200);
    assert_eq!(allowed(with_cookie.headers()), None);
    db.cleanup().await;
}
