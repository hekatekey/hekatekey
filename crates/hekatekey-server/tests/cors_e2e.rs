//! CORS over real HTTP: metadata and the JWKS for any origin; the token,
//! PAR, UserInfo, introspection and revocation endpoints for the origins
//! of the calling client (its redirect URIs' and its policy's
//! `webOrigins`); the authorization endpoint for none. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::header::HeaderMap;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::{isolated_pool, spawn, App};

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
    let Some((pool, db)) = isolated_pool("cors_public").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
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
    let Some((pool, db)) = isolated_pool("cors_client").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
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
