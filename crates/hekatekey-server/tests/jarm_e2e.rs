//! JWT Secured Authorization Response Mode (JARM) over real HTTP: the
//! `jwt`, `query.jwt`, `fragment.jwt` and `form_post.jwt` response modes, the response
//! JWT's claims for codes and errors, the client's signing algorithm, the
//! metadata that advertises it all, and registration refusing what is not
//! offered. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oidc::*;
use testing::{database, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

async fn setup(app: &App) -> (User, String, String) {
    let user = signup(app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(app, &user, web_client(REDIRECT)).await;
    (user, client_id, secret.unwrap())
}

/// The `response` JWT of a landing, verified against the JWKS: (header,
/// claims).
async fn response_jwt(app: &App, landing: &Landing) -> (Value, Value) {
    let (_, params) = landing.clone().client();
    assert_eq!(
        params.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        vec!["response"],
        "the JWT is the only parameter"
    );
    let jwt = landing.param("response").unwrap();
    let (header, _) = decode_jwt(&jwt);
    (header, verify_with_jwks(app, &jwt).await)
}

// req: jarm-2.1-a, jarm-2.1-b, jarm-2.1-c, jarm-2.1-d, jarm-2.1-e, jarm-2.1.1-a, jarm-2.2-a, jarm-2.3.1-a, jarm-2.3.4-a, jarm-3-b, jarm-2.1-g
#[tokio::test(flavor = "multi_thread")]
async fn a_code_comes_back_as_one_signed_jwt() {
    let Some(db) = database("jarm_code").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (user, client_id, secret) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("response_mode", "jwt");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    let (url, _) = landing.clone().client();
    assert!(url.starts_with(&format!("{REDIRECT}?response=")), "{url}");
    let (header, claims) = response_jwt(&app, &landing).await;
    assert_eq!(
        header["alg"], "ML-DSA-65",
        "JARM default: tokens.responseSigningAlgorithm"
    );
    assert_eq!(claims["iss"], app.base);
    assert_eq!(claims["aud"], client_id);
    assert_eq!(claims["state"], "st-123");
    let now = chrono::Utc::now().timestamp();
    let exp = claims["exp"].as_i64().unwrap();
    assert!(exp > now && exp <= now + 600, "at most ten minutes");
    assert!(claims["iat"].is_i64());
    let code = claims["code"].as_str().unwrap();
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        code,
        REDIRECT,
        request.verifier.as_deref(),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    // query.jwt is the same encoding, spelled out.
    let landing = browser
        .open(
            &Authorize::new(&client_id, REDIRECT)
                .set("response_mode", "query.jwt")
                .url(&app.base),
        )
        .await;
    let (_, claims) = response_jwt(&app, &landing).await;
    assert!(claims["code"].is_string());
    db.cleanup().await;
}

// req: jarm-2.1.1-b, jarm-2.1-e, jarm-2.1-f, jarm-2.3.1-b
#[tokio::test(flavor = "multi_thread")]
async fn errors_come_back_signed_too() {
    let Some(db) = database("jarm_errors").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (_, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let landing = browser
        .open(
            &Authorize::new(&client_id, REDIRECT)
                .set("response_mode", "jwt")
                .set("scope", "openid bogus")
                .url(&app.base),
        )
        .await;
    let (_, claims) = response_jwt(&app, &landing).await;
    assert_eq!(claims["error"], "invalid_scope");
    assert!(claims["error_description"].is_string());
    assert_eq!(claims["state"], "st-123");
    assert_eq!(claims["aud"], client_id);
    assert!(claims.get("code").is_none());
    // query.jwt never carries tokens: response types with token or
    // id_token are refused (signed, still).
    for response_type in ["token", "code id_token"] {
        let landing = browser
            .open(
                &Authorize::new(&client_id, REDIRECT)
                    .set("response_mode", "query.jwt")
                    .set("response_type", response_type)
                    .url(&app.base),
            )
            .await;
        let (_, claims) = response_jwt(&app, &landing).await;
        assert_eq!(claims["error"], "unsupported_response_type");
        assert!(claims.get("access_token").is_none() && claims.get("id_token").is_none());
    }
    // An unknown mode is refused in the clear.
    let landing = browser
        .open(
            &Authorize::new(&client_id, REDIRECT)
                .set("response_mode", "jwt.query")
                .url(&app.base),
        )
        .await;
    assert_eq!(landing.param("error").as_deref(), Some("invalid_request"));
    db.cleanup().await;
}

// req: jarm-2.3.3-a
#[tokio::test(flavor = "multi_thread")]
async fn form_post_jwt_posts_the_jwt_as_response() {
    let Some(db) = database("jarm_form_post").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let (user, client_id, _) = setup(&app).await;
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("response_mode", "form_post.jwt");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let page = browser.approve(&consent).await.page();
    assert_eq!(page.status, 200);
    assert_eq!(page.attr("form", "action").as_deref(), Some(REDIRECT));
    assert_eq!(page.attr("form", "method").as_deref(), Some("post"));
    assert!(!page.has("input[name=code]") && !page.has("input[name=iss]"));
    let jwt = page.attr("input[name=response]", "value").unwrap();
    let claims = verify_with_jwks(&app, &jwt).await;
    assert!(claims["code"].is_string());
    assert_eq!(claims["iss"], app.base);
    assert_eq!(page.headers["cache-control"], "no-store");
    db.cleanup().await;
}

// req: jarm-3-a, jarm-2.2-b, jarm-3-c, jarm-3-e, jarm-4-a, jarm-4-b
#[tokio::test(flavor = "multi_thread")]
async fn the_clients_algorithm_signs_and_the_metadata_says_so() {
    let Some(db) = database("jarm_alg").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let browser = Browser::new(&app);
    let mut first = true;
    for alg in ["ML-DSA-65", "ML-DSA-87"] {
        let mut metadata = web_client(REDIRECT);
        metadata["authorization_signed_response_alg"] = json!(alg);
        let (client_id, _) = register(&app, &user, metadata).await;
        let request = Authorize::new(&client_id, REDIRECT).set("response_mode", "jwt");
        let landing = if first {
            first = false;
            let login = browser.open(&request.url(&app.base)).await.page();
            let consent = browser.login(&login, &user.email, PASSWORD).await.page();
            browser.approve(&consent).await
        } else {
            match browser.open(&request.url(&app.base)).await {
                Landing::Page(consent) => browser.approve(&consent).await,
                landing => landing,
            }
        };
        let (header, _) = response_jwt(&app, &landing).await;
        assert_eq!(header["alg"], alg);
    }
    // Registration refuses none and encryption (not offered).
    for bad in [
        json!({ "authorization_signed_response_alg": "none" }),
        json!({ "authorization_signed_response_alg": "HS256" }),
        json!({ "authorization_signed_response_alg": "ES256" }),
        json!({ "authorization_signed_response_alg": "RS256" }),
        json!({ "authorization_signed_response_alg": "PS256" }),
        json!({ "authorization_encrypted_response_alg": "RSA-OAEP" }),
        json!({ "authorization_encrypted_response_enc": "A128CBC-HS256" }),
    ] {
        let mut metadata = web_client(REDIRECT);
        for (key, value) in bad.as_object().unwrap() {
            metadata[key] = value.clone();
        }
        let response = user
            .api
            .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
            .json(&metadata)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400, "{bad}");
        let body: Value = response.json().await.unwrap();
        assert_eq!(body["error"], "invalid_client_metadata", "{bad}");
    }
    let metadata: Value = reqwest::get(app.url("/.well-known/oauth-authorization-server"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let modes = metadata["response_modes_supported"].as_array().unwrap();
    for mode in ["jwt", "query.jwt", "form_post.jwt"] {
        assert!(modes.contains(&json!(mode)), "{mode}");
    }
    let algs = metadata["authorization_signing_alg_values_supported"]
        .as_array()
        .unwrap();
    assert_eq!(algs, &vec![json!("ML-DSA-65"), json!("ML-DSA-87")]);
    assert!(metadata
        .get("authorization_encryption_alg_values_supported")
        .is_none());
    db.cleanup().await;
}

// req: jarm-2.2-b
#[tokio::test(flavor = "multi_thread")]
async fn a_client_can_be_held_to_the_response_modes_it_registered() {
    let Some(db) = database("jarm_modes").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let mut metadata = web_client(REDIRECT);
    metadata["response_modes"] = json!(["jwt"]);
    let (client_id, _) = register(&app, &user, metadata).await;
    let browser = Browser::new(&app);
    for mode in ["query", "form_post", "query.jwt"] {
        let landing = browser
            .open(
                &Authorize::new(&client_id, REDIRECT)
                    .set("response_mode", mode)
                    .url(&app.base),
            )
            .await;
        match mode {
            "query.jwt" => {
                let (_, claims) = response_jwt(&app, &landing).await;
                assert_eq!(claims["error"], "invalid_request");
            }
            "query" => assert_eq!(landing.param("error").as_deref(), Some("invalid_request")),
            _ => {
                let page = landing.page();
                assert_eq!(
                    page.attr("input[name=error]", "value").as_deref(),
                    Some("invalid_request")
                );
            }
        }
    }
    let mut bad = web_client(REDIRECT);
    bad["response_modes"] = json!(["web_message"]);
    let response = user
        .api
        .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
        .json(&bad)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 400);
    db.cleanup().await;
}
