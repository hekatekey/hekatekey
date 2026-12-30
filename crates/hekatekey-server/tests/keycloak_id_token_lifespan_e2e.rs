//! Keycloak `TokenManager.generateIDToken` sets the ID token `exp` to the
//! access token `exp`. A client `access.token.lifespan` of 120 seconds
//! shortens both, including the ID token a refresh issues.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{
    decode_jwt, exchange, register, signup, web_client, Authorize, Browser, PASSWORD,
};
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::{isolated_pool, spawn};
use serde_json::{json, Value};

const REDIRECT: &str = "https://app.example.test/callback";

// req: keycloak-id-token-lifespan
#[tokio::test(flavor = "multi_thread")]
async fn an_id_token_expires_with_the_access_token() {
    let Some(world) = world("kc_idexp").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let set = world
        .set_client(json!({ "attributes": { "access.token.lifespan": "120" } }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);

    let tokens = world.sign_in(&Browser::new(&world.app), "openid").await;
    assert_eq!(tokens["expires_in"], 120);
    same_expiry(&tokens);

    let refreshed = world.refresh(&tokens).await;
    assert_eq!(refreshed.status, 200, "{}", refreshed.text);
    assert_eq!(refreshed.body["expires_in"], 120);
    same_expiry(&refreshed.body);

    world.done().await;
}

/// Outside a realm, `oauth.idTokenTtlSeconds` (one hour) is the ID token
/// lifetime. It does not shrink to the access token.
#[tokio::test(flavor = "multi_thread")]
async fn a_native_id_token_keeps_the_deployment_lifetime() {
    let Some((pool, db)) = isolated_pool("nat_idttl").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = register(&app, &user, web_client(REDIRECT)).await;
    let secret = secret.expect("a confidential client gets a secret");
    let browser = Browser::new(&app);
    let request = Authorize::new(&client_id, REDIRECT).set("scope", "openid");
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    let landing = browser.approve(&consent).await;
    let code = landing.param("code").expect("a code");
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

    let access = decode_jwt(tokens["access_token"].as_str().unwrap()).1;
    let id_token = decode_jwt(tokens["id_token"].as_str().unwrap()).1;
    let access_for = access["exp"].as_i64().unwrap() - access["iat"].as_i64().unwrap();
    let id_for = id_token["exp"].as_i64().unwrap() - id_token["iat"].as_i64().unwrap();
    assert!(
        (500..=700).contains(&access_for),
        "access token lived {access_for}s, not about 10 minutes"
    );
    assert!(
        (3500..=3700).contains(&id_for),
        "ID token lived {id_for}s, not the deployment hour"
    );

    db.cleanup().await;
}

/// The ID token expires at the access token's `exp`.
fn same_expiry(tokens: &Value) {
    let access = decode_jwt(tokens["access_token"].as_str().unwrap()).1;
    let id_token = decode_jwt(tokens["id_token"].as_str().unwrap()).1;
    let access_exp = access["exp"].as_i64().unwrap();
    let id_exp = id_token["exp"].as_i64().unwrap();
    let access_for = access_exp - access["iat"].as_i64().unwrap();
    let id_for = id_exp - id_token["iat"].as_i64().unwrap();
    assert_eq!(
        id_exp, access_exp,
        "ID token lived {id_for}s while the access token lived {access_for}s"
    );
    assert!(
        (100..=140).contains(&access_for),
        "access token lived {access_for}s, not about 120"
    );
}
