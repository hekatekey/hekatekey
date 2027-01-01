//! A `clientId` may contain `/`, URNs, or safe `http`/`https` URLs, and the
//! access token names that client in `azp` and `client_id`. Line breaks,
//! spaces, userinfo, and traversal segments stay refused. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::oidc::{decode_jwt, Authorize, Browser, PASSWORD};
use testing::realm::{world, REDIRECT};

const SLASH: &str = "app/name";

#[tokio::test(flavor = "multi_thread")]
async fn a_client_id_may_contain_a_slash_urn_or_safe_url() {
    let Some(world) = world("kc_client_id_charset").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    for bad in ["app\nname", "app name", "app@name", "app/../other"] {
        let broken = world.admin(Method::POST, "/clients", client(bad)).await;
        assert_eq!(
            broken.status, 400,
            "unsafe clientId {bad:?} stays refused: {}",
            broken.text
        );
    }

    for id in [SLASH, "urn:example:client:v1", "https://app.example/client"] {
        let created = world.admin(Method::POST, "/clients", client(id)).await;
        assert_eq!(created.status, 201, "{id}: {}", created.text);
    }

    let browser = Browser::new(&world.app);
    let request = Authorize::new(SLASH, REDIRECT).set("scope", "openid");
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let opened = browser.open(&url).await;
    let landing = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let code = landing.param("code").expect("a code");
    let verifier = request.verifier.clone().unwrap();
    let tokens = world
        .token_as(
            None,
            &[
                ("grant_type", "authorization_code"),
                ("code", &code),
                ("redirect_uri", REDIRECT),
                ("client_id", SLASH),
                ("code_verifier", &verifier),
            ],
        )
        .await;
    assert_eq!(tokens.status, 200, "{}", tokens.text);
    let access = tokens.body["access_token"].as_str().unwrap();
    let (_, claims) = decode_jwt(access);
    assert_eq!(claims["azp"], SLASH, "{claims}");
    assert_eq!(claims["client_id"], SLASH, "{claims}");

    world.done().await;
}

fn client(id: &str) -> Value {
    json!({
        "clientId": id,
        "publicClient": true,
        "standardFlowEnabled": true,
        "redirectUris": [REDIRECT],
    })
}
