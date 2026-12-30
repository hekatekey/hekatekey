//! Keycloak accepts a `clientId` that contains `/`, `@` or a space, and the
//! access token names that client in `azp` and `client_id`. A line break
//! stays refused. An `http` or `https` URL stays refused: it is still a
//! metadata document, not a registered id. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::oidc::{decode_jwt, Authorize, Browser, PASSWORD};
use testing::realm::{world, REDIRECT};

const SLASH: &str = "app/name";

#[tokio::test(flavor = "multi_thread")]
async fn a_client_id_may_contain_a_slash_an_at_sign_or_a_space() {
    let Some(world) = world("kc_client_id_charset").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let broken = world
        .admin(Method::POST, "/clients", client("app\nname"))
        .await;
    assert_eq!(
        broken.status, 400,
        "a line break stays refused: {}",
        broken.text
    );
    let document = world
        .admin(
            Method::POST,
            "/clients",
            client("https://app.example/client"),
        )
        .await;
    assert_eq!(
        document.status, 400,
        "an https client id stays a metadata document: {}",
        document.text
    );

    for id in [SLASH, "app@name", "app name"] {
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
