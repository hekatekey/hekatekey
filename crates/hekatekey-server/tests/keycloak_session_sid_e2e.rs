//! One browser sign-in has one `sid`. Keycloak puts the user-session id on
//! the access token, the ID token and the logout token
//! (`TokenManager` sets `sessionState` from `userSession.getId()`).
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use testing::oidc::Browser;
use testing::realm::world;

/// The `sid` claim of a JWT, without the token itself.
fn sid_of(token: &Value) -> String {
    let payload = token.as_str().unwrap().split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap();
    claims["sid"].as_str().unwrap().to_string()
}

// req: keycloak-session-sid
#[tokio::test(flavor = "multi_thread")]
async fn one_sign_in_uses_the_same_sid_on_the_access_token_and_the_id_token() {
    let Some(world) = world("kc_session_sid").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = sid_of(&tokens["access_token"]);
    let id = sid_of(&tokens["id_token"]);
    let session = tokens["session_state"].as_str().unwrap();
    assert!(
        access == id,
        "the access token sid differs from the id token sid"
    );
    assert!(
        access == session,
        "the access token sid differs from session_state"
    );

    let refreshed = world.refresh(&tokens).await;
    assert_eq!(refreshed.status, 200);
    let again = sid_of(&refreshed.body["access_token"]);
    let again_id = sid_of(&refreshed.body["id_token"]);
    assert!(again == id, "a refresh gives the access token another sid");
    assert!(again_id == id, "a refresh gives the id token another sid");
    world.done().await;
}
