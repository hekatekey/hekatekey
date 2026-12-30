//! A refresh token's `scope` keeps granted client scopes whose
//! `include.in.token.scope` is false. Keycloak sets that claim with
//! `getScopeString(true)` on the first refresh token and copies it onto
//! the next one. The access token and the token-response `scope` still
//! omit those names.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Browser};
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::App;
use serde_json::Value;

#[tokio::test(flavor = "multi_thread")]
async fn a_refresh_token_keeps_scopes_left_out_of_the_access_token() {
    let Some(world) = world("kc_refresh_scope").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let first = world.sign_in(&Browser::new(&world.app), "openid").await;
    assert_scope_split(&world.app, &first).await;

    let again = world.refresh(&first).await;
    assert_eq!(again.status, 200, "{}", again.text);
    assert_scope_split(&world.app, &again.body).await;

    world.done().await;
}

/// `roles` is a default client scope with `include.in.token.scope` false.
/// It is on the access token as `client_scopes`, absent from the access
/// `scope` and from the token response, and present on the refresh JWT.
async fn assert_scope_split(app: &App, body: &Value) {
    let access = verify_with_jwks(app, body["access_token"].as_str().unwrap()).await;
    let refresh = verify_with_jwks(app, body["refresh_token"].as_str().unwrap()).await;
    let access_scope = words(&access["scope"]);
    let refresh_scope = words(&refresh["scope"]);
    let hidden = words_of_list(&access["client_scopes"]);

    assert!(
        hidden.iter().any(|name| name == "roles"),
        "roles is applied and left out of the access scope: {access}"
    );
    assert!(
        !access_scope.iter().any(|name| name == "roles"),
        "the access token omits roles: {access_scope:?}"
    );
    assert_eq!(
        body["scope"], access["scope"],
        "the token response scope matches the access token"
    );
    assert!(
        refresh_scope.iter().any(|name| name == "roles"),
        "the refresh token keeps roles: access={access_scope:?} refresh={refresh_scope:?}"
    );
    for name in &hidden {
        assert!(
            refresh_scope.iter().any(|have| have == name),
            "the refresh token keeps {name}: refresh={refresh_scope:?}"
        );
    }
    for name in &access_scope {
        assert!(
            refresh_scope.iter().any(|have| have == name),
            "the refresh token keeps {name} from the access token: refresh={refresh_scope:?}"
        );
    }
}

fn words(scope: &Value) -> Vec<String> {
    scope
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_string)
        .collect()
}

fn words_of_list(list: &Value) -> Vec<String> {
    list.as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}
