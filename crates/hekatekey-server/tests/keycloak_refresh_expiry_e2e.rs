//! A realm that never sets a session idle still wraps its refresh token
//! with Keycloak's default idle of 30 minutes. Keycloak stores that on a
//! new realm (`DefaultExportImportManager`) and `getSsoSessionIdleTimeout`
//! falls back to it when the stored value is not positive. The Admin read
//! of `ssoSessionIdleTimeout` is the same number.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Browser};
use hekatekey_server::testing::realm::world;
use serde_json::Value;

/// Keycloak `Constants.DEFAULT_SESSION_IDLE_TIMEOUT`.
const KEYCLOAK_SESSION_IDLE: i64 = 1800;

fn about(value: i64, seconds: i64) {
    assert!(
        (seconds - 60..=seconds).contains(&value),
        "{value} is not about {seconds}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_fresh_realm_refresh_token_expires_with_the_keycloak_idle() {
    let Some(world) = world("kc_refresh_expiry").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let realm = world.realm().await;
    assert_eq!(
        realm["ssoSessionIdleTimeout"], KEYCLOAK_SESSION_IDLE,
        "an unset realm idle is Keycloak's default, not the deployment's"
    );

    let tokens = world.sign_in(&Browser::new(&world.app), "openid").await;
    let refresh_expires_in = tokens["refresh_expires_in"].as_i64().unwrap();
    about(refresh_expires_in, KEYCLOAK_SESSION_IDLE);

    let refresh = verify_with_jwks(&world.app, tokens["refresh_token"].as_str().unwrap()).await;
    let now = chrono::Utc::now().timestamp();
    let exp = number(&refresh["exp"]);
    about(exp - now, KEYCLOAK_SESSION_IDLE);

    world.done().await;
}

fn number(value: &Value) -> i64 {
    value
        .as_i64()
        .unwrap_or_else(|| value.as_f64().map(|n| n as i64).expect("a numeric claim"))
}
