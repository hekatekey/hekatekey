//! The server over a `Storage` alone, as it runs on a backend that is not
//! PostgreSQL: `HekatekeyState::with_storage` has no pool to fall back on,
//! so a route that still needs one fails here.

use std::panic::{catch_unwind, AssertUnwindSafe};

use hekatekey_identity::seal::RootKey;
use hekatekey_server::testing::{isolated_pool, serve, spawn};
use hekatekey_server::HekatekeyState;
use serde_json::{json, Value};

#[tokio::test]
async fn a_state_built_from_storage_serves_accounts_and_tokens_without_a_pool() {
    let Some((pool, db)) = isolated_pool("storage").await else {
        return;
    };
    // Writes the settings; the server under test is the second one.
    spawn(&pool, json!({ "signup": "first-account-only" })).await;

    let refresh = std::time::Duration::ZERO;
    let state = HekatekeyState::with_storage(hekatekey_postgres::storage(pool.clone()))
        .with_settings_refresh(refresh);
    assert!(state.postgres_pool().is_none());
    assert!(catch_unwind(AssertUnwindSafe(|| state.pool().clone())).is_err());
    state.install_root_key(&RootKey::generate());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = serve(state, listener, base);
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let signup = |email: &str| {
        client
            .post(format!("{}/auth/signup", app.base))
            .json(&json!({
                "email": email,
                "password": "correct horse battery staple",
                "organizationName": "Storage",
            }))
            .send()
    };
    let created = signup("ada@example.com").await.unwrap();
    assert_eq!(created.status(), 201, "{}", created.text().await.unwrap());
    let refused = reqwest::Client::new()
        .post(format!("{}/auth/signup", app.base))
        .json(&json!({
            "email": "eve@example.com",
            "password": "correct horse battery staple",
            "organizationName": "Second",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);

    let me: Value = client
        .get(format!("{}/auth/me", app.base))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(me["user"]["email"], "ada@example.com", "{me}");

    pool.close().await;
    db.cleanup().await;
}

#[tokio::test]
async fn keycloak_routes_exist_only_when_the_storage_has_them() {
    let Some((pool, db)) = isolated_pool("storage_keycloak").await else {
        return;
    };
    spawn(&pool, json!({})).await;
    for with_keycloak in [true, false] {
        let mut storage = hekatekey_postgres::storage(pool.clone());
        if !with_keycloak {
            storage.keycloak = None;
        }
        let state = HekatekeyState::with_storage(storage);
        state.install_root_key(&RootKey::generate());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = serve(state, listener, base);
        let get = |path: &'static str| reqwest::get(format!("{}{path}", app.base));

        let admin = get("/admin/realms").await.unwrap().status();
        assert_eq!(admin, if with_keycloak { 401 } else { 404 });
        assert_eq!(get("/realms/none").await.unwrap().status(), 404);
        assert_eq!(get("/auth/me").await.unwrap().status(), 401);
    }
    pool.close().await;
    db.cleanup().await;
}
