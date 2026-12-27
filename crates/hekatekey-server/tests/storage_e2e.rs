//! The server over a `Storage` alone, as it runs on a backend that is not
//! PostgreSQL: `HekatekeyState` holds only storage port traits, never a raw
//! `PgPool`.

use hekatekey_identity::seal::RootKey;
use hekatekey_identity::storage::SettingsScope;
use hekatekey_server::testing::{database, empty_database, serve, spawn, Stored as _};
use hekatekey_server::HekatekeyState;
use serde_json::{json, Value};

#[tokio::test]
async fn a_state_built_from_storage_serves_accounts_and_tokens_without_a_pool() {
    let Some(db) = database("storage").await else {
        return;
    };
    // Writes the settings; the server under test is the second one.
    spawn(&db, json!({ "signup": "first-account-only" })).await;

    let refresh = std::time::Duration::ZERO;
    let state = HekatekeyState::with_storage(db.storage()).with_settings_refresh(refresh);
    state.diagnostics().ping().await.unwrap();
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

    db.cleanup().await;
}

#[tokio::test]
async fn keycloak_routes_exist_only_when_the_storage_has_them() {
    let Some(db) = database("storage_keycloak").await else {
        return;
    };
    spawn(&db, json!({})).await;
    for with_keycloak in [true, false] {
        let mut storage = db.storage();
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
    db.cleanup().await;
}

/// The tests rely on these to say that something is *not* stored.
#[tokio::test]
async fn the_test_database_finds_what_is_stored() {
    let Some(db) = empty_database("storage_found").await else {
        return;
    };
    let storage = db.storage();
    assert!(db.is_untouched().await);
    storage.installer.migrate().await.unwrap();
    assert!(db.is_untouched().await, "a schema is no record");
    assert!(!db.holds_text("needle").await);

    let settings = json!({ "nested": { "field": "a needle in it" } });
    let settings = storage.settings.put(SettingsScope::Global, &settings, None);
    settings.await.unwrap();
    assert!(!db.is_untouched().await);
    assert!(db.holds_text("needle").await, "as text");
    assert!(!db.holds_text("pin").await);
    let asset = storage
        .ui
        .create_asset("global", "logo", "image/png", "0", b"a pin", None);
    asset.await.unwrap();
    assert!(db.holds_text("pin").await, "as bytes");
    db.cleanup().await;
}
