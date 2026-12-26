//! One resource registry (RFC 8707) for every grant: resources registered
//! globally or for one organization, honoured by client_credentials (OAuth
//! clients and API keys), the authorization-code grant, token exchange,
//! agents and API-key token settings; published (the global ones) as
//! `protected_resources`; and the old `tokens.resources` setting moved
//! into it by the migration. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oauth::{call, claims_of, create_api_key, secret_of, token_request};
use testing::oidc::{register, signup, User};
use testing::{isolated_pool, spawn, App};

const GLOBAL: &str = "https://global-api.example.test";
const ACME: &str = "https://acme-api.example.test";

/// Register `resource` for the current organization of `user`.
async fn org_resource(app: &App, user: &User, resource: &str) {
    let (status, _, body) = call(
        user.api
            .post(app.url("/organizations/current/resources"))
            .json(&json!({ "resource": resource, "name": "Acme API" })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
}

async fn service_client(app: &App, user: &User) -> (String, String) {
    let (id, secret) = register(
        app,
        user,
        json!({ "client_name": "Service", "grant_types": ["client_credentials"],
                "response_types": [], "scope": "reports:read" }),
    )
    .await;
    (id, secret.unwrap())
}

// req: rfc8707-2-a, rfc8707-2-b, rfc8707-2-e
#[tokio::test(flavor = "multi_thread")]
async fn every_grant_uses_the_one_registry() {
    let Some((pool, db)) = isolated_pool("registry_grants").await else {
        return;
    };
    let app = spawn(&pool, json!({ "tokens": { "resources": [GLOBAL] } })).await;
    let acme = signup(&app, "ada@acme.test", "Acme").await;
    let globex = signup(&app, "hank@globex.test", "Globex").await;
    org_resource(&app, &acme, ACME).await;

    // client_credentials of an OAuth client: the global resource and its
    // own organization's, not another organization's.
    let (acme_id, acme_secret) = service_client(&app, &acme).await;
    let (globex_id, globex_secret) = service_client(&app, &globex).await;
    for (resource, (id, secret), ok) in [
        (GLOBAL, (&acme_id, &acme_secret), true),
        (ACME, (&acme_id, &acme_secret), true),
        (GLOBAL, (&globex_id, &globex_secret), true),
        (ACME, (&globex_id, &globex_secret), false),
        (
            "https://unknown.example.test",
            (&acme_id, &acme_secret),
            false,
        ),
    ] {
        let (status, _, body) = token_request(
            &app,
            &[("grant_type", "client_credentials"), ("resource", resource)],
            Some((id, secret)),
            None,
        )
        .await;
        if ok {
            assert_eq!(status, 200, "{resource}: {body}");
            assert_eq!(
                claims_of(body["access_token"].as_str().unwrap())["aud"],
                resource
            );
        } else {
            assert_eq!(
                (status, body["error"].as_str()),
                (400, Some("invalid_target")),
                "{resource}: {body}"
            );
        }
    }

    // An API key's client_credentials follows the same registry.
    let (key_id, key) = create_api_key(&app, &acme.api, json!(["reports:read"])).await;
    let secret = secret_of(&key);
    let (status, _, body) = token_request(
        &app,
        &[("grant_type", "client_credentials"), ("resource", ACME)],
        Some((&key_id, &secret)),
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let acme_token = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(claims_of(&acme_token)["aud"], ACME);
    let (key2_id, key2) = create_api_key(&app, &globex.api, json!(["reports:read"])).await;
    let (status, _, body) = token_request(
        &app,
        &[("grant_type", "client_credentials"), ("resource", ACME)],
        Some((&key2_id, &secret_of(&key2))),
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );

    // Token exchange narrows to a registered resource of the subject's
    // organization.
    let (status, _, body) = token_request(
        &app,
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", &acme_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("resource", GLOBAL),
        ],
        Some((&key_id, &secret)),
        None,
    )
    .await;
    // A token for ACME cannot be widened to GLOBAL, but the target is known.
    assert_eq!(body["error"], "invalid_target", "{status} {body}");

    // API-key token settings and agents name registered resources only.
    let (status, _, _) = call(
        acme.api
            .put(app.url(&format!(
                "/organizations/current/api-keys/{key_id}/token-settings"
            )))
            .json(&json!({ "resource": ACME })),
    )
    .await;
    assert_eq!(status, 200);
    let (status, _, _) = call(
        globex
            .api
            .put(app.url(&format!(
                "/organizations/current/api-keys/{key2_id}/token-settings"
            )))
            .json(&json!({ "resource": ACME })),
    )
    .await;
    assert_eq!(status, 400);
    let key = testing::oauth::DpopKey::generate();
    let (status, _, body) = call(
        globex
            .api
            .post(app.url("/organizations/current/agents"))
            .json(&json!({ "name": "bot", "jwks": key.jwks(), "resources": [ACME] })),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    let (status, _, body) = call(
        acme.api
            .post(app.url("/organizations/current/agents"))
            .json(&json!({ "name": "bot", "jwks": key.jwks(), "resources": [ACME] })),
    )
    .await;
    assert_eq!(status, 201, "{body}");

    // The metadata lists the global registrations only.
    let (_, _, metadata) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(metadata["protected_resources"], json!([GLOBAL]));
    db.cleanup().await;
}

// req: rfc8707-2-a
#[tokio::test(flavor = "multi_thread")]
async fn the_old_resources_setting_moves_into_the_registry() {
    let Some((pool, db)) = isolated_pool("registry_migration").await else {
        return;
    };
    // A document written before the registry existed.
    sqlx::query(
        "INSERT INTO hekatekey_settings (id, document) VALUES ('global', $1) \
         ON CONFLICT (id) DO UPDATE SET document = $1",
    )
    .bind(json!({
        "issuer": "https://id.example.test",
        "tokens": { "accessTokenTtlSeconds": 300, "resources": [GLOBAL, "http://127.0.0.1:9000/mcp"] }
    }))
    .execute(&pool)
    .await
    .unwrap();
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    hekatekey_postgres::schema::migrate(&pool).await.unwrap();
    let rows: Vec<(String, Option<uuid::Uuid>)> =
        sqlx::query_as("SELECT resource, org_id FROM hekatekey_resources ORDER BY resource")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        rows,
        vec![
            ("http://127.0.0.1:9000/mcp".to_string(), None),
            (GLOBAL.to_string(), None)
        ]
    );
    let (document,): (Value,) =
        sqlx::query_as("SELECT document FROM hekatekey_settings WHERE id = 'global'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(document["tokens"].get("resources").is_none(), "{document}");
    assert_eq!(document["tokens"]["accessTokenTtlSeconds"], 300);
    // The migrated document parses, and the server serves the resources.
    hekatekey_server::settings::parse_global(&document).unwrap();
    db.cleanup().await;
}

// req: rfc8707-2-e
#[tokio::test(flavor = "multi_thread")]
async fn operators_and_owners_manage_the_registry() {
    let Some((pool, db)) = isolated_pool("registry_admin").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let acme = signup(&app, "ada@acme.test", "Acme").await;
    testing::oidc::make_operator(&app, &acme).await;
    // Operators: global entries (and any organization's).
    let (status, _, body) = call(
        acme.api
            .post(app.url("/admin/resources"))
            .json(&json!({ "resource": GLOBAL, "name": "Global API" })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    assert!(body["organizationId"].is_null());
    // Validation: https (http on loopback only), no fragment.
    for bad in [
        "http://api.example.test",
        "https://api.example.test/#x",
        "relative",
    ] {
        let (status, _, _) = call(
            acme.api
                .post(app.url("/organizations/current/resources"))
                .json(&json!({ "resource": bad, "name": "x" })),
        )
        .await;
        assert_eq!(status, 400, "{bad}");
    }
    org_resource(&app, &acme, "http://127.0.0.1:9000/mcp").await;
    let (_, _, list) = call(acme.api.get(app.url("/organizations/current/resources"))).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    let (_, _, globals) = call(acme.api.get(app.url("/admin/resources"))).await;
    assert_eq!(globals.as_array().unwrap().len(), 1);
    // Owners and admins unregister their organization's.
    let (status, _, _) = call(acme.api.delete(app.url(&format!(
        "/organizations/current/resources?resource={}",
        "http%3A%2F%2F127.0.0.1%3A9000%2Fmcp"
    ))))
    .await;
    assert_eq!(status, 204);
    let (_, _, metadata) =
        call(reqwest::Client::new().get(app.url("/.well-known/openid-configuration"))).await;
    assert_eq!(metadata["protected_resources"], json!([GLOBAL]));
    db.cleanup().await;
}
