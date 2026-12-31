//! A realm client uses the JWT authorization grant only when
//! `oauth2.jwt.authorization.grant.enabled` is the word `true`
//! (`OIDCAdvancedConfigWrapper.getJWTAuthorizationGrantEnabled`).
//! The organization's trusted issuers still accept the assertion.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use chrono::Utc;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_server::testing;
use serde_json::json;
use testing::realm::{world, World};
use testing::scim::Resp;
use uuid::Uuid;

const GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const ISSUER: &str = "https://idp.example";

// req: oidc-jwt-authorization-grant-enabled
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_client_uses_the_jwt_grant_only_when_enabled() {
    let Some(world) = world("kc_jwt_grant").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let created = world
        .admin(
            reqwest::Method::POST,
            "/users",
            json!({
                "username": "ada",
                "email": "ada@example.com",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": "correct horse battery staple" }]
            }),
        )
        .await;
    assert_eq!(created.status, 201, "the member was not created");

    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    hekatekey_postgres::PgSettingsStore::new(world.pool.clone())
        .put(
            hekatekey_postgres::SettingsScope::Organization(world.owner.org.parse().unwrap()),
            &json!({
                "jwtBearerIssuers": [{
                    "issuer": ISSUER,
                    "jwks": { "keys": [key.public_jwk("idp").unwrap()] }
                }]
            }),
            None,
        )
        .await
        .unwrap();
    world.app.state.reload_settings().await.unwrap();

    let off = grant(&world, &key).await;
    assert_eq!(off.status, 400);
    assert_eq!(off.body["error"], "unauthorized_client");

    let enabled = world
        .set_client(json!({
            "attributes": { "oauth2.jwt.authorization.grant.enabled": "true" }
        }))
        .await;
    assert_eq!(
        enabled.status, 204,
        "enabling the grant: {}",
        enabled.status
    );
    let on = grant(&world, &key).await;
    assert_eq!(
        on.status, 200,
        "the enabled jwt authorization grant is refused"
    );
    assert!(on.body["access_token"].is_string());
    assert!(on.body.get("refresh_token").is_none());

    let disabled = world
        .set_client(json!({
            "attributes": { "oauth2.jwt.authorization.grant.enabled": "false" }
        }))
        .await;
    assert_eq!(
        disabled.status, 204,
        "disabling the grant: {}",
        disabled.status
    );
    let again = grant(&world, &key).await;
    assert_eq!(again.status, 400);
    assert_eq!(again.body["error"], "unauthorized_client");
}

async fn grant(world: &World, key: &JwsSigningKey) -> Resp {
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": ISSUER,
        "sub": "ada-idp",
        "aud": format!(
            "{}/realms/acme",
            world.app.base.trim_end_matches('/')
        ),
        "iat": now,
        "exp": now + 120,
        "jti": Uuid::new_v4().to_string(),
        "email": "ada@example.com",
        "email_verified": true
    });
    let assertion = key.sign(&json!({ "kid": "idp" }), &claims).unwrap();
    world
        .token(&[("grant_type", GRANT), ("assertion", &assertion)])
        .await
}
