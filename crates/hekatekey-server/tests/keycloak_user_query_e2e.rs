//! End-to-end tests for Keycloak Admin API user query filters on
//! `GET /admin/realms/{realm}/users` and `/users/count`:
//! - `q` (attribute query `key:value`, quoted values, fail-closed validation)
//! - `idpAlias` and `idpUserId` (OIDC and SAML providers, unknown alias)
//! - `briefRepresentation`
//! - `createdAfter` and `createdBefore` (ISO-8601 dates and epoch millis)
//! - `search` prefixes (`id:`, `username:`, `email:`)

use hekatekey_identity::broker::ProviderVersion;
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::Stored as _;
use reqwest::Method;
use serde_json::{json, Value};
use uuid::Uuid;

async fn create_user(
    world: &hekatekey_server::testing::realm::World,
    username: &str,
    email: &str,
    attributes: Value,
) -> String {
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": username,
                "email": email,
                "emailVerified": true,
                "enabled": true,
                "attributes": attributes,
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn users_query_filters_attributes_idp_dates_and_brief_representation() {
    let Some(world) = world("kc_user_query").await else {
        return;
    };

    let alice = create_user(
        &world,
        "alice",
        "alice@example.com",
        json!({ "dept": ["engineering"], "region": ["us east"] }),
    )
    .await;
    let bob = create_user(
        &world,
        "bob",
        "bob@example.com",
        json!({ "dept": ["finance"], "region": ["eu"] }),
    )
    .await;
    let alice_id: Uuid = alice.parse().unwrap();
    let bob_id: Uuid = bob.parse().unwrap();
    let org_id: Uuid = world.owner.org.parse().unwrap();

    // Configure an OIDC provider and a SAML provider, then link Alice (OIDC) and Bob (SAML).
    let oidc_res = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "google",
                "displayName": "Google",
                "providerId": "google",
                "enabled": true,
                "config": { "clientId": "g-cid", "clientSecret": "g-sec" }
            }),
        )
        .await;
    assert_eq!(oidc_res.status, 201, "{}", oidc_res.text);

    let cert = rcgen::generate_simple_self_signed(vec!["saml.example.test".into()]).unwrap();
    let cert_b64 = cert_pem_to_base64_body(&cert.cert.pem()).unwrap();
    let saml_res = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "okta-saml",
                "displayName": "Okta SAML",
                "providerId": "saml",
                "enabled": true,
                "config": {
                    "idpEntityId": "https://saml.example.test/okta",
                    "singleSignOnServiceUrl": "https://saml.example.test/okta/sso",
                    "signingCertificate": cert_b64
                }
            }),
        )
        .await;
    assert_eq!(saml_res.status, 201, "{}", saml_res.text);

    let storage = world.db.storage();
    let google = storage
        .identity_providers
        .get_by_alias(org_id, "google")
        .await
        .unwrap()
        .unwrap();
    storage
        .broker_identities
        .link(
            alice_id,
            org_id,
            ProviderVersion {
                id: google.id,
                updated_at: google.updated_at,
            },
            "ext-alice-1",
            Some("alice@gmail.com"),
        )
        .await
        .unwrap()
        .unwrap();
    let okta = storage
        .saml
        .get_provider_by_alias(org_id, "okta-saml")
        .await
        .unwrap()
        .unwrap();
    storage
        .saml_identities
        .link(
            bob_id,
            org_id,
            ProviderVersion {
                id: okta.id,
                updated_at: okta.updated_at,
            },
            "ext-bob-9",
            Some("bob@okta.example"),
        )
        .await
        .unwrap()
        .unwrap();

    // 1. Attribute query `q` with quoted space value + count parity + briefRepresentation.
    let eng = world
        .admin(
            Method::GET,
            "/users?q=dept:engineering%20region:%22us%20east%22",
            Value::Null,
        )
        .await;
    assert_eq!(eng.status, 200, "{}", eng.text);
    let eng_arr = eng.body.as_array().unwrap();
    assert_eq!(eng_arr.len(), 1);
    assert_eq!(eng_arr[0]["id"], alice);
    assert_eq!(eng_arr[0]["attributes"]["dept"], json!(["engineering"]));

    let eng_count = world
        .admin(
            Method::GET,
            "/users/count?q=dept:engineering%20region:%22us%20east%22",
            Value::Null,
        )
        .await;
    assert_eq!(eng_count.status, 200);
    assert_eq!(eng_count.body, json!(1));

    let brief = world
        .admin(
            Method::GET,
            "/users?q=dept:engineering&briefRepresentation=true",
            Value::Null,
        )
        .await;
    assert_eq!(brief.status, 200);
    assert_eq!(brief.body.as_array().unwrap().len(), 1);
    assert_eq!(brief.body[0]["id"], alice);
    assert!(brief.body[0].get("attributes").is_none());

    // Malformed `q` fails closed with 400 (never returns all users).
    for bad in ["dept", "dept:\"unterminated", ":value", "a:b\\"] {
        let resp = world
            .admin(
                Method::GET,
                &format!(
                    "/users?q={}",
                    url::form_urlencoded::byte_serialize(bad.as_bytes()).collect::<String>()
                ),
                Value::Null,
            )
            .await;
        assert_eq!(resp.status, 400, "q={bad}: {}", resp.text);
    }

    // 2. idpAlias and idpUserId across OIDC and SAML.
    let by_oidc = world
        .admin(Method::GET, "/users?idpAlias=google", Value::Null)
        .await;
    assert_eq!(by_oidc.status, 200);
    assert_eq!(by_oidc.body.as_array().unwrap().len(), 1);
    assert_eq!(by_oidc.body[0]["id"], alice);

    let by_saml_both = world
        .admin(
            Method::GET,
            "/users?idpAlias=okta-saml&idpUserId=ext-bob-9",
            Value::Null,
        )
        .await;
    assert_eq!(by_saml_both.status, 200);
    assert_eq!(by_saml_both.body.as_array().unwrap().len(), 1);
    assert_eq!(by_saml_both.body[0]["id"], bob);

    let by_uid_only = world
        .admin(Method::GET, "/users?idpUserId=ext-bob-9", Value::Null)
        .await;
    assert_eq!(by_uid_only.status, 200);
    assert_eq!(by_uid_only.body.as_array().unwrap().len(), 1);
    assert_eq!(by_uid_only.body[0]["id"], bob);

    // Unknown idpAlias or mismatched subject returns empty list (never all users).
    let unknown_idp = world
        .admin(Method::GET, "/users?idpAlias=does-not-exist", Value::Null)
        .await;
    assert_eq!(unknown_idp.status, 200);
    assert_eq!(unknown_idp.body, json!([]));

    let mismatch_idp = world
        .admin(
            Method::GET,
            "/users?idpAlias=google&idpUserId=ext-bob-9",
            Value::Null,
        )
        .await;
    assert_eq!(mismatch_idp.status, 200);
    assert_eq!(mismatch_idp.body, json!([]));

    // 3. createdAfter / createdBefore with ISO-8601 date and epoch milliseconds.
    let alice_ts = eng_arr[0]["createdTimestamp"].as_i64().unwrap();
    let future = world
        .admin(
            Method::GET,
            &format!("/users?createdAfter={}", alice_ts + 86_400_000),
            Value::Null,
        )
        .await;
    assert_eq!(future.status, 200);
    assert_eq!(future.body, json!([]));

    let past = world
        .admin(Method::GET, "/users?createdBefore=2020-01-01", Value::Null)
        .await;
    assert_eq!(past.status, 200);
    assert_eq!(past.body, json!([]));

    let valid_window = world
        .admin(
            Method::GET,
            &format!(
                "/users?createdAfter=2020-01-01&createdBefore={}",
                alice_ts + 86_400_000
            ),
            Value::Null,
        )
        .await;
    assert_eq!(valid_window.status, 200);
    assert!(valid_window.body.as_array().unwrap().len() >= 2);

    // Invalid date fails closed with 400.
    assert_eq!(
        world
            .admin(Method::GET, "/users?createdAfter=not-a-date", Value::Null)
            .await
            .status,
        400
    );
    assert_eq!(
        world
            .admin(Method::GET, "/users?createdBefore=2026-99-99", Value::Null)
            .await
            .status,
        400
    );

    // 4. Keycloak search prefixes `id:`, `username:`, `email:`.
    let by_prefix = world
        .admin(Method::GET, &format!("/users?search=id:{bob}"), Value::Null)
        .await;
    assert_eq!(by_prefix.status, 200);
    assert_eq!(by_prefix.body.as_array().unwrap().len(), 1);
    assert_eq!(by_prefix.body[0]["id"], bob);

    let by_email_prefix = world
        .admin(
            Method::GET,
            "/users?search=email:alice@example.com",
            Value::Null,
        )
        .await;
    assert_eq!(by_email_prefix.status, 200);
    assert_eq!(by_email_prefix.body.as_array().unwrap().len(), 1);
    assert_eq!(by_email_prefix.body[0]["id"], alice);
}
