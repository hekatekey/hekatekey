//! Identity-provider mapper records on a realm.
//!
//! Creating a record does not apply it at broker sign-in.
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::Resp;
use reqwest::Method;
use serde_json::{json, Value};

const KINDS: [&str; 8] = [
    "oidc-user-attribute-idp-mapper",
    "hardcoded-attribute-idp-mapper",
    "oidc-hardcoded-role-idp-mapper",
    "oidc-role-idp-mapper",
    "oidc-hardcoded-group-idp-mapper",
    "oidc-advanced-group-idp-mapper",
    "saml-user-attribute-idp-mapper",
    "saml-role-idp-mapper",
];

#[tokio::test]
async fn identity_provider_mapper_records() {
    let Some(world) = world("kc_idp_mappers").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    providers(&world).await;
    catalog(&world).await;
    let id = round_trip(&world).await;
    rejected(&world, &id).await;
    hidden(&world).await;
    world.done().await;
}

async fn providers(world: &World) {
    let google = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "google",
                "providerId": "google",
                "enabled": true,
                "config": { "clientId": "g-cid", "clientSecret": "g-sec" }
            }),
        )
        .await;
    assert_eq!(google.status, 201, "{}", google.text);
    let alpha = world
        .admin(
            Method::POST,
            "/identity-provider/instances",
            json!({
                "alias": "alpha-oidc",
                "providerId": "oidc",
                "enabled": true,
                "config": {
                    "issuer": "https://alpha.example.test",
                    "authorizationUrl": "https://alpha.example.test/authorize",
                    "tokenUrl": "https://alpha.example.test/token",
                    "jwksUrl": "https://alpha.example.test/jwks",
                    "clientId": "alpha-client",
                    "clientSecret": "alpha-secret"
                }
            }),
        )
        .await;
    assert_eq!(alpha.status, 201, "{}", alpha.text);
}

async fn catalog(world: &World) {
    let missing = world
        .admin(
            Method::GET,
            "/identity-provider/instances/missing/mapper-types",
            Value::Null,
        )
        .await;
    assert_eq!(missing.status, 404, "{}", missing.text);
    let types = world
        .admin(
            Method::GET,
            "/identity-provider/instances/google/mapper-types",
            Value::Null,
        )
        .await;
    assert_eq!(types.status, 200, "{}", types.text);
    let map = types.body.as_object().unwrap();
    assert_eq!(map.len(), KINDS.len());
    for kind in KINDS {
        assert!(map.contains_key(kind), "{kind}");
        assert!(map[kind].get("properties").is_none(), "{kind}");
    }
    assert_eq!(
        map["oidc-user-attribute-idp-mapper"]["name"],
        "Attribute Importer"
    );
    let listed = world
        .admin(
            Method::GET,
            "/identity-provider/instances/missing/mappers",
            Value::Null,
        )
        .await;
    assert_eq!(listed.status, 404, "{}", listed.text);
}

async fn round_trip(world: &World) -> String {
    let made = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({
                "name": "email",
                "identityProviderMapper": "oidc-user-attribute-idp-mapper",
                "config": { "claim": "email", "user.attribute": "email" }
            }),
        )
        .await;
    let id = created(&made);
    assert!(made
        .header("location")
        .unwrap()
        .ends_with(&format!("/mappers/{id}")));
    assert_eq!(made.body["identityProviderAlias"], "google");
    assert_eq!(made.body["config"]["claim"], "email");
    let one = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(one.status, 200, "{}", one.text);
    assert_eq!(one.body["name"], "email");
    let titled = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({
                "name": "Email",
                "identityProviderAlias": "GOOGLE",
                "identityProviderMapper": "saml-role-idp-mapper"
            }),
        )
        .await;
    assert_eq!(titled.status, 201, "{}", titled.text);
    assert_eq!(titled.body["identityProviderAlias"], "google");
    assert_eq!(titled.body["config"], json!({}));
    let listed = world
        .admin(
            Method::GET,
            "/identity-provider/instances/google/mappers",
            Value::Null,
        )
        .await;
    assert_eq!(listed.body.as_array().unwrap().len(), 2, "{}", listed.text);
    let updated = world
        .admin(
            Method::PUT,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            json!({ "name": "mail", "config": { "claim": "mail" } }),
        )
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);
    let read = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(read.body["name"], "mail");
    assert_eq!(read.body["config"]["claim"], "mail");
    let removed = world
        .admin(
            Method::DELETE,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(removed.status, 204, "{}", removed.text);
    let gone = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{id}"),
            Value::Null,
        )
        .await;
    assert_eq!(gone.status, 404, "{}", gone.text);
    id
}

async fn rejected(world: &World, removed: &str) {
    let duplicate = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({ "name": "Email", "identityProviderMapper": "oidc-role-idp-mapper" }),
        )
        .await;
    assert_eq!(duplicate.status, 409, "{}", duplicate.text);
    let elsewhere = world
        .admin(
            Method::POST,
            "/identity-provider/instances/alpha-oidc/mappers",
            json!({ "name": "Email", "identityProviderMapper": "oidc-role-idp-mapper" }),
        )
        .await;
    let other = created(&elsewhere);
    let crossed = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{other}"),
            Value::Null,
        )
        .await;
    assert_eq!(crossed.status, 404, "{}", crossed.text);
    let unknown = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({ "name": "nope", "identityProviderMapper": "nope" }),
        )
        .await;
    assert_eq!(unknown.status, 400, "{}", unknown.text);
    let empty = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({ "name": "", "identityProviderMapper": "oidc-role-idp-mapper" }),
        )
        .await;
    assert_eq!(empty.status, 400, "{}", empty.text);
    let mismatched = world
        .admin(
            Method::POST,
            "/identity-provider/instances/google/mappers",
            json!({
                "name": "elsewhere",
                "identityProviderAlias": "alpha-oidc",
                "identityProviderMapper": "oidc-role-idp-mapper"
            }),
        )
        .await;
    assert_eq!(mismatched.status, 400, "{}", mismatched.text);
    let stale = world
        .admin(
            Method::GET,
            &format!("/identity-provider/instances/google/mappers/{removed}"),
            Value::Null,
        )
        .await;
    assert_eq!(stale.status, 404, "{}", stale.text);
}

async fn hidden(world: &World) {
    let realm = world.realm().await;
    assert!(realm.get("_hkIdpMappers").is_none());
    let exported = world
        .admin(Method::POST, "/partial-export", json!({}))
        .await;
    assert_eq!(exported.status, 200, "{}", exported.text);
    assert!(
        exported.body.get("_hkIdpMappers").is_none(),
        "{}",
        exported.text
    );
}

fn created(resp: &Resp) -> String {
    assert_eq!(resp.status, 201, "{}", resp.text);
    resp.header("location")
        .expect("location")
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}
