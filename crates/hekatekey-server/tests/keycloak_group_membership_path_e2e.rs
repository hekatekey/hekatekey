//! A group-membership mapper that omits `full.path` emits the group name.
//! Keycloak `GroupMembershipMapper.useFullPath` is `"true".equals(...)`,
//! and `create` does not store the key. The admin form's default of true
//! is not applied at issuance.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::{bearer, send};
use reqwest::Method;
use serde_json::{json, Value};

// req: keycloak-group-membership-path
#[tokio::test(flavor = "multi_thread")]
async fn an_omitted_full_path_emits_the_group_name() {
    let Some(world) = world("kc_group_membership_path").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let staff = group(&world, "/groups", json!({ "name": "staff" })).await;
    let editors = group(
        &world,
        &format!("/groups/{staff}/children"),
        json!({ "name": "editors" }),
    )
    .await;
    let stored = world
        .admin(Method::GET, &format!("/groups/{editors}"), Value::Null)
        .await;
    assert_eq!(stored.status, 200, "{}", stored.text);
    assert_eq!(stored.body["path"], "/staff/editors");
    assert_eq!(stored.body["name"], "editors");

    let joined = world
        .admin(
            Method::PUT,
            &format!("/users/{}/groups/{editors}", world.owner.user_id),
            json!({}),
        )
        .await;
    assert_eq!(joined.status, 204, "{}", joined.text);

    let mapper = json!({
        "name": "membership",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-group-membership-mapper",
        "config": {
            "claim.name": "membership",
            "access.token.claim": "true",
            "id.token.claim": "true",
            "userinfo.token.claim": "true",
            "introspection.token.claim": "true"
        }
    });
    let made = world
        .admin(
            Method::POST,
            &format!("/clients/{}/protocol-mappers/models", world.client),
            mapper,
        )
        .await;
    assert_eq!(made.status, 201, "{}", made.text);
    let id = made
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let shown = world
        .admin(
            Method::GET,
            &format!("/clients/{}/protocol-mappers/models/{id}", world.client),
            Value::Null,
        )
        .await;
    assert_eq!(shown.status, 200, "{}", shown.text);
    assert!(
        shown.body["config"].get("full.path").is_none(),
        "the stored mapper keeps the omitted key: {}",
        shown.body
    );

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access_token = tokens["access_token"].as_str().unwrap();
    let access = decode_jwt(access_token).1;
    let id_token = decode_jwt(tokens["id_token"].as_str().unwrap()).1;
    let info = send(
        bearer(access_token).get(
            world
                .app
                .url("/realms/acme/protocol/openid-connect/userinfo"),
        ),
    )
    .await;
    assert_eq!(info.status, 200, "{}", info.text);
    let introspection = send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url("/realms/acme/protocol/openid-connect/token/introspect"),
            )
            .basic_auth("web", Some("web-secret"))
            .form(&[("token", access_token)]),
    )
    .await;
    assert_eq!(introspection.status, 200, "{}", introspection.text);

    let names = json!(["editors"]);
    for (what, claims) in [
        ("access", &access),
        ("id", &id_token),
        ("userinfo", &info.body),
        ("introspection", &introspection.body),
    ] {
        assert_eq!(claims["membership"], names, "{what}");
    }

    world.done().await;
}

async fn group(world: &World, path: &str, body: Value) -> String {
    let created = world.admin(Method::POST, path, body).await;
    assert_eq!(created.status, 201, "{path}: {}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}
