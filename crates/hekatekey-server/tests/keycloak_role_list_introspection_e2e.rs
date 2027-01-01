//! Keycloak `transformIntrospectionToken` receives an `AccessToken`, so
//! `realm_access.roles` goes through `Access.addRole` and stays a set.
//! A custom role list still uses `addAll` and writes a role again.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{decode_jwt, Browser};
use hekatekey_server::testing::realm::world;
use hekatekey_server::testing::scim::send;
use reqwest::Method;
use serde_json::{json, Value};

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .cloned()
        .unwrap_or_default()
        .iter()
        .filter_map(|item| item.as_str().map(str::to_string))
        .collect()
}

fn once(roles: &[String], unique: &[String], label: &str) {
    assert_eq!(
        roles.len(),
        unique.len(),
        "{label} keeps realm_access.roles as a set: {roles:?}"
    );
    for role in unique {
        let copies = roles.iter().filter(|item| item == &role).count();
        assert_eq!(copies, 1, "{role} appears once on {label}: {roles:?}");
    }
}

// req: oidc-role-list-introspection
#[tokio::test(flavor = "multi_thread")]
async fn introspection_keeps_realm_roles_a_set() {
    let Some(world) = world("kc_role_intro").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let mappers = [
        ("realm-roles-again", "realm_access.roles"),
        ("realm-ranks", "ranks"),
        ("realm-ranks-again", "ranks"),
    ];
    for (name, claim) in mappers {
        let created = world
            .admin(
                Method::POST,
                &format!("/clients/{}/protocol-mappers/models", world.client),
                json!({
                    "name": name,
                    "protocol": "openid-connect",
                    "protocolMapper": "oidc-usermodel-realm-role-mapper",
                    "config": {
                        "claim.name": claim,
                        "jsonType.label": "String",
                        "access.token.claim": "true",
                        "multivalued": "true"
                    }
                }),
            )
            .await;
        assert_eq!(created.status, 201, "creating {name}: {}", created.text);
    }

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let access = tokens["access_token"].as_str().unwrap_or_default();
    let claims = decode_jwt(access).1;
    let realm = strings(&claims["realm_access"]["roles"]);
    let mut unique = realm.clone();
    unique.sort();
    unique.dedup();
    assert!(
        unique.len() > 1,
        "more than one realm role, so a repeated list is longer than one copy: {claims}"
    );
    once(&realm, &unique, "the access token");

    let ranks = strings(claims.get("ranks").unwrap_or(&Value::Null));
    assert_eq!(
        ranks.len(),
        unique.len() * 2,
        "a custom role list still writes each role again on the access token: {ranks:?}"
    );

    let body = send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url("/realms/acme/protocol/openid-connect/token/introspect"),
            )
            .basic_auth("web", Some("web-secret"))
            .form(&[("token", access)]),
    )
    .await;
    assert_eq!(body.status, 200, "introspect: {}", body.text);
    let seen = strings(&body.body["realm_access"]["roles"]);
    once(&seen, &unique, "introspection");

    let intro_ranks = strings(body.body.get("ranks").unwrap_or(&Value::Null));
    assert_eq!(
        intro_ranks.len(),
        unique.len() * 2,
        "a custom role list still writes each role again on introspection: {intro_ranks:?}"
    );
    for role in &unique {
        let copies = intro_ranks.iter().filter(|item| item == &role).count();
        assert_eq!(
            copies, 2,
            "{role} is written again on the custom introspection claim: {intro_ranks:?}"
        );
    }

    world.done().await;
}
