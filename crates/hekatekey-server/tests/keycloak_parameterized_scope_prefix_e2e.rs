//! Overlapping parameterized scope names. Keycloak binds only the longest
//! prefix of a request: `read:account:victim` is the scope `read:account`
//! with value `victim`, and the shorter scope `read` does not also bind.
//! A request that only the shorter name matches still binds that scope.
//! One request may name both: `read:account:victim` and `read:other` bind
//! `victim` and `other`. A longer scope left out of the token `scope` does
//! not lend its value to the shorter name.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::{verify_with_jwks, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};

use reqwest::Method;
use serde_json::{json, Value};

fn scope(name: &str, kind: &str, claim: &str) -> Value {
    json!({
        "name": name,
        "protocol": "openid-connect",
        "attributes": {
            "is.parameterized.scope": "true",
            "parameterized.scope.type": kind,
            "parameterized.scope.repeatable": "false",
            "include.in.token.scope": "true"
        },
        "protocolMappers": [{
            "name": claim,
            "protocol": "openid-connect",
            "protocolMapper": "oidc-parameterized-scope-mapper",
            "config": {
                "claim.name": claim,
                "jsonType.label": "String",
                "access.token.claim": "true",
                "id.token.claim": "false",
                "userinfo.token.claim": "false",
                "introspection.token.claim": "false"
            }
        }]
    })
}

fn scope_names(claims: &Value) -> Vec<&str> {
    claims["scope"]
        .as_str()
        .unwrap_or("")
        .split(' ')
        .filter(|name| !name.is_empty())
        .collect()
}

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

async fn sign_in(world: &World, scope: &str) -> Value {
    let browser = Browser::new(&world.app);
    let (opened, request) = world.authorize(&browser, scope).await;
    assert!(
        opened.param("error").is_none(),
        "{}",
        opened.param("error").unwrap_or_default()
    );
    let after = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    let landing = if after.param("code").is_some() {
        after
    } else {
        let approved = browser.approve(&after.page()).await;
        assert!(
            approved.param("error").is_none(),
            "{}",
            approved.param("error").unwrap_or_default()
        );
        approved
    };
    let code = landing.param("code").expect("a code");
    let answer = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ])
        .await;
    assert_eq!(answer.status, 200, "{}", error_of(&answer.body));
    assert!(answer.body["access_token"].is_string());
    answer.body
}

// req: keycloak-parameterized-scope-longest-prefix
#[tokio::test(flavor = "multi_thread")]
async fn the_longest_parameterized_scope_prefix_binds() {
    let Some(world) = world("kc_param_prefix").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    for (name, kind, claim) in [
        ("read", "string", "short"),
        ("read:account", "string", "long"),
        ("item", "integer", "item_n"),
        ("item:sku", "string", "item_s"),
        ("count", "string", "count_s"),
        ("count:max", "integer", "count_n"),
    ] {
        let made = world
            .admin(Method::POST, "/client-scopes", scope(name, kind, claim))
            .await;
        assert_eq!(made.status, 201, "{name}: {}", error_of(&made.body));
    }
    let set = world
        .set_client(json!({
            "optionalClientScopes": [
                "read", "read:account", "item", "item:sku", "count", "count:max"
            ]
        }))
        .await;
    assert_eq!(set.status, 204, "{}", error_of(&set.body));

    let tokens = sign_in(&world, "openid read:account:victim").await;
    let access = verify_with_jwks(&world.app, tokens["access_token"].as_str().unwrap()).await;
    assert_eq!(access["long"], json!("victim"), "the longest prefix binds");
    assert!(
        access.get("short").is_none(),
        "a shorter prefix does not bind: {}",
        access["short"]
    );

    let only_short = sign_in(&world, "openid read:other").await;
    let access = verify_with_jwks(&world.app, only_short["access_token"].as_str().unwrap()).await;
    assert_eq!(
        access["short"],
        json!("other"),
        "the shorter scope still binds alone"
    );
    assert!(
        access.get("long").is_none(),
        "the longer scope does not bind"
    );

    let sku = sign_in(&world, "openid item:sku:ab12").await;
    let access = verify_with_jwks(&world.app, sku["access_token"].as_str().unwrap()).await;
    assert_eq!(access["item_s"], json!("ab12"), "the longer string binds");
    assert!(
        access.get("item_n").is_none(),
        "a shorter integer scope does not reject the longer prefix: {}",
        access["item_n"]
    );

    let browser = Browser::new(&world.app);
    let (opened, _) = world.authorize(&browser, "openid count:max:nope").await;
    assert_eq!(
        opened.param("error").as_deref(),
        Some("invalid_scope"),
        "a longer scope that rejects the value is not replaced by a shorter one"
    );

    let both = sign_in(&world, "openid read:account:victim read:other").await;
    let access = verify_with_jwks(&world.app, both["access_token"].as_str().unwrap()).await;
    assert_eq!(
        access["short"],
        json!("other"),
        "a shorter scope keeps only the value it owns"
    );
    assert_eq!(
        access["long"],
        json!("victim"),
        "the longer scope keeps its value in the same request"
    );

    world.done().await;
}

/// `read:account` stays out of the token `scope`. The shorter scope `read`
/// is selected by `read:other` and must not also emit `read:account:victim`.
#[tokio::test(flavor = "multi_thread")]
async fn a_shorter_scope_does_not_copy_a_prefix_left_out_of_the_token() {
    let Some(world) = world("kc_param_prefix_claim").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let mut hidden = scope("read:account", "string", "long");
    hidden["attributes"]["include.in.token.scope"] = json!("false");
    for (name, body) in [
        ("read", scope("read", "string", "short")),
        ("read:account", hidden),
    ] {
        let made = world.admin(Method::POST, "/client-scopes", body).await;
        assert_eq!(made.status, 201, "{name}: {}", error_of(&made.body));
    }
    let set = world
        .set_client(json!({ "optionalClientScopes": ["read", "read:account"] }))
        .await;
    assert_eq!(set.status, 204, "{}", error_of(&set.body));

    let tokens = sign_in(&world, "openid read:other read:account:victim").await;
    let access = verify_with_jwks(&world.app, tokens["access_token"].as_str().unwrap()).await;
    let names = scope_names(&access);
    assert!(
        !names.contains(&"read:account:victim"),
        "a scope left out of the token does not lend its value to a shorter prefix: {}",
        access["scope"]
    );
    assert!(
        names.contains(&"read:other"),
        "the shorter scope still names its own value: {}",
        access["scope"]
    );
    assert_eq!(access["long"], json!("victim"));
    assert_eq!(access["short"], json!("other"));

    world.done().await;
}
