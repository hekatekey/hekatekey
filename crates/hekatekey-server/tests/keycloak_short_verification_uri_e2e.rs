//! Realm attribute `shortVerificationUri` replaces the device verification
//! URI. An https URL, or http on a loopback host, with no userinfo and no
//! fragment, is `verification_uri`. `verification_uri_complete` adds
//! `user_code` and keeps a query the URI already has. Blank leaves
//! `{issuer}/device`. `javascript:` and public http are refused on the
//! realm update, and the URI already stored stays. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use reqwest::Method;
use serde_json::{json, Value};
use testing::realm::{world, World};
use testing::scim::{send, Resp};

const CUSTOM: &str = "https://verify.example.test/device";
const QUERIED: &str = "https://verify.example.test/device?from=realm";
const LOOPBACK: &str = "http://127.0.0.1:9/device";

// req: keycloak-short-verification-uri
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_short_verification_uri_is_the_device_verification_uri() {
    let Some(world) = world("kc_short_verification").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    enable_device(&world).await;

    let set = world
        .set(json!({ "attributes": { "shortVerificationUri": CUSTOM } }))
        .await;
    assert_eq!(
        set.header("hekatekey-without-effect"),
        None,
        "a verification URI takes effect"
    );
    let started = start(&world).await;
    assert_eq!(started.status, 200, "device authorization");
    assert_eq!(started.body["verification_uri"], CUSTOM);
    let code = user_code(&started.body);
    assert_eq!(
        started.body["verification_uri_complete"],
        format!("{CUSTOM}?user_code={code}")
    );

    let _ = world
        .set(json!({ "attributes": { "shortVerificationUri": QUERIED } }))
        .await;
    let queried = start(&world).await;
    assert_eq!(queried.status, 200, "device authorization with a query");
    assert_eq!(queried.body["verification_uri"], QUERIED);
    let code = user_code(&queried.body);
    assert_eq!(
        queried.body["verification_uri_complete"],
        format!("{QUERIED}&user_code={code}")
    );

    let _ = world
        .set(json!({ "attributes": { "shortVerificationUri": "  " } }))
        .await;
    let blank = start(&world).await;
    assert_eq!(blank.status, 200, "a blank verification URI");
    let default = format!("{}/realms/acme/device", world.app.base);
    assert_eq!(blank.body["verification_uri"], default);
    let code = user_code(&blank.body);
    assert_eq!(
        blank.body["verification_uri_complete"],
        format!("{default}?user_code={code}")
    );

    let _ = world
        .set(json!({ "attributes": { "shortVerificationUri": LOOPBACK } }))
        .await;
    let loopback = start(&world).await;
    assert_eq!(loopback.status, 200, "a loopback verification URI");
    assert_eq!(loopback.body["verification_uri"], LOOPBACK);
    let code = user_code(&loopback.body);
    assert_eq!(
        loopback.body["verification_uri_complete"],
        format!("{LOOPBACK}?user_code={code}")
    );
    world.done().await;
}

// req: keycloak-short-verification-uri
#[tokio::test(flavor = "multi_thread")]
async fn an_unsafe_short_verification_uri_is_refused() {
    let Some(world) = world("kc_short_verification_refused").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    enable_device(&world).await;
    let _ = world
        .set(json!({ "attributes": { "shortVerificationUri": CUSTOM } }))
        .await;

    for raw in [
        "javascript:alert(1)",
        "http://verify.example.test/device",
        "https://user:pass@verify.example.test/device",
        "https://verify.example.test/device#code",
    ] {
        let refused = world
            .admin(
                Method::PUT,
                "",
                json!({ "attributes": { "shortVerificationUri": raw } }),
            )
            .await;
        assert_eq!(refused.status, 400, "refused shortVerificationUri");
        let error = refused.body["error"].as_str().unwrap_or("");
        assert!(
            error.contains("shortVerificationUri"),
            "the error names the attribute"
        );
    }

    let started = start(&world).await;
    assert_eq!(started.status, 200, "device authorization after a refusal");
    assert_eq!(started.body["verification_uri"], CUSTOM);
    world.done().await;
}

async fn enable_device(world: &World) {
    let set = world
        .set_client(json!({
            "attributes": { "oauth2.device.authorization.grant.enabled": "true" }
        }))
        .await;
    assert_eq!(set.status, 204, "enable the device grant");
}

fn user_code(body: &Value) -> &str {
    body["user_code"].as_str().expect("user_code")
}

async fn start(world: &World) -> Resp {
    let path = "/realms/acme/protocol/openid-connect/auth/device";
    send(
        reqwest::Client::new()
            .post(world.app.url(path))
            .basic_auth("web", Some("web-secret"))
            .form(&[("scope", "openid")]),
    )
    .await
}
