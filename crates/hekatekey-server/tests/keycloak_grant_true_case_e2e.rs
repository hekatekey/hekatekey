//! A client grant switch follows Keycloak `Boolean.parseBoolean`.
//! `OAuth2DeviceConfig.isOAuth2DeviceAuthorizationGrantEnabled` treats
//! `TRUE` as on. `yes` stays off. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::json;
use testing::realm::{world, World};
use testing::scim::{send, Resp};

// req: oidc-grant-true-case
#[tokio::test(flavor = "multi_thread")]
async fn true_in_any_case_enables_the_device_grant() {
    let Some(world) = world("kc_grant_true").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let enabled = world
        .set_client(json!({
            "attributes": { "oauth2.device.authorization.grant.enabled": "TRUE" }
        }))
        .await;
    assert_eq!(enabled.status, 204, "set TRUE: {}", enabled.status);

    let started = device(&world).await;
    assert_eq!(
        started.status, 200,
        "TRUE enables the device grant the way Boolean.parseBoolean does: {}",
        started.text
    );
    assert!(
        started.body["device_code"].as_str().is_some(),
        "the device code is issued"
    );

    let other = world
        .set_client(json!({
            "attributes": { "oauth2.device.authorization.grant.enabled": "yes" }
        }))
        .await;
    assert_eq!(other.status, 204, "set yes: {}", other.status);
    let refused = device(&world).await;
    assert_eq!(refused.status, 400, "yes stays off: {}", refused.text);
    assert_eq!(refused.body["error"], "unauthorized_client");
    world.done().await;
}

async fn device(world: &World) -> Resp {
    let path = "/realms/acme/protocol/openid-connect/auth/device";
    send(
        reqwest::Client::new()
            .post(world.app.url(path))
            .basic_auth("web", Some("web-secret"))
            .form(&[("scope", "openid")]),
    )
    .await
}
