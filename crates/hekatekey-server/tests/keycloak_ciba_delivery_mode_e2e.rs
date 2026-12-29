//! Realm `cibaBackchannelTokenDeliveryMode` is the mode when the client
//! names none (`CibaConfig.getBackchannelTokenDeliveryMode`). An absent
//! attribute is `poll`. `ping` needs `client_notification_token`. A client
//! that names its own mode keeps it. `push` and any other realm value are
//! not a supported CIBA policy mode. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::json;
use testing::realm::{world_with, World};
use testing::scim::{send, Resp};

const NOTIFY: &str = "notify-token";

// req: oidc-ciba-realm-delivery-mode
#[tokio::test(flavor = "multi_thread")]
async fn a_realm_delivery_mode_applies_when_the_client_names_none() {
    let Some(world) = world_with("kc_ciba_delivery", json!({ "ciba": { "enabled": true } })).await
    else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let enabled = world
        .set_client(json!({
            "attributes": { "oidc.ciba.grant.enabled": "true" }
        }))
        .await;
    assert_eq!(
        enabled.status, 204,
        "a CIBA client may omit its delivery mode: {}",
        enabled.status
    );

    let poll = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(
        poll.status,
        200,
        "an unset realm mode is poll: {:?}",
        poll.body.get("error")
    );
    assert_eq!(poll.body["expires_in"], 300, "the deployment lifetime");
    assert_eq!(poll.body["interval"], 5, "the deployment interval");

    let ping = world
        .set(json!({
            "attributes": { "cibaBackchannelTokenDeliveryMode": "ping" }
        }))
        .await;
    let idle = ping.header("hekatekey-without-effect").unwrap_or_default();
    assert!(
        !idle.contains("cibaBackchannelTokenDeliveryMode"),
        "ping is applied"
    );

    let needs_token = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(needs_token.status, 400, "ping needs a notification token");
    assert_eq!(needs_token.body["error"], "invalid_request");

    let pinged = bc_authorize(
        &world,
        &[
            ("scope", "openid"),
            ("login_hint", "owner@example.com"),
            ("client_notification_token", NOTIFY),
        ],
    )
    .await;
    assert_eq!(
        pinged.status,
        200,
        "ping with a notification token: {:?}",
        pinged.body.get("error")
    );
    assert_eq!(pinged.body["expires_in"], 300);

    world
        .set_client(json!({
            "attributes": { "ciba.backchannel.token.delivery.mode": "poll" }
        }))
        .await;
    let client_wins = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(
        client_wins.status,
        200,
        "the client's own mode wins: {:?}",
        client_wins.body.get("error")
    );

    world
        .set_client(json!({
            "attributes": { "ciba.backchannel.token.delivery.mode": "" }
        }))
        .await;
    world
        .set(json!({
            "attributes": { "cibaBackchannelTokenDeliveryMode": "push" }
        }))
        .await;
    let unsupported = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(unsupported.status, 400, "push is not a realm CIBA mode");
    assert_eq!(unsupported.body["error"], "invalid_request");
    world.done().await;
}

async fn bc_authorize(world: &World, form: &[(&str, &str)]) -> Resp {
    let path = "/realms/acme/protocol/openid-connect/ext/ciba/auth";
    send(
        reqwest::Client::new()
            .post(world.app.url(path))
            .basic_auth("web", Some("web-secret"))
            .form(form),
    )
    .await
}
