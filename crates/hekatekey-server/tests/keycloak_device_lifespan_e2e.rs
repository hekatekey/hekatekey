//! Per-client device code lifespan and polling interval.
//! `oauth2.device.code.lifespan` and `oauth2.device.polling.interval`
//! override the realm when they are integers inside the same bounds
//! (60 to 3600 seconds, every 1 to 60). Blank, or a value outside those
//! bounds, leaves the realm's. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::realm::{world, World};
use testing::scim::{send, Resp};

// req: oidc-device-lifespan
#[tokio::test(flavor = "multi_thread")]
async fn a_clients_device_lifespan_overrides_the_realms() {
    let Some(world) = world("kc_device_lifespan").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    world
        .set(json!({ "oauth2DeviceCodeLifespan": 300, "oauth2DevicePollingInterval": 7 }))
        .await;
    let grant = json!({ "oauth2.device.authorization.grant.enabled": "true" });
    let set = world.set_client(json!({ "attributes": grant })).await;
    assert_eq!(set.status, 204, "enable the device grant: {}", set.status);

    let realm = start(&world).await;
    assert_eq!(realm.status, 200, "realm device authorization");
    assert_eq!(
        realm.body["interval"], 7,
        "the realm interval applies first"
    );
    about(&realm.body, 300);

    let set = world
        .set_client(json!({
            "attributes": {
                "oauth2.device.code.lifespan": "90",
                "oauth2.device.polling.interval": "3"
            }
        }))
        .await;
    assert_eq!(set.status, 204, "set the client lifetimes: {}", set.status);
    let client = start(&world).await;
    assert_eq!(client.status, 200, "client device authorization");
    assert_eq!(
        client.body["interval"], 3,
        "oauth2.device.polling.interval overrides the realm"
    );
    about(&client.body, 90);
    assert_eq!(
        set.header("hekatekey-without-effect"),
        None,
        "the two attributes take effect"
    );

    let _ = world
        .set_client(json!({
            "attributes": {
                "oauth2.device.code.lifespan": " 120 ",
                "oauth2.device.polling.interval": "4"
            }
        }))
        .await;
    let trimmed = start(&world).await;
    assert_eq!(trimmed.status, 200, "trimmed client lifetimes");
    assert_eq!(
        trimmed.body["interval"], 4,
        "a trimmed interval is the integer"
    );
    about(&trimmed.body, 120);

    let _ = world
        .set_client(json!({
            "attributes": {
                "oauth2.device.code.lifespan": "99999",
                "oauth2.device.polling.interval": "0"
            }
        }))
        .await;
    let bounded = start(&world).await;
    assert_eq!(bounded.status, 200, "out of range falls back");
    assert_eq!(
        bounded.body["interval"], 7,
        "an interval outside 1 to 60 keeps the realm's"
    );
    about(&bounded.body, 300);

    let _ = world
        .set_client(json!({
            "attributes": {
                "oauth2.device.code.lifespan": "90",
                "oauth2.device.polling.interval": "abc"
            }
        }))
        .await;
    let mixed = start(&world).await;
    assert_eq!(mixed.status, 200, "a bad interval falls back");
    assert_eq!(
        mixed.body["interval"], 7,
        "a non-integer interval keeps the realm's"
    );
    about(&mixed.body, 90);

    let _ = world
        .set_client(json!({
            "attributes": {
                "oauth2.device.code.lifespan": "",
                "oauth2.device.polling.interval": ""
            }
        }))
        .await;
    let cleared = start(&world).await;
    assert_eq!(cleared.status, 200, "cleared client lifetimes");
    assert_eq!(
        cleared.body["interval"], 7,
        "a blank interval is the realm's"
    );
    about(&cleared.body, 300);
    world.done().await;
}

fn about(body: &Value, seconds: i64) {
    let value = body["expires_in"].as_i64().unwrap();
    assert!(
        (seconds - 60..=seconds).contains(&value),
        "expires_in {value}, wanted about {seconds}"
    );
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
