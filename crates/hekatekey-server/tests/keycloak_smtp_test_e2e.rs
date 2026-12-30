//! `POST /admin/realms/{realm}/testSMTPConnection` with a JSON map sends
//! Keycloak's English test message to the signed-in admin.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::realm::{world_on, World};
use hekatekey_server::testing::smtp::{Relay, SmtpRelay};
use hekatekey_server::testing::tls::outbound;
use hekatekey_server::testing::{database, spawn_with_routes};
use reqwest::Method;
use serde_json::{json, Value};

const SUBJECT: &str = "Subject: [KEYCLOAK] - SMTP test message";
const BODY: &str = "This is a test message";
const FROM: &str = "id@acme.test";
const USER: &str = "acme";
const PASSWORD: &str = "relay-hunter2";
/// `\0acme\0relay-hunter2`
const AUTH_STORED: &str = "AUTH PLAIN AGFjbWUAcmVsYXktaHVudGVyMg==";
/// `\0acme\0**********`
const AUTH_MASK: &str = "AUTH PLAIN AGFjbWUAKioqKioqKioqKg==";

#[tokio::test(flavor = "multi_thread")]
async fn a_json_smtp_test_reaches_the_signed_in_admin() {
    let Some(db) = database("kc_smtp_test").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let relay = SmtpRelay::start_as(Relay::Tls, &["localhost"]).await;
    let trusted = outbound(&relay.ca_der, &["localhost"]);
    let app = spawn_with_routes(
        &db,
        json!({ "publicUrl": "https://id.example.test" }),
        |state| state.with_outbound(trusted),
        Default::default(),
    )
    .await;
    let world = world_on(app, db.pool(), db).await;

    let sent = test_smtp(
        &world,
        json!({
            "host": "localhost",
            "port": relay.port.to_string(),
            "ssl": "true",
            "from": FROM,
        }),
    )
    .await;
    assert_eq!(sent.status, 204, "{}", sent.text);
    let received = relay.messages();
    assert_eq!(received.len(), 1, "{received:?}");
    for part in [
        SUBJECT,
        BODY,
        "RCPT TO:<owner@example.com>",
        "From: id@acme.test",
    ] {
        assert!(
            received[0].contains(part),
            "{part} missing in {}",
            received[0]
        );
    }

    world
        .set(json!({
            "smtpServer": {
                "host": "localhost",
                "port": relay.port.to_string(),
                "ssl": "true",
                "auth": "true",
                "user": USER,
                "password": PASSWORD,
                "from": FROM,
            }
        }))
        .await;
    let reused = test_smtp(
        &world,
        json!({
            "host": "localhost",
            "port": relay.port.to_string(),
            "ssl": "true",
            "auth": "true",
            "user": USER,
            "password": "**********",
            "from": FROM,
        }),
    )
    .await;
    assert_eq!(reused.status, 204, "{}", reused.text);
    let again = &relay.messages()[1];
    assert!(again.contains(AUTH_STORED), "{again}");
    assert!(!again.contains(AUTH_MASK), "{again}");

    let other = test_smtp(
        &world,
        json!({
            "host": "localhost",
            "port": relay.port.to_string(),
            "ssl": "true",
            "auth": "true",
            "user": USER,
            "password": "**********",
            "from": "other@acme.test",
        }),
    )
    .await;
    assert_eq!(other.status, 204, "{}", other.text);
    let masked = &relay.messages()[2];
    assert!(masked.contains(AUTH_MASK), "{masked}");
    assert!(masked.contains("From: other@acme.test"), "{masked}");

    world.done().await;
}

async fn test_smtp(world: &World, body: Value) -> hekatekey_server::testing::scim::Resp {
    world.admin(Method::POST, "/testSMTPConnection", body).await
}
