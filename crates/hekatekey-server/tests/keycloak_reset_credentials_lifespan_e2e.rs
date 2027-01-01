//! Keycloak's `actionTokenGeneratedByUserLifespan.reset-credentials` is how
//! long the password-reset link the user asks for lasts. An empty value uses
//! `actionTokenGeneratedByUserLifespan`. A link an administrator sends stays
//! on `actionTokenGeneratedByAdminLifespan`.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::cell::Cell;

use chrono::Duration;
use hekatekey_server::testing::realm::world_with;
use hekatekey_server::testing::scim::send;
use hekatekey_server::testing::Record;
use reqwest::Method;
use serde_json::{json, Value};

const RESET: &str = "actionTokenGeneratedByUserLifespan.reset-credentials";
const OTHER: &str = "actionTokenGeneratedByUserLifespan.verify-email";

#[tokio::test(flavor = "multi_thread")]
async fn the_reset_link_a_user_asks_for_lasts_as_the_action_says() {
    let Some(world) = world_with(
        "kc_rst_act",
        json!({ "publicUrl": "http://id.example.test" }),
    )
    .await
    else {
        return;
    };
    let set = world
        .set(json!({
            "actionTokenGeneratedByUserLifespan": 3600,
            "actionTokenGeneratedByAdminLifespan": 40_000,
            "attributes": { RESET: "120" },
        }))
        .await;
    assert_eq!(set.header("hekatekey-without-effect"), None);
    let realm = world.realm().await;
    assert_eq!(realm["actionTokenGeneratedByUserLifespan"], 3600);
    assert_eq!(realm["attributes"][RESET], "120");

    let seen = Cell::new(0usize);
    let sent = |most: i64| {
        let (world, seen) = (&world, &seen);
        async move {
            let mut links = Vec::new();
            for _ in 0..200 {
                links = world.db.lifetimes(Record::PasswordResets).await;
                if links.len() > seen.get() {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            assert_eq!(links.len(), seen.get() + 1);
            let seconds = links[0].num_seconds();
            assert!((most - 60..=most).contains(&seconds), "{most}: {seconds}");
            seen.set(links.len());
            world
                .db
                .age(Record::PasswordResets, Duration::days(1))
                .await;
        }
    };
    let forgot = |body: Value| {
        let request = reqwest::Client::new().post(world.app.url("/auth/password/forgot"));
        send(request.json(&body))
    };
    let email = "owner@example.com";
    let named = json!({ "email": email, "organizationId": world.owner.org });
    assert_eq!(forgot(named.clone()).await.status, 202);
    sent(120).await;
    assert_eq!(forgot(json!({ "email": email })).await.status, 202);
    sent(120).await;

    let path = format!("/users/{}/execute-actions-email", world.owner.user_id);
    let done = world
        .admin(Method::PUT, &path, json!(["UPDATE_PASSWORD"]))
        .await;
    assert_eq!(done.status, 204, "{}", done.text);
    sent(40_000).await;

    for bad in ["30", "86401"] {
        let refused = world
            .admin(Method::PUT, "", json!({ "attributes": { RESET: bad } }))
            .await;
        assert_eq!(refused.status, 400, "{bad}: {}", refused.text);
    }
    assert_eq!(world.realm().await["attributes"][RESET], "120");

    let idle = world
        .set(json!({ "attributes": { RESET: "120", OTHER: "90" } }))
        .await;
    let header = idle.header("hekatekey-without-effect").unwrap_or_default();
    assert!(header.contains(&format!("attributes.{OTHER}")), "{header}");
    assert!(
        !header
            .split(", ")
            .any(|name| name == format!("attributes.{RESET}")),
        "{header}"
    );
    assert_eq!(forgot(named.clone()).await.status, 202);
    sent(120).await;

    world.set(json!({ "attributes": { RESET: "" } })).await;
    assert_eq!(world.realm().await["attributes"][RESET], "");
    assert_eq!(forgot(named).await.status, 202);
    sent(3600).await;
    world.done().await;
}
