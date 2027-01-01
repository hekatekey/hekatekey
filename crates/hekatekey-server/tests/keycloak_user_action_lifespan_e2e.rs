//! Keycloak's `accessCodeLifespanUserAction` ends the required-action page
//! that many seconds after the sign-in started, even while the login timeout
//! still holds.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use chrono::Duration;
use hekatekey_server::testing::oidc::*;
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::Record;
use reqwest::Method;
use serde_json::{json, Value};

const ADA: &str = "ada@example.com";
const BOB: &str = "bob@example.com";
const EXPIRED: &str = "This sign-in page has expired. Go back to the application and start again.";
const NEW: &str = "a brand new password";

async fn member(world: &World, name: &str, actions: &[&str]) {
    let mut user = json!({
        "username": name,
        "email": name,
        "enabled": true,
        "credentials": [{ "type": "password", "value": PASSWORD }],
    });
    if !actions.is_empty() {
        user["requiredActions"] = json!(actions);
    }
    let created = world.admin(Method::POST, "/users", user).await;
    assert_eq!(created.status, 201, "{}", created.text);
}

fn snippet(body: &str) -> String {
    body.chars().take(240).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn user_action_lifespan_ends_the_required_action_page() {
    let Some(world) = world("kc_act_life").await else {
        return;
    };
    let set = world
        .set(json!({
            "accessCodeLifespanLogin": 600,
            "accessCodeLifespanUserAction": 120,
        }))
        .await;

    member(&world, ADA, &[]).await;
    let ada = Browser::new(&world.app);
    let (login, request) = world.authorize(&ada, "openid").await;
    let login = login.page();
    world
        .db
        .age(Record::Interactions, Duration::seconds(180))
        .await;
    let still = ada.get(&login.url).await;
    assert!(
        still.has("input[name=email]"),
        "a sign-in aged 180s died inside a 600s login timeout: {}",
        snippet(&still.body)
    );
    let signed_in = ada.login(&still, ADA, PASSWORD).await;
    match &signed_in {
        Landing::Client { .. } => assert!(signed_in.param("code").is_some()),
        Landing::Page(page) => panic!("login aged 180s did not finish: {}", snippet(&page.body)),
    }
    let _ = request;

    member(&world, BOB, &["UPDATE_PASSWORD"]).await;
    let bob = Browser::new(&world.app);
    let (login, _) = world.authorize(&bob, "openid").await;
    let action = bob.login(&login.page(), BOB, PASSWORD).await.page();
    assert_eq!(
        action.attr("#kc-action", "data-action").as_deref(),
        Some("UPDATE_PASSWORD"),
        "{}",
        snippet(&action.body)
    );
    world
        .db
        .age(Record::Interactions, Duration::seconds(180))
        .await;
    let again = bob.get(&action.url).await;
    assert!(
        again.body.contains(EXPIRED),
        "required action still open 180s after sign-in, with accessCodeLifespanUserAction 120 and login timeout 600: {}",
        snippet(&again.body)
    );
    assert!(!again.has("#kc-action"), "{}", snippet(&again.body));

    let posted = bob
        .submit(
            &action,
            &[("password-new", NEW), ("password-confirm", NEW)],
            None,
        )
        .await;
    match &posted {
        Landing::Page(page) => assert!(
            page.body.contains(EXPIRED),
            "posting the required action still ran: {}",
            snippet(&page.body)
        ),
        Landing::Client { url, .. } => panic!("the required action still finished at {url}"),
    }

    assert_eq!(set.header("hekatekey-without-effect"), None);
    let realm = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(realm.status, 200, "{}", realm.text);
    assert_eq!(realm.body["accessCodeLifespanLogin"], 600);
    assert_eq!(realm.body["accessCodeLifespanUserAction"], 120);
    assert_eq!(realm.header("hekatekey-without-effect"), None);

    for seconds in [30, 3601] {
        let refused = world
            .admin(
                Method::PUT,
                "",
                json!({ "accessCodeLifespanUserAction": seconds }),
            )
            .await;
        assert_eq!(refused.status, 400, "{seconds}: {}", refused.text);
    }
    let kept = world.admin(Method::GET, "", Value::Null).await;
    assert_eq!(kept.body["accessCodeLifespanUserAction"], 120);

    let fresh = Browser::new(&world.app);
    let (login, request) = world.authorize(&fresh, "openid").await;
    let action = fresh.login(&login.page(), BOB, PASSWORD).await.page();
    assert_eq!(
        action.attr("#kc-action", "data-action").as_deref(),
        Some("UPDATE_PASSWORD")
    );
    world
        .db
        .age(Record::Interactions, Duration::seconds(60))
        .await;
    let done = fresh
        .submit(
            &action,
            &[("password-new", NEW), ("password-confirm", NEW)],
            None,
        )
        .await;
    match &done {
        Landing::Client { .. } => assert!(
            done.param("code").is_some(),
            "a required action aged 60s died inside 120s"
        ),
        Landing::Page(page) => panic!(
            "a required action aged 60s died inside 120s: {}",
            snippet(&page.body)
        ),
    }
    let _ = request;

    world.done().await;
}
