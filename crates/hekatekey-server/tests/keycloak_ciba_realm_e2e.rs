//! Realm CIBA policy. On a realm, `cibaExpiresIn` and `cibaInterval` are
//! the lifetime and the poll interval when they are integers inside the
//! deployment's bounds (1 to 3600 seconds, every 1 to 60). A longer
//! `requested_expiry` is cut to that lifetime. `cibaAuthRequestedUserHint`
//! selects the one hint the request must send. Blank, or a value outside
//! the bounds, leaves the deployment's. A client that names `poll` keeps
//! it when the realm says `ping`. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::json;
use testing::realm::{world_with, World};
use testing::scim::{send, Resp};

// req: oidc-ciba-realm-policy
#[tokio::test(flavor = "multi_thread")]
async fn a_realms_ciba_policy_sets_the_lifetime_the_interval_and_the_hint() {
    let Some(world) = world_with("kc_ciba_realm", json!({ "ciba": { "enabled": true } })).await
    else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let set = world
        .set_client(json!({
            "attributes": {
                "oidc.ciba.grant.enabled": "true",
                "ciba.backchannel.token.delivery.mode": "poll"
            }
        }))
        .await;
    assert_eq!(set.status, 204, "enable ciba: {}", set.status);

    let applied = world
        .set(json!({
            "attributes": {
                "cibaExpiresIn": "180",
                "cibaInterval": "10",
                "cibaAuthRequestedUserHint": "login_hint"
            }
        }))
        .await;
    assert_eq!(
        applied.header("hekatekey-without-effect"),
        None,
        "the three attributes take effect"
    );

    let started = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(
        started.status,
        200,
        "realm ciba: {:?}",
        started.body.get("error")
    );
    assert_eq!(
        started.body["expires_in"], 180,
        "cibaExpiresIn is the lifetime"
    );
    assert_eq!(
        started.body["interval"], 10,
        "cibaInterval is the poll interval"
    );

    let shorter = bc_authorize(
        &world,
        &[
            ("scope", "openid"),
            ("login_hint", "owner@example.com"),
            ("requested_expiry", "90"),
        ],
    )
    .await;
    assert_eq!(shorter.status, 200, "a shorter requested_expiry");
    assert_eq!(shorter.body["expires_in"], 90, "a shorter request is kept");

    let longer = bc_authorize(
        &world,
        &[
            ("scope", "openid"),
            ("login_hint", "owner@example.com"),
            ("requested_expiry", "99999"),
        ],
    )
    .await;
    assert_eq!(longer.status, 200, "a longer requested_expiry");
    assert_eq!(
        longer.body["expires_in"], 180,
        "a request longer than the realm is cut to it"
    );

    world
        .set(json!({
            "attributes": {
                "cibaExpiresIn": " 240 ",
                "cibaInterval": " 8 "
            }
        }))
        .await;
    let trimmed = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(trimmed.status, 200, "trimmed realm policy");
    assert_eq!(
        trimmed.body["expires_in"], 240,
        "a trimmed lifetime is the integer"
    );
    assert_eq!(
        trimmed.body["interval"], 8,
        "a trimmed interval is the integer"
    );

    world
        .set(json!({
            "attributes": {
                "cibaExpiresIn": "99999",
                "cibaInterval": "0"
            }
        }))
        .await;
    let bounded = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(bounded.status, 200, "out of range falls back");
    assert_eq!(
        bounded.body["expires_in"], 300,
        "a lifetime above 3600 keeps the deployment's"
    );
    assert_eq!(
        bounded.body["interval"], 5,
        "an interval outside 1 to 60 keeps the deployment's"
    );

    world
        .set(json!({
            "attributes": {
                "cibaExpiresIn": "",
                "cibaInterval": "abc"
            }
        }))
        .await;
    let cleared = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(cleared.status, 200, "blank and non-integer fall back");
    assert_eq!(
        cleared.body["expires_in"], 300,
        "a blank lifetime is the deployment's"
    );
    assert_eq!(
        cleared.body["interval"], 5,
        "a non-integer interval is the deployment's"
    );

    world
        .set(json!({
            "attributes": { "cibaAuthRequestedUserHint": "id_token_hint" }
        }))
        .await;
    let wrong_hint = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(wrong_hint.status, 400, "the selected hint is required");
    assert_eq!(wrong_hint.body["error"], "invalid_request");

    world
        .set(json!({
            "attributes": { "cibaAuthRequestedUserHint": "login_hint_token" }
        }))
        .await;
    let token_hint = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(
        token_hint.status, 400,
        "login_hint_token is the selected hint"
    );
    assert_eq!(token_hint.body["error"], "invalid_request");

    world
        .set(json!({
            "attributes": { "cibaAuthRequestedUserHint": "email" }
        }))
        .await;
    let unknown = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(unknown.status, 400, "an unknown hint is refused");
    assert_eq!(unknown.body["error"], "invalid_request");

    let ping = world
        .set(json!({
            "attributes": {
                "cibaExpiresIn": "180",
                "cibaBackchannelTokenDeliveryMode": "ping"
            }
        }))
        .await;
    let idle = ping.header("hekatekey-without-effect").unwrap_or_default();
    assert!(
        !idle.contains("cibaBackchannelTokenDeliveryMode"),
        "ping is a realm delivery mode"
    );
    assert!(!idle.contains("cibaExpiresIn"), "the lifetime is applied");
    let still_poll = bc_authorize(
        &world,
        &[("scope", "openid"), ("login_hint", "owner@example.com")],
    )
    .await;
    assert_eq!(
        still_poll.status,
        200,
        "a poll client ignores the realm delivery mode: {:?}",
        still_poll.body.get("error")
    );
    assert_eq!(still_poll.body["expires_in"], 180);
    world.done().await;
}

// Keycloak BackchannelAuthenticationEndpoint rejects a present user_code
// with invalid_request. This server used to ignore it and return 200.
#[tokio::test(flavor = "multi_thread")]
async fn a_user_code_is_refused() {
    let Some(world) = world_with("kc_ciba_usercode", json!({ "ciba": { "enabled": true } })).await
    else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let set = world
        .set_client(json!({
            "attributes": {
                "oidc.ciba.grant.enabled": "true",
                "ciba.backchannel.token.delivery.mode": "poll"
            }
        }))
        .await;
    assert_eq!(set.status, 204, "enable ciba: {}", set.status);

    let refused = bc_authorize(
        &world,
        &[
            ("scope", "openid"),
            ("login_hint", "owner@example.com"),
            ("user_code", "1234"),
        ],
    )
    .await;
    assert_eq!(refused.status, 400, "user_code: {:?}", refused.body);
    assert_eq!(refused.body["error"], "invalid_request");
    assert_eq!(refused.body["error_description"], "User code not supported");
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
