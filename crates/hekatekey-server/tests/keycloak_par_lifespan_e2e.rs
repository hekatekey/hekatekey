//! Realm PAR lifetime. On a realm, `parRequestUriLifespan` from 1 to 599
//! seconds is `expires_in`. A blank, a non-integer, or a value outside
//! that range leaves the deployment's lifetime (60 seconds here, and
//! never 600 or more). A native `/oauth/par` is not under a realm; that
//! path still returns the deployment lifetime in `par_e2e`. Keycloak
//! 26.8.4 has no realm-wide require-PAR switch. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::json;
use testing::oidc::Authorize;
use testing::realm::{world, World, REDIRECT};
use testing::scim::{send, Resp};

// req: oidc-par-request-uri-lifespan
#[tokio::test(flavor = "multi_thread")]
async fn a_realms_par_lifespan_is_the_request_uri_lifetime() {
    let Some(world) = world("kc_par_lifespan").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let applied = world
        .set(json!({
            "attributes": { "parRequestUriLifespan": "120" }
        }))
        .await;
    let pushed = push(&world).await;
    assert_eq!(
        pushed.status,
        201,
        "realm par: {:?}",
        pushed.body.get("error")
    );
    assert_eq!(
        pushed.body["expires_in"], 120,
        "parRequestUriLifespan is expires_in"
    );
    assert_eq!(
        applied.header("hekatekey-without-effect"),
        None,
        "the lifespan takes effect"
    );

    expect(&world, " 180 ", 180).await;
    expect(&world, "1", 1).await;
    expect(&world, "599", 599).await;

    let ignored = world
        .set(json!({
            "attributes": { "parRequestUriLifespan": "600" }
        }))
        .await;
    assert_eq!(
        ignored.header("hekatekey-without-effect"),
        None,
        "an out-of-range lifespan is read and left at the deployment's"
    );
    expect_set(&world, "600", 60).await;
    expect(&world, "99999", 60).await;
    expect(&world, "0", 60).await;
    expect(&world, "abc", 60).await;
    expect(&world, "", 60).await;

    world.done().await;
}

async fn expect(world: &World, lifespan: &str, seconds: i64) {
    world
        .set(json!({
            "attributes": { "parRequestUriLifespan": lifespan }
        }))
        .await;
    expect_set(world, lifespan, seconds).await;
}

async fn expect_set(world: &World, lifespan: &str, seconds: i64) {
    let pushed = push(world).await;
    assert_eq!(
        pushed.status,
        201,
        "realm par {lifespan:?}: {:?}",
        pushed.body.get("error")
    );
    assert_eq!(
        pushed.body["expires_in"], seconds,
        "parRequestUriLifespan {lifespan:?}"
    );
}

async fn push(world: &World) -> Resp {
    let request = Authorize::new("web", REDIRECT);
    let form: Vec<(&str, &str)> = request
        .params
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    let path = "/realms/acme/protocol/openid-connect/ext/par/request";
    send(
        reqwest::Client::new()
            .post(world.app.url(path))
            .basic_auth("web", Some("web-secret"))
            .form(&form),
    )
    .await
}
