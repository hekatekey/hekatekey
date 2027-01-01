//! `client.secret.expiration.time` is epoch seconds. A value above zero that
//! is already in the past makes client authentication fail (`invalid_client`),
//! the same secret included. `0`, a negative value and an empty value do not
//! expire the secret. A non-integer is refused. The rotated secret and its
//! routes stay out.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::realm::world;

use serde_json::{json, Value};

const ATTRIBUTE: &str = "client.secret.expiration.time";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

fn set_attribute(value: &str) -> Value {
    json!({ "attributes": { ATTRIBUTE: value } })
}

// req: keycloak-secret-expiration
#[tokio::test(flavor = "multi_thread")]
async fn a_past_secret_expiration_refuses_client_authentication() {
    let Some(world) = world("kc_secret_expiration").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let past = world.set_client(set_attribute("1")).await;
    assert_eq!(past.status, 204, "{}", error_of(&past.body));
    let denied = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(denied.status, 401, "{}", error_of(&denied.body));
    assert_eq!(
        error_of(&denied.body),
        "invalid_client",
        "a past client.secret.expiration.time refuses the current secret"
    );
    assert!(
        past.header("hekatekey-without-effect").is_none(),
        "a numeric client.secret.expiration.time is in force"
    );

    let kept = world.set_client(set_attribute("2000000000")).await;
    assert_eq!(kept.status, 204, "{}", error_of(&kept.body));
    let allowed = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(
        error_of(&allowed.body),
        "unauthorized_client",
        "a future expiration still authenticates the client"
    );

    let noted = world
        .set_client(json!({ "attributes": { "acme.owner": "ops" } }))
        .await;
    assert_eq!(noted.status, 204, "{}", error_of(&noted.body));
    let still = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(
        error_of(&still.body),
        "unauthorized_client",
        "an update that omits the expiration keeps it"
    );

    let cleared = world.set_client(set_attribute("")).await;
    assert_eq!(cleared.status, 204, "{}", error_of(&cleared.body));
    let open = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(
        error_of(&open.body),
        "unauthorized_client",
        "an empty expiration does not expire the secret"
    );

    let zero = world.set_client(set_attribute("0")).await;
    assert_eq!(zero.status, 204, "{}", error_of(&zero.body));
    let zero_auth = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(
        error_of(&zero_auth.body),
        "unauthorized_client",
        "0 does not expire the secret"
    );

    let negative = world.set_client(set_attribute("-1")).await;
    assert_eq!(negative.status, 204, "{}", error_of(&negative.body));
    let negative_auth = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(
        error_of(&negative_auth.body),
        "unauthorized_client",
        "a negative expiration does not expire the secret"
    );

    let bad = world.set_client(set_attribute("soon")).await;
    assert_eq!(bad.status, 400, "{}", error_of(&bad.body));
    let after_bad = world.token(&[("grant_type", "client_credentials")]).await;
    assert_eq!(
        error_of(&after_bad.body),
        "unauthorized_client",
        "a refused expiration leaves the secret usable"
    );

    world.done().await;
}
