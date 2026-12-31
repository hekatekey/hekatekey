//! A rotated client secret authenticates with HTTP Basic or the form while
//! the current secret is still valid, when its creation time is set and its
//! expiration is still in the future. The value is stored as an Argon2id
//! hash. An expired current secret, a missing creation time, a missing or
//! past rotated expiration, and an empty rotated secret do not authenticate
//! it. The `client-secret/rotated` routes and realm import stay out.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::realm::world;

use serde_json::{json, Value};

const ROTATED: &str = "rotated-secret";
const ROTATED_ATTRIBUTE: &str = "client.secret.rotated";
const CREATED: &str = "client.secret.rotated.creation.time";
const EXPIRES: &str = "client.secret.rotated.expiration.time";
const FUTURE: &str = "2000000000";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

fn rotated(creation: Option<&str>, expiration: Option<&str>) -> Value {
    let mut attributes = serde_json::Map::new();
    attributes.insert(ROTATED_ATTRIBUTE.to_string(), json!(ROTATED));
    if let Some(creation) = creation {
        attributes.insert(CREATED.to_string(), json!(creation));
    }
    if let Some(expiration) = expiration {
        attributes.insert(EXPIRES.to_string(), json!(expiration));
    }
    json!({ "attributes": attributes })
}

// req: keycloak-secret-rotated
#[tokio::test(flavor = "multi_thread")]
async fn a_rotated_secret_authenticates_while_the_current_one_is_valid() {
    let Some(world) = world("kc_secret_rotated").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let set = world.set_client(rotated(Some("1"), Some(FUTURE))).await;
    assert_eq!(set.status, 204, "{}", error_of(&set.body));
    assert!(
        set.header("hekatekey-without-effect").is_none(),
        "a rotated client secret is in force"
    );

    let form = [("grant_type", "client_credentials")];
    let accepted = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(accepted.status, 400, "{}", error_of(&accepted.body));
    assert_eq!(
        error_of(&accepted.body),
        "unauthorized_client",
        "a future rotated secret authenticates while the current secret is valid"
    );

    let posted = world
        .token_as(
            None,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", "web"),
                ("client_secret", ROTATED),
            ],
        )
        .await;
    assert_eq!(
        error_of(&posted.body),
        "unauthorized_client",
        "the form carries the same rotated secret"
    );

    let current = world.token(&form).await;
    assert_eq!(
        error_of(&current.body),
        "unauthorized_client",
        "the current secret still authenticates"
    );

    let current_expired = world
        .set_client(json!({ "attributes": { "client.secret.expiration.time": "1" } }))
        .await;
    assert_eq!(
        current_expired.status,
        204,
        "{}",
        error_of(&current_expired.body)
    );
    let rotated_while_current_expired = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(
        error_of(&rotated_while_current_expired.body),
        "invalid_client",
        "an expired current secret is refused before the rotated secret"
    );
    let current_open = world
        .set_client(json!({ "attributes": { "client.secret.expiration.time": "" } }))
        .await;
    assert_eq!(current_open.status, 204, "{}", error_of(&current_open.body));
    let rotated_again = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(
        error_of(&rotated_again.body),
        "unauthorized_client",
        "clearing the current expiration makes the rotated secret usable again"
    );

    let noted = world
        .set_client(json!({ "attributes": { "acme.owner": "ops" } }))
        .await;
    assert_eq!(noted.status, 204, "{}", error_of(&noted.body));
    let kept = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(
        error_of(&kept.body),
        "unauthorized_client",
        "an update that omits the rotated secret keeps it"
    );

    let bad = world
        .set_client(json!({ "attributes": { EXPIRES: "soon" } }))
        .await;
    assert_eq!(bad.status, 400, "{}", error_of(&bad.body));
    let after_bad = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(
        error_of(&after_bad.body),
        "unauthorized_client",
        "a refused expiration leaves the rotated secret usable"
    );

    let past = world
        .set_client(json!({ "attributes": { EXPIRES: "1" } }))
        .await;
    assert_eq!(past.status, 204, "{}", error_of(&past.body));
    let expired = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(expired.status, 401, "{}", error_of(&expired.body));
    assert_eq!(
        error_of(&expired.body),
        "invalid_client",
        "a past rotated expiration refuses that secret"
    );
    let current_after_past = world.token(&form).await;
    assert_eq!(
        error_of(&current_after_past.body),
        "unauthorized_client",
        "the current secret still authenticates after the rotated one expires"
    );

    let no_creation = world.set_client(rotated(Some(""), Some(FUTURE))).await;
    assert_eq!(no_creation.status, 204, "{}", error_of(&no_creation.body));
    let missing_creation = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(
        error_of(&missing_creation.body),
        "invalid_client",
        "a rotated secret without a creation time does not authenticate"
    );

    let cleared = world
        .set_client(json!({ "attributes": { ROTATED_ATTRIBUTE: "" } }))
        .await;
    assert_eq!(cleared.status, 204, "{}", error_of(&cleared.body));
    let gone = world.token_as(Some(("web", ROTATED)), &form).await;
    assert_eq!(
        error_of(&gone.body),
        "invalid_client",
        "an empty rotated secret clears it"
    );
    let current_after_clear = world.token(&form).await;
    assert_eq!(
        error_of(&current_after_clear.body),
        "unauthorized_client",
        "clearing the rotated secret leaves the current one"
    );

    world.done().await;
}
