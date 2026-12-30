//! Pushed authorization rejects an excess or oversized additional
//! parameter. Keycloak's PAR parser is fail-fast: a sixth custom
//! parameter, a name longer than 2000 characters, or a sanitized value
//! longer than 2000 is HTTP 400 `invalid_request`. Five custom parameters
//! still push. The browser authorize path keeps the silent drop; that
//! path is `keycloak_request_params_e2e`.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing::oidc::Authorize;
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{send, Resp};

#[tokio::test(flavor = "multi_thread")]
async fn par_rejects_an_excess_or_oversized_parameter() {
    let Some(world) = world("kc_par_fail_fast").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let five = push(&world, &numbered(5)).await;
    assert_eq!(
        five.status, 201,
        "five custom parameters still push: {}",
        five.text
    );

    let six = push(&world, &numbered(6)).await;
    assert_eq!(
        six.status, 400,
        "a sixth custom parameter is rejected: {}",
        six.text
    );
    assert_eq!(six.body["error"], "invalid_request", "{}", six.text);
    assert_eq!(
        six.body["error_description"], "The maximum number of allowed parameters (5) is exceeded.",
        "{}",
        six.text
    );

    let value = "v".repeat(2001);
    let oversized = push(&world, &[("big", value.as_str())]).await;
    assert_eq!(
        oversized.status, 400,
        "a value of 2001 is rejected: {}",
        oversized.text
    );
    assert_eq!(
        oversized.body["error"], "invalid_request",
        "{}",
        oversized.text
    );
    assert_eq!(
        oversized.body["error_description"],
        "The OIDC additional parameter 'big's size is longer (2001) than allowed (2000).",
        "{}",
        oversized.text
    );

    let name = "n".repeat(2001);
    let long_name = push(&world, &[(name.as_str(), "x")]).await;
    assert_eq!(
        long_name.status, 400,
        "a name of 2001 is rejected: {}",
        long_name.text
    );
    assert_eq!(
        long_name.body["error"], "invalid_request",
        "{}",
        long_name.text
    );
    assert_eq!(
        long_name.body["error_description"],
        "The OIDC additional parameter name is longer (2001) than allowed (2000).",
        "{}",
        long_name.text
    );

    world.done().await;
}

fn numbered(count: usize) -> Vec<(&'static str, &'static str)> {
    const NAMES: [&str; 6] = ["one", "two", "three", "four", "five", "six"];
    const VALUES: [&str; 6] = ["1", "2", "3", "4", "5", "6"];
    NAMES
        .into_iter()
        .zip(VALUES)
        .take(count)
        .map(|(name, value)| (name, value))
        .collect()
}

async fn push(world: &World, extra: &[(&str, &str)]) -> Resp {
    let mut request = Authorize::new("web", REDIRECT);
    for (name, value) in extra {
        request = request.add(name, value);
    }
    let path = "/realms/acme/protocol/openid-connect/ext/par/request";
    send(
        reqwest::Client::new()
            .post(world.app.url(path))
            .basic_auth("web", Some("web-secret"))
            .form(&request.params),
    )
    .await
}
