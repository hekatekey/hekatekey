//! Client attributes `default.acr.values` and `minimum.acr.value`.
//! The default is what a request uses when it names no `acr_values`.
//! The minimum drops anything weaker and, when nothing remains, becomes
//! the ACR the sign-in has to reach. A password cannot reach level 2.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::json;
use testing::oidc::*;
use testing::realm::world;

// req: oidc-core-5.5.1.1
#[tokio::test(flavor = "multi_thread")]
async fn default_acr_values_and_the_minimum_come_from_the_admin_api() {
    let Some(world) = world("kc_min_acr").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let map = r#"{"silver":1,"gold":1}"#;
    let set = world
        .set_client(json!({
            "attributes": {
                "acr.loa.map": map,
                "default.acr.values": "gold",
            }
        }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);

    let browser = Browser::new(&world.app);
    let tokens = world.sign_in(&browser, "openid").await;
    let (_, id) = decode_jwt(tokens["id_token"].as_str().expect("an ID token"));
    assert_eq!(
        id["acr"], "gold",
        "the Admin default.acr.values is the ACR when the request names none: {id}"
    );

    let set = world
        .set_client(json!({
            "attributes": {
                "acr.loa.map": r#"{"1":1,"2":2}"#,
                "minimum.acr.value": "2",
            }
        }))
        .await;
    assert_eq!(set.status, 204, "{}", set.text);
    let browser = Browser::new(&world.app);
    let (opened, _request) = world.authorize(&browser, "openid").await;
    let landing = browser
        .login(&opened.page(), "owner@example.com", PASSWORD)
        .await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("unmet_authentication_requirements"),
        "a password does not reach minimum.acr.value 2; code={:?}",
        landing.param("code")
    );
    world.done().await;
}
