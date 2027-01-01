//! Discovery lists the prompt values Keycloak publishes when registration
//! is off: `none`, `login`, then `consent`. `create` stays off the list
//! because self-registration is not offered. Both realm metadata documents
//! carry the same list.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::json;
use testing::realm::world;
use testing::scim::send;

// req: keycloak-prompt-values
#[tokio::test(flavor = "multi_thread")]
async fn discovery_lists_the_prompt_values_keycloak_publishes() {
    let Some(world) = world("kc_prompt_values").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    for path in [
        "/realms/acme/.well-known/openid-configuration",
        "/realms/acme/.well-known/oauth-authorization-server",
    ] {
        let response = send(reqwest::Client::new().get(world.app.url(path))).await;
        assert_eq!(response.status, 200, "{path}");
        assert_eq!(
            response.body["prompt_values_supported"],
            json!(["none", "login", "consent"]),
            "{path}"
        );
        assert_eq!(
            response.body["response_types_supported"],
            json!(["code", "none"]),
            "{path} does not advertise implicit or hybrid"
        );
    }
    world.done().await;
}
