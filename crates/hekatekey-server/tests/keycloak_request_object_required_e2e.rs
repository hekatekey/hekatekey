//! Keycloak `request.object.required` on the authorization endpoint
//! (`AuthorizationEndpointRequestParserProcessor`).
//! `request_uri only` refuses a request that has `request` and no `request_uri`.
//! `request only` refuses a request that has `request_uri` and no `request`.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;
use hekatekey_server::testing::oidc::{Authorize, Browser, Landing};
use hekatekey_server::testing::realm::{world, REDIRECT};
use serde_json::json;

const REQUEST_ONLY: &str = "Client is required to use 'request' parameter.";
const REQUEST_URI_ONLY: &str = "Client is required to use 'request_uri' parameter.";

// req: oidc-request-object-required
#[tokio::test(flavor = "multi_thread")]
async fn request_object_required_picks_the_parameter() {
    let Some(world) = world("kc_req_obj_required").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let uri_only = world
        .set_client(json!({
            "attributes": { "request.object.required": "request_uri only" }
        }))
        .await;
    assert_eq!(
        uri_only.status, 204,
        "setting request_uri only: {}",
        uri_only.status
    );
    assert!(
        uri_only
            .header("hekatekey-without-effect")
            .is_none_or(|value| !value.contains("request.object.required")),
        "request.object.required was reported without effect"
    );
    let (error, description) = refusal(&authorize(&world, Some("not-a-jwt"), None).await);
    assert_eq!(
        error, "invalid_request",
        "request_uri only still accepts a request parameter"
    );
    assert!(
        description == REQUEST_URI_ONLY,
        "request_uri only still accepts a request parameter"
    );

    let request_only = world
        .set_client(json!({
            "attributes": { "request.object.required": "request only" }
        }))
        .await;
    assert_eq!(
        request_only.status, 204,
        "setting request only: {}",
        request_only.status
    );
    let (error, description) =
        refusal(&authorize(&world, None, Some("https://app.example.test/jar")).await);
    assert_eq!(
        error, "invalid_request",
        "request only still accepts a request_uri"
    );
    assert!(
        description == REQUEST_ONLY,
        "request only still accepts a request_uri"
    );

    let shown = world
        .admin(
            reqwest::Method::GET,
            &format!("/clients/{}", world.client),
            json!(null),
        )
        .await;
    assert_eq!(shown.status, 200, "reading the client: {}", shown.status);
    assert_eq!(
        shown.body["attributes"]["request.object.required"],
        "request only"
    );
    world.done().await;
}

async fn authorize(
    world: &testing::realm::World,
    request: Option<&str>,
    request_uri: Option<&str>,
) -> Landing {
    let mut built = Authorize::new("web", REDIRECT);
    if let Some(request) = request {
        built = built.set("request", request);
    }
    if let Some(request_uri) = request_uri {
        built = built.set("request_uri", request_uri);
    }
    let url = built
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    Browser::new(&world.app).open(&url).await
}

/// `error` and `error_description` on the client redirect. A page has no
/// description. The redirect URL is not returned.
fn refusal(landing: &Landing) -> (String, String) {
    match landing {
        Landing::Client { params, .. } => {
            let get = |name: &str| {
                params
                    .iter()
                    .find(|(key, _)| key == name)
                    .map(|(_, value)| value.clone())
                    .unwrap_or_default()
            };
            (get("error"), get("error_description"))
        }
        Landing::Page(page) => (format!("page-{}", page.status), String::new()),
    }
}
