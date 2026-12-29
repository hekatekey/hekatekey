//! Keycloak requires `exp` on a request object only under the
//! `secure-request-object` executor. With
//! `clients.requestObjects.rejectReplayedJti` on (the default) this server
//! refused a `jti` that had no `exp`.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_server::testing::oidc::{Authorize, Browser, Landing};
use hekatekey_server::testing::realm::{world, REDIRECT};
use serde_json::{json, Value};

const MISSING_EXP: &str = "a request object with jti must include exp";
const REPLAYED: &str = "this request object was already used";

// req: oidc-request-object-jti-exp
#[tokio::test(flavor = "multi_thread")]
async fn a_jti_without_exp_is_accepted_and_not_replayed() {
    let Some(world) = world("kc_req_obj_jti_exp").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let request = Authorize::new("web", REDIRECT);
    let mut claims = json!({});
    for (name, value) in &request.params {
        claims[name] = Value::String(value.clone());
    }
    claims["iss"] = json!("web");
    claims["jti"] = json!("ro-jti-without-exp");
    let object = JwsSigningKey::hmac(JwsAlgorithm::Hs256, b"web-secret")
        .sign(&json!({ "typ": "oauth-authz-req+jwt" }), &claims)
        .unwrap();
    let url = request
        .set("request", &object)
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");

    let browser = Browser::new(&world.app);
    assert_eq!(
        outcome(&browser.open(&url).await),
        "signin",
        "jti without exp is refused"
    );
    assert_eq!(
        outcome(&browser.open(&url).await),
        "replayed",
        "the same jti is accepted twice"
    );
    world.done().await;
}

/// A fixed label. The redirect URL and the request object are not returned.
fn outcome(landing: &Landing) -> &'static str {
    match landing {
        Landing::Page(page) if page.has("input[name=password]") => "signin",
        Landing::Page(_) => "page",
        Landing::Client { params, .. } => {
            match (param(params, "error"), param(params, "error_description")) {
                ("invalid_request_object", MISSING_EXP) => "missing-exp",
                ("invalid_request_object", REPLAYED) => "replayed",
                ("invalid_request_object", "the request object could not be verified") => {
                    "unverified"
                }
                (
                    "invalid_request_object",
                    "the client_id claim differs from the client_id parameter",
                ) => "client-id",
                ("invalid_request_object", _) => "invalid_request_object",
                ("invalid_request", _) => "invalid_request",
                _ => "other",
            }
        }
    }
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> &'a str {
    params
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
        .unwrap_or("")
}
