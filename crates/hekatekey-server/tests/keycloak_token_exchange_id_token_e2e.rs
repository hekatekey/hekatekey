//! A realm client with standard token exchange on can ask for an ID token.
//! Keycloak 26.8.4 puts that ID token in `access_token`, sets `token_type`
//! to `N_A`, and names the ID token type in `issued_token_type`. It does
//! not also return an `id_token` field or a refresh token, and it does not
//! require `SAME_SESSION`. The issued token does not outlive the subject.
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_server::testing::oidc::{Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::Resp;
use serde_json::{json, Value};

const EXCHANGE_ENABLED: &str = "standard.token.exchange.enabled";
const ID_TYPE: &str = "urn:ietf:params:oauth:token-type:id_token";
const ACCESS_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

// req: oidc-exchange-id-token
#[tokio::test(flavor = "multi_thread")]
async fn exchange_puts_the_id_token_in_access_token() {
    let Some(world) = world("kc_exchange_id_token").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let browser = Browser::new(&world.app);
    let on = world
        .set_client(json!({ "attributes": { EXCHANGE_ENABLED: "true" } }))
        .await;
    assert_eq!(on.status, 204, "set exchange on: {}", on.status);

    let signed = sign_in(&world, &browser).await;
    let access = text(&signed, "access_token");
    assert_eq!(access.is_empty(), false, "sign-in returned an access token");
    let subject_exp = claim_i64(&access, "exp");

    let exchanged = exchange(&world, &access).await;
    assert_eq!(
        exchanged.status, 200,
        "exchange status {}",
        exchanged.status
    );
    assert_eq!(
        exchanged
            .body
            .get("issued_token_type")
            .and_then(Value::as_str),
        Some(ID_TYPE),
        "issued_token_type is the ID token type"
    );
    assert_eq!(
        exchanged.body.get("token_type").and_then(Value::as_str),
        Some("N_A"),
        "token_type is N_A"
    );
    assert_eq!(
        exchanged.body.get("id_token"),
        None,
        "the ID token is not a second field"
    );
    assert_eq!(
        exchanged.body.get("refresh_token"),
        None,
        "an ID token exchange does not return a refresh token"
    );
    let issued = text(&exchanged.body, "access_token");
    assert_eq!(
        issued.is_empty(),
        false,
        "access_token carries the ID token"
    );
    assert_eq!(
        header_typ(&issued).as_deref(),
        Some("JWT"),
        "the issued token is an ID token"
    );
    assert_eq!(
        claim_str(&issued, "sub").is_some_and(|sub| !sub.is_empty()),
        true,
        "the ID token names a subject"
    );
    let issued_exp = claim_i64(&issued, "exp");
    assert_eq!(
        issued_exp > 0 && issued_exp <= subject_exp,
        true,
        "the ID token does not outlive the subject"
    );
    let subject_claims = segment(&access, 1);
    let issued_claims = segment(&issued, 1);
    for name in ["auth_time", "acr", "amr"] {
        assert_eq!(
            issued_claims.get(name),
            subject_claims.get(name),
            "{name} follows the subject token"
        );
    }
    let exchanged_events = world.db.audited(Some(AuditEventType::TokenExchanged)).await;
    assert_eq!(exchanged_events.len(), 1, "one exchange was recorded");
    let recorded = &exchanged_events[0].metadata;
    assert_eq!(
        recorded.get("jti").and_then(Value::as_str),
        claim_str(&issued, "jti").as_deref(),
        "the audit names the issued ID token"
    );
    assert_eq!(
        recorded.get("parentJti").and_then(Value::as_str),
        claim_str(&access, "jti").as_deref(),
        "the audit names the subject token"
    );
    assert_eq!(
        recorded.get("audience"),
        issued_claims.get("aud"),
        "the audit names the issued audience"
    );
    assert_eq!(
        recorded.get("bound"),
        Some(&json!(false)),
        "the issued ID token is not bound"
    );
    world.done().await;
}

async fn sign_in(world: &World, browser: &Browser) -> Value {
    let (landing, request) = world.authorize(browser, "openid profile email").await;
    let landing = if let Landing::Page(page) = landing {
        assert_eq!(page.has("input[name=password]"), true, "the sign-in page");
        browser.login(&page, "owner@example.com", PASSWORD).await
    } else {
        landing
    };
    let code = landing.param("code").unwrap_or_default();
    assert_eq!(code.is_empty(), false, "authorization returned a code");
    let verifier = request.verifier.unwrap_or_default();
    let tokens = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
        ])
        .await;
    assert_eq!(tokens.status, 200, "token status {}", tokens.status);
    tokens.body
}

async fn exchange(world: &World, access_token: &str) -> Resp {
    world
        .token(&[
            ("grant_type", EXCHANGE_GRANT),
            ("subject_token", access_token),
            ("subject_token_type", ACCESS_TYPE),
            ("requested_token_type", ID_TYPE),
        ])
        .await
}

fn text(body: &Value, name: &str) -> String {
    body.get(name)
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn header_typ(token: &str) -> Option<String> {
    segment(token, 0)
        .get("typ")
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn claim_str(token: &str, name: &str) -> Option<String> {
    segment(token, 1)
        .get(name)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn claim_i64(token: &str, name: &str) -> i64 {
    segment(token, 1)
        .get(name)
        .and_then(Value::as_i64)
        .unwrap_or(0)
}

fn segment(token: &str, index: usize) -> Value {
    let Some(part) = token.split('.').nth(index) else {
        return Value::Null;
    };
    let Ok(bytes) = URL_SAFE_NO_PAD.decode(part) else {
        return Value::Null;
    };
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}
