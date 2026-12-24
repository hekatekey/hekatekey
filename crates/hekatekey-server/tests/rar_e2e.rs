//! Rich Authorization Requests (RFC 9396) at the authorization endpoint,
//! the token endpoint (narrowing, refresh), token exchange, discovery and
//! introspection, with the registry of types and its per-organization
//! overlay.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::grants::{payment, post_form, settings, PAYMENT};
use testing::oauth::{
    call, create_api_key, introspect, secret_of, ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE,
};
use testing::oidc::{
    decode_jwt, exchange, make_operator, register, signup, Authorize, Browser, User, PASSWORD,
};
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/cb";

async fn client(app: &App, user: &User, extra: Value) -> (String, String) {
    let mut metadata = json!({
        "client_name": "Payments App",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "refresh_token", TOKEN_EXCHANGE],
        "response_types": ["code"],
        "scope": "openid offline_access reports:read",
        "client_uri": "https://app.example.test",
    });
    for (k, v) in extra.as_object().unwrap() {
        metadata[k] = v.clone();
    }
    let (id, secret) = register(app, user, metadata).await;
    (id, secret.unwrap())
}

/// Authorize with `details`, sign in, approve; the code and verifier.
async fn authorized(
    app: &App,
    browser: &Browser,
    user: &User,
    client_id: &str,
    details: &Value,
    signed_in: bool,
) -> (String, String) {
    let request = Authorize::new(client_id, REDIRECT)
        .set("scope", "openid offline_access")
        .set("authorization_details", &details.to_string());
    let mut landing = browser.open(&request.url(&app.base)).await;
    if !signed_in {
        landing = browser.login(&landing.page(), &user.email, PASSWORD).await;
    }
    let consent = landing.page();
    assert!(consent.has("button#consent-approve"), "{}", consent.body);
    let back = browser.approve(&consent).await;
    let code = back.param("code").expect("a code");
    (code, request.verifier.unwrap())
}

// req: rfc9396-3.1-a, rfc9396-3.1-b, rfc9396-7-a, rfc9396-8-a, rfc9396-9-a, rfc9396-9.1-a
#[tokio::test]
async fn details_are_consented_to_granted_and_narrowed() {
    let Some((pool, db)) = isolated_pool("rar_code").await else {
        return;
    };
    let app = spawn(&pool, settings(false)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, secret) = client(&app, &user, json!({})).await;
    let browser = Browser::new(&app);
    let details = json!([payment("500.00")]);
    let request = Authorize::new(&client_id, REDIRECT)
        .set("scope", "openid offline_access")
        .set("authorization_details", &details.to_string());
    let login = browser.open(&request.url(&app.base)).await.page();
    let consent = browser.login(&login, &user.email, PASSWORD).await.page();
    // One screen: the scopes and the details.
    assert!(consent.body.contains("Confirm your identity"));
    assert_eq!(
        consent.text(".ws-detail-title").as_deref(),
        Some("Pay BRL 500.00 to Supplier Y")
    );
    assert!(consent.body.contains("BR1500000000000000000000000"));
    let code = browser.approve(&consent).await.param("code").unwrap();
    let verifier = request.verifier.clone().unwrap();

    // Asking for more than was granted at the token endpoint.
    let mut wider = payment("500.00");
    wider["actions"] = json!(["initiate", "status", "cancel"]);
    let (status, _, body) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        Some(&verifier),
        &[("authorization_details", &json!([wider]).to_string())],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_authorization_details"))
    );

    // The code was consumed by that failed attempt? No: validation happens
    // before issuing — but the code is single use, so ask for a new one.
    // Already consented to the scopes, the details are asked again.
    let (code, verifier) = authorized(&app, &browser, &user, &client_id, &details, true).await;
    let mut narrower = payment("500.00");
    narrower["actions"] = json!(["status"]);
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        Some(&verifier),
        &[("authorization_details", &json!([narrower]).to_string())],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(tokens["authorization_details"], json!([narrower]));
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    assert_eq!(claims["authorization_details"], json!([narrower]));

    // A refresh keeps the full grant, and may narrow again.
    let (status, _, refreshed) = post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
        ],
        Some((&client_id, &secret)),
    )
    .await;
    assert_eq!(status, 200, "{refreshed}");
    assert_eq!(refreshed["authorization_details"], details);
    let (status, _, refused) = post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", "refresh_token"),
            (
                "refresh_token",
                refreshed["refresh_token"].as_str().unwrap(),
            ),
            (
                "authorization_details",
                &json!([payment("900.00")]).to_string(),
            ),
        ],
        Some((&client_id, &secret)),
    )
    .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (400, Some("invalid_authorization_details"))
    );

    // Token exchange: the holder narrows; the result never carries more.
    let access = refreshed["access_token"].as_str().unwrap();
    let (status, _, exchanged) = post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", access),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("authorization_details", &json!([narrower]).to_string()),
        ],
        Some((&client_id, &secret)),
    )
    .await;
    assert_eq!(status, 200, "{exchanged}");
    assert_eq!(exchanged["authorization_details"], json!([narrower]));
    let (_, claims) = decode_jwt(exchanged["access_token"].as_str().unwrap());
    assert_eq!(claims["authorization_details"], json!([narrower]));
    let (status, _, wider_exchange) = post_form(
        &app,
        "/oauth/token",
        &[
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", exchanged["access_token"].as_str().unwrap()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("authorization_details", &details.to_string()),
        ],
        Some((&client_id, &secret)),
    )
    .await;
    assert_eq!(
        (status, wider_exchange["error"].as_str()),
        (400, Some("invalid_authorization_details"))
    );
    // Introspection shows the same entries.
    let (key_id, key) = create_api_key(&app, &user.api, json!([])).await;
    let introspected = introspect(&app, &key_id, &secret_of(&key), access).await;
    assert_eq!(introspected["authorization_details"], details);
    db.cleanup().await;
}

// req: rfc9396-5-a, rfc9396-5-b, rfc9396-12-a
#[tokio::test]
async fn invalid_details_go_back_to_the_client() {
    let Some((pool, db)) = isolated_pool("rar_invalid").await else {
        return;
    };
    let app = spawn(&pool, settings(false)).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (client_id, _) = client(&app, &user, json!({})).await;
    let browser = Browser::new(&app);
    let mut unknown_field = payment("1.00");
    unknown_field["note"] = json!("<script>alert(1)</script>");
    for (details, expect) in [
        (
            json!([{"type": "urn:not-registered"}]).to_string(),
            "not supported",
        ),
        (json!([{"actions": ["read"]}]).to_string(), "has no type"),
        (json!([unknown_field]).to_string(), "unknown field"),
        (json!({"type": PAYMENT}).to_string(), "JSON array"),
        ("not json".to_string(), "JSON array"),
    ] {
        let request = Authorize::new(&client_id, REDIRECT).set("authorization_details", &details);
        let landing = browser.open(&request.url(&app.base)).await;
        assert_eq!(
            landing.param("error").as_deref(),
            Some("invalid_authorization_details"),
            "{details}"
        );
        assert!(
            landing.param("error_description").unwrap().contains(expect),
            "{details}: {:?}",
            landing.param("error_description")
        );
        assert_eq!(landing.param("state").as_deref(), Some("st-123"));
    }
    // A client that registered its types may use only those.
    let (restricted, _) = client(
        &app,
        &user,
        json!({"authorization_details_types": ["urn:something-else"]}),
    )
    .await;
    let request = Authorize::new(&restricted, REDIRECT).set(
        "authorization_details",
        &json!([payment("1.00")]).to_string(),
    );
    let landing = browser.open(&request.url(&app.base)).await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("invalid_authorization_details")
    );
    db.cleanup().await;
}

// req: rfc9396-10-a
#[tokio::test]
async fn types_are_advertised_and_organizations_add_their_own() {
    let Some((pool, db)) = isolated_pool("rar_registry").await else {
        return;
    };
    let app = spawn(&pool, settings(false)).await;
    let (_, _, metadata) =
        call(reqwest::Client::new().get(app.url("/.well-known/openid-configuration"))).await;
    assert_eq!(
        metadata["authorization_details_types_supported"],
        json!([PAYMENT])
    );

    let user = signup(&app, "ada@example.com", "Acme").await;
    make_operator(&app, &user).await;
    let (client_id, secret) = client(&app, &user, json!({})).await;
    let invoice = json!({
        "type": "urn:acme:invoice-read",
        "name": "Invoices",
        "schema": {"type": "object", "required": ["account"],
                   "properties": {"account": {"type": "string"}}},
        "locations": ["https://api.acme.test"],
    });
    let (status, _, body) = call(
        user.api
            .put(app.url(&format!("/admin/organizations/{}/settings", user.org)))
            .json(&json!({"authorizationDetailsTypes": [invoice]})),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // A schema with a keyword the validator does not enforce is refused.
    let (status, _, body) = call(
        user.api
            .put(app.url(&format!("/admin/organizations/{}/settings", user.org)))
            .json(&json!({"authorizationDetailsTypes": [{
                "type": "urn:x", "schema": {"type": "object", "properties": {"a": {"pattern": "^x"}}}
            }]})),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // The organization's type works for its client; the grant is enriched
    // with the type's locations (§7.1), which then filter by audience.
    let browser = Browser::new(&app);
    let details = json!([{"type": "urn:acme:invoice-read", "account": "42"}]);
    let (code, verifier) = authorized(&app, &browser, &user, &client_id, &details, false).await;
    let (status, _, tokens) = exchange(
        &app,
        &client_id,
        Some(&secret),
        &code,
        REDIRECT,
        Some(&verifier),
        &[],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    assert_eq!(
        tokens["authorization_details"][0]["locations"],
        json!(["https://api.acme.test"])
    );
    let (_, claims) = decode_jwt(tokens["access_token"].as_str().unwrap());
    // The token is for the deployment's default audience, not for
    // https://api.acme.test: the entry is not for it.
    assert_eq!(claims["authorization_details"], json!([]));
    db.cleanup().await;
}
