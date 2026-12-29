//! JWT responses for token introspection (RFC 9701) over real HTTP: the
//! signed response a resource server asks for with `Accept`, its claims,
//! inactive tokens, the caller's registered algorithm, the metadata, and
//! registration refusing encryption. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oauth::{call, create_api_key, secret_of, token_request};
use testing::oidc::{decode_jwt, register, signup, verify_with_jwks, User};
use testing::{isolated_pool, spawn, App};

const JWT: &str = "application/token-introspection+jwt";

/// A confidential client acting as a resource server.
async fn resource_server(app: &App, user: &User, extra: Value) -> (String, String) {
    let mut metadata = json!({ "client_name": "Reports API", "grant_types": ["client_credentials"],
                               "response_types": [], "scope": "reports:read" });
    for (key, value) in extra.as_object().unwrap() {
        metadata[key] = value.clone();
    }
    let (id, secret) = register(app, user, metadata).await;
    (id, secret.unwrap())
}

async fn introspect_jwt(
    app: &App,
    basic: Option<(&str, &str)>,
    token: &str,
) -> (u16, reqwest::header::HeaderMap, String) {
    let mut request = reqwest::Client::new()
        .post(app.url("/oauth/introspect"))
        .header("accept", JWT)
        .form(&[("token", token)]);
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    (status, headers, response.text().await.unwrap())
}

// req: fapi2-ms-5.5.1-a
// req: rfc9701-4-a, rfc9701-5-a, rfc9701-5-b, rfc9701-5-c, rfc9701-5-d, rfc9701-5-e, rfc9701-5-f, rfc9701-5-j, rfc9701-6-a, rfc9701-5-h
#[tokio::test(flavor = "multi_thread")]
async fn a_resource_server_gets_a_signed_introspection_response() {
    let Some((pool, db)) = isolated_pool("introspection_jwt").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (rs_id, rs_secret) = resource_server(&app, &user, json!({})).await;
    let (key_id, key) = create_api_key(&app, &user.api, json!(["reports:read"])).await;
    let (_, _, tokens) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((&key_id, &secret_of(&key))),
        None,
    )
    .await;
    let access = tokens["access_token"].as_str().unwrap();

    let (status, headers, body) = introspect_jwt(&app, Some((&rs_id, &rs_secret)), access).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(headers["content-type"], JWT);
    assert_eq!(headers["cache-control"], "no-store");
    let (header, _) = decode_jwt(&body);
    assert_eq!(header["typ"], "token-introspection+jwt");
    // RFC 9701 §6 names RS256 as the default when the client registered no
    // `introspection_signed_response_alg`; Hekatekey deliberately defaults to
    // ML-DSA-65 (`tokens.responseSigningAlgorithm`), see docs.
    assert_eq!(
        header["alg"], "ML-DSA-65",
        "Hekatekey's post-quantum default"
    );
    let claims = verify_with_jwks(&app, &body).await;
    assert_eq!(claims["iss"], app.base);
    assert_eq!(claims["aud"], rs_id);
    assert!(claims["iat"].is_i64());
    assert!(claims.get("sub").is_none() && claims.get("exp").is_none());
    let inner = &claims["token_introspection"];
    assert_eq!(inner["active"], true);
    assert_eq!(inner["client_id"], key_id);
    assert_eq!(inner["scope"], "reports:read");
    assert!(
        inner["org_id"].is_string(),
        "service-specific members inside"
    );

    // A dynamically registered client cannot introspect another client's token,
    // only its own (or one naming it in `aud`).
    let (status, _, iat) = call(
        user.api
            .post(app.url(&format!(
                "/admin/organizations/{}/initial-access-tokens",
                user.org
            )))
            .json(&json!({})),
    )
    .await;
    assert_eq!(status, 201, "{iat}");
    let (status, _, dynamic) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/register"))
            .bearer_auth(iat["token"].as_str().unwrap())
            .json(&json!({
                "client_name": "Dynamic App",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "scope": "reports:read"
            })),
    )
    .await;
    assert_eq!(status, 201, "{dynamic}");
    let dyn_id = dynamic["client_id"].as_str().unwrap();
    let dyn_secret = dynamic["client_secret"].as_str().unwrap();
    let (_, _, dyn_other) = introspect_jwt(&app, Some((dyn_id, dyn_secret)), access).await;
    let dyn_other_claims = verify_with_jwks(&app, &dyn_other).await;
    assert_eq!(
        dyn_other_claims["token_introspection"],
        json!({ "active": false })
    );
    let (_, _, dyn_tokens) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((dyn_id, dyn_secret)),
        None,
    )
    .await;
    let dyn_access = dyn_tokens["access_token"].as_str().unwrap();
    let (_, _, dyn_own) = introspect_jwt(&app, Some((dyn_id, dyn_secret)), dyn_access).await;
    let dyn_own_claims = verify_with_jwks(&app, &dyn_own).await;
    assert_eq!(dyn_own_claims["token_introspection"]["active"], true);
    assert_eq!(dyn_own_claims["token_introspection"]["client_id"], dyn_id);

    // An unknown token: active false, and nothing else.
    let (_, _, body) = introspect_jwt(&app, Some((&rs_id, &rs_secret)), "not-a-token").await;
    let claims = verify_with_jwks(&app, &body).await;
    assert_eq!(claims["token_introspection"], json!({ "active": false }));
    // Plain JSON without the Accept header, as before.
    let (status, headers, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/introspect"))
            .basic_auth(&rs_id, Some(&rs_secret))
            .form(&[("token", access)]),
    )
    .await;
    assert_eq!(status, 200);
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    assert_eq!(body["active"], true);
    db.cleanup().await;
}

// req: fapi2-ms-6.2-a
// req: rfc9701-5-l, rfc9701-8.2-b, rfc9701-9-a, rfc9701-6-a, rfc9701-6-c, rfc9701-7-a
#[tokio::test(flavor = "multi_thread")]
async fn only_authenticated_callers_get_one_in_their_algorithm() {
    let Some((pool, db)) = isolated_pool("introspection_jwt_auth").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let other = signup(&app, "bob@example.com", "Globex").await;
    let (rs_id, rs_secret) = resource_server(
        &app,
        &user,
        json!({ "introspection_signed_response_alg": "ML-DSA-87" }),
    )
    .await;
    let (other_rs, other_secret) = resource_server(&app, &other, json!({})).await;
    let (key_id, key) = create_api_key(&app, &user.api, json!(["reports:read"])).await;
    let (_, _, tokens) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((&key_id, &secret_of(&key))),
        None,
    )
    .await;
    let access = tokens["access_token"].as_str().unwrap();

    // No authentication: 400.
    let (status, _, body) = introspect_jwt(&app, None, access).await;
    assert_eq!(status, 400, "{body}");
    let body: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body["error"], "invalid_request");
    // A wrong secret: invalid_client.
    let (status, _, _) = introspect_jwt(&app, Some((&rs_id, "wrong")), access).await;
    assert_eq!(status, 401);
    // The registered algorithm.
    let (_, _, body) = introspect_jwt(&app, Some((&rs_id, &rs_secret)), access).await;
    assert_eq!(decode_jwt(&body).0["alg"], "ML-DSA-87");
    // A resource server of another organization learns nothing.
    let (_, _, body) = introspect_jwt(&app, Some((&other_rs, &other_secret)), access).await;
    let claims = verify_with_jwks(&app, &body).await;
    assert_eq!(claims["token_introspection"], json!({ "active": false }));
    assert_eq!(claims["aud"], other_rs);

    // Registration refuses encryption, which is not offered.
    for bad in [
        json!({ "introspection_encrypted_response_alg": "RSA-OAEP" }),
        json!({ "introspection_encrypted_response_enc": "A128CBC-HS256" }),
        json!({ "introspection_signed_response_alg": "none" }),
        json!({ "introspection_signed_response_alg": "ES256" }),
        json!({ "introspection_signed_response_alg": "PS256" }),
        json!({ "introspection_signed_response_alg": "RS256" }),
    ] {
        let mut metadata = json!({ "client_name": "x", "grant_types": ["client_credentials"], "response_types": [] });
        for (k, v) in bad.as_object().unwrap() {
            metadata[k] = v.clone();
        }
        let response = user
            .api
            .post(app.url(&format!("/admin/organizations/{}/clients", user.org)))
            .json(&metadata)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 400, "{bad}");
    }
    let (_, _, metadata) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    let algs = metadata["introspection_signing_alg_values_supported"]
        .as_array()
        .unwrap();
    assert_eq!(algs, &vec![json!("ML-DSA-65"), json!("ML-DSA-87")]);
    assert!(metadata
        .get("introspection_encryption_alg_values_supported")
        .is_none());
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_signed_response_has_the_scopes_the_members_role_holds_now() {
    let Some((pool, db)) = isolated_pool("introspection_jwt_role").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = signup(&app, "ada@example.com", "Acme").await;
    let (key_id, key) = create_api_key(&app, &user.api, json!(["reports:read"])).await;
    let (_, _, pair) = call(user.api.post(app.url("/auth/token"))).await;
    let access = pair["access_token"].as_str().unwrap();
    for (role, scope) in [
        ("owner", "reports:read reports:write"),
        ("viewer", "reports:read"),
    ] {
        sqlx::query("UPDATE hekatekey_memberships SET role = $1")
            .bind(role)
            .execute(&pool)
            .await
            .unwrap();
        let basic = Some((key_id.as_str(), secret_of(&key)));
        let basic = basic.as_ref().map(|(id, secret)| (*id, secret.as_str()));
        let (status, _, body) = introspect_jwt(&app, basic, access).await;
        assert_eq!(status, 200, "{body}");
        let claims = verify_with_jwks(&app, &body).await;
        assert_eq!(claims["token_introspection"]["scope"], scope, "{role}");
    }
    db.cleanup().await;
}
