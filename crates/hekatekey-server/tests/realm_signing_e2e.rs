//! Per-realm signing algorithm overrides over real HTTP (issue #32):
//! a realm chooses ML-DSA-65 or ML-DSA-87 (through Hekatekey's organization
//! settings API or Keycloak's `defaultSignatureAlgorithm`). RS256, ES256
//! and PS256 are refused. A realm that sets nothing stays on ML-DSA-65.
//!
//! Covers access tokens, ID tokens, Keycloak wrapped refresh tokens, JWT
//! introspection, JARM, discovery metadata, JWKS key ordering, realm
//! `public_key` (the published RS256 SPKI DER, as in Keycloak's
//! PublicRealmResource), operator authorization, and Terraform drift safety.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::scim::send;
use testing::{database, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";

fn realm_url(app: &App, realm: &str) -> String {
    app.url(&format!("/realms/{realm}"))
}

async fn bearer_from_session(app: &App, user: &User) -> reqwest::Client {
    let resp = send(user.api.post(app.url("/auth/token"))).await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    let token = resp.body["access_token"].as_str().unwrap();
    let mut headers = reqwest::header::HeaderMap::new();
    headers.insert(
        reqwest::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

/// Create an organization with slug `slug` and return its owner.
async fn create_org_realm(app: &App, email: &str, slug: &str) -> User {
    let user = signup(app, email, slug).await;
    let resp = send(
        user.api
            .put(app.url("/organizations/current/slug"))
            .json(&json!({ "slug": slug })),
    )
    .await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    user
}

async fn post_form(url: &str, client: (&str, &str), form: &[(&str, &str)]) -> (u16, Value) {
    let response = reqwest::Client::new()
        .post(url)
        .basic_auth(client.0, Some(client.1))
        .form(form)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or(Value::Null))
}

async fn verify_against_realm_jwks(app: &App, realm: &str, token: &str) -> (Value, Value) {
    let certs_url = format!("{}/protocol/openid-connect/certs", realm_url(app, realm));
    let jwks: hekatekey_identity::signing_key::Jwks = reqwest::get(&certs_url)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let verified =
        hekatekey_identity::token::verify_jws(token, &jwks).expect("token verifies against certs");
    let (header, _) = decode_jwt(token);
    let payload: Value = serde_json::from_slice(&verified.payload).unwrap();
    (header, payload)
}

/// Complete authorization code flow under `/realms/{realm}` and return the
/// token endpoint response.
async fn sign_in_realm(
    app: &App,
    realm: &str,
    email: &str,
    client_id: &str,
    secret: &str,
) -> Value {
    let base = realm_url(app, realm);
    let browser = Browser::new(app);
    let request = Authorize::new(client_id, REDIRECT).set("scope", "openid profile email");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let next = browser.login(&login, email, PASSWORD).await;
    let landing = match next.param("code") {
        Some(_) => next,
        None => browser.approve(&next.page()).await,
    };
    let code = landing.param("code").expect("authorization code");
    let (status, tokens) = post_form(
        &format!("{base}/protocol/openid-connect/token"),
        (client_id, secret),
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", request.verifier.as_deref().unwrap()),
        ],
    )
    .await;
    assert_eq!(status, 200, "{tokens}");
    tokens
}

/// Complete a JARM (`response_mode=query.jwt`) authorization request under
/// `/realms/{realm}` and return the signed authorization response JWT.
async fn jarm_in_realm(app: &App, realm: &str, email: &str, client_id: &str) -> String {
    let base = realm_url(app, realm);
    let browser = Browser::new(app);
    let request = Authorize::new(client_id, REDIRECT)
        .set("scope", "openid")
        .set("response_mode", "query.jwt");
    let url = request
        .url(&base)
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let next = browser.login(&login, email, PASSWORD).await;
    let landing = match next.param("response") {
        Some(_) => next,
        None => browser.approve(&next.page()).await,
    };
    landing.param("response").expect("JARM response JWT")
}

/// Call `/realms/{realm}/protocol/openid-connect/token/introspect` asking for
/// a signed JWT response (RFC 9701).
async fn introspect_jwt_in_realm(
    app: &App,
    realm: &str,
    client_id: &str,
    secret: &str,
    token: &str,
) -> String {
    let url = format!(
        "{}/protocol/openid-connect/token/introspect",
        realm_url(app, realm)
    );
    let resp = reqwest::Client::new()
        .post(&url)
        .header(
            reqwest::header::ACCEPT,
            "application/token-introspection+jwt",
        )
        .basic_auth(client_id, Some(secret))
        .form(&[("token", token)])
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    assert!(resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.starts_with("application/token-introspection+jwt")));
    resp.text().await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn realms_sign_only_with_ml_dsa() {
    let Some(db) = database("realm_signing_multi").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;

    // Platform operator + "modern" realm (stays on deployment default ML-DSA-65).
    let ops = create_org_realm(&app, "ops@example.com", "modern").await;
    make_operator(&app, &ops).await;
    let ops_bearer = bearer_from_session(&app, &ops).await;

    let other = create_org_realm(&app, "other@example.com", "other").await;
    for classical in ["RS256", "ES256", "PS256"] {
        let refused = send(
            ops.api
                .put(app.url(&format!("/admin/organizations/{}/settings", other.org)))
                .json(&json!({ "signingAlgorithm": classical })),
        )
        .await;
        assert_eq!(refused.status, 400, "{classical}: {}", refused.text);
        let refused = send(
            ops_bearer
                .put(app.url("/admin/realms/other"))
                .json(&json!({ "defaultSignatureAlgorithm": classical })),
        )
        .await;
        assert_eq!(refused.status, 400, "{classical}: {}", refused.text);
    }
    let create_classical = send(ops_bearer.post(app.url("/admin/realms")).json(&json!({
        "realm": "classical-realm",
        "defaultSignatureAlgorithm": "PS256"
    })))
    .await;
    assert_eq!(create_classical.status, 400, "{}", create_classical.text);
    let orphan = send(ops_bearer.get(app.url("/admin/realms/classical-realm"))).await;
    assert_eq!(orphan.status, 404, "{}", orphan.text);

    let set_pq = send(
        ops.api
            .put(app.url(&format!("/admin/organizations/{}/settings", other.org)))
            .json(&json!({ "signingAlgorithm": "ML-DSA-87" })),
    )
    .await;
    assert_eq!(set_pq.status, 200, "{}", set_pq.text);
    assert_eq!(set_pq.body["overrides"]["signingAlgorithm"], "ML-DSA-87");

    // Register clients after the override so the default response algorithm
    // is the realm's.
    let (modern_cid, modern_sec) = register(&app, &ops, web_client(REDIRECT)).await;
    let (other_cid, other_sec) = register(&app, &other, web_client(REDIRECT)).await;

    let modern_repr = send(ops_bearer.get(app.url("/admin/realms/modern"))).await;
    assert_eq!(modern_repr.status, 200, "{}", modern_repr.text);
    assert!(
        modern_repr.body.get("defaultSignatureAlgorithm").is_none(),
        "default realm omits defaultSignatureAlgorithm to avoid Terraform drift: {}",
        modern_repr.body
    );
    let other_repr = send(ops_bearer.get(app.url("/admin/realms/other"))).await;
    assert_eq!(other_repr.status, 200, "{}", other_repr.text);
    assert_eq!(other_repr.body["defaultSignatureAlgorithm"], "ML-DSA-87");

    let cases = [
        (
            "modern",
            "ops@example.com",
            modern_cid.as_str(),
            modern_sec.as_deref().unwrap(),
            "ML-DSA-65",
        ),
        (
            "other",
            "other@example.com",
            other_cid.as_str(),
            other_sec.as_deref().unwrap(),
            "ML-DSA-87",
        ),
    ];

    let mut public_keys = std::collections::HashMap::new();

    for (realm, email, cid, secret, expected_alg) in cases {
        let base = realm_url(&app, realm);

        // Discovery advertises the realm's configured signing and response algorithms.
        let discovery: Value = reqwest::get(format!("{base}/.well-known/openid-configuration"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(
            discovery["access_token_signing_alg_values_supported"],
            json!([expected_alg]),
            "{realm}"
        );
        assert_eq!(
            discovery["id_token_signing_alg_values_supported"][0], expected_alg,
            "{realm}"
        );
        assert_eq!(
            discovery["authorization_signing_alg_values_supported"][0], expected_alg,
            "{realm}"
        );
        assert_eq!(
            discovery["introspection_signing_alg_values_supported"][0], expected_alg,
            "{realm}"
        );

        // JWKS places the realm's active signing key first while keeping all algorithms published.
        let certs: Value = reqwest::get(format!("{base}/protocol/openid-connect/certs"))
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let keys = certs["keys"].as_array().unwrap();
        assert_eq!(keys[0]["alg"], expected_alg, "{realm}: first JWK");
        let mut algs: Vec<&str> = keys.iter().map(|k| k["alg"].as_str().unwrap()).collect();
        algs.sort();
        algs.dedup();
        assert_eq!(
            algs,
            vec!["ES256", "ML-DSA-65", "ML-DSA-87", "PS256", "RS256"],
            "{realm}"
        );

        // Realm info `public_key` carries the active RS256 SPKI DER, as in
        // Keycloak's `PublicRealmResource.realmRep`.
        let info: Value = reqwest::get(&base).await.unwrap().json().await.unwrap();
        let pub_key = info["public_key"].as_str().expect("public_key string");
        public_keys.insert(realm, pub_key.to_string());
        assert!(
            pub_key.starts_with("MII"),
            "{realm} returns active RS256 SPKI DER: {pub_key}"
        );

        // Authorization code flow: access token, ID token and wrapped refresh token
        // all carry `expected_alg` and verify against the realm's JWKS.
        let tokens = sign_in_realm(&app, realm, email, cid, secret).await;
        let access = tokens["access_token"].as_str().unwrap();
        let id_token = tokens["id_token"].as_str().unwrap();
        let refresh = tokens["refresh_token"].as_str().unwrap();

        let (at_hdr, at_claims) = verify_against_realm_jwks(&app, realm, access).await;
        assert_eq!(at_hdr["alg"], expected_alg, "{realm} access_token alg");
        assert_eq!(at_claims["iss"], base);

        let (id_hdr, id_claims) = verify_against_realm_jwks(&app, realm, id_token).await;
        assert_eq!(id_hdr["alg"], expected_alg, "{realm} id_token alg");
        assert_eq!(id_claims["iss"], base);

        let (rt_hdr, rt_claims) = verify_against_realm_jwks(&app, realm, refresh).await;
        assert_eq!(rt_hdr["alg"], expected_alg, "{realm} refresh_token alg");
        assert_eq!(rt_claims["typ"], "Refresh");

        // UserInfo works with the realm's token.
        let userinfo = reqwest::Client::new()
            .get(format!("{base}/protocol/openid-connect/userinfo"))
            .bearer_auth(access)
            .send()
            .await
            .unwrap();
        assert_eq!(userinfo.status().as_u16(), 200, "{realm} userinfo");

        // JWT introspection response (RFC 9701) uses the realm's response signing algorithm.
        let introspect_jwt = introspect_jwt_in_realm(&app, realm, cid, secret, access).await;
        let (int_hdr, int_claims) = verify_against_realm_jwks(&app, realm, &introspect_jwt).await;
        assert_eq!(
            int_hdr["alg"], expected_alg,
            "{realm} introspection JWT alg"
        );
        assert_eq!(int_claims["token_introspection"]["active"], true);

        // JARM authorization response uses the realm's response signing algorithm.
        let jarm_jwt = jarm_in_realm(&app, realm, email, cid).await;
        let (jarm_hdr, jarm_claims) = verify_against_realm_jwks(&app, realm, &jarm_jwt).await;
        assert_eq!(jarm_hdr["alg"], expected_alg, "{realm} JARM alg");
        assert!(jarm_claims["code"].is_string());
    }

    // Every realm publishes the same RS256 SPKI DER in `public_key`
    // (Keycloak's `PublicRealmResource` always returns that key). Signing
    // stays on ML-DSA.
    assert_eq!(public_keys["modern"], public_keys["other"]);

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn split_signing_overrides_and_realm_admin_restrictions() {
    let Some(db) = database("realm_signing_acl").await else {
        return;
    };
    let app = spawn(&db, json!({})).await;

    let ops = create_org_realm(&app, "ops@example.com", "platform").await;
    make_operator(&app, &ops).await;
    let ops_bearer = bearer_from_session(&app, &ops).await;

    let tenant = create_org_realm(&app, "owner@example.com", "acme").await;
    let tenant_bearer = bearer_from_session(&app, &tenant).await;

    for classical in ["RS256", "ES256", "PS256"] {
        let refused = send(
            ops.api
                .put(app.url(&format!("/admin/organizations/{}/settings", tenant.org)))
                .json(&json!({
                    "signingAlgorithm": classical,
                    "responseSigningAlgorithm": classical
                })),
        )
        .await;
        assert_eq!(refused.status, 400, "{classical}: {}", refused.text);
    }

    // Split override: ML-DSA-87 access tokens, ML-DSA-65 signed responses.
    let split = send(
        ops.api
            .put(app.url(&format!("/admin/organizations/{}/settings", tenant.org)))
            .json(&json!({
                "signingAlgorithm": "ML-DSA-87",
                "responseSigningAlgorithm": "ML-DSA-65"
            })),
    )
    .await;
    assert_eq!(split.status, 200, "{}", split.text);

    let certs: Value = reqwest::get(format!(
        "{}/protocol/openid-connect/certs",
        realm_url(&app, "acme")
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(certs["keys"][0]["alg"], "ML-DSA-87");
    assert_eq!(certs["keys"][1]["alg"], "ML-DSA-65");

    let (cid, sec) = register(&app, &tenant, web_client(REDIRECT)).await;
    let secret = sec.as_deref().unwrap();
    let tokens = sign_in_realm(&app, "acme", &tenant.email, &cid, secret).await;
    let (at_hdr, _) =
        verify_against_realm_jwks(&app, "acme", tokens["access_token"].as_str().unwrap()).await;
    let (id_hdr, _) =
        verify_against_realm_jwks(&app, "acme", tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(at_hdr["alg"], "ML-DSA-87");
    assert_eq!(id_hdr["alg"], "ML-DSA-65");

    let introspect_jwt = introspect_jwt_in_realm(
        &app,
        "acme",
        &cid,
        secret,
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    let (int_hdr, _) = verify_against_realm_jwks(&app, "acme", &introspect_jwt).await;
    assert_eq!(int_hdr["alg"], "ML-DSA-65");

    let jarm_jwt = jarm_in_realm(&app, "acme", &tenant.email, &cid).await;
    let (jarm_hdr, _) = verify_against_realm_jwks(&app, "acme", &jarm_jwt).await;
    assert_eq!(jarm_hdr["alg"], "ML-DSA-65");

    // A realm owner (non-operator) cannot change `defaultSignatureAlgorithm`.
    let denied = send(
        tenant_bearer
            .put(app.url("/admin/realms/acme"))
            .json(&json!({ "defaultSignatureAlgorithm": "ML-DSA-65" })),
    )
    .await;
    assert_eq!(denied.status, 403, "{}", denied.text);

    // Round-tripping the GET representation with an unchanged algorithm succeeds
    // for a non-operator and preserves the split `responseSigningAlgorithm`.
    let mut repr = send(tenant_bearer.get(app.url("/admin/realms/acme")))
        .await
        .body;
    assert_eq!(repr["defaultSignatureAlgorithm"], "ML-DSA-87");
    repr["displayName"] = json!("Acme Renamed");
    let unchanged = send(tenant_bearer.put(app.url("/admin/realms/acme")).json(&repr)).await;
    assert_eq!(unchanged.status, 204, "{}", unchanged.text);
    let org_settings = send(
        ops.api
            .get(app.url(&format!("/admin/organizations/{}/settings", tenant.org))),
    )
    .await;
    assert_eq!(
        org_settings.body["overrides"]["responseSigningAlgorithm"],
        "ML-DSA-65"
    );

    // Empty string is treated as omitted (Terraform unset).
    let empty = send(
        ops_bearer
            .put(app.url("/admin/realms/acme"))
            .json(&json!({ "defaultSignatureAlgorithm": "" })),
    )
    .await;
    assert_eq!(empty.status, 204, "{}", empty.text);

    // Unsupported algorithms are refused with 400 on both update and create,
    // and a failed create leaves no orphan realm behind.
    let bad_put = send(
        ops_bearer
            .put(app.url("/admin/realms/acme"))
            .json(&json!({ "defaultSignatureAlgorithm": "RS512" })),
    )
    .await;
    assert_eq!(bad_put.status, 400, "{}", bad_put.text);

    let bad_post = send(ops_bearer.post(app.url("/admin/realms")).json(&json!({
        "realm": "bad-alg-realm",
        "defaultSignatureAlgorithm": "HS256"
    })))
    .await;
    assert_eq!(bad_post.status, 400, "{}", bad_post.text);
    let orphan = send(ops_bearer.get(app.url("/admin/realms/bad-alg-realm"))).await;
    assert_eq!(orphan.status, 404, "{}", orphan.text);

    // `/admin/realms/{realm}/keys` lists the realm's active signing algorithm.
    let keys = send(ops_bearer.get(app.url("/admin/realms/acme/keys"))).await;
    assert_eq!(keys.status, 200, "{}", keys.text);
    assert!(keys.body["active"]["ML-DSA-87"].is_string());

    db.cleanup().await;
}
