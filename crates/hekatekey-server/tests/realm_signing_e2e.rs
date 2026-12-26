//! Per-realm signing algorithm overrides over real HTTP (issue #32):
//! one realm can choose RS256, ES256 or PS256 (through Hekatekey's
//! organization settings API or Keycloak's `defaultSignatureAlgorithm`)
//! while other realms on the same deployment keep ML-DSA-65.
//!
//! Covers access tokens, ID tokens, Keycloak wrapped refresh tokens, JWT
//! introspection, JARM, discovery metadata, JWKS key ordering, realm
//! `public_key` (active RS256 SPKI DER, as in Keycloak's PublicRealmResource),
//! operator authorization, Terraform drift safety, and reverting to the
//! deployment default.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;
use serde_json::{json, Value};
use testing::oidc::*;
use testing::scim::send;
use testing::{isolated_pool, spawn, App};

const REDIRECT: &str = "https://app.example.test/callback";
const CLIENT_SECRET: &str = "realm-signing-secret-0123456789abcdef012345";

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
async fn realms_choose_classical_signing_independently_while_others_keep_ml_dsa() {
    let Some((pool, db)) = isolated_pool("realm_signing_multi").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;

    // Platform operator + "modern" realm (stays on deployment default ML-DSA-65).
    let ops = create_org_realm(&app, "ops@example.com", "modern").await;
    make_operator(&app, &ops).await;
    let ops_bearer = bearer_from_session(&app, &ops).await;

    // "legacy-rsa" switched via native organization settings API.
    let rsa_user = create_org_realm(&app, "rsa@example.com", "legacy-rsa").await;
    let set_rsa = send(
        ops.api
            .put(app.url(&format!("/admin/organizations/{}/settings", rsa_user.org)))
            .json(&json!({ "signingAlgorithm": "RS256" })),
    )
    .await;
    assert_eq!(set_rsa.status, 200, "{}", set_rsa.text);
    assert_eq!(set_rsa.body["overrides"]["signingAlgorithm"], "RS256");

    // "legacy-ec" switched via Keycloak Admin API `defaultSignatureAlgorithm`.
    let ec_user = create_org_realm(&app, "ec@example.com", "legacy-ec").await;
    let set_ec = send(
        ops_bearer
            .put(app.url("/admin/realms/legacy-ec"))
            .json(&json!({ "defaultSignatureAlgorithm": "ES256" })),
    )
    .await;
    assert_eq!(set_ec.status, 204, "{}", set_ec.text);

    // "legacy-pss" created via Keycloak Admin API with `defaultSignatureAlgorithm: PS256`.
    let create_pss = send(ops_bearer.post(app.url("/admin/realms")).json(&json!({
        "realm": "legacy-pss",
        "displayName": "Legacy PSS",
        "defaultSignatureAlgorithm": "PS256"
    })))
    .await;
    assert_eq!(create_pss.status, 201, "{}", create_pss.text);
    let create_pss_user = send(
        ops_bearer
            .post(app.url("/admin/realms/legacy-pss/users"))
            .json(&json!({
                "username": "pss@example.com",
                "email": "pss@example.com",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD, "temporary": false }]
            })),
    )
    .await;
    assert_eq!(create_pss_user.status, 201, "{}", create_pss_user.text);
    let create_pss_client = send(
        ops_bearer
            .post(app.url("/admin/realms/legacy-pss/clients"))
            .json(&json!({
                "clientId": "pss-app",
                "redirectUris": [REDIRECT],
                "standardFlowEnabled": true,
                "secret": CLIENT_SECRET
            })),
    )
    .await;
    assert_eq!(create_pss_client.status, 201, "{}", create_pss_client.text);

    // Register clients AFTER realm settings are applied so default
    // `id_token_signed_response_alg` picks up each realm's algorithm.
    let (modern_cid, modern_sec) = register(&app, &ops, web_client(REDIRECT)).await;
    let (rsa_cid, rsa_sec) = register(&app, &rsa_user, web_client(REDIRECT)).await;
    let (ec_cid, ec_sec) = register(&app, &ec_user, web_client(REDIRECT)).await;

    // Verify Admin API representation: omitted on modern (Terraform zero-drift),
    // populated on the three realms with overrides.
    let modern_repr = send(ops_bearer.get(app.url("/admin/realms/modern"))).await;
    assert_eq!(modern_repr.status, 200, "{}", modern_repr.text);
    assert!(
        modern_repr.body.get("defaultSignatureAlgorithm").is_none(),
        "default realm omits defaultSignatureAlgorithm to avoid Terraform drift: {}",
        modern_repr.body
    );
    for (realm, expected) in [
        ("legacy-rsa", "RS256"),
        ("legacy-ec", "ES256"),
        ("legacy-pss", "PS256"),
    ] {
        let repr = send(ops_bearer.get(app.url(&format!("/admin/realms/{realm}")))).await;
        assert_eq!(repr.status, 200, "{}", repr.text);
        assert_eq!(repr.body["defaultSignatureAlgorithm"], expected, "{realm}");
    }

    let cases = [
        (
            "modern",
            "ops@example.com",
            modern_cid.as_str(),
            modern_sec.as_deref().unwrap(),
            "ML-DSA-65",
        ),
        (
            "legacy-rsa",
            "rsa@example.com",
            rsa_cid.as_str(),
            rsa_sec.as_deref().unwrap(),
            "RS256",
        ),
        (
            "legacy-ec",
            "ec@example.com",
            ec_cid.as_str(),
            ec_sec.as_deref().unwrap(),
            "ES256",
        ),
        (
            "legacy-pss",
            "pss@example.com",
            "pss-app",
            CLIENT_SECRET,
            "PS256",
        ),
    ];

    let mut public_keys = std::collections::HashMap::new();
    let mut rsa_access_token = String::new();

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

        if realm == "legacy-rsa" {
            rsa_access_token = access.to_string();
        }
    }

    // Every realm publishes the same active RS256 SPKI DER in `public_key`
    // (Keycloak's `PublicRealmResource` always returns the active RS256 key).
    assert_eq!(public_keys["modern"], public_keys["legacy-rsa"]);
    assert_eq!(public_keys["legacy-ec"], public_keys["legacy-rsa"]);
    assert_eq!(public_keys["legacy-pss"], public_keys["legacy-rsa"]);

    // Removing the organization's overrides reverts legacy-rsa to ML-DSA-65
    // without invalidating previously minted RS256 tokens.
    let reset = send(
        ops.api
            .delete(app.url(&format!("/admin/organizations/{}/settings", rsa_user.org))),
    )
    .await;
    assert_eq!(reset.status, 204, "{}", reset.text);

    let still_valid = reqwest::Client::new()
        .get(format!(
            "{}/protocol/openid-connect/userinfo",
            realm_url(&app, "legacy-rsa")
        ))
        .bearer_auth(&rsa_access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        still_valid.status().as_u16(),
        200,
        "RS256 token minted before reverting stays valid"
    );

    let after_reset = send(rsa_user.api.post(app.url("/auth/token"))).await;
    assert_eq!(after_reset.status, 200, "{}", after_reset.text);
    let (hdr, _) = decode_jwt(after_reset.body["access_token"].as_str().unwrap());
    assert_eq!(hdr["alg"], "ML-DSA-65");

    let repr = send(ops_bearer.get(app.url("/admin/realms/legacy-rsa"))).await;
    assert!(repr.body.get("defaultSignatureAlgorithm").is_none());

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn split_signing_overrides_and_realm_admin_restrictions() {
    let Some((pool, db)) = isolated_pool("realm_signing_acl").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;

    let ops = create_org_realm(&app, "ops@example.com", "platform").await;
    make_operator(&app, &ops).await;
    let ops_bearer = bearer_from_session(&app, &ops).await;

    let tenant = create_org_realm(&app, "owner@example.com", "acme").await;
    let tenant_bearer = bearer_from_session(&app, &tenant).await;

    // Split override: RS256 access tokens, ES256 signed responses.
    let split = send(
        ops.api
            .put(app.url(&format!("/admin/organizations/{}/settings", tenant.org)))
            .json(&json!({
                "signingAlgorithm": "RS256",
                "responseSigningAlgorithm": "ES256"
            })),
    )
    .await;
    assert_eq!(split.status, 200, "{}", split.text);

    // JWKS orders RS256 first and ES256 second.
    let certs: Value = reqwest::get(format!(
        "{}/protocol/openid-connect/certs",
        realm_url(&app, "acme")
    ))
    .await
    .unwrap()
    .json()
    .await
    .unwrap();
    assert_eq!(certs["keys"][0]["alg"], "RS256");
    assert_eq!(certs["keys"][1]["alg"], "ES256");

    let (cid, sec) = register(&app, &tenant, web_client(REDIRECT)).await;
    let secret = sec.as_deref().unwrap();
    let tokens = sign_in_realm(&app, "acme", &tenant.email, &cid, secret).await;
    let (at_hdr, _) =
        verify_against_realm_jwks(&app, "acme", tokens["access_token"].as_str().unwrap()).await;
    let (id_hdr, _) =
        verify_against_realm_jwks(&app, "acme", tokens["id_token"].as_str().unwrap()).await;
    assert_eq!(at_hdr["alg"], "RS256");
    assert_eq!(id_hdr["alg"], "ES256");

    let introspect_jwt = introspect_jwt_in_realm(
        &app,
        "acme",
        &cid,
        secret,
        tokens["access_token"].as_str().unwrap(),
    )
    .await;
    let (int_hdr, _) = verify_against_realm_jwks(&app, "acme", &introspect_jwt).await;
    assert_eq!(int_hdr["alg"], "ES256");

    let jarm_jwt = jarm_in_realm(&app, "acme", &tenant.email, &cid).await;
    let (jarm_hdr, _) = verify_against_realm_jwks(&app, "acme", &jarm_jwt).await;
    assert_eq!(jarm_hdr["alg"], "ES256");

    // A realm owner (non-operator) cannot change `defaultSignatureAlgorithm`.
    let denied = send(
        tenant_bearer
            .put(app.url("/admin/realms/acme"))
            .json(&json!({ "defaultSignatureAlgorithm": "PS256" })),
    )
    .await;
    assert_eq!(denied.status, 403, "{}", denied.text);

    // Round-tripping the GET representation with an unchanged algorithm succeeds
    // for a non-operator and preserves the split `responseSigningAlgorithm`.
    let mut repr = send(tenant_bearer.get(app.url("/admin/realms/acme")))
        .await
        .body;
    assert_eq!(repr["defaultSignatureAlgorithm"], "RS256");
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
        "ES256"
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
    assert!(keys.body["active"]["RS256"].is_string());

    db.cleanup().await;
}
