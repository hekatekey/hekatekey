//! End-to-end tests for strict post-quantum (`PQC-Only`) mode:
//! 1. JWS / Token `tokens.pqcOnly` toggle:
//!    - Settings validation (rejects classical algorithms, FAPI 2.0 conflict,
//!      classical-only DPoP, and classical org/realm overrides)
//!    - Discovery metadata advertises only `ML-DSA-65` / `ML-DSA-87` across
//!      every `*_signing_alg_values_supported` list
//!    - Client registration & update reject classical signing algorithms
//!    - Inbound JWS verification (JAR, `private_key_jwt`, `jwt-bearer`, DPoP,
//!      token exchange) rejects `ES256` and accepts `ML-DSA-65`
//!    - Full `ML-DSA-65` authorization-code + ID token + `SHAKE256` `at_hash`
//!      issuance and verification
//!    - Default `pqcOnly: false` leaves classical OIDC / FAPI behavior unchanged
//! 2. Native TLS 1.3 `X25519MLKEM768`-only toggle (`pqc_only = true`):
//!    - Accepts TLS 1.3 clients offering `X25519MLKEM768`
//!    - Rejects TLS 1.2 clients and TLS 1.3 clients offering only classical
//!      `X25519` key exchange
//!    - Default `pqc_only = false` preserves classical TLS fallback

use std::net::SocketAddr;
use std::sync::Arc;

use axum::http::Method;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::oidc::half_hash;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_server::mtls::tls::{serve as serve_tls, NativeTls};
use hekatekey_server::testing::oauth::{add_member, call, claims_of, token_request};
use hekatekey_server::testing::oidc::{register, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, world_with};
use hekatekey_server::testing::scim::send;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

const REDIRECT: &str = "https://pqc-client.example.test/cb";

fn jwt_header(token: &str) -> Value {
    let seg = token.split('.').next().expect("header segment");
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seg).unwrap()).unwrap()
}

fn dpop_proof_with_key(key: &JwsSigningKey, method: &str, htu: &str, ath: Option<&str>) -> String {
    let mut jwk = key.public_jwk("dpop").unwrap();
    if let Some(obj) = jwk.as_object_mut() {
        obj.remove("kid");
        if !key.algorithm().is_post_quantum() {
            obj.remove("alg");
        }
    }
    let header = json!({
        "typ": "dpop+jwt",
        "alg": key.algorithm().as_str(),
        "jwk": jwk,
    });
    let mut payload = json!({
        "jti": Uuid::new_v4().to_string(),
        "htm": method,
        "htu": htu,
        "iat": Utc::now().timestamp(),
    });
    if let Some(ath) = ath {
        payload["ath"] = json!(ath);
    }
    key.sign_raw_header(&header, &payload).unwrap()
}

fn client_assertion_with_key(key: &JwsSigningKey, kid: &str, client_id: &str, aud: &str) -> String {
    let now = Utc::now().timestamp();
    key.sign(
        &json!({
            "alg": key.algorithm().as_str(),
            "kid": kid,
            "typ": "JWT",
        }),
        &json!({
            "iss": client_id,
            "sub": client_id,
            "aud": aud,
            "iat": now,
            "exp": now + 120,
            "jti": Uuid::new_v4().to_string(),
        }),
    )
    .unwrap()
}

// ── 1. Settings validation & FAPI incompatibility ────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn pqc_only_settings_validation_and_fapi_incompatibility() {
    let Some(world) = world("pqc_only_settings").await else {
        return;
    };

    let (status, _, current) = call(world.owner.api.get(world.app.url("/admin/settings"))).await;
    assert_eq!(status, 200, "{current}");
    let base_settings = current["settings"].clone();
    assert_eq!(base_settings["tokens"]["pqcOnly"], json!(false));

    // Reject classical signingAlgorithm when pqcOnly: true.
    for alg in ["ES256", "RS256", "PS256"] {
        let mut candidate = base_settings.clone();
        candidate["tokens"]["pqcOnly"] = json!(true);
        candidate["tokens"]["signingAlgorithm"] = json!(alg);
        let (status, _, body) = call(
            world
                .owner
                .api
                .put(world.app.url("/admin/settings"))
                .json(&candidate),
        )
        .await;
        assert_eq!(status, 400, "signingAlgorithm {alg} must fail: {body}");
    }

    // Reject classical responseSigningAlgorithm when pqcOnly: true.
    let mut bad_resp = base_settings.clone();
    bad_resp["tokens"]["pqcOnly"] = json!(true);
    bad_resp["tokens"]["responseSigningAlgorithm"] = json!("ES256");
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .json(&bad_resp),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // Reject incompatible FAPI 2.0 + pqcOnly combination.
    let mut fapi_conflict = base_settings.clone();
    fapi_conflict["tokens"]["pqcOnly"] = json!(true);
    fapi_conflict["fapiProfile"] = json!("fapi2-security");
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .json(&fapi_conflict),
    )
    .await;
    assert_eq!(status, 400, "FAPI + pqcOnly must be rejected: {body}");

    // Enable pqcOnly: true cleanly with ML-DSA-65.
    let mut enabled = base_settings.clone();
    enabled["tokens"]["pqcOnly"] = json!(true);
    enabled["tokens"]["signingAlgorithm"] = json!("ML-DSA-65");
    enabled["tokens"]["responseSigningAlgorithm"] = json!("ML-DSA-65");
    let (status, _, saved) = call(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .json(&enabled),
    )
    .await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["settings"]["tokens"]["pqcOnly"], json!(true));

    // Organization settings override with classical algorithm or FAPI must fail.
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url(&format!(
                "/admin/organizations/{}/settings",
                world.owner.org
            )))
            .json(&json!({ "signingAlgorithm": "ES256" })),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url(&format!(
                "/admin/organizations/{}/settings",
                world.owner.org
            )))
            .json(&json!({ "fapiProfile": "fapi2-security" })),
    )
    .await;
    assert_eq!(status, 400, "{body}");

    // Organization settings override with ML-DSA-87 succeeds.
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url(&format!(
                "/admin/organizations/{}/settings",
                world.owner.org
            )))
            .json(&json!({ "signingAlgorithm": "ML-DSA-87" })),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Keycloak realm update setting classical defaultSignatureAlgorithm must fail.
    let kc_bad = world
        .admin(
            Method::PUT,
            "",
            json!({ "defaultSignatureAlgorithm": "RS256" }),
        )
        .await;
    assert_eq!(kc_bad.status, 400, "{}", kc_bad.text);

    world.done().await;
}

// ── 2. Discovery metadata in pqcOnly: true vs pqcOnly: false ─────────────

#[tokio::test(flavor = "multi_thread")]
async fn pqc_only_discovery_advertises_only_post_quantum_algorithms() {
    let Some(pqc_world) = world_with(
        "pqc_only_disc_on",
        json!({
            "tokens": { "pqcOnly": true },
            "ciba": { "enabled": true }
        }),
    )
    .await
    else {
        return;
    };

    let (status, _, doc) =
        call(reqwest::Client::new().get(pqc_world.app.url("/.well-known/openid-configuration")))
            .await;
    assert_eq!(status, 200, "{doc}");

    let strictly_ml_dsa_fields = [
        "id_token_signing_alg_values_supported",
        "userinfo_signing_alg_values_supported",
        "authorization_signing_alg_values_supported",
        "introspection_signing_alg_values_supported",
        "access_token_signing_alg_values_supported",
        "request_object_signing_alg_values_supported",
        "dpop_signing_alg_values_supported",
        "backchannel_authentication_request_signing_alg_values_supported",
    ];
    for field in strictly_ml_dsa_fields {
        let list = doc[field]
            .as_array()
            .unwrap_or_else(|| panic!("missing discovery array `{field}`: {doc}"));
        assert!(!list.is_empty(), "`{field}` must not be empty");
        for entry in list {
            let name = entry.as_str().expect("string alg");
            assert!(
                matches!(name, "ML-DSA-65" | "ML-DSA-87"),
                "discovery `{field}` advertised non-PQC algorithm `{name}` in pqcOnly mode: {list:?}"
            );
        }
    }

    // Endpoint auth signing algs align with client registration policy:
    // asymmetric ML-DSA + symmetric HMAC-SHA256+ (for `client_secret_jwt`),
    // never classical asymmetric algorithms (`ES*`/`RS*`/`PS*`/`EdDSA`).
    let auth_alg_fields = [
        "token_endpoint_auth_signing_alg_values_supported",
        "introspection_endpoint_auth_signing_alg_values_supported",
        "revocation_endpoint_auth_signing_alg_values_supported",
    ];
    for field in auth_alg_fields {
        let list = doc[field]
            .as_array()
            .unwrap_or_else(|| panic!("missing discovery array `{field}`: {doc}"));
        assert!(!list.is_empty(), "`{field}` must not be empty");
        for entry in list {
            let name = entry.as_str().expect("string alg");
            assert!(
                matches!(name, "ML-DSA-65" | "ML-DSA-87" | "HS256" | "HS384" | "HS512"),
                "discovery `{field}` advertised classical asymmetric algorithm `{name}` in pqcOnly mode: {list:?}"
            );
        }
    }
    pqc_world.done().await;

    // Default pqcOnly: false keeps classical algorithms advertised for backwards compatibility.
    let Some(default_world) = world("pqc_only_disc_off").await else {
        return;
    };
    let (status, _, doc) = call(
        reqwest::Client::new().get(default_world.app.url("/.well-known/openid-configuration")),
    )
    .await;
    assert_eq!(status, 200, "{doc}");
    let id_algs: Vec<&str> = doc["id_token_signing_alg_values_supported"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(id_algs.contains(&"ML-DSA-65"));
    assert!(id_algs.contains(&"ES256"));
    assert!(id_algs.contains(&"RS256"));
    default_world.done().await;
}

// ── 3. Client registration & update enforcement ──────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn pqc_only_client_registration_rejects_classical_and_accepts_ml_dsa() {
    let Some(world) = world_with(
        "pqc_only_client_reg",
        json!({ "tokens": { "pqcOnly": true } }),
    )
    .await
    else {
        return;
    };

    let ml_key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let jwks = json!({ "keys": [ml_key.public_jwk("ml1").unwrap()] });
    let url = world
        .app
        .url(&format!("/admin/organizations/{}/clients", world.owner.org));

    // Classical id_token_signed_response_alg rejected.
    for bad in ["ES256", "RS256", "PS256"] {
        let (status, _, body) = call(world.owner.api.post(&url).json(&json!({
            "client_name": "Bad ID Token Client",
            "redirect_uris": [REDIRECT],
            "id_token_signed_response_alg": bad,
        })))
        .await;
        assert_eq!(status, 400, "id_token_signed_response_alg={bad}: {body}");
        assert_eq!(body["error"], "invalid_client_metadata");
    }

    // Classical request_object_signing_alg rejected.
    let (status, _, body) = call(world.owner.api.post(&url).json(&json!({
        "client_name": "Bad JAR Client",
        "redirect_uris": [REDIRECT],
        "request_object_signing_alg": "ES256",
        "jwks": jwks,
    })))
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_client_metadata");

    // Classical asymmetric token_endpoint_auth_signing_alg rejected.
    let (status, _, body) = call(world.owner.api.post(&url).json(&json!({
        "client_name": "Bad Auth Client",
        "redirect_uris": [REDIRECT],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ES256",
        "jwks": jwks,
    })))
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "invalid_client_metadata");

    // PQC client registration with ML-DSA-65 succeeds.
    let (status, _, created) = call(world.owner.api.post(&url).json(&json!({
        "client_name": "PQC Client",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "client_credentials"],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ML-DSA-65",
        "id_token_signed_response_alg": "ML-DSA-65",
        "request_object_signing_alg": "ML-DSA-65",
        "jwks": jwks,
    })))
    .await;
    assert_eq!(status, 201, "{created}");
    let cid = created["clientId"].as_str().unwrap();

    // Updating the PQC client back to a classical alg is rejected.
    let (status, _, body) = call(world.owner.api.put(format!("{url}/{cid}")).json(&json!({
        "client_name": "Downgraded Client",
        "redirect_uris": [REDIRECT],
        "grant_types": ["authorization_code", "client_credentials"],
        "token_endpoint_auth_method": "private_key_jwt",
        "token_endpoint_auth_signing_alg": "ML-DSA-65",
        "id_token_signed_response_alg": "ES256",
        "request_object_signing_alg": "ML-DSA-65",
        "jwks": jwks,
    })))
    .await;
    assert_eq!(status, 400, "downgrade update must be rejected: {body}");

    world.done().await;
}

// ── 4. Inbound JWS enforcement (JAR, private_key_jwt, DPoP, jwt-bearer,
//       token exchange) + ML-DSA-65 issuance & SHAKE256 at_hash ─────────

#[tokio::test(flavor = "multi_thread")]
async fn pqc_only_enforces_ml_dsa_across_jar_assertions_dpop_exchange_and_id_tokens() {
    let es_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let ml_key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let issuer_es_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let issuer_ml_key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let trusted_issuer = "https://trusted-pqc-idp.example.test";

    let Some(world) = world_with(
        "pqc_only_inbound",
        json!({
            "tokens": { "pqcOnly": true },
            "scopeCatalog": ["reports:read"],
            "roleScopes": { "owner": ["reports:read"] }
        }),
    )
    .await
    else {
        return;
    };

    // Trust an external RFC 7523 issuer carrying both ES256 and ML-DSA-65 keys
    // and both algorithms in its issuer config so pqcOnly enforcement is proved.
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url(&format!(
                "/admin/organizations/{}/settings",
                world.owner.org
            )))
            .json(&json!({
                "jwtBearerIssuers": [{
                    "issuer": trusted_issuer,
                    "jwks": {
                        "keys": [
                            issuer_es_key.public_jwk("iss-es").unwrap(),
                            issuer_ml_key.public_jwk("iss-ml").unwrap()
                        ]
                    },
                    "algorithms": ["ES256", "ML-DSA-65"]
                }]
            })),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Register a client carrying BOTH ES256 and ML-DSA-65 keys without pinning
    // signing algs so inbound verification allowlists are directly exercised.
    let (cid, _) = register(
        &world.app,
        &world.owner,
        json!({
            "client_name": "Dual-Key PQC Client",
            "redirect_uris": [REDIRECT],
            "grant_types": [
                "authorization_code",
                "client_credentials",
                "urn:ietf:params:oauth:grant-type:jwt-bearer",
                "urn:ietf:params:oauth:grant-type:token-exchange"
            ],
            "response_types": ["code"],
            "token_endpoint_auth_method": "private_key_jwt",
            "scope": "openid profile email reports:read",
            "jwks": {
                "keys": [
                    es_key.public_jwk("es1").unwrap(),
                    ml_key.public_jwk("ml1").unwrap()
                ]
            }
        }),
    )
    .await;

    let issuer = &world.app.base;
    let token_url = world.app.url("/oauth/token");

    // A. `private_key_jwt`: ES256 rejected (401), ML-DSA-65 succeeds (200).
    let es_assertion = client_assertion_with_key(&es_key, "es1", &cid, issuer);
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &es_assertion),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        status, 401,
        "ES256 private_key_jwt must be rejected: {body}"
    );

    let ml_assertion = client_assertion_with_key(&ml_key, "ml1", &cid, issuer);
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &ml_assertion),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "ML-DSA-65 private_key_jwt must succeed: {body}"
    );
    let cc_token = body["access_token"].as_str().unwrap();
    assert_eq!(jwt_header(cc_token)["alg"], json!("ML-DSA-65"));

    // B. DPoP: ES256 DPoP proof rejected (400), ML-DSA-65 DPoP proof succeeds (200).
    let es_dpop = dpop_proof_with_key(&es_key, "POST", &token_url, None);
    let ml_assertion = client_assertion_with_key(&ml_key, "ml1", &cid, issuer);
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &ml_assertion),
        ],
        None,
        Some(es_dpop),
    )
    .await;
    assert_eq!(status, 400, "ES256 DPoP proof must be rejected: {body}");
    assert_eq!(body["error"], "invalid_dpop_proof");

    let ml_dpop = dpop_proof_with_key(&ml_key, "POST", &token_url, None);
    let ml_assertion = client_assertion_with_key(&ml_key, "ml1", &cid, issuer);
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &ml_assertion),
        ],
        None,
        Some(ml_dpop),
    )
    .await;
    assert_eq!(status, 200, "ML-DSA-65 DPoP proof must succeed: {body}");
    assert_eq!(body["token_type"], json!("DPoP"));

    // Add a non-operator member for the RFC 7523 jwt-bearer grant (operators
    // cannot be vouched for by an organization issuer).
    let _ = add_member(
        &world.app,
        &world.owner.api,
        "pqc-member@example.com",
        "member",
    )
    .await;

    // C. RFC 7523 `jwt-bearer`: ES256 grant assertion rejected, ML-DSA-65 succeeds.
    let now = Utc::now().timestamp();
    let es_grant = issuer_es_key
        .sign(
            &json!({ "alg": "ES256", "kid": "iss-es", "typ": "JWT" }),
            &json!({
                "iss": trusted_issuer,
                "sub": "ext-member",
                "aud": issuer,
                "email": "pqc-member@example.com",
                "email_verified": true,
                "iat": now,
                "exp": now + 120,
                "jti": Uuid::new_v4().to_string(),
            }),
        )
        .unwrap();
    let ml_assertion = client_assertion_with_key(&ml_key, "ml1", &cid, issuer);
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &es_grant),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &ml_assertion),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        status, 400,
        "ES256 jwt-bearer assertion must be rejected: {body}"
    );
    assert_eq!(body["error"], "invalid_grant");

    let ml_grant = issuer_ml_key
        .sign(
            &json!({ "alg": "ML-DSA-65", "kid": "iss-ml", "typ": "JWT" }),
            &json!({
                "iss": trusted_issuer,
                "sub": "ext-member",
                "aud": issuer,
                "email": "pqc-member@example.com",
                "email_verified": true,
                "iat": now,
                "exp": now + 120,
                "jti": Uuid::new_v4().to_string(),
            }),
        )
        .unwrap();
    let ml_assertion = client_assertion_with_key(&ml_key, "ml1", &cid, issuer);
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
            ("assertion", &ml_grant),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &ml_assertion),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "ML-DSA-65 jwt-bearer assertion must succeed: {body}"
    );

    // D. JAR (RFC 9101): ES256 request object rejected; ML-DSA-65 request object
    //    succeeds end-to-end and issues an ML-DSA-65 ID token with SHAKE256 at_hash!
    let (verifier, challenge) = hekatekey_server::testing::oidc::pkce();
    let make_jar = |key: &JwsSigningKey, kid: &str| {
        let now = Utc::now().timestamp();
        key.sign(
            &json!({
                "alg": key.algorithm().as_str(),
                "kid": kid,
                "typ": "oauth-authz-req+jwt",
            }),
            &json!({
                "iss": cid,
                "aud": issuer,
                "client_id": cid,
                "response_type": "code",
                "redirect_uri": REDIRECT,
                "scope": "openid profile email reports:read",
                "state": "pqc-state",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "iat": now,
                "exp": now + 120,
                "jti": Uuid::new_v4().to_string(),
            }),
        )
        .unwrap()
    };

    let es_jar = make_jar(&es_key, "es1");
    let es_jar_resp = send(
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(world.app.url("/oauth/authorize"))
            .query(&[("client_id", cid.as_str()), ("request", es_jar.as_str())]),
    )
    .await;
    let es_jar_loc = es_jar_resp.header("location").unwrap_or_default();
    assert!(
        es_jar_resp.status == 400 || es_jar_loc.contains("error=invalid_request_object"),
        "ES256 JAR must be rejected: status={} loc={es_jar_loc} body={}",
        es_jar_resp.status,
        es_jar_resp.text
    );

    let ml_jar = make_jar(&ml_key, "ml1");
    let browser = Browser::new(&world.app);
    let auth_url = format!(
        "{}?client_id={}&request={}",
        world.app.url("/oauth/authorize"),
        url::form_urlencoded::byte_serialize(cid.as_bytes()).collect::<String>(),
        url::form_urlencoded::byte_serialize(ml_jar.as_bytes()).collect::<String>(),
    );
    let login = browser.open(&auth_url).await.page();
    let consent = browser
        .login(&login, &world.owner.email, PASSWORD)
        .await
        .page();
    let code = browser
        .approve(&consent)
        .await
        .param("code")
        .expect("authorization code from ML-DSA-65 JAR flow");

    let ml_assertion = client_assertion_with_key(&ml_key, "ml1", &cid, issuer);
    let (status, _, tokens) = token_request(
        &world.app,
        &[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", verifier.as_str()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &ml_assertion),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "ML-DSA-65 code exchange must succeed: {tokens}"
    );
    let access_token = tokens["access_token"].as_str().unwrap();
    let id_token = tokens["id_token"].as_str().unwrap();
    assert_eq!(jwt_header(access_token)["alg"], json!("ML-DSA-65"));
    assert_eq!(jwt_header(id_token)["alg"], json!("ML-DSA-65"));
    let id_claims = claims_of(id_token);
    let expected_at_hash = half_hash(SigningAlgorithm::MlDsa65, access_token);
    assert_eq!(
        id_claims["at_hash"],
        json!(expected_at_hash),
        "ML-DSA-65 ID token must carry SHAKE256 at_hash"
    );

    // E. Token exchange accepts the ML-DSA-65 ID token and rejects a classical
    //    ES256-signed token even if signed by an active server ES256 key!
    let ml_assertion = client_assertion_with_key(&ml_key, "ml1", &cid, issuer);
    let (status, _, exchanged) = token_request(
        &world.app,
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", id_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:id_token",
            ),
            ("scope", "reports:read"),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            ),
            ("client_assertion", &ml_assertion),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        status, 200,
        "ML-DSA-65 ID token exchange must succeed: {exchanged}"
    );
    let exchanged_access = exchanged["access_token"].as_str().unwrap();
    assert_eq!(jwt_header(exchanged_access)["alg"], json!("ML-DSA-65"));

    // Temporarily disable pqcOnly, register a classical ES256 client to mint a
    // genuinely server-signed ES256 ID token + access token, then re-enable
    // pqcOnly: true and verify token exchange AND access-token verification
    // reject the previously minted ES256 tokens!
    let (status, _, current) = call(world.owner.api.get(world.app.url("/admin/settings"))).await;
    assert_eq!(status, 200, "{current}");
    let mut compat_settings = current["settings"].clone();
    compat_settings["tokens"]["pqcOnly"] = json!(false);
    compat_settings["tokens"]["signingAlgorithm"] = json!("ES256");
    compat_settings["tokens"]["responseSigningAlgorithm"] = json!("ES256");
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .json(&compat_settings),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    let (es_cid, es_secret) = register(
        &world.app,
        &world.owner,
        json!({
            "client_name": "Legacy ES256 Client",
            "redirect_uris": [REDIRECT],
            "grant_types": [
                "authorization_code",
                "urn:ietf:params:oauth:grant-type:token-exchange"
            ],
            "response_types": ["code"],
            "id_token_signed_response_alg": "ES256",
            "scope": "openid profile email reports:read",
        }),
    )
    .await;
    let es_secret = es_secret.unwrap();
    let es_auth = hekatekey_server::testing::oidc::Authorize::new(&es_cid, REDIRECT)
        .set("scope", "openid profile email reports:read");
    let es_browser = Browser::new(&world.app);
    let es_login = es_browser.open(&es_auth.url(&world.app.base)).await.page();
    let es_consent = es_browser
        .login(&es_login, &world.owner.email, PASSWORD)
        .await
        .page();
    let es_code = es_browser.approve(&es_consent).await.param("code").unwrap();
    let (status, _, es_tokens) = token_request(
        &world.app,
        &[
            ("grant_type", "authorization_code"),
            ("code", &es_code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", es_auth.verifier.as_deref().unwrap()),
        ],
        Some((&es_cid, &es_secret)),
        None,
    )
    .await;
    assert_eq!(status, 200, "{es_tokens}");
    let es_access_token = es_tokens["access_token"].as_str().unwrap().to_string();
    let es_id_token = es_tokens["id_token"].as_str().unwrap().to_string();
    assert_eq!(jwt_header(&es_access_token)["alg"], json!("ES256"));
    assert_eq!(jwt_header(&es_id_token)["alg"], json!("ES256"));

    // Re-enable strict pqcOnly: true.
    let mut strict_settings = current["settings"].clone();
    strict_settings["tokens"]["pqcOnly"] = json!(true);
    strict_settings["tokens"]["signingAlgorithm"] = json!("ML-DSA-65");
    strict_settings["tokens"]["responseSigningAlgorithm"] = json!("ML-DSA-65");
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .json(&strict_settings),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Previously minted ES256 ID token MUST be rejected by token exchange.
    let (status, _, body) = token_request(
        &world.app,
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", &es_id_token),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:id_token",
            ),
            ("scope", "reports:read"),
        ],
        Some((&es_cid, &es_secret)),
        None,
    )
    .await;
    assert_eq!(
        status, 400,
        "ES256 ID token must be rejected by token exchange in pqcOnly mode: {body}"
    );

    // Previously minted ES256 access token MUST be rejected at UserInfo / token exchange.
    let (status, _, body) = call(
        reqwest::Client::new()
            .get(world.app.url("/oauth/userinfo"))
            .bearer_auth(&es_access_token),
    )
    .await;
    assert_eq!(
        status, 401,
        "ES256 access token must be rejected at UserInfo in pqcOnly mode: {body}"
    );

    // Classical ES256 id_token_hint MUST be rejected on `/oauth/authorize` and
    // `/oauth/logout`, while the ML-DSA-65 id_token_hint MUST be accepted!
    let es_hint_auth = hekatekey_server::testing::oidc::Authorize::new(&es_cid, REDIRECT)
        .set("id_token_hint", &es_id_token);
    let es_hint_resp = send(
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(es_hint_auth.url(&world.app.base)),
    )
    .await;
    let es_hint_loc = es_hint_resp.header("location").unwrap_or_default();
    assert!(
        es_hint_resp.status == 400 || es_hint_loc.contains("error=invalid_request"),
        "ES256 id_token_hint must be rejected on /oauth/authorize in pqcOnly mode: status={} loc={es_hint_loc}",
        es_hint_resp.status
    );

    let ml_hint_auth = hekatekey_server::testing::oidc::Authorize::new(&cid, REDIRECT)
        .set("id_token_hint", id_token);
    let ml_hint_resp = send(
        reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .get(ml_hint_auth.url(&world.app.base)),
    )
    .await;
    let ml_hint_loc = ml_hint_resp.header("location").unwrap_or_default();
    assert!(
        ml_hint_resp.status == 303 && !ml_hint_loc.contains("error="),
        "ML-DSA-65 id_token_hint must be accepted on /oauth/authorize: status={} loc={ml_hint_loc}",
        ml_hint_resp.status
    );

    let es_logout = send(
        reqwest::Client::new()
            .get(world.app.url("/oauth/logout"))
            .query(&[("id_token_hint", es_id_token.as_str())]),
    )
    .await;
    assert!(
        es_logout.status == 400
            && (es_logout.text.contains("invalid_request")
                || es_logout.text.contains("id=\"logout-problem\"")),
        "ES256 id_token_hint must be rejected on /oauth/logout in pqcOnly mode: status={} body={}",
        es_logout.status,
        es_logout.text
    );

    let ml_logout = send(
        reqwest::Client::new()
            .get(world.app.url("/oauth/logout"))
            .query(&[("id_token_hint", id_token)]),
    )
    .await;
    assert!(
        ml_logout.status == 200
            && !ml_logout.text.contains("id=\"logout-problem\"")
            && !ml_logout.text.contains("invalid_request"),
        "ML-DSA-65 id_token_hint must be accepted on /oauth/logout: status={} body={}",
        ml_logout.status,
        ml_logout.text
    );

    world.done().await;
}

// ── 4b. Per-client fapiProfile rejected & pre-existing FAPI client cannot
//        bypass pqcOnly on JARM responses ────────────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn pqc_only_blocks_per_client_fapi_policy_and_enforces_pqc_jarm() {
    let Some(world) = world("pqc_only_client_fapi").await else {
        return;
    };

    let (cid, _) = register(
        &world.app,
        &world.owner,
        json!({
            "client_name": "Pre-existing FAPI Client",
            "redirect_uris": [REDIRECT],
            "grant_types": ["authorization_code"],
            "response_types": ["code"],
            "authorization_signed_response_alg": "PS256",
            "scope": "openid",
        }),
    )
    .await;

    // While pqcOnly is false, setting per-client FAPI 2.0 Message Signing succeeds.
    let policy_url = world.app.url(&format!("/admin/oauth-clients/{cid}/policy"));
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(&policy_url)
            .json(&json!({ "fapiProfile": "fapi2-message-signing" })),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Now enable strict tokens.pqcOnly = true.
    let (status, _, current) = call(world.owner.api.get(world.app.url("/admin/settings"))).await;
    assert_eq!(status, 200, "{current}");
    let mut strict = current["settings"].clone();
    strict["tokens"]["pqcOnly"] = json!(true);
    strict["tokens"]["signingAlgorithm"] = json!("ML-DSA-65");
    strict["tokens"]["responseSigningAlgorithm"] = json!("ML-DSA-65");
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .json(&strict),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // 1. Saving per-client fapiProfile under pqcOnly: true MUST be rejected (400).
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(&policy_url)
            .json(&json!({ "fapiProfile": "fapi2-security" })),
    )
    .await;
    assert_eq!(
        status, 400,
        "per-client fapiProfile must be rejected when tokens.pqcOnly=true: {body}"
    );

    // 2. Even with pre-existing fapiProfile + PS256 registered on the client,
    //    a JARM response (`response_mode=query.jwt`) MUST be signed with ML-DSA-65,
    //    never PS256/ES256!
    let auth = hekatekey_server::testing::oidc::Authorize::new(&cid, REDIRECT)
        .set("response_mode", "query.jwt");
    let browser = Browser::new(&world.app);
    let login = browser.open(&auth.url(&world.app.base)).await.page();
    let consent = browser
        .login(&login, &world.owner.email, PASSWORD)
        .await
        .page();
    let jarm_jwt = browser
        .approve(&consent)
        .await
        .param("response")
        .expect("JARM response JWT parameter");
    assert_eq!(
        jwt_header(&jarm_jwt)["alg"],
        json!("ML-DSA-65"),
        "JARM response must use ML-DSA-65 under pqcOnly even for pre-existing FAPI client"
    );

    world.done().await;
}

// ── 5. Native TLS 1.3 X25519MLKEM768-only toggle ─────────────────────────

async fn tls_handshake(
    addr: SocketAddr,
    client_config: Arc<rustls::ClientConfig>,
) -> Result<(rustls::ProtocolVersion, rustls::NamedGroup, String), String> {
    let connector = tokio_rustls::TlsConnector::from(client_config);
    let tcp = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| e.to_string())?;
    let name = ServerName::try_from("localhost").unwrap();
    let mut tls = connector
        .connect(name, tcp)
        .await
        .map_err(|e| e.to_string())?;
    let version = tls
        .get_ref()
        .1
        .protocol_version()
        .ok_or("no negotiated protocol version")?;
    let group = tls
        .get_ref()
        .1
        .negotiated_key_exchange_group()
        .map(|g| g.name())
        .ok_or("no negotiated key exchange group")?;
    tls.write_all(b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    tls.read_to_end(&mut buf).await.map_err(|e| e.to_string())?;
    Ok((version, group, String::from_utf8_lossy(&buf).into_owned()))
}

fn self_signed_localhost() -> (String, String, CertificateDer<'static>) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Test PQC CA");
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(DnType::CommonName, "localhost");
    let server_cert = params.signed_by(&server_key, &ca_cert, &ca_key).unwrap();
    (
        server_cert.pem(),
        server_key.serialize_pem(),
        ca_cert.der().clone(),
    )
}

fn tls_client_config(
    ca_der: &CertificateDer<'static>,
    versions: &[&'static rustls::SupportedProtocolVersion],
    kx_groups: Vec<&'static dyn rustls::crypto::SupportedKxGroup>,
) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_der.clone()).unwrap();
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(config)
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_pqc_only_accepts_x25519mlkem768_and_rejects_tls12_and_classical_kx() {
    let (cert_pem, key_pem, ca_der) = self_signed_localhost();

    // 1. Strict TLS PQC-only server: TLS 1.3 + X25519MLKEM768 exclusively.
    let pqc_tls = NativeTls::from_pem_with_options(&cert_pem, &key_pem, None, true).unwrap();
    assert!(pqc_tls.is_pqc_only());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pqc_addr = listener.local_addr().unwrap();
    let router = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
    let (tx_stop, rx_stop) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_tls(listener, router, pqc_tls, async {
            let _ = rx_stop.await;
        })
        .await;
    });

    // TLS 1.3 + X25519MLKEM768 succeeds.
    let pqc_client = tls_client_config(
        &ca_der,
        &[&rustls::version::TLS13],
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
    );
    let (ver, group, body) = tls_handshake(pqc_addr, pqc_client)
        .await
        .expect("TLS 1.3 X25519MLKEM768 handshake must succeed");
    assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(group, rustls::NamedGroup::X25519MLKEM768);
    assert!(body.contains("200 OK"), "{body}");

    // Classical-only TLS 1.3 (X25519 only) MUST be rejected.
    let x25519_client = tls_client_config(
        &ca_der,
        &[&rustls::version::TLS13],
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
    );
    assert!(
        tls_handshake(pqc_addr, x25519_client).await.is_err(),
        "X25519-only client must be rejected when tls_pqc_only=true"
    );

    // TLS 1.2 client MUST be rejected.
    let tls12_client = tls_client_config(
        &ca_der,
        &[&rustls::version::TLS12],
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
    );
    assert!(
        tls_handshake(pqc_addr, tls12_client).await.is_err(),
        "TLS 1.2 client must be rejected when tls_pqc_only=true"
    );
    let _ = tx_stop.send(());

    // 2. Default NativeTls (pqc_only=false): preserves classical fallback.
    let compat_tls = NativeTls::from_pem(&cert_pem, &key_pem, None).unwrap();
    assert!(!compat_tls.is_pqc_only());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let compat_addr = listener.local_addr().unwrap();
    let router = axum::Router::new().route("/health", axum::routing::get(|| async { "ok" }));
    let (tx_stop2, rx_stop2) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = serve_tls(listener, router, compat_tls, async {
            let _ = rx_stop2.await;
        })
        .await;
    });

    let x25519_client = tls_client_config(
        &ca_der,
        &[&rustls::version::TLS13],
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
    );
    let (ver, group, body) = tls_handshake(compat_addr, x25519_client)
        .await
        .expect("default NativeTls must still accept classical X25519 TLS 1.3");
    assert_eq!(ver, rustls::ProtocolVersion::TLSv1_3);
    assert_eq!(group, rustls::NamedGroup::X25519);
    assert!(body.contains("200 OK"), "{body}");

    let tls12_client = tls_client_config(
        &ca_der,
        &[&rustls::version::TLS12],
        vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
    );
    let (ver, _, body) = tls_handshake(compat_addr, tls12_client)
        .await
        .expect("default NativeTls must still accept TLS 1.2");
    assert_eq!(ver, rustls::ProtocolVersion::TLSv1_2);
    assert!(body.contains("200 OK"), "{body}");
    let _ = tx_stop2.send(());
}
