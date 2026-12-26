//! DPoP (RFC 9449) against a real server: binding at the token endpoint,
//! every proof check answered `invalid_dpop_proof`, server nonces, bound
//! refresh tokens, per-client enforcement, metadata and introspection, and
//! bound tokens at this server's own API. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oauth::*;
use testing::{database, spawn, App};
use uuid::Uuid;

const ISSUER: &str = "https://issuer.example.test";

fn token_url() -> String {
    format!("{ISSUER}/oauth/token")
}

async fn setup(
    label: &str,
    patch: Value,
) -> Option<(App, testing::TestDb, reqwest::Client, String, String)> {
    let db = database(label).await?;
    let mut settings = json!({ "issuer": ISSUER });
    for (k, v) in patch.as_object().unwrap() {
        settings[k] = v.clone();
    }
    let app = spawn(&db, settings).await;
    let (owner, _) = signup(&app, "owner@example.com", "Acme").await;
    let (client_id, key) =
        create_api_key(&app, &owner, json!(["reports:read", "reports:write"])).await;
    Some((app, db, owner, client_id, secret_of(&key)))
}

async fn cc(
    app: &App,
    id: &str,
    secret: &str,
    dpop: Option<String>,
) -> (u16, reqwest::header::HeaderMap, Value) {
    token_request(
        app,
        &[("grant_type", "client_credentials")],
        Some((id, secret)),
        dpop,
    )
    .await
}

// req: rfc9449-5-b, rfc9449-6-a, rfc9449-6.1-a, rfc9449-6.2-a, rfc9700-2.2.1-a, rfc9700-4.9.3-a, rfc9700-4.10-a
#[tokio::test]
async fn a_proof_at_the_token_endpoint_binds_the_access_token() {
    let Some((app, db, _owner, id, secret)) = setup("dpop_bind", json!({})).await else {
        return;
    };
    let key = DpopKey::generate();
    let (status, _, body) = cc(
        &app,
        &id,
        &secret,
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let token = body["access_token"].as_str().unwrap();
    assert_eq!(claims_of(token)["cnf"]["jkt"], key.thumbprint());

    let described = introspect(&app, &id, &secret, token).await;
    assert_eq!(described["active"], true);
    assert_eq!(described["token_type"], "DPoP");
    assert_eq!(described["cnf"]["jkt"], key.thumbprint());

    // Without a proof, the token is a plain Bearer token.
    let (_, _, plain) = cc(&app, &id, &secret, None).await;
    assert_eq!(plain["token_type"], "Bearer");
    assert!(claims_of(plain["access_token"].as_str().unwrap())
        .get("cnf")
        .is_none());
    db.cleanup().await;
}

// req: rfc9449-7.2-a, rfc9449-7-a, rfc9449-7-b, rfc9449-7.1-a, rfc9449-7.1-b, rfc9449-6-b, rfc9449-4.3-l
#[tokio::test]
async fn this_servers_api_accepts_a_bound_token_only_with_a_proof_by_its_key() {
    let Some((app, db, _owner, id, secret)) = setup("dpop_api", json!({})).await else {
        return;
    };
    let key = DpopKey::generate();
    let (_, _, body) = cc(
        &app,
        &id,
        &secret,
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    let token = body["access_token"].as_str().unwrap().to_string();
    let reports = format!("{ISSUER}/reports");
    let http = reqwest::Client::new();

    // Under Bearer: refused.
    let (status, headers, _) = call(http.get(app.url("/reports")).bearer_auth(&token)).await;
    assert_eq!(status, 401);
    assert!(headers["www-authenticate"]
        .to_str()
        .unwrap()
        .contains("invalid_token"));

    // Under DPoP without a proof, with a proof lacking ath, with another key's
    // proof, or for another URL: refused.
    let dpop = |proof: Option<String>| {
        let mut request = http
            .get(app.url("/reports"))
            .header("Authorization", format!("DPoP {token}"));
        if let Some(proof) = proof {
            request = request.header("DPoP", proof);
        }
        request
    };
    for proof in [
        None,
        Some(key.proof("GET", &reports, None, None)),
        Some(DpopKey::generate().proof("GET", &reports, Some(&token), None)),
        Some(key.proof("GET", &format!("{ISSUER}/whoami"), Some(&token), None)),
        Some(key.proof("POST", &reports, Some(&token), None)),
    ] {
        let (status, headers, _) = call(dpop(proof)).await;
        assert_eq!(status, 401);
        assert!(headers["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("DPoP "));
    }
    // With a proper proof: allowed.
    let (status, _, body) = call(dpop(Some(key.proof("GET", &reports, Some(&token), None)))).await;
    assert_eq!(status, 200, "{body}");

    // An unbound token under the DPoP scheme is refused.
    let (_, _, plain) = cc(&app, &id, &secret, None).await;
    let plain = plain["access_token"].as_str().unwrap();
    let (status, _, _) = call(
        http.get(app.url("/reports"))
            .header("Authorization", format!("DPoP {plain}"))
            .header("DPoP", key.proof("GET", &reports, Some(plain), None)),
    )
    .await;
    assert_eq!(status, 401);
    db.cleanup().await;
}

fn with(claims: &mut Value, changes: Value) -> Value {
    for (k, v) in changes.as_object().unwrap() {
        if v.is_null() {
            claims.as_object_mut().unwrap().remove(k);
        } else {
            claims[k] = v.clone();
        }
    }
    claims.clone()
}

// req: rfc9449-5-a, rfc9449-4.2-a, rfc9449-4.2-b, rfc9449-4.2-c, rfc9449-4.2-d, rfc9449-4.3-a, rfc9449-4.3-b, rfc9449-4.3-c, rfc9449-4.3-d, rfc9449-4.3-e, rfc9449-4.3-f, rfc9449-4.3-g, rfc9449-4.3-h, rfc9449-4.3-i, rfc9449-4.3-k, rfc9449-11.1-a, rfc9449-11.5-a, rfc9449-11.6-a, rfc9449-11.6-b, rfc9449-4.3-m
#[tokio::test]
async fn every_invalid_proof_is_invalid_dpop_proof() {
    let Some((app, db, _owner, id, secret)) = setup("dpop_invalid", json!({})).await else {
        return;
    };
    let key = DpopKey::generate();
    let base = || json!({ "jti": Uuid::new_v4().to_string(), "htm": "POST", "htu": token_url(), "iat": now() });
    let header = || json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": key.public_jwk() });
    let mut private_jwk = key.public_jwk();
    private_jwk["d"] = json!(b64(&[0x42u8; 32]));
    let cases: Vec<(&str, String)> = vec![
        (
            "wrong htm",
            key.proof_with(&with(&mut base(), json!({ "htm": "GET" }))),
        ),
        (
            "wrong htu",
            key.proof_with(&with(
                &mut base(),
                json!({ "htu": format!("{ISSUER}/oauth/revoke") }),
            )),
        ),
        (
            "stale iat",
            key.proof_with(&with(&mut base(), json!({ "iat": now() - 3600 }))),
        ),
        (
            "future iat",
            key.proof_with(&with(&mut base(), json!({ "iat": now() + 3600 }))),
        ),
        (
            "no jti",
            key.proof_with(&with(&mut base(), json!({ "jti": null }))),
        ),
        (
            "no iat",
            key.proof_with(&with(&mut base(), json!({ "iat": null }))),
        ),
        (
            "typ JWT",
            key.sign(&with(&mut header(), json!({ "typ": "JWT" })), &base()),
        ),
        (
            "no typ",
            key.sign(&with(&mut header(), json!({ "typ": null })), &base()),
        ),
        (
            "no jwk",
            key.sign(&with(&mut header(), json!({ "jwk": null })), &base()),
        ),
        (
            "alg HS256",
            key.sign(&with(&mut header(), json!({ "alg": "HS256" })), &base()),
        ),
        (
            "private jwk",
            key.sign(&with(&mut header(), json!({ "jwk": private_jwk })), &base()),
        ),
        (
            "other key's jwk",
            key.sign(
                &with(
                    &mut header(),
                    json!({ "jwk": DpopKey::generate().public_jwk() }),
                ),
                &base(),
            ),
        ),
        ("not a JWT", "not-a-jwt".to_string()),
        (
            "alg none",
            format!(
                "{}.{}.",
                b64(&serde_json::to_vec(&with(&mut header(), json!({ "alg": "none" }))).unwrap()),
                b64(&serde_json::to_vec(&base()).unwrap())
            ),
        ),
    ];
    for (case, proof) in cases {
        let (status, headers, body) = cc(&app, &id, &secret, Some(proof)).await;
        assert_eq!(status, 400, "{case}: {body}");
        assert_eq!(body["error"], "invalid_dpop_proof", "{case}");
        assert_eq!(headers["cache-control"], "no-store");
    }

    // Normalization: an htu differing only in case and default port matches.
    let normalized = key.proof(
        "POST",
        "HTTPS://Issuer.Example.Test:443/oauth/token?ignored=1",
        None,
        None,
    );
    assert_eq!(cc(&app, &id, &secret, Some(normalized)).await.0, 200);

    // Two DPoP headers.
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&id, Some(&secret))
            .header("DPoP", key.proof("POST", &token_url(), None, None))
            .header("DPoP", key.proof("POST", &token_url(), None, None))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_dpop_proof");

    // A replayed proof.
    let proof = key.proof("POST", &token_url(), None, None);
    assert_eq!(cc(&app, &id, &secret, Some(proof.clone())).await.0, 200);
    let (status, _, body) = cc(&app, &id, &secret, Some(proof)).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_dpop_proof");
    db.cleanup().await;
}

fn nonce_of(headers: &reqwest::header::HeaderMap) -> String {
    let values: Vec<_> = headers.get_all("dpop-nonce").iter().collect();
    assert_eq!(values.len(), 1, "exactly one DPoP-Nonce header");
    values[0].to_str().unwrap().to_string()
}

// req: rfc9449-8-a, rfc9449-8-c, rfc9449-8-d, rfc9449-8-e, rfc9449-8.2-a, rfc9449-4.2-g, rfc9449-4.3-j, rfc9449-11.3-a
#[tokio::test]
async fn server_nonces_are_required_handed_out_and_checked() {
    let Some((app, db, _owner, id, secret)) =
        setup("dpop_nonce", json!({ "dpop": { "requireNonce": true } })).await
    else {
        return;
    };
    let key = DpopKey::generate();
    // No nonce: use_dpop_nonce, with the nonce to use.
    let (status, headers, body) = cc(
        &app,
        &id,
        &secret,
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert_eq!(body["error"], "use_dpop_nonce");
    let nonce = nonce_of(&headers);
    // A made-up nonce: the same.
    let (status, headers, body) = cc(
        &app,
        &id,
        &secret,
        Some(key.proof("POST", &token_url(), None, Some("made-up"))),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("use_dpop_nonce"))
    );
    nonce_of(&headers);
    // The server's nonce: success, and a fresh nonce on the success too.
    let (status, headers, body) = cc(
        &app,
        &id,
        &secret,
        Some(key.proof("POST", &token_url(), None, Some(&nonce))),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    nonce_of(&headers);
    // A request without DPoP needs no nonce.
    assert_eq!(cc(&app, &id, &secret, None).await.0, 200);
    db.cleanup().await;
}

// req: rfc9449-5-c, rfc9449-5-d, rfc9449-5-e, rfc9700-2.2.2-a, rfc9700-4.14.2-c
#[tokio::test]
async fn a_bound_refresh_token_needs_the_same_key_and_a_thief_cannot_burn_it() {
    let Some((app, db, owner, id, secret)) = setup("dpop_refresh", json!({})).await else {
        return;
    };
    let key = DpopKey::generate();
    let (status, _, pair) = session_tokens(&app, &owner, Some(&key), ISSUER).await;
    assert_eq!(status, 200, "{pair}");
    assert_eq!(pair["token_type"], "DPoP");
    let refresh = pair["refresh_token"].as_str().unwrap().to_string();
    let described = introspect(&app, &id, &secret, &refresh).await;
    assert_eq!(described["cnf"]["jkt"], key.thumbprint());

    let refresh_with = |token: String, proof: Option<String>| {
        let app = &app;
        async move {
            token_request(
                app,
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", token.as_str()),
                ],
                None,
                proof,
            )
            .await
        }
    };
    // Without a proof, or with another key: refused — and not rotated.
    let (status, _, body) = refresh_with(refresh.clone(), None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    let thief = DpopKey::generate();
    let (status, _, body) = refresh_with(
        refresh.clone(),
        Some(thief.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    // The holder still refreshes with its key.
    let (status, _, next) = refresh_with(
        refresh.clone(),
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(status, 200, "{next}");
    assert_eq!(next["token_type"], "DPoP");
    assert_eq!(
        claims_of(next["access_token"].as_str().unwrap())["cnf"]["jkt"],
        key.thumbprint()
    );
    // Rotation and reuse detection still apply on top of the binding.
    let (status, _, _) =
        refresh_with(refresh, Some(key.proof("POST", &token_url(), None, None))).await;
    assert_eq!(status, 400);
    db.cleanup().await;
}

// req: rfc9449-5.2-a
#[tokio::test]
async fn a_client_registered_for_dpop_cannot_get_a_bearer_token() {
    let Some((app, db, owner, id, secret)) = setup("dpop_client", json!({})).await else {
        return;
    };
    let (status, _, body) = call(
        owner
            .put(app.url(&format!(
                "/organizations/current/api-keys/{id}/token-settings"
            )))
            .json(&json!({ "dpopBoundAccessTokens": true })),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let (status, _, body) = cc(&app, &id, &secret, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    let key = DpopKey::generate();
    let (status, _, body) = cc(
        &app,
        &id,
        &secret,
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    db.cleanup().await;
}

// req: rfc9449-5.1-a, rfc9449-11.2-a, rfc9700-2.6-a

#[tokio::test]
async fn metadata_advertises_dpop_and_bound_tokens_stay_short_lived() {
    let Some((app, db, _owner, id, secret)) = setup("dpop_meta", json!({})).await else {
        return;
    };
    let (_, _, doc) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(
        doc["dpop_signing_alg_values_supported"],
        json!([
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            "PS384",
            "PS512",
            "ES256",
            "ES384",
            "ES512",
            "EdDSA",
            "ML-DSA-65",
            "ML-DSA-87"
        ])
    );
    // Without nonces, a bound token lives no longer than an unbound one:
    // at most an hour, whatever is configured.
    let key = DpopKey::generate();
    let (_, _, body) = cc(
        &app,
        &id,
        &secret,
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert!(body["expires_in"].as_i64().unwrap() <= 3600);
    assert!(hekatekey_server::settings::parse_global(
        &json!({ "tokens": { "accessTokenTtlSeconds": 7200 } })
    )
    .is_err());
    db.cleanup().await;
}

// req: rfc9449-5.2-a
#[tokio::test]
async fn an_oauth_client_registered_with_dpop_bound_access_tokens_must_use_dpop() {
    let Some((app, db, owner, _, _)) = setup("dpop_oauth_client", json!({})).await else {
        return;
    };
    let (_, _, me) = call(owner.get(app.url("/auth/me"))).await;
    let org = org_id(&me);
    let (status, _, created) = call(
        owner
            .post(app.url(&format!("/admin/organizations/{org}/clients")))
            .json(&json!({
                "grant_types": ["client_credentials", TOKEN_EXCHANGE],
                "response_types": [],
                "scope": "reports:read",
                "token_endpoint_auth_method": "client_secret_basic",
                "dpop_bound_access_tokens": true
            })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let client_id = created["clientId"].as_str().unwrap().to_string();
    let secret = created["clientSecret"].as_str().unwrap().to_string();
    assert_eq!(
        created["metadata"]["dpop_bound_access_tokens"], true,
        "{created}"
    );

    let basic = Some((client_id.as_str(), secret.as_str()));
    let form = [("grant_type", "client_credentials")];
    let (status, _, body) = token_request(&app, &form, basic, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    let key = DpopKey::generate();
    let (status, _, body) = token_request(
        &app,
        &form,
        basic,
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let token = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(claims_of(&token)["cnf"]["jkt"], key.thumbprint());

    // Token exchange by the same client needs a proof too, and the holder
    // of a bound token is whoever proves its key.
    let exchange = [
        ("grant_type", TOKEN_EXCHANGE),
        ("subject_token", token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    let (status, _, body) = token_request(&app, &exchange, basic, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );
    let (status, _, body) = token_request(
        &app,
        &exchange,
        basic,
        Some(DpopKey::generate().proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "another key"
    );
    let (status, _, body) = token_request(
        &app,
        &exchange,
        basic,
        Some(key.proof("POST", &token_url(), None, None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    db.cleanup().await;
}
