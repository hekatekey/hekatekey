//! Live verification of Hekatekey-issued tokens by `ResourceServer` against a
//! running Hekatekey server backed by Firestore. Ignored unless `HEKATE_LIVE=1`.
//!
//! Reads credentials and endpoints from `HEKATE_LIVE_CREDENTIALS` (default
//! `/tmp/platform-hekate/test-credentials.json`, mode 0600, outside the repo).

use hekatekey_resource::{ResourceServer, ResourceServerConfig, VerificationMode};
use http::{HeaderMap, HeaderValue, Method, Uri};
use serde_json::{json, Value};

fn credentials_path() -> std::path::PathBuf {
    std::env::var("HEKATE_LIVE_CREDENTIALS")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| std::path::PathBuf::from("/tmp/platform-hekate/test-credentials.json"))
}

fn live() -> bool {
    std::env::var("HEKATE_LIVE").as_deref() == Ok("1")
}

async fn password_token(
    http: &reqwest::Client,
    creds: &Value,
    client_key: &str,
    user_key: &str,
    audience: &str,
) -> String {
    let token_url = creds["token_endpoint"].as_str().expect("token_endpoint");
    let client = &creds["clients"][client_key];
    let user = &creds["users"][user_key];
    let resp = http
        .post(token_url)
        .basic_auth(
            client["client_id"].as_str().expect("client_id"),
            Some(client["client_secret"].as_str().expect("client_secret")),
        )
        .form(&[
            ("grant_type", "password"),
            ("username", user["email"].as_str().expect("email")),
            ("password", user["password"].as_str().expect("password")),
            ("scope", "openid profile email offline_access"),
            ("resource", audience),
        ])
        .send()
        .await
        .expect("password token request");
    let status = resp.status();
    let body: Value = resp.json().await.expect("token response json");
    assert!(
        status.is_success(),
        "password grant failed {status}: {body}"
    );
    body["access_token"]
        .as_str()
        .expect("access_token string")
        .to_string()
}

async fn machine_token(
    http: &reqwest::Client,
    creds: &Value,
    client_key: &str,
    audience: &str,
) -> String {
    let token_url = creds["token_endpoint"].as_str().expect("token_endpoint");
    let client = &creds["clients"][client_key];
    let resp = http
        .post(token_url)
        .basic_auth(
            client["client_id"].as_str().expect("client_id"),
            Some(client["client_secret"].as_str().expect("client_secret")),
        )
        .form(&[("grant_type", "client_credentials"), ("resource", audience)])
        .send()
        .await
        .expect("client_credentials token request");
    let status = resp.status();
    let body: Value = resp.json().await.expect("token response json");
    assert!(
        status.is_success(),
        "client_credentials failed {status}: {body}"
    );
    body["access_token"]
        .as_str()
        .expect("access_token string")
        .to_string()
}

fn bearer_headers(token: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).expect("header value"),
    );
    headers
}

async fn check_jwt(
    rs: &ResourceServer,
    token: &str,
    should_pass: bool,
    label: &str,
) -> Option<Value> {
    let uri: Uri = "http://localhost/api/books".parse().expect("static uri");
    let result = rs
        .authenticate(&Method::GET, &uri, &bearer_headers(token))
        .await;
    if should_pass {
        let auth = result.unwrap_or_else(|e| {
            panic!(
                "{label}: valid token rejected: status={} error={}",
                e.status, e.error
            )
        });
        Some(json!({
            "label": label,
            "accepted": true,
            "sub": auth.token.sub,
            "aud": auth.token.aud,
            "scopes": auth.token.scopes,
            "client_id": auth.token.client_id,
            "org_id": auth.token.claims.get("org_id"),
            "roles": auth.token.claims.get("roles"),
            "realm_access": auth.token.claims.get("realm_access"),
            "groups": auth.token.claims.get("groups"),
            "sid": auth.token.claims.get("sid"),
            "claim_keys": auth.token.claims.keys().collect::<Vec<_>>(),
        }))
    } else {
        let err = result.expect_err(&format!("{label}: token unexpectedly accepted"));
        assert_eq!(
            err.status, 401,
            "{label}: expected 401, got {} {}",
            err.status, err.error
        );
        Some(json!({
            "label": label,
            "accepted": false,
            "status": err.status,
            "error": err.error,
        }))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_jwt_resource_server_accepts_valid_and_refuses_wrong_aud_and_garbage() {
    if !live() {
        return;
    }
    let creds: Value = serde_json::from_str(
        &std::fs::read_to_string(credentials_path()).expect("read credentials json"),
    )
    .expect("parse credentials json");
    let http = reqwest::Client::new();
    let issuer = creds["issuer"].as_str().expect("issuer");
    let psefia_aud = creds["audiences"]["psefia"].as_str().expect("psefia aud");
    let lake_aud = creds["audiences"]["lakebrasil"].as_str().expect("lake aud");

    let psefia_rs = ResourceServer::new(ResourceServerConfig::new(psefia_aud, issuer))
        .expect("psefia ResourceServer");
    let lake_rs = ResourceServer::new(ResourceServerConfig::new(lake_aud, issuer))
        .expect("lake ResourceServer");

    let reader1_psefia = password_token(&http, &creds, "psefia", "reader1", psefia_aud).await;
    let reader2_psefia = password_token(&http, &creds, "psefia", "reader2", psefia_aud).await;
    let lake_user_lake = password_token(&http, &creds, "lakebrasil", "lakeuser", lake_aud).await;
    let machine_psefia = machine_token(&http, &creds, "psefia", psefia_aud).await;
    let machine_lake = machine_token(&http, &creds, "lakebrasil", lake_aud).await;

    let mut proofs = Vec::new();
    proofs.push(
        check_jwt(
            &psefia_rs,
            &reader1_psefia,
            true,
            "reader1@psefia.test password grant on Psefia API",
        )
        .await
        .unwrap(),
    );
    proofs.push(
        check_jwt(
            &psefia_rs,
            &reader2_psefia,
            true,
            "reader2@psefia.test password grant on Psefia API",
        )
        .await
        .unwrap(),
    );
    proofs.push(
        check_jwt(
            &lake_rs,
            &lake_user_lake,
            true,
            "lakeuser@lakebrasil.test password grant on Lake Brasil API",
        )
        .await
        .unwrap(),
    );
    proofs.push(
        check_jwt(
            &psefia_rs,
            &machine_psefia,
            true,
            "psefia client_credentials on Psefia API",
        )
        .await
        .unwrap(),
    );
    proofs.push(
        check_jwt(
            &lake_rs,
            &machine_lake,
            true,
            "lakebrasil client_credentials on Lake Brasil API",
        )
        .await
        .unwrap(),
    );

    proofs.push(
        check_jwt(
            &lake_rs,
            &reader1_psefia,
            false,
            "Psefia-audience token presented to Lake Brasil API",
        )
        .await
        .unwrap(),
    );
    proofs.push(
        check_jwt(
            &psefia_rs,
            &lake_user_lake,
            false,
            "Lake-audience token presented to Psefia API",
        )
        .await
        .unwrap(),
    );
    proofs.push(
        check_jwt(
            &psefia_rs,
            "not.a.jwt",
            false,
            "garbage token on Psefia API",
        )
        .await
        .unwrap(),
    );
    proofs.push(
        check_jwt(&lake_rs, "", false, "empty token on Lake Brasil API")
            .await
            .unwrap(),
    );

    std::fs::write(
        "/tmp/platform-hekate/resource-jwt-proof.json",
        serde_json::to_string_pretty(&proofs).unwrap(),
    )
    .expect("write jwt proof");
    eprintln!(
        "live JWT proofs: {}",
        serde_json::to_string_pretty(&proofs).unwrap()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_introspection_zero_cache_rejects_revoked_token_immediately() {
    if !live() {
        return;
    }
    let creds: Value = serde_json::from_str(
        &std::fs::read_to_string(credentials_path()).expect("read credentials json"),
    )
    .expect("parse credentials json");
    let http = reqwest::Client::new();
    let issuer = creds["issuer"].as_str().expect("issuer");
    let base_a = creds["base_url"].as_str().expect("base_url");
    let base_b = creds["base_url_b"].as_str().expect("base_url_b");
    let psefia_aud = creds["audiences"]["psefia"].as_str().expect("psefia aud");
    let client = &creds["clients"]["psefia"];
    let cid = client["client_id"].as_str().unwrap();
    let secret = client["client_secret"].as_str().unwrap();

    let mut cfg = ResourceServerConfig::new(psefia_aud, issuer);
    cfg.verification = VerificationMode::Introspection {
        client_id: cid.to_string(),
        client_secret: secret.to_string(),
        cache_seconds: 0,
    };
    let rs = ResourceServer::new(cfg).expect("introspection ResourceServer");

    let token = password_token(&http, &creds, "psefia", "reader1", psefia_aud).await;
    let uri: Uri = "http://localhost/api/books".parse().unwrap();
    let first = rs
        .authenticate(&Method::GET, &uri, &bearer_headers(&token))
        .await;
    assert!(
        first.is_ok(),
        "fresh token must pass zero-cache introspection"
    );

    let userinfo_a_before = http
        .get(format!("{base_a}/oauth/userinfo"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    let userinfo_b_before = http
        .get(format!("{base_b}/oauth/userinfo"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert_eq!(userinfo_a_before, 200, "userinfo on A before revoke");
    assert_eq!(userinfo_b_before, 200, "userinfo on B before revoke");

    let revoked = http
        .post(format!("{base_b}/oauth/revoke"))
        .basic_auth(cid, Some(secret))
        .form(&[
            ("token", token.as_str()),
            ("token_type_hint", "access_token"),
        ])
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    assert!(
        revoked == 200 || revoked == 204,
        "revoke returned {revoked}"
    );

    // Next request immediately: no sleep, no cache TTL.
    let after_rs = rs
        .authenticate(&Method::GET, &uri, &bearer_headers(&token))
        .await;
    let rs_status = after_rs.err().map(|e| e.status).unwrap_or(200);
    let userinfo_a_after = http
        .get(format!("{base_a}/oauth/userinfo"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();
    let userinfo_b_after = http
        .get(format!("{base_b}/oauth/userinfo"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .status()
        .as_u16();

    let proof = json!({
        "revoke_status_on_b": revoked,
        "before": {"rs_introspection_cache0": "ok", "userinfo_a": userinfo_a_before, "userinfo_b": userinfo_b_before},
        "after_immediate": {"rs_introspection_cache0_status": rs_status, "userinfo_a": userinfo_a_after, "userinfo_b": userinfo_b_after},
    });
    std::fs::write(
        "/tmp/platform-hekate/resource-introspection-proof.json",
        serde_json::to_string_pretty(&proof).unwrap(),
    )
    .unwrap();
    eprintln!("live introspection kill-switch proof: {proof}");
    assert_eq!(
        rs_status, 401,
        "revoked token must fail ResourceServer on next request"
    );
    assert_eq!(
        userinfo_a_after, 401,
        "revoked token must fail userinfo on instance A on next request"
    );
    assert_eq!(
        userinfo_b_after, 401,
        "revoked token must fail userinfo on instance B on next request"
    );
}
