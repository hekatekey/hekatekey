//! End-to-end proof of the token layer over real HTTP: the RFC 8414
//! metadata document and JWKS, a session's first token pair, refresh
//! rotation with reuse detection revoking the whole chain (and its access
//! tokens), the client-credentials grant for an API key's client,
//! introspection scoped to the caller's organization, revocation bound to
//! the client a token was issued to (RFC 7009), RFC 6750 challenges,
//! sessions ending their tokens, and signing-key rotation keeping earlier
//! tokens valid. Each test gets its own scratch database; skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` is not set.

use hekatekey_server::testing;

use hekatekey_identity::admin::UserAdminStore as _;
use hekatekey_identity::seal::RootKey;
use reqwest::header::{
    HeaderMap, HeaderValue, AUTHORIZATION, CACHE_CONTROL, SET_COOKIE, WWW_AUTHENTICATE,
};
use serde_json::{json, Value};
use testing::{isolated_pool, spawn, spawn_with, App};
use uuid::Uuid;

const PASSWORD: &str = "correct horse battery staple";
const ISSUER: &str = "https://issuer.example.test";

fn with_issuer() -> Value {
    json!({ "issuer": ISSUER })
}

/// Decodes a JWT's payload (no verification — the server did that).
fn claims_of(token: &str) -> Value {
    use base64::Engine;
    let payload = token.split('.').nth(1).unwrap();
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

async fn revoke(request: reqwest::RequestBuilder, token: &str) -> u16 {
    call(request.form(&[("token", token)])).await.0
}

fn bearer(token: &str) -> reqwest::Client {
    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {token}")).unwrap(),
    );
    reqwest::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap()
}

async fn call(request: reqwest::RequestBuilder) -> (u16, HeaderMap, Value) {
    let response = request.send().await.expect("request sent");
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.expect("body");
    (
        status,
        headers,
        serde_json::from_str(&text).unwrap_or(Value::Null),
    )
}

/// Signs up; returns the cookie-holding client, `/auth/me`, the session id.
async fn signup(app: &App, email: &str, organization: &str) -> (reqwest::Client, Value, String) {
    let client = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let (status, headers, me) =
        call(client.post(app.url("/auth/signup")).json(
            &json!({ "email": email, "password": PASSWORD, "organizationName": organization }),
        ))
        .await;
    assert_eq!(status, 201, "signup: {me}");
    let session = headers
        .get_all(SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|c| c.strip_prefix("hekatekey_session="))
        .map(|rest| rest.split(';').next().unwrap().to_string())
        .unwrap();
    (client, me, session)
}

async fn refresh(app: &App, refresh_token: &str) -> (u16, Value) {
    let (status, headers, body) =
        call(reqwest::Client::new().post(app.url("/oauth/token")).form(&[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
        ]))
        .await;
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    (status, body)
}

async fn create_api_key(app: &App, owner: &reqwest::Client, scopes: Value) -> (String, String) {
    let (status, _, body) = call(
        owner
            .post(app.url("/organizations/current/api-keys"))
            .json(&json!({ "name": "svc", "scopes": scopes })),
    )
    .await;
    assert_eq!(status, 201, "{body}");
    (
        body["apiKey"]["keyId"].as_str().unwrap().to_string(),
        body["key"].as_str().unwrap().to_string(),
    )
}

/// The secret part of an `wsk_<org>_<client>_<secret>` key.
fn secret_of(key: &str) -> String {
    key.splitn(4, '_').nth(3).unwrap().to_string()
}

async fn client_credentials(
    app: &App,
    client_id: &str,
    secret: &str,
    scope: Option<&str>,
) -> (u16, Value) {
    let mut form = vec![("grant_type", "client_credentials")];
    if let Some(scope) = scope {
        form.push(("scope", scope));
    }
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(client_id, Some(secret))
            .form(&form),
    )
    .await;
    (status, body)
}

async fn introspect(app: &App, client_id: &str, secret: &str, token: &str) -> Value {
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/introspect"))
            .basic_auth(client_id, Some(secret))
            .form(&[("token", token)]),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    body
}

#[tokio::test(flavor = "multi_thread")]
async fn without_an_issuer_every_token_route_is_absent() {
    let Some((pool, db)) = isolated_pool("off").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({ "issuer": null })).await;
    let anon = reqwest::Client::new();
    for path in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/jwks.json",
    ] {
        assert_eq!(call(anon.get(app.url(path))).await.0, 404, "{path}");
    }
    assert_eq!(
        call(
            anon.post(app.url("/oauth/token"))
                .form(&[("grant_type", "client_credentials")])
        )
        .await
        .0,
        404
    );
    // A JWT-shaped bearer is refused, not ignored.
    assert_eq!(call(bearer("a.b.c").get(app.url("/auth/me"))).await.0, 401);
    db.cleanup().await;
}

// req: fapi2-sp-5.4.2-c
#[tokio::test(flavor = "multi_thread")]
async fn metadata_and_jwks_describe_the_issuer_without_a_session() {
    let Some((pool, db)) = isolated_pool("discovery").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let anon = reqwest::Client::new();
    let (status, _, doc) = call(anon.get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(status, 200, "{doc}");
    assert_eq!(doc["issuer"], ISSUER);
    assert_eq!(doc["token_endpoint"], format!("{ISSUER}/oauth/token"));
    assert_eq!(doc["jwks_uri"], format!("{ISSUER}/.well-known/jwks.json"));
    assert_eq!(doc["revocation_endpoint"], format!("{ISSUER}/oauth/revoke"));
    assert_eq!(
        doc["grant_types_supported"],
        json!([
            "authorization_code",
            "refresh_token",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "urn:ietf:params:oauth:grant-type:device_code"
        ])
    );
    let scopes = doc["scopes_supported"].as_array().unwrap();
    for scope in ["openid", "offline_access", "reports:read", "reports:write"] {
        assert!(
            scopes.contains(&json!(scope)),
            "{scope}: the OpenID scopes and the catalog"
        );
    }
    // The OpenID Connect discovery document is the same document.
    let (status, _, oidc) = call(anon.get(app.url("/.well-known/openid-configuration"))).await;
    assert_eq!(status, 200);
    assert_eq!(oidc, doc);
    // No path in the issuer: nothing is served under a path.
    assert_eq!(
        call(anon.get(app.url("/.well-known/oauth-authorization-server/x")))
            .await
            .0,
        404
    );

    let (status, headers, jwks) = call(anon.get(app.url("/.well-known/jwks.json"))).await;
    assert_eq!(status, 200);
    assert_eq!(headers[CACHE_CONTROL], "public, max-age=300");
    let keys = jwks["keys"].as_array().unwrap();
    assert_eq!(
        keys.len(),
        5,
        "a fresh deployment bootstraps one key per algorithm"
    );
    let ec = keys.iter().find(|k| k["kty"] == "EC").unwrap();
    assert_eq!(ec["alg"], "ES256");
    assert_eq!(ec["crv"], "P-256");
    let rsa = keys.iter().find(|k| k["alg"] == "RS256").unwrap();
    assert_eq!(rsa["kty"], "RSA");
    assert_eq!(rsa["e"], "AQAB");
    let pss = keys.iter().find(|k| k["alg"] == "PS256").unwrap();
    assert_eq!(pss["kty"], "RSA");
    assert_ne!(pss["kid"], rsa["kid"], "PS256 has a key of its own");
    for pqc_alg in ["ML-DSA-65", "ML-DSA-87"] {
        let pqc = keys.iter().find(|k| k["alg"] == pqc_alg).unwrap();
        assert_eq!(pqc["kty"], "AKP");
        assert!(
            pqc["pub"].as_str().is_some_and(|s| !s.is_empty()),
            "{pqc_alg} publishes its AKP public key"
        );
    }
    for key in keys {
        assert_eq!(key["use"], "sig");
        for private in ["d", "p", "q", "dp", "dq", "qi", "k", "priv"] {
            assert!(key.get(private).is_none(), "no private material, ever");
        }
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_with_a_path_gets_its_metadata_at_the_inserted_path() {
    let Some((pool, db)) = isolated_pool("pathinsert").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let issuer = "https://id.example.test/tenant/one";
    let app = spawn(&pool, json!({ "issuer": format!("{issuer}/") })).await;
    let anon = reqwest::Client::new();
    let (status, _, doc) =
        call(anon.get(app.url("/.well-known/oauth-authorization-server/tenant/one"))).await;
    assert_eq!(status, 200, "{doc}");
    assert_eq!(
        doc["issuer"], issuer,
        "exactly the configured issuer (stored without its trailing slash)"
    );
    assert_eq!(doc["token_endpoint"], format!("{issuer}/oauth/token"));
    let (_, _, root) = call(anon.get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(root, doc);
    assert_eq!(
        call(anon.get(app.url("/.well-known/oauth-authorization-server/tenant/two")))
            .await
            .0,
        404
    );
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_gets_tokens_and_reusing_a_refresh_token_revokes_the_chain() {
    let Some((pool, db)) = isolated_pool("refresh").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (browser, me, _session) = signup(&app, "ada@example.com", "Analytical").await;

    let (status, headers, pair) = call(browser.post(app.url("/auth/token"))).await;
    assert_eq!(status, 200, "{pair}");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(pair["token_type"], "Bearer");
    assert_eq!(pair["expires_in"], 600);
    assert_eq!(pair["scope"], "reports:read reports:write");
    let access1 = pair["access_token"].as_str().unwrap().to_string();
    let refresh1 = pair["refresh_token"].as_str().unwrap().to_string();
    assert!(refresh1.starts_with("wsr_"));

    // What a resource server verifying offline needs is in the token.
    let claims = claims_of(&access1);
    assert_eq!(claims["iss"], ISSUER);
    assert_eq!(claims["aud"], ISSUER);
    assert_eq!(claims["sub"], me["user"]["userId"]);
    assert_eq!(claims["org_id"], me["organization"]["organizationId"]);
    assert_eq!(claims["role"], "owner");
    assert_eq!(claims["scope"], "reports:read reports:write");
    assert_eq!(claims["client_id"], "hekatekey-session");
    assert_eq!(claims["kind"], "user");

    // The access token acts as the user, in the session's organization.
    let (status, _, me_via_token) = call(bearer(&access1).get(app.url("/auth/me"))).await;
    assert_eq!(status, 200, "{me_via_token}");
    assert_eq!(me_via_token["organization"], me["organization"]);
    assert_eq!(
        call(bearer(&access1).post(app.url("/reports"))).await.0,
        201
    );
    // ...but cannot mint itself a refresh token.
    assert_eq!(
        call(bearer(&access1).post(app.url("/auth/token"))).await.0,
        401
    );

    // Rotation.
    let (status, second) = refresh(&app, &refresh1).await;
    assert_eq!(status, 200, "{second}");
    let refresh2 = second["refresh_token"].as_str().unwrap().to_string();
    let access2 = second["access_token"].as_str().unwrap().to_string();
    assert_ne!(refresh2, refresh1);
    let (status, third) = refresh(&app, &refresh2).await;
    assert_eq!(status, 200, "{third}");
    let refresh3 = third["refresh_token"].as_str().unwrap().to_string();

    // Replaying the first token: invalid_grant, and the whole chain dies —
    // the current refresh token and every access token of it.
    let (status, body) = refresh(&app, &refresh1).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    let (status, body) = refresh(&app, &refresh3).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    for token in [&access1, &access2] {
        assert_eq!(call(bearer(token).get(app.url("/auth/me"))).await.0, 401);
    }

    // The session itself is untouched: the browser can start a new chain.
    let (status, _, fresh) = call(browser.post(app.url("/auth/token"))).await;
    assert_eq!(status, 200);
    let fresh_refresh = fresh["refresh_token"].as_str().unwrap().to_string();
    let fresh_access = fresh["access_token"].as_str().unwrap().to_string();

    // Signing out ends the session, which ends that chain too.
    assert_eq!(call(browser.post(app.url("/auth/logout"))).await.0, 204);
    let (status, body) = refresh(&app, &fresh_refresh).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_grant"))
    );
    assert_eq!(
        call(bearer(&fresh_access).get(app.url("/auth/me"))).await.0,
        401
    );

    // Malformed requests are OAuth errors, not the generic envelope.
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .form(&[("grant_type", "password")]),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unsupported_grant_type"))
    );
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .form(&[("grant_type", "refresh_token")]),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_demotion_narrows_live_tokens_and_the_next_refresh() {
    let Some((pool, db)) = isolated_pool("demotion").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (owner, _, _) = signup(&app, "owner@example.com", "Acme").await;
    let (status, _, invitation) = call(
        owner
            .post(app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "m@example.com", "role": "member" })),
    )
    .await;
    assert_eq!(status, 201);
    let member = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let (status, _, me) = call(
        member
            .post(app.url(&format!(
                "/invitations/{}/accept",
                invitation["token"].as_str().unwrap()
            )))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "{me}");
    let (_, _, pair) = call(member.post(app.url("/auth/token"))).await;
    let access = pair["access_token"].as_str().unwrap().to_string();
    let refresh_token = pair["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(call(bearer(&access).post(app.url("/reports"))).await.0, 201);

    let member_id = me["user"]["userId"].as_str().unwrap();
    let (status, _, _) = call(
        owner
            .patch(app.url(&format!("/organizations/current/members/{member_id}")))
            .json(&json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(status, 204);
    // The live token now carries only what the viewer role maps to here.
    assert_eq!(call(bearer(&access).post(app.url("/reports"))).await.0, 403);
    assert_eq!(call(bearer(&access).get(app.url("/reports"))).await.0, 200);
    let (status, next) = refresh(&app, &refresh_token).await;
    assert_eq!(status, 200, "{next}");
    let narrowed = next["access_token"].as_str().unwrap();
    assert_eq!(claims_of(narrowed)["scope"], "reports:read");
    assert_eq!(claims_of(narrowed)["role"], "viewer");

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn client_credentials_introspection_and_client_bound_revocation() {
    let Some((pool, db)) = isolated_pool("client").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (owner, me, _) = signup(&app, "owner@example.com", "Acme").await;
    let (client_id, key) =
        create_api_key(&app, &owner, json!(["reports:read", "reports:write"])).await;
    let secret = secret_of(&key);

    // Wrong secret: invalid_client with a Basic challenge.
    let (status, headers, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/token"))
            .basic_auth(&client_id, Some("nope"))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    assert!(headers[WWW_AUTHENTICATE]
        .to_str()
        .unwrap()
        .starts_with("Basic"));

    // The secret alone, or the whole key, both authenticate.
    let (status, body) = client_credentials(&app, &client_id, &secret, None).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["scope"], "reports:read reports:write");
    assert!(body.get("refresh_token").is_none());
    let full = body["access_token"].as_str().unwrap().to_string();
    let claims = claims_of(&full);
    assert_eq!(claims["sub"], client_id.as_str());
    assert_eq!(claims["client_id"], client_id.as_str());
    assert_eq!(claims["org_id"], me["organization"]["organizationId"]);
    assert_eq!(claims["kind"], "client");
    assert!(claims.get("role").is_none());
    let (status, body) = client_credentials(&app, &client_id, &key, Some("reports:read")).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["scope"], "reports:read");
    let access = body["access_token"].as_str().unwrap().to_string();
    for scope in ["admin", "reports:read admin"] {
        let (status, body) = client_credentials(&app, &client_id, &secret, Some(scope)).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_scope")),
            "{scope}"
        );
    }

    // The narrowed token acts as the key, within what it was granted.
    assert_eq!(call(bearer(&access).get(app.url("/reports"))).await.0, 200);
    let (status, headers, _) = call(bearer(&access).post(app.url("/reports"))).await;
    assert_eq!(status, 403);
    assert_eq!(
        headers[WWW_AUTHENTICATE],
        r#"Bearer realm="hekatekey", error="insufficient_scope", scope="reports:write""#
    );
    assert_eq!(call(bearer(&full).post(app.url("/reports"))).await.0, 201);

    // Introspection by the same organization describes it.
    let described = introspect(&app, &client_id, &secret, &access).await;
    assert_eq!(described["active"], true, "{described}");
    // RFC 7662 §2.2: the RFC 6749 §7.1 type of the token.
    assert_eq!(described["token_type"], "Bearer");
    assert_eq!(described["client_id"], client_id);
    assert_eq!(described["iss"], ISSUER);
    assert_eq!(described["scope"], "reports:read");

    // Another organization's client learns nothing about it.
    let (other_owner, _, _) = signup(&app, "other@example.com", "Other").await;
    let (other_id, other_key) = create_api_key(&app, &other_owner, json!(["reports:read"])).await;
    let other_secret = secret_of(&other_key);
    let hidden = introspect(&app, &other_id, &other_secret, &access).await;
    assert_eq!(hidden, json!({ "active": false }));

    // Introspection requires a client.
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/introspect"))
            .form(&[("token", access.as_str())]),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );

    // Revocation is bound to the client the token was issued to. Without
    // client authentication (the public client) or as another client: 200,
    // and nothing happens.
    let anon = reqwest::Client::new();
    assert_eq!(
        revoke(anon.post(app.url("/oauth/revoke")), &access).await,
        200
    );
    assert_eq!(
        revoke(
            anon.post(app.url("/oauth/revoke"))
                .basic_auth(&other_id, Some(&other_secret)),
            &access
        )
        .await,
        200
    );
    assert_eq!(call(bearer(&access).get(app.url("/reports"))).await.0, 200);
    // Wrong credentials are refused outright.
    let (status, _, body) = call(
        anon.post(app.url("/oauth/revoke"))
            .basic_auth(&client_id, Some("nope"))
            .form(&[("token", access.as_str())]),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    // The issuing client revokes it: denylisted on the issuer at once.
    assert_eq!(
        revoke(
            anon.post(app.url("/oauth/revoke"))
                .basic_auth(&client_id, Some(&secret)),
            &access
        )
        .await,
        200
    );
    let (status, headers, _) = call(bearer(&access).get(app.url("/reports"))).await;
    assert_eq!(status, 401);
    assert!(
        headers[WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains(r#"error="invalid_token""#),
        "a presented but revoked token is invalid_token (RFC 6750 §3.1)"
    );
    assert_eq!(
        introspect(&app, &client_id, &secret, &access).await,
        json!({ "active": false })
    );
    // Its API key as a bearer credential authenticates the client too.
    let (_, fresh) = client_credentials(&app, &client_id, &secret, None).await;
    let fresh = fresh["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        revoke(bearer(&key).post(app.url("/oauth/revoke")), &fresh).await,
        200
    );
    assert_eq!(call(bearer(&fresh).get(app.url("/whoami"))).await.0, 401);
    // Unknown tokens revoke fine (RFC 7009 §2.2).
    assert_eq!(
        revoke(anon.post(app.url("/oauth/revoke")), "nonsense").await,
        200
    );

    // Revoking the API key kills its tokens too.
    let (_, fresh) = client_credentials(&app, &client_id, &secret, None).await;
    let fresh = fresh["access_token"].as_str().unwrap().to_string();
    assert_eq!(call(bearer(&fresh).get(app.url("/whoami"))).await.0, 200);
    let (status, _, _) =
        call(owner.delete(app.url(&format!("/organizations/current/api-keys/{client_id}")))).await;
    assert_eq!(status, 204);
    assert_eq!(call(bearer(&fresh).get(app.url("/whoami"))).await.0, 401);

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_public_client_revokes_its_refresh_token_and_a_confidential_one_cannot() {
    let Some((pool, db)) = isolated_pool("revoke_refresh").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (browser, _, _) = signup(&app, "ada@example.com", "Analytical").await;
    let (client_id, key) = create_api_key(&app, &browser, json!(["reports:read"])).await;
    let (_, _, pair) = call(browser.post(app.url("/auth/token"))).await;
    let refresh_token = pair["refresh_token"].as_str().unwrap().to_string();
    let access = pair["access_token"].as_str().unwrap().to_string();

    let described = introspect(&app, &client_id, &secret_of(&key), &refresh_token).await;
    assert_eq!(described["active"], true, "{described}");
    // Introspection names a refresh token so resource servers never accept it
    // as an access token.
    assert_eq!(described["token_type"], "refresh_token", "{described}");
    assert!(described["exp"].is_i64());

    // A confidential client of the same organization did not receive this
    // token, so it cannot revoke it (and is told nothing).
    let anon = reqwest::Client::new();
    assert_eq!(
        revoke(
            anon.post(app.url("/oauth/revoke"))
                .basic_auth(&client_id, Some(secret_of(&key))),
            &refresh_token
        )
        .await,
        200
    );
    assert_eq!(
        introspect(&app, &client_id, &secret_of(&key), &refresh_token).await["active"],
        true
    );

    // The public client it was issued to may, naming itself or not.
    let (status, _, _) = call(anon.post(app.url("/oauth/revoke")).form(&[
        ("token", refresh_token.as_str()),
        ("token_type_hint", "refresh_token"),
        ("client_id", "hekatekey-session"),
    ]))
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        introspect(&app, &client_id, &secret_of(&key), &refresh_token).await,
        json!({ "active": false })
    );
    assert_eq!(refresh(&app, &refresh_token).await.0, 400);
    assert_eq!(call(bearer(&access).get(app.url("/auth/me"))).await.0, 401);

    // A session access token is the public client's too.
    let (_, _, pair) = call(browser.post(app.url("/auth/token"))).await;
    let access = pair["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        revoke(anon.post(app.url("/oauth/revoke")), &access).await,
        200
    );
    assert_eq!(call(bearer(&access).get(app.url("/auth/me"))).await.0, 401);

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn every_401_carries_a_bearer_challenge() {
    let Some((pool, db)) = isolated_pool("challenge").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let anon = reqwest::Client::new();

    // No credential: a bare challenge.
    for path in ["/auth/me", "/whoami", "/organizations/current/members"] {
        let (status, headers, _) = call(anon.get(app.url(path))).await;
        assert_eq!(status, 401, "{path}");
        assert_eq!(
            headers[WWW_AUTHENTICATE], r#"Bearer realm="hekatekey""#,
            "{path}"
        );
    }
    // A credential that does not verify: invalid_token.
    for credential in [
        "not.a.jwt".to_string(),
        "wsk_garbage".to_string(),
        format!(
            "wsk_{}_{}_x",
            Uuid::new_v4().simple(),
            Uuid::new_v4().simple()
        ),
    ] {
        let (status, headers, body) = call(bearer(&credential).get(app.url("/whoami"))).await;
        assert_eq!(status, 401, "{credential}");
        let challenge = headers[WWW_AUTHENTICATE].to_str().unwrap();
        assert!(
            challenge.starts_with(r#"Bearer realm="hekatekey", error="invalid_token""#),
            "{credential}: {challenge}"
        );
        assert_eq!(
            body["error"],
            "the credential is invalid, expired or revoked"
        );
    }
    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn rotating_keys_needs_an_operator_or_the_admin_org_and_keeps_earlier_tokens_valid() {
    let Some((pool, db)) = isolated_pool("rotation").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    // Every server of one deployment shares its root key.
    let root = RootKey::generate();
    let same_root = || RootKey::from_bytes(root.as_bytes()).unwrap();
    let app = spawn_with(&pool, with_issuer(), None, Some(same_root())).await;
    let (owner, me, session) = signup(&app, "ops@example.com", "Operators").await;
    assert_eq!(
        call(owner.post(app.url("/auth/signing-keys/rotate")))
            .await
            .0,
        403,
        "owning SOME organization is not enough"
    );
    let org: Uuid = me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let (_, _, pair) = call(owner.post(app.url("/auth/token"))).await;
    let before = pair["access_token"].as_str().unwrap().to_string();

    // Same database, rotation delegated to that organization's owners.
    let app = spawn_with(
        &pool,
        json!({ "issuer": ISSUER, "tokens": { "keyAdminOrg": org } }),
        None,
        Some(same_root()),
    )
    .await;
    let owner = reqwest::Client::builder()
        .default_headers({
            let mut h = HeaderMap::new();
            h.insert(
                reqwest::header::COOKIE,
                HeaderValue::from_str(&format!("hekatekey_session={session}")).unwrap(),
            );
            h
        })
        .build()
        .unwrap();
    let rotate_now = app.url("/auth/signing-keys/rotate?immediate=true");

    // Only as herself: her organization's identity provider vouches for
    // nothing beyond it.
    let signed_in_with = async |amr: &str| {
        sqlx::query("UPDATE hekatekey_sessions SET amr = $1 WHERE org_id = $2")
            .bind(vec![amr])
            .bind(org)
            .execute(&pool)
            .await
            .unwrap();
    };
    signed_in_with("fed").await;
    assert_eq!(call(owner.post(&rotate_now)).await.0, 403);
    let list = app.url("/auth/signing-keys");
    assert_eq!(call(owner.get(&list)).await.0, 403);
    signed_in_with("pwd").await;

    let (status, _, keys) = call(owner.post(rotate_now)).await;
    assert_eq!(status, 200, "{keys}");
    // Every algorithm rotates: new active ES256, RS256, PS256, ML-DSA-65 and
    // ML-DSA-87 keys; the keys that were active (here only ML-DSA-65, the
    // default, had been used) are retiring.
    let keys_of = |state: &str| -> Vec<Value> {
        keys.as_array()
            .unwrap()
            .iter()
            .filter(|k| k["state"] == state)
            .cloned()
            .collect()
    };
    assert_eq!(keys_of("active").len(), 5, "{keys}");
    assert_eq!(keys_of("retiring").len(), 1);
    assert!(keys_of("retiring")
        .iter()
        .all(|k| k["retireAfter"].is_string()));
    // The demoted key stays published for the longest JWT it can have
    // signed: an ID token (1 hour by default, longer than any access
    // token), plus the 60-second key cache and the 30-second leeway.
    let rotated_at = chrono::Utc::now();
    for key in keys_of("retiring") {
        let retire_after: chrono::DateTime<chrono::Utc> =
            key["retireAfter"].as_str().unwrap().parse().unwrap();
        assert!(
            retire_after >= rotated_at + chrono::Duration::seconds(3600 + 60 + 30 - 5),
            "retiring key unpublished before an ID token it signed expires: {key}"
        );
    }
    let mut algs: Vec<String> = keys_of("active")
        .iter()
        .map(|k| k["alg"].as_str().unwrap().to_string())
        .collect();
    algs.sort();
    assert_eq!(
        algs,
        vec!["ES256", "ML-DSA-65", "ML-DSA-87", "PS256", "RS256"]
    );

    let (_, _, jwks) = call(reqwest::Client::new().get(app.url("/.well-known/jwks.json"))).await;
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 6);
    let active_kids: Vec<Value> = keys_of("active").iter().map(|k| k["kid"].clone()).collect();
    assert!(
        active_kids.contains(&jwks["keys"][0]["kid"]),
        "active keys first"
    );

    // A token signed before the rotation still works; a new one is signed
    // by the new key.
    assert_eq!(call(bearer(&before).get(app.url("/auth/me"))).await.0, 200);
    let (_, _, pair) = call(owner.post(app.url("/auth/token"))).await;
    let after = pair["access_token"].as_str().unwrap().to_string();
    assert_eq!(call(bearer(&after).get(app.url("/auth/me"))).await.0, 200);
    let kid_of = |token: &str| -> Value {
        use base64::Engine;
        let header = token.split('.').next().unwrap();
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .unwrap();
        serde_json::from_slice::<Value>(&bytes).unwrap()["kid"].clone()
    };
    let default_kid = |state: &str| -> Value {
        keys.as_array()
            .unwrap()
            .iter()
            .find(|k| k["state"] == state && k["alg"] == "ML-DSA-65")
            .unwrap()["kid"]
            .clone()
    };
    assert_eq!(kid_of(&after), default_kid("active"));
    assert_eq!(kid_of(&before), default_kid("retiring"));

    // A platform operator may rotate without any delegation.
    let (other, other_me, _) = signup(&app, "platform@example.com", "Platform").await;
    hekatekey_postgres::PgAdminStore::new(pool.clone())
        .grant_platform_admin(
            other_me["user"]["userId"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        call(other.post(app.url("/auth/signing-keys/rotate")))
            .await
            .0,
        200
    );

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_publishes_the_next_keys_before_they_sign() {
    let Some((pool, db)) = isolated_pool("next_keys").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (ops, me, _) = signup(&app, "ops@example.com", "Operators").await;
    let user = me["user"]["userId"].as_str().unwrap().parse().unwrap();
    hekatekey_postgres::PgAdminStore::new(pool.clone())
        .grant_platform_admin(user)
        .await
        .unwrap();
    let published = || async {
        let (_, _, jwks) =
            call(reqwest::Client::new().get(app.url("/.well-known/jwks.json"))).await;
        let keys = jwks["keys"].as_array().unwrap().clone();
        keys.iter().map(|k| k["kid"].clone()).collect::<Vec<_>>()
    };
    let signing_kid = || async {
        use base64::Engine;
        let (status, _, pair) = call(ops.post(app.url("/auth/token"))).await;
        assert_eq!(status, 200, "{pair}");
        let token = pair["access_token"].as_str().unwrap().to_string();
        assert_eq!(call(bearer(&token).get(app.url("/auth/me"))).await.0, 200);
        let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(token.split('.').next().unwrap())
            .unwrap();
        serde_json::from_slice::<Value>(&header).unwrap()["kid"].clone()
    };
    let rotate = || async {
        let (status, _, keys) = call(ops.post(app.url("/auth/signing-keys/rotate"))).await;
        assert_eq!(status, 200, "{keys}");
        let mut next: Vec<Value> = keys.as_array().unwrap().clone();
        next.retain(|k| k["state"] == "next");
        next
    };
    // Every algorithm has a key from here on.
    assert_eq!(published().await.len(), 5);
    let before = signing_kid().await;

    // Published, not signing, and due when no cached key set can lack it.
    let asked = chrono::Utc::now();
    let next = rotate().await;
    assert_eq!(next.len(), 5);
    let kids_of = |keys: &[Value]| keys.iter().map(|k| k["kid"].clone()).collect::<Vec<_>>();
    assert_eq!(
        kids_of(&rotate().await),
        kids_of(&next),
        "one waits already"
    );
    let kids = published().await;
    for key in &next {
        assert!(kids.contains(&key["kid"]), "{key}");
        let due: chrono::DateTime<chrono::Utc> =
            key["activateAfter"].as_str().unwrap().parse().unwrap();
        assert!(due >= asked + chrono::Duration::seconds(60 + 300 + 30 - 1));
        assert!(key["activatedAt"].is_null());
    }
    assert_eq!(signing_kid().await, before);
    assert!(app
        .state
        .run_signing_key_worker_once()
        .await
        .unwrap()
        .is_empty());
    assert_eq!(signing_kid().await, before);
    // Asking again does not start over.
    assert_eq!(rotate().await, next);

    // Their time comes.
    sqlx::query("UPDATE hekatekey_signing_keys SET activate_after = now() WHERE state = 'next'")
        .execute(&pool)
        .await
        .unwrap();
    let activated = app.state.run_signing_key_worker_once().await.unwrap();
    assert_eq!(activated.len(), 5);
    let after = signing_kid().await;
    assert_ne!(after, before);
    assert!(next.iter().any(|k| k["kid"] == after));
    let kids = published().await;
    assert_eq!(kids.len(), 10, "the previous keys keep verifying");
    assert!(kids.contains(&before));

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_organizations_tokens_stop_and_its_clients_get_no_new_ones() {
    let Some((pool, db)) = isolated_pool("suspended").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (owner, me, _) = signup(&app, "owner@example.com", "Acme").await;
    let org = me["organization"]["organizationId"]
        .as_str()
        .unwrap()
        .to_string();
    let (client_id, key) = create_api_key(&app, &owner, json!(["reports:read"])).await;
    let secret = secret_of(&key);
    let (_, body) = client_credentials(&app, &client_id, &secret, None).await;
    let client_token = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        call(bearer(&client_token).get(app.url("/whoami"))).await.0,
        200
    );

    let (ops, ops_me, _) = signup(&app, "ops@example.com", "Platform").await;
    hekatekey_postgres::PgAdminStore::new(pool.clone())
        .grant_platform_admin(ops_me["user"]["userId"].as_str().unwrap().parse().unwrap())
        .await
        .unwrap();
    let (status, _, _) =
        call(ops.post(app.url(&format!("/admin/organizations/{org}/suspend")))).await;
    assert_eq!(status, 200);

    assert_eq!(
        call(bearer(&client_token).get(app.url("/whoami"))).await.0,
        401,
        "a live client token stops at once"
    );
    let (status, body) = client_credentials(&app, &client_id, &secret, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unauthorized_client")),
        "{body}"
    );

    let (status, _, _) =
        call(ops.post(app.url(&format!("/admin/organizations/{org}/reactivate")))).await;
    assert_eq!(status, 204);
    assert_eq!(
        client_credentials(&app, &client_id, &secret, None).await.0,
        200
    );

    db.cleanup().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn introspection_and_refresh_follow_the_role_a_session_has_now() {
    let Some((pool, db)) = isolated_pool("introspect_role").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (owner, _, _) = signup(&app, "owner@example.com", "Acme").await;
    let (client_id, key) = create_api_key(&app, &owner, json!(["reports:read"])).await;
    let secret = secret_of(&key);
    let (_, _, pair) = call(owner.post(app.url("/auth/token"))).await;
    let access = pair["access_token"].as_str().unwrap();
    let mut refresh_token = pair["refresh_token"].as_str().unwrap().to_string();
    let both = "reports:read reports:write";
    for token in [access, &refresh_token] {
        let described = introspect(&app, &client_id, &secret, token).await;
        assert_eq!(described["scope"], both, "{described}");
    }
    set_role(&pool, "viewer").await;
    for token in [access, &refresh_token] {
        let described = introspect(&app, &client_id, &secret, token).await;
        assert_eq!(described["active"], true, "{described}");
        assert_eq!(described["scope"], "reports:read", "{described}");
    }

    let refresh_with = async |token: &str, scope: &str| {
        let form = [
            ("grant_type", "refresh_token"),
            ("refresh_token", token),
            ("scope", scope),
        ];
        let request = reqwest::Client::new().post(app.url("/oauth/token"));
        let (status, _, body) = call(request.form(&form)).await;
        (status, body)
    };
    // The scope first granted, or that of the last response: both repeat it.
    for scope in [both, "reports:read"] {
        let (status, next) = refresh_with(&refresh_token, scope).await;
        assert_eq!(status, 200, "{scope}: {next}");
        assert_eq!(next["scope"], "reports:read");
        refresh_token = next["refresh_token"].as_str().unwrap().to_string();
    }
    // Neither less than the role holds nor more than was granted.
    for scope in ["reports:write", "reports:read admin"] {
        let (status, body) = refresh_with(&refresh_token, scope).await;
        let answer = (status, body["error"].as_str());
        assert_eq!(answer, (400, Some("invalid_scope")), "{scope}");
    }
    set_role(&pool, "owner").await;
    let (status, body) = refresh_with(&refresh_token, "reports:read").await;
    let answer = (status, body["error"].as_str());
    assert_eq!(answer, (400, Some("invalid_scope")), "{body}");
    let (status, next) = refresh_with(&refresh_token, both).await;
    assert_eq!(status, 200, "{next}");
    assert_eq!(next["scope"], both);
    db.cleanup().await;
}

async fn set_role(pool: &sqlx::PgPool, role: &str) {
    sqlx::query("UPDATE hekatekey_memberships SET role = $1")
        .bind(role)
        .execute(pool)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_is_not_refreshed_while_its_organization_is_suspended() {
    let Some((pool, db)) = isolated_pool("suspended_refresh").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, with_issuer()).await;
    let (owner, _, _) = signup(&app, "owner@example.com", "Acme").await;
    let (_, _, pair) = call(owner.post(app.url("/auth/token"))).await;
    sqlx::query("UPDATE hekatekey_organizations SET suspended_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    let (status, body) = refresh(&app, pair["refresh_token"].as_str().unwrap()).await;
    let answer = (status, body["error"].as_str());
    assert_eq!(answer, (400, Some("invalid_grant")), "{body}");
    db.cleanup().await;
}
