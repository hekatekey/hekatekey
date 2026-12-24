//! `hekatekey-resource` against a real hekatekey instance: an MCP-style
//! resource server (the same shape as the crate's `mcp_server` example)
//! discovers the issuer, fetches its JWKS and accepts its tokens — agent
//! client credentials with DPoP, Bearer tokens, delegated tokens from token
//! exchange — and answers everything else with the right challenge. Also
//! the introspection mode (revocation seen at once) and resource-side DPoP
//! nonces. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderMap, Method, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use hekatekey_resource::axum::{metadata_router, ResourceLayer, Token};
use hekatekey_resource::challenge::parse_challenge;
use hekatekey_resource::{
    DpopMode, NonceIssuer, ResourceServer, ResourceServerConfig, VerificationMode,
};
use serde_json::{json, Value};
use testing::oauth::*;
use testing::{isolated_pool, spawn, App};

fn scopes_for(method: &str) -> &'static [&'static str] {
    match method {
        "tools/call" => &["reports:write"],
        _ => &["reports:read"],
    }
}

async fn mcp(
    State(server): State<Arc<ResourceServer>>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    Json(request): Json<Value>,
) -> Response {
    let rpc = request["method"].as_str().unwrap_or("").to_string();
    match server.authorize(&method, &uri, &headers, scopes_for(&rpc)).await {
        Ok(auth) => Json(json!({
            "sub": auth.token.sub,
            "actor": auth.token.current_actor().map(|a| a.sub.clone()),
            "chain": auth.token.current_actor().map(|a| a.chain().iter().map(|x| x.sub.clone()).collect::<Vec<_>>()),
            "dpop": auth.dpop.is_some(),
        }))
        .into_response(),
        Err(rejection) => rejection.into_response(),
    }
}

async fn layered(Token(auth): Token) -> Json<Value> {
    Json(json!({ "sub": auth.token.sub }))
}

/// A resource server for `resource`, verifying tokens of `issuer`.
fn resource_router(server: Arc<ResourceServer>) -> Router {
    Router::new()
        .route("/mcp", post(mcp))
        .with_state(server.clone())
        .merge(
            Router::new()
                .route("/layered", get(layered))
                .layer(ResourceLayer::new(server.clone()).require_scopes(&["reports:read"])),
        )
        .merge(metadata_router(server))
}

struct Rs {
    base: String,
    resource: String,
}

async fn serve_rs(
    listener: tokio::net::TcpListener,
    config: ResourceServerConfig,
) -> Arc<ResourceServer> {
    let server = Arc::new(ResourceServer::new(config).unwrap());
    let router = resource_router(server.clone());
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    server
}

/// Hekatekey with the RS's resource registered, plus the RS listener.
async fn setup(label: &str) -> Option<(App, testing::TestDb, tokio::net::TcpListener, Rs)> {
    let (pool, db) = isolated_pool(label).await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let resource = format!("{base}/mcp");
    let app = spawn(&pool, json!({ "tokens": { "resources": [resource] } })).await;
    Some((app, db, listener, Rs { base, resource }))
}

fn rpc(method: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": 1, "method": method })
}

async fn post_mcp(
    rs: &Rs,
    method: &str,
    auth: Option<(&str, &str)>,
    proof: Option<String>,
) -> (u16, HeaderMap, Value) {
    let mut request = reqwest::Client::new()
        .post(format!("{}/mcp", rs.base))
        .json(&rpc(method));
    if let Some((scheme, token)) = auth {
        request = request.header("Authorization", format!("{scheme} {token}"));
    }
    if let Some(proof) = proof {
        request = request.header("DPoP", proof);
    }
    call(request).await
}

fn challenges(headers: &HeaderMap) -> Vec<(String, Vec<(String, String)>)> {
    headers
        .get_all("www-authenticate")
        .iter()
        .map(|v| parse_challenge(v.to_str().unwrap()).unwrap())
        .collect()
}

fn param<'a>(challenge: &'a (String, Vec<(String, String)>), name: &str) -> Option<&'a str> {
    challenge
        .1
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

// req: rfc9728-3.1-a, rfc9728-3.2-a, rfc9728-3.3-a, rfc9728-3.3-b, rfc9728-5-a, rfc6750-3-a, rfc6750-3.1-e, rfc9449-7.2-c, rfc9449-7.1-d
#[tokio::test]
async fn a_client_discovers_the_authorization_server_from_a_401() {
    let Some((app, db, listener, rs)) = setup("rs_discovery").await else {
        return;
    };
    let mut config = ResourceServerConfig::new(rs.resource.clone(), app.base.clone());
    config.scopes_supported = vec!["reports:read".into(), "reports:write".into()];
    serve_rs(listener, config).await;

    let (status, headers, _) = post_mcp(&rs, "tools/list", None, None).await;
    assert_eq!(status, 401);
    let found = challenges(&headers);
    assert_eq!(found.len(), 2, "Bearer and DPoP");
    assert_eq!(found[0].0, "Bearer");
    assert_eq!(found[1].0, "DPoP");
    assert!(param(&found[1], "algs").unwrap().contains("ES256"));
    for challenge in &found {
        assert!(
            param(challenge, "error").is_none(),
            "no error without credentials"
        );
        assert_eq!(param(challenge, "scope"), Some("reports:read"));
    }
    let metadata_url = param(&found[0], "resource_metadata").unwrap().to_string();
    let response = reqwest::get(&metadata_url).await.unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    let metadata: Value = response.json().await.unwrap();
    assert_eq!(
        metadata["resource"], rs.resource,
        "the URL the client requested"
    );
    assert_eq!(metadata["authorization_servers"], json!([app.base]));
    assert_eq!(
        metadata["scopes_supported"],
        json!(["reports:read", "reports:write"])
    );
    assert_eq!(metadata["bearer_methods_supported"], json!(["header"]));
    // And from there the authorization server's own metadata.
    let (status, _, as_meta) =
        call(reqwest::Client::new().get(app.url("/.well-known/oauth-authorization-server"))).await;
    assert_eq!(status, 200);
    assert_eq!(as_meta["protected_resources"], json!([rs.resource]));
    db.cleanup().await;
}

// req: rfc9449-7.1-c, rfc9449-7.2-a, rfc9449-7.2-d, rfc9449-7-a, rfc9449-7.1-a, rfc9449-7.1-b, rfc9449-6-b, rfc9449-4.3-l, rfc6750-3.1-b, rfc6750-3.1-c, rfc6750-3-i, rfc6750-3.1-d, rfc9700-2.2.1-b, rfc9700-2.3-c, rfc6750-3.1-a
// req: fapi2-sp-5.3.4-c, fapi2-sp-5.3.4-d, fapi2-sp-5.3.4-e
#[tokio::test]
async fn an_agent_calls_the_mcp_server_with_a_dpop_bound_token() {
    let Some((app, db, listener, rs)) = setup("rs_agent").await else {
        return;
    };
    let config = ResourceServerConfig::new(rs.resource.clone(), app.base.clone());
    serve_rs(listener, config).await;
    let (owner, _) = signup(&app, "owner@example.com", "Acme").await;
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({ "resources": [rs.resource] })).await;
    let agent_id = agent["agentId"].as_str().unwrap().to_string();
    let agent_client = agent["clientId"].as_str().unwrap().to_string();
    let (status, _, body) = agent_token(
        &app,
        &app.base,
        &agent_client,
        &key,
        &[("resource", &rs.resource)],
    )
    .await;
    assert_eq!(status, 200, "{body}");
    let token = body["access_token"].as_str().unwrap().to_string();
    let htu = format!("{}/mcp", rs.base);

    let (status, _, body) = post_mcp(
        &rs,
        "tools/list",
        Some(("DPoP", &token)),
        Some(key.proof("POST", &htu, Some(&token), None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["sub"], agent_id);
    assert_eq!(body["dpop"], true);

    // The bound token under Bearer: 401 invalid_token in the Bearer challenge.
    let (status, headers, _) = post_mcp(&rs, "tools/list", Some(("Bearer", &token)), None).await;
    assert_eq!(status, 401);
    let found = challenges(&headers);
    assert_eq!(found[0].0, "Bearer");
    assert_eq!(param(&found[0], "error"), Some("invalid_token"));
    assert!(param(&found[1], "error").is_none());

    // Proof problems: 401 invalid_dpop_proof in the DPoP challenge.
    for (case, proof) in [
        ("no proof", None),
        ("no ath", Some(key.proof("POST", &htu, None, None))),
        (
            "another key",
            Some(DpopKey::generate().proof("POST", &htu, Some(&token), None)),
        ),
        (
            "wrong method",
            Some(key.proof("GET", &htu, Some(&token), None)),
        ),
    ] {
        let (status, headers, _) = post_mcp(&rs, "tools/list", Some(("DPoP", &token)), proof).await;
        assert_eq!(status, 401, "{case}");
        let dpop = challenges(&headers)
            .into_iter()
            .find(|c| c.0 == "DPoP")
            .unwrap();
        let error = param(&dpop, "error").unwrap().to_string();
        assert!(
            error == "invalid_dpop_proof" || error == "invalid_token",
            "{case}: {error}"
        );
    }

    // A scope the agent does not have: 403 naming the scopes needed.
    let (status, headers, _) = post_mcp(
        &rs,
        "tools/call",
        Some(("DPoP", &token)),
        Some(key.proof("POST", &htu, Some(&token), None)),
    )
    .await;
    assert_eq!(status, 403);
    let found = challenges(&headers);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].0, "DPoP");
    assert_eq!(param(&found[0], "error"), Some("insufficient_scope"));
    assert_eq!(param(&found[0], "scope"), Some("reports:write"));

    // A token for the default audience (hekatekey itself) is not for this
    // resource.
    let (client_id, api_key) = create_api_key(&app, &owner, json!(["reports:read"])).await;
    let (_, _, general) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((&client_id, &secret_of(&api_key))),
        None,
    )
    .await;
    let general = general["access_token"].as_str().unwrap().to_string();
    let (status, headers, _) = post_mcp(&rs, "tools/list", Some(("Bearer", &general)), None).await;
    assert_eq!(status, 401);
    assert_eq!(
        param(&challenges(&headers)[0], "error"),
        Some("invalid_token")
    );
    // A Bearer token for this resource works, through the layer too.
    let (_, _, for_rs) = token_request(
        &app,
        &[
            ("grant_type", "client_credentials"),
            ("resource", &rs.resource),
        ],
        Some((&client_id, &secret_of(&api_key))),
        None,
    )
    .await;
    let for_rs = for_rs["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        post_mcp(&rs, "tools/list", Some(("Bearer", &for_rs)), None)
            .await
            .0,
        200
    );
    let (status, _, body) = call(
        reqwest::Client::new()
            .get(format!("{}/layered", rs.base))
            .bearer_auth(&for_rs),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["sub"], client_id);
    // A malformed request: 400 invalid_request.
    let (status, headers, _) = call(
        reqwest::Client::new()
            .post(format!("{}/mcp?access_token={for_rs}", rs.base))
            .json(&rpc("tools/list")),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(
        param(&challenges(&headers)[0], "error"),
        Some("invalid_request")
    );
    db.cleanup().await;
}

// req: rfc8693-4.1-a
#[tokio::test]
async fn a_delegated_token_reaches_the_resource_with_its_actor_chain() {
    let Some((app, db, listener, rs)) = setup("rs_delegated").await else {
        return;
    };
    serve_rs(
        listener,
        ResourceServerConfig::new(rs.resource.clone(), app.base.clone()),
    )
    .await;
    let (owner, me) = signup(&app, "owner@example.com", "Acme").await;
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({ "resources": [rs.resource] })).await;
    let agent_id = agent["agentId"].as_str().unwrap().to_string();
    let agent_client = agent["clientId"].as_str().unwrap().to_string();
    let (_, _, pair) = session_tokens(&app, &owner, None, &app.base).await;
    let user_token = pair["access_token"].as_str().unwrap().to_string();
    let token_url = app.url("/oauth/token");
    // The user hands the agent the right to act; the agent exchanges.
    let (_, _, handoff) = token_request(
        &app,
        &[
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", &user_token),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", &agent_id),
        ],
        None,
        None,
    )
    .await;
    let handoff = handoff["access_token"].as_str().unwrap().to_string();
    let assertion = key.assertion(&agent_client, &app.base);
    let (status, _, delegated) = token_request(
        &app,
        &[
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", &handoff),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", &rs.resource),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &assertion),
        ],
        None,
        Some(key.proof("POST", &token_url, None, None)),
    )
    .await;
    assert_eq!(status, 200, "{delegated}");
    let token = delegated["access_token"].as_str().unwrap().to_string();
    let htu = format!("{}/mcp", rs.base);
    let (status, _, body) = post_mcp(
        &rs,
        "tools/list",
        Some(("DPoP", &token)),
        Some(key.proof("POST", &htu, Some(&token), None)),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["sub"], user_id(&me));
    assert_eq!(body["actor"], agent_id);
    assert_eq!(body["chain"], json!([agent_id]));
    db.cleanup().await;
}

// req: fapi2-sp-5.3.4-c
#[tokio::test]
async fn introspection_mode_sees_revocation_at_once() {
    let Some((app, db, listener, rs)) = setup("rs_introspect").await else {
        return;
    };
    let (owner, _) = signup(&app, "owner@example.com", "Acme").await;
    // The resource's own credentials: an API key that names the resource.
    let (rs_client, rs_key) = create_api_key(&app, &owner, json!([])).await;
    call(
        owner
            .put(app.url(&format!(
                "/organizations/current/api-keys/{rs_client}/token-settings"
            )))
            .json(&json!({ "resource": rs.resource })),
    )
    .await;
    let mut config = ResourceServerConfig::new(rs.resource.clone(), app.base.clone());
    config.verification = VerificationMode::Introspection {
        client_id: rs_client.clone(),
        client_secret: secret_of(&rs_key),
        cache_seconds: 0,
    };
    serve_rs(listener, config).await;
    let (client_id, api_key) = create_api_key(&app, &owner, json!(["reports:read"])).await;
    let (_, _, body) = token_request(
        &app,
        &[
            ("grant_type", "client_credentials"),
            ("resource", &rs.resource),
        ],
        Some((&client_id, &secret_of(&api_key))),
        None,
    )
    .await;
    let token = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        post_mcp(&rs, "tools/list", Some(("Bearer", &token)), None)
            .await
            .0,
        200
    );
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/revoke"))
            .basic_auth(&client_id, Some(secret_of(&api_key)))
            .form(&[("token", token.as_str())]),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        post_mcp(&rs, "tools/list", Some(("Bearer", &token)), None)
            .await
            .0,
        401
    );
    db.cleanup().await;
}

// req: rfc9449-9-a
#[tokio::test]
async fn a_resource_can_require_its_own_dpop_nonces() {
    let Some((app, db, listener, rs)) = setup("rs_nonce").await else {
        return;
    };
    let mut config = ResourceServerConfig::new(rs.resource.clone(), app.base.clone());
    config.dpop = DpopMode::Required;
    config.dpop_policy.require_nonce = true;
    config.dpop_nonces = Some(NonceIssuer::random(60));
    serve_rs(listener, config).await;
    let (owner, _) = signup(&app, "owner@example.com", "Acme").await;
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({ "resources": [rs.resource] })).await;
    let agent_client = agent["clientId"].as_str().unwrap().to_string();
    let (_, _, body) = agent_token(
        &app,
        &app.base,
        &agent_client,
        &key,
        &[("resource", &rs.resource)],
    )
    .await;
    let token = body["access_token"].as_str().unwrap().to_string();
    let htu = format!("{}/mcp", rs.base);
    let (status, headers, _) = post_mcp(
        &rs,
        "tools/list",
        Some(("DPoP", &token)),
        Some(key.proof("POST", &htu, Some(&token), None)),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(
        param(&challenges(&headers)[0], "error"),
        Some("use_dpop_nonce")
    );
    let nonce = headers["dpop-nonce"].to_str().unwrap().to_string();
    let (status, _, body) = post_mcp(
        &rs,
        "tools/list",
        Some(("DPoP", &token)),
        Some(key.proof("POST", &htu, Some(&token), Some(&nonce))),
    )
    .await;
    assert_eq!(status, 200, "{body}");
    // A Bearer token is refused by a DPoP-only resource.
    let (status, headers, _) = post_mcp(&rs, "tools/list", Some(("Bearer", &token)), None).await;
    assert_eq!(status, 401);
    assert!(headers.get_all("www-authenticate").iter().count() >= 1);
    db.cleanup().await;
}
