//! The revocation (RFC 7009) and introspection (RFC 7662) endpoints
//! requirement by requirement, the OAuth endpoints' rate limit, and the
//! token-endpoint rules of the Security BCP (RFC 9700) that do not depend
//! on an authorization endpoint. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oauth::*;
use testing::{isolated_pool, spawn, App};

const ISSUER: &str = "https://issuer.example.test";
const MCP: &str = "https://mcp.example.test/mcp";
const DOCS: &str = "https://docs.example.test/api";

struct World {
    app: App,
    db: testing::TestDb,
    owner: reqwest::Client,
    client_id: String,
    secret: String,
}

async fn setup(label: &str, patch: Value) -> Option<World> {
    let (pool, db) = isolated_pool(label).await?;
    let mut settings = json!({ "issuer": ISSUER, "tokens": { "resources": [MCP, DOCS] } });
    for (k, v) in patch.as_object().unwrap() {
        settings[k] = v.clone();
    }
    let app = spawn(&pool, settings).await;
    let (owner, _) = signup(&app, "owner@example.com", "Acme").await;
    let (client_id, key) = create_api_key(&app, &owner, json!(["reports:read"])).await;
    Some(World {
        app,
        db,
        owner,
        client_id,
        secret: secret_of(&key),
    })
}

async fn post_form(
    app: &App,
    path: &str,
    form: &[(&str, &str)],
    basic: Option<(&str, &str)>,
) -> (u16, reqwest::header::HeaderMap, Value) {
    let mut request = reqwest::Client::new().post(app.url(path)).form(form);
    if let Some((id, secret)) = basic {
        request = request.basic_auth(id, Some(secret));
    }
    call(request).await
}

async fn access_token(world: &World) -> String {
    let (_, _, body) = token_request(
        &world.app,
        &[("grant_type", "client_credentials")],
        Some((&world.client_id, &world.secret)),
        None,
    )
    .await;
    body["access_token"].as_str().unwrap().to_string()
}

// req: rfc7009-2-a, rfc7009-2-b, rfc7009-2.1-a, rfc7009-2.1-b, rfc7009-2.1-d, rfc7009-2.1-e, rfc7009-2.1-f, rfc7009-2.2-a, rfc7009-2.2-b, rfc7009-2.2.1-a
#[tokio::test]
async fn revocation_follows_rfc_7009() {
    let Some(world) = setup("rfc7009", json!({})).await else {
        return;
    };
    let app = &world.app;
    let basic = Some((world.client_id.as_str(), world.secret.as_str()));

    // No token parameter: invalid_request in the RFC 6749 §5.2 shape.
    let (status, headers, body) = post_form(app, "/oauth/revoke", &[], basic).await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "invalid_request");
    assert!(body["error_description"].is_string());
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    // Bad client credentials: invalid_client, same shape.
    let (status, _, body) = post_form(
        app,
        "/oauth/revoke",
        &[("token", "x")],
        Some((&world.client_id, "wrong")),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(body["error"], "invalid_client");

    // A token that is garbage, unknown or with a bogus hint: 200 all the same.
    for form in [
        vec![("token", "not-a-token")],
        vec![("token", "eyJhbGciOiJFUzI1NiJ9.e30.AAAA")],
        vec![("token", "not-a-token"), ("token_type_hint", "bogus")],
    ] {
        assert_eq!(post_form(app, "/oauth/revoke", &form, basic).await.0, 200);
    }

    // An access token of this client: revoked at once, whatever the hint.
    let access = access_token(&world).await;
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, &access).await["active"],
        true
    );
    let (status, _, _) = post_form(
        app,
        "/oauth/revoke",
        &[("token", access.as_str()), ("token_type_hint", "bogus")],
        basic,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, &access).await,
        json!({ "active": false })
    );
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(app.url("/whoami"))
            .bearer_auth(&access),
    )
    .await;
    assert_eq!(status, 401);

    // A refresh token sent with the access-token hint is still found, and
    // revoking it ends the access tokens of the same grant.
    let (_, _, pair) = session_tokens(app, &world.owner, None, ISSUER).await;
    let refresh = pair["refresh_token"].as_str().unwrap().to_string();
    let user_access = pair["access_token"].as_str().unwrap().to_string();
    // Another client did not receive it: nothing is revoked.
    let (other_id, other_key) = create_api_key(app, &world.owner, json!([])).await;
    assert_eq!(
        post_form(
            app,
            "/oauth/revoke",
            &[("token", refresh.as_str())],
            Some((&other_id, &secret_of(&other_key)))
        )
        .await
        .0,
        200
    );
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, &refresh).await["active"],
        true
    );
    let (status, _, _) = post_form(
        app,
        "/oauth/revoke",
        &[
            ("token", refresh.as_str()),
            ("token_type_hint", "access_token"),
        ],
        None,
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, &refresh).await["active"],
        false
    );
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, &user_access).await["active"],
        false
    );
    world.db.cleanup().await;
}

// req: rfc7009-5-a
#[tokio::test]
async fn the_oauth_endpoints_are_rate_limited() {
    let Some(world) = setup(
        "oauth_rate",
        json!({ "oauthRateLimit": { "maxRequests": 3, "windowSeconds": 60 } }),
    )
    .await
    else {
        return;
    };
    for path in ["/oauth/revoke", "/oauth/introspect", "/oauth/token"] {
        let mut last = 0;
        for _ in 0..4 {
            last = post_form(&world.app, path, &[("token", "x")], None).await.0;
        }
        assert_eq!(last, 429, "{path}");
    }
    world.db.cleanup().await;
}

// req: rfc7662-2.1-a, rfc7662-2.1-b, rfc7662-2.1-c, rfc7662-2.1-f, rfc7662-2.2-a, rfc7662-2.2-e, rfc7662-2.3-a, rfc7662-2.3-b, rfc7662-4-a, rfc7662-4-d, rfc7662-4-e, rfc7662-4-g, rfc7662-2.2-f, rfc7662-4-l, rfc7662-2.1-e, rfc9700-2.5-a

#[tokio::test]
async fn introspection_follows_rfc_7662() {
    let Some(world) = setup("rfc7662", json!({})).await else {
        return;
    };
    let app = &world.app;
    let basic = Some((world.client_id.as_str(), world.secret.as_str()));
    let access = access_token(&world).await;

    // The caller must authenticate: none, or wrong credentials, is 401.
    let (status, _, body) = post_form(
        app,
        "/oauth/introspect",
        &[("token", access.as_str())],
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (401, Some("invalid_client"))
    );
    let (status, _, _) = post_form(
        app,
        "/oauth/introspect",
        &[("token", access.as_str())],
        Some((&world.client_id, "nope")),
    )
    .await;
    assert_eq!(status, 401);
    // The token parameter is required.
    let (status, _, body) = post_form(app, "/oauth/introspect", &[], basic).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );

    // A live token: 200, JSON, `active` plus the claims, typed per §2.2.
    let (status, headers, body) = post_form(
        app,
        "/oauth/introspect",
        &[("token", access.as_str())],
        basic,
    )
    .await;
    assert_eq!(status, 200);
    assert!(headers["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    assert_eq!(body["active"], true);
    assert!(body["scope"].is_string() && body["exp"].is_i64() && body["iat"].is_i64());
    assert_eq!(body["client_id"], world.client_id);
    assert_eq!(body["iss"], ISSUER);

    // Invalid, tampered or unknown tokens: 200 with `active: false` alone.
    let mut parts: Vec<&str> = access.split('.').collect();
    let forged_payload = b64(br#"{"iss":"x","scope":"everything"}"#);
    parts[1] = &forged_payload;
    let tampered = parts.join(".");
    for token in [
        "garbage",
        "wsr_unknownunknownunknownunknownunknownunknow",
        tampered.as_str(),
    ] {
        let (status, _, body) =
            post_form(app, "/oauth/introspect", &[("token", token)], basic).await;
        assert_eq!(status, 200, "{token}");
        assert_eq!(body, json!({ "active": false }), "{token}");
    }

    // A refresh token sent with the access-token hint is still found.
    let (_, _, pair) = session_tokens(app, &world.owner, None, ISSUER).await;
    let refresh = pair["refresh_token"].as_str().unwrap().to_string();
    let (_, _, body) = post_form(
        app,
        "/oauth/introspect",
        &[
            ("token", refresh.as_str()),
            ("token_type_hint", "access_token"),
        ],
        basic,
    )
    .await;
    assert_eq!(body["active"], true);

    // Revoked: inactive.
    post_form(app, "/oauth/revoke", &[("token", access.as_str())], basic).await;
    let (_, _, body) = post_form(
        app,
        "/oauth/introspect",
        &[("token", access.as_str())],
        basic,
    )
    .await;
    assert_eq!(body, json!({ "active": false }));

    // Another organization's token: inactive to this caller.
    let (other_owner, _) = signup(app, "other@example.com", "Other").await;
    let (other_id, other_key) = create_api_key(app, &other_owner, json!([])).await;
    let (_, _, other) = token_request(
        app,
        &[("grant_type", "client_credentials")],
        Some((&other_id, &secret_of(&other_key))),
        None,
    )
    .await;
    let other = other["access_token"].as_str().unwrap().to_string();
    let (_, _, body) = post_form(
        app,
        "/oauth/introspect",
        &[("token", other.as_str())],
        basic,
    )
    .await;
    assert_eq!(body, json!({ "active": false }));
    world.db.cleanup().await;
}

// req: rfc7662-4-f, rfc7662-4-h
#[tokio::test]
async fn introspection_reports_a_token_for_another_resource_inactive() {
    let Some(world) = setup("rfc7662_aud", json!({})).await else {
        return;
    };
    let app = &world.app;
    let (_, _, body) = token_request(
        app,
        &[("grant_type", "client_credentials"), ("resource", MCP)],
        Some((&world.client_id, &world.secret)),
        None,
    )
    .await;
    let for_mcp = body["access_token"].as_str().unwrap().to_string();
    assert_eq!(claims_of(&for_mcp)["aud"], MCP);
    let settings = |client_id: &str, resource: Value| {
        world
            .owner
            .put(app.url(&format!(
                "/organizations/current/api-keys/{client_id}/token-settings"
            )))
            .json(&json!({ "resource": resource }))
    };
    let (mcp_id, mcp_key) = create_api_key(app, &world.owner, json!([])).await;
    assert_eq!(call(settings(&mcp_id, json!(MCP))).await.0, 200);
    let (docs_id, docs_key) = create_api_key(app, &world.owner, json!([])).await;
    assert_eq!(call(settings(&docs_id, json!(DOCS))).await.0, 200);
    assert_eq!(
        call(settings(&docs_id, json!("https://unregistered.example")))
            .await
            .0,
        400
    );

    assert_eq!(
        introspect(app, &mcp_id, &secret_of(&mcp_key), &for_mcp).await["active"],
        true
    );
    assert_eq!(
        introspect(app, &docs_id, &secret_of(&docs_key), &for_mcp).await,
        json!({ "active": false })
    );
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, &for_mcp).await,
        json!({ "active": false }),
        "a key that is no resource sees only general-purpose tokens"
    );
    world.db.cleanup().await;
}

// req: rfc9700-2.4-a
#[tokio::test]
async fn the_password_grant_does_not_exist() {
    let Some(world) = setup("bcp_password", json!({})).await else {
        return;
    };
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "password"),
            ("username", "owner@example.com"),
            ("password", PASSWORD),
        ],
        Some((&world.client_id, &world.secret)),
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("unsupported_grant_type"))
    );
    let (_, _, doc) =
        call(reqwest::Client::new().get(world.app.url("/.well-known/oauth-authorization-server")))
            .await;
    assert!(!doc["grant_types_supported"]
        .as_array()
        .unwrap()
        .contains(&json!("password")));
    world.db.cleanup().await;
}

// req: rfc9700-4.14.2-b
#[tokio::test]
async fn a_refresh_never_widens_the_grant() {
    let Some(world) = setup("bcp_refresh_scope", json!({})).await else {
        return;
    };
    let (_, _, pair) = session_tokens(&world.app, &world.owner, None, ISSUER).await;
    let refresh = pair["refresh_token"].as_str().unwrap().to_string();
    let granted = pair["scope"].as_str().unwrap().to_string();
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("scope", &format!("{granted} admin:all")),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    // Nor its resource: a refresh with `resource` still yields a token for
    // the default audience only.
    let (status, _, body) = token_request(
        &world.app,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh.as_str()),
            ("resource", MCP),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        claims_of(body["access_token"].as_str().unwrap())["aud"],
        ISSUER
    );
    world.db.cleanup().await;
}

// req: rfc9700-4.15.1-b, rfc9700-2.6-b, rfc9700-4.15.1-a

#[tokio::test]
async fn client_tokens_are_told_apart_from_user_tokens() {
    let Some(world) = setup("bcp_kinds", json!({})).await else {
        return;
    };
    let client_token = access_token(&world).await;
    let (_, _, pair) = session_tokens(&world.app, &world.owner, None, ISSUER).await;
    let user_token = pair["access_token"].as_str().unwrap().to_string();
    let client_claims = claims_of(&client_token);
    let user_claims = claims_of(&user_token);
    assert_eq!(client_claims["kind"], "client");
    assert_eq!(user_claims["kind"], "user");
    assert!(client_claims.get("role").is_none());
    assert!(user_claims.get("role").is_some());
    // Introspection says so too.
    let described = introspect(&world.app, &world.client_id, &world.secret, &client_token).await;
    assert_eq!(described["kind"], "client");
    // A client's id is assigned by the server, never chosen by the client.
    assert!(uuid::Uuid::parse_str(&world.client_id).is_ok());
    world.db.cleanup().await;
}

#[tokio::test]
async fn introspection_scopes_oauth_clients_and_checks_refresh_standing() {
    let Some(world) = setup("rfc7662_client_scope", json!({})).await else {
        return;
    };
    let app = &world.app;
    let (_, _, me) = call(world.owner.get(app.url("/auth/me"))).await;
    let org = org_id(&me);

    let register_cc = |name: &str| {
        let url = app.url(&format!("/admin/organizations/{org}/clients"));
        let owner = world.owner.clone();
        let name = name.to_string();
        async move {
            let (status, _, created) = call(owner.post(url).json(&json!({
                "client_name": name,
                "grant_types": ["client_credentials"],
                "response_types": [],
                "scope": "reports:read"
            })))
            .await;
            assert_eq!(status, 201, "{created}");
            (
                created["clientId"].as_str().unwrap().to_string(),
                created["clientSecret"].as_str().unwrap().to_string(),
            )
        }
    };
    let (client_a, secret_a) = register_cc("Client A").await;
    let (client_b, secret_b) = register_cc("Client B").await;

    let (status, _, iat) = call(
        world
            .owner
            .post(app.url(&format!("/admin/organizations/{org}/initial-access-tokens")))
            .json(&json!({})),
    )
    .await;
    assert_eq!(status, 201, "{iat}");
    let (status, _, dyn_created) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/register"))
            .bearer_auth(iat["token"].as_str().unwrap())
            .json(&json!({
                "client_name": "Dynamic Client",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "scope": "reports:read"
            })),
    )
    .await;
    assert_eq!(status, 201, "{dyn_created}");
    let dyn_id = dyn_created["client_id"].as_str().unwrap();
    let dyn_secret = dyn_created["client_secret"].as_str().unwrap();

    let (status, _, tok_a) = token_request(
        app,
        &[("grant_type", "client_credentials")],
        Some((&client_a, &secret_a)),
        None,
    )
    .await;
    assert_eq!(status, 200, "{tok_a}");
    let access_a = tok_a["access_token"].as_str().unwrap();

    let (status, _, tok_dyn) = token_request(
        app,
        &[("grant_type", "client_credentials")],
        Some((dyn_id, dyn_secret)),
        None,
    )
    .await;
    assert_eq!(status, 200, "{tok_dyn}");
    let access_dyn = tok_dyn["access_token"].as_str().unwrap();

    // Admin-provisioned confidential clients in the same organization can
    // introspect general-audience access tokens; dynamically registered
    // clients can introspect only their own tokens (or tokens addressed to them).
    assert_eq!(
        introspect(app, &client_a, &secret_a, access_a).await["active"],
        true
    );
    assert_eq!(
        introspect(app, &client_b, &secret_b, access_a).await["active"],
        true
    );
    assert_eq!(
        introspect(app, dyn_id, dyn_secret, access_dyn).await["active"],
        true
    );
    assert_eq!(
        introspect(app, dyn_id, dyn_secret, access_a).await,
        json!({ "active": false })
    );

    // Neither an OAuth client (admin or dynamic) nor a resource-bound API key
    // can introspect another client's or first-party session's refresh token.
    let (member_browser, member_me) =
        add_member(app, &world.owner, "member@example.com", "member").await;
    let member_uid = user_id(&member_me);
    let (status, _, pair) = session_tokens(app, &member_browser, None, ISSUER).await;
    assert_eq!(status, 200, "{pair}");
    let refresh = pair["refresh_token"].as_str().unwrap();

    let (mcp_id, mcp_key) = create_api_key(app, &world.owner, json!([])).await;
    let (status, _, _) = call(
        world
            .owner
            .put(app.url(&format!(
                "/organizations/current/api-keys/{mcp_id}/token-settings"
            )))
            .json(&json!({ "resource": MCP })),
    )
    .await;
    assert_eq!(status, 200);

    assert_eq!(
        introspect(app, &client_a, &secret_a, refresh).await,
        json!({ "active": false })
    );
    assert_eq!(
        introspect(app, dyn_id, dyn_secret, refresh).await,
        json!({ "active": false })
    );
    assert_eq!(
        introspect(app, &mcp_id, &secret_of(&mcp_key), refresh).await,
        json!({ "active": false })
    );
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, refresh).await["active"],
        true
    );

    // Disabling the member immediately makes their refresh token inactive to introspection.
    app.state
        .storage()
        .admin
        .set_user_disabled(member_uid.parse().unwrap(), true)
        .await
        .unwrap();
    assert_eq!(
        introspect(app, &world.client_id, &world.secret, refresh).await,
        json!({ "active": false })
    );

    world.db.cleanup().await;
}
