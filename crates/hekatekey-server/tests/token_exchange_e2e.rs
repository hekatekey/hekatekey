//! Token exchange (RFC 8693) against a real server: request validation and
//! its error codes, downscoping by a token's holder, delegation to agents
//! with nested `act` chains and `may_act`, impersonation off by default,
//! refresh tokens as subjects, the audit trail and revocation cascading to
//! exchanged tokens. Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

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
    owner_me: Value,
}

async fn setup(label: &str, patch: Value) -> Option<World> {
    let (pool, db) = isolated_pool(label).await?;
    let mut settings = json!({ "issuer": ISSUER, "tokens": { "resources": [MCP, DOCS] } });
    for (k, v) in patch.as_object().unwrap() {
        settings[k] = v.clone();
    }
    let app = spawn(&pool, settings).await;
    let (owner, owner_me) = signup(&app, "owner@example.com", "Acme").await;
    Some(World {
        app,
        db,
        owner,
        owner_me,
    })
}

fn token_url() -> String {
    format!("{ISSUER}/oauth/token")
}

/// A token exchange with `form` (grant_type added), optional agent
/// authentication and DPoP.
async fn exchange(
    app: &App,
    form: &[(&str, &str)],
    agent: Option<(&str, &DpopKey)>,
    dpop: Option<&DpopKey>,
) -> (u16, Value) {
    let mut full = vec![("grant_type", TOKEN_EXCHANGE)];
    full.extend_from_slice(form);
    let assertion;
    if let Some((agent_id, key)) = agent {
        assertion = key.assertion(agent_id, ISSUER);
        full.push(("client_assertion_type", JWT_BEARER));
        full.push(("client_assertion", assertion.as_str()));
    }
    let proof = dpop.map(|key| key.proof("POST", &token_url(), None, None));
    let (status, _, body) = token_request(app, &full, None, proof).await;
    (status, body)
}

async fn user_access_token(world: &World) -> String {
    let (status, _, pair) = session_tokens(&world.app, &world.owner, None, ISSUER).await;
    assert_eq!(status, 200, "{pair}");
    pair["access_token"].as_str().unwrap().to_string()
}

/// As in Keycloak: a required action is for the next sign-in, and what was
/// issued before is ended by ending the session.
#[tokio::test]
async fn a_required_action_does_not_reach_back_to_a_token_already_issued() {
    let Some(world) = setup("tx_required_action", json!({})).await else {
        return;
    };
    let token = user_access_token(&world).await;
    let id = |object: &str, id: &str| {
        let id = world.owner_me[object][id].as_str().unwrap();
        uuid::Uuid::parse_str(id).unwrap()
    };
    let (org, user) = (id("organization", "organizationId"), id("user", "userId"));
    let actions = world.app.state.storage().required_actions.clone().unwrap();
    let profile = [hekatekey_identity::required_actions::RequiredAction::UpdateProfile];
    let demanded = actions.change_demanded(org, user, &profile, &[]).await;
    assert_eq!(demanded.unwrap(), profile);
    let form = [
        ("subject_token", token.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("resource", MCP),
    ];
    let (status, body) = exchange(&world.app, &form, None, None).await;
    assert_eq!(status, 200, "{body}");
    // No new one from the session.
    let (status, _, _) = session_tokens(&world.app, &world.owner, None, ISSUER).await;
    assert_eq!(status, 403);
    world.db.cleanup().await;
}

// req: rfc8693-2.1-e, rfc8693-2.1-f, rfc8693-2.1-g, rfc8693-2.1-h, rfc8693-2.2.2-a, rfc8693-2.2.2-b, rfc8693-2.2.2-d, rfc8693-2.1-i
#[tokio::test]
async fn malformed_requests_and_invalid_tokens_are_invalid_request() {
    let Some(world) = setup("tx_errors", json!({})).await else {
        return;
    };
    let app = &world.app;
    let user = user_access_token(&world).await;
    let cases: Vec<(&str, Vec<(&str, &str)>)> = vec![
        (
            "no subject_token",
            vec![("subject_token_type", ACCESS_TOKEN_TYPE)],
        ),
        ("no subject_token_type", vec![("subject_token", &user)]),
        (
            "actor_token without its type",
            vec![
                ("subject_token", &user),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
                ("actor_token", &user),
            ],
        ),
        (
            "actor_token_type without the token",
            vec![
                ("subject_token", &user),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ],
        ),
        (
            "a forged subject token",
            vec![
                ("subject_token", "eyJhbGciOiJFUzI1NiJ9.e30.AAAA"),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ],
        ),
        (
            "a refresh token labelled as an access token",
            vec![
                ("subject_token", "wsr_notreally"),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
            ],
        ),
        (
            "an unsupported subject type",
            vec![
                ("subject_token", &user),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:saml2",
                ),
            ],
        ),
        (
            "an unsupported requested type",
            vec![
                ("subject_token", &user),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
                (
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:refresh_token",
                ),
            ],
        ),
        (
            "an id-jag (not issued yet)",
            vec![
                ("subject_token", &user),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
                (
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:id-jag",
                ),
            ],
        ),
    ];
    for (case, form) in cases {
        let (status, body) = exchange(app, &form, None, None).await;
        assert_eq!(status, 400, "{case}: {body}");
        assert_eq!(body["error"], "invalid_request", "{case}: {body}");
        assert!(body["error_description"].is_string(), "{case}");
    }
    world.db.cleanup().await;
}

// req: rfc8693-2.1-b, rfc8693-2.1-c, rfc8693-2.2.2-c
#[tokio::test]
async fn resources_must_be_absolute_known_and_never_wider() {
    let Some(world) = setup("tx_targets", json!({})).await else {
        return;
    };
    let app = &world.app;
    let user = user_access_token(&world).await;
    let base = [
        ("subject_token", user.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    for (case, param, value) in [
        ("relative resource", "resource", "/mcp"),
        (
            "resource with a fragment",
            "resource",
            "https://mcp.example.test/mcp#x",
        ),
        ("unregistered resource", "resource", "https://evil.example/"),
        ("unknown audience", "audience", "some-other-api"),
    ] {
        let mut form = base.to_vec();
        form.push((param, value));
        let (status, body) = exchange(app, &form, None, None).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (400, Some("invalid_target")),
            "{case}"
        );
    }
    // Narrowed to MCP, it cannot be moved to DOCS.
    let mut form = base.to_vec();
    form.push(("resource", MCP));
    let (_, narrowed) = exchange(app, &form, None, None).await;
    let narrowed = narrowed["access_token"].as_str().unwrap().to_string();
    let (status, body) = exchange(
        app,
        &[
            ("subject_token", &narrowed),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", DOCS),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );
    world.db.cleanup().await;
}

// req: rfc8693-2.1-a, rfc8693-2.2.1-a, rfc8693-2.2.1-b, rfc8693-2.2.1-c, rfc8693-2.2.1-d, rfc8693-2.2.1-e, rfc8693-2.2.1-f, rfc9700-2.3-b, rfc9700-4.9.3-b, rfc9728-7.4-a, rfc6750-5.2-c, rfc6750-5.3-b
#[tokio::test]
async fn a_holder_narrows_its_own_token() {
    let Some(world) = setup("tx_downscope", json!({})).await else {
        return;
    };
    let app = &world.app;
    let user = user_access_token(&world).await;
    let response = reqwest::Client::new()
        .post(app.url("/oauth/token"))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", &user),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("scope", "reports:read"),
            ("resource", MCP),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(response.headers()["content-type"]
        .to_str()
        .unwrap()
        .starts_with("application/json"));
    assert_eq!(response.headers()["cache-control"], "no-store");
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["issued_token_type"], ACCESS_TOKEN_TYPE);
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["expires_in"].as_i64().unwrap() > 0);
    assert_eq!(body["scope"], "reports:read");
    assert!(body.get("refresh_token").is_none());
    let claims = claims_of(body["access_token"].as_str().unwrap());
    assert_eq!(claims["aud"], MCP);
    assert_eq!(claims["sub"], user_id(&world.owner_me));
    assert!(claims.get("act").is_none());
    // For part of what the session may do, it is not the session: the
    // account's own routes refuse it, applications' take it.
    let form = [
        ("subject_token", user.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("scope", "reports:read"),
    ];
    let (status, narrowed) = exchange(app, &form, None, None).await;
    assert_eq!(status, 200, "{narrowed}");
    let narrowed = narrowed["access_token"].as_str().unwrap();
    for (token, path, status) in [
        (user.as_str(), "/auth/me", 200),
        (narrowed, "/auth/me", 403),
        (narrowed, "/whoami", 200),
    ] {
        let request = reqwest::Client::new().get(app.url(path)).bearer_auth(token);
        assert_eq!(request.send().await.unwrap().status(), status, "{path}");
    }
    let subject = claims_of(&user);
    assert!(claims["exp"].as_i64().unwrap() <= subject["exp"].as_i64().unwrap());

    // Never wider than the subject.
    let (status, body) = exchange(
        app,
        &[
            ("subject_token", &user),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("scope", "reports:read admin:all"),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    world.db.cleanup().await;
}

struct Agents {
    a_id: String,
    a_client: String,
    a_key: DpopKey,
    b_id: String,
    b_client: String,
    b_key: DpopKey,
}

async fn two_agents(world: &World, may_act_for: &str) -> Agents {
    let a_key = DpopKey::generate();
    let a = create_agent(
        &world.app,
        &world.owner,
        &a_key,
        json!({ "resources": [MCP], "mayActFor": may_act_for, "scopes": ["reports:read", "reports:write"] }),
    )
    .await;
    let b_key = DpopKey::generate();
    let b = create_agent(
        &world.app,
        &world.owner,
        &b_key,
        json!({ "resources": [MCP], "mayActFor": may_act_for }),
    )
    .await;
    Agents {
        a_id: a["agentId"].as_str().unwrap().to_string(),
        a_client: a["clientId"].as_str().unwrap().to_string(),
        a_key,
        b_id: b["agentId"].as_str().unwrap().to_string(),
        b_client: b["clientId"].as_str().unwrap().to_string(),
        b_key,
    }
}

// req: rfc8693-2.1-j, rfc8693-4.1-a, rfc8693-4.1-b, rfc8693-2.1-d
#[tokio::test]
async fn an_agents_tokens_last_as_long_as_its_client_says() {
    let Some(world) = setup("tx_lifetime", json!({})).await else {
        return;
    };
    let app = &world.app;
    let agents = two_agents(&world, "sponsor").await;
    let user = user_access_token(&world).await;
    let policy = hekatekey_identity::storage::StoredClientPolicy {
        lifetimes: serde_json::from_value(json!({ "accessTokenSeconds": 90 })).unwrap(),
        ..Default::default()
    };
    let store = app.state.storage().oidc.clone();
    let set = store.set_client_policy(&agents.a_client, &policy, None);
    set.await.unwrap();

    let (status, delegated) = exchange(
        app,
        &[
            ("subject_token", &user),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.a_client, &agents.a_key)),
        Some(&agents.a_key),
    )
    .await;
    assert_eq!(status, 200, "{delegated}");
    assert_eq!(delegated["expires_in"], 90);
    let (client, key) = (&agents.a_client, &agents.a_key);
    let (_, _, own) = agent_token(app, ISSUER, client, key, &[("resource", MCP)]).await;
    assert_eq!(own["expires_in"], 90, "{own}");
    world.db.cleanup().await;
}

/// Agents do not administer identities, nor in the name of an administrator.
#[tokio::test]
async fn an_agent_does_not_administer_the_realm_for_its_sponsor() {
    let settings = json!({
        "scopeCatalog": ["reports:read", "realm-admin"],
        "roleScopes": { "owner": ["reports:read", "realm-admin"] }
    });
    let Some(world) = setup("tx_admin", settings).await else {
        return;
    };
    let app = &world.app;
    let key = DpopKey::generate();
    let agent = json!({ "scopes": ["reports:read", "realm-admin"], "mayActFor": "sponsor" });
    let agent = create_agent(app, &world.owner, &key, agent).await;
    let client = agent["clientId"].as_str().unwrap();
    let user = user_access_token(&world).await;
    let (status, delegated) = exchange(
        app,
        &[
            ("subject_token", &user),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ],
        Some((client, &key)),
        Some(&key),
    )
    .await;
    assert_eq!(status, 200, "{delegated}");
    let delegated = delegated["access_token"].as_str().unwrap().to_string();
    let claims = claims_of(&delegated);
    assert_eq!(claims["sub"], user_id(&world.owner_me));
    assert_eq!(claims["act"]["sub"], agent["agentId"]);
    let scope = claims["scope"].as_str().unwrap();
    assert!(scope.split(' ').any(|s| s == "realm-admin"), "{scope}");

    let org = claims["org_id"].as_str().unwrap();
    let path = format!("/admin/realms/{org}/users");
    let http = reqwest::Client::new();
    let proof = key.proof("GET", &format!("{ISSUER}{path}"), Some(&delegated), None);
    let request = http
        .get(app.url(&path))
        .header("Authorization", format!("DPoP {delegated}"))
        .header("DPoP", proof);
    let (status, _, body) = call(request).await;
    assert_eq!(status, 403, "{body}");
    // The sponsor may.
    let (status, _, body) = call(http.get(app.url(&path)).bearer_auth(&user)).await;
    assert_eq!(status, 200, "{body}");
    world.db.cleanup().await;
}

/// The FAPI profile sender-constrains exchanged tokens too, whatever the
/// client registered.
#[tokio::test]
async fn under_a_fapi_profile_an_exchange_needs_a_proof() {
    let patch = json!({ "fapiProfile": "fapi2-security" });
    let Some(world) = setup("tx_fapi", patch).await else {
        return;
    };
    let key = DpopKey::generate();
    let unbound = json!({ "dpopBoundAccessTokens": false });
    let agent = create_agent(&world.app, &world.owner, &key, unbound).await;
    let agent = (agent["clientId"].as_str().unwrap(), &key);
    let user = user_access_token(&world).await;
    let form = [
        ("subject_token", user.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    let (status, body) = exchange(&world.app, &form, Some(agent), None).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_request")));
    let (status, body) = exchange(&world.app, &form, Some(agent), Some(&key)).await;
    assert_eq!(status, 200, "{body}");
    let claims = claims_of(body["access_token"].as_str().unwrap());
    assert_eq!(claims["cnf"]["jkt"], key.thumbprint());
    world.db.cleanup().await;
}

#[tokio::test]
async fn delegation_nests_actors_user_to_agent_to_sub_agent() {
    let Some(world) = setup("tx_chain", json!({})).await else {
        return;
    };
    let app = &world.app;
    let agents = two_agents(&world, "sponsor").await;
    let user = user_access_token(&world).await;

    // The user hands agent A a token only good for exchange, naming A.
    let (status, handoff) = exchange(
        app,
        &[
            ("subject_token", &user),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", &agents.a_id),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{handoff}");
    let handoff = handoff["access_token"].as_str().unwrap().to_string();
    let handoff_claims = claims_of(&handoff);
    assert_eq!(handoff_claims["may_act"]["sub"], agents.a_id);
    assert_eq!(handoff_claims["aud"], token_url(), "only good for exchange");
    // It is useless at this server's API.
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(app.url("/reports"))
            .bearer_auth(&handoff),
    )
    .await;
    assert_eq!(status, 401);

    // A exchanges it, with its own token as the actor token.
    let (_, _, a_own) = agent_token(
        app,
        ISSUER,
        &agents.a_client,
        &agents.a_key,
        &[("resource", MCP)],
    )
    .await;
    let a_own = a_own["access_token"].as_str().unwrap().to_string();
    let (status, delegated) = exchange(
        app,
        &[
            ("subject_token", &handoff),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("actor_token", &a_own),
            ("actor_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.a_client, &agents.a_key)),
        Some(&agents.a_key),
    )
    .await;
    assert_eq!(status, 200, "{delegated}");
    assert_eq!(delegated["token_type"], "DPoP");
    let delegated = delegated["access_token"].as_str().unwrap().to_string();
    let claims = claims_of(&delegated);
    assert_eq!(claims["sub"], user_id(&world.owner_me));
    assert_eq!(
        claims["act"],
        json!({ "sub": agents.a_id, "kind": "agent" })
    );
    assert_eq!(claims["agent_id"], agents.a_id);
    assert_eq!(claims["client_id"], agents.a_client);
    assert_eq!(claims["aud"], MCP);
    assert_eq!(claims["cnf"]["jkt"], agents.a_key.thumbprint());
    assert_eq!(claims["scope"], "reports:read reports:write");

    // A hands it on to sub-agent B, which acts in turn (no actor token: the
    // authenticating agent is the actor).
    let (status, handoff2) = exchange(
        app,
        &[
            ("subject_token", &delegated),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", &agents.b_id),
            ("scope", "reports:read"),
        ],
        Some((&agents.a_client, &agents.a_key)),
        Some(&agents.a_key),
    )
    .await;
    assert_eq!(status, 200, "{handoff2}");
    let handoff2 = handoff2["access_token"].as_str().unwrap().to_string();
    let (status, nested) = exchange(
        app,
        &[
            ("subject_token", &handoff2),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.b_client, &agents.b_key)),
        Some(&agents.b_key),
    )
    .await;
    assert_eq!(status, 200, "{nested}");
    let nested_claims = claims_of(nested["access_token"].as_str().unwrap());
    assert_eq!(
        nested_claims["act"],
        json!({ "sub": agents.b_id, "kind": "agent", "act": { "sub": agents.a_id, "kind": "agent" } })
    );
    assert_eq!(nested_claims["agent_id"], agents.b_id);
    assert_eq!(nested_claims["scope"], "reports:read");

    // Every exchange is audited with its actor chain.
    let (_, _, page) = call(
        world
            .owner
            .get(app.url("/organizations/current/audit-events?eventType=token_exchanged")),
    )
    .await;
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 4, "{page}");
    let newest = &events[0]["metadata"];
    assert_eq!(newest["mode"], "delegation");
    assert_eq!(newest["actors"][0]["sub"], agents.b_id);
    assert_eq!(newest["actors"][1]["sub"], agents.a_id);
    world.db.cleanup().await;
}

/// A handed-off token is for the agent it names, where the token it came
/// from was good.
#[tokio::test]
async fn a_hand_off_is_for_its_agent_within_the_audience_it_came_from() {
    let Some(world) = setup("tx_handoff", json!({})).await else {
        return;
    };
    let app = &world.app;
    let agents = two_agents(&world, "sponsor").await;
    let user = user_access_token(&world).await;
    let hand_to = |token: String, agent: String| async move {
        let form = [
            ("subject_token", token.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", agent.as_str()),
        ];
        exchange(app, &form, None, None).await
    };
    let (status, handoff) = hand_to(user.clone(), agents.a_id.clone()).await;
    assert_eq!(status, 200, "{handoff}");
    let handoff = handoff["access_token"].as_str().unwrap().to_string();

    // Nobody narrows it or hands it on: it has no holder but that agent.
    let form = [
        ("subject_token", handoff.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    let (status, body) = exchange(app, &form, None, None).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_request")));
    let (status, body) = hand_to(handoff, agents.b_id.clone()).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_request")));

    // One made from a token for a resource stays with that resource.
    let form = [
        ("subject_token", user.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
        ("resource", MCP),
    ];
    let (status, narrowed) = exchange(app, &form, None, None).await;
    assert_eq!(status, 200, "{narrowed}");
    let narrowed = narrowed["access_token"].as_str().unwrap().to_string();
    let (status, handoff) = hand_to(narrowed, agents.a_id.clone()).await;
    assert_eq!(status, 200, "{handoff}");
    let handoff = handoff["access_token"].as_str().unwrap().to_string();
    assert_eq!(claims_of(&handoff)["aud"], token_url());
    for (resource, status) in [(DOCS, 400), (MCP, 200)] {
        let form = [
            ("subject_token", handoff.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", resource),
        ];
        let agent = Some((agents.a_client.as_str(), &agents.a_key));
        let answer = exchange(app, &form, agent, Some(&agents.a_key)).await;
        assert_eq!(answer.0, status, "{resource}: {}", answer.1);
    }
    world.db.cleanup().await;
}

/// The token endpoint can be registered as a resource: a token for it is not
/// one for the whole deployment.
#[tokio::test]
async fn a_token_for_the_token_endpoint_is_for_nothing_else() {
    let settings = json!({ "tokens": { "resources": [MCP, token_url()] } });
    let Some(world) = setup("tx_endpoint", settings).await else {
        return;
    };
    let app = &world.app;
    let user = user_access_token(&world).await;
    let endpoint = token_url();
    let narrow = |token: String, resource: String| async move {
        let form = [
            ("subject_token", token.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", resource.as_str()),
        ];
        exchange(app, &form, None, None).await
    };
    let (status, narrowed) = narrow(user, endpoint.clone()).await;
    assert_eq!(status, 200, "{narrowed}");
    let narrowed = narrowed["access_token"].as_str().unwrap().to_string();
    assert_eq!(claims_of(&narrowed)["aud"], endpoint);
    let (status, body) = narrow(narrowed, MCP.to_string()).await;
    assert_eq!((status, &body["error"]), (400, &json!("invalid_target")));
    world.db.cleanup().await;
}

/// Agents provision nobody, nor in the name of an administrator.
#[tokio::test]
async fn an_agent_does_not_provision_users_for_its_sponsor() {
    let settings = json!({
        "scopeCatalog": ["reports:read", "scim"],
        "roleScopes": { "owner": ["reports:read", "scim"] }
    });
    let Some(world) = setup("tx_scim", settings).await else {
        return;
    };
    let app = &world.app;
    let key = DpopKey::generate();
    let agent = json!({
        "scopes": ["reports:read", "scim"],
        "mayActFor": "sponsor",
        "dpopBoundAccessTokens": false,
    });
    let agent = create_agent(app, &world.owner, &key, agent).await;
    let user = user_access_token(&world).await;
    let form = [
        ("subject_token", user.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    let client = agent["clientId"].as_str().unwrap();
    let (status, delegated) = exchange(app, &form, Some((client, &key)), None).await;
    assert_eq!(status, 200, "{delegated}");
    let delegated = delegated["access_token"].as_str().unwrap();
    let claims = claims_of(delegated);
    assert_eq!(claims["act"]["sub"], agent["agentId"]);
    let org = claims["org_id"].as_str().unwrap();
    let url = app.url(&format!("/scim/v2/{org}/Users"));
    for (token, expected) in [(delegated, 403), (user.as_str(), 200)] {
        let request = reqwest::Client::new().get(&url).bearer_auth(token);
        let (status, _, body) = call(request).await;
        assert_eq!(status, expected, "{body}");
    }
    world.db.cleanup().await;
}

#[tokio::test]
async fn the_depth_limit_policy_and_may_act_all_apply() {
    let Some(world) = setup(
        "tx_policy",
        json!({ "tokenExchange": { "maxDelegationDepth": 1 } }),
    )
    .await
    else {
        return;
    };
    let app = &world.app;
    let agents = two_agents(&world, "sponsor").await;
    let user = user_access_token(&world).await;

    // B presenting a hand-off naming A: refused.
    let (_, handoff) = exchange(
        app,
        &[
            ("subject_token", &user),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", &agents.a_id),
        ],
        None,
        None,
    )
    .await;
    let handoff = handoff["access_token"].as_str().unwrap().to_string();
    let (status, body) = exchange(
        app,
        &[
            ("subject_token", &handoff),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.b_client, &agents.b_key)),
        Some(&agents.b_key),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );

    // A may; but a second hop exceeds the depth limit of 1.
    let (status, delegated) = exchange(
        app,
        &[
            ("subject_token", &handoff),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.a_client, &agents.a_key)),
        Some(&agents.a_key),
    )
    .await;
    assert_eq!(status, 200, "{delegated}");
    let delegated = delegated["access_token"].as_str().unwrap().to_string();
    let (_, handoff2) = exchange(
        app,
        &[
            ("subject_token", &delegated),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", &agents.b_id),
        ],
        Some((&agents.a_client, &agents.a_key)),
        Some(&agents.a_key),
    )
    .await;
    let handoff2 = handoff2["access_token"].as_str().unwrap().to_string();
    let (status, body) = exchange(
        app,
        &[
            ("subject_token", &handoff2),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.b_client, &agents.b_key)),
        Some(&agents.b_key),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );

    // A member who is not the sponsor cannot be acted for (policy), even
    // when they name the agent (may_act) — both must allow it.
    let (member, _) = add_member(app, &world.owner, "member@example.com", "member").await;
    let (_, _, pair) = session_tokens(app, &member, None, ISSUER).await;
    let member_token = pair["access_token"].as_str().unwrap().to_string();
    let (status, body) = exchange(
        app,
        &[
            ("subject_token", &member_token),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", &agents.a_id),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    let (status, body) = exchange(
        app,
        &[
            ("subject_token", &member_token),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.a_client, &agents.a_key)),
        Some(&agents.a_key),
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );
    world.db.cleanup().await;
}

#[tokio::test]
async fn impersonation_is_refused_unless_enabled() {
    let Some(world) = setup("tx_impersonation", json!({})).await else {
        return;
    };
    let app = &world.app;
    let user = user_access_token(&world).await;
    let (client_id, key) = create_api_key(app, &world.owner, json!(["reports:read"])).await;
    let secret = secret_of(&key);
    let form = [
        ("grant_type", TOKEN_EXCHANGE),
        ("subject_token", user.as_str()),
        ("subject_token_type", ACCESS_TOKEN_TYPE),
    ];
    let (status, _, body) = token_request(app, &form, Some((&client_id, &secret)), None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request")),
        "{body}"
    );

    // An operator turns it on for this organization.
    let operator = world.app.state.clone();
    let org = org_id(&world.owner_me);
    operator
        .storage()
        .settings
        .put(
            hekatekey_identity::storage::SettingsScope::Organization(org.parse().unwrap()),
            &json!({ "allowImpersonation": true }),
            None,
        )
        .await
        .unwrap();
    operator.reload_settings().await.unwrap();
    let (status, _, body) = token_request(app, &form, Some((&client_id, &secret)), None).await;
    assert_eq!(status, 200, "{body}");
    let claims = claims_of(body["access_token"].as_str().unwrap());
    assert_eq!(claims["sub"], user_id(&world.owner_me));
    assert_eq!(claims["client_id"], client_id);
    assert!(claims.get("act").is_none());
    assert_eq!(
        claims["scope"], "reports:read",
        "capped by the client's own scopes"
    );

    // A downscoped token keeps its downscoped marker across impersonation.
    let (status, narrowed) = exchange(
        app,
        &[
            ("subject_token", user.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("scope", "reports:read"),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{narrowed}");
    let narrowed_at = narrowed["access_token"].as_str().unwrap();
    assert_eq!(claims_of(narrowed_at)["downscoped"], true);
    let (status, _, reexchanged) = token_request(
        app,
        &[
            ("grant_type", TOKEN_EXCHANGE),
            ("subject_token", narrowed_at),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ],
        Some((&client_id, &secret)),
        None,
    )
    .await;
    assert_eq!(status, 200, "{reexchanged}");
    let reexchanged_claims = claims_of(reexchanged["access_token"].as_str().unwrap());
    assert_eq!(reexchanged_claims["downscoped"], true);
    world.db.cleanup().await;
}

#[tokio::test]
async fn refresh_tokens_are_subjects_only_by_policy() {
    let Some(world) = setup("tx_refresh", json!({})).await else {
        return;
    };
    let app = &world.app;
    let (_, _, pair) = session_tokens(app, &world.owner, None, ISSUER).await;
    let refresh = pair["refresh_token"].as_str().unwrap().to_string();
    let form = [
        ("subject_token", refresh.as_str()),
        ("subject_token_type", REFRESH_TOKEN_TYPE),
    ];
    let (status, body) = exchange(app, &form, None, None).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );

    let Some(world2) = setup(
        "tx_refresh_on",
        json!({ "tokenExchange": { "acceptRefreshTokens": true } }),
    )
    .await
    else {
        return;
    };
    let (_, _, pair) = session_tokens(&world2.app, &world2.owner, None, ISSUER).await;
    let refresh = pair["refresh_token"].as_str().unwrap().to_string();
    let (status, body) = exchange(
        &world2.app,
        &[
            ("subject_token", refresh.as_str()),
            ("subject_token_type", REFRESH_TOKEN_TYPE),
            ("resource", MCP),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        claims_of(body["access_token"].as_str().unwrap())["aud"],
        MCP
    );
    world.db.cleanup().await;
    world2.db.cleanup().await;
}

// req: rfc7009-2.1-f
#[tokio::test]
async fn revoking_a_parent_revokes_what_was_exchanged_from_it() {
    let Some(world) = setup("tx_cascade", json!({})).await else {
        return;
    };
    let app = &world.app;
    let user = user_access_token(&world).await;
    let (client_id, key) = create_api_key(app, &world.owner, json!([])).await;
    let secret = secret_of(&key);
    let (status, _, _) = call(
        world
            .owner
            .put(app.url(&format!(
                "/organizations/current/api-keys/{client_id}/token-settings"
            )))
            .json(&json!({ "resource": MCP })),
    )
    .await;
    assert_eq!(status, 200);

    let narrow = |subject: String| async move {
        exchange(
            app,
            &[
                ("subject_token", subject.as_str()),
                ("subject_token_type", ACCESS_TOKEN_TYPE),
                ("resource", MCP),
            ],
            None,
            None,
        )
        .await
    };
    let (_, child) = narrow(user.clone()).await;
    let child = child["access_token"].as_str().unwrap().to_string();
    let (_, grandchild) = narrow(child.clone()).await;
    let grandchild = grandchild["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        introspect(app, &client_id, &secret, &grandchild).await["active"],
        true
    );

    // The first-party client revokes the parent access token.
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(app.url("/oauth/revoke"))
            .form(&[("token", user.as_str())]),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        introspect(app, &client_id, &secret, &child).await,
        json!({ "active": false })
    );
    assert_eq!(
        introspect(app, &client_id, &secret, &grandchild).await,
        json!({ "active": false })
    );

    // Ending the sign-in ends every token exchanged from its tokens.
    let fresh = user_access_token(&world).await;
    let (_, from_fresh) = narrow(fresh).await;
    let from_fresh = from_fresh["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        introspect(app, &client_id, &secret, &from_fresh).await["active"],
        true
    );
    let (status, _, _) = call(world.owner.post(app.url("/auth/logout"))).await;
    assert!(status == 200 || status == 204, "{status}");
    assert_eq!(
        introspect(app, &client_id, &secret, &from_fresh).await["active"],
        false
    );
    world.db.cleanup().await;
}

#[tokio::test]
async fn the_kill_switch_ends_tokens_delegated_through_the_agent() {
    let Some(world) = setup("tx_kill", json!({})).await else {
        return;
    };
    let app = &world.app;
    let agents = two_agents(&world, "sponsor").await;
    let user = user_access_token(&world).await;
    let (_, handoff) = exchange(
        app,
        &[
            ("subject_token", &user),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", &agents.a_id),
        ],
        None,
        None,
    )
    .await;
    let handoff = handoff["access_token"].as_str().unwrap().to_string();
    let (_, delegated) = exchange(
        app,
        &[
            ("subject_token", &handoff),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("resource", MCP),
        ],
        Some((&agents.a_client, &agents.a_key)),
        Some(&agents.a_key),
    )
    .await;
    let delegated = delegated["access_token"].as_str().unwrap().to_string();
    let (client_id, key) = create_api_key(app, &world.owner, json!([])).await;
    call(
        world
            .owner
            .put(app.url(&format!(
                "/organizations/current/api-keys/{client_id}/token-settings"
            )))
            .json(&json!({ "resource": MCP })),
    )
    .await;
    let described = introspect(app, &client_id, &secret_of(&key), &delegated).await;
    assert_eq!(described["active"], true);
    assert_eq!(described["act"]["sub"], agents.a_id);
    assert_eq!(described["agent_id"], agents.a_id);
    let (status, _, _) = call(
        world
            .owner
            .post(app.url(&format!(
                "/organizations/current/agents/{}/disable",
                agents.a_id
            )))
            .json(&json!({})),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(
        introspect(app, &client_id, &secret_of(&key), &delegated).await,
        json!({ "active": false })
    );
    world.db.cleanup().await;
}

/// What an agent gets for a user, and holds, is within what its sponsor's
/// role holds now, for every agent of the chain.
#[tokio::test]
async fn delegated_scopes_follow_the_sponsors_role() {
    let Some((pool, db)) = isolated_pool("tx_sponsor_role").await else {
        return;
    };
    let app = spawn(&pool, json!({ "issuer": ISSUER })).await;
    let (owner, owner_me) = signup(&app, "owner@example.com", "Acme").await;
    let (_, member) = add_member(&app, &owner, "member@example.com", "member").await;
    let member = user_id(&member);
    let world = World {
        app,
        db,
        owner,
        owner_me,
    };
    let app = &world.app;
    let key = DpopKey::generate();
    let agent = async |sponsor: Value| {
        let agent = json!({ "scopes": ["reports:read", "reports:write"],
                            "mayActFor": "members", "sponsorUserId": sponsor });
        let agent = create_agent(app, &world.owner, &key, agent).await;
        let text = |name: &str| agent[name].as_str().unwrap().to_string();
        (text("agentId"), text("clientId"))
    };
    let first = agent(json!(member)).await;
    let second = agent(json!(user_id(&world.owner_me))).await;
    let (api_key, secret) = create_api_key(app, &world.owner, json!([])).await;
    let secret = secret_of(&secret);
    let user = user_access_token(&world).await;
    let delegated = async |by: &str, subject: &str| {
        let form = [
            ("subject_token", subject),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ];
        let (status, body) = exchange(app, &form, Some((by, &key)), Some(&key)).await;
        assert_eq!(status, 200, "{body}");
        let token = body["access_token"].as_str().unwrap().to_string();
        (token, body["scope"].clone())
    };
    let (read, all) = ("reports:read", "reports:read reports:write");
    let (through_first, scope) = delegated(&first.1, &user).await;
    assert_eq!(scope, all);
    let (through_both, scope) = delegated(&second.1, &through_first).await;
    assert_eq!(scope, all);
    for (role, held) in [("viewer", read), ("member", all), ("viewer", read)] {
        let sql = "UPDATE hekatekey_memberships SET role = $1 WHERE user_id::text = $2";
        let done = sqlx::query(sql).bind(role).bind(&member).execute(&pool);
        done.await.unwrap();
        for token in [&through_first, &through_both] {
            let answer = introspect(app, &api_key, &secret, token).await;
            assert_eq!(answer["scope"], held, "{role}");
        }
        assert_eq!(delegated(&first.1, &user).await.1, held);
        assert_eq!(delegated(&second.1, &through_first).await.1, held);
        // Handed to the agent, the user's token is for as much.
        let form = [
            ("subject_token", user.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
            ("requested_actor", first.0.as_str()),
        ];
        let (status, body) = exchange(app, &form, None, None).await;
        assert_eq!((status, body["scope"].as_str()), (200, Some(held)));
        // An agent of who manages the organization is not limited.
        assert_eq!(delegated(&second.1, &user).await.1, all);
    }
    world.db.cleanup().await;
}
