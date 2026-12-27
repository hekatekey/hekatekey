//! Agents against a real server: registration rules, `private_key_jwt`
//! authentication (and every way an assertion can be wrong), DPoP-bound
//! agent tokens, resource ceilings, the sponsor rule, key rotation and the
//! kill switch, and the audit trail. Skipped without
//! `HEKATEKEY_TEST_DATABASE_URL`.

use hekatekey_server::testing;

use serde_json::{json, Value};
use testing::oauth::*;
use testing::{isolated_pool, spawn, App};
use uuid::Uuid;

const ISSUER: &str = "https://issuer.example.test";
const MCP: &str = "https://mcp.example.test/mcp";
const DOCS: &str = "https://docs.example.test/api";

async fn setup(label: &str) -> Option<(App, testing::TestDb, reqwest::Client, Value)> {
    let (pool, db) = isolated_pool(label).await?;
    let app = spawn(
        &pool,
        json!({ "issuer": ISSUER, "tokens": { "resources": [MCP, DOCS] } }),
    )
    .await;
    let (owner, me) = signup(&app, "owner@example.com", "Acme").await;
    Some((app, db, owner, me))
}

fn id_of(agent: &Value) -> String {
    agent["agentId"].as_str().unwrap().to_string()
}

/// The OAuth client an agent authenticates as.
fn client_of(agent: &Value) -> String {
    agent["clientId"].as_str().unwrap().to_string()
}

async fn audit_types(app: &App, owner: &reqwest::Client) -> Vec<String> {
    let (_, _, page) = call(owner.get(app.url("/organizations/current/audit-events"))).await;
    page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["eventType"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn registration_validates_keys_sponsors_scopes_and_resources() {
    let Some((app, db, owner, me)) = setup("agents_register").await else {
        return;
    };
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({ "resources": [MCP] })).await;
    assert_eq!(agent["sponsorUserId"], user_id(&me));
    assert!(agent["clientId"].as_str().unwrap().starts_with("wsc_"));
    assert_eq!(agent["jwks"], key.jwks());
    assert_eq!(agent["status"], "active");
    assert_eq!(agent["mayActFor"], "sponsor");
    assert_eq!(agent["dpopBoundAccessTokens"], true);
    assert!(agent["expiresAt"].is_string(), "agents always expire");

    let post = |body: Value| {
        call(
            owner
                .post(app.url("/organizations/current/agents"))
                .json(&body),
        )
    };
    let mut private = key.public_jwk();
    private["d"] = json!(b64(&[0x42u8; 32]));
    for (case, body) in [
        (
            "private key",
            json!({ "name": "x", "jwks": { "keys": [private] } }),
        ),
        ("no keys", json!({ "name": "x", "jwks": { "keys": [] } })),
        (
            "scope outside the catalog",
            json!({ "name": "x", "jwks": key.jwks(), "scopes": ["admin:all"] }),
        ),
        (
            "unregistered resource",
            json!({ "name": "x", "jwks": key.jwks(), "resources": ["https://evil.example"] }),
        ),
        ("blank name", json!({ "name": " ", "jwks": key.jwks() })),
        (
            "bad mayActFor",
            json!({ "name": "x", "jwks": key.jwks(), "mayActFor": "everyone" }),
        ),
        (
            "expiry too far",
            json!({ "name": "x", "jwks": key.jwks(), "expiresAt": "2099-01-01T00:00:00Z" }),
        ),
        (
            "unknown sponsor",
            json!({ "name": "x", "jwks": key.jwks(), "sponsorUserId": Uuid::now_v7() }),
        ),
    ] {
        let (status, _, body) = post(body).await;
        assert_eq!(status, 400, "{case}: {body}");
    }

    // A viewer registers nothing; a member only agents they sponsor.
    let (viewer, _) = add_member(&app, &owner, "viewer@example.com", "viewer").await;
    let (status, _, _) = call(
        viewer
            .post(app.url("/organizations/current/agents"))
            .json(&json!({ "name": "x", "jwks": key.jwks() })),
    )
    .await;
    assert_eq!(status, 403);
    let (member, member_me) = add_member(&app, &owner, "member@example.com", "member").await;
    let (status, _, _) = call(
        member
            .post(app.url("/organizations/current/agents"))
            .json(&json!({ "name": "x", "jwks": key.jwks(), "sponsorUserId": user_id(&me) })),
    )
    .await;
    assert_eq!(status, 403);
    let own = create_agent(&app, &member, &key, json!({})).await;
    assert_eq!(own["sponsorUserId"], user_id(&member_me));

    let (_, _, list) = call(owner.get(app.url("/organizations/current/agents"))).await;
    assert_eq!(list.as_array().unwrap().len(), 2);
    let (status, _, _) =
        call(owner.get(app.url(&format!("/organizations/current/agents/{}", Uuid::now_v7()))))
            .await;
    assert_eq!(status, 404);
    assert!(audit_types(&app, &owner)
        .await
        .contains(&"agent_created".to_string()));
    db.cleanup().await;
}

#[tokio::test]
async fn a_members_agent_has_no_more_than_the_member() {
    let Some((pool, db)) = isolated_pool("agents_member").await else {
        return;
    };
    let roles = json!({ "owner": ["reports:read", "reports:write"], "member": ["reports:read"] });
    let app = spawn(&pool, json!({ "issuer": ISSUER, "roleScopes": roles })).await;
    let (owner, me) = signup(&app, "owner@example.com", "Acme").await;
    let (member, member_me) = add_member(&app, &owner, "member@example.com", "member").await;
    let key = DpopKey::generate();
    let register = |by: &reqwest::Client, more: Value| {
        let mut agent = json!({ "name": "x", "jwks": key.jwks() });
        for (name, value) in more.as_object().unwrap() {
            agent[name] = value.clone();
        }
        call(
            by.post(app.url("/organizations/current/agents"))
                .json(&agent),
        )
    };
    // The role's scopes, and nobody else to act for.
    for more in [
        json!({ "scopes": ["reports:write"] }),
        json!({ "scopes": ["reports:read", "reports:write"] }),
        json!({ "mayActFor": "members" }),
    ] {
        let (status, _, body) = register(&member, more.clone()).await;
        assert_eq!(status, 403, "{more}: {body}");
    }
    let (status, _, agent) = register(&member, json!({ "scopes": ["reports:read"] })).await;
    assert_eq!(status, 201, "{agent}");
    // Whoever manages the organization decides for its members.
    let theirs = json!({ "scopes": ["reports:write"], "mayActFor": "members",
                         "sponsorUserId": user_id(&member_me) });
    let (status, _, body) = register(&owner, theirs).await;
    assert_eq!(status, 201, "{body}");

    // An agent reads its own tokens, not the organization's.
    let client = client_of(&agent);
    let introspected = async |token: &str| {
        let form = [
            ("token", token),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &key.assertion(&client, ISSUER)),
        ];
        let request = reqwest::Client::new().post(app.url("/oauth/introspect"));
        let (status, _, body) = call(request.form(&form)).await;
        assert_eq!(status, 200, "{body}");
        body["active"].clone()
    };
    let (_, _, own) = agent_token(&app, ISSUER, &client, &key, &[]).await;
    assert_eq!(
        introspected(own["access_token"].as_str().unwrap()).await,
        true
    );
    let (_, _, session) = session_tokens(&app, &owner, None, ISSUER).await;
    assert_eq!(
        claims_of(session["access_token"].as_str().unwrap())["sub"],
        user_id(&me)
    );
    assert_eq!(
        introspected(session["access_token"].as_str().unwrap()).await,
        false
    );
    db.cleanup().await;
}

// req: rfc9700-2.5-b
#[tokio::test]
async fn an_agent_authenticates_with_a_signed_assertion_and_nothing_else() {
    let Some((app, db, owner, _)) = setup("agents_assertion").await else {
        return;
    };
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({})).await;
    let agent_id = id_of(&agent);
    let client_id = client_of(&agent);
    let token_url = format!("{ISSUER}/oauth/token");

    let (status, _, body) = agent_token(&app, ISSUER, &client_id, &key, &[]).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["token_type"], "DPoP");
    let claims = claims_of(body["access_token"].as_str().unwrap());
    assert_eq!(claims["kind"], "agent");
    assert_eq!(claims["sub"], agent_id);
    assert_eq!(claims["client_id"], client_id);
    assert_eq!(claims["agent_id"], agent_id);
    assert_eq!(claims["aud"], ISSUER);

    // The token endpoint URL is an acceptable audience too.
    let (status, _, _) = token_request(
        &app,
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &key.assertion(&client_id, &token_url)),
        ],
        None,
        Some(key.proof("POST", &token_url, None, None)),
    )
    .await;
    assert_eq!(status, 200);

    let now = now();
    let other = DpopKey::generate();
    let base = || {
        json!({ "iss": client_id, "sub": client_id, "aud": ISSUER, "iat": now, "exp": now + 60,
                "jti": Uuid::new_v4().to_string() })
    };
    let sign = |claims: Value| key.sign(&json!({ "alg": "ES256" }), &claims);
    let replayed = sign(base());
    let bad_assertions: Vec<(&str, String)> = vec![
        (
            "wrong audience",
            sign(
                json!({ "aud": "https://elsewhere.example" })
                    .as_object()
                    .unwrap()
                    .iter()
                    .fold(base(), |mut c, (k, v)| {
                        c[k] = v.clone();
                        c
                    }),
            ),
        ),
        ("expired", {
            let mut c = base();
            c["exp"] = json!(now - 300);
            sign(c)
        }),
        ("too long-lived", {
            let mut c = base();
            c["exp"] = json!(now + 86_400);
            sign(c)
        }),
        ("no jti", {
            let mut c = base();
            c.as_object_mut().unwrap().remove("jti");
            sign(c)
        }),
        ("iss differs", {
            let mut c = base();
            c["iss"] = json!(Uuid::now_v7().to_string());
            sign(c)
        }),
        ("unknown agent", {
            let id = Uuid::now_v7().to_string();
            key.sign(
                &json!({ "alg": "ES256" }),
                &json!({ "iss": id, "sub": id, "aud": ISSUER, "exp": now + 60, "jti": "x" }),
            )
        }),
        (
            "another key",
            other.sign(&json!({ "alg": "ES256" }), &base()),
        ),
        (
            "alg none",
            format!(
                "{}.{}.",
                b64(br#"{"alg":"none"}"#),
                b64(&serde_json::to_vec(&base()).unwrap())
            ),
        ),
        ("replayed", replayed.clone()),
    ];
    // The first use of `replayed` succeeds.
    let (status, _, _) = token_request(
        &app,
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &replayed),
        ],
        None,
        Some(key.proof("POST", &token_url, None, None)),
    )
    .await;
    assert_eq!(status, 200);
    for (case, assertion) in bad_assertions {
        let (status, _, body) = token_request(
            &app,
            &[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", JWT_BEARER),
                ("client_assertion", &assertion),
            ],
            None,
            Some(key.proof("POST", &token_url, None, None)),
        )
        .await;
        assert_eq!(
            (status, body["error"].as_str()),
            (401, Some("invalid_client")),
            "{case}"
        );
    }
    // A wrong assertion type, or a secret on top: invalid_request.
    let (status, _, body) = token_request(
        &app,
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", "urn:x"),
            ("client_assertion", &key.assertion(&client_id, ISSUER)),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    let (status, _, body) = token_request(
        &app,
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &key.assertion(&client_id, ISSUER)),
            ("client_secret", "x"),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_request"))
    );
    db.cleanup().await;
}

#[tokio::test]
async fn agent_tokens_stay_within_the_agents_ceiling() {
    let Some((app, db, owner, _)) = setup("agents_ceiling").await else {
        return;
    };
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({ "resources": [MCP] })).await;
    let client_id = client_of(&agent);

    // DPoP is required by default.
    let (status, _, body) = token_request(
        &app,
        &[
            ("grant_type", "client_credentials"),
            ("client_assertion_type", JWT_BEARER),
            ("client_assertion", &key.assertion(&client_id, ISSUER)),
        ],
        None,
        None,
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_dpop_proof"))
    );

    // An agent with resources must name one; only its own.
    let (status, _, body) = agent_token(&app, ISSUER, &client_id, &key, &[]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );
    let (status, _, body) =
        agent_token(&app, ISSUER, &client_id, &key, &[("resource", DOCS)]).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_target"))
    );
    let (status, _, body) = agent_token(&app, ISSUER, &client_id, &key, &[("resource", MCP)]).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        claims_of(body["access_token"].as_str().unwrap())["aud"],
        MCP
    );
    // Scopes beyond its ceiling.
    let (status, _, body) = agent_token(
        &app,
        ISSUER,
        &client_id,
        &key,
        &[("resource", MCP), ("scope", "reports:write")],
    )
    .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (400, Some("invalid_scope"))
    );
    db.cleanup().await;
}

#[tokio::test]
async fn an_agent_token_speaks_for_the_agent_at_this_servers_api() {
    let Some((app, db, owner, me)) = setup("agents_api").await else {
        return;
    };
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({})).await;
    let agent_id = id_of(&agent);
    let client_id = client_of(&agent);
    let (_, _, body) = agent_token(&app, ISSUER, &client_id, &key, &[]).await;
    let token = body["access_token"].as_str().unwrap().to_string();
    let whoami = |token: String| {
        let proof = key.proof("GET", &format!("{ISSUER}/whoami"), Some(&token), None);
        call(
            reqwest::Client::new()
                .get(app.url("/whoami"))
                .header("Authorization", format!("DPoP {token}"))
                .header("DPoP", proof),
        )
    };
    let (status, _, who) = whoami(token.clone()).await;
    assert_eq!(status, 200, "{who}");
    assert_eq!(who["kind"], "agent");
    assert_eq!(who["agentId"], agent_id);
    assert_eq!(who["sponsorUserId"], user_id(&me));
    assert_eq!(who["scopes"], json!(["reports:read"]));
    // An agent is not a signed-in user.
    let proof = key.proof("GET", &format!("{ISSUER}/auth/me"), Some(&token), None);
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(app.url("/auth/me"))
            .header("Authorization", format!("DPoP {token}"))
            .header("DPoP", proof),
    )
    .await;
    assert!(status == 401 || status == 403, "{status}");
    db.cleanup().await;
}

#[tokio::test]
async fn the_kill_switch_and_key_rotation_take_effect_at_once() {
    let Some((app, db, owner, _)) = setup("agents_kill").await else {
        return;
    };
    let key = DpopKey::generate();
    let agent = create_agent(&app, &owner, &key, json!({})).await;
    let agent_id = id_of(&agent);
    let client_id = client_of(&agent);
    let (_, _, body) = agent_token(&app, ISSUER, &client_id, &key, &[]).await;
    let token = body["access_token"].as_str().unwrap().to_string();
    let (api_key_id, api_key) = create_api_key(&app, &owner, json!([])).await;

    // Rotation: the old key stops authenticating, the new one works.
    let new_key = DpopKey::generate();
    let (status, _, rotated) = call(
        owner
            .put(app.url(&format!("/organizations/current/agents/{agent_id}/keys")))
            .json(&json!({ "jwks": new_key.jwks() })),
    )
    .await;
    assert_eq!(status, 200, "{rotated}");
    assert_eq!(
        agent_token(&app, ISSUER, &client_id, &key, &[]).await.0,
        401
    );
    assert_eq!(
        agent_token(&app, ISSUER, &client_id, &new_key, &[]).await.0,
        200
    );

    // Kill switch.
    assert_eq!(
        introspect(&app, &api_key_id, &secret_of(&api_key), &token).await["active"],
        true
    );
    let (status, _, disabled) = call(
        owner
            .post(app.url(&format!("/organizations/current/agents/{agent_id}/disable")))
            .json(&json!({ "reason": "compromised" })),
    )
    .await;
    assert_eq!(status, 200, "{disabled}");
    assert_eq!(disabled["status"], "disabled");
    assert_eq!(disabled["disabledReason"], "compromised");
    assert_eq!(
        introspect(&app, &api_key_id, &secret_of(&api_key), &token).await,
        json!({ "active": false })
    );
    assert_eq!(
        agent_token(&app, ISSUER, &client_id, &new_key, &[]).await.0,
        401
    );
    let types = audit_types(&app, &owner).await;
    assert!(types.contains(&"agent_disabled".to_string()));
    assert!(types.contains(&"agent_keys_rotated".to_string()));
    db.cleanup().await;
}

#[tokio::test]
async fn an_agent_stops_when_its_sponsor_leaves() {
    let Some((app, db, owner, _)) = setup("agents_sponsor").await else {
        return;
    };
    let (member, member_me) = add_member(&app, &owner, "member@example.com", "member").await;
    let key = DpopKey::generate();
    let agent = create_agent(&app, &member, &key, json!({})).await;
    let client_id = client_of(&agent);
    let (status, _, body) = agent_token(&app, ISSUER, &client_id, &key, &[]).await;
    assert_eq!(status, 200, "{body}");
    let (status, _, _) = call(owner.delete(app.url(&format!(
        "/organizations/current/members/{}",
        user_id(&member_me)
    ))))
    .await;
    assert!(status == 200 || status == 204, "{status}");
    assert_eq!(
        agent_token(&app, ISSUER, &client_id, &key, &[]).await.0,
        401
    );
    db.cleanup().await;
}

/// An agent sponsored by a member has what the member's role holds now, in
/// new tokens and in those it has; it stops while the member is suspended.
/// One sponsored by who manages the organization has what it was given.
#[tokio::test]
async fn an_agents_scopes_follow_its_sponsors_role() {
    let Some((pool, db)) = isolated_pool("agents_role").await else {
        return;
    };
    // Nobody's role holds `reports:write` but the member's.
    let roles = json!({ "owner": ["reports:read"], "member": ["reports:read", "reports:write"],
                        "viewer": ["reports:read"] });
    let app = spawn(&pool, json!({ "issuer": ISSUER, "roleScopes": roles })).await;
    let (owner, _) = signup(&app, "owner@example.com", "Acme").await;
    let (member, me) = add_member(&app, &owner, "member@example.com", "member").await;
    let sponsor = user_id(&me);
    let key = DpopKey::generate();
    let both = json!({ "scopes": ["reports:read", "reports:write"] });
    let own = create_agent(&app, &member, &key, both.clone()).await;
    let mut named = both.clone();
    named["sponsorUserId"] = json!(sponsor);
    let named = create_agent(&app, &owner, &key, named).await;
    let owners = create_agent(&app, &owner, &key, both).await;
    let (api_key, secret) = create_api_key(&app, &owner, json!([])).await;
    let secret = secret_of(&secret);
    let change = async |set: &str| {
        let sql = format!("UPDATE hekatekey_memberships SET {set} WHERE user_id::text = $1");
        let done = sqlx::query(&sql).bind(&sponsor).execute(&pool).await;
        assert_eq!(done.unwrap().rows_affected(), 1);
    };
    let issued = async |agent: &Value, extra: &[(&str, &str)]| {
        let (status, _, body) = agent_token(&app, ISSUER, &client_of(agent), &key, extra).await;
        (status, body)
    };
    let holds = async |token: &Value| {
        let token = token["access_token"].as_str().unwrap();
        introspect(&app, &api_key, &secret, token).await["scope"].clone()
    };
    let (read, all) = ("reports:read", "reports:read reports:write");
    let mut tokens = Vec::new();
    for agent in [&own, &named, &owners] {
        let (status, token) = issued(agent, &[]).await;
        assert_eq!((status, token["scope"].as_str()), (200, Some(all)));
        tokens.push(token);
    }
    for (role, held) in [("viewer", read), ("member", all), ("viewer", read)] {
        change(&format!("role = '{role}'")).await;
        for (agent, token) in [&own, &named].into_iter().zip(&tokens) {
            assert_eq!(holds(token).await, held, "{role}");
            assert_eq!(issued(agent, &[]).await.1["scope"], held, "{role}");
            let (status, _) = issued(agent, &[("scope", "reports:write")]).await;
            assert_eq!(status, if held == all { 200 } else { 400 }, "{role}");
        }
        assert_eq!(holds(&tokens[2]).await, all);
        assert_eq!(issued(&owners, &[]).await.1["scope"], all);
    }
    // Who manages the organization may give it any scope.
    change("role = 'admin'").await;
    assert_eq!(holds(&tokens[0]).await, all);

    let member_is = async |done: &str| {
        let path = format!(
            "/admin/organizations/{}/users/{sponsor}/{done}",
            org_id(&me)
        );
        let (status, _, body) = call(owner.post(app.url(&path)).json(&json!({}))).await;
        assert!((200..300).contains(&status), "{done}: {status} {body}");
    };
    member_is("suspend").await;
    let token = tokens[0]["access_token"].as_str().unwrap();
    let answer = introspect(&app, &api_key, &secret, token).await;
    assert_eq!(answer, json!({ "active": false }));
    let (status, body) = issued(&own, &[]).await;
    assert_eq!((status, &body["error"]), (401, &json!("invalid_client")));
    member_is("reactivate").await;
    assert_eq!(issued(&own, &[]).await.0, 200);
    db.cleanup().await;
}

/// An acting agent in `act` narrows the live scopes of agent and client
/// subject tokens whenever its sponsor's role loses a scope.
#[tokio::test]
async fn acting_agent_chain_limits_agent_and_client_subject_tokens() {
    let Some((pool, db)) = isolated_pool("agents_act_chain").await else {
        return;
    };
    let roles = json!({
        "owner": ["reports:read", "reports:write"],
        "member": ["reports:read", "reports:write"],
        "viewer": ["reports:read"],
    });
    let app = spawn(&pool, json!({ "issuer": ISSUER, "roleScopes": roles })).await;
    let (owner, owner_me) = signup(&app, "owner@example.com", "Acme").await;
    let (member, member_me) = add_member(&app, &owner, "member@example.com", "member").await;
    let org = Uuid::parse_str(&org_id(&owner_me)).unwrap();
    let sponsor = user_id(&member_me);
    let key = DpopKey::generate();
    let both = json!({ "scopes": ["reports:read", "reports:write"] });
    let agent_a = create_agent(&app, &owner, &key, both.clone()).await;
    let agent_b = create_agent(&app, &member, &key, both).await;
    let agent_a_id = Uuid::parse_str(&id_of(&agent_a)).unwrap();
    let agent_b_id = Uuid::parse_str(&id_of(&agent_b)).unwrap();

    let (api_key, secret) =
        create_api_key(&app, &owner, json!(["reports:read", "reports:write"])).await;
    let api_key_id = Uuid::parse_str(&api_key).unwrap();
    let secret = secret_of(&secret);

    let (status, _, oauth_client) = call(
        owner
            .post(app.url(&format!("/admin/organizations/{org}/clients")))
            .json(&json!({
                "client_name": "Reports Worker",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "scope": "reports:read reports:write",
            })),
    )
    .await;
    assert_eq!(status, 201, "{oauth_client}");
    let oauth_client_id = oauth_client["clientId"].as_str().unwrap();
    let oauth_client_secret = oauth_client["clientSecret"].as_str().unwrap();
    let (status, _, oauth_cc) = token_request(
        &app,
        &[("grant_type", "client_credentials")],
        Some((oauth_client_id, oauth_client_secret)),
        None,
    )
    .await;
    assert_eq!(status, 200, "{oauth_cc}");
    let oauth_sub = Uuid::parse_str(
        claims_of(oauth_cc["access_token"].as_str().unwrap())["sub"]
            .as_str()
            .unwrap(),
    )
    .unwrap();

    let scopes = ["reports:read", "reports:write"];
    let agent_to_agent = mint_token_with_agent_actor(
        &app,
        org,
        hekatekey_identity::token::TokenSubjectKind::Agent,
        agent_a_id,
        &client_of(&agent_a),
        &scopes,
        agent_b_id,
    )
    .await;
    let api_key_to_agent = mint_token_with_agent_actor(
        &app,
        org,
        hekatekey_identity::token::TokenSubjectKind::Client,
        api_key_id,
        &api_key,
        &scopes,
        agent_b_id,
    )
    .await;
    let oauth_client_to_agent = mint_token_with_agent_actor(
        &app,
        org,
        hekatekey_identity::token::TokenSubjectKind::Client,
        oauth_sub,
        oauth_client_id,
        &scopes,
        agent_b_id,
    )
    .await;

    let http = reqwest::Client::new();
    let (read, all) = ("reports:read", "reports:read reports:write");
    for (role, held, expected_scopes, write_status) in [
        ("member", all, json!(["reports:read", "reports:write"]), 201),
        ("viewer", read, json!(["reports:read"]), 403),
        ("member", all, json!(["reports:read", "reports:write"]), 201),
    ] {
        let done =
            sqlx::query("UPDATE hekatekey_memberships SET role = $1 WHERE user_id::text = $2")
                .bind(role)
                .bind(&sponsor)
                .execute(&pool)
                .await;
        assert_eq!(done.unwrap().rows_affected(), 1);

        for (label, token) in [
            ("agent->agent", &agent_to_agent),
            ("api_key->agent", &api_key_to_agent),
            ("oauth_client->agent", &oauth_client_to_agent),
        ] {
            let answer = introspect(&app, &api_key, &secret, token).await;
            assert_eq!(answer["active"], true, "{label} ({role}): {answer}");
            assert_eq!(answer["scope"], held, "{label} ({role}): {answer}");

            let (status, _, me) = call(http.get(app.url("/whoami")).bearer_auth(token)).await;
            assert_eq!(status, 200, "{label} ({role}): {me}");
            let mut got = me["scopes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<Vec<_>>();
            got.sort();
            assert_eq!(json!(got), expected_scopes, "{label} ({role}): {me}");

            let (status, _, body) = call(http.post(app.url("/reports")).bearer_auth(token)).await;
            assert_eq!(status, write_status, "{label} ({role}): {body}");
        }
    }

    db.cleanup().await;
}
