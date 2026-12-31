//! Comprehensive End-to-End Security Vulnerability Regression Test Suite.
//!
//! Portable across Postgres and DynamoDB backends via `testing::realm::world`
//! (always calling `world.done().await`). Covers every security hardening fix
//! across server authentication, OAuth 2.1 / OIDC / CIMD / JAR / JWT-bearer,
//! Keycloak Admin & OIDC routes, AI Agents, SAML 2.0, and SSRF protection.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use aws_lc_rs::hmac;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::keycloak_admin_roles::AdminRole;
use hekatekey_identity::keycloak_storage::RoleHolder;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_server::clients::fetch::{FetchError, FetchLimits, FetchedResponse, Fetcher};
use hekatekey_server::outbound::Outbound;
use hekatekey_server::testing::oauth::{
    add_member, call, create_agent, create_api_key, mint_user_token_with_may_act, DpopKey,
};
use hekatekey_server::testing::oidc::{signup, Authorize, Browser, PASSWORD};
use hekatekey_server::testing::realm::{world, world_on, world_with, World, REDIRECT};
use hekatekey_server::testing::saml::signer as saml_signer;
use hekatekey_server::testing::scim::{bearer, send};
use hekatekey_server::testing::{database, spawn_with_fetcher, Stored as _};
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION};
use reqwest::Method;
use serde_json::{json, Value};
use uuid::Uuid;

fn b64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

async fn bearer_for(world: &World, client: &reqwest::Client) -> String {
    let resp = send(client.post(world.app.url("/auth/token"))).await;
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body["access_token"].as_str().unwrap().to_string()
}

// ── #1: Unauthenticated Argon2id DoS on `wsk_` API keys ──────────────────

#[tokio::test(flavor = "multi_thread")]
async fn wsk_api_key_rate_limit_and_revocation_defense() {
    let Some(world) = world_with(
        "sec_wsk_rl",
        json!({
            "oauthRateLimit": { "maxRequests": 3, "windowSeconds": 60 }
        }),
    )
    .await
    else {
        return;
    };

    let (key_id, valid_key) =
        create_api_key(&world.app, &world.owner.api, json!(["reports:read"])).await;

    // 1. Valid key verifies and warms the `VerifiedSecrets` cache.
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(world.app.url("/whoami"))
            .header(AUTHORIZATION, format!("Bearer {valid_key}")),
    )
    .await;
    assert_eq!(status, 200);

    // 2. Subsequent requests with the SAME valid key hit the cache and do NOT
    //    consume the uncached API-key Argon2id rate limit (exceeding maxRequests=3).
    for _ in 0..5 {
        let (status, _, _) = call(
            reqwest::Client::new()
                .get(world.app.url("/whoami"))
                .header(AUTHORIZATION, format!("Bearer {valid_key}")),
        )
        .await;
        assert_eq!(status, 200);
    }

    // 3. Unauthenticated invalid `wsk_` keys hit the per-IP rate limit and
    //    get rejected with 429 + Retry-After before running Argon2id.
    let fake_key = format!("wsk_{}_{}_invalidsecret", Uuid::now_v7(), Uuid::now_v7());
    let mut saw_429 = false;
    for _ in 0..6 {
        let (status, headers, _) = call(
            reqwest::Client::new()
                .get(world.app.url("/whoami"))
                .header(AUTHORIZATION, format!("Bearer {fake_key}")),
        )
        .await;
        if status == 429 {
            assert!(headers.contains_key("retry-after"));
            saw_429 = true;
            break;
        }
        assert_eq!(status, 401);
    }
    assert!(saw_429, "invalid wsk_ flood must trigger 429 rate limit");

    // 4. Revoking the valid key immediately invalidates it (even though cached).
    let (status, _, _) = call(
        world.owner.api.delete(
            world
                .app
                .url(&format!("/organizations/current/api-keys/{key_id}")),
        ),
    )
    .await;
    assert_eq!(status, 204);
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(world.app.url("/whoami"))
            .header(AUTHORIZATION, format!("Bearer {valid_key}")),
    )
    .await;
    assert!(
        status == 401 || status == 429,
        "revoked key must never succeed, got {status}"
    );

    world.done().await;
}

// ── #2: Cross-org MFA bypass & active MFA step-up hardening ──────────────

#[tokio::test(flavor = "multi_thread")]
async fn federated_session_blocked_from_mfa_and_password_and_active_mfa_requires_second_factor() {
    let Some(world) = world("sec_mfa_fed").await else {
        return;
    };

    // Enroll and confirm TOTP on owner's direct session.
    let (status, _, enroll) = call(
        world
            .owner
            .api
            .post(world.app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(status, 200, "{enroll}");
    let secret = enroll["secret"].as_str().unwrap().to_string();
    let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
    let (status, _, confirm) = call(
        world
            .owner
            .api
            .post(world.app.url("/auth/mfa/confirm"))
            .json(&json!({ "code": code })),
    )
    .await;
    assert_eq!(status, 200, "{confirm}");
    let backup_codes: Vec<String> = confirm["backupCodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();

    // Active MFA MUST NOT be disabled or have backup codes regenerated with password alone.
    let (status, _, body) = call(
        world
            .owner
            .api
            .post(world.app.url("/auth/mfa/backup-codes"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(
        status, 400,
        "password alone must not regen backup codes: {body}"
    );
    let (status, _, body) = call(
        world
            .owner
            .api
            .post(world.app.url("/auth/mfa/disable"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(
        status, 400,
        "password alone must not disable active MFA: {body}"
    );

    // Federated session (`amr: ["fed"]`) is refused (403) on ALL MFA routes + password change.
    let session = world.newest_session().await;
    world
        .db
        .storage()
        .oidc
        .set_session_authentication(session.session_id, Utc::now(), &["fed".to_string()])
        .await
        .unwrap();

    for (path, payload) in [
        ("/auth/mfa/enroll", json!({ "password": PASSWORD })),
        ("/auth/mfa/confirm", json!({ "code": "123456" })),
        ("/auth/mfa/backup-codes", json!({ "code": backup_codes[0] })),
        ("/auth/mfa/disable", json!({ "code": backup_codes[0] })),
        (
            "/auth/password",
            json!({ "currentPassword": PASSWORD, "newPassword": "a new stronger password" }),
        ),
    ] {
        let (status, _, body) =
            call(world.owner.api.post(world.app.url(path)).json(&payload)).await;
        assert_eq!(
            status, 403,
            "federated session must be blocked on {path}: {body}"
        );
    }

    // Restoring direct sign-in allows disabling active MFA with a valid backup code.
    world
        .db
        .storage()
        .oidc
        .set_session_authentication(
            session.session_id,
            Utc::now(),
            &["pwd".to_string(), "otp".to_string()],
        )
        .await
        .unwrap();
    let (status, _, body) = call(
        world
            .owner
            .api
            .post(world.app.url("/auth/mfa/disable"))
            .json(&json!({ "code": backup_codes[0] })),
    )
    .await;
    assert_eq!(status, 204, "{body}");

    world.done().await;
}

// ── #3: Brute-force lockout bypass via switch/leave/invite ───────────────

#[tokio::test(flavor = "multi_thread")]
async fn locked_account_blocked_from_switch_leave_and_invite_bypass() {
    let Some(world) = world("sec_lock_bypass").await else {
        return;
    };

    let alice = signup(&world.app, "alice@example.com", "OrgA").await;
    let bob = signup(&world.app, "bob@example.com", "OrgB").await;
    let carol = signup(&world.app, "carol@example.com", "OrgC").await;

    let alice_id: Uuid = alice.user_id.parse().unwrap();
    let org_b: Uuid = bob.org.parse().unwrap();
    world
        .db
        .storage()
        .orgs
        .add_member(org_b, alice_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Invite Alice into OrgC before locking her account.
    let (status, _, invite) = call(
        carol
            .api
            .post(world.app.url("/organizations/current/invitations"))
            .json(&json!({ "email": "alice@example.com", "role": "member" })),
    )
    .await;
    assert_eq!(status, 201, "{invite}");
    let invite_token = invite["token"].as_str().unwrap().to_string();

    // Trigger deployment lockout on Alice via wrong password attempts.
    for _ in 0..8 {
        let _ = call(
            reqwest::Client::new()
                .post(world.app.url("/auth/login"))
                .json(&json!({ "email": "alice@example.com", "password": "wrong password!" })),
        )
        .await;
    }

    // 1. `switch-organization` to OrgB MUST be blocked with 429.
    let (status, _, body) = call(
        alice
            .api
            .post(world.app.url("/auth/switch-organization"))
            .json(&json!({ "organizationId": org_b })),
    )
    .await;
    assert_eq!(status, 429, "locked user must not switch orgs: {body}");

    // 2. `accept_invitation` to OrgC while signed in MUST be blocked with 429.
    let (status, _, body) = call(
        alice
            .api
            .post(
                world
                    .app
                    .url(&format!("/invitations/{invite_token}/accept")),
            )
            .json(&json!({})),
    )
    .await;
    assert_eq!(
        status, 429,
        "locked user must not accept invitation: {body}"
    );

    // 3. `leave_organization`: create a second owner in OrgA so Alice can leave,
    //    then verify leaving signs her out (204) instead of falling back into locked OrgB (200).
    let (_, _) = add_member(&world.app, &alice.api, "coowner@example.com", "admin").await;
    let org_a: Uuid = alice.org.parse().unwrap();
    let coowner = world
        .db
        .storage()
        .orgs
        .get_user_by_email("coowner@example.com")
        .await
        .unwrap();
    world
        .db
        .storage()
        .orgs
        .change_member_role(org_a, coowner.user_id, Role::Owner)
        .await
        .unwrap();
    let (status, _, body) = call(
        alice
            .api
            .post(world.app.url("/organizations/current/leave")),
    )
    .await;
    assert_eq!(
        status, 204,
        "leaving must sign out rather than fall back to a locked org: {body}"
    );

    world.done().await;
}

// ── #4: X-Forwarded-For obs-text IP spoofing defense ─────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn x_forwarded_for_obs_text_cannot_spoof_client_ip_or_bypass_rate_limit() {
    let Some(world) = world_with(
        "sec_xff_obstext",
        json!({
            "trustedProxies": ["127.0.0.0/8"],
            "rateLimit": { "maxRequests": 2, "windowSeconds": 60 }
        }),
    )
    .await
    else {
        return;
    };

    // Send requests from trusted loopback peer with obs-text bytes prefixed
    // before the real proxy-appended IP `203.0.113.9`.
    let raw_xff = HeaderValue::from_bytes(b"\x80\xff, 203.0.113.9").unwrap();
    let client = reqwest::Client::new();
    for attempt in 0..3 {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", raw_xff.clone());
        let (status, _, _) = call(
            client
                .post(world.app.url("/auth/login"))
                .headers(headers)
                .json(&json!({ "email": "nobody@example.com", "password": "wrong password!" })),
        )
        .await;
        if attempt < 2 {
            assert_eq!(status, 401);
        } else {
            assert_eq!(
                status, 429,
                "obs-text in X-Forwarded-For must not drop the header and bypass rate limiting"
            );
        }
    }

    // A different real client IP (`203.0.113.10`) behind the same trusted proxy
    // has its own rate-limit bucket and is NOT affected by `203.0.113.9`.
    let mut other_headers = HeaderMap::new();
    other_headers.insert(
        "x-forwarded-for",
        HeaderValue::from_bytes(b"\x80, 203.0.113.10").unwrap(),
    );
    let (status, _, _) = call(
        client
            .post(world.app.url("/auth/login"))
            .headers(other_headers)
            .json(&json!({ "email": "nobody@example.com", "password": "wrong password!" })),
    )
    .await;
    assert_eq!(status, 401);

    world.done().await;
}

// ── #5: Outbound fetch amplification / JAR force-refetch restriction ─────

struct CountingJwksFetcher {
    jwks_body: Vec<u8>,
    hits: AtomicUsize,
}

#[async_trait]
impl Fetcher for CountingJwksFetcher {
    async fn get(&self, _url: &str, _limits: FetchLimits) -> Result<FetchedResponse, FetchError> {
        self.hits.fetch_add(1, Ordering::SeqCst);
        Ok(FetchedResponse {
            status: 200,
            content_type: Some("application/json".into()),
            cache_control: Some("max-age=600".into()),
            body: self.jwks_body.clone(),
        })
    }

    async fn check_url(&self, _url: &str) -> Result<(), FetchError> {
        Ok(())
    }

    async fn get_with_bearer(
        &self,
        _url: &str,
        _bearer: &str,
        _limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError> {
        Err(FetchError::Transport)
    }

    async fn post_form(
        &self,
        _url: &str,
        _form: &[(String, String)],
        _basic_auth: Option<(&str, &str)>,
        _limits: FetchLimits,
    ) -> Result<FetchedResponse, FetchError> {
        Err(FetchError::Transport)
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn jar_parse_or_claims_error_does_not_force_refetch_jwks() {
    let Some(db) = database("sec_jar_refetch").await else {
        return;
    };
    let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let jwks = json!({ "keys": [key.public_jwk("jar-k1").unwrap()] });
    let fetcher = Arc::new(CountingJwksFetcher {
        jwks_body: serde_json::to_vec(&jwks).unwrap(),
        hits: AtomicUsize::new(0),
    });

    let app = spawn_with_fetcher(&db, json!({}), fetcher.clone()).await;
    let world = world_on(app, db.pool(), db).await;

    // Create an OAuth client with remote `jwks_uri`.
    let (status, _, created) = call(
        world
            .owner
            .api
            .post(
                world
                    .app
                    .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
            )
            .json(&json!({
                "client_name": "JAR Client",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "private_key_jwt",
                "jwks_uri": "https://jar-client.example.test/jwks.json",
                "grant_types": ["authorization_code"]
            })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let client_id = created["clientId"].as_str().unwrap();

    // Send a validly signed BUT expired request object (claims error, NOT a key mismatch).
    let expired_jar = key
        .sign(
            &json!({ "kid": "jar-k1", "typ": "oauth-authz-req+jwt" }),
            &json!({
                "client_id": client_id,
                "iss": client_id,
                "aud": world.app.base,
                "redirect_uri": REDIRECT,
                "response_type": "code",
                "scope": "openid",
                "exp": (Utc::now() - Duration::hours(1)).timestamp(),
            }),
        )
        .unwrap();
    let url = format!(
        "{}/oauth/authorize?client_id={client_id}&request={expired_jar}",
        world.app.base
    );
    let resp = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_redirection() || resp.status().is_client_error());
    // Must have fetched JWKS AT MOST ONCE (never retried with force=true on expired claims).
    assert_eq!(
        fetcher.hits.load(Ordering::SeqCst),
        1,
        "expired JAR claims must not trigger a forced JWKS refetch"
    );

    world.done().await;
}

// ── #6: VerifiedSecrets cache eviction & rotation defense ────────────────

#[tokio::test(flavor = "multi_thread")]
async fn wrong_oauth_client_secret_does_not_evict_verified_cache_and_rotation_invalidates() {
    let Some(world) = world("sec_secret_cache").await else {
        return;
    };

    let (status, _, created) = call(
        world
            .owner
            .api
            .post(
                world
                    .app
                    .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
            )
            .json(&json!({
                "client_name": "Confidential Svc",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "token_endpoint_auth_method": "client_secret_basic",
                "scope": "reports:read"
            })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let cid = created["clientId"].as_str().unwrap().to_string();
    let secret = created["clientSecret"].as_str().unwrap().to_string();

    // Warm the cache.
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .basic_auth(&cid, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200);

    // Wrong secrets are rejected with 401 and do not break valid auth.
    for _ in 0..3 {
        let (status, _, _) = call(
            reqwest::Client::new()
                .post(world.app.url("/oauth/token"))
                .basic_auth(&cid, Some("wrong-secret"))
                .form(&[("grant_type", "client_credentials")]),
        )
        .await;
        assert_eq!(status, 401);
    }

    // Valid secret still works cleanly.
    let (status, _, _) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .basic_auth(&cid, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200);

    // Explicit rotation immediately invalidates the old secret.
    let (status, _, rotated) = call(world.owner.api.post(world.app.url(&format!(
        "/admin/organizations/{}/clients/{cid}/rotate-secret",
        world.owner.org
    ))))
    .await;
    assert_eq!(status, 200, "{rotated}");
    let new_secret = rotated["clientSecret"].as_str().unwrap().to_string();

    let (status, _, _) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .basic_auth(&cid, Some(&secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(
        status, 401,
        "old secret must fail immediately after rotation"
    );

    let (status, _, _) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .basic_auth(&cid, Some(&new_secret))
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 200);

    world.done().await;
}

// ── #7: CIMD respects allow_public_clients = false ───────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn cimd_respects_allow_public_clients_false_policy() {
    let Some(db) = database("sec_cimd_policy").await else {
        return;
    };
    let cimd_id = "https://public-cimd.example.test/client.json";
    let doc = json!({
        "client_id": cimd_id,
        "client_name": "Public CIMD",
        "redirect_uris": ["https://public-cimd.example.test/cb"],
        "grant_types": ["authorization_code"]
    });
    let fetcher = Arc::new(CountingJwksFetcher {
        jwks_body: serde_json::to_vec(&doc).unwrap(),
        hits: AtomicUsize::new(0),
    });
    let app = spawn_with_fetcher(
        &db,
        json!({
            "clients": {
                "registration": { "allowPublicClients": false },
                "metadataDocuments": { "enabled": true }
            }
        }),
        fetcher,
    )
    .await;
    let world = world_on(app, db.pool(), db).await;

    let req = Authorize::new(cimd_id, "https://public-cimd.example.test/cb");
    let resp = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
        .get(req.url(&world.app.base))
        .send()
        .await
        .unwrap();
    // Public CIMD client must be refused (400 error page, NOT redirected to login).
    assert_eq!(resp.status().as_u16(), 400);

    world.done().await;
}

// ── #8: TimeoutLayer & telemetry::middleware wrap keycloak::wrap ─────────

#[tokio::test(flavor = "multi_thread")]
async fn keycloak_realm_routes_observe_telemetry_and_security_headers() {
    let Some(world) = world("sec_kc_mw").await else {
        return;
    };

    for path in [
        "/realms/acme",
        "/realms/acme/.well-known/openid-configuration",
        "/realms/does-not-exist",
    ] {
        let resp = reqwest::Client::new()
            .get(world.app.url(path))
            .send()
            .await
            .unwrap();
        assert!(
            resp.headers().contains_key("x-request-id"),
            "{path} must carry X-Request-Id from outer telemetry middleware"
        );
        assert_eq!(
            resp.headers()
                .get("x-content-type-options")
                .and_then(|v| v.to_str().ok()),
            Some("nosniff"),
            "{path} must carry X-Content-Type-Options: nosniff"
        );
    }

    let rendered = world.app.state.metrics().render();
    assert!(
        rendered.contains("route=\"/realms/{realm}\""),
        "expected bounded /realms/{{realm}} metric label in:\n{rendered}"
    );
    assert!(
        !rendered.contains("does-not-exist") && !rendered.contains("\"acme\""),
        "realm slugs must never leak into Prometheus metric labels:\n{rendered}"
    );

    world.done().await;
}

// ── #9: Public clients blocked from RFC 7523 jwt-bearer grant ────────────

#[tokio::test(flavor = "multi_thread")]
async fn public_client_rejected_for_jwt_bearer_grant() {
    let Some(world) = world("sec_jwt_bearer_pub").await else {
        return;
    };

    // Registration MUST reject `token_endpoint_auth_method: "none"` with `jwt-bearer`.
    let (status, _, body) = call(
        world
            .owner
            .api
            .post(
                world
                    .app
                    .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
            )
            .json(&json!({
                "client_name": "Public JwtBearer",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code", "urn:ietf:params:oauth:grant-type:jwt-bearer"]
            })),
    )
    .await;
    assert_eq!(
        status, 400,
        "public client with jwt-bearer must be refused: {body}"
    );

    // Even a valid public client cannot call `jwt-bearer` at `/oauth/token`.
    let (status, _, pub_client) = call(
        world
            .owner
            .api
            .post(
                world
                    .app
                    .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
            )
            .json(&json!({
                "client_name": "Plain Public",
                "redirect_uris": [REDIRECT],
                "token_endpoint_auth_method": "none",
                "grant_types": ["authorization_code"]
            })),
    )
    .await;
    assert_eq!(status, 201, "{pub_client}");
    let cid = pub_client["clientId"].as_str().unwrap();

    let (status, _, body) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
                ("client_id", cid),
                ("assertion", "a.b.c"),
            ]),
    )
    .await;
    assert_eq!(status, 400);
    assert_eq!(body["error"], "unauthorized_client");

    world.done().await;
}

// ── #10: PUT /clients/{id} & rotate-secret blocked for AI Agent clients ──

#[tokio::test(flavor = "multi_thread")]
async fn admin_client_update_and_rotate_secret_rejected_for_ai_agent_client() {
    let Some(world) = world("sec_agent_client_guard").await else {
        return;
    };

    let key = DpopKey::generate();
    let agent = create_agent(&world.app, &world.owner.api, &key, json!({})).await;
    let agent_cid = agent["clientId"].as_str().unwrap();

    // Attempt to overwrite agent's OAuth client via PUT /admin/organizations/{org}/clients/{cid}.
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(world.app.url(&format!(
                "/admin/organizations/{}/clients/{agent_cid}",
                world.owner.org
            )))
            .json(&json!({
                "client_name": "Downgraded Agent",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "token_endpoint_auth_method": "client_secret_basic"
            })),
    )
    .await;
    assert_eq!(
        status, 400,
        "PUT on AI agent OAuth client must be refused: {body}"
    );

    // Attempt to rotate secret on agent's OAuth client.
    let (status, _, body) = call(world.owner.api.post(world.app.url(&format!(
        "/admin/organizations/{}/clients/{agent_cid}/rotate-secret",
        world.owner.org
    ))))
    .await;
    assert_eq!(
        status, 400,
        "rotate-secret on AI agent OAuth client must be refused: {body}"
    );

    world.done().await;
}

// ── #11: Multiple Authorization headers & uniform client auth errors ─────

#[tokio::test(flavor = "multi_thread")]
async fn multiple_authorization_headers_rejected_and_uniform_client_auth_failure() {
    let Some(world) = world("sec_multi_auth").await else {
        return;
    };

    // 1. Multiple Authorization headers on `/auth/me` -> 400.
    let mut dup = HeaderMap::new();
    dup.append(AUTHORIZATION, HeaderValue::from_static("Bearer a"));
    dup.append(AUTHORIZATION, HeaderValue::from_static("Bearer b"));
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(world.app.url("/auth/me"))
            .headers(dup.clone()),
    )
    .await;
    assert_eq!(status, 400);

    // 2. Multiple Authorization headers on `/oauth/token` -> 400 invalid_request.
    let mut dup_basic = HeaderMap::new();
    dup_basic.append(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("web:web-secret"))).unwrap(),
    );
    dup_basic.append(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Basic {}", STANDARD.encode("other:secret"))).unwrap(),
    );
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .headers(dup_basic)
            .form(&[("grant_type", "client_credentials")]),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"] == "invalid_request"
            || body["error"]
                .as_str()
                .is_some_and(|e| e.contains("multiple Authorization")),
        "unexpected error body: {body}"
    );

    // 3. Multiple Authorization headers on `/oauth/register` -> 400.
    let (status, _, body) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/register"))
            .headers(dup)
            .json(&json!({ "redirect_uris": [REDIRECT] })),
    )
    .await;
    assert_eq!(status, 400, "{body}");
    assert!(
        body["error"] == "invalid_request"
            || body["error"]
                .as_str()
                .is_some_and(|e| e.contains("multiple Authorization")),
        "unexpected error body: {body}"
    );

    // 4. Confidential client with `client_secret_basic` called via `client_secret_post`
    //    must return uniform error description (no method oracle).
    let (status, _, created) = call(
        world
            .owner
            .api
            .post(
                world
                    .app
                    .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
            )
            .json(&json!({
                "client_name": "Basic Only",
                "grant_types": ["client_credentials"],
                "response_types": [],
                "token_endpoint_auth_method": "client_secret_basic"
            })),
    )
    .await;
    assert_eq!(status, 201, "{created}");
    let cid = created["clientId"].as_str().unwrap();
    let secret = created["clientSecret"].as_str().unwrap();

    let (status, _, wrong_method_body) = call(
        reqwest::Client::new()
            .post(world.app.url("/oauth/token"))
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", cid),
                ("client_secret", secret),
            ]),
    )
    .await;
    assert_eq!(status, 401);
    assert_eq!(
        wrong_method_body["error_description"],
        "client authentication failed"
    );

    world.done().await;
}

// ── #12: partialImport IdP vouching escalation blocked for Access::Limited ─

#[tokio::test(flavor = "multi_thread")]
async fn partial_import_blocks_idp_vouching_escalation_for_limited_admin() {
    let Some(world) = world("sec_partial_vouch").await else {
        return;
    };

    // Owner creates an existing IdP `corp-idp` via partialImport.
    let initial = json!({
        "ifResourceExists": "SKIP",
        "identityProviders": [{
            "alias": "corp-idp",
            "providerId": "oidc",
            "enabled": true,
            "trustEmail": false,
            "config": {
                "clientId": "acme",
                "clientSecret": "secret-1",
                "issuer": "https://idp.example.test",
                "authorizationUrl": "https://idp.example.test/auth",
                "tokenUrl": "https://idp.example.test/token",
                "jwksUrl": "https://idp.example.test/keys",
                "useJwksUrl": "true"
            }
        }]
    });
    let resp = world.admin(Method::POST, "/partialImport", initial).await;
    assert_eq!(resp.status, 200, "{}", resp.text);

    // Create a non-admin member granted ALL `realm-management` roles (`Access::Limited` with covers_all).
    let (limited_client, limited_me) = add_member(
        &world.app,
        &world.owner.api,
        "limited@example.com",
        "member",
    )
    .await;
    let limited_uid: Uuid = limited_me["user"]["userId"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();
    let org_id: Uuid = world.owner.org.parse().unwrap();
    let kc = world.db.storage().keycloak.unwrap();
    kc.seed_realm_management(org_id).await.unwrap();
    let all_roles: Vec<Uuid> = AdminRole::ALL.iter().map(|r| r.id(org_id)).collect();
    for role_id in all_roles {
        kc.set_role_mapping(org_id, RoleHolder::User(limited_uid), role_id, true)
            .await
            .unwrap();
    }
    let limited_jwt = bearer_for(&world, &limited_client).await;
    let limited_api = bearer(&limited_jwt);

    // Attack 1: `Access::Limited` tries to add a NEW IdP with `trustEmail: true` via partialImport.
    let add_trust = json!({
        "ifResourceExists": "FAIL",
        "identityProviders": [{
            "alias": "evil-idp",
            "providerId": "oidc",
            "enabled": true,
            "trustEmail": true,
            "config": {
                "clientId": "evil",
                "clientSecret": "evil-secret",
                "issuer": "https://evil-idp.example.test",
                "authorizationUrl": "https://evil-idp.example.test/auth",
                "tokenUrl": "https://evil-idp.example.test/token",
                "jwksUrl": "https://evil-idp.example.test/keys",
                "useJwksUrl": "true"
            }
        }]
    });
    let resp = send(
        limited_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&add_trust),
    )
    .await;
    assert_eq!(
        resp.status, 403,
        "limited admin must be blocked from creating trustEmail IdP via partialImport: {}",
        resp.text
    );

    // Attack 2: `Access::Limited` tries to OVERWRITE existing `corp-idp` via partialImport.
    let overwrite_existing = json!({
        "ifResourceExists": "OVERWRITE",
        "identityProviders": [{
            "alias": "corp-idp",
            "providerId": "oidc",
            "enabled": true,
            "trustEmail": false,
            "config": {
                "clientId": "hijacked",
                "clientSecret": "hijacked-secret",
                "issuer": "https://evil-idp.example.test",
                "authorizationUrl": "https://evil-idp.example.test/auth",
                "tokenUrl": "https://evil-idp.example.test/token",
                "jwksUrl": "https://evil-idp.example.test/keys",
                "useJwksUrl": "true"
            }
        }]
    });
    let resp = send(
        limited_api
            .post(world.app.url("/admin/realms/acme/partialImport"))
            .json(&overwrite_existing),
    )
    .await;
    assert_eq!(
        resp.status, 403,
        "limited admin must be blocked from overwriting existing IdP via partialImport: {}",
        resp.text
    );

    world.done().await;
}

// ── #13: Non-operator blocked from modifying all_organizations service account ─

#[tokio::test(flavor = "multi_thread")]
async fn non_operator_realm_admin_blocked_from_modifying_all_organizations_service_account() {
    let Some(world) = world("sec_all_orgs_sa").await else {
        return;
    };

    // Operator creates a service-account client in `acme` and marks it `allOrganizations: true`.
    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "global-svc",
                "secret": "global-svc-secret",
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let client_uuid = created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Look up Hekatekey client_id and set `allOrganizations: true` as operator.
    let kc = world.db.storage().keycloak.unwrap();
    let org_id: Uuid = world.owner.org.parse().unwrap();
    let hk_cid = kc
        .hekatekey_client_id(org_id, "global-svc")
        .await
        .unwrap()
        .unwrap();
    let (status, _, body) = call(
        world
            .owner
            .api
            .put(
                world
                    .app
                    .url(&format!("/admin/oauth-clients/{hk_cid}/policy")),
            )
            .json(&json!({ "allOrganizations": true })),
    )
    .await;
    assert_eq!(status, 200, "{body}");

    // Read the service account user ID.
    let sa = world
        .admin(
            Method::GET,
            &format!("/clients/{client_uuid}/service-account-user"),
            Value::Null,
        )
        .await;
    assert_eq!(sa.status, 200, "{}", sa.text);
    let sa_id = sa.body["id"].as_str().unwrap().to_string();

    // Add a non-operator realm admin to `acme`.
    let (realm_admin_client, _) = add_member(
        &world.app,
        &world.owner.api,
        "realmadmin@example.com",
        "admin",
    )
    .await;
    let realm_admin_jwt = bearer_for(&world, &realm_admin_client).await;
    let realm_admin_api = bearer(&realm_admin_jwt);

    // Non-operator realm admin MUST receive 403 when trying to disable the service account.
    let resp = send(
        realm_admin_api
            .put(world.app.url(&format!("/admin/realms/acme/users/{sa_id}")))
            .json(&json!({ "enabled": false })),
    )
    .await;
    assert_eq!(
        resp.status, 403,
        "non-operator must not disable all_organizations service account: {}",
        resp.text
    );

    // Non-operator realm admin MUST receive 403 when trying to delete the service account.
    let resp =
        send(realm_admin_api.delete(world.app.url(&format!("/admin/realms/acme/users/{sa_id}"))))
            .await;
    assert_eq!(
        resp.status, 403,
        "non-operator must not delete all_organizations service account: {}",
        resp.text
    );

    // Verify the service account is STILL enabled and can mint tokens.
    let tok = world
        .token_as(
            Some(("global-svc", "global-svc-secret")),
            &[("grant_type", "client_credentials")],
        )
        .await;
    assert_eq!(tok.status, 200, "{}", tok.text);

    world.done().await;
}

// ── #14: Keycloak OIDC duplicate token param, pagination cap, may_act ────

#[tokio::test(flavor = "multi_thread")]
async fn keycloak_oidc_duplicate_token_rejected_admin_pagination_capped_and_may_act_blocked() {
    let Some(world) = world("sec_kc_oidc_admin").await else {
        return;
    };

    // 1. Duplicate `token` param on Keycloak introspect -> 400 invalid_request.
    let resp = send(
        reqwest::Client::new()
            .post(
                world
                    .app
                    .url("/realms/acme/protocol/openid-connect/token/introspect"),
            )
            .basic_auth("web", Some("web-secret"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("token=first&token=second"),
    )
    .await;
    assert_eq!(resp.status, 400, "{}", resp.text);
    assert_eq!(resp.body["error"], "invalid_request");

    // 2. Duplicate `refresh_token` param on Keycloak token -> 400 invalid_request.
    let resp = send(
        reqwest::Client::new()
            .post(world.app.url("/realms/acme/protocol/openid-connect/token"))
            .basic_auth("web", Some("web-secret"))
            .header("content-type", "application/x-www-form-urlencoded")
            .body("grant_type=refresh_token&refresh_token=a&refresh_token=b"),
    )
    .await;
    assert_eq!(resp.status, 400, "{}", resp.text);
    assert_eq!(resp.body["error"], "invalid_request");

    // 3. Negative pagination `max=-1` on events and users works cleanly (capped at MAX_PAGE).
    let ev = world
        .admin(Method::GET, "/events?max=-1", Value::Null)
        .await;
    assert_eq!(ev.status, 200, "{}", ev.text);
    assert!(ev.body.as_array().unwrap().len() <= 1000);
    let us = world.admin(Method::GET, "/users?max=-1", Value::Null).await;
    assert_eq!(us.status, 200, "{}", us.text);
    assert!(us.body.as_array().unwrap().len() <= 1000);

    // 4. Token carrying `may_act` MUST be rejected (403) by Keycloak Admin API.
    let org_id: Uuid = world.owner.org.parse().unwrap();
    let user_id: Uuid = world.owner.user_id.parse().unwrap();
    let session = world.newest_session().await;
    let may_act_jwt = mint_user_token_with_may_act(
        &world.app,
        org_id,
        user_id,
        session.session_id,
        &["realm-admin", "reports:read"],
        Uuid::now_v7(),
    )
    .await;
    let resp = send(bearer(&may_act_jwt).get(world.app.url("/admin/realms/acme"))).await;
    assert_eq!(
        resp.status, 403,
        "token carrying may_act must be blocked from Admin API: {}",
        resp.text
    );

    world.done().await;
}

// ── #16b: PKCE downgrade / missing / wrong verifier / plain rejected ─────

#[tokio::test(flavor = "multi_thread")]
async fn pkce_downgrade_missing_wrong_verifier_and_plain_rejected() {
    let Some(world) = world("sec_pkce").await else {
        return;
    };

    // 1. `code_challenge_method=plain` MUST be rejected at authorization endpoint (OAuth 2.1).
    let challenge = "a".repeat(43);
    let plain_req = Authorize::new("web", REDIRECT)
        .set("code_challenge", &challenge)
        .set("code_challenge_method", "plain");
    let plain_url = plain_req
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let browser = Browser::new(&world.app);
    let landing = browser.open(&plain_url).await;
    assert_eq!(
        landing.param("error").as_deref(),
        Some("invalid_request"),
        "PKCE plain must be rejected: {landing:?}"
    );

    // 2. Valid S256 authorization code obtained cleanly.
    let browser = Browser::new(&world.app);
    let (login, req) = world.authorize(&browser, "openid").await;
    let landing = browser
        .login(&login.page(), "owner@example.com", PASSWORD)
        .await;
    let code = landing.param("code").expect("authorization code");

    // 3. Missing `code_verifier` -> 400 invalid_grant.
    let missing = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
        ])
        .await;
    assert_eq!(missing.status, 400, "{}", missing.text);

    // 4. Wrong `code_verifier` -> 400 invalid_grant (also burns/refuses code).
    let wrong_verifier = "b".repeat(64);
    let wrong = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", &wrong_verifier),
        ])
        .await;
    assert_eq!(wrong.status, 400, "{}", wrong.text);

    // 5. Re-using the same code even with the right verifier fails (code replay protection).
    let replay = world
        .token(&[
            ("grant_type", "authorization_code"),
            ("code", &code),
            ("redirect_uri", REDIRECT),
            ("code_verifier", req.verifier.as_deref().unwrap()),
        ])
        .await;
    assert_eq!(replay.status, 400, "{}", replay.text);

    world.done().await;
}

// ── #16b: Redirect URI open-redirect / traversal / fragment / userinfo ───

#[tokio::test(flavor = "multi_thread")]
async fn redirect_uri_open_redirect_traversal_fragment_userinfo_rejected() {
    let Some(world) = world("sec_redirect_uri").await else {
        return;
    };

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    for bad_uri in [
        "https://evil.example.test/callback",
        "https://app.example.test/callback/../../evil",
        "https://app.example.test/callback#fragment",
        "https://app.example.test@evil.example.test/callback",
        "javascript:alert(1)",
        "https://app.example.test/callback?extra=1",
    ] {
        let req = Authorize::new("web", bad_uri);
        let url = req
            .url(&world.app.url("/realms/acme"))
            .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
        let resp = client.get(&url).send().await.unwrap();
        // RFC 6749 §4.1.2.1: NEVER redirect back to an untrusted redirect_uri!
        assert!(
            !resp.status().is_redirection(),
            "must NOT redirect for untrusted redirect_uri {bad_uri}: status {}",
            resp.status()
        );
        assert_eq!(resp.status().as_u16(), 400, "bad_uri={bad_uri}");
    }

    world.done().await;
}

// ── #16b: alg:none & HS256-with-public-key confusion against HTTP endpoints ─

#[tokio::test(flavor = "multi_thread")]
async fn alg_none_and_hs256_public_key_confusion_rejected_across_endpoints() {
    let Some(world) = world("sec_jwt_confusion").await else {
        return;
    };

    // Fetch the server's JWKS to obtain its real public key.
    let (_, _, jwks) =
        call(reqwest::Client::new().get(world.app.url("/.well-known/jwks.json"))).await;
    let first_key = &jwks["keys"][0];
    let kid = first_key["kid"].as_str().unwrap();
    let pub_material = first_key
        .get("pub")
        .or_else(|| first_key.get("n"))
        .or_else(|| first_key.get("x"))
        .and_then(Value::as_str)
        .unwrap();

    let payload = json!({
        "iss": world.app.base,
        "sub": world.owner.user_id,
        "org_id": world.owner.org,
        "aud": world.app.base,
        "exp": (Utc::now() + Duration::hours(1)).timestamp(),
        "iat": Utc::now().timestamp(),
        "jti": Uuid::now_v7().to_string(),
        "client_id": "web",
        "kind": "user",
        "role": "owner",
        "scope": "openid realm-admin reports:read"
    });
    let payload_b64 = b64url(&serde_json::to_vec(&payload).unwrap());

    // Forged 1: `alg: "none"`.
    let none_hdr =
        b64url(&serde_json::to_vec(&json!({ "alg": "none", "typ": "JWT", "kid": kid })).unwrap());
    let alg_none_token = format!("{none_hdr}.{payload_b64}.");

    // Forged 2: `alg: "HS256"` signed with the server's public key bytes as HMAC secret.
    let hs_hdr =
        b64url(&serde_json::to_vec(&json!({ "alg": "HS256", "typ": "JWT", "kid": kid })).unwrap());
    let hs_input = format!("{hs_hdr}.{payload_b64}");
    let hmac_key = hmac::Key::new(hmac::HMAC_SHA256, pub_material.as_bytes());
    let sig = hmac::sign(&hmac_key, hs_input.as_bytes());
    let hs256_token = format!("{hs_input}.{}", b64url(sig.as_ref()));

    for (label, forged) in [
        ("alg:none", &alg_none_token),
        ("HS256-pubkey", &hs256_token),
    ] {
        for path in ["/auth/me", "/oauth/userinfo", "/admin/realms/acme"] {
            let (status, _, _) = call(
                reqwest::Client::new()
                    .get(world.app.url(path))
                    .header(AUTHORIZATION, format!("Bearer {forged}")),
            )
            .await;
            assert_eq!(status, 401, "{label} must be 401 on {path}");
        }

        // Introspection MUST report `active: false`.
        let introspect = send(
            reqwest::Client::new()
                .post(
                    world
                        .app
                        .url("/realms/acme/protocol/openid-connect/token/introspect"),
                )
                .basic_auth("web", Some("web-secret"))
                .form(&[("token", forged.as_str())]),
        )
        .await;
        assert_eq!(introspect.status, 200, "{}", introspect.text);
        assert_eq!(
            introspect.body["active"],
            json!(false),
            "{label} must introspect as inactive"
        );
    }

    world.done().await;
}

// ── #16b: Cross-realm & cross-org IDOR blocked ───────────────────────────

#[tokio::test(flavor = "multi_thread")]
async fn cross_realm_and_cross_org_idor_blocked() {
    let Some(world) = world("sec_cross_idor").await else {
        return;
    };

    // Create a second independent org/realm `beta` owned by a non-operator user.
    let beta = signup(&world.app, "beta-owner@example.com", "Beta").await;
    let slug = send(
        beta.api
            .put(world.app.url("/organizations/current/slug"))
            .json(&json!({ "slug": "beta" })),
    )
    .await;
    assert_eq!(slug.status, 200, "{}", slug.text);
    let beta_jwt = bearer_for(&world, &beta.api).await;
    let beta_api = bearer(&beta_jwt);

    // Beta's owner MUST get 404 (not 200, not 403) when accessing `acme`'s realm, users, clients, or org clients.
    for kc_path in [
        "/admin/realms/acme",
        "/admin/realms/acme/users",
        "/admin/realms/acme/clients",
        &format!("/admin/realms/acme/clients/{}", world.client),
    ] {
        let resp = send(beta_api.get(world.app.url(kc_path))).await;
        assert_eq!(
            resp.status, 404,
            "beta must not see {kc_path}: {}",
            resp.text
        );
    }

    let (status, _, _) = call(
        beta.api.get(
            world
                .app
                .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
        ),
    )
    .await;
    assert_eq!(status, 404, "cross-org client listing must be 404");

    world.done().await;
}

// ── #16b: AI Agent scope widening, kill switch & Admin API blocked ───────

#[tokio::test(flavor = "multi_thread")]
async fn ai_agent_scope_widening_kill_switch_and_admin_api_blocked() {
    let Some(world) = world("sec_agent_esc").await else {
        return;
    };

    let key = DpopKey::generate();
    let agent = create_agent(
        &world.app,
        &world.owner.api,
        &key,
        json!({ "scopes": ["reports:read"] }),
    )
    .await;
    let agent_id = agent["agentId"].as_str().unwrap().to_string();
    let agent_cid = agent["clientId"].as_str().unwrap().to_string();

    // 1. Agent obtains its own DPoP-bound token for `reports:read`.
    let token_url = world.app.url("/oauth/token");
    let proof = key.proof("POST", &token_url, None, None);
    let (status, _, tok) = call(
        reqwest::Client::new()
            .post(&token_url)
            .header("DPoP", proof)
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "reports:read"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &key.assertion(&agent_cid, &token_url)),
            ]),
    )
    .await;
    assert_eq!(status, 200, "{tok}");
    let agent_token = tok["access_token"].as_str().unwrap().to_string();

    // 2. Agent token MUST be rejected (403) on Keycloak Admin API.
    let admin_url = world.app.url("/admin/realms/acme");
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(&admin_url)
            .header(AUTHORIZATION, format!("DPoP {agent_token}"))
            .header(
                "DPoP",
                key.proof("GET", &admin_url, Some(&agent_token), None),
            ),
    )
    .await;
    assert_eq!(status, 403, "agent must never access Admin API");

    // 3. Agent attempting to widen scopes to `reports:write` in RFC 8693 token exchange MUST fail (400).
    let owner_token = bearer_for(&world, &world.owner.api).await;
    let (status, _, exch) = call(
        reqwest::Client::new()
            .post(&token_url)
            .header("DPoP", key.proof("POST", &token_url, None, None))
            .form(&[
                (
                    "grant_type",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                ),
                ("subject_token", &owner_token),
                (
                    "subject_token_type",
                    "urn:ietf:params:oauth:token-type:access_token",
                ),
                ("scope", "reports:read reports:write"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &key.assertion(&agent_cid, &token_url)),
            ]),
    )
    .await;
    assert_eq!(
        status, 400,
        "agent must not widen scopes beyond ceiling: {exch}"
    );
    assert_eq!(exch["error"], "invalid_scope");

    // 4. Kill switch: disabling the agent immediately blocks new token issuance AND revokes existing tokens.
    let (status, _, _) = call(
        world.owner.api.post(
            world
                .app
                .url(&format!("/organizations/current/agents/{agent_id}/disable")),
        ),
    )
    .await;
    assert_eq!(status, 200);

    let whoami_url = world.app.url("/whoami");
    let (status, _, _) = call(
        reqwest::Client::new()
            .get(&whoami_url)
            .header(AUTHORIZATION, format!("DPoP {agent_token}"))
            .header(
                "DPoP",
                key.proof("GET", &whoami_url, Some(&agent_token), None),
            ),
    )
    .await;
    assert_eq!(
        status, 401,
        "disabled agent's token must be revoked immediately"
    );

    let (status, _, _) = call(
        reqwest::Client::new()
            .post(&token_url)
            .header("DPoP", key.proof("POST", &token_url, None, None))
            .form(&[
                ("grant_type", "client_credentials"),
                ("scope", "reports:read"),
                (
                    "client_assertion_type",
                    "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                ),
                ("client_assertion", &key.assertion(&agent_cid, &token_url)),
            ]),
    )
    .await;
    assert!(
        status == 400 || status == 401,
        "disabled agent must not obtain new tokens, got {status}"
    );

    world.done().await;
}

// ── #16b: SAML XXE / DOCTYPE / Signature Wrapping / Invalid Recipient ────

#[tokio::test(flavor = "multi_thread")]
async fn saml_xxe_doctype_signature_wrapping_and_invalid_recipient_rejected() {
    let Some(world) = world("sec_saml_xml").await else {
        return;
    };

    let idp_key = saml_signer("evil-idp.example.test");
    let (status, _, created) = call(
        world
            .owner
            .api
            .post(world.app.url("/organizations/current/saml/providers"))
            .json(&json!({
                "alias": "corp-saml",
                "displayName": "Corp SAML",
                "entityId": "https://corp-saml.example.test/idp",
                "ssoUrl": "https://corp-saml.example.test/sso",
                "x509CertsPem": [idp_key.cert_pem()],
                "allowIdpInitiated": true,
                "wantAssertionsSigned": true
            })),
    )
    .await;
    assert_eq!(status, 201, "{created}");

    let acs_path = format!("/saml/{}/corp-saml/acs", world.owner.org);
    let acs_url = world.app.url(&acs_path);

    // 1. XXE / DOCTYPE injection MUST be rejected.
    let xxe_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_xxe1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
  <saml:Issuer xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">&xxe;</saml:Issuer>
</samlp:Response>"#;
    let resp = send(
        reqwest::Client::new()
            .post(&acs_url)
            .form(&[("SAMLResponse", STANDARD.encode(xxe_xml))]),
    )
    .await;
    assert!(
        resp.status == 400 || resp.status == 401 || resp.status == 403,
        "SAML XXE/DOCTYPE must be rejected, got {}: {}",
        resp.status,
        resp.text
    );
    assert!(
        !resp.text.contains("root:"),
        "XXE content must never be expanded"
    );

    // 2. Unsigned / wrapped assertion with invalid Recipient MUST be rejected.
    let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    let later = (Utc::now() + Duration::minutes(5)).format("%Y-%m-%dT%H:%M:%SZ");
    let wrong_recipient_xml = format!(
        r#"<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_resp1" Version="2.0" IssueInstant="{now}" Destination="https://wrong-destination.example.test/acs">
  <saml:Issuer>https://corp-saml.example.test/idp</saml:Issuer>
  <samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>
  <saml:Assertion ID="_evil" Version="2.0" IssueInstant="{now}">
    <saml:Issuer>https://corp-saml.example.test/idp</saml:Issuer>
    <saml:Subject>
      <saml:NameID>owner@example.com</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData NotOnOrAfter="{later}" Recipient="https://wrong-destination.example.test/acs"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{now}" NotOnOrAfter="{later}">
      <saml:AudienceRestriction><saml:Audience>{}/saml/{}/metadata</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
  </saml:Assertion>
</samlp:Response>"#,
        world.app.base, world.owner.org
    );
    let resp = send(
        reqwest::Client::new()
            .post(&acs_url)
            .form(&[("SAMLResponse", STANDARD.encode(&wrong_recipient_xml))]),
    )
    .await;
    assert!(
        resp.status == 400 || resp.status == 401 || resp.status == 403,
        "unsigned/wrong-recipient SAML assertion must be rejected, got {}",
        resp.status
    );

    world.done().await;
}

// ── #16b: SSRF internal & cloud metadata URLs rejected ───────────────────

#[tokio::test(flavor = "multi_thread")]
async fn ssrf_internal_and_cloud_metadata_urls_rejected() {
    let Some(world) = world("sec_ssrf").await else {
        return;
    };

    let outbound = Outbound::default();
    let forbidden_urls = [
        "https://127.0.0.1/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://168.63.129.16/metadata/instance",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://[fd00:ec2::254]/latest/meta-data/",
        "https://10.0.0.1/jwks.json",
        "https://192.168.1.1/jwks.json",
    ];

    for bad_url in forbidden_urls {
        // 1. Outbound SSRF guard MUST refuse every internal/cloud metadata IP.
        let checked = outbound.check(bad_url).await;
        assert!(
            checked.is_err(),
            "outbound SSRF guard must reject {bad_url}"
        );

        // 2. OAuth client registration with `sector_identifier_uri` pointing to SSRF target MUST fail (400).
        let (status, _, body) = call(
            world
                .owner
                .api
                .post(
                    world
                        .app
                        .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
                )
                .json(&json!({
                    "client_name": "SSRF Client",
                    "redirect_uris": [REDIRECT],
                    "subject_type": "pairwise",
                    "sector_identifier_uri": bad_url
                })),
        )
        .await;
        assert_eq!(
            status, 400,
            "sector_identifier_uri SSRF target {bad_url} must be rejected: {body}"
        );

        // 3. OIDC Identity Provider creation pointing to SSRF target MUST fail (400).
        let (status, _, body) = call(
            world
                .owner
                .api
                .post(world.app.url("/organizations/current/identity-providers"))
                .json(&json!({
                    "alias": format!("ssrf-{}", Uuid::now_v7().simple()),
                    "displayName": "SSRF IdP",
                    "providerPreset": "oidc",
                    "issuerUrl": bad_url,
                    "clientId": "cid",
                    "clientSecret": "csec"
                })),
        )
        .await;
        assert_eq!(
            status, 400,
            "IdP issuerUrl SSRF target {bad_url} must be rejected: {body}"
        );

        // 4. Org admin OAuth client registration with `jwks_uri` / `backchannel_logout_uri`
        //    pointing to SSRF target MUST fail (400) at registration time.
        let (status, _, body) = call(
            world
                .owner
                .api
                .post(
                    world
                        .app
                        .url(&format!("/admin/organizations/{}/clients", world.owner.org)),
                )
                .json(&json!({
                    "client_name": "SSRF JWKS Client",
                    "redirect_uris": [REDIRECT],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks_uri": bad_url
                })),
        )
        .await;
        assert_eq!(
            status, 400,
            "org admin jwks_uri SSRF target {bad_url} must be rejected: {body}"
        );

        // 5. Keycloak Admin API client creation with `attributes.jwks.url` pointing to
        //    SSRF target MUST fail (400) at registration time.
        let kc_resp = world
            .admin(
                Method::POST,
                "/clients",
                json!({
                    "clientId": format!("ssrf-kc-{}", Uuid::now_v7().simple()),
                    "clientAuthenticatorType": "client-jwt",
                    "redirectUris": [REDIRECT],
                    "attributes": {
                        "use.jwks.url": "true",
                        "jwks.url": bad_url
                    }
                }),
            )
            .await;
        assert_eq!(
            kc_resp.status, 400,
            "Keycloak admin jwks.url SSRF target {bad_url} must be rejected: {}",
            kc_resp.text
        );
    }

    world.done().await;
}

// ── Red-team regression: burst of invalid client secrets rate-limited ────

#[tokio::test(flavor = "multi_thread")]
async fn invalid_client_secret_burst_rate_limited_on_token_and_introspect() {
    // Use default rate-limit settings (no custom tight override) to verify
    // production defaults throttle Argon2id client-secret guessing bursts.
    let Some(world) = world_with(
        "sec_secret_burst",
        json!({
            "trustedProxies": ["127.0.0.1/32"]
        }),
    )
    .await
    else {
        return;
    };

    let created = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "burst-svc",
                "secret": "correct-burst-secret",
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);

    // Prime the verified-secret cache from a benign IP first.
    let http = reqwest::Client::new();
    let token_url = world.app.url("/realms/acme/protocol/openid-connect/token");
    let introspect_url = world
        .app
        .url("/realms/acme/protocol/openid-connect/token/introspect");
    let prime = send(
        http.post(&token_url)
            .header("x-forwarded-for", "198.51.100.10")
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", "burst-svc"),
                ("client_secret", "correct-burst-secret"),
            ]),
    )
    .await;
    assert_eq!(prime.status, 200, "{}", prime.text);
    let active_token = prime.body["access_token"].as_str().unwrap().to_string();

    // 1. Burst of 40 distinct invalid client_secrets against `/token` from IP A
    //    MUST hit 429 Too Many Requests with Retry-After before request 40.
    let mut token_429 = false;
    let mut token_retry_after = false;
    for i in 0..40 {
        let wrong = format!("wrong-token-secret-{i}");
        let resp = send(
            http.post(&token_url)
                .header("x-forwarded-for", "203.0.113.51")
                .form(&[
                    ("grant_type", "client_credentials"),
                    ("client_id", "burst-svc"),
                    ("client_secret", wrong.as_str()),
                ]),
        )
        .await;
        if resp.status == 429 {
            token_429 = true;
            token_retry_after = resp.header("retry-after").is_some();
            break;
        }
        assert_eq!(resp.status, 401, "attempt {i}: {}", resp.text);
    }
    assert!(
        token_429,
        "40 invalid client_secret attempts on /token must trigger 429"
    );
    assert!(token_retry_after, "429 on /token must include Retry-After");

    // 2. Burst of 40 distinct invalid client_secrets against `/introspect` from IP B
    //    MUST ALSO hit 429 Too Many Requests with Retry-After before request 40.
    let mut introspect_429 = false;
    let mut introspect_retry_after = false;
    for i in 0..40 {
        let wrong = format!("wrong-introspect-secret-{i}");
        let resp = send(
            http.post(&introspect_url)
                .header("x-forwarded-for", "203.0.113.52")
                .form(&[
                    ("client_id", "burst-svc"),
                    ("client_secret", wrong.as_str()),
                    ("token", active_token.as_str()),
                ]),
        )
        .await;
        if resp.status == 429 {
            introspect_429 = true;
            introspect_retry_after = resp.header("retry-after").is_some();
            break;
        }
        assert_eq!(resp.status, 401, "attempt {i}: {}", resp.text);
    }
    assert!(
        introspect_429,
        "40 invalid client_secret attempts on /introspect must trigger 429"
    );
    assert!(
        introspect_retry_after,
        "429 on /introspect must include Retry-After"
    );

    // 3. Valid cached secret from benign IP continues to succeed smoothly (not evicted/blocked).
    let still_ok = send(
        http.post(&token_url)
            .header("x-forwarded-for", "198.51.100.10")
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", "burst-svc"),
                ("client_secret", "correct-burst-secret"),
            ]),
    )
    .await;
    assert_eq!(
        still_ok.status, 200,
        "valid cached secret must still succeed after brute-force burst: {}",
        still_ok.text
    );

    world.done().await;
}
