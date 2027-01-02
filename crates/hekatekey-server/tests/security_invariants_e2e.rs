//! Defensive end-to-end regression tests for authentication, authorization,
//! UMA 2.0, flow-binding, and post-quantum-only security invariants.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::ssrf::PrivateHosts;
use hekatekey_server::outbound::{Outbound, OutboundConfig};
use hekatekey_server::testing::grants::CapturingMailer;
use hekatekey_server::testing::ldap::{Security, TestLdap, BIND_DN, BIND_PASSWORD, PEOPLE};
use hekatekey_server::testing::oauth::claims_of;
use hekatekey_server::testing::oidc::{
    make_operator, register, signup, web_client, Authorize, Browser,
};
use hekatekey_server::testing::realm::{world, world_mailing, world_on, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send};
use hekatekey_server::testing::{isolated_pool, spawn_with_routes};
use reqwest::Method;
use serde_json::{json, Value};

const LDAP_PROVIDER: &str = "org.keycloak.storage.UserStorageProvider";
const LDAP_SECRET: &str = "directory password 123";

fn jws_header(token: &str) -> Value {
    let part = token.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn ldap_outbound(ldap: &TestLdap) -> Arc<Outbound> {
    let config = OutboundConfig {
        trusted_cas: vec![ldap.ca_der.clone().into()],
        private_hosts: PrivateHosts::parse(&["localhost"]).unwrap(),
        allow_plaintext_ldap: false,
        ..OutboundConfig::default()
    };
    Arc::new(Outbound::new(config).unwrap())
}

fn ldap_component(ldap: &TestLdap) -> Value {
    json!({
        "name": "ldap",
        "providerId": "ldap",
        "providerType": LDAP_PROVIDER,
        "config": {
            "connectionUrl": [ldap.url()],
            "bindDn": [BIND_DN],
            "bindCredential": [BIND_PASSWORD],
            "usersDn": [PEOPLE],
            "editMode": ["READ_ONLY"],
        }
    })
}

async fn token_request(
    url: &str,
    client_id: &str,
    client_secret: &str,
    params: &[(&str, &str)],
) -> hekatekey_server::testing::scim::Resp {
    let http = reqwest::Client::new();
    send(
        http.post(url)
            .basic_auth(client_id, Some(client_secret))
            .form(params),
    )
    .await
}

// ── A1: UPDATE_EMAIL blocked in federated sessions & token actor checks ──

#[tokio::test(flavor = "multi_thread")]
async fn federated_session_cannot_run_update_email_or_escalate_confirmation_token() {
    let Some((pool, db)) = isolated_pool("sec_inv_a1_update_email").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let ldap = TestLdap::start(Security::Tls).await;
    ldap.add_person("diruser", LDAP_SECRET);
    let mailer = CapturingMailer::new();
    let outbound = ldap_outbound(&ldap);
    let mailer_clone = mailer.clone();
    let app = spawn_with_routes(
        &pool,
        json!({ "rateLimit": { "maxRequests": 1000, "windowSeconds": 60 } }),
        move |state| state.with_outbound(outbound).with_mailer(mailer_clone),
        Default::default(),
    )
    .await;
    let world = world_on(app, pool, db).await;

    // Connect LDAP and sync diruser into the realm.
    let comp = world
        .admin(Method::POST, "/components", ldap_component(&ldap))
        .await;
    assert_eq!(comp.status, 201, "{}", comp.text);
    let comp_loc = comp.header("location").unwrap();
    let comp_id = comp_loc.rsplit('/').next().unwrap();
    let synced = world
        .admin(
            Method::POST,
            &format!("/user-storage/{comp_id}/sync?action=triggerFullSync"),
            Value::Null,
        )
        .await;
    assert_eq!(synced.status, 200, "{}", synced.text);

    // 1. Federated (LDAP) login with kc_action=UPDATE_EMAIL must refuse the
    //    action (`kc_action_status=error`) and send no confirmation email.
    let browser = Browser::new(&world.app);
    let url = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("kc_action", "UPDATE_EMAIL")
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let landed = browser.login(&login, "diruser", LDAP_SECRET).await;
    assert_eq!(
        landed.param("kc_action_status").as_deref(),
        Some("error"),
        "federated session must not run UPDATE_EMAIL: {landed:?}"
    );
    assert!(
        mailer.sent.lock().unwrap().is_empty(),
        "no update-email link may be sent for a federated session"
    );

    // 2. A confirmation token missing `direct: true` or carrying `acting_as: "admin"`
    //    for an Owner account must be rejected.
    let org_id = world.owner.org.clone();
    let issuer = format!("{}/realms/acme", world.app.base);
    let now = Utc::now().timestamp();
    let legacy_without_direct = world
        .sign(
            Some("update-email+jwt"),
            &json!({
                "iss": issuer,
                "sub": world.owner.user_id,
                "org": org_id,
                "email": "hijack1@example.com",
                "old_email": world.owner.email,
                "pending": false,
                "jti": uuid::Uuid::new_v4().to_string(),
                "iat": now,
                "exp": now + 600,
                "typ": "update-email",
            }),
        )
        .await;
    let confirm_url = world.app.url("/realms/acme/login/update-email");
    let bad1 = browser
        .post_form(&confirm_url, &[("token".into(), legacy_without_direct)])
        .await;
    assert_eq!(bad1.status, 400, "token without direct=true must fail");

    let downgraded_role = world
        .sign(
            Some("update-email+jwt"),
            &json!({
                "iss": issuer,
                "sub": world.owner.user_id,
                "org": org_id,
                "email": "hijack2@example.com",
                "old_email": world.owner.email,
                "pending": false,
                "direct": true,
                "acting_as": "admin",
                "jti": uuid::Uuid::new_v4().to_string(),
                "iat": now,
                "exp": now + 600,
                "typ": "update-email",
            }),
        )
        .await;
    let bad2 = browser
        .post_form(&confirm_url, &[("token".into(), downgraded_role)])
        .await;
    assert_eq!(
        bad2.status, 403,
        "admin-level confirmation token must not mutate an owner's email"
    );

    let me = send(world.owner.api.get(world.app.url("/auth/me"))).await;
    assert_eq!(me.status, 200);
    assert_eq!(me.body["user"]["email"], world.owner.email);
}

// ── A2: Account Console LDAP login preserves `fed` (direct & post-TOTP) ──

#[tokio::test(flavor = "multi_thread")]
async fn account_console_ldap_login_preserves_federated_amr_direct_and_post_totp() {
    let Some((pool, _db)) = isolated_pool("sec_inv_a2_account_console_ldap").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let ldap = TestLdap::start(Security::Tls).await;
    ldap.add_person("opuser", LDAP_SECRET);
    let outbound = ldap_outbound(&ldap);
    let app = spawn_with_routes(
        &pool,
        json!({ "rateLimit": { "maxRequests": 1000, "windowSeconds": 60 } }),
        move |state| state.with_outbound(outbound),
        Default::default(),
    )
    .await;

    let owner = signup(&app, "owner@example.com", "Acme").await;
    assert_eq!(
        send(
            owner
                .api
                .put(app.url("/organizations/current/slug"))
                .json(&json!({ "slug": "acme" }))
        )
        .await
        .status,
        200
    );
    make_operator(&app, &owner).await;
    let _ = register(&app, &owner, web_client(REDIRECT)).await;
    let token = send(owner.api.post(app.url("/auth/token"))).await;
    let api = bearer(token.body["access_token"].as_str().unwrap());

    // Attach LDAP, sync `opuser`, and promote `opuser` to platform operator.
    let comp = send(
        api.post(app.url("/admin/realms/acme/components"))
            .json(&ldap_component(&ldap)),
    )
    .await;
    assert_eq!(comp.status, 201, "{}", comp.text);
    let comp_loc = comp.header("location").unwrap();
    let comp_id = comp_loc.rsplit('/').next().unwrap();
    let synced = send(api.post(app.url(&format!(
        "/admin/realms/acme/user-storage/{comp_id}/sync?action=triggerFullSync"
    ))))
    .await;
    assert_eq!(synced.status, 200, "{}", synced.text);

    let found = send(api.get(app.url("/admin/realms/acme/users?username=opuser"))).await;
    assert_eq!(found.status, 200, "{}", found.text);
    let opuser_id = uuid::Uuid::parse_str(found.body[0]["id"].as_str().unwrap()).unwrap();
    app.state
        .storage()
        .admin
        .grant_platform_admin(opuser_id)
        .await
        .unwrap();

    // Confirm direct (non-federated) operator session CAN read /admin/settings.
    assert_eq!(
        send(owner.api.get(app.url("/admin/settings"))).await.status,
        200
    );

    // 1. Direct Account Console login with the LDAP directory password.
    let console_browser = Browser::new(&app);
    let login_page = console_browser
        .open(&app.url("/realms/acme/account/login"))
        .await
        .page();
    let csrf = login_page.attr("input[name=csrf]", "value").unwrap();
    let resp = console_browser
        .post_form(
            &app.url("/realms/acme/account/login"),
            &[
                ("csrf".into(), csrf),
                ("email".into(), "opuser".into()),
                ("password".into(), LDAP_SECRET.into()),
            ],
        )
        .await;
    assert_eq!(
        resp.status, 303,
        "expected redirect after console login: {}",
        resp.body
    );

    // A federated Account Console session must NEVER exercise operator rights.
    let admin_check = send(console_browser.http.get(app.url("/admin/settings"))).await;
    assert_eq!(
        admin_check.status, 403,
        "LDAP Account Console session must be refused on /admin/settings: {}",
        admin_check.text
    );

    // 2. Enroll TOTP for `opuser` and repeat Account Console LDAP login
    //    through the MFA challenge step.
    let org_id = uuid::Uuid::parse_str(&owner.org).unwrap();
    let enroll = app
        .state
        .storage()
        .mfa
        .enroll_totp(org_id, opuser_id, Default::default())
        .await
        .unwrap();
    let secret = enroll.secret_base32.clone();
    let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
    app.state
        .storage()
        .mfa
        .confirm_totp_enrollment(opuser_id, &code, "")
        .await
        .unwrap();

    let mfa_browser = Browser::new(&app);
    let login_page = mfa_browser
        .open(&app.url("/realms/acme/account/login"))
        .await
        .page();
    let csrf = login_page.attr("input[name=csrf]", "value").unwrap();
    let step1 = mfa_browser
        .post_form(
            &app.url("/realms/acme/account/login"),
            &[
                ("csrf".into(), csrf),
                ("email".into(), "opuser".into()),
                ("password".into(), LDAP_SECRET.into()),
            ],
        )
        .await;
    assert_eq!(step1.status, 200, "{}", step1.body);
    let challenge = step1
        .attr("input[name=mfa_challenge]", "value")
        .expect("TOTP challenge input must be rendered");
    let step2_csrf = step1.attr("input[name=csrf]", "value").unwrap();

    let tampered = format!("fed.{challenge}");
    // Advance by one 30s TOTP step so replay protection does not reject the
    // enrollment confirmation code within the same window.
    let fresh_code =
        generate_current_totp_code(&secret, Utc::now() + chrono::Duration::seconds(30)).unwrap();
    let tampered_resp = mfa_browser
        .post_form(
            &app.url("/realms/acme/account/login"),
            &[
                ("csrf".into(), step2_csrf.clone()),
                ("mfa_challenge".into(), tampered),
                ("code".into(), fresh_code.clone()),
            ],
        )
        .await;
    assert_eq!(
        tampered_resp.status, 400,
        "tampered challenge must be rejected and not establish a session"
    );

    // Completing the genuine challenge establishes a session that STILL carries `fed`.
    let step2 = mfa_browser
        .post_form(
            &app.url("/realms/acme/account/login"),
            &[
                ("csrf".into(), step2_csrf),
                ("mfa_challenge".into(), challenge),
                ("code".into(), fresh_code),
            ],
        )
        .await;
    assert_eq!(
        step2.status, 303,
        "expected redirect after TOTP completion: {}",
        step2.body
    );

    let admin_check_mfa = send(mfa_browser.http.get(app.url("/admin/settings"))).await;
    assert_eq!(
        admin_check_mfa.status, 403,
        "post-TOTP LDAP Account Console session must be refused on /admin/settings: {}",
        admin_check_mfa.text
    );

    // Redeemed at the API, a challenge of the console is the directory's too.
    let mfa = &app.state.storage().mfa;
    let codes = mfa.generate_backup_codes(opuser_id, 1).await.unwrap();
    let browser = Browser::new(&app);
    let login = app.url("/realms/acme/account/login");
    let csrf = browser.open(&login).await.page();
    let csrf = csrf.attr("input[name=csrf]", "value").unwrap();
    let typed = [
        ("csrf".into(), csrf),
        ("email".into(), "opuser".into()),
        ("password".into(), LDAP_SECRET.into()),
    ];
    let waiting = browser.post_form(&login, &typed).await;
    let challenge = waiting.attr("input[name=mfa_challenge]", "value").unwrap();
    let api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let redeemed = send(
        api.post(app.url("/auth/mfa/verify"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({ "challengeToken": challenge, "code": codes[0] })),
    )
    .await;
    assert_eq!(redeemed.status, 200, "{}", redeemed.text);
    let refused = send(api.get(app.url("/admin/settings"))).await;
    assert_eq!(refused.status, 403, "{}", refused.text);
}

// ── A3 & M3: UMA token claims/scopes, downscoped tokens & decision mode ──

#[tokio::test(flavor = "multi_thread")]
async fn uma_enforces_token_claims_scopes_downscoped_and_decision_all_scopes() {
    let Some(world) = world("sec_inv_a3_m3_uma").await else {
        return;
    };

    // Create realm role `writer`.
    assert_eq!(
        world
            .admin(
                Method::POST,
                "/roles",
                json!({ "name": "writer", "description": "write orders" }),
            )
            .await
            .status,
        201
    );
    let writer_role = world.admin(Method::GET, "/roles/writer", Value::Null).await;
    assert_eq!(writer_role.status, 200);

    // Create user Bob with `writer` role.
    let bob_resp = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "bob",
                "email": "bob@example.com",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": "bob-secret-password-1", "temporary": false }],
            }),
        )
        .await;
    assert_eq!(bob_resp.status, 201, "{}", bob_resp.text);
    let bob_id = bob_resp
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{bob_id}/role-mappings/realm"),
                json!([writer_role.body]),
            )
            .await
            .status,
        204
    );

    // Create resource server `rs` with Orders (#read, #write) and SecretDoc (#read).
    let rs_resp = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "rs",
                "secret": "rs-secret",
                "redirectUris": [REDIRECT],
                "directAccessGrantsEnabled": true,
                "serviceAccountsEnabled": true,
                "authorizationServicesEnabled": true,
                "fullScopeAllowed": true,
                "authorizationSettings": {
                    "policyEnforcementMode": "ENFORCING",
                    "decisionStrategy": "UNANIMOUS",
                    "scopes": [
                        { "name": "read" },
                        { "name": "write" }
                    ],
                    "resources": [
                        { "name": "Orders", "scopes": [{ "name": "read" }, { "name": "write" }] },
                        { "name": "SecretDoc", "scopes": [{ "name": "read" }] }
                    ]
                }
            }),
        )
        .await;
    assert_eq!(rs_resp.status, 201, "{}", rs_resp.text);
    let rs_uuid = rs_resp
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let authz_base = format!("/clients/{rs_uuid}/authz/resource-server");

    // Policies:
    // - `bob-read`: user policy for bob -> Orders#read
    // - `writer-token`: role policy for writer (`fetchRoles: false`) -> Orders#write
    // - `writer-live`: role policy for writer (`fetchRoles: true`)
    // - `no-email-scope`: client-scope policy (`logic: NEGATIVE`, `email`) -> SecretDoc#read
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("{authz_base}/policy/user"),
                json!({ "name": "bob-read", "users": ["bob"] }),
            )
            .await
            .status,
        201
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("{authz_base}/policy/role"),
                json!({
                    "name": "writer-token",
                    "fetchRoles": false,
                    "roles": [{ "id": "writer", "required": true }]
                }),
            )
            .await
            .status,
        201
    );
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("{authz_base}/policy/role"),
                json!({
                    "name": "writer-live",
                    "fetchRoles": true,
                    "roles": [{ "id": "writer", "required": true }]
                }),
            )
            .await
            .status,
        201
    );
    let scopes_list = world
        .admin(Method::GET, "/client-scopes", Value::Null)
        .await;
    assert_eq!(scopes_list.status, 200);
    let email_scope_id = scopes_list
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "email")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let neg_scope = world
        .admin(
            Method::POST,
            &format!("{authz_base}/policy/client-scope"),
            json!({
                "name": "no-email-scope",
                "logic": "NEGATIVE",
                "clientScopes": [{ "id": email_scope_id, "required": true }]
            }),
        )
        .await;
    assert_eq!(neg_scope.status, 201, "{}", neg_scope.text);

    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("{authz_base}/permission/scope"),
                json!({
                    "name": "orders-read-perm",
                    "resources": ["Orders"],
                    "scopes": ["read"],
                    "policies": ["bob-read"],
                    "decisionStrategy": "UNANIMOUS"
                }),
            )
            .await
            .status,
        201
    );
    let write_perm = world
        .admin(
            Method::POST,
            &format!("{authz_base}/permission/scope"),
            json!({
                "name": "orders-write-perm",
                "resources": ["Orders"],
                "scopes": ["write"],
                "policies": ["writer-token"],
                "decisionStrategy": "UNANIMOUS"
            }),
        )
        .await;
    assert_eq!(write_perm.status, 201, "{}", write_perm.text);
    let write_perm_id = write_perm.body["id"].as_str().unwrap().to_string();
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("{authz_base}/permission/scope"),
                json!({
                    "name": "secret-read-perm",
                    "resources": ["SecretDoc"],
                    "scopes": ["read"],
                    "policies": ["no-email-scope"],
                    "decisionStrategy": "UNANIMOUS"
                }),
            )
            .await
            .status,
        201
    );

    // Create restricted client (`fullScopeAllowed: false`) so Bob's token omits `writer`.
    assert_eq!(
        world
            .admin(
                Method::POST,
                "/clients",
                json!({
                    "clientId": "restricted",
                    "secret": "restricted-secret",
                    "redirectUris": [REDIRECT],
                    "directAccessGrantsEnabled": true,
                    "fullScopeAllowed": false,
                }),
            )
            .await
            .status,
        201
    );

    let token_url = world.app.url("/realms/acme/protocol/openid-connect/token");
    let restricted_tok = token_request(
        &token_url,
        "restricted",
        "restricted-secret",
        &[
            ("grant_type", "password"),
            ("username", "bob"),
            ("password", "bob-secret-password-1"),
            ("scope", "openid email"),
        ],
    )
    .await;
    assert_eq!(restricted_tok.status, 200, "{}", restricted_tok.text);
    let restricted_at = restricted_tok.body["access_token"].as_str().unwrap();

    // A3.1: Restricted token has no `writer` role claim -> Orders#write MUST be denied.
    let denied_write = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", "rs"),
            ("permission", "Orders#write"),
            ("response_mode", "decision"),
            ("subject_token", restricted_at),
        ],
    )
    .await;
    assert_eq!(
        denied_write.status, 403,
        "restricted token must not inherit live DB roles without fetchRoles=true: {}",
        denied_write.text
    );

    // M3: `response_mode=decision` for `Orders#read,write` MUST return 403 when
    //     only `read` is granted and `write` is denied.
    let partial_decision = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", "rs"),
            ("permission", "Orders#read,write"),
            ("response_mode", "decision"),
            ("subject_token", restricted_at),
        ],
    )
    .await;
    assert_eq!(
        partial_decision.status, 403,
        "decision mode must deny when any requested scope is denied: {}",
        partial_decision.text
    );
    // `Orders#read` alone succeeds in decision mode.
    let read_decision = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", "rs"),
            ("permission", "Orders#read"),
            ("response_mode", "decision"),
            ("subject_token", restricted_at),
        ],
    )
    .await;
    assert_eq!(read_decision.status, 200, "{}", read_decision.text);
    assert_eq!(read_decision.body["result"], true);
    // `response_mode=permissions` returns only the granted `read` scope.
    let partial_perms = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", "rs"),
            ("permission", "Orders#read,write"),
            ("response_mode", "permissions"),
            ("subject_token", restricted_at),
        ],
    )
    .await;
    assert_eq!(partial_perms.status, 200, "{}", partial_perms.text);
    assert_eq!(partial_perms.body[0]["scopes"], json!(["read"]));

    // A3.2: NEGATIVE `client-scope` policy on `email` MUST deny token carrying `email` scope.
    let neg_denied = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", "rs"),
            ("permission", "SecretDoc#read"),
            ("response_mode", "decision"),
            ("subject_token", restricted_at),
        ],
    )
    .await;
    assert_eq!(
        neg_denied.status, 403,
        "NEGATIVE client-scope policy must deny token carrying email scope: {}",
        neg_denied.text
    );

    // Switching Orders#write to `fetchRoles: true` allows live DB role evaluation.
    let updated_perm = world
        .admin(
            Method::PUT,
            &format!("{authz_base}/permission/scope/{write_perm_id}"),
            json!({
                "id": write_perm_id,
                "name": "orders-write-perm",
                "resources": ["Orders"],
                "scopes": ["write"],
                "policies": ["writer-live"],
                "decisionStrategy": "UNANIMOUS"
            }),
        )
        .await;
    assert!(
        matches!(updated_perm.status, 201 | 204),
        "updating permission failed: {} {}",
        updated_perm.status,
        updated_perm.text
    );
    let live_role_ok = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", "rs"),
            ("permission", "Orders#write"),
            ("response_mode", "decision"),
            ("subject_token", restricted_at),
        ],
    )
    .await;
    assert_eq!(
        live_role_ok.status, 200,
        "fetchRoles=true must consult stored roles: {}",
        live_role_ok.text
    );

    // A3.3: Downscoped token (RFC 8693 with empty scope) must be rejected on uma-ticket
    //       in BOTH `subject_token` and `Authorization: Bearer` modes.
    let full_tok = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "password"),
            ("username", "bob"),
            ("password", "bob-secret-password-1"),
            ("scope", "openid"),
        ],
    )
    .await;
    assert_eq!(full_tok.status, 200, "{}", full_tok.text);
    let full_at = full_tok.body["access_token"].as_str().unwrap();

    // Update client to allow token exchange grant.
    let rs_client = world
        .admin(Method::GET, &format!("/clients/{rs_uuid}"), Value::Null)
        .await;
    assert_eq!(rs_client.status, 200);
    let mut updated_rs = rs_client.body.clone();
    updated_rs["attributes"]["standard.token.exchange.enabled"] = json!("true");
    assert_eq!(
        world
            .admin(Method::PUT, &format!("/clients/{rs_uuid}"), updated_rs)
            .await
            .status,
        204
    );
    let exchanged = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token", full_at),
            (
                "subject_token_type",
                "urn:ietf:params:oauth:token-type:access_token",
            ),
            ("scope", ""),
        ],
    )
    .await;
    assert_eq!(exchanged.status, 200, "{}", exchanged.text);
    let downscoped_at = exchanged.body["access_token"].as_str().unwrap();
    assert_eq!(claims_of(downscoped_at)["downscoped"], true);

    let downscoped_subject = token_request(
        &token_url,
        "rs",
        "rs-secret",
        &[
            ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
            ("audience", "rs"),
            ("permission", "Orders#read"),
            ("subject_token", downscoped_at),
        ],
    )
    .await;
    assert_eq!(
        downscoped_subject.status, 400,
        "downscoped subject_token must be rejected: {}",
        downscoped_subject.text
    );

    let http = reqwest::Client::new();
    let downscoped_bearer = send(http.post(&token_url).bearer_auth(downscoped_at).form(&[
        ("grant_type", "urn:ietf:params:oauth:grant-type:uma-ticket"),
        ("audience", "rs"),
        ("permission", "Orders#read"),
    ]))
    .await;
    assert_eq!(
        downscoped_bearer.status, 401,
        "downscoped bearer token must be rejected: {}",
        downscoped_bearer.text
    );
}

// ── M1: Realm flow bindings require vouching, existing flow, and fail closed ──

#[tokio::test(flavor = "multi_thread")]
async fn realm_flow_bindings_require_vouching_existing_flow_and_fail_closed() {
    let Some(world) = world("sec_inv_m1_flow_bindings").await else {
        return;
    };

    // Create a service account with ONLY `manage-realm` (not owner/operator vouching)
    // and a regular user without TOTP BEFORE enabling mandatory MFA on the realm.
    let sa_client = world
        .admin(
            Method::POST,
            "/clients",
            json!({
                "clientId": "realm-mgr",
                "secret": "realm-mgr-secret",
                "serviceAccountsEnabled": true,
                "standardFlowEnabled": false,
                "redirectUris": [],
            }),
        )
        .await;
    assert_eq!(sa_client.status, 201, "{}", sa_client.text);
    let sa_client_uuid = sa_client
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let sa_user = world
        .admin(
            Method::GET,
            &format!("/clients/{sa_client_uuid}/service-account-user"),
            Value::Null,
        )
        .await;
    assert_eq!(sa_user.status, 200, "{}", sa_user.text);
    let sa_user_id = sa_user.body["id"].as_str().unwrap();

    let clients = world
        .admin(
            Method::GET,
            "/clients?clientId=realm-management",
            Value::Null,
        )
        .await;
    let rm_id = clients.body[0]["id"].as_str().unwrap();
    let manage_realm_role = world
        .admin(
            Method::GET,
            &format!("/clients/{rm_id}/roles/manage-realm"),
            Value::Null,
        )
        .await;
    assert_eq!(manage_realm_role.status, 200, "{}", manage_realm_role.text);
    assert_eq!(
        world
            .admin(
                Method::POST,
                &format!("/users/{sa_user_id}/role-mappings/clients/{rm_id}"),
                json!([manage_realm_role.body]),
            )
            .await
            .status,
        204
    );
    let no_mfa_user = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "carol",
                "email": "carol@example.com",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": "carol-secret-password-1", "temporary": false }],
            }),
        )
        .await;
    assert_eq!(no_mfa_user.status, 201, "{}", no_mfa_user.text);

    // Capture an owner bearer token before making TOTP mandatory for the realm.
    let owner_tok = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(owner_tok.status, 200, "{}", owner_tok.text);
    let owner_api = bearer(owner_tok.body["access_token"].as_str().unwrap());

    // Make `auth-otp-form` REQUIRED in the realm's browser flow.
    let execs = send(
        owner_api.get(
            world
                .app
                .url("/admin/realms/acme/authentication/flows/browser/executions"),
        ),
    )
    .await;
    assert_eq!(execs.status, 200, "{}", execs.text);
    let otp = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "auth-otp-form")
        .unwrap();
    let mut updated_otp = otp.clone();
    updated_otp["requirement"] = json!("REQUIRED");
    assert_eq!(
        send(
            owner_api
                .put(
                    world
                        .app
                        .url("/admin/realms/acme/authentication/flows/browser/executions")
                )
                .json(&updated_otp),
        )
        .await
        .status,
        204
    );

    let tok = token_request(
        &world.app.url("/realms/acme/protocol/openid-connect/token"),
        "realm-mgr",
        "realm-mgr-secret",
        &[("grant_type", "client_credentials")],
    )
    .await;
    assert_eq!(tok.status, 200, "{}", tok.text);
    let mgr_api = bearer(tok.body["access_token"].as_str().unwrap());

    // 1. `manage-realm` trying to change `browserFlow` must get 403 Forbidden.
    let rebind_refused = send(
        mgr_api
            .put(world.app.url("/admin/realms/acme"))
            .json(&json!({ "browserFlow": "no-such-flow" })),
    )
    .await;
    assert_eq!(
        rebind_refused.status, 403,
        "manage-realm must not change flow bindings: {}",
        rebind_refused.text
    );

    // 2. `manage-realm` echoing unchanged `"browserFlow": "browser"` still works.
    let unchanged_ok = send(
        mgr_api
            .put(world.app.url("/admin/realms/acme"))
            .json(&json!({ "displayName": "Acme Updated", "browserFlow": "browser" })),
    )
    .await;
    assert_eq!(
        unchanged_ok.status, 204,
        "unchanged flow binding round-trip must succeed: {}",
        unchanged_ok.text
    );

    // 3. Owner trying to bind a nonexistent flow alias must get 400 Bad Request.
    let bad_alias = send(
        owner_api
            .put(world.app.url("/admin/realms/acme"))
            .json(&json!({ "browserFlow": "no-such-flow" })),
    )
    .await;
    assert_eq!(
        bad_alias.status, 400,
        "nonexistent flow alias must be rejected with 400: {}",
        bad_alias.text
    );

    // 4. Defense-in-depth: even if the stored realm document references an
    //    unresolvable `browserFlow`, `mfa_required` and `browser_login_methods`
    //    must fail closed and refuse password-only login.
    world
        .sql(format!(
            "UPDATE hekatekey_keycloak_realms \
             SET representation = jsonb_set(COALESCE(representation, '{{}}'::jsonb), '{{browserFlow}}', '\"corrupted-missing-flow\"') \
             WHERE org_id = '{}'",
            world.owner.org
        ))
        .await;

    let browser = Browser::new(&world.app);
    let page = browser
        .open(&world.app.url("/realms/acme/account/login"))
        .await
        .page();
    let csrf = page.attr("input[name=csrf]", "value").unwrap();
    let refused = browser
        .post_form(
            &world.app.url("/realms/acme/account/login"),
            &[
                ("csrf".into(), csrf),
                ("email".into(), "carol@example.com".into()),
                ("password".into(), "carol-secret-password-1".into()),
            ],
        )
        .await;
    assert_eq!(
        refused.status, 400,
        "unresolvable bound browserFlow must fail closed and refuse password-only login"
    );
}

// ── M2: POST /auth/login enforces mandatory passkey browser_login_methods ──

#[tokio::test(flavor = "multi_thread")]
async fn auth_login_enforces_mandatory_passkey_browser_flow() {
    let Some(world) = world("sec_inv_m2_passkey_only").await else {
        return;
    };
    let user = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "dave",
                "email": "dave@example.com",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": "dave-secret-password-1", "temporary": false }],
            }),
        )
        .await;
    assert_eq!(user.status, 201, "{}", user.text);

    // Set `webauthn-authenticator-passwordless` to REQUIRED on `browser` flow.
    let execs = world
        .admin(
            Method::GET,
            "/authentication/flows/browser/executions",
            Value::Null,
        )
        .await;
    assert_eq!(execs.status, 200);
    let passkey_exec = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "webauthn-authenticator-passwordless")
        .unwrap();
    let mut required = passkey_exec.clone();
    required["requirement"] = json!("REQUIRED");
    assert_eq!(
        world
            .admin(
                Method::PUT,
                "/authentication/flows/browser/executions",
                required,
            )
            .await
            .status,
        204
    );

    // Direct POST /auth/login with email + password MUST be rejected with the
    // exact same 401 response for right and wrong passwords (no password oracle)
    // and issue no session cookie.
    let http = reqwest::Client::new();
    let right_pw = send(
        http.post(world.app.url("/auth/login"))
            .header("origin", &world.app.base)
            .json(&json!({
                "email": "dave@example.com",
                "password": "dave-secret-password-1",
            })),
    )
    .await;
    let wrong_pw = send(
        http.post(world.app.url("/auth/login"))
            .header("origin", &world.app.base)
            .json(&json!({
                "email": "dave@example.com",
                "password": "definitely-wrong-password",
            })),
    )
    .await;
    assert_eq!(
        right_pw.status, 401,
        "POST /auth/login must return uniform 401 when passkey-only flow is active: {}",
        right_pw.text
    );
    assert_eq!(wrong_pw.status, 401, "{}", wrong_pw.text);
    assert_eq!(
        right_pw.body, wrong_pw.body,
        "right and wrong passwords must produce identical responses when password login is disabled"
    );
    assert!(
        right_pw.header("set-cookie").is_none(),
        "no session cookie may be issued when password login is disabled"
    );
}

// ── M4: tokens.pqcOnly rejects classical update_email & software_statement ──

#[tokio::test(flavor = "multi_thread")]
async fn pqc_only_enforced_on_update_email_and_software_statement() {
    let mailer = CapturingMailer::new();
    let Some(world) = world_mailing(
        "sec_inv_m4_pqc_only",
        json!({ "tokens": { "signingAlgorithm": "ES256" } }),
        Some(mailer.clone()),
    )
    .await
    else {
        return;
    };

    // Create a user and initiate UPDATE_EMAIL while classical ES256 is active.
    assert_eq!(
        world
            .admin(
                Method::POST,
                "/users",
                json!({
                    "username": "erin",
                    "email": "erin@example.com",
                    "enabled": true,
                    "emailVerified": true,
                    "requiredActions": ["UPDATE_EMAIL"],
                    "credentials": [{ "type": "password", "value": "erin-secret-password-1", "temporary": false }],
                }),
            )
            .await
            .status,
        201
    );
    let browser = Browser::new(&world.app);
    let auth_url = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("kc_action", "UPDATE_EMAIL")
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&auth_url).await.page();
    let action_page = browser
        .login(&login, "erin@example.com", "erin-secret-password-1")
        .await
        .page();
    assert!(action_page.has("#kc-action[data-action=UPDATE_EMAIL]"));
    browser
        .submit(&action_page, &[("email", "erin-new@example.com")], None)
        .await;

    let es256_link = mailer
        .sent
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .text_body
        .split_whitespace()
        .find(|w| w.contains("/login/update-email?token="))
        .unwrap()
        .to_string();
    let es256_token = es256_link.split("token=").nth(1).unwrap().to_string();
    assert_eq!(jws_header(&es256_token)["alg"], "ES256");

    // Configure a software statement issuer holding both an ES256 and ML-DSA-65 key,
    // and enable `tokens.pqcOnly = true` (switching signing algorithm to ML-DSA-65).
    let ec_key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
    let pqc_key = JwsSigningKey::generate_ml_dsa(JwsAlgorithm::MlDsa65).unwrap();
    let ss_jwks = json!({
        "keys": [
            ec_key.public_jwk("ss-ec").unwrap(),
            pqc_key.public_jwk("ss-pqc").unwrap(),
        ]
    });

    let current = send(world.owner.api.get(world.app.url("/admin/settings"))).await;
    assert_eq!(current.status, 200, "{}", current.text);
    let mut updated = current.body["settings"].clone();
    updated["tokens"]["signingAlgorithm"] = json!("ML-DSA-65");
    updated["tokens"]["responseSigningAlgorithm"] = json!("ML-DSA-65");
    updated["tokens"]["pqcOnly"] = json!(true);
    updated["clients"]["registration"] = json!({
        "policy": "open",
        "openRegistrationOrganization": world.owner.org,
        "requireSoftwareStatement": true,
        "softwareStatementIssuers": [{
            "issuer": "https://vendor.example",
            "jwks": ss_jwks,
        }]
    });
    let patch = send(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .json(&updated),
    )
    .await;
    assert_eq!(patch.status, 200, "{}", patch.text);

    // 1. Classical ES256 update-email token MUST now be rejected on both GET and POST.
    let get_old = browser.open(&es256_link).await.page();
    assert_eq!(
        get_old.status, 400,
        "ES256 update-email GET must fail under pqcOnly: {}",
        get_old.body
    );
    assert!(get_old.has("#error"));
    let confirm_url = world.app.url("/realms/acme/login/update-email");
    let post_old = browser
        .post_form(&confirm_url, &[("token".into(), es256_token)])
        .await;
    assert_eq!(
        post_old.status, 400,
        "ES256 update-email POST must fail under pqcOnly"
    );

    // Issuing a fresh UPDATE_EMAIL under pqcOnly signs with ML-DSA-65 and succeeds.
    let browser2 = Browser::new(&world.app);
    let login2 = browser2.open(&auth_url).await.page();
    let action_page2 = browser2
        .login(&login2, "erin@example.com", "erin-secret-password-1")
        .await
        .page();
    browser2
        .submit(&action_page2, &[("email", "erin-pqc@example.com")], None)
        .await;
    let pqc_link = mailer
        .sent
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .text_body
        .split_whitespace()
        .find(|w| w.contains("/login/update-email?token="))
        .unwrap()
        .to_string();
    let pqc_token = pqc_link.split("token=").nth(1).unwrap().to_string();
    assert_eq!(jws_header(&pqc_token)["alg"], "ML-DSA-65");
    let post_pqc = browser2
        .post_form(&confirm_url, &[("token".into(), pqc_token)])
        .await;
    assert_eq!(post_pqc.status, 200, "ML-DSA-65 update-email must succeed");

    // 2. Under pqcOnly, ES256 software_statement is rejected while ML-DSA-65 succeeds.
    let now = Utc::now().timestamp();
    let ec_ss = ec_key
        .sign(
            &json!({"kid": "ss-ec"}),
            &json!({
                "iss": "https://vendor.example",
                "iat": now,
                "client_name": "Classical Vendor Client",
                "redirect_uris": ["https://vendor.example/cb"],
            }),
        )
        .unwrap();
    let pqc_ss = pqc_key
        .sign(
            &json!({"kid": "ss-pqc"}),
            &json!({
                "iss": "https://vendor.example",
                "iat": now,
                "client_name": "PQC Vendor Client",
                "redirect_uris": ["https://vendor.example/cb"],
            }),
        )
        .unwrap();

    let http = reqwest::Client::new();
    let reg_ec = send(
        http.post(world.app.url("/oauth/register"))
            .json(&json!({ "software_statement": ec_ss })),
    )
    .await;
    assert_eq!(
        reg_ec.status, 400,
        "ES256 software_statement must be rejected under pqcOnly: {}",
        reg_ec.text
    );
    assert_eq!(reg_ec.body["error"], "invalid_software_statement");

    let reg_pqc = send(
        http.post(world.app.url("/oauth/register"))
            .json(&json!({ "software_statement": pqc_ss })),
    )
    .await;
    assert_eq!(
        reg_pqc.status, 201,
        "ML-DSA-65 software_statement must succeed under pqcOnly: {}",
        reg_pqc.text
    );
}
