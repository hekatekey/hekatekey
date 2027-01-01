//! Comprehensive end-to-end tests for full Keycloak UMA 2.0 `uma-ticket`
//! parity (L44, L45, L46):
//! - `claim_token` + `claim_token_format` (pushed base64url JSON & verified OIDC ID Token)
//! - `pct` (Persisted Claims Token) issuance, restoration, and binding defenses
//! - `rpt` upgrade, permission/scope/claim merging, `upgraded: true`, deleted-resource drop,
//!   cross-user/cross-audience/cross-realm rejection, and `tokens.pqcOnly` enforcement
//! - `permission_resource_format=uri` & `permission_resource_matching_uri=true` (including
//!   path traversal normalization)
//! - `response_include_resource_name` & `response_permissions_limit`
//! - `submit_request=true` returning `403 request_submitted` on denied `ownerManagedAccess`
//!   resources vs `403 access_denied` on non-UMA-managed resources
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_server::testing::oauth::claims_of;
use hekatekey_server::testing::oidc::{Authorize, Browser};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp, PASSWORD};
use reqwest::Method;
use serde_json::{json, Value};

const GRANT: &str = "urn:ietf:params:oauth:grant-type:uma-ticket";
const CLAIM_FORMAT_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
const CLAIM_FORMAT_ID_TOKEN: &str = "https://openid.net/specs/openid-connect-core-1_0.html#IDToken";
const RS_A: (&str, &str) = ("orders-api", "orders-secret");
const RS_B: (&str, &str) = ("billing-api", "billing-secret");

fn created_id(resp: &Resp) -> String {
    assert_eq!(resp.status, 201, "{}", resp.text);
    resp.header("location")
        .or_else(|| resp.body["id"].as_str().map(str::to_string))
        .or_else(|| resp.body["_id"].as_str().map(str::to_string))
        .expect("created resource id")
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

fn token_of(resp: &Resp) -> String {
    assert_eq!(resp.status, 200, "{}", resp.text);
    resp.body["access_token"].as_str().unwrap().to_string()
}

fn encode_pushed_claims(claims: &Value) -> String {
    URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap())
}

fn jwt_header(token: &str) -> Value {
    let seg = token.split('.').next().unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(seg).unwrap()).unwrap()
}

fn tamper_signature(jwt: &str) -> String {
    let (body, sig) = jwt.rsplit_once('.').unwrap();
    let mut raw = URL_SAFE_NO_PAD.decode(sig).unwrap();
    raw[0] ^= 0xff;
    format!("{body}.{}", URL_SAFE_NO_PAD.encode(raw))
}

fn unsigned_jwt(payload: &Value) -> String {
    let h = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap());
    format!("{h}.{p}.")
}

async fn setup_realm_with_two_users_and_rs(world: &World) -> (String, String, String, String) {
    let opened = world
        .admin(
            Method::PUT,
            &format!("/clients/{}", world.client),
            json!({ "directAccessGrantsEnabled": true }),
        )
        .await;
    assert_eq!(opened.status, 204, "{}", opened.text);

    let rs_a = created_id(
        &world
            .admin(
                Method::POST,
                "/clients",
                json!({
                    "clientId": RS_A.0,
                    "secret": RS_A.1,
                    "redirectUris": [REDIRECT],
                    "authorizationServicesEnabled": true,
                    "authorizationSettings": {
                        "scopes": [
                            { "name": "read" },
                            { "name": "write" }
                        ]
                    }
                }),
            )
            .await,
    );
    let rs_b = created_id(
        &world
            .admin(
                Method::POST,
                "/clients",
                json!({
                    "clientId": RS_B.0,
                    "secret": RS_B.1,
                    "redirectUris": [REDIRECT],
                    "authorizationServicesEnabled": true,
                    "authorizationSettings": {
                        "scopes": [{ "name": "read" }]
                    }
                }),
            )
            .await,
    );

    let mut tokens = Vec::new();
    for (uname, email) in [("ada", "ada@acme.test"), ("bob", "bob@acme.test")] {
        let uid = created_id(
            &world
                .admin(
                    Method::POST,
                    "/users",
                    json!({
                        "username": uname,
                        "email": email,
                        "enabled": true,
                        "emailVerified": true,
                        "credentials": [{ "type": "password", "value": PASSWORD }]
                    }),
                )
                .await,
        );
        let tok = token_of(
            &world
                .token(&[
                    ("grant_type", "password"),
                    ("username", uname),
                    ("password", PASSWORD),
                ])
                .await,
        );
        tokens.push((uid, tok));
    }
    let ada_tok = tokens[0].1.clone();
    let bob_tok = tokens[1].1.clone();
    (rs_a, rs_b, ada_tok, bob_tok)
}

async fn password_token(world: &World, username: &str) -> String {
    token_of(
        &world
            .token(&[
                ("grant_type", "password"),
                ("username", username),
                ("password", PASSWORD),
            ])
            .await,
    )
}

async fn create_role_and_assign(world: &World, role_name: &str, username: &str) {
    let created = world
        .admin(Method::POST, "/roles", json!({ "name": role_name }))
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let role = world
        .admin(Method::GET, &format!("/roles/{role_name}"), Value::Null)
        .await
        .body;
    let users = world
        .admin(
            Method::GET,
            &format!("/users?username={username}&exact=true"),
            Value::Null,
        )
        .await
        .body;
    let uid = users[0]["id"].as_str().unwrap();
    let mapped = world
        .admin(
            Method::POST,
            &format!("/users/{uid}/role-mappings/realm"),
            json!([role]),
        )
        .await;
    assert_eq!(mapped.status, 204, "{}", mapped.text);
}

async fn uma_grant(world: &World, rs: (&str, &str), fields: &[(&str, &str)]) -> Resp {
    world.token_as(Some(rs), fields).await
}

async fn obtain_id_token(world: &World, email: &str) -> String {
    let browser = Browser::new(&world.app);
    let req = Authorize::new("web", REDIRECT).set("scope", "openid profile email");
    let url = req
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login = browser.open(&url).await.page();
    let landing = browser.login(&login, email, PASSWORD).await;
    let tokens = world.redeem(&landing, &req).await;
    tokens["id_token"].as_str().unwrap().to_string()
}

// ── 1. claim_token (pushed + verified ID token) & pct round-trip/security ──

#[tokio::test(flavor = "multi_thread")]
async fn uma_claim_token_pushed_and_pct_round_trip_and_security() {
    let Some(world) = world("kc_uma_claims_pct").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (rs_a, rs_b, ada_tok, bob_tok) = setup_realm_with_two_users_and_rs(&world).await;
    let srv_a = format!("/clients/{rs_a}/authz/resource-server");
    let srv_b = format!("/clients/{rs_b}/authz/resource-server");

    // Resource 1: governed by a RegexPolicy reading pushed context attribute `tier == ^vip$`.
    let res_ctx = world
        .admin(
            Method::POST,
            &format!("{srv_a}/resource"),
            json!({ "name": "VipVault", "scopes": [{ "name": "read" }] }),
        )
        .await;
    assert_eq!(res_ctx.status, 201, "{}", res_ctx.text);
    let pol_ctx = world
        .admin(
            Method::POST,
            &format!("{srv_a}/policy/regex"),
            json!({
                "name": "vip-context-policy",
                "targetClaim": "tier",
                "pattern": "^vip$",
                "targetContextAttributes": true
            }),
        )
        .await;
    assert_eq!(pol_ctx.status, 201, "{}", pol_ctx.text);
    let perm_ctx = world
        .admin(
            Method::POST,
            &format!("{srv_a}/permission/resource"),
            json!({
                "name": "vip-vault-perm",
                "resources": ["VipVault"],
                "policies": ["vip-context-policy"],
                "decisionStrategy": "UNANIMOUS"
            }),
        )
        .await;
    assert_eq!(perm_ctx.status, 201, "{}", perm_ctx.text);

    // Resource 2: governed by a RegexPolicy reading verified JWT claim `email` (`targetContextAttributes: false`).
    let res_id = world
        .admin(
            Method::POST,
            &format!("{srv_a}/resource"),
            json!({ "name": "VerifiedEmailVault", "scopes": [{ "name": "read" }] }),
        )
        .await;
    assert_eq!(res_id.status, 201, "{}", res_id.text);
    let pol_id = world
        .admin(
            Method::POST,
            &format!("{srv_a}/policy/regex"),
            json!({
                "name": "verified-email-policy",
                "targetClaim": "email",
                "pattern": "^ada@acme\\.test$",
                "targetContextAttributes": false
            }),
        )
        .await;
    assert_eq!(pol_id.status, 201, "{}", pol_id.text);
    let perm_id = world
        .admin(
            Method::POST,
            &format!("{srv_a}/permission/resource"),
            json!({
                "name": "verified-email-perm",
                "resources": ["VerifiedEmailVault"],
                "policies": ["verified-email-policy"],
                "decisionStrategy": "UNANIMOUS"
            }),
        )
        .await;
    assert_eq!(perm_id.status, 201, "{}", perm_id.text);

    // Resource in RS_B for cross-client PCT test.
    let res_b = world
        .admin(
            Method::POST,
            &format!("{srv_b}/resource"),
            json!({ "name": "BillingDoc", "scopes": [{ "name": "read" }] }),
        )
        .await;
    assert_eq!(res_b.status, 201, "{}", res_b.text);

    // Without claim_token -> denied.
    let denied = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "VipVault#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(denied.status, 403, "{}", denied.text);
    assert_eq!(denied.body["error"], "access_denied");

    // 1. Pushed claim_token (base64url JSON) grants access, embeds claims in RPT, and emits `pct`.
    let pushed = encode_pushed_claims(&json!({ "tier": ["vip"], "region": "br" }));
    let granted = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "VipVault#read"),
            ("subject_token", &ada_tok),
            ("claim_token", &pushed),
            ("claim_token_format", CLAIM_FORMAT_JWT),
        ],
    )
    .await;
    assert_eq!(granted.status, 200, "{}", granted.text);
    let pct = granted.body["pct"]
        .as_str()
        .expect("pct emitted when claim_token supplied")
        .to_string();
    let rpt_claims = claims_of(granted.body["access_token"].as_str().unwrap());
    let perm0 = &rpt_claims["authorization"]["permissions"][0];
    assert_eq!(perm0["rsname"], "VipVault");
    assert_eq!(perm0["scopes"], json!(["read"]));
    assert_eq!(perm0["claims"]["tier"], json!(["vip"]));
    assert_eq!(perm0["claims"]["region"], json!(["br"]));

    // 2. Subsequent request using ONLY `pct` restores pushed claims and succeeds.
    let via_pct = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "VipVault#read"),
            ("subject_token", &ada_tok),
            ("pct", &pct),
        ],
    )
    .await;
    assert_eq!(via_pct.status, 200, "{}", via_pct.text);
    let rpt2_claims = claims_of(via_pct.body["access_token"].as_str().unwrap());
    assert_eq!(
        rpt2_claims["authorization"]["permissions"][0]["claims"]["tier"],
        json!(["vip"])
    );

    // 3. Pushed claim_token CANNOT spoof verified JWT claims (`targetContextAttributes: false`).
    let spoof_email = encode_pushed_claims(&json!({ "email": ["ada@acme.test"] }));
    let spoof_attempt = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "VerifiedEmailVault#read"),
            ("subject_token", &bob_tok),
            ("claim_token", &spoof_email),
            ("claim_token_format", CLAIM_FORMAT_JWT),
        ],
    )
    .await;
    assert_eq!(
        spoof_attempt.status, 403,
        "pushed claim must not satisfy verified-claim regex policy: {}",
        spoof_attempt.text
    );

    // 4. Reserved `kc.*` and JWT identity claims in pushed claim_token are rejected (400).
    for reserved in [
        json!({ "kc.time.date_time": ["2020-01-01 00:00:00"] }),
        json!({ "sub": ["forged"] }),
        json!({ "role": ["admin"] }),
    ] {
        let enc = encode_pushed_claims(&reserved);
        let resp = uma_grant(
            &world,
            RS_A,
            &[
                ("grant_type", GRANT),
                ("audience", RS_A.0),
                ("permission", "VipVault#read"),
                ("subject_token", &ada_tok),
                ("claim_token", &enc),
                ("claim_token_format", CLAIM_FORMAT_JWT),
            ],
        )
        .await;
        assert_eq!(resp.status, 400, "{reserved}: {}", resp.text);
        assert_eq!(resp.body["error"], "invalid_request");
    }

    // 5. Tampered PCT, cross-user PCT, and cross-client PCT are all rejected (`400 invalid_grant`).
    let tampered_pct = tamper_signature(&pct);
    for (label, rs, sub, candidate_pct) in [
        (
            "tampered pct",
            RS_A,
            ada_tok.as_str(),
            tampered_pct.as_str(),
        ),
        ("cross-user pct", RS_A, bob_tok.as_str(), pct.as_str()),
        ("cross-client pct", RS_B, ada_tok.as_str(), pct.as_str()),
    ] {
        let perm_arg = if rs.0 == RS_A.0 {
            "VipVault#read"
        } else {
            "BillingDoc#read"
        };
        let resp = uma_grant(
            &world,
            rs,
            &[
                ("grant_type", GRANT),
                ("audience", rs.0),
                ("permission", perm_arg),
                ("subject_token", sub),
                ("pct", candidate_pct),
            ],
        )
        .await;
        assert_eq!(resp.status, 400, "{label}: {}", resp.text);
        assert_eq!(resp.body["error"], "invalid_grant", "{label}");
    }

    // 6. Verified OIDC ID token as `claim_token` (`#IDToken`):
    //    - Ada's real ID token satisfies `verified-email-policy` (`targetContextAttributes: false`).
    //    - Ada's ID token with Bob's subject_token is rejected (`400 invalid_grant`).
    //    - Forged unsigned ID token (`alg: none`) is rejected (`400 invalid_grant`).
    let ada_id_token = obtain_id_token(&world, "ada@acme.test").await;
    let id_ok = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "VerifiedEmailVault#read"),
            ("subject_token", &ada_tok),
            ("claim_token", &ada_id_token),
            ("claim_token_format", CLAIM_FORMAT_ID_TOKEN),
        ],
    )
    .await;
    assert_eq!(id_ok.status, 200, "{}", id_ok.text);
    assert!(id_ok.body["pct"].is_string());

    let id_wrong_sub = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "VerifiedEmailVault#read"),
            ("subject_token", &bob_tok),
            ("claim_token", &ada_id_token),
            ("claim_token_format", CLAIM_FORMAT_ID_TOKEN),
        ],
    )
    .await;
    assert_eq!(id_wrong_sub.status, 400, "{}", id_wrong_sub.text);
    assert_eq!(id_wrong_sub.body["error"], "invalid_grant");

    let forged_id = unsigned_jwt(&claims_of(&ada_id_token));
    for fmt in [CLAIM_FORMAT_ID_TOKEN, CLAIM_FORMAT_JWT] {
        let forged_resp = uma_grant(
            &world,
            RS_A,
            &[
                ("grant_type", GRANT),
                ("audience", RS_A.0),
                ("permission", "VerifiedEmailVault#read"),
                ("subject_token", &ada_tok),
                ("claim_token", &forged_id),
                ("claim_token_format", fmt),
            ],
        )
        .await;
        assert_eq!(forged_resp.status, 400, "{fmt}: {}", forged_resp.text);
        assert_eq!(forged_resp.body["error"], "invalid_grant");
    }

    // 7. Cross-realm PCT rejection.
    let token_resp = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(token_resp.status, 200);
    let op_api = bearer(token_resp.body["access_token"].as_str().unwrap());
    let created_other = send(
        op_api
            .post(world.app.url("/admin/realms"))
            .json(&json!({ "realm": "other", "enabled": true })),
    )
    .await;
    assert_eq!(created_other.status, 201, "{}", created_other.text);
    let other_rs = send(
        op_api
            .post(world.app.url("/admin/realms/other/clients"))
            .json(&json!({
                "clientId": RS_A.0,
                "secret": RS_A.1,
                "redirectUris": [REDIRECT],
                "authorizationServicesEnabled": true,
                "authorizationSettings": { "scopes": [{ "name": "read" }] }
            })),
    )
    .await;
    assert_eq!(other_rs.status, 201, "{}", other_rs.text);
    let cross_realm_pct = send(
        reqwest::Client::new()
            .post(world.app.url("/realms/other/protocol/openid-connect/token"))
            .basic_auth(RS_A.0, Some(RS_A.1))
            .form(&[
                ("grant_type", GRANT),
                ("audience", RS_A.0),
                ("permission", "VipVault#read"),
                ("pct", pct.as_str()),
            ]),
    )
    .await;
    assert_eq!(cross_realm_pct.status, 400, "{}", cross_realm_pct.text);
    assert_eq!(cross_realm_pct.body["error"], "invalid_grant");

    world.done().await;
}

// ── 2. RPT upgrade, merging, deleted-resource drop, security & pqcOnly ─────

#[tokio::test(flavor = "multi_thread")]
async fn uma_rpt_upgrade_merge_and_security_including_pqc_only() {
    let Some(world) = world("kc_uma_rpt_upgrade").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (rs_a, rs_b, _ada_tok_initial, bob_tok) = setup_realm_with_two_users_and_rs(&world).await;
    create_role_and_assign(&world, "operator", "ada").await;
    let ada_tok = password_token(&world, "ada").await;
    let srv_a = format!("/clients/{rs_a}/authz/resource-server");
    let srv_b = format!("/clients/{rs_b}/authz/resource-server");

    let orders_id = created_id(
        &world
            .admin(
                Method::POST,
                &format!("{srv_a}/resource"),
                json!({ "name": "Orders", "scopes": [{ "name": "read" }, { "name": "write" }] }),
            )
            .await,
    );
    let invoices_id = created_id(
        &world
            .admin(
                Method::POST,
                &format!("{srv_a}/resource"),
                json!({ "name": "Invoices", "scopes": [{ "name": "read" }] }),
            )
            .await,
    );
    let _secrets = created_id(
        &world
            .admin(
                Method::POST,
                &format!("{srv_a}/resource"),
                json!({ "name": "Secrets", "scopes": [{ "name": "read" }] }),
            )
            .await,
    );
    let _billing = created_id(
        &world
            .admin(
                Method::POST,
                &format!("{srv_b}/resource"),
                json!({ "name": "Billing", "scopes": [{ "name": "read" }] }),
            )
            .await,
    );

    let role_pol = world
        .admin(
            Method::POST,
            &format!("{srv_a}/policy/role"),
            json!({ "name": "op-role", "roles": [{ "id": "operator" }] }),
        )
        .await;
    assert_eq!(role_pol.status, 201, "{}", role_pol.text);
    for (pname, rname) in [("p-orders", "Orders"), ("p-invoices", "Invoices")] {
        let p = world
            .admin(
                Method::POST,
                &format!("{srv_a}/permission/resource"),
                json!({
                    "name": pname,
                    "resources": [rname],
                    "policies": ["op-role"],
                    "decisionStrategy": "UNANIMOUS"
                }),
            )
            .await;
        assert_eq!(p.status, 201, "{}", p.text);
    }

    // 1. Initial RPT grants Orders#read with pushed claim `region=br`.
    let pushed1 = encode_pushed_claims(&json!({ "region": "br" }));
    let rpt1_resp = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#read"),
            ("subject_token", &ada_tok),
            ("claim_token", &pushed1),
            ("claim_token_format", CLAIM_FORMAT_JWT),
        ],
    )
    .await;
    assert_eq!(rpt1_resp.status, 200, "{}", rpt1_resp.text);
    assert!(rpt1_resp.body.get("upgraded").is_none());
    let rpt1 = rpt1_resp.body["access_token"].as_str().unwrap().to_string();

    // 2. Upgrade RPT with Orders#write + Invoices#read -> `upgraded: true` + merged scopes & claims.
    let pushed2 = encode_pushed_claims(&json!({ "channel": "api" }));
    let rpt2_resp = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#write"),
            ("permission", "Invoices#read"),
            ("subject_token", &ada_tok),
            ("rpt", &rpt1),
            ("claim_token", &pushed2),
            ("claim_token_format", CLAIM_FORMAT_JWT),
        ],
    )
    .await;
    assert_eq!(rpt2_resp.status, 200, "{}", rpt2_resp.text);
    assert_eq!(rpt2_resp.body["upgraded"], json!(true));
    let rpt2 = rpt2_resp.body["access_token"].as_str().unwrap().to_string();
    let rpt2_claims = claims_of(&rpt2);
    let perms = rpt2_claims["authorization"]["permissions"]
        .as_array()
        .unwrap();
    assert_eq!(perms.len(), 2, "{perms:?}");
    let orders_perm = perms.iter().find(|p| p["rsid"] == orders_id).unwrap();
    assert_eq!(orders_perm["rsname"], "Orders");
    assert_eq!(orders_perm["scopes"], json!(["read", "write"]));
    assert_eq!(orders_perm["claims"]["region"], json!(["br"]));
    assert_eq!(orders_perm["claims"]["channel"], json!(["api"]));
    let invoices_perm = perms.iter().find(|p| p["rsid"] == invoices_id).unwrap();
    assert_eq!(invoices_perm["rsname"], "Invoices");
    assert_eq!(invoices_perm["scopes"], json!(["read"]));

    // 3. Upgrade with denied permission (`Secrets#read`) fails with 403.
    let denied_upgrade = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Secrets#read"),
            ("subject_token", &ada_tok),
            ("rpt", &rpt2),
        ],
    )
    .await;
    assert_eq!(denied_upgrade.status, 403, "{}", denied_upgrade.text);
    assert_eq!(denied_upgrade.body["error"], "access_denied");

    // 4. Revoking the role governing a carried-over permission drops it on RPT upgrade
    //    in BOTH token mode AND `response_mode=permissions` (no stale privilege persistence).
    create_role_and_assign(&world, "invoice-auditor", "ada").await;
    let ada_tok = password_token(&world, "ada").await;
    let inv_pol = world
        .admin(
            Method::POST,
            &format!("{srv_a}/policy/role"),
            json!({ "name": "inv-auditor-role", "roles": [{ "id": "invoice-auditor" }] }),
        )
        .await;
    assert_eq!(inv_pol.status, 201, "{}", inv_pol.text);
    let inv_perm_list = world
        .admin(
            Method::GET,
            &format!("{srv_a}/permission?name=p-invoices"),
            Value::Null,
        )
        .await;
    let inv_perm_id = inv_perm_list.body[0]["id"].as_str().unwrap().to_string();
    let upd_inv_perm = world
        .admin(
            Method::PUT,
            &format!("{srv_a}/permission/resource/{inv_perm_id}"),
            json!({
                "id": inv_perm_id,
                "name": "p-invoices",
                "resources": ["Invoices"],
                "policies": ["inv-auditor-role"],
                "decisionStrategy": "UNANIMOUS"
            }),
        )
        .await;
    assert_eq!(upd_inv_perm.status, 201, "{}", upd_inv_perm.text);

    // Mint an RPT holding BOTH Orders#read (via `operator`) and Invoices#read (via `invoice-auditor`).
    let both_resp = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#read"),
            ("permission", "Invoices#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(both_resp.status, 200, "{}", both_resp.text);
    let both_rpt = both_resp.body["access_token"].as_str().unwrap().to_string();
    assert_eq!(
        claims_of(&both_rpt)["authorization"]["permissions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    // Revoke `invoice-auditor` from Ada -> Invoices#read is no longer granted.
    let ada_users = world
        .admin(Method::GET, "/users?username=ada&exact=true", Value::Null)
        .await
        .body;
    let ada_uid = ada_users[0]["id"].as_str().unwrap();
    let inv_role = world
        .admin(Method::GET, "/roles/invoice-auditor", Value::Null)
        .await
        .body;
    let unmap = world
        .admin(
            Method::DELETE,
            &format!("/users/{ada_uid}/role-mappings/realm"),
            json!([inv_role]),
        )
        .await;
    assert_eq!(unmap.status, 204, "{}", unmap.text);

    // Upgrade `both_rpt` asking for Orders#write:
    // - Token mode MUST carry Orders (`["read", "write"]`) and DROP revoked Invoices!
    // - `response_mode=permissions` MUST also DROP revoked Invoices!
    let reeval_rpt = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#write"),
            ("subject_token", &ada_tok),
            ("rpt", &both_rpt),
        ],
    )
    .await;
    assert_eq!(reeval_rpt.status, 200, "{}", reeval_rpt.text);
    assert_eq!(reeval_rpt.body["upgraded"], json!(true));
    let reeval_perms = claims_of(reeval_rpt.body["access_token"].as_str().unwrap())
        ["authorization"]["permissions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        reeval_perms.len(),
        1,
        "revoked Invoices permission must be dropped on RPT upgrade: {reeval_perms:?}"
    );
    assert_eq!(reeval_perms[0]["rsid"], orders_id);
    assert_eq!(reeval_perms[0]["scopes"], json!(["read", "write"]));

    let reeval_list = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "permissions"),
            ("permission", "Orders#write"),
            ("subject_token", &ada_tok),
            ("rpt", &both_rpt),
        ],
    )
    .await;
    assert_eq!(reeval_list.status, 200, "{}", reeval_list.text);
    let list_arr = reeval_list.body.as_array().unwrap();
    assert_eq!(
        list_arr.len(),
        1,
        "revoked Invoices permission must be dropped in response_mode=permissions: {list_arr:?}"
    );
    assert_eq!(list_arr[0]["rsid"], orders_id);

    // 4b. Removing every scope that a carried-over scoped permission held MUST drop
    //     that resource entry on RPT upgrade rather than widening it into an unscoped
    //     resource-wide grant!
    let rebind_inv = world
        .admin(
            Method::PUT,
            &format!("{srv_a}/permission/resource/{inv_perm_id}"),
            json!({
                "id": inv_perm_id,
                "name": "p-invoices",
                "resources": ["Invoices"],
                "policies": ["op-role"],
                "decisionStrategy": "UNANIMOUS"
            }),
        )
        .await;
    assert_eq!(rebind_inv.status, 201, "{}", rebind_inv.text);
    // Replace Invoices' scopes from ["read"] to ["write"] so the carried-over
    // `Invoices#read` in `rpt2` no longer has any valid scope on the resource.
    let swap_scopes = world
        .admin(
            Method::PUT,
            &format!("{srv_a}/resource/{invoices_id}"),
            json!({
                "name": "Invoices",
                "scopes": [{ "name": "write" }]
            }),
        )
        .await;
    assert_eq!(swap_scopes.status, 204, "{}", swap_scopes.text);
    let dropped_scoped = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#read"),
            ("subject_token", &ada_tok),
            ("rpt", &rpt2),
        ],
    )
    .await;
    assert_eq!(dropped_scoped.status, 200, "{}", dropped_scoped.text);
    let dropped_scoped_perms = claims_of(dropped_scoped.body["access_token"].as_str().unwrap())
        ["authorization"]["permissions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(
        dropped_scoped_perms.len(),
        1,
        "Invoices with all prior scopes removed must be dropped, not widened to unscoped: {dropped_scoped_perms:?}"
    );
    assert_eq!(dropped_scoped_perms[0]["rsid"], orders_id);

    // 5. Delete Invoices, then upgrade again -> deleted resource is NOT carried over.
    let del_inv = world
        .admin(
            Method::DELETE,
            &format!("{srv_a}/resource/{invoices_id}"),
            Value::Null,
        )
        .await;
    assert_eq!(del_inv.status, 204, "{}", del_inv.text);
    let rpt3_resp = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#read"),
            ("subject_token", &ada_tok),
            ("rpt", &rpt2),
        ],
    )
    .await;
    assert_eq!(rpt3_resp.status, 200, "{}", rpt3_resp.text);
    let rpt3_perms = claims_of(rpt3_resp.body["access_token"].as_str().unwrap())["authorization"]
        ["permissions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(rpt3_perms.len(), 1, "{rpt3_perms:?}");
    assert_eq!(rpt3_perms[0]["rsid"], orders_id);

    // 5. Security negatives: cross-user, cross-audience, non-RPT access token, tampered RPT.
    let tampered_rpt = tamper_signature(&rpt1);
    for (label, rs, sub, candidate_rpt, perm) in [
        (
            "cross-user rpt",
            RS_A,
            bob_tok.as_str(),
            rpt1.as_str(),
            "Orders#read",
        ),
        (
            "cross-aud rpt",
            RS_B,
            ada_tok.as_str(),
            rpt1.as_str(),
            "Billing#read",
        ),
        (
            "non-rpt access token",
            RS_A,
            ada_tok.as_str(),
            ada_tok.as_str(),
            "Orders#read",
        ),
        (
            "tampered rpt",
            RS_A,
            ada_tok.as_str(),
            tampered_rpt.as_str(),
            "Orders#read",
        ),
    ] {
        let resp = uma_grant(
            &world,
            rs,
            &[
                ("grant_type", GRANT),
                ("audience", rs.0),
                ("permission", perm),
                ("subject_token", sub),
                ("rpt", candidate_rpt),
            ],
        )
        .await;
        assert_eq!(resp.status, 400, "{label}: {}", resp.text);
        assert_eq!(resp.body["error"], "invalid_grant", "{label}");
    }

    // 6. Strict `tokens.pqcOnly`: classical RS256 RPT is rejected on upgrade; ML-DSA-65 RPT succeeds.
    let set_rs256 = send(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({
                "publicUrl": world.app.base,
                "tokens": { "signingAlgorithm": "RS256", "pqcOnly": false }
            })),
    )
    .await;
    assert_eq!(set_rs256.status, 200, "{}", set_rs256.text);
    let rs256_rpt_resp = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(rs256_rpt_resp.status, 200, "{}", rs256_rpt_resp.text);
    let rs256_rpt = rs256_rpt_resp.body["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(jwt_header(&rs256_rpt)["alg"], "RS256");

    let enable_pqc = send(
        world
            .owner
            .api
            .put(world.app.url("/admin/settings"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({
                "publicUrl": world.app.base,
                "tokens": {
                    "signingAlgorithm": "ML-DSA-65",
                    "responseSigningAlgorithm": "ML-DSA-65",
                    "pqcOnly": true
                }
            })),
    )
    .await;
    assert_eq!(enable_pqc.status, 200, "{}", enable_pqc.text);

    // Refresh Ada's subject_token under ML-DSA-65 so subject_token passes pqcOnly.
    let ada_pqc_tok = token_of(
        &world
            .token(&[
                ("grant_type", "password"),
                ("username", "ada"),
                ("password", PASSWORD),
            ])
            .await,
    );
    let classical_upgrade = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#write"),
            ("subject_token", &ada_pqc_tok),
            ("rpt", &rs256_rpt),
        ],
    )
    .await;
    assert_eq!(
        classical_upgrade.status, 400,
        "RS256 RPT must be refused under pqcOnly: {}",
        classical_upgrade.text
    );
    assert_eq!(classical_upgrade.body["error"], "invalid_grant");

    // ML-DSA-65 RPT mint + upgrade succeeds under pqcOnly.
    let pqc_rpt1 = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#read"),
            ("subject_token", &ada_pqc_tok),
        ],
    )
    .await;
    assert_eq!(pqc_rpt1.status, 200, "{}", pqc_rpt1.text);
    let pqc_tok1 = pqc_rpt1.body["access_token"].as_str().unwrap();
    assert_eq!(jwt_header(pqc_tok1)["alg"], "ML-DSA-65");
    let pqc_rpt2 = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#write"),
            ("subject_token", &ada_pqc_tok),
            ("rpt", pqc_tok1),
        ],
    )
    .await;
    assert_eq!(pqc_rpt2.status, 200, "{}", pqc_rpt2.text);
    assert_eq!(pqc_rpt2.body["upgraded"], json!(true));
    assert_eq!(
        jwt_header(pqc_rpt2.body["access_token"].as_str().unwrap())["alg"],
        "ML-DSA-65"
    );

    world.done().await;
}

// ── 3. URI matching, response controls, submit_request & exact error codes ─

#[tokio::test(flavor = "multi_thread")]
async fn uma_uri_matching_response_controls_and_submit_request() {
    let Some(world) = world("kc_uma_uri_submit").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (rs_a, _rs_b, _ada_tok_initial, _bob_tok) = setup_realm_with_two_users_and_rs(&world).await;
    create_role_and_assign(&world, "order-viewer", "ada").await;
    let ada_tok = password_token(&world, "ada").await;
    let srv_a = format!("/clients/{rs_a}/authz/resource-server");

    for body in [
        json!({
            "name": "OrdersWildcard",
            "uris": ["/api/orders/*"],
            "scopes": [{ "name": "read" }, { "name": "write" }]
        }),
        json!({
            "name": "OrdersExact",
            "uris": ["/api/orders"],
            "scopes": [{ "name": "read" }]
        }),
        json!({
            "name": "OwnerManagedDoc",
            "uris": ["/api/private/doc"],
            "ownerManagedAccess": true,
            "scopes": [{ "name": "read" }]
        }),
        json!({
            "name": "ServerLockedDoc",
            "uris": ["/api/secrets"],
            "ownerManagedAccess": false,
            "scopes": [{ "name": "read" }]
        }),
    ] {
        let r = world
            .admin(Method::POST, &format!("{srv_a}/resource"), body)
            .await;
        assert_eq!(r.status, 201, "{}", r.text);
    }

    let role_pol = world
        .admin(
            Method::POST,
            &format!("{srv_a}/policy/role"),
            json!({ "name": "viewer-role", "roles": [{ "id": "order-viewer" }] }),
        )
        .await;
    assert_eq!(role_pol.status, 201, "{}", role_pol.text);
    for (pname, rname) in [
        ("perm-orders-wild", "OrdersWildcard"),
        ("perm-orders-exact", "OrdersExact"),
    ] {
        let p = world
            .admin(
                Method::POST,
                &format!("{srv_a}/permission/resource"),
                json!({
                    "name": pname,
                    "resources": [rname],
                    "policies": ["viewer-role"],
                    "decisionStrategy": "UNANIMOUS"
                }),
            )
            .await;
        assert_eq!(p.status, 201, "{}", p.text);
    }

    // 1. Exact URI match with `permission_resource_format=uri`.
    let exact = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "permissions"),
            ("permission_resource_format", "uri"),
            ("permission", "/api/orders#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(exact.status, 200, "{}", exact.text);
    assert_eq!(exact.body[0]["rsname"], "OrdersExact");

    // 2. Wildcard URI requires `permission_resource_matching_uri=true`.
    let wild_off = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "decision"),
            ("permission_resource_format", "uri"),
            ("permission_resource_matching_uri", "false"),
            ("permission", "/api/orders/123#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(wild_off.status, 400, "{}", wild_off.text);
    assert_eq!(wild_off.body["error"], "invalid_resource");

    let wild_on = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "permissions"),
            ("permission_resource_format", "uri"),
            ("permission_resource_matching_uri", "true"),
            ("permission", "/api/orders/123#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(wild_on.status, 200, "{}", wild_on.text);
    assert_eq!(wild_on.body[0]["rsname"], "OrdersWildcard");
    assert_eq!(wild_on.body[0]["scopes"], json!(["read"]));

    // 3. Path traversal `/api/orders/../secrets#read` resolves to `/api/secrets` (denied), NOT `/api/orders/*`.
    let traversal = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "decision"),
            ("permission_resource_format", "uri"),
            ("permission_resource_matching_uri", "true"),
            ("permission", "/api/orders/../secrets#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(traversal.status, 403, "{}", traversal.text);
    assert_eq!(traversal.body["error"], "access_denied");

    // 4. `response_include_resource_name=false` & `response_permissions_limit=1`.
    let compact_perms = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "permissions"),
            ("permission", "OrdersWildcard#read"),
            ("permission", "OrdersExact#read"),
            ("response_include_resource_name", "false"),
            ("response_permissions_limit", "1"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(compact_perms.status, 200, "{}", compact_perms.text);
    let arr = compact_perms.body.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert!(arr[0].get("rsname").is_none());
    assert!(arr[0].get("rsid").is_some());

    let compact_rpt = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "OrdersWildcard#read"),
            ("permission", "OrdersExact#read"),
            ("response_include_resource_name", "false"),
            ("response_permissions_limit", "1"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(compact_rpt.status, 200, "{}", compact_rpt.text);
    let rpt_perms = claims_of(compact_rpt.body["access_token"].as_str().unwrap())["authorization"]
        ["permissions"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(rpt_perms.len(), 1);
    assert!(rpt_perms[0].get("rsname").is_none());

    // 5. `submit_request=true`:
    //    - Denied resource with `ownerManagedAccess: true` -> 403 `request_submitted`.
    //    - Denied resource with `ownerManagedAccess: false` -> 403 `access_denied`.
    //    - Granted resource with `submit_request=true` -> 200.
    let submitted_decision = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "decision"),
            ("permission", "OwnerManagedDoc#read"),
            ("submit_request", "true"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(
        submitted_decision.status, 403,
        "{}",
        submitted_decision.text
    );
    assert_eq!(submitted_decision.body["error"], "request_submitted");

    let submitted_rpt = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "OwnerManagedDoc#read"),
            ("submit_request", "true"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(submitted_rpt.status, 403, "{}", submitted_rpt.text);
    assert_eq!(submitted_rpt.body["error"], "request_submitted");

    let not_uma_managed = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "decision"),
            ("permission", "ServerLockedDoc#read"),
            ("submit_request", "true"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(not_uma_managed.status, 403, "{}", not_uma_managed.text);
    assert_eq!(not_uma_managed.body["error"], "access_denied");

    let granted_with_submit = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("response_mode", "decision"),
            ("permission", "OrdersExact#read"),
            ("submit_request", "true"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(
        granted_with_submit.status, 200,
        "{}",
        granted_with_submit.text
    );
    assert_eq!(granted_with_submit.body["result"], json!(true));

    // 6. Exact 400 error codes: `invalid_resource` & `invalid_scope`.
    let bad_res = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "DoesNotExist#read"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(bad_res.status, 400, "{}", bad_res.text);
    assert_eq!(bad_res.body["error"], "invalid_resource");

    let bad_scope = uma_grant(
        &world,
        RS_A,
        &[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "OrdersExact#write"),
            ("subject_token", &ada_tok),
        ],
    )
    .await;
    assert_eq!(bad_scope.status, 400, "{}", bad_scope.text);
    assert_eq!(bad_scope.body["error"], "invalid_scope");

    world.done().await;
}

// ── 4. Official Keycloak AuthzClient compatibility: Bearer UMA grant + -1 sentinel ──

#[tokio::test(flavor = "multi_thread")]
async fn uma_authz_client_bearer_grant_and_unpaged_sentinel() {
    let Some(world) = world("kc_uma_bearer_sentinel").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let (rs_a, _rs_b, _ada_tok_initial, _bob_tok) = setup_realm_with_two_users_and_rs(&world).await;
    create_role_and_assign(&world, "order-reader", "ada").await;
    let ada_tok = password_token(&world, "ada").await;
    let srv_a = format!("/clients/{rs_a}/authz/resource-server");

    let orders_id = created_id(
        &world
            .admin(
                Method::POST,
                &format!("{srv_a}/resource"),
                json!({
                    "name": "Orders",
                    "uris": ["/api/orders/*"],
                    "scopes": [{ "name": "read" }, { "name": "write" }]
                }),
            )
            .await,
    );
    let role_pol = world
        .admin(
            Method::POST,
            &format!("{srv_a}/policy/role"),
            json!({ "name": "reader-role", "roles": [{ "id": "order-reader" }] }),
        )
        .await;
    assert_eq!(role_pol.status, 201, "{}", role_pol.text);
    let perm = world
        .admin(
            Method::POST,
            &format!("{srv_a}/permission/resource"),
            json!({
                "name": "orders-perm",
                "resources": ["Orders"],
                "policies": ["reader-role"],
                "decisionStrategy": "UNANIMOUS"
            }),
        )
        .await;
    assert_eq!(perm.status, 201, "{}", perm.text);

    // 1. Protection API `?first=-1&max=-1` sentinel (used by official `keycloak-authz-client`)
    //    succeeds with 200, while values < -1 are rejected with 400.
    let pat = token_of(
        &world
            .token_as(Some(RS_A), &[("grant_type", "client_credentials")])
            .await,
    );
    let pat_client = bearer(&pat);
    let sentinel = send(
        pat_client.get(
            world
                .app
                .url("/realms/acme/authz/protection/resource_set?first=-1&max=-1"),
        ),
    )
    .await;
    assert_eq!(sentinel.status, 200, "{}", sentinel.text);
    assert!(sentinel
        .body
        .as_array()
        .unwrap()
        .iter()
        .any(|id| id == &json!(orders_id)));

    for bad_q in ["first=-2", "max=-2", "first=-5&max=-1"] {
        let bad = send(pat_client.get(world.app.url(&format!(
            "/realms/acme/authz/protection/resource_set?{bad_q}"
        ))))
        .await;
        assert_eq!(bad.status, 400, "{bad_q}: {}", bad.text);
    }

    // 1b. Official `keycloak-authz-client:26.x` / `PolicyEnforcer` query shapes
    //     where `matchingUri` is a boolean (`true`/`false`) modifying `uri`.
    let by_name = send(pat_client.get(world.app.url(&format!(
        "/realms/acme/authz/protection/resource_set?name=Orders&owner={}&matchingUri=false&exactName=true&deep=true&max=-1",
        RS_A.0
    ))))
    .await;
    assert_eq!(by_name.status, 200, "{}", by_name.text);
    let by_name_arr = by_name.body.as_array().unwrap();
    assert_eq!(by_name_arr.len(), 1, "{}", by_name.text);
    assert_eq!(by_name_arr[0]["_id"], orders_id);
    assert_eq!(by_name_arr[0]["name"], "Orders");

    let by_matching_uri = send(pat_client.get(world.app.url(
        "/realms/acme/authz/protection/resource_set?uri=%2Fapi%2Forders%2F42&matchingUri=true&exactName=false&deep=true&max=-1",
    )))
    .await;
    assert_eq!(by_matching_uri.status, 200, "{}", by_matching_uri.text);
    let by_uri_arr = by_matching_uri.body.as_array().unwrap();
    assert_eq!(by_uri_arr.len(), 1, "{}", by_matching_uri.text);
    assert_eq!(by_uri_arr[0]["_id"], orders_id);

    let eager_load = send(pat_client.get(world.app.url(
        "/realms/acme/authz/protection/resource_set?matchingUri=false&exactName=false&deep=true&max=-1",
    )))
    .await;
    assert_eq!(eager_load.status, 200, "{}", eager_load.text);
    let eager_arr = eager_load.body.as_array().unwrap();
    assert!(
        eager_arr.iter().any(|r| r["_id"] == orders_id),
        "{}",
        eager_load.text
    );

    // 2. Bearer UMA grant without client credentials (`audience` + `permission`),
    //    matching `AuthzClient.authorization(userAccessToken).authorize(req)`.
    let token_url = world.app.url("/realms/acme/protocol/openid-connect/token");
    let pushed = encode_pushed_claims(&json!({ "channel": "java-authz-client" }));
    let bearer_rpt_resp = send(bearer(&ada_tok).post(&token_url).form(&[
        ("grant_type", GRANT),
        ("audience", RS_A.0),
        ("permission", "Orders#read"),
        ("claim_token", pushed.as_str()),
        ("claim_token_format", CLAIM_FORMAT_JWT),
    ]))
    .await;
    assert_eq!(bearer_rpt_resp.status, 200, "{}", bearer_rpt_resp.text);
    let bearer_rpt = bearer_rpt_resp.body["access_token"]
        .as_str()
        .unwrap()
        .to_string();
    let bearer_pct = bearer_rpt_resp.body["pct"]
        .as_str()
        .expect("pct returned on bearer uma-ticket")
        .to_string();
    let aud_has = |claims: &Value, expected: &str| {
        claims["aud"].as_str() == Some(expected)
            || claims["aud"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(expected)))
    };
    let rpt_claims = claims_of(&bearer_rpt);
    assert!(aud_has(&rpt_claims, RS_A.0), "aud={}", rpt_claims["aud"]);
    assert_eq!(rpt_claims["azp"], json!("web"));
    assert_eq!(
        rpt_claims["authorization"]["permissions"][0]["rsname"],
        "Orders"
    );
    assert_eq!(
        rpt_claims["authorization"]["permissions"][0]["scopes"],
        json!(["read"])
    );

    // 3. Upgrade Bearer-issued RPT + restore PCT via Bearer UMA grant.
    let upgraded_resp = send(bearer(&ada_tok).post(&token_url).form(&[
        ("grant_type", GRANT),
        ("audience", RS_A.0),
        ("permission", "Orders#write"),
        ("rpt", bearer_rpt.as_str()),
        ("pct", bearer_pct.as_str()),
    ]))
    .await;
    assert_eq!(upgraded_resp.status, 200, "{}", upgraded_resp.text);
    assert_eq!(upgraded_resp.body["upgraded"], json!(true));
    let upgraded_claims = claims_of(upgraded_resp.body["access_token"].as_str().unwrap());
    assert_eq!(
        upgraded_claims["authorization"]["permissions"][0]["scopes"],
        json!(["read", "write"])
    );
    assert_eq!(
        upgraded_claims["authorization"]["permissions"][0]["claims"]["channel"],
        json!(["java-authz-client"])
    );

    // 4. Bearer UMA grant with a Protection API permission ticket (without `audience`,
    //    resolving resource server from the ticket itself).
    let ticket_resp = send(
        pat_client
            .post(world.app.url("/realms/acme/authz/protection/permission"))
            .json(&json!([{ "resource_id": orders_id, "resource_scopes": ["read"] }])),
    )
    .await;
    assert_eq!(ticket_resp.status, 201, "{}", ticket_resp.text);
    let ticket = ticket_resp.body["ticket"].as_str().unwrap().to_string();

    // Mismatched audience alongside ticket is rejected before burning the ticket.
    let mismatch = send(bearer(&ada_tok).post(&token_url).form(&[
        ("grant_type", GRANT),
        ("audience", RS_B.0),
        ("ticket", ticket.as_str()),
    ]))
    .await;
    assert_eq!(mismatch.status, 400, "{}", mismatch.text);
    assert_eq!(mismatch.body["error"], "invalid_grant");

    // Valid ticket with Bearer token and no `audience` succeeds and mints RPT.
    let via_ticket = send(
        bearer(&ada_tok)
            .post(&token_url)
            .form(&[("grant_type", GRANT), ("ticket", ticket.as_str())]),
    )
    .await;
    assert_eq!(via_ticket.status, 200, "{}", via_ticket.text);
    let ticket_claims = claims_of(via_ticket.body["access_token"].as_str().unwrap());
    assert!(
        aud_has(&ticket_claims, RS_A.0),
        "aud={}",
        ticket_claims["aud"]
    );
    assert_eq!(
        ticket_claims["authorization"]["permissions"][0]["rsid"],
        orders_id
    );

    // 5. Security negatives on Bearer UMA grant:
    //    - Tampered Bearer token -> 401 invalid_token
    //    - PCT passed as Bearer token -> 401 invalid_token
    //    - RPT passed as Bearer token -> 401 invalid_token
    //    - Conflicting `subject_token` alongside Bearer -> 400 invalid_request
    //    - Wrong `client_secret` alongside Bearer -> MUST NOT fall back to Bearer (401 invalid_client)
    //    - Cross-realm Bearer token -> 401 invalid_token
    let tampered_bearer = tamper_signature(&ada_tok);
    for (label, bad_bearer) in [
        ("tampered bearer", tampered_bearer.as_str()),
        ("pct as bearer", bearer_pct.as_str()),
        ("rpt as bearer", bearer_rpt.as_str()),
    ] {
        let resp = send(bearer(bad_bearer).post(&token_url).form(&[
            ("grant_type", GRANT),
            ("audience", RS_A.0),
            ("permission", "Orders#read"),
        ]))
        .await;
        assert_eq!(resp.status, 401, "{label}: {}", resp.text);
        assert!(resp.body["error"].is_string(), "{label}: {}", resp.text);
    }

    let conflict_subject = send(bearer(&ada_tok).post(&token_url).form(&[
        ("grant_type", GRANT),
        ("audience", RS_A.0),
        ("permission", "Orders#read"),
        ("subject_token", ada_tok.as_str()),
    ]))
    .await;
    assert_eq!(conflict_subject.status, 400, "{}", conflict_subject.text);
    assert_eq!(conflict_subject.body["error"], "invalid_request");

    let no_fallback_on_bad_secret = send(bearer(&ada_tok).post(&token_url).form(&[
        ("grant_type", GRANT),
        ("client_id", RS_A.0),
        ("client_secret", "wrong-secret"),
        ("audience", RS_A.0),
        ("permission", "Orders#read"),
    ]))
    .await;
    assert_eq!(
        no_fallback_on_bad_secret.status, 401,
        "must not silently fall back to Bearer when client credentials fail: {}",
        no_fallback_on_bad_secret.text
    );
    assert_eq!(no_fallback_on_bad_secret.body["error"], "invalid_client");

    // Cross-realm Bearer token rejected (401 invalid_token).
    let op_tok = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    assert_eq!(op_tok.status, 200);
    let op_api = bearer(op_tok.body["access_token"].as_str().unwrap());
    let other_realm = send(
        op_api
            .post(world.app.url("/admin/realms"))
            .json(&json!({ "realm": "other-uma", "enabled": true })),
    )
    .await;
    assert_eq!(other_realm.status, 201, "{}", other_realm.text);
    let other_rs = send(
        op_api
            .post(world.app.url("/admin/realms/other-uma/clients"))
            .json(&json!({
                "clientId": RS_A.0,
                "secret": RS_A.1,
                "redirectUris": [REDIRECT],
                "authorizationServicesEnabled": true,
                "authorizationSettings": { "scopes": [{ "name": "read" }] }
            })),
    )
    .await;
    assert_eq!(other_rs.status, 201, "{}", other_rs.text);
    let cross_realm_bearer = send(
        bearer(&ada_tok)
            .post(
                world
                    .app
                    .url("/realms/other-uma/protocol/openid-connect/token"),
            )
            .form(&[
                ("grant_type", GRANT),
                ("audience", RS_A.0),
                ("permission", "Orders#read"),
            ]),
    )
    .await;
    assert_eq!(
        cross_realm_bearer.status, 401,
        "{}",
        cross_realm_bearer.text
    );
    assert!(
        cross_realm_bearer.body["error"].is_string(),
        "{}",
        cross_realm_bearer.text
    );

    world.done().await;
}
