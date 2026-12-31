//! Portable end-to-end tests for:
//! - Organization email domains (exact, wildcard `*.domain`, `ANY`, `verified`
//!   enforcement, cross-realm isolation) and identity-first sign-in routing;
//! - First Broker Login `idp-review-profile` (`on`, `missing`, `off`, CSRF,
//!   email/username collision protection);
//! - First Broker Login `idp-confirm-link` (password + MFA verification before
//!   linking, wrong-password rejection, cross-org refusal).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::collections::HashMap;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use chrono::{Duration, Utc};
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::webauthn::{
    cbor, encode_cose_public_key, CosePublicKey, FLAG_ATTESTED_CREDENTIAL_DATA,
    FLAG_BACKUP_ELIGIBLE, FLAG_BACKUP_STATE, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use hekatekey_server::testing::oauth::now;
use hekatekey_server::testing::oidc::{query_params, Authorize, Browser, Landing, Page, PASSWORD};
use hekatekey_server::testing::realm::{world_reaching, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::tls::{Route, TestHttps};
use rand_core::{OsRng, RngCore};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SECRET: &str = "broker-test-secret-42";

struct BrokerEnv {
    world: World,
    up: TestHttps,
    key: JwsSigningKey,
}

impl BrokerEnv {
    async fn new(label: &str) -> Option<Self> {
        let up = TestHttps::start().await;
        let world = world_reaching(label, json!({}), Some(&up)).await?;
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let jwk = key.public_jwk("k1").unwrap();
        up.set("/jwks", Route::json(&json!({ "keys": [jwk] })));
        Some(Self { world, up, key })
    }

    async fn create_idp(&self, alias: &str, extra: Value) {
        let mut body = json!({
            "alias": alias,
            "displayName": format!("IdP {alias}"),
            "providerId": "oidc",
            "enabled": true,
            "trustEmail": false,
            "config": {
                "issuer": self.up.url(""),
                "authorizationUrl": self.up.url(&format!("/{alias}/authorize")),
                "tokenUrl": self.up.url("/token"),
                "jwksUrl": self.up.url("/jwks"),
                "clientId": "broker-client",
                "clientSecret": SECRET,
                "defaultScope": "openid profile email"
            }
        });
        if let Some(obj) = extra.as_object() {
            for (k, v) in obj {
                if k == "config" {
                    for (ck, cv) in v.as_object().unwrap() {
                        body["config"][ck] = cv.clone();
                    }
                } else {
                    body[k] = v.clone();
                }
            }
        }
        let resp = self
            .world
            .admin(Method::POST, "/identity-provider/instances", body)
            .await;
        assert_eq!(resp.status, 201, "{alias}: {}", resp.text);
    }

    fn sign_id_token(&self, nonce: &str, claims: Value) -> String {
        let mut payload = json!({
            "iss": self.up.url(""),
            "aud": "broker-client",
            "nonce": nonce,
            "iat": now(),
            "exp": now() + 300,
        });
        for (k, v) in claims.as_object().unwrap() {
            if !v.is_null() {
                payload[k] = v.clone();
            }
        }
        self.key.sign(&json!({ "kid": "k1" }), &payload).unwrap()
    }

    /// Start an OAuth authorize flow, click the broker link for `alias`,
    /// sign an ID token with `claims`, and deliver the callback back to
    /// Hekatekey. Returns the raw HTTP response page (303 or 4xx).
    async fn broker_callback_for(&self, browser: &Browser, alias: &str, claims: Value) -> Page {
        let (landing, _) = self.world.authorize(browser, "openid profile email").await;
        let login = landing.page();
        let href = login
            .attr(&format!("a#idp-{alias}"), "href")
            .unwrap_or_else(|| panic!("missing IdP link #idp-{alias} on {}", login.body));
        let redirect_to_up = browser.get(&href).await;
        assert_eq!(redirect_to_up.status, 303, "{}", redirect_to_up.body);
        let up_url = redirect_to_up.location().unwrap();
        let asked: HashMap<String, String> = query_params(&up_url).into_iter().collect();
        let id_token = self.sign_id_token(&asked["nonce"], claims);
        self.up.set(
            "/token",
            Route::json(&json!({ "access_token": "at", "id_token": id_token })),
        );
        let callback = format!(
            "{}?code=auth-code&state={}",
            asked["redirect_uri"], asked["state"]
        );
        browser.get(&callback).await
    }

    async fn admin_root(&self, method: Method, tail: &str, body: Value) -> Resp {
        let token = send(self.world.owner.api.post(self.world.app.url("/auth/token"))).await;
        assert_eq!(token.status, 200, "{}", token.text);
        let api = bearer(token.body["access_token"].as_str().unwrap());
        let url = self.world.app.url(&format!("/admin/realms{tail}"));
        send(api.request(method, url).json(&body)).await
    }

    async fn done(self) {
        self.world.done().await;
    }
}

fn input_val(page: &Page, name: &str) -> String {
    page.attr(&format!("input[name={name}]"), "value")
        .unwrap_or_else(|| panic!("missing input[name={name}] on {}", page.body))
}

async fn finish_to_code(browser: &Browser, mut page: Page) -> String {
    for _ in 0..6 {
        if page.status == 303 {
            let loc = page.location().unwrap();
            if loc.starts_with(REDIRECT) {
                let params: HashMap<String, String> = query_params(&loc).into_iter().collect();
                return params["code"].clone();
            }
            page = browser.get(&loc).await;
            continue;
        }
        if page.has("button#consent-approve") {
            match browser.approve(&page).await {
                Landing::Page(next) => {
                    page = next;
                    continue;
                }
                other => return other.param("code").expect("authorization code"),
            }
        }
        panic!(
            "unexpected page while finishing to code (status {}): {}",
            page.status, page.body
        );
    }
    panic!("too many hops waiting for authorization code");
}

#[tokio::test(flavor = "multi_thread")]
async fn organization_domain_matching_and_identity_first_routing() {
    let Some(env) = BrokerEnv::new("kc_org_domain_routing").await else {
        return;
    };
    env.create_idp("corp-idp", json!({})).await;
    env.create_idp("wild-idp", json!({})).await;

    // Malformed domain patterns are refused with 400.
    for bad in ["*.*.bad.test", "@bad.test", "foo*bar.test", ""] {
        let refused = env
            .world
            .admin(
                Method::POST,
                "/organizations",
                json!({ "name": "BadOrg", "domains": [{ "name": bad, "verified": true }] }),
            )
            .await;
        assert_eq!(refused.status, 400, "bad domain {bad}: {}", refused.text);
    }

    // Create verified exact org, verified wildcard org, and unverified org.
    let create_org = |name: &str, domain: &str, verified: bool| {
        env.world.admin(
            Method::POST,
            "/organizations",
            json!({
                "name": name,
                "enabled": true,
                "domains": [{ "name": domain, "verified": verified }]
            }),
        )
    };
    let exact_id = create_org("ExactCorp", "corp.example.test", true)
        .await
        .body["id"]
        .as_str()
        .unwrap()
        .to_string();
    let wild_id = create_org("WildCorp", "*.partner.test", true).await.body["id"]
        .as_str()
        .unwrap()
        .to_string();
    let unverified_id = create_org("UnverifiedCorp", "unverified.test", false)
        .await
        .body["id"]
        .as_str()
        .unwrap()
        .to_string();

    for (org_id, alias) in [
        (&exact_id, "corp-idp"),
        (&wild_id, "wild-idp"),
        (&unverified_id, "corp-idp"),
    ] {
        let linked = env
            .world
            .admin(
                Method::POST,
                &format!("/organizations/{org_id}/identity-providers"),
                json!({ "alias": alias }),
            )
            .await;
        assert_eq!(linked.status, 201, "{}", linked.text);
    }

    // Create a local password user on the unverified domain to prove normal
    // password login still works unaffected.
    let local_user = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "carol",
                "email": "carol@unverified.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(local_user.status, 201, "{}", local_user.text);

    // 1. Hosted login page offers organization SSO discovery and routes exact
    //    verified domain to `corp-idp` with `login_hint` forwarded.
    let browser = Browser::new(&env.world.app);
    let (landing, _) = env.world.authorize(&browser, "openid").await;
    let login = landing.page();
    assert!(login.has("#org-discover-submit"), "{}", login.body);

    let interaction = input_val(&login, "interaction");
    let csrf = input_val(&login, "csrf");
    let discover_exact = browser
        .post_form(
            "/realms/acme/login",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), csrf.clone()),
                ("email".into(), "alice@corp.example.test".into()),
                ("discover".into(), "1".into()),
            ],
        )
        .await;
    assert_eq!(discover_exact.status, 303, "{}", discover_exact.body);
    let loc = discover_exact.location().unwrap();
    assert!(
        loc.contains("/broker/corp-idp/login")
            && loc.contains("login_hint=alice%40corp.example.test"),
        "expected redirect to corp-idp with login_hint, got: {loc}"
    );
    let upstream = browser.get(&loc).await;
    assert_eq!(upstream.status, 303, "{}", upstream.body);
    let up_loc = upstream.location().unwrap();
    assert!(up_loc.contains("/corp-idp/authorize"), "{up_loc}");
    let up_params: HashMap<String, String> = query_params(&up_loc).into_iter().collect();
    assert_eq!(
        up_params.get("login_hint").map(String::as_str),
        Some("alice@corp.example.test")
    );

    // 2. Wildcard verified domain `*.partner.test` routes subdomain to `wild-idp`.
    let discover_wild = browser
        .post_form(
            "/realms/acme/login",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), csrf.clone()),
                ("email".into(), "bob@eu.partner.test".into()),
                ("discover".into(), "1".into()),
            ],
        )
        .await;
    assert_eq!(discover_wild.status, 303, "{}", discover_wild.body);
    assert!(
        discover_wild
            .location()
            .unwrap()
            .contains("/broker/wild-idp/login"),
        "{:?}",
        discover_wild.location()
    );

    // 3. Unverified domain does NOT route to IdP; password login still works!
    let discover_unverified = browser
        .post_form(
            "/realms/acme/login",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), csrf.clone()),
                ("email".into(), "carol@unverified.test".into()),
                ("discover".into(), "1".into()),
            ],
        )
        .await;
    assert_eq!(discover_unverified.status, 303);
    assert!(
        discover_unverified
            .location()
            .unwrap()
            .contains("/login?interaction="),
        "unverified domain must not redirect to IdP: {:?}",
        discover_unverified.location()
    );
    let login_again = browser.get(&discover_unverified.location().unwrap()).await;
    let signed_in = browser
        .login(&login_again, "carol@unverified.test", PASSWORD)
        .await;
    assert!(
        signed_in.param("code").is_some(),
        "password login for unverified domain must continue working"
    );

    // 4. Identity-first via `login_hint` directly on `/protocol/openid-connect/auth`.
    let browser2 = Browser::new(&env.world.app);
    let req = Authorize::new("web", REDIRECT)
        .set("scope", "openid")
        .set("login_hint", "alice@corp.example.test");
    let auth_url = req
        .url(&env.world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let first_hop = browser2.get(&auth_url).await;
    assert_eq!(first_hop.status, 303, "{}", first_hop.body);
    assert!(
        first_hop
            .location()
            .unwrap()
            .contains("/broker/corp-idp/login"),
        "expected login_hint auto-redirect to corp-idp, got: {:?}",
        first_hop.location()
    );

    // 5. Cross-realm isolation: a second realm `beta` does NOT see `acme`'s orgs.
    let create_beta = env
        .admin_root(
            Method::POST,
            "",
            json!({ "realm": "beta", "enabled": true }),
        )
        .await;
    assert_eq!(create_beta.status, 201, "{}", create_beta.text);
    let beta_client = env
        .admin_root(
            Method::POST,
            "/beta/clients",
            json!({
                "clientId": "beta-app",
                "publicClient": true,
                "standardFlowEnabled": true,
                "redirectUris": [REDIRECT]
            }),
        )
        .await;
    assert_eq!(beta_client.status, 201, "{}", beta_client.text);
    let browser3 = Browser::new(&env.world.app);
    let beta_req = Authorize::new("beta-app", REDIRECT)
        .set("scope", "openid")
        .set("login_hint", "alice@corp.example.test");
    let beta_url = beta_req
        .url(&env.world.app.url("/realms/beta"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let beta_hop = browser3.get(&beta_url).await;
    assert_eq!(beta_hop.status, 303);
    assert!(
        beta_hop.location().unwrap().contains("/login?interaction="),
        "beta realm must not route using acme's org domains: {:?}",
        beta_hop.location()
    );

    env.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn first_broker_login_review_profile_updates_user_and_enforces_csrf() {
    let Some(env) = BrokerEnv::new("kc_broker_review_profile").await else {
        return;
    };
    // Pre-existing user to verify review-profile blocks email collision.
    let existing = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "taken-user",
                "email": "taken@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(existing.status, 201, "{}", existing.text);

    env.create_idp(
        "review-idp",
        json!({
            "updateProfileFirstLoginMode": "on"
        }),
    )
    .await;

    // Verify Admin API representation round-trips `updateProfileFirstLoginMode`.
    let idp_get = env
        .world
        .admin(
            Method::GET,
            "/identity-provider/instances/review-idp",
            Value::Null,
        )
        .await;
    assert_eq!(idp_get.status, 200, "{}", idp_get.text);
    assert_eq!(idp_get.body["updateProfileFirstLoginMode"], "on");
    assert_eq!(
        idp_get.body["config"]["update.profile.on.first.login"],
        "on"
    );

    // First broker login pauses at `/login/broker-review` before provisioning.
    let browser = Browser::new(&env.world.app);
    let callback_resp = env
        .broker_callback_for(
            &browser,
            "review-idp",
            json!({
                "sub": "sub-review-1",
                "email": "draft@acme.test",
                "email_verified": true
            }),
        )
        .await;
    assert_eq!(callback_resp.status, 303, "{}", callback_resp.body);
    let review_url = callback_resp.location().unwrap().to_string();
    assert!(
        review_url.contains("/login/broker-review?interaction="),
        "expected pause at broker-review, got: {review_url}"
    );

    // No user has been provisioned yet!
    let users_before = env
        .world
        .admin(Method::GET, "/users?email=draft@acme.test", Value::Null)
        .await;
    assert_eq!(users_before.body.as_array().unwrap().len(), 0);

    // GET renders the review form with pre-filled email and CSRF token.
    let review_page = browser.get(&review_url).await;
    assert_eq!(review_page.status, 200, "{}", review_page.body);
    assert!(
        review_page.has("#broker-review-heading"),
        "{}",
        review_page.body
    );
    assert_eq!(input_val(&review_page, "email"), "draft@acme.test");

    let interaction = input_val(&review_page, "interaction");
    let csrf = input_val(&review_page, "csrf");

    // Bad CSRF is rejected (400) and provisions nothing.
    let bad_csrf = browser
        .post_form(
            "/realms/acme/login/broker-review",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), "forged-csrf-token".into()),
                ("username".into(), "nova".into()),
                ("email".into(), "nova@acme.test".into()),
                ("firstName".into(), "Nova".into()),
                ("lastName".into(), "Prime".into()),
            ],
        )
        .await;
    assert_eq!(bad_csrf.status, 400, "{}", bad_csrf.body);

    // Submitting an already-taken email is rejected without linking/takeover.
    let email_collision = browser
        .post_form(
            "/realms/acme/login/broker-review",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), csrf.clone()),
                ("username".into(), "nova".into()),
                ("email".into(), "taken@acme.test".into()),
                ("firstName".into(), "Nova".into()),
                ("lastName".into(), "Prime".into()),
            ],
        )
        .await;
    assert_eq!(email_collision.status, 303);
    let retry_page = browser.get(&email_collision.location().unwrap()).await;
    assert!(
        retry_page.has("#broker-review-error"),
        "expected collision error on review form: {}",
        retry_page.body
    );

    // Submitting valid reviewed profile creates the user and issues OAuth code.
    let submitted = browser
        .post_form(
            "/realms/acme/login/broker-review",
            &[
                ("interaction".into(), interaction),
                ("csrf".into(), csrf),
                ("username".into(), "nova.reviewed".into()),
                ("email".into(), "nova@acme.test".into()),
                ("firstName".into(), "Nova".into()),
                ("lastName".into(), "Prime".into()),
            ],
        )
        .await;
    let code = finish_to_code(&browser, submitted).await;
    assert!(!code.is_empty());

    // Verify provisioned user carries the reviewed profile fields.
    let created_users = env
        .world
        .admin(Method::GET, "/users?username=nova.reviewed", Value::Null)
        .await;
    let arr = created_users.body.as_array().unwrap();
    assert_eq!(arr.len(), 1, "{}", created_users.text);
    assert_eq!(arr[0]["email"], "nova@acme.test");
    assert_eq!(arr[0]["firstName"], "Nova");
    assert_eq!(arr[0]["lastName"], "Prime");

    // Returning login for `sub-review-1` skips review-profile and signs straight in.
    let browser_again = Browser::new(&env.world.app);
    let returning = env
        .broker_callback_for(
            &browser_again,
            "review-idp",
            json!({
                "sub": "sub-review-1",
                "email": "draft@acme.test",
                "email_verified": true
            }),
        )
        .await;
    assert!(
        !returning
            .location()
            .unwrap_or_default()
            .contains("/login/broker-review"),
        "returning user must not be sent back to review-profile"
    );
    let returning_code = finish_to_code(&browser_again, returning).await;
    assert!(!returning_code.is_empty());

    // Also verify `missing` mode: skips when all fields present, pauses when missing.
    env.create_idp(
        "missing-idp",
        json!({
            "updateProfileFirstLoginMode": "missing"
        }),
    )
    .await;
    let b_complete = Browser::new(&env.world.app);
    let complete_resp = env
        .broker_callback_for(
            &b_complete,
            "missing-idp",
            json!({
                "sub": "sub-complete-1",
                "email": "complete@acme.test",
                "email_verified": true,
                "given_name": "Ada",
                "family_name": "Lovelace"
            }),
        )
        .await;
    assert!(
        !complete_resp
            .location()
            .unwrap_or_default()
            .contains("/login/broker-review"),
        "missing mode must skip review when email/given_name/family_name are all present"
    );
    let _ = finish_to_code(&b_complete, complete_resp).await;

    let b_incomplete = Browser::new(&env.world.app);
    let incomplete_resp = env
        .broker_callback_for(
            &b_incomplete,
            "missing-idp",
            json!({
                "sub": "sub-incomplete-1",
                "email": "incomplete@acme.test",
                "email_verified": true,
                "given_name": "OnlyFirst"
            }),
        )
        .await;
    assert_eq!(incomplete_resp.status, 303);
    assert!(
        incomplete_resp
            .location()
            .unwrap()
            .contains("/login/broker-review?interaction="),
        "missing mode must pause when family_name is missing: {:?}",
        incomplete_resp.location()
    );

    env.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn first_broker_login_confirm_link_requires_existing_password_and_blocks_cross_org() {
    let Some(env) = BrokerEnv::new("kc_broker_confirm_link").await else {
        return;
    };

    // Existing local member in realm `acme`.
    let diana = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "diana",
                "email": "diana@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(diana.status, 201, "{}", diana.text);
    let diana_id = diana
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // User in a separate realm `other` (NOT a member of `acme`).
    let other_realm = env
        .admin_root(
            Method::POST,
            "",
            json!({ "realm": "other", "enabled": true }),
        )
        .await;
    assert_eq!(other_realm.status, 201, "{}", other_realm.text);
    let outsider = env
        .admin_root(
            Method::POST,
            "/other/users",
            json!({
                "username": "outsider",
                "email": "outsider@other.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(outsider.status, 201, "{}", outsider.text);

    // IdP with `trustEmail: false` (no silent auto-link).
    env.create_idp("confirm-idp", json!({ "trustEmail": false }))
        .await;

    // 1. Cross-org attempt: claiming `outsider@other.test` in realm `acme` MUST
    //    be refused with 403 and NEVER offered confirm-link.
    let browser_cross = Browser::new(&env.world.app);
    let cross_resp = env
        .broker_callback_for(
            &browser_cross,
            "confirm-idp",
            json!({
                "sub": "ext-outsider-1",
                "email": "outsider@other.test",
                "email_verified": false
            }),
        )
        .await;
    assert_eq!(
        cross_resp.status, 403,
        "cross-org account must be refused 403, not offered confirm-link: {}",
        cross_resp.body
    );

    // 2. Existing member `diana@acme.test` with unverified email / trustEmail=false
    //    pauses at `/login/broker-confirm-link`.
    let browser = Browser::new(&env.world.app);
    let callback_resp = env
        .broker_callback_for(
            &browser,
            "confirm-idp",
            json!({
                "sub": "ext-diana-1",
                "email": "diana@acme.test",
                "email_verified": false
            }),
        )
        .await;
    assert_eq!(callback_resp.status, 303, "{}", callback_resp.body);
    let confirm_url = callback_resp.location().unwrap().to_string();
    assert!(
        confirm_url.contains("/login/broker-confirm-link?interaction="),
        "expected pause at broker-confirm-link, got: {confirm_url}"
    );

    // No federated link exists before ownership is proved!
    let links_before = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{diana_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links_before.body.as_array().unwrap().len(), 0);

    let confirm_page = browser.get(&confirm_url).await;
    assert_eq!(confirm_page.status, 200, "{}", confirm_page.body);
    assert!(
        confirm_page.has("#broker-confirm-link-heading"),
        "{}",
        confirm_page.body
    );
    let interaction = input_val(&confirm_page, "interaction");
    let csrf = input_val(&confirm_page, "csrf");

    // Bad CSRF is refused (400).
    let bad_csrf = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), "bad-csrf".into()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert_eq!(bad_csrf.status, 400, "{}", bad_csrf.body);

    // Wrong password is refused and does NOT link the identity!
    let wrong_pwd = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), csrf.clone()),
                ("password".into(), "definitely-wrong-password!".into()),
            ],
        )
        .await;
    assert_eq!(wrong_pwd.status, 303);
    let retry_page = browser.get(&wrong_pwd.location().unwrap()).await;
    assert!(
        retry_page.has("#broker-confirm-link-error"),
        "wrong password must render error: {}",
        retry_page.body
    );
    let links_still_empty = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{diana_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links_still_empty.body.as_array().unwrap().len(), 0);

    // Correct password proves ownership, links the federated identity, and issues code!
    let verified = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), interaction),
                ("csrf".into(), csrf),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    let code = finish_to_code(&browser, verified).await;
    assert!(!code.is_empty());

    // Federated identity link is now persisted for Diana.
    let links_after = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{diana_id}/federated-identity"),
            Value::Null,
        )
        .await;
    let arr = links_after.body.as_array().unwrap();
    assert_eq!(arr.len(), 1, "{}", links_after.text);
    assert_eq!(arr[0]["identityProvider"], "confirm-idp");
    assert_eq!(arr[0]["userId"], "ext-diana-1");

    // Subsequent broker login signs Diana straight in without confirm-link!
    let browser_again = Browser::new(&env.world.app);
    let returning = env
        .broker_callback_for(
            &browser_again,
            "confirm-idp",
            json!({
                "sub": "ext-diana-1",
                "email": "diana@acme.test",
                "email_verified": false
            }),
        )
        .await;
    assert!(
        !returning
            .location()
            .unwrap_or_default()
            .contains("/login/broker-confirm-link"),
        "already-linked user must not be asked to confirm link again"
    );
    let returning_code = finish_to_code(&browser_again, returning).await;
    assert!(!returning_code.is_empty());

    env.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn first_broker_login_confirm_link_enforces_totp_mfa_when_enrolled() {
    let Some(env) = BrokerEnv::new("kc_broker_confirm_link_mfa").await else {
        return;
    };

    // Create a local member with password and enroll TOTP MFA via `/auth/mfa/enroll`.
    let eve = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "eve",
                "email": "eve@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(eve.status, 201, "{}", eve.text);
    let eve_id = eve
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let eve_api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let login_resp = send(
        eve_api
            .post(env.world.app.url("/auth/login"))
            .json(&json!({ "email": "eve@acme.test", "password": PASSWORD })),
    )
    .await;
    assert_eq!(login_resp.status, 200, "{}", login_resp.text);
    let enroll = send(
        eve_api
            .post(env.world.app.url("/auth/mfa/enroll"))
            .json(&json!({ "password": PASSWORD })),
    )
    .await;
    assert_eq!(enroll.status, 200, "{}", enroll.text);
    let secret = enroll.body["secret"].as_str().unwrap().to_string();
    let initial_code = generate_current_totp_code(&secret, Utc::now()).unwrap();
    let confirmed = send(
        eve_api
            .post(env.world.app.url("/auth/mfa/confirm"))
            .json(&json!({ "code": initial_code })),
    )
    .await;
    assert_eq!(confirmed.status, 200, "{}", confirmed.text);

    env.create_idp("mfa-idp", json!({ "trustEmail": false }))
        .await;

    let browser = Browser::new(&env.world.app);
    let callback = env
        .broker_callback_for(
            &browser,
            "mfa-idp",
            json!({
                "sub": "ext-eve-1",
                "email": "eve@acme.test",
                "email_verified": false
            }),
        )
        .await;
    assert_eq!(callback.status, 303, "{}", callback.body);
    let confirm_page = browser.get(&callback.location().unwrap()).await;
    assert_eq!(confirm_page.status, 200, "{}", confirm_page.body);
    assert!(
        confirm_page.has("input#code"),
        "MFA-enrolled user must be prompted for TOTP code: {}",
        confirm_page.body
    );

    let interaction = input_val(&confirm_page, "interaction");
    let csrf = input_val(&confirm_page, "csrf");

    // Correct password with wrong TOTP code fails and creates NO federated link.
    let bad_totp = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), csrf.clone()),
                ("password".into(), PASSWORD.into()),
                ("code".into(), "000000".into()),
            ],
        )
        .await;
    assert_eq!(bad_totp.status, 303);
    let retry = browser.get(&bad_totp.location().unwrap()).await;
    assert!(
        retry.has("#broker-confirm-link-error"),
        "wrong TOTP must fail confirm-link: {}",
        retry.body
    );
    let links_none = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{eve_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links_none.body.as_array().unwrap().len(), 0);

    // Correct password + valid next TOTP code links and completes OAuth flow!
    let next_totp =
        generate_current_totp_code(&secret, Utc::now() + Duration::seconds(30)).unwrap();
    let ok = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), interaction),
                ("csrf".into(), csrf),
                ("password".into(), PASSWORD.into()),
                ("code".into(), next_totp),
            ],
        )
        .await;
    let code = finish_to_code(&browser, ok).await;
    assert!(!code.is_empty());

    let links_after = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{eve_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links_after.body.as_array().unwrap().len(), 1);
    assert_eq!(links_after.body[0]["userId"], "ext-eve-1");

    env.done().await;
}

struct VirtualPasskey {
    credential_id: Vec<u8>,
    key: EcdsaKeyPair,
}

impl VirtualPasskey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.as_ref()).unwrap();
        let mut credential_id = vec![0; 32];
        OsRng.fill_bytes(&mut credential_id);
        Self { credential_id, key }
    }

    fn registration(&self, rp_id: &str, origin: &str, challenge: &str) -> (String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin,
        }))
        .unwrap();
        let public = self.key.public_key().as_ref();
        let cose = encode_cose_public_key(&CosePublicKey::Es256 {
            x: public[1..33].try_into().unwrap(),
            y: public[33..65].try_into().unwrap(),
        });
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(
            FLAG_USER_PRESENT
                | FLAG_USER_VERIFIED
                | FLAG_BACKUP_ELIGIBLE
                | FLAG_BACKUP_STATE
                | FLAG_ATTESTED_CREDENTIAL_DATA,
        );
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0x33; 16]);
        auth_data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose);
        let attestation = cbor::encode(&cbor::CborValue::Map(vec![
            (
                cbor::CborValue::Text("fmt".into()),
                cbor::CborValue::Text("none".into()),
            ),
            (
                cbor::CborValue::Text("attStmt".into()),
                cbor::CborValue::Map(vec![]),
            ),
            (
                cbor::CborValue::Text("authData".into()),
                cbor::CborValue::Bytes(auth_data),
            ),
        ]));
        (
            URL_SAFE_NO_PAD.encode(&self.credential_id),
            URL_SAFE_NO_PAD.encode(client_data),
            URL_SAFE_NO_PAD.encode(attestation),
        )
    }

    fn assertion(
        &self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
    ) -> (String, String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        }))
        .unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        auth_data.extend_from_slice(&1u32.to_be_bytes());
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        (
            URL_SAFE_NO_PAD.encode(&self.credential_id),
            URL_SAFE_NO_PAD.encode(client_data),
            URL_SAFE_NO_PAD.encode(auth_data),
            URL_SAFE_NO_PAD.encode(signature.as_ref()),
        )
    }
}

fn webauthn_challenge(options: &Value) -> &str {
    options["publicKey"]["challenge"]
        .as_str()
        .or(options["challenge"].as_str())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn first_broker_login_confirm_link_enforces_webauthn_passkey_when_enrolled() {
    let Some(env) = BrokerEnv::new("kc_broker_confirm_link_passkey").await else {
        return;
    };

    // Create a local member with password + passkey (NO TOTP).
    let frank = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "frank",
                "email": "frank@acme.test",
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(frank.status, 201, "{}", frank.text);
    let frank_id = frank
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    let frank_api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let login_resp = send(
        frank_api
            .post(env.world.app.url("/auth/login"))
            .json(&json!({ "email": "frank@acme.test", "password": PASSWORD })),
    )
    .await;
    assert_eq!(login_resp.status, 200, "{}", login_resp.text);

    let started = send(
        frank_api
            .post(env.world.app.url("/auth/passkeys/register/start"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({})),
    )
    .await;
    assert_eq!(started.status, 200, "{}", started.text);
    let passkey = VirtualPasskey::new();
    let rp_id = url::Url::parse(&env.world.app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();
    let (cred_id, reg_client_data, attestation) = passkey.registration(
        &rp_id,
        &env.world.app.base,
        webauthn_challenge(&started.body["options"]),
    );
    let finished = send(
        frank_api
            .post(env.world.app.url("/auth/passkeys/register/finish"))
            .header("sec-fetch-site", "same-origin")
            .json(&json!({
                "challengeId": started.body["challengeId"],
                "label": "Hardware Key",
                "id": cred_id,
                "clientDataJson": reg_client_data,
                "attestationObject": attestation,
            })),
    )
    .await;
    assert_eq!(finished.status, 201, "{}", finished.text);

    env.create_idp("passkey-idp", json!({ "trustEmail": false }))
        .await;

    let browser = Browser::new(&env.world.app);
    let callback = env
        .broker_callback_for(
            &browser,
            "passkey-idp",
            json!({
                "sub": "ext-frank-1",
                "email": "frank@acme.test",
                "email_verified": false
            }),
        )
        .await;
    assert_eq!(callback.status, 303, "{}", callback.body);
    let confirm_page = browser.get(&callback.location().unwrap()).await;
    assert_eq!(confirm_page.status, 200, "{}", confirm_page.body);
    assert!(
        confirm_page.has("#webauthn-options"),
        "passkey-enrolled user must receive WebAuthn challenge on confirm-link: {}",
        confirm_page.body
    );

    let interaction = input_val(&confirm_page, "interaction");
    let csrf = input_val(&confirm_page, "csrf");

    // 1. Password-only submission (no WebAuthn assertion) MUST FAIL CLOSED and
    //    create ZERO federated identity link.
    let password_only = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), interaction.clone()),
                ("csrf".into(), csrf.clone()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    assert_eq!(password_only.status, 303, "{}", password_only.body);
    let retry_page = browser.get(&password_only.location().unwrap()).await;
    assert!(
        retry_page.has("#broker-confirm-link-error"),
        "password-only confirm-link must fail when passkey is enrolled: {}",
        retry_page.body
    );
    let links_none = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{frank_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(
        links_none.body.as_array().unwrap().len(),
        0,
        "must not link account without passkey proof"
    );

    // 2. Password + valid cryptographically signed ES256 WebAuthn assertion
    //    links the federated identity and issues the OAuth authorization code.
    let challenge_id = input_val(&retry_page, "challenge-id");
    let options_raw = retry_page
        .attr("#webauthn-options", "data-options")
        .expect("data-options on #webauthn-options");
    let options: Value = serde_json::from_str(&options_raw).unwrap();
    let (id, client_data, auth_data, signature) =
        passkey.assertion(&rp_id, &env.world.app.base, webauthn_challenge(&options));
    let ok = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), interaction),
                ("csrf".into(), csrf),
                ("password".into(), PASSWORD.into()),
                ("challenge-id".into(), challenge_id),
                ("credential-id".into(), id),
                ("client-data-json".into(), client_data),
                ("authenticator-data".into(), auth_data),
                ("signature".into(), signature),
            ],
        )
        .await;
    let code = finish_to_code(&browser, ok).await;
    assert!(!code.is_empty());

    let links_after = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{frank_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links_after.body.as_array().unwrap().len(), 1);
    assert_eq!(links_after.body[0]["userId"], "ext-frank-1");

    env.done().await;
}
