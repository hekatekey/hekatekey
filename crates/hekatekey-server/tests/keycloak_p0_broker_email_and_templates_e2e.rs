//! Portable end-to-end tests for Keycloak P0 parity:
//! - First Broker Login `idp-email-verification` (`IdpVerifyAccountLink` signed
//!   single-use JWT action token with `tokens.pqcOnly`, `jwt_replay`, 15-minute
//!   TTL, cross-realm, disabled-user, `emailVerified`, and `requiresUserMembership`
//!   enforcement) and `idp-confirm-override-link` protection;
//! - `registration-password-action` disabled ("set password after email
//!   verification" passwordless self-registration -> `VERIFY_EMAIL` ->
//!   `UPDATE_PASSWORD` -> sign-in);
//! - Customizable per-realm HTML and plain-text email templates
//!   (`email-verification`, `email-verification-with-code`,
//!   `email-update-confirmation`, `executeActions`, `identity-provider-link`)
//!   with strict auto-escaping and XSS / template-injection rejection.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::collections::HashMap;
use std::sync::Arc;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_identity::jose::{JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::mailer::EmailMessage;
use hekatekey_server::testing::grants::CapturingMailer;
use hekatekey_server::testing::oauth::now;
use hekatekey_server::testing::oidc::{query_params, Authorize, Browser, Landing, Page, PASSWORD};
use hekatekey_server::testing::realm::{world_mailing, world_on, World, REDIRECT};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use hekatekey_server::testing::tls::{Route, TestHttps};
use hekatekey_server::testing::{database, spawn_with_routes, Stored as _};
use reqwest::Method;
use serde_json::{json, Value};
use uuid::Uuid;

const SECRET: &str = "broker-email-link-secret-99";

struct BrokerMailEnv {
    world: World,
    up: TestHttps,
    key: JwsSigningKey,
    mailer: Arc<CapturingMailer>,
}

impl BrokerMailEnv {
    async fn new(label: &str, settings: Value) -> Option<Self> {
        let db = database(label).await?;
        let up = TestHttps::start().await;
        let mailer = CapturingMailer::new();
        let mailer_for_state = mailer.clone();
        let outbound = up.outbound();
        let app = spawn_with_routes(
            &db,
            settings,
            move |state| state.with_outbound(outbound).with_mailer(mailer_for_state),
            Default::default(),
        )
        .await;
        let world = world_on(app, db.pool(), db).await;
        let key = JwsSigningKey::generate_ec(JwsAlgorithm::Es256).unwrap();
        let jwk = key.public_jwk("k1").unwrap();
        up.set("/jwks", Route::json(&json!({ "keys": [jwk] })));
        Some(Self {
            world,
            up,
            key,
            mailer,
        })
    }

    async fn create_idp(&self, alias: &str, display_name: &str, extra: Value) {
        let mut body = json!({
            "alias": alias,
            "displayName": display_name,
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

    fn take_last_mail(&self) -> EmailMessage {
        let sent = self.mailer.sent.lock().unwrap();
        sent.last().cloned().expect("expected an email to be sent")
    }

    fn mail_count(&self) -> usize {
        self.mailer.sent.lock().unwrap().len()
    }

    async fn done(self) {
        self.world.done().await;
    }
}

fn input_val(page: &Page, name: &str) -> String {
    page.attr(&format!("input[name={name}]"), "value")
        .unwrap_or_else(|| panic!("missing input[name={name}] on {}", page.body))
}

fn extract_link_token(mail: &EmailMessage, path_fragment: &str) -> String {
    let needle = format!("{path_fragment}?token=");
    let link = mail
        .text_body
        .split_whitespace()
        .find(|w| w.contains(&needle))
        .unwrap_or_else(|| panic!("expected `{needle}` in mail body:\n{}", mail.text_body));
    link.split("token=").nth(1).unwrap().to_string()
}

fn decode_jwt_parts(jwt: &str) -> (Value, Value) {
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3, "expected compact JWS");
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    let payload: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
    (header, payload)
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
                other => return other.param("code").expect("code in callback"),
            }
        }
        panic!("unexpected page status={} body={}", page.status, page.body);
    }
    panic!("did not reach authorization code redirect");
}

fn registration_request(world: &World) -> String {
    Authorize::new("web", REDIRECT)
        .url(&world.app.url("/realms/acme"))
        .replace(
            "/oauth/authorize?",
            "/protocol/openid-connect/registrations?",
        )
}

fn email_verification_code(mailer: &CapturingMailer) -> String {
    let sent = mailer.sent.lock().unwrap();
    let mail = sent.last().expect("verification email");
    mail.text_body
        .lines()
        .map(str::trim)
        .find(|line| {
            line.len() == 8
                && line
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        })
        .unwrap_or_else(|| panic!("no 8-char code in:\n{}", mail.text_body))
        .to_string()
}

// ── 1. First Broker Login: IdpVerifyAccountLink + security invariants ────

#[tokio::test(flavor = "multi_thread")]
async fn broker_email_link_verification_links_account_and_enforces_invariants() {
    let Some(env) = BrokerMailEnv::new("kc_p0_broker_email_link", json!({})).await else {
        return;
    };

    // Create a second realm to verify cross-realm token rejection.
    let other_realm = env
        .admin_root(
            Method::POST,
            "",
            json!({ "realm": "other", "enabled": true }),
        )
        .await;
    assert_eq!(other_realm.status, 201, "{}", other_realm.text);

    // Existing passwordless verified member in realm `acme`.
    let alice = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "alice",
                "email": "alice@acme.test",
                "emailVerified": true,
                "enabled": true
            }),
        )
        .await;
    assert_eq!(alice.status, 201, "{}", alice.text);
    let alice_id = alice
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Existing unverified member (must NOT be allowed email-link confirmation).
    let unverified = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "unverified",
                "email": "unverified@acme.test",
                "emailVerified": false,
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(unverified.status, 201, "{}", unverified.text);

    env.create_idp("corp-oidc", "Corp OIDC", json!({ "trustEmail": false }))
        .await;

    // A. Unverified local account cannot trigger email-link verification.
    let browser_unv = Browser::new(&env.world.app);
    let cb_unv = env
        .broker_callback_for(
            &browser_unv,
            "corp-oidc",
            json!({ "sub": "ext-unv-1", "email": "unverified@acme.test", "email_verified": false }),
        )
        .await;
    assert_eq!(cb_unv.status, 303);
    let page_unv = browser_unv.get(&cb_unv.location().unwrap()).await;
    assert!(
        !page_unv.has("#broker-send-email-link"),
        "unverified account must not be offered email-link button"
    );
    let count_before = env.mail_count();
    let force_email = browser_unv
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                ("interaction".into(), input_val(&page_unv, "interaction")),
                ("csrf".into(), input_val(&page_unv, "csrf")),
                ("method".into(), "email".into()),
            ],
        )
        .await;
    assert_eq!(force_email.status, 303);
    assert_eq!(
        env.mail_count(),
        count_before,
        "no verification link email may be sent for an unverified account"
    );

    // B. Verified passwordless member pauses at `/login/broker-confirm-link`,
    //    requests `idp-email-verification`, receives signed `idp-verify-link+jwt`.
    let browser = Browser::new(&env.world.app);
    let cb = env
        .broker_callback_for(
            &browser,
            "corp-oidc",
            json!({ "sub": "ext-alice-1", "email": "alice@acme.test", "email_verified": false }),
        )
        .await;
    assert_eq!(cb.status, 303, "{}", cb.body);
    let confirm_url = cb.location().unwrap().to_string();
    assert!(confirm_url.contains("/login/broker-confirm-link?interaction="));

    let confirm_page = browser.get(&confirm_url).await;
    assert_eq!(confirm_page.status, 200, "{}", confirm_page.body);
    assert!(confirm_page.has("#broker-send-email-link"));
    assert!(
        !confirm_page.has("input[name=password]"),
        "passwordless user should only see email-link confirmation"
    );

    let send_resp = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                (
                    "interaction".into(),
                    input_val(&confirm_page, "interaction"),
                ),
                ("csrf".into(), input_val(&confirm_page, "csrf")),
                ("method".into(), "email".into()),
            ],
        )
        .await;
    assert_eq!(send_resp.status, 303, "{}", send_resp.body);

    let mail = env.take_last_mail();
    assert_eq!(mail.to, "alice@acme.test");
    let token = extract_link_token(&mail, "/login/broker-verify-link");
    let (header, payload) = decode_jwt_parts(&token);
    assert_eq!(header["typ"], "idp-verify-link+jwt");
    assert_eq!(payload["typ"], "idp-verify-link+jwt");
    assert_eq!(payload["sub"], alice_id);
    assert_eq!(payload["provider_alias"], "corp-oidc");
    assert_eq!(payload["external_subject"], "ext-alice-1");
    assert_eq!(payload["email"], "alice@acme.test");
    assert_eq!(
        payload["exp"].as_i64().unwrap() - payload["iat"].as_i64().unwrap(),
        15 * 60
    );

    // 1. Tampered token rejected (400).
    let tampered = format!("{token}x");
    let bad_get = browser
        .get(&format!(
            "/realms/acme/login/broker-verify-link?token={tampered}"
        ))
        .await;
    assert_eq!(bad_get.status, 400, "tampered token must be rejected");

    // 2. Cross-realm token rejected (400).
    let cross_get = browser
        .get(&format!(
            "/realms/other/login/broker-verify-link?token={token}"
        ))
        .await;
    assert_eq!(cross_get.status, 400, "cross-realm token must be rejected");

    // 3. Expired token (signed with an untrusted/past-exp JWS) rejected (400).
    let mut expired_claims = payload.clone();
    expired_claims["iat"] = json!(now() - 2000);
    expired_claims["exp"] = json!(now() - 100);
    let expired_token = env
        .key
        .sign(
            &json!({ "kid": "k1", "typ": "idp-verify-link+jwt" }),
            &expired_claims,
        )
        .unwrap();
    let expired_get = browser
        .get(&format!(
            "/realms/acme/login/broker-verify-link?token={expired_token}"
        ))
        .await;
    assert_eq!(expired_get.status, 400, "expired token must be rejected");

    // 4. Disabled user fails closed even with an otherwise valid token.
    let disable = env
        .world
        .admin(
            Method::PUT,
            &format!("/users/{alice_id}"),
            json!({ "enabled": false }),
        )
        .await;
    assert_eq!(disable.status, 204, "{}", disable.text);
    let disabled_get = browser
        .get(&format!(
            "/realms/acme/login/broker-verify-link?token={token}"
        ))
        .await;
    assert_eq!(
        disabled_get.status, 400,
        "disabled user must be rejected fail-closed"
    );
    let reenable = env
        .world
        .admin(
            Method::PUT,
            &format!("/users/{alice_id}"),
            json!({ "enabled": true }),
        )
        .await;
    assert_eq!(reenable.status, 204, "{}", reenable.text);

    // 5. Valid GET shows confirmation form without consuming the token.
    let verify_page = browser
        .get(&format!(
            "/realms/acme/login/broker-verify-link?token={token}"
        ))
        .await;
    assert_eq!(verify_page.status, 200, "{}", verify_page.body);
    assert!(verify_page.has("#broker-verify-link-heading"));
    assert!(verify_page.has("#broker-verify-link-submit"));

    // 6. Valid POST consumes token atomically, links the identity, and resumes
    //    the OAuth flow to an authorization code + active session.
    let confirm_post = browser
        .post_form(
            "/realms/acme/login/broker-verify-link",
            &[("token".into(), token.clone())],
        )
        .await;
    assert_eq!(confirm_post.status, 303, "{}", confirm_post.body);
    let code = finish_to_code(&browser, confirm_post).await;
    assert!(!code.is_empty());

    let links = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{alice_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links.status, 200);
    let links = links.body.as_array().unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["identityProvider"], "corp-oidc");
    assert_eq!(links[0]["userId"], "ext-alice-1");

    // 7. Replaying the consumed token is rejected (400).
    let replay_post = browser
        .post_form(
            "/realms/acme/login/broker-verify-link",
            &[("token".into(), token.clone())],
        )
        .await;
    assert_eq!(replay_post.status, 400, "replayed token must be rejected");

    // 8. `requiresUserMembership: true` refuses linking for non-members.
    let outsider_member = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "bob",
                "email": "bob@restricted.test",
                "emailVerified": true,
                "enabled": true
            }),
        )
        .await;
    assert_eq!(outsider_member.status, 201, "{}", outsider_member.text);
    env.create_idp(
        "restricted-idp",
        "Restricted IdP",
        json!({ "trustEmail": false }),
    )
    .await;
    let org = env
        .world
        .admin(
            Method::POST,
            "/organizations",
            json!({
                "name": "Restricted Org",
                "alias": "restricted-org",
                "enabled": true,
                "requiresUserMembership": true,
                "domains": [{ "name": "restricted.test", "verified": true }]
            }),
        )
        .await;
    assert_eq!(org.status, 201, "{}", org.text);
    let org_id = org
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let link_idp = env
        .world
        .admin(
            Method::POST,
            &format!("/organizations/{org_id}/identity-providers"),
            json!("restricted-idp"),
        )
        .await;
    assert_eq!(link_idp.status, 201, "{}", link_idp.text);

    let browser_non_member = Browser::new(&env.world.app);
    let non_member_cb = env
        .broker_callback_for(
            &browser_non_member,
            "restricted-idp",
            json!({
                "sub": "ext-bob-1",
                "email": "bob@restricted.test",
                "email_verified": true
            }),
        )
        .await;
    assert_eq!(
        non_member_cb.status, 403,
        "requiresUserMembership must reject non-member before linking: {}",
        non_member_cb.body
    );

    env.done().await;
}

// ── 2. `tokens.pqcOnly` enforcement on `IdpVerifyAccountLink` ────────────

#[tokio::test(flavor = "multi_thread")]
async fn broker_email_link_respects_pqc_only_and_rejects_classical_tokens() {
    // Start with default settings (`pqcOnly: false`) to mint a genuine
    // server-signed classical ES256 token, then enable `tokens.pqcOnly: true`
    // and prove the classical token is rejected while a fresh ML-DSA token
    // succeeds.
    let Some(env) = BrokerMailEnv::new(
        "kc_p0_broker_email_pqc",
        json!({ "tokens": { "signingAlgorithm": "ES256" } }),
    )
    .await
    else {
        return;
    };

    let alice = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "alice-pqc",
                "email": "alice-pqc@acme.test",
                "emailVerified": true,
                "enabled": true
            }),
        )
        .await;
    assert_eq!(alice.status, 201, "{}", alice.text);
    env.create_idp("pqc-idp", "PQC IdP", json!({ "trustEmail": false }))
        .await;

    let browser = Browser::new(&env.world.app);
    let cb = env
        .broker_callback_for(
            &browser,
            "pqc-idp",
            json!({ "sub": "ext-pqc-1", "email": "alice-pqc@acme.test", "email_verified": false }),
        )
        .await;
    assert_eq!(cb.status, 303);
    let confirm_url = cb.location().unwrap();
    let confirm_page = browser.get(&confirm_url).await;
    let send_classical = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                (
                    "interaction".into(),
                    input_val(&confirm_page, "interaction"),
                ),
                ("csrf".into(), input_val(&confirm_page, "csrf")),
                ("method".into(), "email".into()),
            ],
        )
        .await;
    assert_eq!(send_classical.status, 303);
    let classical_mail = env.take_last_mail();
    let classical_token = extract_link_token(&classical_mail, "/login/broker-verify-link");
    let (classical_header, _) = decode_jwt_parts(&classical_token);
    assert_eq!(classical_header["alg"], "ES256");

    // Enable strict `tokens.pqcOnly: true` with `ML-DSA-65`.
    let current = send(
        env.world
            .owner
            .api
            .get(env.world.app.url("/admin/settings")),
    )
    .await;
    assert_eq!(current.status, 200, "{}", current.text);
    let mut strict = current.body["settings"].clone();
    strict["tokens"]["pqcOnly"] = json!(true);
    strict["tokens"]["signingAlgorithm"] = json!("ML-DSA-65");
    strict["tokens"]["responseSigningAlgorithm"] = json!("ML-DSA-65");
    let put = send(
        env.world
            .owner
            .api
            .put(env.world.app.url("/admin/settings"))
            .json(&strict),
    )
    .await;
    assert_eq!(put.status, 200, "{}", put.text);

    // Classical ES256 action token signed by this server MUST be rejected (400)
    // once `tokens.pqcOnly` is enabled.
    let classical_get = browser
        .get(&format!(
            "/realms/acme/login/broker-verify-link?token={classical_token}"
        ))
        .await;
    assert_eq!(
        classical_get.status, 400,
        "classical ES256 action token must be rejected under tokens.pqcOnly"
    );

    // Request a fresh email link under `tokens.pqcOnly: true` -> signed with ML-DSA.
    let confirm_page2 = browser.get(&confirm_url).await;
    let send_pqc = browser
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                (
                    "interaction".into(),
                    input_val(&confirm_page2, "interaction"),
                ),
                ("csrf".into(), input_val(&confirm_page2, "csrf")),
                ("method".into(), "email".into()),
            ],
        )
        .await;
    assert_eq!(send_pqc.status, 303);

    let pqc_mail = env.take_last_mail();
    let pqc_token = extract_link_token(&pqc_mail, "/login/broker-verify-link");
    let (pqc_header, _) = decode_jwt_parts(&pqc_token);
    assert!(
        matches!(pqc_header["alg"].as_str(), Some("ML-DSA-65" | "ML-DSA-87")),
        "expected ML-DSA signing algorithm under pqcOnly, got header: {pqc_header}"
    );

    // The legitimate PQC ML-DSA token succeeds!
    let ok_post = browser
        .post_form(
            "/realms/acme/login/broker-verify-link",
            &[("token".into(), pqc_token)],
        )
        .await;
    assert_eq!(ok_post.status, 303, "{}", ok_post.body);
    let code = finish_to_code(&browser, ok_post).await;
    assert!(!code.is_empty());

    env.done().await;
}

// ── 3. `idp-confirm-override-link`: explicit confirmation required ───────

#[tokio::test(flavor = "multi_thread")]
async fn broker_confirm_override_link_blocks_silent_override_and_requires_confirmation() {
    let Some(env) = BrokerMailEnv::new("kc_p0_broker_override_link", json!({})).await else {
        return;
    };

    let carol = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "carol",
                "email": "carol@acme.test",
                "emailVerified": true,
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(carol.status, 201, "{}", carol.text);
    let carol_id = carol
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();

    // Even with `trustEmail: true`, a second subject for the same provider must
    // NOT silently override the existing link!
    env.create_idp(
        "override-idp",
        "Override IdP",
        json!({ "trustEmail": true }),
    )
    .await;

    // Initial login silently links `old-sub-1`.
    let browser1 = Browser::new(&env.world.app);
    let first_cb = env
        .broker_callback_for(
            &browser1,
            "override-idp",
            json!({ "sub": "old-sub-1", "email": "carol@acme.test", "email_verified": true }),
        )
        .await;
    assert_eq!(first_cb.status, 303);
    let code1 = finish_to_code(&browser1, first_cb).await;
    assert!(!code1.is_empty());

    // Now a different subject `new-sub-2` arrives with `carol@acme.test`.
    let browser2 = Browser::new(&env.world.app);
    let second_cb = env
        .broker_callback_for(
            &browser2,
            "override-idp",
            json!({ "sub": "new-sub-2", "email": "carol@acme.test", "email_verified": true }),
        )
        .await;
    assert_eq!(second_cb.status, 303, "{}", second_cb.body);
    let confirm_url = second_cb.location().unwrap().to_string();
    assert!(
        confirm_url.contains("/login/broker-confirm-link?interaction="),
        "override attempt must pause for explicit confirmation, got: {confirm_url}"
    );
    let confirm_page = browser2.get(&confirm_url).await;
    assert!(
        confirm_page.has("#broker-override-link-warning"),
        "expected override warning banner: {}",
        confirm_page.body
    );

    // Attempting email-link without `confirm_override=1` is rejected and sends no email.
    let count_before = env.mail_count();
    let without_override = browser2
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                (
                    "interaction".into(),
                    input_val(&confirm_page, "interaction"),
                ),
                ("csrf".into(), input_val(&confirm_page, "csrf")),
                ("method".into(), "email".into()),
            ],
        )
        .await;
    assert_eq!(without_override.status, 303);
    assert_eq!(env.mail_count(), count_before);

    // Submitting with `confirm_override=1` sends an override-authorized email token.
    let confirm_page = browser2.get(&without_override.location().unwrap()).await;
    let with_override = browser2
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                (
                    "interaction".into(),
                    input_val(&confirm_page, "interaction"),
                ),
                ("csrf".into(), input_val(&confirm_page, "csrf")),
                ("method".into(), "email".into()),
                ("confirm_override".into(), "1".into()),
            ],
        )
        .await;
    assert_eq!(with_override.status, 303);
    let mail = env.take_last_mail();
    let token = extract_link_token(&mail, "/login/broker-verify-link");
    let (_, payload) = decode_jwt_parts(&token);
    assert_eq!(payload["override"], true);

    // POST to `/login/broker-verify-link` without `confirm_override=1` fails (400).
    let missing_confirm = browser2
        .post_form(
            "/realms/acme/login/broker-verify-link",
            &[("token".into(), token.clone())],
        )
        .await;
    assert_eq!(
        missing_confirm.status, 400,
        "override verification POST without confirm_override must be rejected"
    );

    // Existing link is still `old-sub-1`.
    let links_mid = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{carol_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links_mid.body[0]["userId"], "old-sub-1");

    // POST with `confirm_override=1` replaces `old-sub-1` with `new-sub-2`!
    let ok_override = browser2
        .post_form(
            "/realms/acme/login/broker-verify-link",
            &[
                ("token".into(), token),
                ("confirm_override".into(), "1".into()),
            ],
        )
        .await;
    assert_eq!(ok_override.status, 303, "{}", ok_override.body);
    let code2 = finish_to_code(&browser2, ok_override).await;
    assert!(!code2.is_empty());

    let links_after = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{carol_id}/federated-identity"),
            Value::Null,
        )
        .await;
    let links_after = links_after.body.as_array().unwrap();
    assert_eq!(links_after.len(), 1);
    assert_eq!(links_after[0]["userId"], "new-sub-2");

    env.done().await;
}

// ── 4. `registration-password-action` DISABLED ("set password after email verification") ─

#[tokio::test(flavor = "multi_thread")]
async fn passwordless_registration_runs_verify_email_then_update_password() {
    let mailer = CapturingMailer::new();
    let Some(world) =
        world_mailing("kc_p0_reg_passwordless", json!({}), Some(mailer.clone())).await
    else {
        return;
    };

    // Copy the built-in `registration` flow, disable `registration-password-action`,
    // and bind it as the realm's `registrationFlow`.
    let copy = world
        .admin(
            Method::POST,
            "/authentication/flows/registration/copy",
            json!({ "newName": "registration-no-password" }),
        )
        .await;
    assert_eq!(copy.status, 201, "{}", copy.text);

    let execs = world
        .admin(
            Method::GET,
            "/authentication/flows/registration-no-password/executions",
            Value::Null,
        )
        .await;
    assert_eq!(execs.status, 200, "{}", execs.text);
    let mut pwd_exec = execs
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["providerId"] == "registration-password-action")
        .expect("registration-password-action execution")
        .clone();
    pwd_exec["requirement"] = json!("DISABLED");
    let update_exec = world
        .admin(
            Method::PUT,
            "/authentication/flows/registration-no-password/executions",
            pwd_exec,
        )
        .await;
    assert_eq!(update_exec.status, 204, "{}", update_exec.text);

    world
        .set(json!({
            "registrationAllowed": true,
            "registrationFlow": "registration-no-password",
            "passwordPolicy": "length(12) and digits(1)"
        }))
        .await;

    // 1. Registration form renders WITHOUT password inputs.
    let browser = Browser::new(&world.app);
    let reg_page = browser.open(&registration_request(&world)).await.page();
    assert!(reg_page.has("#register-submit"), "{}", reg_page.body);
    assert!(
        !reg_page.has("input[name=password]"),
        "password input must be hidden when registration-password-action is DISABLED"
    );
    assert!(!reg_page.has("input[name=password-confirm]"));

    // 2. Submit registration without password -> paused at VERIFY_EMAIL.
    let after_reg = browser
        .submit(
            &reg_page,
            &[
                ("username", "grace"),
                ("email", "grace@acme.test"),
                ("firstName", "Grace"),
                ("lastName", "Hopper"),
            ],
            None,
        )
        .await;
    assert!(
        after_reg.param("code").is_none(),
        "must not issue authorization code before VERIFY_EMAIL and UPDATE_PASSWORD"
    );
    let verify_page = after_reg.page();
    assert_eq!(
        verify_page
            .attr("input[name=execution]", "value")
            .as_deref(),
        Some("VERIFY_EMAIL"),
        "{}",
        verify_page.body
    );

    // 3. Complete VERIFY_EMAIL with the mailed 8-char code -> advances to UPDATE_PASSWORD.
    let code = email_verification_code(&mailer);
    let after_verify = browser.submit(&verify_page, &[("code", &code)], None).await;
    assert!(
        after_verify.param("code").is_none(),
        "must not issue authorization code before UPDATE_PASSWORD"
    );
    let pwd_page = after_verify.page();
    assert_eq!(
        pwd_page.attr("input[name=execution]", "value").as_deref(),
        Some("UPDATE_PASSWORD"),
        "{}",
        pwd_page.body
    );

    // 4. Weak password violates `passwordPolicy` and stays on UPDATE_PASSWORD.
    let weak = browser
        .submit(
            &pwd_page,
            &[("password-new", "short"), ("password-confirm", "short")],
            None,
        )
        .await
        .page();
    assert_eq!(
        weak.attr("input[name=execution]", "value").as_deref(),
        Some("UPDATE_PASSWORD")
    );

    // 5. Strong password completes UPDATE_PASSWORD and issues authorization code.
    let strong_pwd = "GraceHopper2026!";
    let finished = browser
        .submit(
            &weak,
            &[
                ("password-new", strong_pwd),
                ("password-confirm", strong_pwd),
            ],
            None,
        )
        .await;
    assert!(
        finished.param("code").is_some(),
        "expected authorization code after VERIFY_EMAIL + UPDATE_PASSWORD"
    );

    // 6. Fresh browser login with the newly chosen password succeeds.
    let fresh = Browser::new(&world.app);
    let (login_landing, _) = world.authorize(&fresh, "openid email").await;
    let signed_in = fresh
        .login(&login_landing.page(), "grace", strong_pwd)
        .await;
    assert!(
        signed_in.param("code").is_some(),
        "login with newly chosen password must succeed"
    );

    let users = world.admin(Method::GET, "/users", Value::Null).await;
    let grace = users
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["email"] == "grace@acme.test")
        .expect("grace user");
    assert_eq!(grace["emailVerified"], true);
    assert_eq!(grace["requiredActions"], json!([]));

    world.done().await;
}

// ── 5. Customizable per-realm HTML + text email templates & XSS escaping ─

#[tokio::test(flavor = "multi_thread")]
async fn custom_per_realm_email_templates_escape_xss_and_fall_back_cleanly() {
    let Some(env) = BrokerMailEnv::new("kc_p0_email_templates", json!({})).await else {
        return;
    };

    // Admin API must reject unsafe HTML and template injection fail-closed (400).
    for (key, bad_value) in [
        (
            "emailTemplate.email-verification-with-code.html",
            "<script>alert(1)</script><p>{{ code }}</p>",
        ),
        (
            "emailTemplate.email-update-confirmation.html",
            "<a href=\"javascript:alert(1)\">click</a>",
        ),
        (
            "emailTemplate.executeActions.html",
            "{% autoescape false %}{{ organization }}{% endautoescape %}",
        ),
        (
            "emailTemplate.identity-provider-link.html",
            "<p>{{ providerName | safe }}</p>",
        ),
        ("emailTemplate.unknown-template.html", "<p>hello</p>"),
    ] {
        let resp = env
            .world
            .admin(Method::POST, "/localization/en", json!({ key: bad_value }))
            .await;
        assert_eq!(
            resp.status, 400,
            "unsafe template `{key}` must be rejected: {}",
            resp.text
        );
    }

    // Mark the realm owner's email verified before turning on `verifyEmail: true`
    // so subsequent admin calls using the owner account stay authorized.
    let verify_owner = env
        .world
        .admin(
            Method::PUT,
            &format!("/users/{}", env.world.owner.user_id),
            json!({ "emailVerified": true }),
        )
        .await;
    assert_eq!(verify_owner.status, 204, "{}", verify_owner.text);

    // Configure safe custom templates for all 5 template kinds + XSS-laden realm
    // displayName to prove auto-escaping on every variable interpolation.
    let xss_realm = "Acme <script>alert('realm')</script> & \"Co\"";
    let xss_idp = "Corp <img src=x onerror=alert(1)> IdP";
    env.world
        .set(json!({
            "displayName": xss_realm,
            "registrationAllowed": true,
            "verifyEmail": true,
            "localizationTexts": {
                "en": {
                    "emailTemplate.email-verification-with-code.subject": "[CUSTOM-VERIFY] {{ organization }}",
                    "emailTemplate.email-verification-with-code.html": "<p>Realm {{ organization }} code: <strong>{{ code }}</strong> ({{ minutes }}m)</p>",
                    "emailTemplate.email-verification-with-code.text": "CUSTOM-VERIFY {{ organization }} CODE={{ code }} TTL={{ minutes }}",
                    "emailTemplate.email-update-confirmation.subject": "[CUSTOM-UPDATE-EMAIL] {{ organization }}",
                    "emailTemplate.email-update-confirmation.html": "<p>Confirm {{ newEmail }} on {{ organization }}: <a href=\"{{ link }}\">Confirm</a></p>",
                    "emailTemplate.email-update-confirmation.text": "CUSTOM-UPDATE-EMAIL {{ newEmail }} LINK={{ link }}",
                    "emailTemplate.executeActions.subject": "[CUSTOM-ACTIONS] {{ organization }}",
                    "emailTemplate.executeActions.html": "<p>Actions for {{ organization }}: {{ requiredActions }}</p>",
                    "emailTemplate.executeActions.text": "CUSTOM-ACTIONS {{ organization }} LIST={{ requiredActions }}",
                    "emailTemplate.identity-provider-link.subject": "[CUSTOM-IDP-LINK] {{ providerName }}",
                    "emailTemplate.identity-provider-link.html": "<p>Link {{ providerName }} on {{ organization }}: <a href=\"{{ link }}\">Link</a></p>",
                    "emailTemplate.identity-provider-link.text": "CUSTOM-IDP-LINK {{ providerName }} LINK={{ link }}"
                }
            }
        }))
        .await;

    // 1. Trigger `email-verification-with-code` via registration with verifyEmail=true.
    let browser = Browser::new(&env.world.app);
    let reg_page = browser.open(&registration_request(&env.world)).await.page();
    let _verify = browser
        .submit(
            &reg_page,
            &[
                ("username", "turing"),
                ("email", "turing@acme.test"),
                ("firstName", "Alan"),
                ("lastName", "Turing"),
                ("password", PASSWORD),
                ("password-confirm", PASSWORD),
            ],
            None,
        )
        .await;
    let verify_mail = env.take_last_mail();
    assert!(
        verify_mail.subject.starts_with("[CUSTOM-VERIFY]"),
        "subject={}",
        verify_mail.subject
    );
    assert!(
        verify_mail.text_body.contains("CUSTOM-VERIFY") && verify_mail.text_body.contains("CODE="),
        "text={}",
        verify_mail.text_body
    );
    let verify_html = verify_mail.html_body.as_deref().unwrap();
    assert!(
        !verify_html.contains("<script>"),
        "raw script tag must be escaped in HTML: {verify_html}"
    );
    assert!(
        verify_html.contains("&lt;script&gt;alert("),
        "expected escaped script payload in HTML: {verify_html}"
    );

    // 2. Trigger `executeActions` via Admin API.
    let users = env.world.admin(Method::GET, "/users", Value::Null).await;
    let turing_id = users
        .body
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["email"] == "turing@acme.test")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();
    let exec_resp = env
        .world
        .admin(
            Method::PUT,
            &format!("/users/{turing_id}/execute-actions-email"),
            json!(["UPDATE_PROFILE"]),
        )
        .await;
    assert_eq!(exec_resp.status, 204, "{}", exec_resp.text);
    let actions_mail = env.take_last_mail();
    assert!(
        actions_mail.subject.starts_with("[CUSTOM-ACTIONS]"),
        "subject={}",
        actions_mail.subject
    );
    assert!(actions_mail.text_body.contains("CUSTOM-ACTIONS"));
    let actions_html = actions_mail.html_body.as_deref().unwrap();
    assert!(!actions_html.contains("<script>"), "{actions_html}");
    assert!(
        actions_html.contains("&lt;script&gt;alert("),
        "{actions_html}"
    );

    // 3. Trigger `email-update-confirmation` via `kc_action=UPDATE_EMAIL`.
    let verified_user = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "linus",
                "email": "linus@acme.test",
                "emailVerified": true,
                "enabled": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(verified_user.status, 201, "{}", verified_user.text);
    let b_update = Browser::new(&env.world.app);
    let update_url = Authorize::new("web", REDIRECT)
        .set("kc_action", "UPDATE_EMAIL")
        .url(&env.world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    let login_page = b_update.open(&update_url).await.page();
    let action_page = b_update.login(&login_page, "linus", PASSWORD).await.page();
    let _sent = b_update
        .submit(&action_page, &[("email", "linus-new@acme.test")], None)
        .await;
    let update_mail = env.take_last_mail();
    assert!(
        update_mail.subject.starts_with("[CUSTOM-UPDATE-EMAIL]"),
        "subject={}",
        update_mail.subject
    );
    assert!(update_mail
        .text_body
        .contains("CUSTOM-UPDATE-EMAIL linus-new@acme.test LINK="));
    let update_html = update_mail.html_body.as_deref().unwrap();
    assert!(!update_html.contains("<script>"), "{update_html}");
    assert!(
        update_html.contains("&lt;script&gt;alert("),
        "{update_html}"
    );

    // 4. Trigger `identity-provider-link` via First Broker Login email link.
    env.create_idp("xss-idp", xss_idp, json!({ "trustEmail": false }))
        .await;
    let b_idp = Browser::new(&env.world.app);
    let cb = env
        .broker_callback_for(
            &b_idp,
            "xss-idp",
            json!({ "sub": "ext-linus-1", "email": "linus@acme.test", "email_verified": false }),
        )
        .await;
    assert_eq!(cb.status, 303);
    let confirm_page = b_idp.get(&cb.location().unwrap()).await;
    let _ = b_idp
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                (
                    "interaction".into(),
                    input_val(&confirm_page, "interaction"),
                ),
                ("csrf".into(), input_val(&confirm_page, "csrf")),
                ("method".into(), "email".into()),
            ],
        )
        .await;
    let idp_mail = env.take_last_mail();
    assert!(
        idp_mail.subject.starts_with("[CUSTOM-IDP-LINK]"),
        "subject={}",
        idp_mail.subject
    );
    assert!(idp_mail.text_body.contains("CUSTOM-IDP-LINK"));
    let idp_html = idp_mail.html_body.as_deref().unwrap();
    assert!(
        !idp_html.contains("<img src=x onerror="),
        "providerName XSS payload must be escaped: {idp_html}"
    );
    assert!(
        !idp_html.contains("<script>"),
        "realm displayName XSS payload must be escaped: {idp_html}"
    );
    assert!(
        idp_html.contains("&lt;img src=x onerror=alert(1)&gt;"),
        "expected escaped providerName in HTML: {idp_html}"
    );

    // 5. Removing localization overrides falls back cleanly to built-in templates.
    let del = env
        .world
        .admin(Method::DELETE, "/localization/en", Value::Null)
        .await;
    assert_eq!(del.status, 204, "{}", del.text);
    let exec_default = env
        .world
        .admin(
            Method::PUT,
            &format!("/users/{turing_id}/execute-actions-email"),
            json!(["UPDATE_PROFILE"]),
        )
        .await;
    assert_eq!(exec_default.status, 204, "{}", exec_default.text);
    let default_mail = env.take_last_mail();
    assert!(
        !default_mail.subject.starts_with("[CUSTOM-ACTIONS]"),
        "expected fallback to built-in template, got: {}",
        default_mail.subject
    );

    env.done().await;
}

// ── 6. Standalone verify-link: no session minted, required actions enforced ──

#[tokio::test(flavor = "multi_thread")]
async fn standalone_broker_verify_link_mints_no_session_and_enforces_required_actions() {
    let Some(env) = BrokerMailEnv::new("kc_p0_broker_standalone", json!({})).await else {
        return;
    };

    // Existing verified member with a pending required action (`UPDATE_PROFILE`).
    let user_resp = env
        .world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "standalone",
                "email": "standalone@acme.test",
                "emailVerified": true,
                "enabled": true,
                "requiredActions": ["UPDATE_PROFILE"]
            }),
        )
        .await;
    assert_eq!(user_resp.status, 201, "{}", user_resp.text);
    let user_id = user_resp
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string();
    let user_uuid: Uuid = user_id.parse().unwrap();

    env.create_idp(
        "standalone-idp",
        "Standalone IdP",
        json!({ "trustEmail": false }),
    )
    .await;

    // 1. Browser A initiates broker login and requests the email confirmation token.
    let browser_a = Browser::new(&env.world.app);
    let cb = env
        .broker_callback_for(
            &browser_a,
            "standalone-idp",
            json!({
                "sub": "ext-standalone-1",
                "email": "standalone@acme.test",
                "email_verified": false
            }),
        )
        .await;
    assert_eq!(cb.status, 303, "{}", cb.body);
    let confirm_page = browser_a.get(&cb.location().unwrap()).await;
    let send_resp = browser_a
        .post_form(
            "/realms/acme/login/broker-confirm-link",
            &[
                (
                    "interaction".into(),
                    input_val(&confirm_page, "interaction"),
                ),
                ("csrf".into(), input_val(&confirm_page, "csrf")),
                ("method".into(), "email".into()),
            ],
        )
        .await;
    assert_eq!(send_resp.status, 303, "{}", send_resp.body);

    let mail = env.take_last_mail();
    let token = extract_link_token(&mail, "/login/broker-verify-link");

    // 2. Separate Browser B (no matching interaction cookie -> standalone mode)
    //    confirms the email link.
    let browser_b = Browser::new(&env.world.app);
    let verify_get = browser_b
        .get(&format!(
            "/realms/acme/login/broker-verify-link?token={token}"
        ))
        .await;
    assert_eq!(verify_get.status, 200, "{}", verify_get.body);
    assert!(verify_get.has("#broker-verify-link-heading"));

    let verify_post = browser_b
        .post_form(
            "/realms/acme/login/broker-verify-link",
            &[("token".into(), token.clone())],
        )
        .await;
    assert_eq!(verify_post.status, 200, "{}", verify_post.body);
    assert!(
        verify_post.has("#broker-verify-link-success"),
        "expected standalone link confirmation page: {}",
        verify_post.body
    );
    assert!(
        verify_post.headers.get_all("set-cookie").iter().count() == 0,
        "standalone verify-link must never mint a session cookie: {:?}",
        verify_post.headers
    );

    // Zero active sessions in storage for the user after standalone linking.
    let active_sessions = env
        .world
        .db
        .storage()
        .sessions
        .list_active_sessions_for_user(user_uuid)
        .await
        .unwrap();
    assert!(
        active_sessions.is_empty(),
        "standalone verify-link must not create a session in storage"
    );

    // Federated identity link IS persisted.
    let links = env
        .world
        .admin(
            Method::GET,
            &format!("/users/{user_id}/federated-identity"),
            Value::Null,
        )
        .await;
    assert_eq!(links.status, 200);
    let links = links.body.as_array().unwrap();
    assert_eq!(links.len(), 1);
    assert_eq!(links[0]["identityProvider"], "standalone-idp");
    assert_eq!(links[0]["userId"], "ext-standalone-1");

    // 3. Subsequent sign-in through the linked IdP enforces pending `UPDATE_PROFILE`
    //    before issuing any authorization code.
    let next_cb = env
        .broker_callback_for(
            &browser_b,
            "standalone-idp",
            json!({
                "sub": "ext-standalone-1",
                "email": "standalone@acme.test",
                "email_verified": true
            }),
        )
        .await;
    assert_eq!(next_cb.status, 303, "{}", next_cb.body);
    let next_loc = next_cb.location().unwrap();
    assert!(
        next_loc.contains("/login/action?interaction="),
        "expected pending required action enforcement after standalone link, got: {next_loc}"
    );
    let action_page = browser_b.get(&next_loc).await;
    assert_eq!(
        action_page
            .attr("input[name=execution]", "value")
            .as_deref(),
        Some("UPDATE_PROFILE"),
        "{}",
        action_page.body
    );

    env.done().await;
}
