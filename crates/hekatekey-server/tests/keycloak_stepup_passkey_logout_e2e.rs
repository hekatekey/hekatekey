//! End-to-end tests for Keycloak P0 RP-Initiated Logout POST, Step-Up
//! Authentication (`acr_values` / `acr.loa.map`), and WebAuthn Passwordless
//! (`webauthn-authenticator-passwordless`).

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::webauthn::{
    cbor, encode_cose_public_key, CosePublicKey, FLAG_ATTESTED_CREDENTIAL_DATA,
    FLAG_BACKUP_ELIGIBLE, FLAG_BACKUP_STATE, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use hekatekey_server::testing::oidc::{decode_jwt, Authorize, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World, REDIRECT};
use rand_core::{OsRng, RngCore};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const POST_LOGOUT_URI: &str = "https://app.example.test/logged-out";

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
        sign_count: u32,
        user_verified: bool,
    ) -> (String, String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        }))
        .unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        let flags = if user_verified {
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED
        } else {
            FLAG_USER_PRESENT
        };
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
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

async fn authorize_realm(
    world: &World,
    browser: &Browser,
    extra: &[(&str, &str)],
) -> (Landing, Authorize) {
    let mut request = Authorize::new("web", REDIRECT).set("scope", "openid");
    for (k, v) in extra {
        request = request.set(k, v);
    }
    let url = request
        .url(&world.app.url("/realms/acme"))
        .replace("/oauth/authorize?", "/protocol/openid-connect/auth?");
    (browser.open(&url).await, request)
}

async fn create_user(world: &World, username: &str, email: &str) -> String {
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": username,
                "email": email,
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD }],
            }),
        )
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    created
        .header("location")
        .unwrap()
        .rsplit('/')
        .next()
        .unwrap()
        .to_string()
}

async fn enroll_totp_for_api(app_base: &str, email: &str) -> String {
    let api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let login = api
        .post(format!("{app_base}/auth/login"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "email": email, "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let started: Value = api
        .post(format!("{app_base}/auth/mfa/enroll"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "password": PASSWORD }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let secret = started["secret"].as_str().unwrap().to_string();
    let code = generate_current_totp_code(&secret, chrono::Utc::now()).unwrap();
    let confirmed = api
        .post(format!("{app_base}/auth/mfa/confirm"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(confirmed.status(), 200);
    secret
}

async fn register_passkey_for_api(app_base: &str, email: &str) -> VirtualPasskey {
    let api = reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .unwrap();
    let login = api
        .post(format!("{app_base}/auth/login"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({ "email": email, "password": PASSWORD }))
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let started: Value = api
        .post(format!("{app_base}/auth/passkeys/register/start"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let passkey = VirtualPasskey::new();
    let rp_id = url::Url::parse(app_base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();
    let (id, client_data, attestation) =
        passkey.registration(&rp_id, app_base, webauthn_challenge(&started["options"]));
    let registered = api
        .post(format!("{app_base}/auth/passkeys/register/finish"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({
            "challengeId": started["challengeId"],
            "id": id,
            "clientDataJson": client_data,
            "attestationObject": attestation,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(registered.status(), 201);
    passkey
}

#[tokio::test(flavor = "multi_thread")]
async fn realm_rp_initiated_logout_post_validates_redirects_and_ends_session() {
    let Some(world) = world("kc_p0_logout_post").await else {
        return;
    };
    let updated = world
        .set_client(json!({
            "clientId": "web",
            "secret": "web-secret",
            "redirectUris": [REDIRECT],
            "attributes": { "post.logout.redirect.uris": POST_LOGOUT_URI },
        }))
        .await;
    assert_eq!(updated.status, 204, "{}", updated.text);

    // 1. Same-site POST with matching id_token_hint signs out immediately and redirects.
    let browser = Browser::new(&world.app);
    let (landing, request) = authorize_realm(&world, &browser, &[]).await;
    let landing = browser
        .login(&landing.page(), &world.owner.email, PASSWORD)
        .await;
    let tokens = world.redeem(&landing, &request).await;
    let id_token = tokens["id_token"].as_str().unwrap().to_string();

    // Reject non-form Content-Type.
    let bad_ct = reqwest::Client::new()
        .post(world.app.url("/realms/acme/protocol/openid-connect/logout"))
        .json(&json!({ "id_token_hint": id_token }))
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ct.status(), 400);

    // Reject unregistered post_logout_redirect_uri (never redirect!).
    let unreg = browser
        .post_form(
            "/realms/acme/protocol/openid-connect/logout",
            &[
                ("id_token_hint".into(), id_token.clone()),
                (
                    "post_logout_redirect_uri".into(),
                    "https://evil.example/steal".into(),
                ),
                ("state".into(), "bad".into()),
            ],
        )
        .await;
    assert_eq!(unreg.status, 400, "unregistered redirect must not redirect");
    assert_eq!(
        unreg.text("#error").as_deref(),
        Some("invalid_request"),
        "{}",
        unreg.body
    );
    assert!(!unreg.has("button#logout-confirm"), "{}", unreg.body);

    // Valid POST with id_token_hint, post_logout_redirect_uri, state signs out and redirects.
    let posted = browser
        .post_form(
            "/realms/acme/protocol/openid-connect/logout",
            &[
                ("id_token_hint".into(), id_token.clone()),
                ("client_id".into(), "web".into()),
                ("post_logout_redirect_uri".into(), POST_LOGOUT_URI.into()),
                ("state".into(), "post-s1".into()),
                ("logout_hint".into(), world.owner.email.clone()),
            ],
        )
        .await;
    assert_eq!(posted.status, 303, "{}", posted.body);
    let location = posted.headers["location"].to_str().unwrap();
    assert_eq!(location, format!("{POST_LOGOUT_URI}?state=post-s1"));

    // Session is ended: prompt=none now fails with login_required.
    let (after, _) = authorize_realm(&world, &browser, &[("prompt", "none")]).await;
    assert_eq!(after.param("error").as_deref(), Some("login_required"));

    // 2. Cross-site cookieless POST stores request under realm and completes when browser follows.
    let browser2 = Browser::new(&world.app);
    let (landing, request) = authorize_realm(&world, &browser2, &[]).await;
    let landing = browser2
        .login(&landing.page(), &world.owner.email, PASSWORD)
        .await;
    let tokens2 = world.redeem(&landing, &request).await;
    let id_token2 = tokens2["id_token"].as_str().unwrap().to_string();

    let cookieless = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let cross_site = cookieless
        .post(world.app.url("/realms/acme/protocol/openid-connect/logout"))
        .form(&[
            ("id_token_hint", id_token2.as_str()),
            ("post_logout_redirect_uri", POST_LOGOUT_URI),
            ("state", "cross-s2"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(cross_site.status(), 303);
    let pickup = cross_site.headers()["location"]
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        pickup.contains("/realms/acme/protocol/openid-connect/logout?request="),
        "{pickup}"
    );
    let (target, params) = browser2.open(&pickup).await.client();
    assert!(target.starts_with(POST_LOGOUT_URI), "{target}");
    assert_eq!(params, vec![("state".to_string(), "cross-s2".to_string())]);
    let (after2, _) = authorize_realm(&world, &browser2, &[("prompt", "none")]).await;
    assert_eq!(after2.param("error").as_deref(), Some("login_required"));

    // 3. When tokens.pqcOnly is enabled, a classical (RS256) id_token_hint is rejected
    //    on POST logout and never triggers a redirect or silent logout.
    let rs256_client = world
        .set_client(json!({
            "clientId": "web",
            "secret": "web-secret",
            "redirectUris": [REDIRECT],
            "attributes": {
                "post.logout.redirect.uris": POST_LOGOUT_URI,
                "id.token.signed.response.alg": "RS256",
            },
        }))
        .await;
    assert_eq!(rs256_client.status, 204, "{}", rs256_client.text);
    let browser3 = Browser::new(&world.app);
    let (landing3, request3) = authorize_realm(&world, &browser3, &[]).await;
    let landing3 = browser3
        .login(&landing3.page(), &world.owner.email, PASSWORD)
        .await;
    let tokens3 = world.redeem(&landing3, &request3).await;
    let classical_hint = tokens3["id_token"].as_str().unwrap().to_string();
    let (hint_hdr, _) = decode_jwt(&classical_hint);
    assert_eq!(hint_hdr["alg"], "RS256", "{hint_hdr}");

    let pqc_on = world
        .owner
        .api
        .put(world.app.url("/admin/settings"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({
            "publicUrl": world.app.base,
            "tokens": { "pqcOnly": true },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(pqc_on.status(), 200);

    let pqc_refused = browser3
        .post_form(
            "/realms/acme/protocol/openid-connect/logout",
            &[
                ("id_token_hint".into(), classical_hint),
                ("post_logout_redirect_uri".into(), POST_LOGOUT_URI.into()),
                ("state".into(), "pqc".into()),
            ],
        )
        .await;
    assert_eq!(
        pqc_refused.status, 400,
        "classical id_token_hint must be rejected under tokens.pqcOnly"
    );
    assert_eq!(
        pqc_refused.text("#error").as_deref(),
        Some("invalid_request"),
        "{}",
        pqc_refused.body
    );
    assert!(
        !pqc_refused.has("button#logout-confirm"),
        "{}",
        pqc_refused.body
    );

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn acr_loa_map_forces_step_up_authentication_and_emits_mapped_acr() {
    let Some(world) = world("kc_p0_stepup_acr").await else {
        return;
    };
    create_user(&world, "ada", "ada@example.com").await;

    // Configure realm acr.loa.map and client-specific override.
    let set_realm = world
        .set(json!({
            "attributes": {
                "acr.loa.map": r#"{"silver":1,"gold":2,"shared":1,"platinum":3}"#
            }
        }))
        .await;
    assert_eq!(set_realm.header("hekatekey-without-effect"), None);

    // Invalid acr.loa.map and intrinsic LoA downgrades must be rejected with 400.
    for bad_map in ["not-json", r#"{"urn:hekatekey:acr:2fa":1}"#, r#"{"2":1}"#] {
        let invalid = world
            .admin(
                Method::PUT,
                "",
                json!({ "attributes": { "acr.loa.map": bad_map } }),
            )
            .await;
        assert_eq!(invalid.status, 400, "{bad_map}: {}", invalid.text);
    }

    // Client may strengthen ("shared": 2 over realm's 1) but CANNOT downgrade realm's "gold": 2 to 1.
    let set_client = world
        .set_client(json!({
            "clientId": "web",
            "secret": "web-secret",
            "redirectUris": [REDIRECT],
            "attributes": {
                "acr.loa.map": r#"{"gold":1,"shared":2,"urn:mace:incommon:iap:silver":2}"#
            }
        }))
        .await;
    assert_eq!(set_client.status, 204, "{}", set_client.text);

    // 1. Password login with acr_values=silver -> LoA 1, ID token emits "acr": "silver".
    let browser = Browser::new(&world.app);
    let (landing, request) = authorize_realm(
        &world,
        &browser,
        &[
            ("acr_values", "silver"),
            ("claims", r#"{"id_token":{"amr":null}}"#),
        ],
    )
    .await;
    let landing = browser
        .login(&landing.page(), "ada@example.com", PASSWORD)
        .await;
    let tokens1 = world.redeem(&landing, &request).await;
    let (_, id1) = decode_jwt(tokens1["id_token"].as_str().unwrap());
    assert_eq!(id1["acr"], "silver", "{id1}");
    assert_eq!(id1["amr"], json!(["pwd"]), "{id1}");

    // 2. Unachievable essential ACR (platinum -> LoA 3) fails with unmet_authentication_requirements.
    let (unmet, _) = authorize_realm(
        &world,
        &browser,
        &[(
            "claims",
            r#"{"id_token":{"acr":{"essential":true,"value":"platinum"}}}"#,
        )],
    )
    .await;
    assert_eq!(
        unmet.param("error").as_deref(),
        Some("unmet_authentication_requirements")
    );

    // 3. Enroll TOTP while the LoA 1 browser session is active (which also ends pre-MFA
    //    proofs); subsequent authorize with acr_values=gold MUST force interactive MFA
    //    step-up instead of silent SSO.
    let secret = enroll_totp_for_api(&world.app.base, "ada@example.com").await;
    let (step_up, request2) = authorize_realm(
        &world,
        &browser,
        &[
            ("acr_values", "gold"),
            ("claims", r#"{"id_token":{"amr":null}}"#),
        ],
    )
    .await;
    assert!(
        step_up.param("code").is_none(),
        "LoA 1 session must not satisfy LoA 2 via silent SSO"
    );
    let step_page = step_up.page();
    let mfa_page = if step_page.has("#login-submit") {
        browser
            .login(&step_page, "ada@example.com", PASSWORD)
            .await
            .page()
    } else {
        step_page
    };
    assert!(
        mfa_page.has("#mfa-submit"),
        "expected MFA step-up page: {}",
        mfa_page.body
    );

    let code =
        generate_current_totp_code(&secret, chrono::Utc::now() + chrono::Duration::seconds(30))
            .unwrap();
    let stepped = browser.submit(&mfa_page, &[("code", &code)], None).await;
    assert!(
        stepped.param("code").is_some(),
        "step-up did not issue code"
    );
    let tokens2 = world.redeem(&stepped, &request2).await;
    let (_, id2) = decode_jwt(tokens2["id_token"].as_str().unwrap());
    assert_eq!(id2["acr"], "gold", "{id2}");
    assert_eq!(id2["amr"], json!(["pwd", "otp", "mfa"]), "{id2}");

    // 3b. Direct second-factor step-up from a live LoA 1 session (no password re-entry):
    //     register a passkey while the LoA 1 session is active, then request acr_values=gold.
    create_user(&world, "clara", "clara@example.com").await;
    let browser_clara = Browser::new(&world.app);
    let (landing_c1, request_c1) =
        authorize_realm(&world, &browser_clara, &[("acr_values", "silver")]).await;
    let landing_c1 = browser_clara
        .login(&landing_c1.page(), "clara@example.com", PASSWORD)
        .await;
    let tokens_c1 = world.redeem(&landing_c1, &request_c1).await;
    let (_, id_c1) = decode_jwt(tokens_c1["id_token"].as_str().unwrap());
    assert_eq!(id_c1["acr"], "silver", "{id_c1}");

    let clara_key = register_passkey_for_api(&world.app.base, "clara@example.com").await;
    let (direct_mfa, request_c2) = authorize_realm(
        &world,
        &browser_clara,
        &[
            ("acr_values", "gold"),
            ("claims", r#"{"id_token":{"amr":null}}"#),
        ],
    )
    .await;
    let mfa_c = direct_mfa.page();
    assert!(
        mfa_c.has("#mfa-webauthn-submit"),
        "expected direct WebAuthn MFA step-up without password re-entry: {}",
        mfa_c.body
    );
    let opts_c: Value =
        serde_json::from_str(&mfa_c.attr("#webauthn-options", "data-options").unwrap()).unwrap();
    let challenge_c = mfa_c.attr("#challenge-id", "value").unwrap();
    let rp_id = url::Url::parse(&world.app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();
    let (cid, cdata, adata, sig) = clara_key.assertion(
        &rp_id,
        &world.app.base,
        webauthn_challenge(&opts_c),
        1,
        true,
    );
    let stepped_c = browser_clara
        .submit(
            &mfa_c,
            &[
                ("method", "webauthn"),
                ("challenge-id", &challenge_c),
                ("credential-id", &cid),
                ("client-data-json", &cdata),
                ("authenticator-data", &adata),
                ("signature", &sig),
            ],
            None,
        )
        .await;
    assert!(
        stepped_c.param("code").is_some(),
        "direct WebAuthn step-up did not issue code"
    );
    let tokens_c2 = world.redeem(&stepped_c, &request_c2).await;
    let (_, id_c2) = decode_jwt(tokens_c2["id_token"].as_str().unwrap());
    assert_eq!(id_c2["acr"], "gold", "{id_c2}");
    assert_eq!(id_c2["amr"], json!(["pwd", "hwk", "mfa"]), "{id_c2}");

    // 4. Client override ("shared": 2 beats realm's "shared": 1) and numeric "2" now succeed
    //    silently on the upgraded LoA 2 session and emit the requested alias.
    let (client_override, request3) =
        authorize_realm(&world, &browser, &[("acr_values", "shared")]).await;
    assert!(client_override.param("code").is_some());
    let tokens3 = world.redeem(&client_override, &request3).await;
    let (_, id3) = decode_jwt(tokens3["id_token"].as_str().unwrap());
    assert_eq!(id3["acr"], "shared", "{id3}");

    let (numeric, request4) = authorize_realm(&world, &browser, &[("acr_values", "2")]).await;
    assert!(numeric.param("code").is_some());
    let tokens4 = world.redeem(&numeric, &request4).await;
    let (_, id4) = decode_jwt(tokens4["id_token"].as_str().unwrap());
    assert_eq!(id4["acr"], "2", "{id4}");

    // 5. Step-up when no MFA is enrolled yet triggers CONFIGURE_TOTP enrollment and upgrades to LoA 2.
    create_user(&world, "bob", "bob@example.com").await;
    let browser_bob = Browser::new(&world.app);
    let (landing, request) =
        authorize_realm(&world, &browser_bob, &[("acr_values", "silver")]).await;
    let landing = browser_bob
        .login(&landing.page(), "bob@example.com", PASSWORD)
        .await;
    let tokens_bob1 = world.redeem(&landing, &request).await;
    let (_, id_bob1) = decode_jwt(tokens_bob1["id_token"].as_str().unwrap());
    assert_eq!(id_bob1["acr"], "silver", "{id_bob1}");

    let (enroll_step, request_bob2) = authorize_realm(
        &world,
        &browser_bob,
        &[
            ("acr_values", "gold"),
            ("claims", r#"{"id_token":{"amr":null}}"#),
        ],
    )
    .await;
    let enroll_page = enroll_step.page();
    assert!(
        enroll_page.has("#kc-action[data-action=CONFIGURE_TOTP]"),
        "expected CONFIGURE_TOTP enrollment for step-up: {}",
        enroll_page.body
    );
    let bob_secret = enroll_page.text("#totp-secret").expect("TOTP secret shown");
    let bob_code = generate_current_totp_code(bob_secret.trim(), chrono::Utc::now()).unwrap();
    let bob_stepped = browser_bob
        .submit(&enroll_page, &[("totp", &bob_code)], None)
        .await;
    assert!(
        bob_stepped.param("code").is_some(),
        "step-up enrollment did not issue code"
    );
    let tokens_bob2 = world.redeem(&bob_stepped, &request_bob2).await;
    let (_, id_bob2) = decode_jwt(tokens_bob2["id_token"].as_str().unwrap());
    assert_eq!(id_bob2["acr"], "gold", "{id_bob2}");
    assert_eq!(id_bob2["amr"], json!(["pwd", "otp", "mfa"]), "{id_bob2}");

    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn webauthn_passwordless_completes_oauth_flow_with_loa2_and_zero_password() {
    let Some(world) = world("kc_p0_passkey_passwordless").await else {
        return;
    };
    create_user(&world, "grace", "grace@example.com").await;
    let passkey = register_passkey_for_api(&world.app.base, "grace@example.com").await;

    world
        .set(json!({
            "attributes": { "acr.loa.map": r#"{"silver":1,"gold":2}"# }
        }))
        .await;

    // By default (webauthn-authenticator-passwordless DISABLED), login page has no script/passkey button.
    let default_browser = Browser::new(&world.app);
    let (default_login, _) = authorize_realm(&world, &default_browser, &[]).await;
    let default_login = default_login.page();
    assert!(!default_login.has("#passkey-login-form"));
    assert!(default_login.headers["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("script-src 'none'"));

    // Enable webauthn-authenticator-passwordless on the realm's browser flow.
    let enabled = world
        .admin(
            Method::PUT,
            "/authentication/flows/browser/executions",
            json!({
                "providerId": "webauthn-authenticator-passwordless",
                "requirement": "ALTERNATIVE",
            }),
        )
        .await;
    assert_eq!(enabled.status, 204, "{}", enabled.text);

    // Open authorize requesting acr_values=gold; login page offers discoverable passkey login.
    let browser = Browser::new(&world.app);
    let (login_landing, request) = authorize_realm(
        &world,
        &browser,
        &[
            ("acr_values", "gold"),
            ("claims", r#"{"id_token":{"amr":null}}"#),
        ],
    )
    .await;
    let login_page = login_landing.page();
    assert!(
        login_page.has("#passkey-login-form"),
        "expected passkey form: {}",
        login_page.body
    );
    assert!(
        login_page.headers["content-security-policy"]
            .to_str()
            .unwrap()
            .contains("script-src 'nonce-"),
        "passkey script must be nonce-gated"
    );

    let options: Value = serde_json::from_str(
        &login_page
            .attr("#webauthn-options", "data-options")
            .unwrap(),
    )
    .unwrap();
    let allow_creds = options["publicKey"]["allowCredentials"]
        .as_array()
        .or_else(|| options["allowCredentials"].as_array())
        .cloned()
        .unwrap_or_default();
    assert!(
        allow_creds.is_empty(),
        "passwordless options must be discoverable (no allowCredentials): {options}"
    );
    let challenge_id = login_page.attr("#challenge-id", "value").unwrap();
    let rp_id = url::Url::parse(&world.app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();
    let (cred_id, client_data, auth_data, signature) = passkey.assertion(
        &rp_id,
        &world.app.base,
        webauthn_challenge(&options),
        1,
        true,
    );

    // Submit ONLY passkey assertion (zero email, zero password!).
    let action = login_page
        .attr("form#passkey-login-form", "action")
        .unwrap();
    let interaction = login_page
        .attr("form#passkey-login-form input[name=interaction]", "value")
        .unwrap();
    let csrf = login_page
        .attr("form#passkey-login-form input[name=csrf]", "value")
        .unwrap();
    let posted = browser
        .post_form(
            &action,
            &[
                ("interaction".into(), interaction),
                ("csrf".into(), csrf),
                ("method".into(), "webauthn".into()),
                ("challenge-id".into(), challenge_id),
                ("credential-id".into(), cred_id),
                ("client-data-json".into(), client_data),
                ("authenticator-data".into(), auth_data),
                ("signature".into(), signature),
            ],
        )
        .await;
    let landing = browser.follow(posted).await;
    assert!(
        landing.param("code").is_some(),
        "passwordless passkey login did not issue authorization code"
    );
    let tokens = world.redeem(&landing, &request).await;
    let (_, id_claims) = decode_jwt(tokens["id_token"].as_str().unwrap());
    assert_eq!(id_claims["acr"], "gold", "{id_claims}");
    assert_eq!(
        id_claims["amr"],
        json!(["hwk", "user", "mfa"]),
        "{id_claims}"
    );

    // Sign-count rollback (cloned authenticator) on a new sign-in must be refused.
    let browser_clone = Browser::new(&world.app);
    let (clone_landing, _) = authorize_realm(&world, &browser_clone, &[]).await;
    let clone_page = clone_landing.page();
    let clone_opts: Value = serde_json::from_str(
        &clone_page
            .attr("#webauthn-options", "data-options")
            .unwrap(),
    )
    .unwrap();
    let clone_challenge_id = clone_page.attr("#challenge-id", "value").unwrap();
    let (cred_id2, client_data2, auth_data2, signature2) = passkey.assertion(
        &rp_id,
        &world.app.base,
        webauthn_challenge(&clone_opts),
        1, // same sign_count=1 -> rollback!
        true,
    );
    let clone_action = clone_page
        .attr("form#passkey-login-form", "action")
        .unwrap();
    let clone_interaction = clone_page
        .attr("form#passkey-login-form input[name=interaction]", "value")
        .unwrap();
    let clone_csrf = clone_page
        .attr("form#passkey-login-form input[name=csrf]", "value")
        .unwrap();
    let clone_post = browser_clone
        .post_form(
            &clone_action,
            &[
                ("interaction".into(), clone_interaction),
                ("csrf".into(), clone_csrf),
                ("method".into(), "webauthn".into()),
                ("challenge-id".into(), clone_challenge_id),
                ("credential-id".into(), cred_id2),
                ("client-data-json".into(), client_data2),
                ("authenticator-data".into(), auth_data2),
                ("signature".into(), signature2),
            ],
        )
        .await;
    let clone_res = browser_clone.follow(clone_post).await;
    assert!(
        clone_res.param("code").is_none(),
        "rolled-back sign count must be refused"
    );
    let err_page = clone_res.page();
    assert!(err_page.has("#login-error"), "{}", err_page.body);

    // Setting webauthn-authenticator-passwordless to REQUIRED (even while
    // auth-username-password-form remains REQUIRED) must refuse password-only login
    // and still complete sign-in with a passkey.
    let required = world
        .admin(
            Method::PUT,
            "/authentication/flows/browser/executions",
            json!({
                "providerId": "webauthn-authenticator-passwordless",
                "requirement": "REQUIRED",
            }),
        )
        .await;
    assert_eq!(required.status, 204, "{}", required.text);

    let browser_req = Browser::new(&world.app);
    let (req_landing, req_auth) =
        authorize_realm(&world, &browser_req, &[("acr_values", "gold")]).await;
    let req_page = req_landing.page();
    assert!(
        !req_page.has("#login-submit"),
        "password form must be hidden when passwordless passkey is REQUIRED: {}",
        req_page.body
    );
    assert!(req_page.has("#passkey-login-form"), "{}", req_page.body);

    // Direct POST with email + password (no passkey) must be refused.
    let req_action = req_page.attr("form#passkey-login-form", "action").unwrap();
    let req_interaction = req_page
        .attr("form#passkey-login-form input[name=interaction]", "value")
        .unwrap();
    let req_csrf = req_page
        .attr("form#passkey-login-form input[name=csrf]", "value")
        .unwrap();
    let pwd_attempt = browser_req
        .post_form(
            &req_action,
            &[
                ("interaction".into(), req_interaction.clone()),
                ("csrf".into(), req_csrf.clone()),
                ("email".into(), "grace@example.com".into()),
                ("password".into(), PASSWORD.into()),
            ],
        )
        .await;
    let pwd_res = browser_req.follow(pwd_attempt).await;
    assert!(
        pwd_res.param("code").is_none(),
        "password-only login must be refused when webauthn-authenticator-passwordless is REQUIRED"
    );
    let pwd_err_page = pwd_res.page();
    assert!(pwd_err_page.has("#login-error"), "{}", pwd_err_page.body);

    // Passkey sign-in on that same flow succeeds with sign_count=2.
    let req_opts: Value = serde_json::from_str(
        &pwd_err_page
            .attr("#webauthn-options", "data-options")
            .unwrap(),
    )
    .unwrap();
    let req_challenge_id = pwd_err_page.attr("#challenge-id", "value").unwrap();
    let (cred_id3, client_data3, auth_data3, signature3) = passkey.assertion(
        &rp_id,
        &world.app.base,
        webauthn_challenge(&req_opts),
        2,
        true,
    );
    let passkey_ok = browser_req
        .post_form(
            &req_action,
            &[
                ("interaction".into(), req_interaction),
                ("csrf".into(), req_csrf),
                ("method".into(), "webauthn".into()),
                ("challenge-id".into(), req_challenge_id),
                ("credential-id".into(), cred_id3),
                ("client-data-json".into(), client_data3),
                ("authenticator-data".into(), auth_data3),
                ("signature".into(), signature3),
            ],
        )
        .await;
    let passkey_landing = browser_req.follow(passkey_ok).await;
    assert!(
        passkey_landing.param("code").is_some(),
        "passkey sign-in must succeed when webauthn-authenticator-passwordless is REQUIRED"
    );
    let req_tokens = world.redeem(&passkey_landing, &req_auth).await;
    let (_, req_id) = decode_jwt(req_tokens["id_token"].as_str().unwrap());
    assert_eq!(req_id["acr"], "gold", "{req_id}");

    world.done().await;
}
