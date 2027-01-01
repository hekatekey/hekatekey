//! Passkeys and recovery codes that Keycloak stored: brought by
//! `POST /admin/realms/{realm}/users` and by the import of a realm, listed and
//! removed at `/users/{id}/credentials`, and signed in with.
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::webauthn::{
    encode_cose_public_key, CosePublicKey, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use hekatekey_server::testing::oidc::{Browser, Landing};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::scim::{bearer, send, Resp};
use reqwest::{Client, Method};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};

const PASSWORD: &str = "a long enough password";
const CODES: [&str; 3] = ["ABCDEFGH1234", "ZZZZYYYY9999", "QRSTUVWX5678"];

/// A security key somebody registered at Keycloak.
struct SecurityKey {
    id: Vec<u8>,
    key: EcdsaKeyPair,
}

impl SecurityKey {
    fn new(id: &[u8]) -> Self {
        let rng = SystemRandom::new();
        let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.as_ref()).unwrap();
        Self {
            id: id.to_vec(),
            key,
        }
    }

    /// As Keycloak's `WebAuthnCredentialModel` has it, used `counter` times.
    fn credential(&self, kind: &str, counter: u32) -> Value {
        let public = self.key.public_key().as_ref();
        let cose = encode_cose_public_key(&CosePublicKey::Es256 {
            x: public[1..33].try_into().unwrap(),
            y: public[33..65].try_into().unwrap(),
        });
        json!({
            "type": kind,
            "userLabel": "Blue key",
            "secretData": "{}",
            "credentialData": json!({
                "aaguid": "adce0002-35bc-c60a-648b-0b25f1f05503",
                "credentialId": STANDARD.encode(&self.id),
                "counter": counter,
                "credentialPublicKey": URL_SAFE_NO_PAD.encode(cose),
                "attestationStatementFormat": "none",
                "transports": ["usb"],
            }).to_string(),
        })
    }

    /// Its answer to `challenge`, for a site at `origin`.
    fn answer(&self, origin: &str, challenge: &Value, counter: u32) -> Value {
        let host = url::Url::parse(origin).unwrap();
        let client_data = json!({
            "type": "webauthn.get", "challenge": challenge, "origin": origin,
        })
        .to_string();
        let mut data = Sha256::digest(host.host_str().unwrap().as_bytes()).to_vec();
        data.push(FLAG_USER_PRESENT | FLAG_USER_VERIFIED);
        data.extend_from_slice(&counter.to_be_bytes());
        let mut signed = data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let signature = self.key.sign(&SystemRandom::new(), &signed).unwrap();
        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.id),
            "clientDataJson": URL_SAFE_NO_PAD.encode(client_data),
            "authenticatorData": URL_SAFE_NO_PAD.encode(data),
            "signature": URL_SAFE_NO_PAD.encode(signature.as_ref()),
        })
    }
}

fn password() -> Value {
    json!({ "type": "password", "value": PASSWORD, "temporary": false })
}

/// `CODES` as Keycloak's `RecoveryAuthnCodesCredentialModel` has them.
fn recovery_codes() -> Value {
    let codes: Vec<Value> = CODES
        .iter()
        .enumerate()
        .map(|(at, code)| {
            let hash = STANDARD.encode(Sha512::digest(code.as_bytes()));
            json!({ "number": at + 10, "encodedHashedValue": hash })
        })
        .collect();
    json!({
        "type": "recovery-authn-codes",
        "secretData": json!({ "codes": codes }).to_string(),
        "credentialData": json!({
            "hashIterations": null, "algorithm": "SHA-512", "total": 12, "remaining": 3,
        }).to_string(),
    })
}

fn user(name: &str, credentials: Value) -> Value {
    json!({
        "username": name, "email": format!("{name}@example.com"), "emailVerified": true,
        "enabled": true, "credentials": credentials,
    })
}

/// Create a user; the path of the representation, under the realm.
async fn create(world: &World, name: &str, credentials: Value) -> String {
    let created = world
        .admin(Method::POST, "/users", user(name, credentials))
        .await;
    assert_eq!(created.status, 201, "{}", created.text);
    let id = created.header("location").unwrap();
    format!("/users/{}", id.rsplit('/').next().unwrap())
}

async fn credentials(world: &World, user: &str) -> Vec<Value> {
    let path = format!("{user}/credentials");
    let listed = world.admin(Method::GET, &path, Value::Null).await;
    assert_eq!(listed.status, 200, "{}", listed.text);
    listed.body.as_array().unwrap().clone()
}

fn of_type<'a>(credentials: &'a [Value], kind: &str) -> Option<&'a Value> {
    credentials.iter().find(|one| one["type"] == kind)
}

async fn remove(world: &World, user: &str, credential: &Value) -> u16 {
    let id = credential["id"].as_str().unwrap();
    let path = format!("{user}/credentials/{id}");
    world.admin(Method::DELETE, &path, Value::Null).await.status
}

async fn post(world: &World, http: &Client, path: &str, body: Value) -> Resp {
    let request = http.post(world.app.url(path));
    send(request.header("sec-fetch-site", "same-origin").json(&body)).await
}

async fn log_in(world: &World, http: &Client, name: &str) -> Resp {
    let body = json!({ "email": format!("{name}@example.com"), "password": PASSWORD });
    post(world, http, "/auth/login", body).await
}

/// Sign in with the password and then `code`.
async fn with_code(world: &World, name: &str, code: &str) -> u16 {
    let http = Client::new();
    let asked = log_in(world, &http, name).await;
    assert_eq!(asked.status, 202, "{}", asked.text);
    let body = json!({ "challengeToken": asked.body["challengeToken"], "code": code });
    post(world, &http, "/auth/mfa/verify", body).await.status
}

#[tokio::test(flavor = "multi_thread")]
async fn a_user_keeps_the_security_key_and_recovery_codes_of_keycloak() {
    let Some(world) = world("kc_recovery_passkey").await else {
        return;
    };
    let key = SecurityKey::new(b"ada's blue key");
    let own = json!([password(), key.credential("webauthn", 41), recovery_codes()]);
    let ada = create(&world, "ada", own).await;

    // Listed as metadata: nothing a code could be guessed from.
    let listed = credentials(&world, &ada).await;
    assert_eq!(listed.len(), 3, "{listed:?}");
    assert!(listed.iter().all(|one| one.get("secretData").is_none()));
    let passkey = of_type(&listed, "webauthn").unwrap();
    assert_eq!(passkey["userLabel"], "Blue key");
    let data: Value = serde_json::from_str(passkey["credentialData"].as_str().unwrap()).unwrap();
    assert_eq!(data["credentialId"], STANDARD.encode(b"ada's blue key"));
    assert_eq!(data["counter"], 41);
    let codes = of_type(&listed, "recovery-authn-codes").unwrap();
    let data: Value = serde_json::from_str(codes["credentialData"].as_str().unwrap()).unwrap();
    assert_eq!(data, json!({ "remaining": 3 }));

    // The security key signs in, and a copy of it that counts less does not.
    let http = Client::new();
    let asked = log_in(&world, &http, "ada").await;
    assert_eq!(asked.status, 202, "{}", asked.text);
    assert_eq!(asked.body["methods"], json!(["backup_code", "webauthn"]));
    for (counter, status) in [(41, 401), (42, 200)] {
        let token = json!({ "challengeToken": asked.body["challengeToken"] });
        let started = post(&world, &http, "/auth/mfa/webauthn/start", token.clone()).await;
        assert_eq!(started.status, 200, "{}", started.text);
        let options = &started.body["options"];
        let challenge = options.pointer("/publicKey/challenge");
        let challenge = challenge.unwrap_or(&options["challenge"]);
        let mut answer = key.answer(&world.app.base, challenge, counter);
        answer["challengeId"] = started.body["challengeId"].clone();
        let mut body = token;
        body["webauthn"] = answer;
        let verified = post(&world, &http, "/auth/mfa/verify", body).await;
        assert_eq!(verified.status, status, "{counter}: {}", verified.text);
    }
    let me = send(http.get(world.app.url("/auth/me"))).await;
    assert_eq!(me.status, 401, "this client keeps no cookies");

    // A code signs in once, in any order and however it is typed.
    assert_eq!(with_code(&world, "ada", "ZZZZ-YYYY-9998").await, 401);
    assert_eq!(with_code(&world, "ada", "zzzz-yyyy-9999").await, 200);
    assert_eq!(with_code(&world, "ada", "ZZZZYYYY9999").await, 401);

    // And on the page of an authorization request.
    let browser = Browser::new(&world.app);
    let (landing, _) = world.authorize(&browser, "openid").await;
    let Landing::Page(login) = landing else {
        panic!("no login page");
    };
    let Landing::Page(page) = browser.login(&login, "ada@example.com", PASSWORD).await else {
        panic!("no second step");
    };
    assert!(page.has("#mfa-webauthn-submit"), "{}", page.body);
    assert!(page.has("input#code"), "{}", page.body);
    assert_eq!(page.attr("input#code", "inputmode"), None);
    let landing = browser.submit(&page, &[("code", CODES[0])], None).await;
    assert!(landing.param("code").is_some());

    // An administrator removes the codes, then the key.
    let listed = credentials(&world, &ada).await;
    let codes = of_type(&listed, "recovery-authn-codes").unwrap();
    let data: Value = serde_json::from_str(codes["credentialData"].as_str().unwrap()).unwrap();
    assert_eq!(data["remaining"], 1);
    assert_eq!(remove(&world, &ada, codes).await, 204);
    assert_eq!(remove(&world, &ada, codes).await, 404);
    let asked = log_in(&world, &http, "ada").await;
    assert_eq!(asked.body["methods"], json!(["webauthn"]));
    let body = json!({ "challengeToken": asked.body["challengeToken"], "code": CODES[2] });
    let refused = post(&world, &http, "/auth/mfa/verify", body).await;
    assert_eq!(refused.status, 401, "{}", refused.text);
    let passkey = of_type(&listed, "webauthn").unwrap();
    assert_eq!(remove(&world, &ada, passkey).await, 204);
    assert_eq!(remove(&world, &ada, passkey).await, 404);
    assert_eq!(log_in(&world, &http, "ada").await.status, 200);
    let left = credentials(&world, &ada).await;
    assert_eq!(left.len(), 1, "{left:?}");
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn codes_made_here_replace_those_of_keycloak() {
    let Some(world) = world("kc_recovery_totp").await else {
        return;
    };
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let otp = json!({
        "type": "otp", "secretData": json!({ "value": secret }).to_string(),
        "credentialData": json!({ "subType": "totp", "digits": 6, "counter": 0, "period": 30,
                                  "algorithm": "HmacSHA1", "secretEncoding": "BASE32" })
            .to_string(),
    });
    let ben = create(&world, "ben", json!([password(), otp, recovery_codes()])).await;
    let listed = credentials(&world, &ben).await;
    assert_eq!(listed.len(), 3, "{listed:?}");

    let http = Client::builder().cookie_store(true).build().unwrap();
    let asked = log_in(&world, &http, "ben").await;
    assert_eq!(asked.body["methods"], json!(["totp", "backup_code"]));
    let code = generate_current_totp_code(secret, chrono::Utc::now()).unwrap();
    let body = json!({ "challengeToken": asked.body["challengeToken"], "code": code });
    let signed_in = post(&world, &http, "/auth/mfa/verify", body).await;
    assert_eq!(signed_in.status, 200, "{}", signed_in.text);
    let status = send(http.get(world.app.url("/auth/mfa"))).await;
    assert_eq!(
        status.body,
        json!({ "enabled": true, "backupCodesRemaining": 3 })
    );

    let body = json!({ "code": CODES[0] });
    let fresh = post(&world, &http, "/auth/mfa/backup-codes", body).await;
    assert_eq!(fresh.status, 200, "{}", fresh.text);
    let fresh = fresh.body["backupCodes"].as_array().unwrap().clone();
    assert_eq!(fresh.len(), 12);
    assert_eq!(fresh[0].as_str().unwrap().len(), "XXXX-XXXX-XXXX".len());
    assert_eq!(with_code(&world, "ben", CODES[1]).await, 401);
    let typed = fresh[0].as_str().unwrap().replace('-', "").to_lowercase();
    assert_eq!(with_code(&world, "ben", &typed).await, 200);
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn what_cannot_be_kept_creates_nobody() {
    let Some(world) = world("kc_recovery_refused").await else {
        return;
    };
    let key = SecurityKey::new(b"one of a kind");
    let passkey = key.credential("webauthn-passwordless", 0);
    create(&world, "cleo", json!([password(), passkey])).await;

    let mut damaged = SecurityKey::new(b"damaged").credential("webauthn", 0);
    damaged["credentialData"] = json!("{\"credentialId\":\"c2VjcmV0\"}");
    let mut weak = recovery_codes();
    weak["credentialData"] = json!("{\"algorithm\":\"SHA-1\"}");
    let other = SecurityKey::new(b"another");
    for (own, status) in [
        (json!([password(), passkey]), 409),
        (json!([password(), damaged]), 400),
        (json!([password(), recovery_codes()]), 501),
        (json!([other.credential("webauthn", 0), weak]), 400),
        (json!([{ "type": "carrier-pigeon" }]), 501),
    ] {
        let refused = world
            .admin(Method::POST, "/users", user("dan", own.clone()))
            .await;
        assert_eq!(refused.status, status, "{own}: {}", refused.text);
        assert!(!refused.text.contains("c2VjcmV0"), "{}", refused.text);
        let found = world
            .admin(Method::GET, "/users?username=dan", Value::Null)
            .await;
        assert_eq!(found.body, json!([]));
    }

    // An import that brings somebody else's key writes nothing either.
    let body = json!({ "ifResourceExists": "FAIL", "users": [user("dan", json!([passkey]))] });
    let refused = world.admin(Method::POST, "/partialImport", body).await;
    assert_eq!(refused.status, 409, "{}", refused.text);
    let found = world
        .admin(Method::GET, "/users?username=dan", Value::Null)
        .await;
    assert_eq!(found.body, json!([]));
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn of_two_users_at_once_with_one_key_the_other_is_not_created() {
    let Some(world) = world("kc_recovery_race").await else {
        return;
    };
    for round in 0..5 {
        let key = SecurityKey::new(format!("shared {round}").as_bytes());
        let names: Vec<String> = (0..4).map(|n| format!("r{round}u{n}")).collect();
        let made = names.iter().map(|name| {
            let own = json!([password(), key.credential("webauthn", 0)]);
            world.admin(Method::POST, "/users", user(name, own))
        });
        let made = futures_util::future::join_all(made).await;
        let won = made.iter().filter(|made| made.status == 201).count();
        assert_eq!(won, 1);
        for (name, made) in names.iter().zip(&made) {
            let signed_in = log_in(&world, &Client::new(), name).await.status;
            if made.status == 201 {
                assert_eq!(signed_in, 202);
                continue;
            }
            assert_eq!(made.status, 409, "{}", made.text);
            assert_eq!(signed_in, 401);
            let path = format!("/users?username={name}");
            let found = world.admin(Method::GET, &path, Value::Null).await;
            assert_eq!(found.body, json!([]));
        }
    }
    world.done().await;
}

/// Sign in with `key` and no password, as the account `handle` names.
async fn without_password(world: &World, key: &SecurityKey, handle: &[u8], counter: u32) -> u16 {
    let http = Client::new();
    let started = post(world, &http, "/auth/passkeys/login/start", json!({})).await;
    assert_eq!(started.status, 200, "{}", started.text);
    let options = &started.body["options"];
    let challenge = options.pointer("/publicKey/challenge");
    let challenge = challenge.unwrap_or(&options["challenge"]);
    let mut answer = key.answer(&world.app.base, challenge, counter);
    answer["challengeId"] = started.body["challengeId"].clone();
    answer["userHandle"] = json!(URL_SAFE_NO_PAD.encode(handle));
    let finished = post(world, &http, "/auth/passkeys/login/finish", answer).await;
    finished.status
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_passwordless_key_signs_in_without_a_password() {
    let Some(world) = world("kc_recovery_passwordless").await else {
        return;
    };
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let api = bearer(token.body["access_token"].as_str().unwrap());
    let (second, alone) = (SecurityKey::new(b"second"), SecurityKey::new(b"alone"));
    let own = json!([
        password(),
        second.credential("webauthn", 0),
        alone.credential("webauthn-passwordless", 0)
    ]);
    let id = uuid::Uuid::new_v4();
    let mut fay = user("fay", own);
    fay["id"] = json!(id);
    let realm = json!({ "realm": "moved", "enabled": true, "users": [fay] });
    let made = send(api.post(world.app.url("/admin/realms")).json(&realm)).await;
    assert_eq!(made.status, 201, "{}", made.text);

    // Keycloak's user handle is the text of the id.
    let handle = id.to_string();
    let other = uuid::Uuid::new_v4().to_string();
    assert_eq!(
        without_password(&world, &second, handle.as_bytes(), 1).await,
        401
    );
    assert_eq!(
        without_password(&world, &alone, other.as_bytes(), 1).await,
        401
    );
    assert_eq!(
        without_password(&world, &alone, handle.as_bytes(), 1).await,
        200
    );

    // After a password, both do.
    for (key, counter) in [(&second, 1), (&alone, 2)] {
        let http = Client::new();
        let asked = log_in(&world, &http, "fay").await;
        assert_eq!(asked.status, 202, "{}", asked.text);
        let token = json!({ "challengeToken": asked.body["challengeToken"] });
        let started = post(&world, &http, "/auth/mfa/webauthn/start", token.clone()).await;
        let options = &started.body["options"];
        let challenge = options.pointer("/publicKey/challenge");
        let challenge = challenge.unwrap_or(&options["challenge"]);
        let mut answer = key.answer(&world.app.base, challenge, counter);
        answer["challengeId"] = started.body["challengeId"].clone();
        let mut body = token;
        body["webauthn"] = answer;
        let verified = post(&world, &http, "/auth/mfa/verify", body).await;
        assert_eq!(verified.status, 200, "{}", verified.text);
    }
    let path = format!("/admin/realms/moved/users/{id}/credentials");
    let listed = send(api.get(world.app.url(&path))).await;
    let listed = listed.body.as_array().unwrap().clone();
    assert!(of_type(&listed, "webauthn").is_some());
    assert!(of_type(&listed, "webauthn-passwordless").is_some());
    world.done().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_realm_comes_with_the_second_factors_of_its_users() {
    let Some(world) = world("kc_recovery_realm").await else {
        return;
    };
    let token = send(world.owner.api.post(world.app.url("/auth/token"))).await;
    let api = bearer(token.body["access_token"].as_str().unwrap());
    let key = SecurityKey::new(b"eve's key");
    let own = json!([password(), key.credential("webauthn", 1), recovery_codes()]);
    let realm = json!({ "realm": "moved", "enabled": true, "users": [user("eve", own)] });
    let made = send(api.post(world.app.url("/admin/realms")).json(&realm)).await;
    assert_eq!(made.status, 201, "{}", made.text);
    let asked = log_in(&world, &Client::new(), "eve").await;
    assert_eq!(asked.status, 202, "{}", asked.text);
    assert_eq!(asked.body["methods"], json!(["backup_code", "webauthn"]));
    assert_eq!(with_code(&world, "eve", CODES[2]).await, 200);
    assert_eq!(with_code(&world, "eve", CODES[2]).await, 401);
    world.done().await;
}
