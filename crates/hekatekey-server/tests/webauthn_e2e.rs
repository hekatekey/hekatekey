//! HTTP end-to-end tests for WebAuthn / Passkeys (FIDO2) routes:
//! - Authenticated passkey registration (`register/start`, `register/finish`),
//!   listing (`GET /auth/passkeys`), and deletion (`DELETE /auth/passkeys/{id}`)
//! - Passwordless passkey sign-in (`login/start`, `login/finish`) with ES256,
//!   Ed25519, and RS256 virtual authenticators
//! - Session cookie flags (`HttpOnly`, `SameSite=Lax`), elevated `amr`/`acr`,
//!   and audit events (`passkey_registered`, `login_succeeded`,
//!   `passkey_clone_detected`, `passkey_deleted`)
//! - Challenge replay rejection, wrong origin rejection, signCount rollback
//!   rejection, and account lockout enforcement
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is unset.

#![forbid(unsafe_code)]

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use aws_lc_rs::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair, ECDSA_P256_SHA256_ASN1_SIGNING,
    RSA_PKCS1_SHA256,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use hekatekey_identity::audit::{AuditEventType, AuditQuery, AuditStore};
use hekatekey_identity::lockout::{FailedFactor, LockoutPolicy, LockoutStore};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::oidc::{acr_for, ACR_TWO_FACTOR};
use hekatekey_identity::otp::ImportedOtp;
use hekatekey_identity::webauthn::{
    cbor, encode_cose_public_key, generate_challenge, CoseAlgorithm, CosePublicKey,
    WebAuthnChallengeKind, FLAG_ATTESTED_CREDENTIAL_DATA, FLAG_BACKUP_ELIGIBLE, FLAG_BACKUP_STATE,
    FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use hekatekey_postgres::{PgAuditStore, PgLockoutStore, PgOidcStore};
use hekatekey_server::testing::{isolated_pool, spawn};
use rand_core::{OsRng, RngCore};
use reqwest::header::SET_COOKIE;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;

enum TestKey {
    Es256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rs256(RsaKeyPair),
}

struct VirtualPasskey {
    credential_id: Vec<u8>,
    key: TestKey,
    sign_count: u32,
}

impl VirtualPasskey {
    fn new(alg: CoseAlgorithm) -> Self {
        let rng = SystemRandom::new();
        let key = match alg {
            CoseAlgorithm::Es256 => {
                let der = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng)
                    .expect("es256");
                TestKey::Es256(
                    EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.as_ref())
                        .expect("parse es256"),
                )
            }
            CoseAlgorithm::EdDsa => {
                let der = Ed25519KeyPair::generate_pkcs8(&rng).expect("ed25519");
                TestKey::Ed25519(Ed25519KeyPair::from_pkcs8(der.as_ref()).expect("parse ed25519"))
            }
            CoseAlgorithm::Rs256 => {
                let secret = PrivateDecryptingKey::generate(KeySize::Rsa2048).expect("rsa");
                let der = secret.as_der().expect("rsa der");
                TestKey::Rs256(RsaKeyPair::from_pkcs8(der.as_ref()).expect("parse rsa"))
            }
        };
        let mut credential_id = vec![0u8; 32];
        OsRng.fill_bytes(&mut credential_id);
        Self {
            credential_id,
            key,
            sign_count: 0,
        }
    }

    fn cose_public_key(&self) -> CosePublicKey {
        match &self.key {
            TestKey::Es256(pair) => {
                let pt = pair.public_key().as_ref();
                CosePublicKey::Es256 {
                    x: pt[1..33].try_into().unwrap(),
                    y: pt[33..65].try_into().unwrap(),
                }
            }
            TestKey::Ed25519(pair) => CosePublicKey::Ed25519 {
                x: pair.public_key().as_ref().try_into().unwrap(),
            },
            TestKey::Rs256(pair) => {
                let pk = pair.public_key();
                CosePublicKey::Rs256 {
                    n: pk.modulus().big_endian_without_leading_zero().to_vec(),
                    e: pk.exponent().big_endian_without_leading_zero().to_vec(),
                }
            }
        }
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match &self.key {
            TestKey::Es256(pair) => pair.sign(&rng, data).unwrap().as_ref().to_vec(),
            TestKey::Ed25519(pair) => pair.sign(data).as_ref().to_vec(),
            TestKey::Rs256(pair) => {
                let mut sig = vec![0u8; pair.public_modulus_len()];
                pair.sign(&RSA_PKCS1_SHA256, &rng, data, &mut sig).unwrap();
                sig
            }
        }
    }

    fn build_registration(
        &self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
    ) -> (String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin,
        }))
        .unwrap();
        let cose_bytes = encode_cose_public_key(&self.cose_public_key());
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(
            FLAG_USER_PRESENT
                | FLAG_USER_VERIFIED
                | FLAG_BACKUP_ELIGIBLE
                | FLAG_BACKUP_STATE
                | FLAG_ATTESTED_CREDENTIAL_DATA,
        );
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
        auth_data.extend_from_slice(&[0x22; 16]);
        auth_data.extend_from_slice(&(self.credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&self.credential_id);
        auth_data.extend_from_slice(&cose_bytes);

        let att_obj = cbor::encode(&cbor::CborValue::Map(vec![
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
            URL_SAFE_NO_PAD.encode(&client_data),
            URL_SAFE_NO_PAD.encode(&att_obj),
        )
    }

    fn build_assertion(
        &mut self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
        sign_count: u32,
        flags: u8,
    ) -> (String, String, String, String) {
        self.sign_count = sign_count;
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        }))
        .unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());
        let mut signed = Vec::with_capacity(auth_data.len() + 32);
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let sig = self.sign(&signed);
        (
            URL_SAFE_NO_PAD.encode(&self.credential_id),
            URL_SAFE_NO_PAD.encode(&client_data),
            URL_SAFE_NO_PAD.encode(&auth_data),
            URL_SAFE_NO_PAD.encode(&sig),
        )
    }
}

fn cookie_client() -> reqwest::Client {
    reqwest::Client::builder()
        .cookie_store(true)
        .build()
        .expect("reqwest client")
}

#[tokio::test]
async fn passkey_register_list_login_and_delete_across_all_algorithms() {
    let Some((pool, db)) = isolated_pool("srv_webauthn_full").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let origin = app.base.clone();
    let rp_id = Url::parse(&app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();

    // Sign up Alice and Bob.
    let alice = cookie_client();
    let res = alice
        .post(app.url("/auth/signup"))
        .json(&json!({
            "email": "alice@example.com",
            "password": "correct horse battery staple",
            "displayName": "Alice",
            "organizationName": "Acme",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 201);
    let me: Value = res.json().await.unwrap();
    let alice_id = Uuid::parse_str(me["user"]["userId"].as_str().unwrap()).unwrap();
    let org_id = Uuid::parse_str(me["organization"]["organizationId"].as_str().unwrap()).unwrap();

    let bob = cookie_client();
    let res = bob
        .post(app.url("/auth/signup"))
        .json(&json!({
            "email": "bob@example.com",
            "password": "another very strong password",
            "displayName": "Bob",
            "organizationName": "Beta",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 201);

    // Register ES256, EdDSA, and RS256 passkeys for Alice, then sign in with each.
    let mut registered_ids = Vec::new();
    for (idx, alg) in CoseAlgorithm::ALL.iter().enumerate() {
        let passkey = VirtualPasskey::new(*alg);
        let start: Value = alice
            .post(app.url("/auth/passkeys/register/start"))
            .json(&json!({ "requireResidentKey": true }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let challenge_id = start["challengeId"].as_str().unwrap().to_string();
        let challenge = start["options"]["challenge"].as_str().unwrap().to_string();
        assert_eq!(start["options"]["rp"]["id"], rp_id);
        assert_eq!(
            start["options"]["excludeCredentials"]
                .as_array()
                .map_or(0, Vec::len),
            idx
        );

        let (cred_id, client_data_json, attestation_object) =
            passkey.build_registration(&rp_id, &origin, &challenge);

        let finish_resp = alice
            .post(app.url("/auth/passkeys/register/finish"))
            .json(&json!({
                "challengeId": challenge_id,
                "label": format!("Key-{alg}"),
                "id": cred_id,
                "clientDataJSON": client_data_json,
                "attestationObject": attestation_object,
                "transports": ["internal", "hybrid"],
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(finish_resp.status().as_u16(), 201);
        let created: Value = finish_resp.json().await.unwrap();
        assert_eq!(created["algorithm"], alg.as_str());
        assert_eq!(created["label"], format!("Key-{alg}"));
        let pk_id = Uuid::parse_str(created["id"].as_str().unwrap()).unwrap();
        registered_ids.push((pk_id, passkey));

        // Replaying the same registration challenge must be rejected.
        let replay = alice
            .post(app.url("/auth/passkeys/register/finish"))
            .json(&json!({
                "challengeId": challenge_id,
                "id": cred_id,
                "clientDataJSON": client_data_json,
                "attestationObject": attestation_object,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(replay.status().as_u16(), 400);
    }

    // List Alice's passkeys -> 3 passkeys.
    let list: Value = alice
        .get(app.url("/auth/passkeys"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list["passkeys"].as_array().unwrap().len(), 3);

    // Bob cannot delete Alice's passkey (404).
    let cross_del = bob
        .delete(app.url(&format!("/auth/passkeys/{}", registered_ids[0].0)))
        .send()
        .await
        .unwrap();
    assert_eq!(cross_del.status().as_u16(), 404);

    // Passwordless discoverable login from a fresh anonymous browser for each passkey.
    let oidc_store = PgOidcStore::new(pool.clone());
    for (_, passkey) in &mut registered_ids {
        let anon = cookie_client();
        let login_start: Value = anon
            .post(app.url("/auth/passkeys/login/start"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let challenge_id = login_start["challengeId"].as_str().unwrap();
        let challenge = login_start["options"]["challenge"].as_str().unwrap();

        let (id, client_data_json, authenticator_data, signature) = passkey.build_assertion(
            &rp_id,
            &origin,
            challenge,
            1,
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_BACKUP_ELIGIBLE | FLAG_BACKUP_STATE,
        );

        let login_res = anon
            .post(app.url("/auth/passkeys/login/finish"))
            .json(&json!({
                "challengeId": challenge_id,
                "id": id,
                "clientDataJSON": client_data_json,
                "authenticatorData": authenticator_data,
                "signature": signature,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(login_res.status().as_u16(), 200);
        let set_cookie = login_res
            .headers()
            .get(SET_COOKIE)
            .expect("session cookie set")
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));

        let token = set_cookie
            .split(';')
            .next()
            .unwrap()
            .strip_prefix("hekatekey_session=")
            .unwrap();
        let session_id = hekatekey_identity::session::SessionToken::parse(token)
            .unwrap()
            .session_id();
        let auth_info = oidc_store
            .session_authentication(session_id)
            .await
            .unwrap()
            .expect("session authentication recorded");
        assert_eq!(auth_info.amr, vec!["hwk", "user", "mfa"]);
        assert_eq!(acr_for(&auth_info.amr), ACR_TWO_FACTOR);

        let login_me: Value = login_res.json().await.unwrap();
        assert_eq!(login_me["user"]["email"], "alice@example.com");

        // The cookie authenticates `GET /auth/me`.
        let me_res = anon.get(app.url("/auth/me")).send().await.unwrap();
        assert_eq!(me_res.status().as_u16(), 200);
    }

    // Delete one passkey -> 204, list drops to 2.
    let del = alice
        .delete(app.url(&format!("/auth/passkeys/{}", registered_ids[0].0)))
        .send()
        .await
        .unwrap();
    assert_eq!(del.status().as_u16(), 204);
    let list_after: Value = alice
        .get(app.url("/auth/passkeys"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list_after["passkeys"].as_array().unwrap().len(), 2);

    // Audit trail recorded PasskeyRegistered, LoginSucceeded (passkey), PasskeyDeleted.
    let audit = PgAuditStore::new(pool.clone());
    let events = audit
        .list(&AuditQuery {
            org_id: Some(org_id),
            user_id: Some(alice_id),
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert!(events
        .iter()
        .any(|e| e.event_type == AuditEventType::PasskeyRegistered));
    assert!(events
        .iter()
        .any(|e| e.event_type == AuditEventType::LoginSucceeded
            && e.metadata.get("method").and_then(Value::as_str) == Some("passkey")));
    assert!(events
        .iter()
        .any(|e| e.event_type == AuditEventType::PasskeyDeleted));

    db.cleanup().await;
}

#[tokio::test]
async fn passkey_login_rejects_rollback_wrong_origin_replay_and_locked_accounts() {
    let Some((pool, db)) = isolated_pool("srv_webauthn_security").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let origin = app.base.clone();
    let rp_id = Url::parse(&app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();

    let alice = cookie_client();
    let res = alice
        .post(app.url("/auth/signup"))
        .json(&json!({
            "email": "alice@example.com",
            "password": "correct horse battery staple",
            "organizationName": "Acme",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 201);
    let me: Value = res.json().await.unwrap();
    let alice_id = Uuid::parse_str(me["user"]["userId"].as_str().unwrap()).unwrap();

    // Register one ES256 passkey.
    let mut passkey = VirtualPasskey::new(CoseAlgorithm::Es256);
    let start: Value = alice
        .post(app.url("/auth/passkeys/register/start"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (cred_id, reg_cdj, reg_att) = passkey.build_registration(
        &rp_id,
        &origin,
        start["options"]["challenge"].as_str().unwrap(),
    );
    let reg_res = alice
        .post(app.url("/auth/passkeys/register/finish"))
        .json(&json!({
            "challengeId": start["challengeId"],
            "id": cred_id,
            "clientDataJSON": reg_cdj,
            "attestationObject": reg_att,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_res.status().as_u16(), 201);

    let anon = cookie_client();

    // 1. First login advances signCount to 5.
    let s1: Value = anon
        .post(app.url("/auth/passkeys/login/start"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (id1, cdj1, ad1, sig1) = passkey.build_assertion(
        &rp_id,
        &origin,
        s1["options"]["challenge"].as_str().unwrap(),
        5,
        FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
    );
    let r1 = anon
        .post(app.url("/auth/passkeys/login/finish"))
        .json(&json!({
            "challengeId": s1["challengeId"],
            "id": id1,
            "clientDataJSON": cdj1,
            "authenticatorData": ad1,
            "signature": sig1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status().as_u16(), 200);

    // 2. Replaying the exact same challenge returns 401.
    let replay = anon
        .post(app.url("/auth/passkeys/login/finish"))
        .json(&json!({
            "challengeId": s1["challengeId"],
            "id": id1,
            "clientDataJSON": cdj1,
            "authenticatorData": ad1,
            "signature": sig1,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(replay.status().as_u16(), 401);

    // 3. SignCount rollback (5 -> 4) returns 401 and logs PasskeyCloneDetected!
    let s2: Value = anon
        .post(app.url("/auth/passkeys/login/start"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (id2, cdj2, ad2, sig2) = passkey.build_assertion(
        &rp_id,
        &origin,
        s2["options"]["challenge"].as_str().unwrap(),
        4,
        FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
    );
    let r2 = anon
        .post(app.url("/auth/passkeys/login/finish"))
        .json(&json!({
            "challengeId": s2["challengeId"],
            "id": id2,
            "clientDataJSON": cdj2,
            "authenticatorData": ad2,
            "signature": sig2,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status().as_u16(), 401);

    let audit = PgAuditStore::new(pool.clone());
    let clone_events = audit
        .list(&AuditQuery {
            event_type: Some(AuditEventType::PasskeyCloneDetected),
            user_id: Some(alice_id),
            ..Default::default()
        })
        .await
        .unwrap()
        .events;
    assert_eq!(clone_events.len(), 1);

    // 4. Wrong origin in clientDataJSON returns 401.
    let s3: Value = anon
        .post(app.url("/auth/passkeys/login/start"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (id3, cdj3, ad3, sig3) = passkey.build_assertion(
        &rp_id,
        "https://phishing.example.com",
        s3["options"]["challenge"].as_str().unwrap(),
        6,
        FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
    );
    let r3 = anon
        .post(app.url("/auth/passkeys/login/finish"))
        .json(&json!({
            "challengeId": s3["challengeId"],
            "id": id3,
            "clientDataJSON": cdj3,
            "authenticatorData": ad3,
            "signature": sig3,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status().as_u16(), 401);

    // 5. Locked-out account is refused even with a valid assertion.
    let lockouts = PgLockoutStore::new(pool.clone());
    let policy = LockoutPolicy::default();
    for _ in 0..policy.max_failed_attempts {
        lockouts
            .record_failed_attempt(
                hekatekey_identity::lockout::LockoutKey::deployment(alice_id),
                &policy,
                FailedFactor::Password,
                Utc::now(),
            )
            .await
            .unwrap();
    }
    let s4: Value = anon
        .post(app.url("/auth/passkeys/login/start"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let (id4, cdj4, ad4, sig4) = passkey.build_assertion(
        &rp_id,
        &origin,
        s4["options"]["challenge"].as_str().unwrap(),
        7,
        FLAG_USER_PRESENT | FLAG_USER_VERIFIED,
    );
    let r4 = anon
        .post(app.url("/auth/passkeys/login/finish"))
        .json(&json!({
            "challengeId": s4["challengeId"],
            "id": id4,
            "clientDataJSON": cdj4,
            "authenticatorData": ad4,
            "signature": sig4,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r4.status().as_u16(), 401);

    db.cleanup().await;
}

#[tokio::test]
async fn a_passkey_sign_in_starts_the_same_for_everyone_and_needs_no_challenge_id() {
    let Some((pool, db)) = isolated_pool("srv_webauthn_hint").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let origin = app.base.clone();
    let rp_id = Url::parse(&app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();

    let alice = cookie_client();
    let res = alice
        .post(app.url("/auth/signup"))
        .json(&json!({
            "email": "alice@example.com",
            "password": "correct horse battery staple",
            "organizationName": "Acme",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status().as_u16(), 201);

    let mut passkey = VirtualPasskey::new(CoseAlgorithm::EdDsa);
    let start: Value = alice
        .post(app.url("/auth/passkeys/register/start"))
        .json(&json!({}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let selection = &start["options"]["authenticatorSelection"];
    assert_eq!(selection["residentKey"], "required", "{start}");
    let (cred_id, reg_cdj, reg_att) = passkey.build_registration(
        &rp_id,
        &origin,
        start["options"]["challenge"].as_str().unwrap(),
    );
    // Finish registration WITHOUT sending challengeId (server resolves by clientDataJSON.challenge).
    let reg_res = alice
        .post(app.url("/auth/passkeys/register/finish"))
        .json(&json!({
            "label": "Ed25519 Security Key",
            "id": cred_id,
            "clientDataJSON": reg_cdj,
            "attestationObject": reg_att,
            "transports": ["usb"],
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reg_res.status().as_u16(), 201);

    // Whoever is about to sign in, the start names no credential.
    let anon = cookie_client();
    let login_start: Value = anon
        .post(app.url("/auth/passkeys/login/start"))
        .json(&json!({ "email": "alice@example.com" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let allowed = login_start["options"].get("allowCredentials");
    assert!(allowed.is_none_or(|allowed| allowed == &json!([])));

    // Login finish WITHOUT challengeId.
    let (id, cdj, ad, sig) = passkey.build_assertion(
        &rp_id,
        &origin,
        login_start["options"]["challenge"].as_str().unwrap(),
        0,
        FLAG_USER_PRESENT,
    );
    let login_res = anon
        .post(app.url("/auth/passkeys/login/finish"))
        .json(&json!({
            "id": id,
            "clientDataJSON": cdj,
            "authenticatorData": ad,
            "signature": sig,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(login_res.status().as_u16(), 200);

    // With TOTP on, a passkey used without user verification is only the
    // first factor; one that verified the user signs in by itself.
    let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let (user_id, org_id): (Uuid, Uuid) =
        sqlx::query_as("SELECT user_id, org_id FROM hekatekey_memberships")
            .fetch_one(&pool)
            .await
            .unwrap();
    let mfa = &app.state.storage().mfa;
    let own = [ImportedOtp::of_secret(secret)];
    let imported = mfa.import_second_factor(org_id, user_id, &own, &[]);
    assert!(imported.await.unwrap());
    for (flags, status) in [
        (FLAG_USER_PRESENT, 202),
        (FLAG_USER_PRESENT | FLAG_USER_VERIFIED, 200),
    ] {
        let browser = cookie_client();
        let start: Value = browser
            .post(app.url("/auth/passkeys/login/start"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let (id, cdj, ad, sig) = passkey.build_assertion(
            &rp_id,
            &origin,
            start["options"]["challenge"].as_str().unwrap(),
            0,
            flags,
        );
        let finished = browser
            .post(app.url("/auth/passkeys/login/finish"))
            .json(&json!({
                "id": id,
                "clientDataJSON": cdj,
                "authenticatorData": ad,
                "signature": sig,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(finished.status().as_u16(), status);
        assert_eq!(finished.headers().contains_key(SET_COOKIE), status == 200);
        if status == 200 {
            continue;
        }

        // The passkey again is no second factor.
        let waiting: Value = finished.json().await.unwrap();
        assert_eq!(waiting["methods"], json!(["totp", "backup_code"]));
        let token = &waiting["challengeToken"];
        let options = browser
            .post(app.url("/auth/mfa/webauthn/start"))
            .json(&json!({ "challengeToken": token }))
            .send()
            .await
            .unwrap();
        assert_eq!(options.status().as_u16(), 401);
        let ceremony = app
            .state
            .storage()
            .webauthn
            .create_challenge(
                &generate_challenge(),
                WebAuthnChallengeKind::Authentication,
                Some(user_id),
                Some(org_id),
                false,
                chrono::Duration::minutes(5),
            )
            .await
            .unwrap();
        let (id, cdj, ad, sig) =
            passkey.build_assertion(&rp_id, &origin, &ceremony.challenge, 0, flags);
        let twice = browser
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({
                "challengeToken": token,
                "webauthn": {
                    "challengeId": ceremony.id,
                    "id": id,
                    "clientDataJson": cdj,
                    "authenticatorData": ad,
                    "signature": sig,
                },
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(twice.status().as_u16(), 401);
        assert!(!twice.headers().contains_key(SET_COOKIE));

        // A code is, and the session claims no password.
        let code = generate_current_totp_code(secret, chrono::Utc::now()).unwrap();
        let signed_in = browser
            .post(app.url("/auth/mfa/verify"))
            .json(&json!({ "challengeToken": token, "code": code }))
            .send()
            .await
            .unwrap();
        assert_eq!(signed_in.status().as_u16(), 200);
        let amr: Vec<String> =
            sqlx::query_scalar("SELECT amr FROM hekatekey_sessions WHERE 'otp' = ANY(amr)")
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(amr, ["hwk", "otp", "mfa"]);
    }

    db.cleanup().await;
}

#[tokio::test]
async fn changing_passkeys_needs_a_recent_sign_in() {
    let Some((pool, db)) = isolated_pool("webauthn_recent").await else {
        return;
    };
    let app = spawn(&pool, json!({})).await;
    let user = hekatekey_server::testing::oidc::signup(&app, "ada@example.com", "Acme").await;
    let start = || async {
        user.api
            .post(app.url("/auth/passkeys/register/start"))
            .json(&json!({}))
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    };
    let fresh = start().await;
    assert_ne!(fresh, 403);
    sqlx::query(
        "UPDATE hekatekey_sessions SET auth_time = now() - interval '1 hour', \
         created_at = now() - interval '1 hour'",
    )
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(start().await, 403);
    // Recent again, until something ends the account's sign-ins. An answer to
    // a challenge from before that adds none either.
    sqlx::query("UPDATE hekatekey_sessions SET auth_time = now()")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(start().await, fresh);
    let sessions = &app.state.storage().sessions;
    let ended = sessions.end_sign_ins(user.user_id.parse().unwrap(), None);
    ended.await.unwrap();
    assert_eq!(start().await, 403);
    let finish = json!({ "clientDataJson": "", "attestationObject": "" });
    let finish = user
        .api
        .post(app.url("/auth/passkeys/register/finish"))
        .json(&finish);
    let finish = finish.send().await.unwrap();
    assert_eq!(finish.status().as_u16(), 403);
    let refused: serde_json::Value = finish.json().await.unwrap();
    assert_eq!(refused["code"], "sign_in_again");
    // As before the event, for what follows.
    sqlx::query("UPDATE hekatekey_users SET sign_ins_since = NULL")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE hekatekey_sessions SET auth_time = now() - interval '1 hour'")
        .execute(&pool)
        .await
        .unwrap();

    // Another organization is another session, not another sign-in.
    let created = user
        .api
        .post(app.url("/organizations"))
        .json(&json!({ "name": "Second" }))
        .send()
        .await
        .unwrap();
    assert!(created.status().is_success(), "{}", created.status());
    assert_eq!(start().await, 403);

    db.cleanup().await;
}
