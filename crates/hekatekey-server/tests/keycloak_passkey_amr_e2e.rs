//! A passwordless passkey sign-in issues the realm's AMR reference for
//! `passkeys-authenticator` and `webauthn-authenticator-passwordless` on the
//! access token and the ID token while the max age holds. A password sign-in
//! does not take those references. A passwordless sign-in does not take the
//! second-factor `webauthn-authenticator`. An import with no reference keeps
//! the session list (`hwk`, `user`, `mfa`).
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hekatekey_identity::keycloak_import::{
    parse_realm_export, plan_import, ImportOptions, ImportRun, TotpSeeds,
};
use hekatekey_identity::webauthn::{
    cbor, encode_cose_public_key, CosePublicKey, FLAG_ATTESTED_CREDENTIAL_DATA,
    FLAG_BACKUP_ELIGIBLE, FLAG_BACKUP_STATE, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use hekatekey_server::clients::administrator_policy;
use hekatekey_server::settings::SettingsCache;
use hekatekey_server::testing::oidc::{decode_jwt, Browser, Landing, PASSWORD};
use hekatekey_server::testing::realm::{world, World};
use hekatekey_server::testing::Stored;
use rand_core::{OsRng, RngCore};
use reqwest::Method;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const PASSKEYS: &str = "passkeys-authenticator";
const WEBAUTHN_PASSWORDLESS: &str = "webauthn-authenticator-passwordless";
const WEBAUTHN_SECOND_FACTOR: &str = "webauthn-authenticator";
const SESSION_AMR: &[&str] = &["hwk", "user", "mfa"];

struct VirtualPasskey {
    credential_id: Vec<u8>,
    key: EcdsaKeyPair,
    sign_count: u32,
}

impl VirtualPasskey {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let der =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).expect("es256");
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, der.as_ref())
            .expect("parse es256");
        let mut credential_id = vec![0u8; 32];
        OsRng.fill_bytes(&mut credential_id);
        Self {
            credential_id,
            key,
            sign_count: 0,
        }
    }

    fn public_key(&self) -> CosePublicKey {
        let pt = self.key.public_key().as_ref();
        CosePublicKey::Es256 {
            x: pt[1..33].try_into().unwrap(),
            y: pt[33..65].try_into().unwrap(),
        }
    }

    fn registration(&self, rp_id: &str, origin: &str, challenge: &str) -> (String, String, String) {
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.create",
            "challenge": challenge,
            "origin": origin,
        }))
        .unwrap();
        let cose_bytes = encode_cose_public_key(&self.public_key());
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

    fn assertion(
        &mut self,
        rp_id: &str,
        origin: &str,
        challenge: &str,
    ) -> (String, String, String, String) {
        self.sign_count += 1;
        let flags =
            FLAG_USER_PRESENT | FLAG_USER_VERIFIED | FLAG_BACKUP_ELIGIBLE | FLAG_BACKUP_STATE;
        let client_data = serde_json::to_vec(&json!({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": origin,
        }))
        .unwrap();
        let mut auth_data = Vec::new();
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(flags);
        auth_data.extend_from_slice(&self.sign_count.to_be_bytes());
        let mut signed = Vec::with_capacity(auth_data.len() + 32);
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&Sha256::digest(&client_data));
        let signature = self
            .key
            .sign(&SystemRandom::new(), &signed)
            .unwrap()
            .as_ref()
            .to_vec();
        (
            URL_SAFE_NO_PAD.encode(&self.credential_id),
            URL_SAFE_NO_PAD.encode(&client_data),
            URL_SAFE_NO_PAD.encode(&auth_data),
            URL_SAFE_NO_PAD.encode(&signature),
        )
    }
}

// req: oidc-passkey-amr-reference
#[tokio::test(flavor = "multi_thread")]
async fn a_passwordless_reference_replaces_amr() {
    let Some(world) = world("kc_amr_pk").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    add_amr(&world).await;
    let browser = Browser::new(&world.app);
    register_and_sign_in(&world, &browser).await;

    let plain = issued(&world, &browser).await;
    assert_eq!(
        plain.0,
        json!(SESSION_AMR),
        "no reference keeps the passkey session list"
    );
    assert_eq!(
        plain.1,
        json!(SESSION_AMR),
        "no reference keeps the passkey session list on the id token"
    );

    import(&world, &[(PASSKEYS, "passkey", "120")]).await;
    let named = issued(&world, &browser).await;
    assert_eq!(
        named.0,
        json!(["passkey"]),
        "the access token carries the passkey reference"
    );
    assert_eq!(
        named.1,
        json!(["passkey"]),
        "the id token carries the passkey reference"
    );

    import(&world, &[(WEBAUTHN_PASSWORDLESS, "webauthn", "120")]).await;
    let webauthn = issued(&world, &browser).await;
    assert_eq!(
        webauthn.0,
        json!(["webauthn"]),
        "the access token carries the passwordless webauthn reference"
    );
    assert_eq!(
        webauthn.1,
        json!(["webauthn"]),
        "the id token carries the passwordless webauthn reference"
    );

    import(
        &world,
        &[
            (PASSKEYS, "passkey", "120"),
            (WEBAUTHN_PASSWORDLESS, "webauthn", "120"),
        ],
    )
    .await;
    let both = issued(&world, &browser).await;
    assert_eq!(
        both.0,
        json!(["passkey", "webauthn"]),
        "both passwordless references follow the stored order"
    );

    import(&world, &[(WEBAUTHN_SECOND_FACTOR, "second", "120")]).await;
    let second = issued(&world, &browser).await;
    assert_eq!(
        second.0,
        json!([]),
        "a passwordless sign-in does not take the second-factor reference"
    );

    import(&world, &[(PASSKEYS, "passkey", "-1")]).await;
    let expired = issued(&world, &browser).await;
    assert_eq!(expired.0, json!([]), "a past max age issues an empty amr");

    import_without_reference(&world).await;
    let cleared = issued(&world, &browser).await;
    assert_eq!(
        cleared.0,
        json!(SESSION_AMR),
        "clearing the reference restores the passkey session list"
    );

    import(&world, &[(PASSKEYS, "passkey", "120")]).await;
    let created = world
        .admin(
            Method::POST,
            "/users",
            json!({
                "username": "ada",
                "email": "ada@example.com",
                "firstName": "Ada",
                "lastName": "Lovelace",
                "enabled": true,
                "emailVerified": true,
                "credentials": [{ "type": "password", "value": PASSWORD }]
            }),
        )
        .await;
    assert_eq!(
        created.status, 201,
        "create password-only user: {}",
        created.text
    );
    let password = Browser::new(&world.app);
    let other = password_issued(&world, &password, "ada@example.com").await;
    assert_eq!(
        other.0,
        json!([]),
        "a password sign-in does not take the passkey reference"
    );

    world.done().await;
}

async fn add_amr(world: &World) {
    let path = format!("/clients/{}/protocol-mappers/models", world.client);
    let body = json!({
        "name": "amr",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-amr-mapper",
        "config": {
            "access.token.claim": "true",
            "id.token.claim": "true",
            "userinfo.token.claim": "false"
        }
    });
    let made = world.admin(Method::POST, &path, body).await;
    assert_eq!(made.status, 201, "amr mapper create: {}", made.text);
}

async fn register_and_sign_in(world: &World, browser: &Browser) {
    let origin = world.app.base.trim_end_matches('/').to_string();
    let rp_id = origin
        .split("://")
        .nth(1)
        .unwrap_or(&origin)
        .split([':', '/'])
        .next()
        .unwrap()
        .to_string();
    let passkey = VirtualPasskey::new();
    let start: Value = world
        .owner
        .api
        .post(world.app.url("/auth/passkeys/register/start"))
        .json(&json!({ "requireResidentKey": true }))
        .send()
        .await
        .expect("register start")
        .json()
        .await
        .expect("register start json");
    let challenge_id = start["challengeId"].as_str().expect("challenge id");
    let challenge = start["options"]["challenge"].as_str().expect("challenge");
    let (id, client_data, attestation) = passkey.registration(&rp_id, &origin, challenge);
    let created = world
        .owner
        .api
        .post(world.app.url("/auth/passkeys/register/finish"))
        .json(&json!({
            "challengeId": challenge_id,
            "label": "Key-ES256",
            "id": id,
            "clientDataJSON": client_data,
            "attestationObject": attestation,
            "transports": ["internal"],
        }))
        .send()
        .await
        .expect("register finish");
    assert_eq!(created.status().as_u16(), 201, "passkey registration");

    let mut passkey = passkey;
    let started: Value = browser
        .http
        .post(world.app.url("/auth/passkeys/login/start"))
        .json(&json!({}))
        .send()
        .await
        .expect("login start")
        .json()
        .await
        .expect("login start json");
    let challenge_id = started["challengeId"].as_str().expect("login challenge id");
    let challenge = started["options"]["challenge"]
        .as_str()
        .expect("login challenge");
    let (id, client_data, authenticator_data, signature) =
        passkey.assertion(&rp_id, &origin, challenge);
    let signed_in = browser
        .http
        .post(world.app.url("/auth/passkeys/login/finish"))
        .json(&json!({
            "challengeId": challenge_id,
            "id": id,
            "clientDataJSON": client_data,
            "authenticatorData": authenticator_data,
            "signature": signature,
        }))
        .send()
        .await
        .expect("login finish");
    assert_eq!(
        signed_in.status().as_u16(),
        200,
        "passwordless passkey login"
    );
}

async fn import(world: &World, references: &[(&str, &str, &str)]) {
    let executions: Vec<Value> = references
        .iter()
        .enumerate()
        .map(|(index, (authenticator, _, _))| {
            json!({
                "authenticator": authenticator,
                "authenticatorConfig": format!("amr-{index}"),
                "authenticatorFlow": false,
                "priority": (index as i64 + 1) * 10,
                "requirement": "REQUIRED",
                "userSetupAllowed": false
            })
        })
        .collect();
    let configs: Vec<Value> = references
        .iter()
        .enumerate()
        .map(|(index, (_, reference, max_age))| {
            json!({
                "alias": format!("amr-{index}"),
                "config": {
                    "default.reference.value": reference,
                    "default.reference.maxAge": max_age
                }
            })
        })
        .collect();
    let export = json!({
        "realm": "acme",
        "authenticationFlows": [{
            "alias": "forms",
            "builtIn": true,
            "topLevel": false,
            "providerId": "basic-flow",
            "authenticationExecutions": executions
        }],
        "authenticatorConfig": configs
    });
    write_import(world, export).await;
}

async fn import_without_reference(world: &World) {
    let export = json!({
        "realm": "acme",
        "authenticationFlows": [{
            "alias": "forms",
            "builtIn": true,
            "topLevel": false,
            "providerId": "basic-flow",
            "authenticationExecutions": [{
                "authenticator": PASSKEYS,
                "authenticatorFlow": false,
                "priority": 10,
                "requirement": "REQUIRED",
                "userSetupAllowed": false
            }]
        }],
        "authenticatorConfig": []
    });
    write_import(world, export).await;
}

async fn write_import(world: &World, export: Value) {
    let parsed = parse_realm_export(export.to_string().as_bytes()).expect("realm file");
    let plan = plan_import(&parsed, &ImportOptions::default(), &mut || {
        "generated".to_string()
    });
    assert!(
        !plan.is_blocked(),
        "the realm file is not blocked: {:?}",
        plan.findings
    );
    let snapshot = SettingsCache::with_storage(&world.db.storage())
        .snapshot()
        .await
        .expect("settings");
    let policy = administrator_policy(&snapshot.global());
    let run = ImportRun::new(TotpSeeds::AsTheyCame);
    let importer = world
        .db
        .storage()
        .keycloak_importer
        .clone()
        .expect("importer");
    importer.import(&plan, &policy, &run).await.expect("import");
    world
        .app
        .state
        .reload_settings()
        .await
        .expect("reload settings");
}

/// Access-token `amr`, then ID-token `amr`, from the passkey cookie.
async fn issued(world: &World, browser: &Browser) -> (Value, Value) {
    let (landing, request) = world.authorize(browser, "openid").await;
    let Landing::Client { .. } = &landing else {
        let page = landing.page();
        panic!(
            "the passkey session did not reach the client: {} {}",
            page.status, page.url
        );
    };
    let tokens = world.redeem(&landing, &request).await;
    let access = tokens["access_token"].as_str().unwrap_or("");
    let id = tokens["id_token"].as_str().unwrap_or("");
    (claim(access), claim(id))
}

async fn password_issued(world: &World, browser: &Browser, email: &str) -> (Value, Value) {
    let (landing, request) = world.authorize(browser, "openid").await;
    let landing = browser.login(&landing.page(), email, PASSWORD).await;
    let tokens = world.redeem(&landing, &request).await;
    let access = tokens["access_token"].as_str().unwrap_or("");
    let id = tokens["id_token"].as_str().unwrap_or("");
    (claim(access), claim(id))
}

fn claim(token: &str) -> Value {
    decode_jwt(token)
        .1
        .get("amr")
        .cloned()
        .unwrap_or(Value::Null)
}
