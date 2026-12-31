//! WebAuthn as a second factor of the plain JSON sign-in API.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use hekatekey_identity::webauthn::{
    cbor, encode_cose_public_key, CosePublicKey, FLAG_ATTESTED_CREDENTIAL_DATA,
    FLAG_BACKUP_ELIGIBLE, FLAG_BACKUP_STATE, FLAG_USER_PRESENT, FLAG_USER_VERIFIED,
};
use hekatekey_server::testing::oidc::PASSWORD;
use hekatekey_server::testing::realm::world;
use rand_core::{OsRng, RngCore};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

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
            "type": "webauthn.create", "challenge": challenge, "origin": origin,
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
        auth_data.extend_from_slice(&[0x22; 16]);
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
            "type": "webauthn.get", "challenge": challenge, "origin": origin,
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

fn challenge(options: &Value) -> &str {
    options["publicKey"]["challenge"]
        .as_str()
        .or(options["challenge"].as_str())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn webauthn_completes_the_json_mfa_challenge() {
    let Some(world) = world("kc_p0_webauthn_json").await else {
        return;
    };
    let started = world
        .owner
        .api
        .post(world.app.url("/auth/passkeys/register/start"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(started.status(), 200);
    let started: Value = started.json().await.unwrap();
    let passkey = VirtualPasskey::new();
    let rp_id = url::Url::parse(&world.app.base)
        .unwrap()
        .host_str()
        .unwrap()
        .to_string();
    let (id, client_data, attestation) =
        passkey.registration(&rp_id, &world.app.base, challenge(&started["options"]));
    let registered = world
        .owner
        .api
        .post(world.app.url("/auth/passkeys/register/finish"))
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

    let http = reqwest::Client::new();
    let response = http
        .post(world.app.url("/auth/login"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({"email": "owner@example.com", "password": PASSWORD}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 202);
    let challenge_response: Value = response.json().await.unwrap();
    assert!(challenge_response["methods"]
        .as_array()
        .unwrap()
        .contains(&json!("webauthn")));
    let token = challenge_response["challengeToken"].as_str().unwrap();
    let started = http
        .post(world.app.url("/auth/mfa/webauthn/start"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({"challengeToken": token}))
        .send()
        .await
        .unwrap();
    assert_eq!(started.status(), 200);
    let started: Value = started.json().await.unwrap();
    let (id, client_data, authenticator_data, signature) =
        passkey.assertion(&rp_id, &world.app.base, challenge(&started["options"]));
    let verified = http
        .post(world.app.url("/auth/mfa/verify"))
        .header("sec-fetch-site", "same-origin")
        .json(&json!({
            "challengeToken": token,
            "webauthn": {
                "challengeId": started["challengeId"],
                "id": id,
                "clientDataJson": client_data,
                "authenticatorData": authenticator_data,
                "signature": signature,
            },
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(verified.status(), 200, "{:?}", verified.text().await);
    world.done().await;
}
