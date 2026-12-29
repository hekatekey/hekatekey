//! `jwt.credential.kid` is the `kid` of the certificate or public-key JWK.
//!
//! Keycloak 26.8.4 `ClientPublicKeyLoader.getSignatureValidationKey` uses
//! `CertificateInfoHelper` `jwt.credential.kid` (`ClientPublicKeyLoader.java:115`
//! and `:127`). An assertion that names that `kid` verifies. This client's
//! `client_credentials` grant stays off, so a successful authentication is
//! `unauthorized_client` and a failed one is `invalid_client`.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use chrono::Utc;
use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::saml::{build_self_signed_cert, jwk_from_certificate_pem};
use hekatekey_identity::signing_key::{Jwk, SigningAlgorithm};
use hekatekey_server::testing::realm::world;
use serde_json::{json, Value};
use uuid::Uuid;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const KID: &str = "credential-1";

fn error_of(body: &Value) -> String {
    body["error"]
        .as_str()
        .or_else(|| body["errorMessage"].as_str())
        .unwrap_or("no error")
        .to_string()
}

fn signed_assertion(key: &JwsSigningKey, client_id: &str, aud: &str) -> String {
    let now = Utc::now().timestamp();
    let claims = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "iat": now,
        "exp": now + 30,
        "jti": Uuid::new_v4().to_string(),
    });
    key.sign(&json!({ "kid": KID }), &claims).unwrap()
}

fn public_key_pem(pkcs8: &[u8]) -> String {
    let certificate =
        build_self_signed_cert(pkcs8, SigningAlgorithm::Rs256, "web", Utc::now(), "web").unwrap();
    let value = jwk_from_certificate_pem(&certificate).unwrap();
    let jwk = Jwk {
        kty: "RSA".into(),
        n: value["n"].as_str().map(str::to_string),
        e: value["e"].as_str().map(str::to_string),
        alg: "RS256".into(),
        use_: "sig".into(),
        ..Jwk::default()
    };
    let der = jwk.spki_der().expect("rsa public key");
    let b64 = STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----");
    pem
}

// req: keycloak-jwt-credential-kid
#[tokio::test(flavor = "multi_thread")]
async fn a_named_kid_authenticates_private_key_jwt() {
    let Some(world) = world("kc_jwt_credential_kid").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let pkcs8 = test_rsa_pkcs8();
    let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &pkcs8).unwrap();
    let public_key = public_key_pem(&pkcs8);
    let issuer = world.app.url("/realms/acme");

    let saved = world
        .set_client(json!({
            "clientAuthenticatorType": "client-jwt",
            "attributes": {
                "jwt.credential.public.key": public_key,
                "jwt.credential.kid": KID,
            }
        }))
        .await;
    assert_eq!(saved.status, 204, "{}", error_of(&saved.body));
    assert!(
        saved.header("hekatekey-without-effect").is_none(),
        "jwt.credential.kid is in force"
    );

    let assertion = signed_assertion(&key, "web", &issuer);
    let authed = world
        .token_as(
            None,
            &[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", assertion.as_str()),
            ],
        )
        .await;
    assert_eq!(authed.status, 400, "{}", error_of(&authed.body));
    assert_eq!(
        error_of(&authed.body),
        "unauthorized_client",
        "the named kid authenticates the client"
    );

    let noted = world
        .set_client(json!({ "attributes": { "acme.owner": "ops" } }))
        .await;
    assert_eq!(noted.status, 204, "{}", error_of(&noted.body));
    let again = signed_assertion(&key, "web", &issuer);
    let kept = world
        .token_as(
            None,
            &[
                ("grant_type", "client_credentials"),
                ("client_assertion_type", ASSERTION_TYPE),
                ("client_assertion", again.as_str()),
            ],
        )
        .await;
    assert_eq!(kept.status, 400, "{}", error_of(&kept.body));
    assert_eq!(
        error_of(&kept.body),
        "unauthorized_client",
        "an update that omits the kid keeps it"
    );

    world.done().await;
}
