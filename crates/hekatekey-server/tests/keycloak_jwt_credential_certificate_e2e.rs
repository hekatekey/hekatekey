//! `jwt.credential.certificate` is the public key of `private_key_jwt` when
//! the client has no JWKS URL and no inline JWKS.
//!
//! Keycloak 26.8.4 `ClientPublicKeyLoader` uses that certificate after
//! `use.jwks.url` and `use.jwks.string`. A signature with that key
//! authenticates. This client's `client_credentials` grant stays off, so a
//! successful authentication is `unauthorized_client` and a failed one is
//! `invalid_client`.
//!
//! Skipped without `HEKATEKEY_TEST_DATABASE_URL`.

use chrono::Utc;
use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
use hekatekey_identity::saml::build_self_signed_cert;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_server::testing::realm::world;
use serde_json::{json, Value};
use uuid::Uuid;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ATTRIBUTE: &str = "jwt.credential.certificate";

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
    key.sign(&json!({}), &claims).unwrap()
}

// req: keycloak-jwt-credential-certificate
#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_authenticates_private_key_jwt() {
    let Some(world) = world("kc_jwt_credential_cert").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };

    let pkcs8 = test_rsa_pkcs8();
    let key = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &pkcs8).unwrap();
    let certificate =
        build_self_signed_cert(&pkcs8, SigningAlgorithm::Rs256, "web", Utc::now(), "web").unwrap();
    let issuer = world.app.url("/realms/acme");

    let saved = world
        .set_client(json!({
            "clientAuthenticatorType": "client-jwt",
            "attributes": { ATTRIBUTE: certificate }
        }))
        .await;
    assert_eq!(saved.status, 204, "{}", error_of(&saved.body));
    assert!(
        saved.header("hekatekey-without-effect").is_none(),
        "jwt.credential.certificate is in force"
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
        "the certificate authenticates the client"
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
        "an update that omits the certificate keeps it"
    );

    world.done().await;
}
