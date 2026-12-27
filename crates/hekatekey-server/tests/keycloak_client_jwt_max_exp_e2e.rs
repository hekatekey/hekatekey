//! Per-client JWT assertion max lifetime (`token.endpoint.auth.signing.max.exp`)
//! over real HTTP for both `private_key_jwt` (`client-jwt`) and
//! `client_secret_jwt` (`client-secret-jwt`).
//!
//! Skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use chrono::Utc;
use hekatekey_identity::jose::{test_rsa_pkcs8, JwsAlgorithm, JwsSigningKey};
use hekatekey_server::testing::oidc::{signup, User};
use hekatekey_server::testing::scim::{send, Resp};
use hekatekey_server::testing::{isolated_pool, spawn, App, TestDb};
use serde_json::{json, Value};
use uuid::Uuid;

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const CLIENTS: &str = "/admin/realms/acme/clients";
const SECRET: &str = "acme-jwt-secret-0123456789abcdef0123456789abcdef";

struct Realm {
    app: App,
    db: TestDb,
    owner: User,
    token: String,
}

impl Realm {
    async fn with(label: &str, settings: Value) -> Option<Self> {
        let Some((pool, db)) = isolated_pool(label).await else {
            eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
            return None;
        };
        let app = spawn(&pool, settings).await;
        let owner = signup(&app, "owner@example.com", "Acme").await;
        let slug = send(
            owner
                .api
                .put(app.url("/organizations/current/slug"))
                .json(&json!({ "slug": "acme" })),
        )
        .await;
        assert_eq!(slug.status, 200, "{}", slug.text);
        let token = send(owner.api.post(app.url("/auth/token"))).await;
        assert_eq!(token.status, 200, "{}", token.text);
        Some(Realm {
            token: token.body["access_token"].as_str().unwrap().to_string(),
            app,
            db,
            owner,
        })
    }

    async fn call(&self, method: &str, path: &str, body: Value) -> Resp {
        send(
            reqwest::Client::new()
                .request(method.parse().unwrap(), self.app.url(path))
                .bearer_auth(&self.token)
                .json(&body),
        )
        .await
    }

    async fn create_client(&self, body: Value) -> String {
        let created = self.call("POST", CLIENTS, body).await;
        assert_eq!(created.status, 201, "{}", created.text);
        let location = created.header("location").unwrap();
        format!("{CLIENTS}/{}", location.rsplit('/').next().unwrap())
    }

    async fn get(&self, path: &str) -> Value {
        let found = self.call("GET", path, json!({})).await;
        assert_eq!(found.status, 200, "{}", found.text);
        found.body
    }

    async fn put(&self, path: &str, body: Value) {
        let updated = self.call("PUT", path, body).await;
        assert_eq!(updated.status, 204, "{}", updated.text);
    }

    fn realm_issuer(&self) -> String {
        self.app.url("/realms/acme")
    }

    async fn token_with_assertion(&self, assertion: &str) -> Resp {
        send(
            reqwest::Client::new()
                .post(self.app.url("/realms/acme/protocol/openid-connect/token"))
                .form(&[
                    ("grant_type", "client_credentials"),
                    ("client_assertion_type", ASSERTION_TYPE),
                    ("client_assertion", assertion),
                ]),
        )
        .await
    }
}

fn signed_assertion(
    key: &JwsSigningKey,
    kid: Option<&str>,
    client_id: &str,
    aud: &str,
    lifetime_seconds: i64,
) -> String {
    let now = Utc::now().timestamp();
    let header = match kid {
        Some(k) => json!({ "kid": k }),
        None => json!({}),
    };
    let claims = json!({
        "iss": client_id,
        "sub": client_id,
        "aud": aud,
        "iat": now,
        "exp": now + lifetime_seconds,
        "jti": Uuid::new_v4().to_string(),
    });
    key.sign(&header, &claims).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn private_key_jwt_and_client_secret_jwt_enforce_max_exp_and_cannot_loosen_deployment_cap() {
    let Some(realm) = Realm::with(
        "kc_jwt_max_exp",
        json!({
            "tokens": { "clockLeewaySeconds": 0 },
            "clients": { "assertions": { "maxLifetimeSeconds": 90 } }
        }),
    )
    .await
    else {
        return;
    };

    let rsa = JwsSigningKey::rsa_from_pkcs8(JwsAlgorithm::Rs256, &test_rsa_pkcs8()).unwrap();
    let jwks = json!({ "keys": [rsa.public_jwk("rsa-1").unwrap()] });
    let issuer = realm.realm_issuer();

    // 1. private_key_jwt with a stricter per-client cap (30s < 90s deployment cap).
    let jwt_path = realm
        .create_client(json!({
            "clientId": "svc-jwt",
            "standardFlowEnabled": false,
            "serviceAccountsEnabled": true,
            "clientAuthenticatorType": "client-jwt",
            "attributes": {
                "jwks.string": jwks.to_string(),
                "use.jwks.string": "true",
                "token.endpoint.auth.signing.max.exp": "30"
            }
        }))
        .await;
    let shown = realm.get(&jwt_path).await;
    assert_eq!(shown["clientAuthenticatorType"], "client-jwt");
    assert_eq!(
        shown["attributes"]["token.endpoint.auth.signing.max.exp"],
        "30"
    );

    let ok_jwt = signed_assertion(&rsa, Some("rsa-1"), "svc-jwt", &issuer, 20);
    let resp = realm.token_with_assertion(&ok_jwt).await;
    assert_eq!(resp.status, 200, "{}", resp.text);

    let too_long_jwt = signed_assertion(&rsa, Some("rsa-1"), "svc-jwt", &issuer, 45);
    let resp = realm.token_with_assertion(&too_long_jwt).await;
    assert_eq!(resp.status, 401, "{}", resp.text);
    assert_eq!(resp.body["error"], "invalid_client");

    // 2. Raising per-client max.exp above deployment cap (3600s > 90s) cannot loosen
    //    the deployment's assertion lifetime cap.
    realm
        .put(
            &jwt_path,
            json!({ "attributes": { "token.endpoint.auth.signing.max.exp": "3600" } }),
        )
        .await;
    assert_eq!(
        realm.get(&jwt_path).await["attributes"]["token.endpoint.auth.signing.max.exp"],
        "3600"
    );

    let within_deployment = signed_assertion(&rsa, Some("rsa-1"), "svc-jwt", &issuer, 60);
    let resp = realm.token_with_assertion(&within_deployment).await;
    assert_eq!(resp.status, 200, "{}", resp.text);

    let above_deployment = signed_assertion(&rsa, Some("rsa-1"), "svc-jwt", &issuer, 150);
    let resp = realm.token_with_assertion(&above_deployment).await;
    assert_eq!(resp.status, 401, "{}", resp.text);
    assert_eq!(resp.body["error"], "invalid_client");

    // 3. Clearing the attribute removes the per-client override and falls back cleanly.
    realm
        .put(
            &jwt_path,
            json!({ "attributes": { "token.endpoint.auth.signing.max.exp": "" } }),
        )
        .await;
    assert_eq!(
        realm.get(&jwt_path).await["attributes"].get("token.endpoint.auth.signing.max.exp"),
        None
    );
    let after_clear = signed_assertion(&rsa, Some("rsa-1"), "svc-jwt", &issuer, 60);
    let resp = realm.token_with_assertion(&after_clear).await;
    assert_eq!(resp.status, 200, "{}", resp.text);

    // 4. client_secret_jwt also enforces token.endpoint.auth.signing.max.exp.
    let secret_path = realm
        .create_client(json!({
            "clientId": "svc-secret-jwt",
            "standardFlowEnabled": false,
            "serviceAccountsEnabled": true,
            "clientAuthenticatorType": "client-secret-jwt",
            "secret": SECRET,
            "attributes": {
                "token.endpoint.auth.signing.max.exp": "30"
            }
        }))
        .await;
    assert_eq!(
        realm.get(&secret_path).await["attributes"]["token.endpoint.auth.signing.max.exp"],
        "30"
    );
    let hmac = JwsSigningKey::hmac(JwsAlgorithm::Hs256, SECRET.as_bytes());
    let ok_hmac = signed_assertion(&hmac, None, "svc-secret-jwt", &issuer, 20);
    let resp = realm.token_with_assertion(&ok_hmac).await;
    assert_eq!(resp.status, 200, "{}", resp.text);

    let too_long_hmac = signed_assertion(&hmac, None, "svc-secret-jwt", &issuer, 45);
    let resp = realm.token_with_assertion(&too_long_hmac).await;
    assert_eq!(resp.status, 401, "{}", resp.text);
    assert_eq!(resp.body["error"], "invalid_client");

    // 5. Invalid values are refused fail-closed with 400 on both Admin API and native API.
    for bad in ["0", "-5", "abc", "86401"] {
        let refused = realm
            .call(
                "POST",
                CLIENTS,
                json!({
                    "clientId": format!("bad-{bad}"),
                    "standardFlowEnabled": false,
                    "serviceAccountsEnabled": true,
                    "clientAuthenticatorType": "client-jwt",
                    "attributes": {
                        "jwks.string": jwks.to_string(),
                        "use.jwks.string": "true",
                        "token.endpoint.auth.signing.max.exp": bad
                    }
                }),
            )
            .await;
        assert_eq!(refused.status, 400, "{bad}: {}", refused.text);
    }

    for bad_num in [0_i64, -1, 86_401] {
        let refused = send(
            realm
                .owner
                .api
                .post(
                    realm
                        .app
                        .url(&format!("/admin/organizations/{}/clients", realm.owner.org)),
                )
                .json(&json!({
                    "grant_types": ["client_credentials"],
                    "response_types": [],
                    "token_endpoint_auth_method": "private_key_jwt",
                    "jwks": jwks,
                    "token_endpoint_auth_signing_max_exp": bad_num
                })),
        )
        .await;
        assert_eq!(refused.status, 400, "{bad_num}: {}", refused.text);
    }

    realm.db.cleanup().await;
}
