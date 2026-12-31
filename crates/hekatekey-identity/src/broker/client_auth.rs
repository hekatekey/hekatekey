//! How this server authenticates as a client at an upstream token endpoint.

use chrono::{DateTime, Utc};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::PrivatePkcs8KeyDer;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use uuid::Uuid;

use super::BrokerError;
use crate::jose::{JwsAlgorithm, JwsSigningKey};

/// `client_assertion_type` of a JWT (RFC 7523 §2.2).
pub const JWT_BEARER_ASSERTION: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// How long an assertion made for one request is good for.
pub const ASSERTION_TTL_SECONDS: i64 = 60;

/// Apple's audience for the client secret JWT.
pub const APPLE_AUDIENCE: &str = "https://appleid.apple.com";

/// A client authentication method, by its registered name (OpenID Connect
/// Core §9). Keycloak has one more, `client_secret_basic_unencoded`.
/// `private_key_jwt` is not one: it needs a key of the organization's own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientAuthMethod {
    #[default]
    ClientSecretPost,
    ClientSecretBasic,
    /// HTTP Basic without the encoding RFC 6749 §2.3.1 asks for, for servers
    /// that do not undo it.
    ClientSecretBasicUnencoded,
    ClientSecretJwt,
}

impl ClientAuthMethod {
    pub const ALL: [ClientAuthMethod; 4] = [
        ClientAuthMethod::ClientSecretPost,
        ClientAuthMethod::ClientSecretBasic,
        ClientAuthMethod::ClientSecretBasicUnencoded,
        ClientAuthMethod::ClientSecretJwt,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            ClientAuthMethod::ClientSecretPost => "client_secret_post",
            ClientAuthMethod::ClientSecretBasic => "client_secret_basic",
            ClientAuthMethod::ClientSecretBasicUnencoded => "client_secret_basic_unencoded",
            ClientAuthMethod::ClientSecretJwt => "client_secret_jwt",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == raw.trim())
    }
}

/// What a token request carries for its client.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ClientCredentials {
    pub form: Vec<(String, String)>,
    /// The user and password of HTTP Basic, as they go on the wire.
    pub basic: Option<(String, String)>,
}

impl ClientCredentials {
    /// The client id, and `secret` in the form.
    pub fn post(client_id: &str, secret: Option<&str>) -> Self {
        Self::post_named("client_id", client_id, secret)
    }

    /// As [`Self::post`], with a provider-specific client identifier field
    /// name (such as TikTok's `client_key`).
    pub fn post_named(param: &str, client_id: &str, secret: Option<&str>) -> Self {
        let mut form = vec![(param.to_string(), client_id.to_string())];
        if let Some(secret) = secret {
            form.push(("client_secret".to_string(), secret.to_string()));
        }
        ClientCredentials { form, basic: None }
    }

    /// HTTP Basic, each part encoded unless `raw`. The client id goes in the
    /// form too: some servers look for it there, and it is no secret.
    pub fn basic(client_id: &str, secret: &str, raw: bool) -> Self {
        Self::basic_named("client_id", client_id, secret, raw)
    }

    /// As [`Self::basic`], with a provider-specific client identifier field
    /// name in the form.
    pub fn basic_named(param: &str, client_id: &str, secret: &str, raw: bool) -> Self {
        let encode = |text: &str| {
            if raw {
                text.to_string()
            } else {
                url::form_urlencoded::byte_serialize(text.as_bytes()).collect()
            }
        };
        ClientCredentials {
            basic: Some((encode(client_id), encode(secret))),
            ..Self::post_named(param, client_id, None)
        }
    }

    pub fn assertion(client_id: &str, assertion: String) -> Self {
        Self::assertion_named("client_id", client_id, assertion)
    }

    /// As [`Self::assertion`], with a provider-specific client identifier field
    /// name in the form.
    pub fn assertion_named(param: &str, client_id: &str, assertion: String) -> Self {
        let mut credentials = Self::post_named(param, client_id, None);
        credentials.form.extend([
            (
                "client_assertion_type".to_string(),
                JWT_BEARER_ASSERTION.to_string(),
            ),
            ("client_assertion".to_string(), assertion),
        ]);
        credentials
    }
}

/// The claims of a client assertion (RFC 7523 §3).
pub fn assertion_claims(client_id: &str, audience: &str, now: DateTime<Utc>) -> Value {
    let now = now.timestamp();
    json!({
        "iss": client_id,
        "sub": client_id,
        "aud": audience,
        "jti": Uuid::new_v4().to_string(),
        "iat": now,
        "exp": now + ASSERTION_TTL_SECONDS,
    })
}

/// A client assertion signed with the client secret.
pub fn secret_assertion(
    alg: JwsAlgorithm,
    secret: &str,
    claims: &Value,
) -> Result<String, hekatekey_core::Error> {
    JwsSigningKey::hmac(alg, secret.as_bytes()).sign(&json!({ "typ": "JWT" }), claims)
}

fn apple_key(pem: &str) -> Result<JwsSigningKey, BrokerError> {
    let refused = || BrokerError::InvalidConfig {
        field: "client_secret",
        reason: "must be the .p8 file of the Apple key when a team and a key id are given".into(),
    };
    let der = PrivatePkcs8KeyDer::from_pem_slice(pem.as_bytes()).map_err(|_| refused())?;
    JwsSigningKey::ec_from_pkcs8(JwsAlgorithm::Es256, der.secret_pkcs8_der()).map_err(|_| refused())
}

pub(super) fn check_apple_key(pem: &str) -> Result<(), BrokerError> {
    apple_key(pem).map(|_| ())
}

/// The client secret Apple asks for: a short-lived ES256 JWT, from the key's
/// `.p8` file.
pub fn apple_client_secret(
    pem: &str,
    team_id: &str,
    key_id: &str,
    client_id: &str,
    now: DateTime<Utc>,
) -> Result<String, BrokerError> {
    let now = now.timestamp();
    apple_key(pem)?
        .sign(
            &json!({ "kid": key_id }),
            &json!({
                "iss": team_id,
                "sub": client_id,
                "aud": APPLE_AUDIENCE,
                "iat": now,
                "exp": now + ASSERTION_TTL_SECONDS,
            }),
        )
        .map_err(|e| BrokerError::InvalidConfig {
            field: "client_secret",
            reason: e.to_string(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn method_names_round_trip() {
        for method in ClientAuthMethod::ALL {
            assert_eq!(ClientAuthMethod::parse(method.as_str()), Some(method));
            assert_eq!(json!(method), method.as_str());
        }
        for other in ["none", "private_key_jwt"] {
            assert_eq!(ClientAuthMethod::parse(other), None);
        }
    }

    #[test]
    fn basic_credentials_are_encoded_as_oauth_asks() {
        let encoded = ClientCredentials::basic("a:b c", "p%+ç", false);
        assert_eq!(
            encoded.basic,
            Some(("a%3Ab+c".to_string(), "p%25%2B%C3%A7".to_string()))
        );
        assert!(encoded.form.iter().all(|(name, _)| name != "client_secret"));
        let raw = ClientCredentials::basic("a", "p%+", true);
        assert_eq!(raw.basic, Some(("a".to_string(), "p%+".to_string())));
    }

    #[test]
    fn an_apple_secret_needs_the_key_file() {
        for wrong in [
            "",
            "secret",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
        ] {
            assert!(apple_client_secret(wrong, "T", "K", "app", Utc::now()).is_err());
        }
    }

    #[test]
    fn named_credentials_carry_custom_client_id_param() {
        let post = ClientCredentials::post_named("client_key", "tk-app", Some("tk-sec"));
        assert_eq!(
            post.form,
            vec![
                ("client_key".to_string(), "tk-app".to_string()),
                ("client_secret".to_string(), "tk-sec".to_string()),
            ]
        );
        assert_eq!(post.basic, None);
    }
}
