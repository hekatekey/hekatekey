//! OAuth 2.0 / OpenID Connect clients: applications that send people here
//! to sign in and obtain tokens on their behalf, or that call the token
//! endpoint as themselves. Distinct from the organization API keys of
//! [`crate::client`] (service accounts with a Hekatekey-specific key format),
//! which keep working unchanged.
//!
//! - [`ClientMetadata`] — the registered metadata in its wire form
//!   (RFC 7591 §2, OpenID Connect Dynamic Client Registration §2, the
//!   logout specifications' fields, RFC 9101's `require_signed_request_object`),
//!   including human-readable values in several languages (`client_name#fr`).
//! - [`validate_metadata`] — every rule a registration (dynamic, by an
//!   administrator, or a fetched client ID metadata document) must pass,
//!   filling in the defaults the specifications prescribe.
//! - [`OAuthClient`] — a registered client as the rest of the server uses
//!   it, with the checks the authorization and token endpoints need
//!   (redirect URI matching, re-authentication by `default_max_age`, the
//!   request-URI allowlist, ...).
//! - [`OAuthClientStore`] — the storage boundary.
//!
//! # Client identifiers
//!
//! A registered client's id is `wsc_` followed by 22 base64url characters
//! (128 random bits) — never a URL, so it can never be mistaken for a
//! client ID metadata document URL (`https://...`, see [`crate::cimd`]),
//! and never a UUID, so it can never be mistaken for an API key's client.
//!
//! # Secrets
//!
//! A confidential client using `client_secret_basic`/`client_secret_post`
//! is verified against an Argon2id hash, like an API key. A client using
//! `client_secret_jwt` needs the secret itself to check an HMAC, so for
//! those clients storage also keeps the secret encrypted under the sealed
//! key-encryption key (see the Postgres store); it can only be used while
//! the server is unsealed, which is also the only time tokens are minted.

use std::collections::BTreeMap;

use async_trait::async_trait;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::jose::{parse_public_jwk_set, JwkSet, JwsAlgorithm};
use crate::signing_key::SealedPrivateKey;

/// Prefix of every generated client id.
pub const CLIENT_ID_PREFIX: &str = "wsc_";

/// A fresh client id: `wsc_` + 128 random bits, base64url.
pub fn generate_client_id() -> String {
    format!("{CLIENT_ID_PREFIX}{}", random_b64(16))
}

/// A fresh client secret: 256 random bits, base64url (43 characters).
pub fn generate_client_secret() -> String {
    random_b64(32)
}

/// A fresh registration access token (RFC 7592): `wsr_` + 256 random bits.
pub fn generate_registration_access_token() -> String {
    format!("wsr_{}", random_b64(32))
}

fn random_b64(bytes: usize) -> String {
    use rand_core::{OsRng, RngCore};
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Whether `raw` has the shape of a generated client id.
pub fn looks_like_client_id(raw: &str) -> bool {
    raw.strip_prefix(CLIENT_ID_PREFIX).is_some_and(|rest| {
        rest.len() == 22
            && rest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    })
}

/// A stable UUID standing for an OAuth client in UUID-typed places: the id
/// of its service account, so the `sub` of its client-credentials tokens
/// (unless an import kept Keycloak's id). UUIDv8 from the SHA-256 of the
/// client id.
pub fn client_subject_uuid(client_id: &str) -> Uuid {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(format!("hekatekey-oauth-client:{client_id}").as_bytes());
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    uuid::Builder::from_custom_bytes(bytes).into_uuid()
}

// ── enumerations ─────────────────────────────────────────────────────────

/// `token_endpoint_auth_method` (RFC 7591 §2, OpenID Connect Core §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TokenEndpointAuthMethod {
    ClientSecretBasic,
    ClientSecretPost,
    ClientSecretJwt,
    PrivateKeyJwt,
    None,
    /// RFC 8705 §2.1: mutual TLS with a certificate from a trusted CA,
    /// whose subject the client registered.
    TlsClientAuth,
    /// RFC 8705 §2.2: mutual TLS with a certificate the client registered
    /// in its `jwks` / `jwks_uri`.
    SelfSignedTlsClientAuth,
}

impl TokenEndpointAuthMethod {
    pub const ALL: [TokenEndpointAuthMethod; 7] = [
        TokenEndpointAuthMethod::ClientSecretBasic,
        TokenEndpointAuthMethod::ClientSecretPost,
        TokenEndpointAuthMethod::ClientSecretJwt,
        TokenEndpointAuthMethod::PrivateKeyJwt,
        TokenEndpointAuthMethod::None,
        TokenEndpointAuthMethod::TlsClientAuth,
        TokenEndpointAuthMethod::SelfSignedTlsClientAuth,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            TokenEndpointAuthMethod::ClientSecretBasic => "client_secret_basic",
            TokenEndpointAuthMethod::ClientSecretPost => "client_secret_post",
            TokenEndpointAuthMethod::ClientSecretJwt => "client_secret_jwt",
            TokenEndpointAuthMethod::PrivateKeyJwt => "private_key_jwt",
            TokenEndpointAuthMethod::None => "none",
            TokenEndpointAuthMethod::TlsClientAuth => "tls_client_auth",
            TokenEndpointAuthMethod::SelfSignedTlsClientAuth => "self_signed_tls_client_auth",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.as_str() == raw)
    }

    /// Whether this method needs a client secret issued.
    pub fn uses_secret(self) -> bool {
        matches!(
            self,
            TokenEndpointAuthMethod::ClientSecretBasic
                | TokenEndpointAuthMethod::ClientSecretPost
                | TokenEndpointAuthMethod::ClientSecretJwt
        )
    }

    /// Whether this method authenticates with the TLS client certificate
    /// (RFC 8705 §2).
    pub fn uses_mtls(self) -> bool {
        matches!(
            self,
            TokenEndpointAuthMethod::TlsClientAuth
                | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
        )
    }

    /// Whether this method authenticates with a signed JWT.
    pub fn uses_jwt(self) -> bool {
        matches!(
            self,
            TokenEndpointAuthMethod::ClientSecretJwt | TokenEndpointAuthMethod::PrivateKeyJwt
        )
    }
}

/// The label a client's recoverable secret is sealed under. The token
/// endpoint opens that seal with this same label.
pub fn client_secret_seal_label(client_id: &str) -> String {
    format!("oauth-client-secret:{client_id}")
}

/// `application_type` (OpenID Connect Registration §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicationType {
    Web,
    Native,
}

impl ApplicationType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "web" => Some(ApplicationType::Web),
            "native" => Some(ApplicationType::Native),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ApplicationType::Web => "web",
            ApplicationType::Native => "native",
        }
    }
}

/// `subject_type` (OpenID Connect Core §8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubjectType {
    Public,
    Pairwise,
}

impl SubjectType {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "public" => Some(SubjectType::Public),
            "pairwise" => Some(SubjectType::Pairwise),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            SubjectType::Public => "public",
            SubjectType::Pairwise => "pairwise",
        }
    }
}

/// RFC 6749 §2.1: whether the client can keep a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientType {
    Public,
    Confidential,
}

pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
pub const GRANT_IMPLICIT: &str = "implicit";
/// Keycloak's direct access grants: only an administrator registers it.
pub const GRANT_PASSWORD: &str = "password";
pub const GRANT_REFRESH_TOKEN: &str = "refresh_token";
pub const GRANT_CLIENT_CREDENTIALS: &str = "client_credentials";
pub const GRANT_JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";

/// Grant types that deliver their result through a redirect.
const REDIRECT_GRANTS: [&str; 2] = [GRANT_AUTHORIZATION_CODE, GRANT_IMPLICIT];

/// Human-readable fields that may carry `#<language-tag>` variants
/// (RFC 7591 §2.2).
pub const LOCALIZABLE_FIELDS: [&str; 5] = [
    "client_name",
    "client_uri",
    "logo_uri",
    "tos_uri",
    "policy_uri",
];

// ── metadata ─────────────────────────────────────────────────────────────

/// Maximum per-client `token_endpoint_auth_signing_max_exp` (24 hours,
/// matching the deployment assertion lifetime cap).
pub const MAX_ASSERTION_MAX_EXP_SECONDS: i64 = 86_400;

/// Client metadata, in the wire form registration requests and responses
/// use. Every field is optional on input; [`validate_metadata`] fills in the
/// defaults. Unknown members are dropped on parsing ([`ClientMetadata::from_json`]),
/// except `<field>#<language-tag>` variants of [`LOCALIZABLE_FIELDS`],
/// which are kept in [`Self::localized`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientMetadata {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_signing_alg: Option<String>,
    /// Maximum lifetime (seconds) of a client authentication JWT (`exp - now`)
    /// for `private_key_jwt` and `client_secret_jwt` (Keycloak
    /// `token.endpoint.auth.signing.max.exp`). Only tightens the deployment's
    /// assertion lifetime cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint_auth_signing_max_exp: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_types: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub contacts: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tos_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwks: Option<Value>,
    /// PEM X.509 certificate that is the `private_key_jwt` key when `jwks`
    /// and `jwks_uri` are absent (Keycloak `jwt.credential.certificate`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_credential_certificate: Option<String>,
    /// PEM `SubjectPublicKeyInfo` that is the `private_key_jwt` key when
    /// `jwks`, `jwks_uri` and the certificate are absent (Keycloak
    /// `jwt.credential.public.key`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_credential_public_key: Option<String>,
    /// `jwt.credential.kid` of that certificate or public key
    /// (`ClientPublicKeyLoader.getSignatureValidationKey`). Absent means
    /// verification uses the base64url SHA-256 of the SubjectPublicKeyInfo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_credential_kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_version: Option<String>,
    /// The software statement as received (RFC 7591 §3.2.1: returned
    /// unmodified).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub software_statement: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sector_identifier_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_signed_response_alg: Option<String>,
    /// Keycloak `access.token.signed.response.alg`. Not an RFC 7591
    /// parameter. Only ML-DSA-65 and ML-DSA-87 are signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_token_signed_response_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_encrypted_response_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token_encrypted_response_enc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_signed_response_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_encrypted_response_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub userinfo_encrypted_response_enc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_object_signing_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_object_encryption_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_object_encryption_enc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_max_age: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_auth_time: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_acr_values: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initiate_login_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_uris: Option<Vec<String>>,
    /// RFC 9101 §10.5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_signed_request_object: Option<bool>,
    /// Keycloak `request.object.required` when it names one parameter:
    /// `request only` or `request_uri only`. Absent means either parameter
    /// satisfies a required request object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_object_required: Option<String>,
    /// OpenID Connect RP-Initiated Logout §3.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// OpenID Connect Back-Channel Logout §2.2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_session_required: Option<bool>,
    /// Keycloak `backchannel.logout.revoke.offline.tokens`. When true, the
    /// Logout Token carries `events.revoke_offline_access`. It does not
    /// revoke offline refresh families on this server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_revoke_offline_tokens: Option<bool>,
    /// Keycloak `logout.confirmation.enabled`. When true, a valid
    /// post-logout redirect is a continue link on the signed-out page.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logout_confirmation_enabled: Option<bool>,
    /// Keycloak `client.introspection.response.allow.jwt.claim.enabled`.
    /// When true, introspection of an active access token includes `jwt`
    /// (the presented access token) if `Accept` is exactly `application/jwt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_response_jwt_claim: Option<bool>,
    /// Keycloak `client.secret.expiration.time`: epoch seconds. Only a value
    /// above zero expires the current secret. An expired current secret is
    /// refused before the rotated secret is tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_expiration_time: Option<i64>,
    /// Argon2id hash of Keycloak `client.secret.rotated`. Never the secret,
    /// and not returned on a client read (that read shows a mask).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_rotated_hash: Option<String>,
    /// Keycloak `client.secret.rotated.creation.time`, epoch seconds.
    /// `0` counts as set. Absent means the rotated secret is not tried.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_rotated_creation_time: Option<i64>,
    /// Keycloak `client.secret.rotated.expiration.time`, epoch seconds.
    /// Absent, or a value strictly before now, means it is expired. The same
    /// second is still valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_rotated_expiration_time: Option<i64>,
    /// OpenID Connect Front-Channel Logout §2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frontchannel_logout_session_required: Option<bool>,
    /// RFC 9449 §5.2: every access token this client obtains must be
    /// DPoP-bound — a token request without a DPoP proof is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dpop_bound_access_tokens: Option<bool>,
    /// RFC 8705 §2.1.2: the certificate subject a `tls_client_auth` client
    /// authenticates with — exactly one of these five.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_subject_dn: Option<String>,
    /// Keycloak `x509.allow.regex.pattern.comparison`: treat
    /// `tls_client_auth_subject_dn` as a bounded full-string regular expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_subject_dn_regex: Option<bool>,
    /// Keycloak `x509.issuerdn`: optional RFC 4514 issuer DN constraint checked
    /// in addition to PKI trust anchor verification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_issuer_dn: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_dns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_auth_san_email: Option<String>,
    /// RFC 8705 §3.4: every access token this client obtains is bound to
    /// its TLS client certificate (`cnf.x5t#S256`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_client_certificate_bound_access_tokens: Option<bool>,
    /// CIBA Core §4: `poll`, `ping` or `push`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_token_delivery_mode: Option<String>,
    /// CIBA Core §4: where ping notifications and pushed results go.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_client_notification_endpoint: Option<String>,
    /// CIBA Core §4: the algorithm the client signs authentication request
    /// objects with; registering it makes signed requests mandatory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_authentication_request_signing_alg: Option<String>,
    /// CIBA Core §4 (not supported: must be absent or false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_user_code_parameter: Option<bool>,
    /// RFC 9396 §10: the authorization details types the client may use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_details_types: Option<Vec<String>>,
    /// RFC 9126 §6: this client's authorization requests must come through
    /// the pushed authorization request endpoint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_pushed_authorization_requests: Option<bool>,
    /// JARM §3: the JWS algorithm of this client's JWT-secured
    /// authorization responses (default: the deployment's response signing
    /// algorithm; PS256 under a FAPI profile).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_signed_response_alg: Option<String>,
    /// JARM §3: encryption of authorization responses (not supported:
    /// refused at registration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_encrypted_response_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorization_encrypted_response_enc: Option<String>,
    /// FAPI 2.0 Message Signing §5.3.3: the response modes this client may
    /// use (default: every mode the server supports).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_modes: Option<Vec<String>>,
    /// FAPI 2.0 Security Profile §5.2.2.1.1: the client uses the mTLS
    /// endpoint aliases for every call (informational for the server).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_mtls_endpoint_aliases: Option<bool>,
    /// RFC 9701 §6: the JWS algorithm of this client's JWT introspection
    /// responses (default: the deployment's response signing algorithm).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_signed_response_alg: Option<String>,
    /// RFC 9701 §6: encryption of introspection responses (not supported:
    /// refused at registration).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_encrypted_response_alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub introspection_encrypted_response_enc: Option<String>,
    /// Keycloak `client.use.lightweight.access.token.enabled`
    /// (`Boolean.parseBoolean`: only `true`, in any letter case).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_lightweight_access_token: Option<bool>,
    /// Keycloak `allow.userinfo.with.lightweight.access.token`, read on the
    /// client that issued the access token.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_userinfo_with_lightweight_access_token: Option<bool>,
    /// Keycloak `use.refresh.tokens` (`Boolean.parseBoolean`).
    /// Absent means a refresh token is issued.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_refresh_tokens: Option<bool>,
    /// Keycloak `oauth2.jwt.authorization.grant.idp`, kept as stored.
    /// Absent does not limit the jwt-bearer grant. A present value, including
    /// empty, is the `##` list the assertion issuer must be in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_authorization_grant_idp: Option<String>,
    /// Keycloak `oauth2.jwt.authorization.grant.audience`, kept as stored.
    /// Absent keeps the issuer and the token endpoint. A present value,
    /// including empty, is the JSON `{key,value}` list. A key equal to the
    /// assertion issuer replaces those default audiences.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwt_authorization_grant_audience: Option<String>,
    /// `client_name#fr` → value, for every [`LOCALIZABLE_FIELDS`] member
    /// sent with a language tag. Keys are kept exactly as sent.
    #[serde(flatten)]
    pub localized: BTreeMap<String, String>,
}

/// Why a registration was refused (RFC 7591 §3.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistrationErrorCode {
    InvalidRedirectUri,
    InvalidClientMetadata,
    InvalidSoftwareStatement,
    UnapprovedSoftwareStatement,
}

impl RegistrationErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            RegistrationErrorCode::InvalidRedirectUri => "invalid_redirect_uri",
            RegistrationErrorCode::InvalidClientMetadata => "invalid_client_metadata",
            RegistrationErrorCode::InvalidSoftwareStatement => "invalid_software_statement",
            RegistrationErrorCode::UnapprovedSoftwareStatement => "unapproved_software_statement",
        }
    }
}

/// A refused registration: the RFC 7591 error code and an ASCII
/// description safe to return.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{}: {description}", code.as_str())]
pub struct RegistrationError {
    pub code: RegistrationErrorCode,
    pub description: String,
}

impl RegistrationError {
    pub fn metadata(description: impl Into<String>) -> Self {
        RegistrationError {
            code: RegistrationErrorCode::InvalidClientMetadata,
            description: ascii(description.into()),
        }
    }

    pub fn redirect(description: impl Into<String>) -> Self {
        RegistrationError {
            code: RegistrationErrorCode::InvalidRedirectUri,
            description: ascii(description.into()),
        }
    }

    pub fn software_statement(description: impl Into<String>) -> Self {
        RegistrationError {
            code: RegistrationErrorCode::InvalidSoftwareStatement,
            description: ascii(description.into()),
        }
    }

    pub fn unapproved_software_statement(description: impl Into<String>) -> Self {
        RegistrationError {
            code: RegistrationErrorCode::UnapprovedSoftwareStatement,
            description: ascii(description.into()),
        }
    }
}

impl From<RegistrationError> for Error {
    fn from(e: RegistrationError) -> Self {
        Error::invalid(e.code.as_str(), e.description)
    }
}

/// RFC 6749 §5.2: error descriptions are printable ASCII without `"` and
/// `\`; anything else is replaced.
fn ascii(text: String) -> String {
    text.chars()
        .map(|c| {
            if (' '..='~').contains(&c) && c != '"' && c != '\\' {
                c
            } else {
                '?'
            }
        })
        .collect()
}

/// Whether `name` is `<localizable field>#<language tag>`.
fn is_localized_member(name: &str) -> bool {
    name.split_once('#').is_some_and(|(field, tag)| {
        LOCALIZABLE_FIELDS.contains(&field)
            && !tag.is_empty()
            && tag.len() <= 35
            && tag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

impl ClientMetadata {
    /// Parse a registration request body: a JSON object whose known members
    /// must have the right types (`invalid_client_metadata` otherwise).
    /// Unknown members are ignored (RFC 7591 §2, OpenID Connect
    /// Registration §3.2), except localized human-readable ones.
    pub fn from_json(value: &Value) -> Result<Self, RegistrationError> {
        let object = value
            .as_object()
            .ok_or_else(|| RegistrationError::metadata("the body must be a JSON object"))?;
        let mut known = Map::new();
        let mut localized = BTreeMap::new();
        for (name, member) in object {
            if KNOWN_MEMBERS.contains(&name.as_str())
                || GRANT_EXTENSION_MEMBERS.contains(&name.as_str())
            {
                // `null` is "absent" (RFC 7592 §2.2 lets a client clear a
                // field by sending null).
                if !member.is_null() {
                    known.insert(name.clone(), member.clone());
                }
            } else if is_localized_member(name) {
                let text = member.as_str().ok_or_else(|| {
                    RegistrationError::metadata(format!("`{name}` must be a string"))
                })?;
                localized.insert(name.clone(), text.to_string());
            }
        }
        let mut parsed: ClientMetadata =
            serde_json::from_value(Value::Object(known)).map_err(|e| {
                RegistrationError::metadata(format!("a metadata value has the wrong type: {e}"))
            })?;
        parsed.localized = localized;
        Ok(parsed)
    }

    /// The metadata as a JSON object (what a client information response
    /// carries, before the server-assigned members are added).
    pub fn to_json(&self) -> Map<String, Value> {
        match serde_json::to_value(self) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        }
    }

    /// [`Self::to_json`] without the rotated-secret hash. Storage keeps the
    /// hash; a registration response and the native admin view do not.
    pub fn to_public_json(&self) -> Map<String, Value> {
        let mut map = self.to_json();
        map.remove("secret_rotated_hash");
        map
    }

    /// A localized variant of `field` for `language`, matched
    /// case-insensitively (RFC 7591 §2.2: language tags are
    /// case-insensitive), falling back to the untagged value.
    pub fn localized_value(&self, field: &str, language: Option<&str>) -> Option<&str> {
        if let Some(language) = language {
            let wanted = format!("{field}#{language}").to_ascii_lowercase();
            if let Some((_, value)) = self
                .localized
                .iter()
                .find(|(key, _)| key.to_ascii_lowercase() == wanted)
            {
                return Some(value);
            }
        }
        match field {
            "client_name" => self.client_name.as_deref(),
            "client_uri" => self.client_uri.as_deref(),
            "logo_uri" => self.logo_uri.as_deref(),
            "tos_uri" => self.tos_uri.as_deref(),
            "policy_uri" => self.policy_uri.as_deref(),
            _ => None,
        }
    }

    pub fn auth_method(&self) -> TokenEndpointAuthMethod {
        self.token_endpoint_auth_method
            .as_deref()
            .and_then(TokenEndpointAuthMethod::parse)
            .unwrap_or(TokenEndpointAuthMethod::ClientSecretBasic)
    }

    pub fn application_type(&self) -> ApplicationType {
        self.application_type
            .as_deref()
            .and_then(ApplicationType::parse)
            .unwrap_or(ApplicationType::Web)
    }

    pub fn subject_type(&self) -> SubjectType {
        self.subject_type
            .as_deref()
            .and_then(SubjectType::parse)
            .unwrap_or(SubjectType::Public)
    }

    pub fn grant_types(&self) -> Vec<String> {
        self.grant_types
            .clone()
            .unwrap_or_else(|| vec![GRANT_AUTHORIZATION_CODE.to_string()])
    }

    /// Whether the client can have authorization services: it proves who it
    /// is and has a service account, which its Protection API is for.
    pub fn can_be_resource_server(&self) -> bool {
        self.auth_method() != TokenEndpointAuthMethod::None
            && (self.grant_types().iter()).any(|grant| grant == GRANT_CLIENT_CREDENTIALS)
    }

    /// RFC 9449 §5.2 `dpop_bound_access_tokens` (default false).
    pub fn requires_dpop(&self) -> bool {
        self.dpop_bound_access_tokens.unwrap_or(false)
    }

    /// RFC 8705 §3.4 `tls_client_certificate_bound_access_tokens` (default
    /// false).
    pub fn requires_certificate_bound_tokens(&self) -> bool {
        self.tls_client_certificate_bound_access_tokens
            .unwrap_or(false)
    }

    /// RFC 9126 §6 `require_pushed_authorization_requests` (default false).
    pub fn requires_pushed_requests(&self) -> bool {
        self.require_pushed_authorization_requests.unwrap_or(false)
    }

    /// Whether the client may use `mode` (FAPI 2.0 Message Signing §5.3.3
    /// `response_modes`; every mode when it registered none).
    pub fn allows_response_mode(&self, mode: &str) -> bool {
        self.response_modes
            .as_ref()
            .is_none_or(|modes| modes.iter().any(|m| m == mode))
    }

    /// The `tls_client_auth_*` values registered, by metadata name.
    fn tls_client_auth_values(&self) -> Vec<(&'static str, &str)> {
        [
            (
                "tls_client_auth_subject_dn",
                &self.tls_client_auth_subject_dn,
            ),
            ("tls_client_auth_san_dns", &self.tls_client_auth_san_dns),
            ("tls_client_auth_san_uri", &self.tls_client_auth_san_uri),
            ("tls_client_auth_san_ip", &self.tls_client_auth_san_ip),
            ("tls_client_auth_san_email", &self.tls_client_auth_san_email),
        ]
        .into_iter()
        .filter_map(|(name, value)| value.as_deref().map(|value| (name, value)))
        .collect()
    }

    /// The certificate subject a `tls_client_auth` client registered
    /// (RFC 8705 §2.1.2). `None` unless exactly one valid value is
    /// registered, which [`validate_metadata`] guarantees for such clients.
    pub fn tls_client_auth_subject(&self) -> Option<crate::mtls::TlsClientAuthSubject> {
        match self.tls_client_auth_values().as_slice() {
            [(name, value)] => crate::mtls::TlsClientAuthSubject::parse(name, value).ok(),
            _ => None,
        }
    }

    /// Extended `client-x509` policy when `tls_client_auth_subject_dn` is
    /// registered (supporting exact DN or bounded regex plus optional issuer DN).
    pub fn client_x509_policy(&self) -> Option<crate::mtls::ClientX509Policy> {
        let subject_dn = self.tls_client_auth_subject_dn.as_deref()?;
        let policy = crate::mtls::ClientX509Policy {
            subject_dn: subject_dn.to_string(),
            allow_regex: self.tls_client_auth_subject_dn_regex.unwrap_or(false),
            issuer_dn: self.tls_client_auth_issuer_dn.clone(),
        };
        policy.validate().ok()?;
        Some(policy)
    }

    /// Keycloak `OIDCAdvancedConfigWrapper.isUseRefreshToken`.
    /// Absent issues a refresh token.
    pub fn issues_refresh_token(&self) -> bool {
        self.use_refresh_tokens.unwrap_or(true)
    }

    pub fn response_types(&self) -> Vec<String> {
        self.response_types
            .clone()
            .unwrap_or_else(|| vec!["code".to_string()])
    }
}

/// Every metadata member [`ClientMetadata`] understands.
const KNOWN_MEMBERS: [&str; 76] = [
    "redirect_uris",
    "token_endpoint_auth_method",
    "token_endpoint_auth_signing_alg",
    "token_endpoint_auth_signing_max_exp",
    "grant_types",
    "response_types",
    "client_name",
    "client_uri",
    "logo_uri",
    "scope",
    "contacts",
    "tos_uri",
    "policy_uri",
    "jwks_uri",
    "jwks",
    "jwt_credential_certificate",
    "jwt_credential_public_key",
    "jwt_credential_kid",
    "software_id",
    "software_version",
    "software_statement",
    "application_type",
    "sector_identifier_uri",
    "subject_type",
    "id_token_signed_response_alg",
    "access_token_signed_response_alg",
    "id_token_encrypted_response_alg",
    "id_token_encrypted_response_enc",
    "userinfo_signed_response_alg",
    "userinfo_encrypted_response_alg",
    "userinfo_encrypted_response_enc",
    "request_object_signing_alg",
    "request_object_encryption_alg",
    "request_object_encryption_enc",
    "default_max_age",
    "require_auth_time",
    "default_acr_values",
    "initiate_login_uri",
    "request_uris",
    "require_signed_request_object",
    "request_object_required",
    "post_logout_redirect_uris",
    "backchannel_logout_uri",
    "backchannel_logout_session_required",
    "backchannel_logout_revoke_offline_tokens",
    "logout_confirmation_enabled",
    "introspection_response_jwt_claim",
    "secret_expiration_time",
    "secret_rotated_hash",
    "secret_rotated_creation_time",
    "secret_rotated_expiration_time",
    "frontchannel_logout_uri",
    "frontchannel_logout_session_required",
    "dpop_bound_access_tokens",
    "tls_client_auth_subject_dn",
    "tls_client_auth_subject_dn_regex",
    "tls_client_auth_issuer_dn",
    "tls_client_auth_san_dns",
    "tls_client_auth_san_uri",
    "tls_client_auth_san_ip",
    "tls_client_auth_san_email",
    "tls_client_certificate_bound_access_tokens",
    "require_pushed_authorization_requests",
    "authorization_signed_response_alg",
    "authorization_encrypted_response_alg",
    "authorization_encrypted_response_enc",
    "response_modes",
    "use_mtls_endpoint_aliases",
    "introspection_signed_response_alg",
    "introspection_encrypted_response_alg",
    "introspection_encrypted_response_enc",
    "use_lightweight_access_token",
    "allow_userinfo_with_lightweight_access_token",
    "use_refresh_tokens",
    "jwt_authorization_grant_idp",
    "jwt_authorization_grant_audience",
];

/// Metadata members of the device, CIBA and RAR extensions (kept apart
/// from [`KNOWN_MEMBERS`] so each extension's members stay together).
const GRANT_EXTENSION_MEMBERS: [&str; 5] = [
    "backchannel_token_delivery_mode",
    "backchannel_client_notification_endpoint",
    "backchannel_authentication_request_signing_alg",
    "backchannel_user_code_parameter",
    "authorization_details_types",
];
/// Response modes a client may register in `response_modes`: the ones the
/// authorization endpoint serves (`OIDCResponseMode`).
pub const RESPONSE_MODES: [&str; 7] = [
    "query",
    "fragment",
    "form_post",
    "jwt",
    "query.jwt",
    "fragment.jwt",
    "form_post.jwt",
];

mod validate;
#[allow(unused_imports)]
pub use validate::*;
mod store;
#[allow(unused_imports)]
pub use store::*;
#[cfg(test)]
mod tests;
