//! FAPI 2.0 profiles: the Security Profile (final) and Message Signing
//! (final), switched on for the whole deployment, an organization or one
//! client.
//!
//! # The switch
//!
//! [`FapiProfile`] is `none`, `fapi2-security` or `fapi2-message-signing`
//! (the Security Profile plus signed authorization requests and responses).
//! It is set in three places — the `fapiProfile` global setting, an
//! organization's `fapiProfile` override, and a client's provider policy
//! (`/admin/oauth-clients/{client_id}/policy`, operators only) — and a
//! client is held to the **strictest** of the three ([`profile_for`]): an
//! organization or a client can raise the deployment's profile, never
//! lower it.
//!
//! # What a client under a FAPI profile gets
//!
//! Security Profile (FAPI 2.0 §5):
//!
//! - **Client authentication** with `private_key_jwt`,
//!   `tls_client_auth` or `self_signed_tls_client_auth` only, at every
//!   endpoint; a client assertion signed with PS256, ES256 or EdDSA, whose
//!   `aud` is the issuer identifier as a single string (§5.3.2.1-8).
//! - **Pushed authorization requests only**: the authorization endpoint
//!   refuses anything but a `request_uri` from `POST /oauth/par`, and the
//!   pushed request must carry `redirect_uri` (§5.3.2.2-3, -6).
//! - **PKCE with S256** always — no OpenID Connect `nonce` exception, no
//!   `requirePkce: false` policy (§5.3.2.2-5).
//! - **Sender-constrained tokens**: every token request must bring a DPoP
//!   proof or come over mutual TLS; the access token is bound to the proof's
//!   key, or else to the TLS client certificate (§5.3.2.1-4, -5). DPoP
//!   proofs must use PS256, ES256 or EdDSA.
//! - **Authorization codes** live at most 60 seconds (§5.3.2.1-11).
//! - **Consent on every authorization**: a remembered grant is never
//!   enough; the user sees the client and the scopes each time (an
//!   informed decision per request, §5.3.2.2-13), unless the client is
//!   first party.
//! - **No refresh-token rotation** (§5.3.2.1-9): a refresh returns the
//!   same refresh token, still bound to the client and its key.
//! - **Inbound JWTs** use PS256, ES256 or EdDSA (§5.4.1): request objects,
//!   client assertions and DPoP proofs. ID tokens, signed UserInfo, JARM,
//!   logout and JWT introspection are signed with ML-DSA-65 or ML-DSA-87
//!   only ([`fapi_signing_algorithm`]). A registered RS256, ES256 or PS256
//!   is refused at registration and is not used to sign.
//! - **JWT clock skew**: `iat`/`nbf` up to 10 s in the future accepted,
//!   more than 60 s refused (§5.3.2.1-12) — the clock leeway applied to a
//!   FAPI client's JWTs is `tokens.clockLeewaySeconds` held to 10–60 s.
//! - **CIBA** as FAPI-CIBA asks (§5.2.2): `poll` or `ping` only — `push`
//!   is refused at registration and at the backchannel authentication
//!   endpoint, since pushed tokens could not be sender-constrained — and
//!   every authentication request signed (PS256, ES256 or EdDSA).
//! - A **request object**, when one is used, must have `aud` (the issuer),
//!   `nbf` no more than 60 minutes old and `exp` no more than 60 minutes
//!   after it (Message Signing §5.3.1, applied to every FAPI client that
//!   signs its requests).
//!
//! Message Signing (FAPI 2.0 Message Signing §5.3–5.5), on top:
//!
//! - the pushed request must be a signed request object (`request`);
//! - the authorization response must be JWT-secured (JARM: `jwt`,
//!   `query.jwt` or `form_post.jwt`);
//! - introspection answers `application/token-introspection+jwt` when asked
//!   (RFC 9701) — for every client, FAPI or not.
//!
//! Registration (dynamic, or by administrators) into a deployment or
//! organization under a FAPI profile refuses metadata that could not
//! work under it: other authentication methods, public clients, and
//! algorithms other than PS256, ES256 and EdDSA.

use hekatekey_identity::jose::JwsAlgorithm;
use hekatekey_identity::oauth_client::{OAuthClient, TokenEndpointAuthMethod};
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use hekatekey_identity::signing_key::SigningAlgorithm;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::state::HekatekeyState;
use crate::ApiError;

/// A FAPI 2.0 profile. Ordered from the least to the most strict.
#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    ToSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum FapiProfile {
    /// No FAPI rules beyond what OAuth 2.1 and the other settings ask.
    #[default]
    None,
    /// FAPI 2.0 Security Profile (final).
    #[serde(rename = "fapi2-security")]
    Fapi2Security,
    /// FAPI 2.0 Message Signing (final): the Security Profile, signed
    /// authorization requests and signed authorization responses.
    #[serde(rename = "fapi2-message-signing")]
    Fapi2MessageSigning,
}

impl FapiProfile {
    /// Whether any FAPI profile applies.
    pub fn is_fapi(self) -> bool {
        self != FapiProfile::None
    }

    /// Message Signing: the pushed request must be a signed request object
    /// and the authorization response JWT-secured.
    pub fn signs_messages(self) -> bool {
        self == FapiProfile::Fapi2MessageSigning
    }

    pub fn as_str(self) -> &'static str {
        match self {
            FapiProfile::None => "none",
            FapiProfile::Fapi2Security => "fapi2-security",
            FapiProfile::Fapi2MessageSigning => "fapi2-message-signing",
        }
    }
}

/// FAPI 2.0 §5.4.1: the JWS algorithms a FAPI client's JWTs may use.
pub const FAPI_JWS_ALGORITHMS: [JwsAlgorithm; 3] = [
    JwsAlgorithm::Ps256,
    JwsAlgorithm::Es256,
    JwsAlgorithm::EdDsa,
];

/// Whether `alg` is one of [`FAPI_JWS_ALGORITHMS`].
pub fn is_fapi_algorithm(alg: JwsAlgorithm) -> bool {
    FAPI_JWS_ALGORITHMS.contains(&alg)
}

/// [`is_fapi_algorithm`] by JOSE name (for algorithms of other crates:
/// DPoP proofs are `hekatekey_resource`'s).
pub fn is_fapi_algorithm_name(alg: &str) -> bool {
    FAPI_JWS_ALGORITHMS.iter().any(|fapi| fapi.as_str() == alg)
}

/// FAPI 2.0 §5.3.2.1-6: `private_key_jwt` or mutual TLS.
pub fn is_fapi_auth_method(method: TokenEndpointAuthMethod) -> bool {
    matches!(
        method,
        TokenEndpointAuthMethod::PrivateKeyJwt
            | TokenEndpointAuthMethod::TlsClientAuth
            | TokenEndpointAuthMethod::SelfSignedTlsClientAuth
    )
}

/// FAPI 2.0 §5.3.2.1-12: accept `iat`/`nbf` 10 s in the future, never
/// more than 60 s.
pub fn fapi_leeway_seconds(configured: i64) -> i64 {
    configured.clamp(10, 60)
}

/// The algorithm this server signs an ID token, UserInfo, JARM response,
/// logout token or JWT introspection with. A registered name is used only
/// when it is ML-DSA-65 or ML-DSA-87. `default` is the realm or deployment
/// response algorithm; a classical default is not used either.
pub fn fapi_signing_algorithm(
    registered: Option<SigningAlgorithm>,
    default: SigningAlgorithm,
) -> SigningAlgorithm {
    registered
        .filter(|alg| alg.is_post_quantum())
        .unwrap_or(if default.is_post_quantum() {
            default
        } else {
            SigningAlgorithm::MlDsa65
        })
}

/// The algorithm of a client's access tokens. `registered` is
/// `access_token_signed_response_alg` (Keycloak
/// `access.token.signed.response.alg`). Only ML-DSA-65 and ML-DSA-87 are
/// used. A missing name, or a stored RS256, ES256 or PS256, keeps `default`.
pub fn access_token_algorithm(
    registered: Option<&str>,
    default: SigningAlgorithm,
) -> SigningAlgorithm {
    fapi_signing_algorithm(registered.and_then(SigningAlgorithm::parse), default)
}

/// Longest an authorization code of a FAPI client lives (§5.3.2.1-11).
pub const FAPI_MAX_CODE_TTL_SECONDS: i64 = 60;

/// Message Signing §5.3.1: a request object's `nbf` is at most this old,
/// and its `exp` at most this long after `nbf`.
pub const FAPI_REQUEST_OBJECT_MAX_SECONDS: i64 = 3600;

/// The profile `client` is held to: the strictest of the deployment's, its
/// organization's, the current realm's, and its own policy's.
pub(crate) async fn profile_for(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<FapiProfile, ApiError> {
    profile_for_org(state, client, None).await
}

/// [`profile_for`], additionally incorporating the target `org_id`'s FAPI
/// profile (essential for CIMD and `all_organizations` clients acting in an
/// organization stricter than their own or global settings).
pub(crate) async fn profile_for_org(
    state: &HekatekeyState,
    client: &OAuthClient,
    org_id: Option<Uuid>,
) -> Result<FapiProfile, ApiError> {
    Ok(profile_and_lifetimes_for_org(state, client, org_id)
        .await?
        .0)
}

/// [`profile_for`], with the client's own lifetimes.
pub(crate) async fn profile_and_lifetimes(
    state: &HekatekeyState,
    client: &OAuthClient,
) -> Result<(FapiProfile, ClientLifetimes), ApiError> {
    profile_and_lifetimes_for_org(state, client, None).await
}

/// [`profile_and_lifetimes`], additionally incorporating the target `org_id`
/// (or the active Keycloak realm when `org_id` is `None`).
pub(crate) async fn profile_and_lifetimes_for_org(
    state: &HekatekeyState,
    client: &OAuthClient,
    org_id: Option<Uuid>,
) -> Result<(FapiProfile, ClientLifetimes), ApiError> {
    let settings = match client.org_id {
        Some(org) => state.org_settings(org).await?,
        None => state.global_settings().await?,
    };
    let target_org = org_id.or_else(|| crate::keycloak::current().map(|realm| realm.org_id));
    let target_profile = match target_org {
        Some(org) if Some(org) != client.org_id => state.org_settings(org).await?.fapi_profile,
        _ => FapiProfile::None,
    };
    let policy = crate::oauth::resources::client_policy(state, client).await?;
    let profile = settings
        .fapi_profile
        .max(target_profile)
        .max(policy.fapi_profile.unwrap_or_default());
    Ok((profile, policy.lifetimes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_order_from_none_to_message_signing_and_parse_by_name() {
        assert!(FapiProfile::None < FapiProfile::Fapi2Security);
        assert!(FapiProfile::Fapi2Security < FapiProfile::Fapi2MessageSigning);
        assert_eq!(
            FapiProfile::None.max(FapiProfile::Fapi2Security),
            FapiProfile::Fapi2Security
        );
        for profile in [
            FapiProfile::None,
            FapiProfile::Fapi2Security,
            FapiProfile::Fapi2MessageSigning,
        ] {
            let json = serde_json::to_value(profile).unwrap();
            assert_eq!(json, profile.as_str());
            assert_eq!(
                serde_json::from_value::<FapiProfile>(json).unwrap(),
                profile
            );
        }
        assert!(serde_json::from_str::<FapiProfile>("\"fapi1\"").is_err());
        assert!(!FapiProfile::None.is_fapi() && FapiProfile::Fapi2Security.is_fapi());
        assert!(FapiProfile::Fapi2MessageSigning.signs_messages());
    }

    // req: fapi2-sp-5.4.1-b, fapi2-sp-5.4.1-c, fapi2-sp-5.3.2.1-l, fapi2-sp-5.3.2.1-m
    #[test]
    fn algorithms_methods_and_clock_skew_follow_the_profile() {
        for alg in [
            JwsAlgorithm::Ps256,
            JwsAlgorithm::Es256,
            JwsAlgorithm::EdDsa,
        ] {
            assert!(is_fapi_algorithm(alg));
        }
        for alg in [
            JwsAlgorithm::Rs256,
            JwsAlgorithm::Hs256,
            JwsAlgorithm::Es384,
            JwsAlgorithm::Ps384,
        ] {
            assert!(!is_fapi_algorithm(alg), "{alg:?}");
        }
        assert!(is_fapi_auth_method(TokenEndpointAuthMethod::PrivateKeyJwt));
        assert!(is_fapi_auth_method(TokenEndpointAuthMethod::TlsClientAuth));
        assert!(is_fapi_auth_method(
            TokenEndpointAuthMethod::SelfSignedTlsClientAuth
        ));
        for method in [
            TokenEndpointAuthMethod::ClientSecretBasic,
            TokenEndpointAuthMethod::ClientSecretPost,
            TokenEndpointAuthMethod::ClientSecretJwt,
            TokenEndpointAuthMethod::None,
        ] {
            assert!(!is_fapi_auth_method(method), "{method:?}");
        }
        assert_eq!(fapi_leeway_seconds(0), 10);
        assert_eq!(fapi_leeway_seconds(30), 30);
        assert_eq!(fapi_leeway_seconds(300), 60);
        assert_eq!(
            fapi_signing_algorithm(Some(SigningAlgorithm::Rs256), SigningAlgorithm::MlDsa65),
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            fapi_signing_algorithm(Some(SigningAlgorithm::Es256), SigningAlgorithm::MlDsa87),
            SigningAlgorithm::MlDsa87
        );
        assert_eq!(
            fapi_signing_algorithm(Some(SigningAlgorithm::MlDsa87), SigningAlgorithm::MlDsa65),
            SigningAlgorithm::MlDsa87
        );
        assert_eq!(
            fapi_signing_algorithm(None, SigningAlgorithm::MlDsa65),
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            fapi_signing_algorithm(None, SigningAlgorithm::Ps256),
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            access_token_algorithm(Some("ML-DSA-87"), SigningAlgorithm::MlDsa65),
            SigningAlgorithm::MlDsa87
        );
        assert_eq!(
            access_token_algorithm(Some("RS256"), SigningAlgorithm::MlDsa65),
            SigningAlgorithm::MlDsa65
        );
        assert_eq!(
            access_token_algorithm(None, SigningAlgorithm::MlDsa87),
            SigningAlgorithm::MlDsa87
        );
    }
}
