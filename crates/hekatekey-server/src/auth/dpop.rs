//! DPoP (RFC 9449) on this server, on top of `hekatekey_resource::dpop`.
//!
//! # At the token endpoint (and `POST /auth/token`)
//!
//! A request may carry one `DPoP` proof for `POST {issuer}{path}`. It is
//! verified with [`DpopService::verify`] — every check of RFC 9449 §4.3,
//! with the proof algorithms of the `dpop.signingAlgValues` setting, proofs
//! remembered in `hekatekey_seen_jtis` until they could no longer be
//! accepted (replay detection across every instance), and, when the
//! `dpop.requireNonce` setting is on, a server nonce: stateless, MACed
//! under a secret derived from the root key (so every unsealed instance
//! accepts every other's), rotating every `dpop.nonceRotationSeconds`. A
//! fresh nonce goes out in `DPoP-Nonce` on every token-endpoint response
//! while nonces are on (RFC 9449 §8.2).
//!
//! An invalid proof is `400 invalid_dpop_proof`; a missing or stale nonce
//! `400 use_dpop_nonce` with the nonce to use. A valid proof binds what is
//! issued: the access token gets `cnf.jkt` and `token_type: DPoP`, and a
//! refresh family — refresh tokens only ever go to the first-party public
//! client — is bound to the key, so every later refresh must prove it.
//!
//! # At this server's own API
//!
//! A DPoP-bound access token is accepted only as `Authorization: DPoP` with
//! a proof for the request (`htu` = issuer + path, `ath` = the token's
//! hash) signed by the bound key; under `Bearer` it is refused (RFC 9449
//! §7.2). Server nonces are not required there.
//!
//! # `dpop_jkt` (RFC 9449 §10), for the authorization endpoint
//!
//! [`is_valid_dpop_jkt`] validates the authorization request parameter;
//! whoever stores an authorization code keeps it, and the
//! `authorization_code` grant calls [`check_dpop_jkt`] with the proof of
//! the token request. That grant does not exist yet on this branch: this
//! is the seam it plugs into.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::storage::ClientTokenSettings;
use hekatekey_identity::storage::{Storage, TokenBindingStore};
use hekatekey_resource::dpop::{
    check_bound_key, normalize_htu, proof_from_headers, DpopError, DpopPolicy, DpopVerifier,
    NonceIssuer, ProofRequest, ReplayCache, VerifiedProof,
};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::login_hardening::{record_action, ClientContext};
use super::token_routes::{OAuthError, TokenConfig};
use super::{CurrentUser, HekatekeyState};
use crate::{internal_error, ApiError, ErrorResponse};

/// Purge expired seen-`jti` and lineage rows once per this many proofs.
const PURGE_EVERY: u64 = 500;

struct StoredReplayCache(Arc<dyn TokenBindingStore>);

#[async_trait]
impl ReplayCache for StoredReplayCache {
    /// The tables have no size bound to share out between keys.
    async fn insert_if_absent(
        &self,
        _jkt: &str,
        key: &str,
        expires_at: i64,
    ) -> Result<bool, String> {
        let expires_at = DateTime::from_timestamp(expires_at, 0).ok_or("bad expiry")?;
        self.0
            .insert_seen(&format!("dpop:{key}"), expires_at)
            .await
            .map_err(|e| e.to_string())
    }
}

/// Verifies proofs for this server. One per process.
pub struct DpopService {
    bindings: Arc<dyn TokenBindingStore>,
    nonce_key: RwLock<Option<Zeroizing<[u8; 32]>>>,
    proofs: AtomicU64,
}

/// Where a proof is being verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofSite<'a> {
    /// The token endpoint or `POST /auth/token`: server nonces apply.
    TokenEndpoint,
    /// This server's own API, as a protected resource, with an access token
    /// bound to the key of this thumbprint.
    Resource { bound_to: &'a str },
}

impl DpopService {
    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        DpopService {
            bindings: storage.token_bindings.clone(),
            nonce_key: RwLock::new(None),
            proofs: AtomicU64::new(0),
        }
    }

    /// Unseal: nonces are MACed under `key` from now on.
    pub fn install_nonce_key(&self, key: Zeroizing<[u8; 32]>) {
        *self.nonce_key.write().expect("nonce key lock") = Some(key);
    }

    fn nonces(&self, config: &TokenConfig) -> Option<NonceIssuer> {
        let dpop = &config.settings.dpop;
        if !dpop.require_nonce {
            return None;
        }
        self.nonce_key
            .read()
            .expect("nonce key lock")
            .as_ref()
            .map(|key| NonceIssuer::new(**key, dpop.nonce_rotation.num_seconds()))
    }

    fn verifier(&self, config: &TokenConfig, site: ProofSite<'_>) -> DpopVerifier {
        let dpop = &config.settings.dpop;
        let mut policy = DpopPolicy {
            algorithms: dpop.algorithms.clone(),
            max_age_seconds: dpop.proof_max_age.num_seconds(),
            max_future_seconds: config.clock_leeway().num_seconds().min(30),
            require_nonce: site == ProofSite::TokenEndpoint && dpop.require_nonce,
        };
        if config.settings.pqc_only {
            policy.restrict_to_pqc();
        }
        let verifier =
            DpopVerifier::new(policy, Arc::new(StoredReplayCache(self.bindings.clone())));
        match (site, self.nonces(config)) {
            (ProofSite::TokenEndpoint, Some(nonces)) => verifier.with_nonces(nonces),
            _ => verifier,
        }
    }

    /// The nonce to send now in `DPoP-Nonce`, when nonces are on.
    pub(crate) fn fresh_nonce(&self, config: &TokenConfig) -> Option<String> {
        self.nonces(config)
            .map(|nonces| nonces.issue(Utc::now().timestamp()))
    }

    /// The request's proof for `method {issuer}{path}`, verified; `None`
    /// when the request carries none. `access_token` is the token presented
    /// with it at a protected resource (`ath` is then required).
    pub(crate) async fn verify(
        &self,
        config: &TokenConfig,
        headers: &HeaderMap,
        method: &str,
        path: &str,
        access_token: Option<&str>,
        site: ProofSite<'_>,
    ) -> Result<Option<VerifiedProof>, DpopError> {
        let Some(proof) = proof_from_headers(headers)? else {
            return Ok(None);
        };
        let url = proof_url(config, proof, path);
        let request = ProofRequest {
            method,
            url: &url,
            access_token,
            bound_to: match site {
                ProofSite::TokenEndpoint => None,
                ProofSite::Resource { bound_to } => Some(bound_to),
            },
        };
        let verified = self
            .verifier(config, site)
            .verify(proof, &request, Utc::now().timestamp())
            .await?;
        self.maybe_purge();
        Ok(Some(verified))
    }

    fn maybe_purge(&self) {
        if self.proofs.fetch_add(1, Ordering::Relaxed) % PURGE_EVERY != PURGE_EVERY - 1 {
            return;
        }
        let bindings = self.bindings.clone();
        tokio::spawn(async move {
            if let Err(e) = bindings.purge_expired(Utc::now()).await {
                tracing::warn!(error = %e, "purging expired DPoP and lineage rows");
            }
        });
    }
}

/// The URL a proof for `path` must name: `{issuer}{path}`, or the same
/// path under `mtlsBaseUrl` when the proof names that one (a client using
/// the mTLS endpoint aliases, RFC 8705 §5). Only which of the two is
/// decided from the unverified proof; the verification that follows
/// compares its `htu` with the chosen URL as always.
fn proof_url(config: &TokenConfig, proof: &str, path: &str) -> String {
    let issuer_url = config.endpoint(path);
    let Some(base) = &config.settings.mtls.base_url else {
        return issuer_url;
    };
    let alias_url = format!("{base}{path}");
    let claimed = proof
        .split('.')
        .nth(1)
        .and_then(|payload| {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(payload)
                .ok()
        })
        .and_then(|payload| serde_json::from_slice::<serde_json::Value>(&payload).ok())
        .and_then(|claims| claims.get("htu")?.as_str().and_then(normalize_htu));
    if claimed.is_some() && claimed == normalize_htu(&alias_url) {
        alias_url
    } else {
        issuer_url
    }
}

/// The token-endpoint error for a refused proof, carrying a fresh nonce
/// when nonces are on (RFC 9449 §8: `use_dpop_nonce` with `DPoP-Nonce`).
pub(crate) fn proof_error(error: &DpopError, nonce: Option<String>) -> OAuthError {
    match error {
        DpopError::Unavailable => OAuthError::server("verifying a DPoP proof", error),
        _ => OAuthError::new(
            StatusCode::BAD_REQUEST,
            error.error_code(),
            error.to_string(),
        )
        .with_dpop_nonce(nonce),
    }
}

/// Whether `raw` has the form of a `dpop_jkt` value: the base64url SHA-256
/// JWK thumbprint (43 characters).
pub fn is_valid_dpop_jkt(raw: &str) -> bool {
    raw.len() == 43
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// RFC 9449 §10: at the token endpoint, a code issued for `dpop_jkt` is
/// redeemed only with a proof by that key.
pub fn check_dpop_jkt(
    authorized_jkt: Option<&str>,
    proof: Option<&VerifiedProof>,
) -> Result<(), OAuthError> {
    check_bound_key(authorized_jkt, proof).map_err(|_| {
        OAuthError::new(
            StatusCode::BAD_REQUEST,
            "invalid_dpop_proof",
            "the DPoP proof is not signed by the key named in the authorization request (dpop_jkt)",
        )
    })
}

// ── per-client settings ──────────────────────────────────────────────────

/// Token settings of one API key.
#[derive(Debug, Clone, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ApiKeyTokenSettings {
    /// Refuse token requests from this key's client without a DPoP proof
    /// (RFC 9449 §5.2, `dpop_bound_access_tokens`).
    pub dpop_bound_access_tokens: bool,
    /// The protected resource this key belongs to (a registered resource
    /// indicator). Introspection with this key then reports tokens issued
    /// for that resource as active; tokens for other resources as inactive.
    pub resource: Option<String>,
}

/// Set an API key's token settings. Owners and admins only.
#[utoipa::path(
    put,
    path = "/organizations/current/api-keys/{key_id}/token-settings",
    tag = "organizations",
    params(("key_id" = Uuid, Path, description = "The API key id")),
    request_body = ApiKeyTokenSettings,
    responses(
        (status = 200, description = "Stored", body = ApiKeyTokenSettings),
        (status = 400, description = "The resource is not registered", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "No API key with this id", body = ErrorResponse),
    )
)]
pub async fn put_api_key_token_settings(
    State(state): State<HekatekeyState>,
    client: ClientContext,
    user: CurrentUser,
    Path(key_id): Path<Uuid>,
    Json(body): Json<ApiKeyTokenSettings>,
) -> Result<Json<ApiKeyTokenSettings>, ApiError> {
    if !user.role.can_manage() {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners and admins manage API keys",
        ));
    }
    if let Some(resource) = &body.resource {
        if !crate::oauth::resources::is_registered(&state, resource, user.org_id).await? {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "resource must be one of the registered resources (see /organizations/current/resources)",
            ));
        }
    }
    state
        .dpop
        .bindings
        .set_client_token_settings(
            user.org_id,
            key_id,
            &ClientTokenSettings {
                dpop_bound_access_tokens: body.dpop_bound_access_tokens,
                resource_uri: body.resource.clone(),
            },
        )
        .await
        .map_err(|e| match e.status_code() {
            404 => ApiError::new(StatusCode::NOT_FOUND, "no such API key"),
            _ => internal_error("storing API key token settings", e),
        })?;
    record_action(
        &state,
        &client,
        &user,
        AuditEventType::ApiKeyUpdated,
        Some(user.org_id),
        None,
        serde_json::json!({ "credentialId": key_id }),
    )
    .await;
    Ok(Json(body))
}

impl DpopService {
    pub(crate) fn bindings(&self) -> &dyn TokenBindingStore {
        self.bindings.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpop_jkt_values_have_the_thumbprint_form() {
        assert!(is_valid_dpop_jkt(
            "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
        ));
        assert!(!is_valid_dpop_jkt("short"));
        assert!(!is_valid_dpop_jkt(
            "0ZcOCORZNYy+DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
        ));
    }
}
