//! SAML 2.0 Web SSO HTTP endpoints:
//! - Admin CRUD for upstream IdPs (`/organizations/current/saml/providers`)
//!   and downstream SP clients (`/organizations/current/saml/clients`) ([`admin`])
//! - Phase 1 — Service Provider (SP) endpoints: metadata, login, ACS ([`sp_routes`])
//!   with the groups a provider decides about ([`group_sync`]) and its
//!   metadata by URL ([`provider_metadata`])
//! - Phase 2 — Identity Provider (IdP) endpoints: metadata, SSO, SLO ([`idp_routes`])
//!   with the sign-in between a request and its response ([`sign_in`])
//!   and Keycloak's realm endpoint (`/realms/{realm}/protocol/saml`)
//! - Single logout, by the browser and from server to server ([`logout`])
//! - The signing key and its rollover (`/auth/saml-signing-keys`) ([`signing_keys`])

pub mod admin;
mod group_sync;
pub mod idp_routes;
pub mod logout;
mod provider_metadata;
pub(crate) mod sign_in;
pub mod signing_keys;
pub mod sp_routes;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use chrono::Utc;
use hekatekey_identity::audit::{AuditEventType, NewAuditEvent};
use hekatekey_identity::saml::keys::{
    generate_saml_signing_key, published, seal_label, NewSamlSigningKey, SamlSigningKey,
};
use hekatekey_identity::saml::store::SamlStorage;
use hekatekey_identity::saml::xmldsig::{SamlSigningAlgorithm, SamlXmlSigner};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::storage::Storage;
use uuid::Uuid;

use crate::state::HekatekeyState;
use crate::{internal_error, ApiError};

/// SAML 2.0 service shared across routes via [`HekatekeyState`].
pub struct SamlService {
    pub(crate) store: Arc<dyn SamlStorage>,
    /// The signers opened so far, by key. Which key signs is read every time,
    /// so an activation on one instance takes effect on all of them at once.
    signers: Mutex<HashMap<String, Arc<SamlXmlSigner>>>,
}

/// Signers kept open; past it, all are opened again.
const MAX_OPEN_SIGNERS: usize = 64;

fn sealed() -> ApiError {
    ApiError::new(
        StatusCode::SERVICE_UNAVAILABLE,
        "this server is sealed: unseal it before signing SAML assertions",
    )
}

/// Generate a key and seal its private half.
async fn new_key(state: &HekatekeyState) -> Result<NewSamlSigningKey, ApiError> {
    let failed = |e: &dyn std::fmt::Display| internal_error("generating a SAML signing key", e);
    let key = tokio::task::spawn_blocking(|| generate_saml_signing_key(Utc::now()))
        .await
        .map_err(|e| failed(&e))?
        .map_err(|e| failed(&e))?;
    let sealed_private = state
        .tokens
        .seal_secret(&seal_label(&key.kid), &key.private_pkcs8)
        .map_err(|e| failed(&e))?;
    Ok(NewSamlSigningKey {
        kid: key.kid,
        certificate_pem: key.certificate_pem,
        sealed_private,
        created_at: key.created_at,
    })
}

impl SamlService {
    pub fn with_storage(storage: &Storage) -> Self {
        Self {
            store: storage.saml.clone(),
            signers: Mutex::new(HashMap::new()),
        }
    }

    /// The active key and its sealed private half, creating the deployment's
    /// first one. Fails with 503 if sealed.
    async fn active_key(
        &self,
        state: &HekatekeyState,
    ) -> Result<(SamlSigningKey, SealedPrivateKey), ApiError> {
        if state.is_sealed() {
            return Err(sealed());
        }
        let load = || async {
            self.store
                .active_saml_key()
                .await
                .map_err(|e| internal_error("loading the SAML signing key", e))
        };
        if let Some(active) = load().await? {
            return Ok(active);
        }
        self.store
            .ensure_active_saml_key(&new_key(state).await?)
            .await
            .map_err(|e| internal_error("storing the first SAML signing key", e))?;
        load().await?.ok_or_else(|| {
            internal_error(
                "loading the SAML signing key",
                "none is active after creating one",
            )
        })
    }

    /// The XMLDSig signer of organization `org_id`: its own key when it
    /// brought one, else the deployment's active key. Fails with 503 if sealed.
    pub(crate) async fn signer(
        &self,
        state: &HekatekeyState,
        org_id: Uuid,
    ) -> Result<Arc<SamlXmlSigner>, ApiError> {
        if state.is_sealed() {
            return Err(sealed());
        }
        let own = self
            .store
            .realm_saml_key(org_id)
            .await
            .map_err(|e| internal_error("loading the realm's SAML signing key", e))?;
        let (kid, certificate_pem, sealed) = match own {
            Some((key, sealed)) => (key.kid, key.certificate_pem, sealed),
            None => {
                let (key, sealed) = self.active_key(state).await?;
                (key.kid, key.certificate_pem, sealed)
            }
        };
        if let Some(signer) = self.signers.lock().expect("saml signer lock").get(&kid) {
            // An imported key's id is not enough: its certificate may be
            // another one of the same key.
            if signer.cert_pem() == certificate_pem {
                return Ok(signer.clone());
            }
        }
        let pkcs8 = state
            .tokens
            .open_secret(&seal_label(&kid), &sealed)
            .map_err(|e| internal_error("opening the SAML signing key", e))?;
        let signer = Arc::new(
            SamlXmlSigner::from_pkcs8_and_cert(
                SamlSigningAlgorithm::RsaSha256,
                &pkcs8,
                &certificate_pem,
            )
            .map_err(|e| internal_error("initializing SAML XML signer", e))?,
        );
        let mut signers = self.signers.lock().expect("saml signer lock");
        if signers.len() >= MAX_OPEN_SIGNERS {
            signers.clear();
        }
        signers.insert(kid, signer.clone());
        Ok(signer)
    }

    /// The certificates organization `org_id`'s identity provider metadata
    /// publishes, the one that signs first. The deployment's follow a key of
    /// the organization's own, which can so be given up. Fails with 503 if
    /// sealed.
    pub(crate) async fn published_certificates(
        &self,
        state: &HekatekeyState,
        org_id: Uuid,
    ) -> Result<Vec<String>, ApiError> {
        self.active_key(state).await?;
        let own = self
            .store
            .realm_saml_key(org_id)
            .await
            .map_err(|e| internal_error("loading the realm's SAML signing key", e))?;
        let keys = self
            .store
            .list_saml_keys()
            .await
            .map_err(|e| internal_error("listing the SAML signing keys", e))?;
        Ok(own
            .map(|(key, _)| key.certificate_pem)
            .into_iter()
            .chain(
                published(&keys)
                    .into_iter()
                    .map(|key| key.certificate_pem.clone()),
            )
            .collect())
    }

    /// Publish the next key without signing with it, unless there is one
    /// already. Returns it, and whether it is new. Fails with 503 if sealed.
    pub(crate) async fn prepare_key(
        &self,
        state: &HekatekeyState,
    ) -> Result<(SamlSigningKey, bool), ApiError> {
        // There is nothing to follow on a deployment that never signed.
        self.active_key(state).await?;
        self.store
            .prepare_saml_key(&new_key(state).await?)
            .await
            .map_err(|e| internal_error("storing the next SAML signing key", e))
    }
}

/// Resolve an organization identifier path segment (`{org}`), accepting either
/// an organization UUID or an organization slug.
pub(crate) async fn resolve_org(
    state: &HekatekeyState,
    org_param: &str,
) -> Result<(Uuid, String), ApiError> {
    let trimmed = org_param.trim();
    if trimmed.is_empty() {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "organization not found",
        ));
    }
    if let Ok(org_id) = Uuid::parse_str(trimmed) {
        if state.orgs_exists(org_id).await? {
            return Ok((org_id, org_id.to_string()));
        }
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "organization not found",
        ));
    }
    match state
        .provider
        .oidc
        .organization_by_slug(trimmed)
        .await
        .map_err(|e| internal_error("looking up organization slug", e))?
    {
        Some(org_id) => Ok((org_id, trimmed.to_string())),
        None => Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "organization not found",
        )),
    }
}

/// Effective base issuer URL for building SAML entity IDs and endpoint URLs.
pub(crate) async fn effective_base_url(
    state: &HekatekeyState,
    org_id: Uuid,
) -> Result<String, ApiError> {
    let settings = state.org_settings(org_id).await?;
    let base = settings
        .issuer
        .as_deref()
        .or(settings.auth.public_url.as_deref())
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ApiError::new(
                StatusCode::BAD_REQUEST,
                "configure `issuer` or `publicUrl` setting before using SAML 2.0",
            )
        })?;
    Ok(base)
}

/// Record a SAML 2.0 security audit event with client IP and User-Agent context.
pub(crate) async fn audit_saml(
    state: &HekatekeyState,
    event_type: AuditEventType,
    org_id: Uuid,
    actor_user_id: Option<Uuid>,
    target_user_id: Option<Uuid>,
    ctx: &crate::auth::login_hardening::ClientContext,
    metadata: serde_json::Value,
) {
    let mut event = NewAuditEvent::new(event_type)
        .org(org_id)
        .maybe_target_user(target_user_id)
        .ip(ctx.ip.map(|ip| ip.to_string()))
        .user_agent(ctx.user_agent.clone())
        .metadata(metadata);
    if let Some(actor) = actor_user_id {
        event = event.actor_user(actor);
    }
    crate::auth::login_hardening::record(state, event).await;
}
