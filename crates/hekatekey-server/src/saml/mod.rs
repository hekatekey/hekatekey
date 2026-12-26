//! SAML 2.0 Web SSO HTTP endpoints:
//! - Admin CRUD for upstream IdPs (`/organizations/current/saml/providers`)
//!   and downstream SP clients (`/organizations/current/saml/clients`) ([`admin`])
//! - Phase 1 — Service Provider (SP) endpoints: metadata, login, ACS ([`sp_routes`])
//! - Phase 2 — Identity Provider (IdP) endpoints: metadata, SSO, SLO ([`idp_routes`])
//!   with the sign-in between a request and its response ([`sign_in`])
//!   and Keycloak realm aliases (`/realms/{realm}/protocol/saml[/descriptor]`)

pub mod admin;
pub mod idp_routes;
pub(crate) mod sign_in;
pub mod sp_routes;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::http::StatusCode;
use hekatekey_identity::audit::{AuditEventType, NewAuditEvent};
use hekatekey_identity::saml::store::SamlStorage;
use hekatekey_identity::saml::xmldsig::{
    build_self_signed_cert, SamlSigningAlgorithm, SamlXmlSigner,
};
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::storage::Storage;
use uuid::Uuid;

use crate::state::HekatekeyState;
use crate::{internal_error, ApiError};

/// SAML 2.0 service shared across routes via [`HekatekeyState`].
/// Caches generated self-signed X.509 certificates and XMLDSig signers per
/// `(kid, idp_entity_id)` so key rotation automatically refreshes SAML certificates.
pub struct SamlService {
    pub(crate) store: Arc<dyn SamlStorage>,
    cert_cache: Mutex<HashMap<(String, String), Arc<SamlXmlSigner>>>,
}

impl SamlService {
    pub fn with_storage(storage: &Storage) -> Self {
        Self {
            store: storage.saml.clone(),
            cert_cache: Mutex::new(HashMap::new()),
        }
    }

    /// Obtain the active XMLDSig signer (and its X.509 certificate) for `idp_entity_id`,
    /// backed by HekateKey's sealed RS256 signing key. Fails with 503 if sealed.
    pub(crate) async fn signer_for(
        &self,
        state: &HekatekeyState,
        idp_entity_id: &str,
    ) -> Result<Arc<SamlXmlSigner>, ApiError> {
        if state.is_sealed() {
            return Err(ApiError::new(
                StatusCode::SERVICE_UNAVAILABLE,
                "this server is sealed: unseal it before signing SAML assertions",
            ));
        }
        let (kid, created_at, pkcs8_der) = state
            .tokens
            .saml_signing_material(SigningAlgorithm::Rs256)
            .await
            .map_err(|e| internal_error("loading SAML signing key", e))?;

        let cache_key = (kid.clone(), idp_entity_id.to_string());
        if let Some(cached) = self
            .cert_cache
            .lock()
            .expect("saml cert cache lock")
            .get(&cache_key)
        {
            return Ok(cached.clone());
        }

        let cert_pem = build_self_signed_cert(
            &pkcs8_der,
            SigningAlgorithm::Rs256,
            idp_entity_id,
            created_at,
            &kid,
        )
        .map_err(|e| internal_error("building SAML X.509 certificate", e))?;

        let signer = Arc::new(
            SamlXmlSigner::from_pkcs8_and_cert(
                SamlSigningAlgorithm::RsaSha256,
                &pkcs8_der,
                &cert_pem,
            )
            .map_err(|e| internal_error("initializing SAML XML signer", e))?,
        );

        self.cert_cache
            .lock()
            .expect("saml cert cache lock")
            .insert(cache_key, signer.clone());
        Ok(signer)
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
