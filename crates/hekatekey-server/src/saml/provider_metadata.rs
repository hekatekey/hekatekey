//! The metadata an identity provider publishes at a URL: its signing
//! certificates and its sign-in address, which change without notice.
//!
//! An administrator who saves the URL, or asks for it to be read again,
//! vouches for what it says then. Nobody does when a sign-in finds it due: a
//! new certificate or address is then taken only from a document signed by
//! the certificate pinned for it or by one the provider already signs with.
//! Anything else is recorded and changes nothing.

use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::saml::models::{
    validate_http_url, MetadataSource, MetadataUpdate, ParsedIdpMetadata, SamlIdentityProvider,
};
use hekatekey_identity::saml::{metadata_is_signed_by, parse_idp_metadata};
use serde_json::json;

use super::audit_saml;
use crate::auth::login_hardening::ClientContext;
use crate::clients::fetch::FetchLimits;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError};

const LIMITS: FetchLimits = FetchLimits {
    max_bytes: 256 * 1024,
    timeout: StdDuration::from_secs(10),
};

/// How long a document is used when it does not say (`cacheDuration`), and
/// the bounds of what it may say.
const CACHE: Duration = Duration::hours(1);
const MIN_CACHE: Duration = Duration::minutes(5);
const MAX_CACHE: Duration = Duration::hours(24);

pub(super) struct Document {
    xml: String,
    pub parsed: ParsedIdpMetadata,
    pub update: MetadataUpdate,
}

/// Read the metadata at `source`. The error says why it cannot be used.
pub(super) async fn read(
    state: &HekatekeyState,
    source: &MetadataSource,
    now: DateTime<Utc>,
) -> Result<Document, String> {
    let response = state
        .oauth
        .fetcher
        .get(&source.url, LIMITS)
        .await
        .map_err(|e| e.to_string())?;
    if response.status != 200 {
        return Err(format!(
            "the response status was {}, not 200",
            response.status
        ));
    }
    let xml = String::from_utf8(response.body).map_err(|_| "it is not UTF-8".to_string())?;
    let parsed = parse_idp_metadata(&xml).map_err(|e| e.to_string())?;
    if let Some(certificate) = &source.certificate_pem {
        if !metadata_is_signed_by(&xml, std::slice::from_ref(certificate)) {
            return Err("it is not signed by the metadata certificate".into());
        }
    }
    if parsed.valid_until.is_some_and(|until| until <= now) {
        return Err("it has expired".into());
    }
    let sso_url = parsed
        .preferred_sso_url()
        .ok_or("it names no single sign-on URL")?;
    let cache = parsed.cache_duration.unwrap_or(CACHE);
    let update = MetadataUpdate {
        sso_url: validate_http_url("ssoUrl", sso_url).map_err(|e| e.to_string())?,
        x509_certs_pem: parsed.x509_certs_pem.clone(),
        valid_until: parsed.valid_until,
        refresh_at: now + cache.clamp(MIN_CACHE, MAX_CACHE),
    };
    Ok(Document {
        xml,
        parsed,
        update,
    })
}

/// Whether `update` changes whom sign-ins are sent to or whose signature is
/// accepted.
fn changes_trust(provider: &SamlIdentityProvider, update: &MetadataUpdate) -> bool {
    let set = |certs: &[String]| certs.iter().cloned().collect::<BTreeSet<_>>();
    provider.sso_url != update.sso_url
        || set(&provider.x509_certs_pem) != set(&update.x509_certs_pem)
}

/// Read the metadata of `provider` again and store what it says. `vouched`:
/// an administrator asked. `None` when the provider changed meanwhile.
pub(super) async fn refresh(
    state: &HekatekeyState,
    provider: &SamlIdentityProvider,
    source: &MetadataSource,
    vouched: bool,
) -> Result<Result<Option<(SamlIdentityProvider, bool)>, String>, ApiError> {
    let document = match read(state, source, Utc::now()).await {
        Ok(document) => document,
        Err(reason) => return Ok(Err(reason)),
    };
    if document.parsed.entity_id != provider.entity_id {
        return Ok(Err("it describes another entityID".into()));
    }
    let changes = changes_trust(provider, &document.update);
    // With a pinned certificate, `read` checked the signature.
    if changes
        && !vouched
        && source.certificate_pem.is_none()
        && !metadata_is_signed_by(&document.xml, &provider.x509_certs_pem)
    {
        return Ok(Err(
            "it changes the certificates or the sign-on URL and no known certificate signed it"
                .into(),
        ));
    }
    let stored = state
        .saml
        .store
        .update_metadata(provider, &document.update)
        .await
        .map_err(|e| internal_error("storing SAML provider metadata", e))?;
    Ok(Ok(stored.map(|provider| (provider, changes))))
}

/// `provider` with its metadata read again if that is due. Fails once the
/// metadata has expired and cannot be renewed.
pub(super) async fn up_to_date(
    state: &HekatekeyState,
    ctx: &ClientContext,
    mut provider: SamlIdentityProvider,
) -> Result<SamlIdentityProvider, ApiError> {
    let Some(source) = provider.settings.metadata.clone() else {
        return Ok(provider);
    };
    let now = Utc::now();
    let due = state
        .saml
        .store
        .claim_metadata_refresh(provider.id, now, now + MIN_CACHE)
        .await
        .map_err(|e| internal_error("claiming a metadata refresh", e))?;
    if due {
        let details = |more: serde_json::Value| {
            let mut details = json!({
                "providerId": provider.id,
                "alias": provider.alias,
                "metadataUrl": source.url,
            });
            details
                .as_object_mut()
                .expect("an object")
                .extend(more.as_object().cloned().unwrap_or_default());
            details
        };
        let recorded = match refresh(state, &provider, &source, false).await? {
            Ok(Some((_, false))) | Ok(None) => None,
            Ok(Some((new, true))) => Some((
                AuditEventType::SamlProviderUpdated,
                details(json!({
                    "source": "metadata",
                    "ssoUrl": new.sso_url,
                    "certificates": new.x509_certs_pem.len(),
                })),
            )),
            Err(reason) => Some((
                AuditEventType::SamlMetadataRefused,
                details(json!({ "reason": reason })),
            )),
        };
        if let Some((event, details)) = recorded {
            audit_saml(state, event, provider.org_id, None, None, ctx, details).await;
        }
        provider = state
            .saml
            .store
            .get_provider(provider.org_id, provider.id)
            .await
            .map_err(|e| internal_error("loading SAML provider", e))?
            .filter(|p| p.enabled)
            .ok_or_else(|| {
                ApiError::new(StatusCode::NOT_FOUND, "SAML identity provider not found")
            })?;
    }
    if provider
        .metadata_valid_until
        .is_some_and(|until| until <= now)
    {
        return Err(ApiError::new(
            StatusCode::SERVICE_UNAVAILABLE,
            "the identity provider's metadata has expired",
        ));
    }
    Ok(provider)
}
