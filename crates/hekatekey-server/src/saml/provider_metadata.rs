//! The metadata an identity provider publishes at a URL: its signing
//! certificates and its sign-in address, which change without notice.
//!
//! An administrator who saves the URL, or asks for it to be read again,
//! vouches for what it says then. Nobody does when a sign-in finds it due: a
//! new certificate or address is then taken only from a document signed by
//! the certificate pinned for it or by one the provider already signs with.
//! Anything else is recorded and changes nothing. Once a document was signed
//! that way, an unsigned one is not taken at all, or it could keep a retired
//! certificate in use by moving `validUntil`.

use std::collections::BTreeSet;
use std::time::Duration as StdDuration;

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::saml::models::{
    validate_http_url, MetadataSource, MetadataUpdate, ParsedIdpMetadata, SamlIdentityProvider,
};
use hekatekey_identity::saml::{parse_idp_metadata, signed_idp_metadata};
use serde_json::json;

use super::admin::audited;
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

/// When to read a document again: when its cache time is over, and in time
/// before it expires. One that expires sooner than that, when it does.
fn refresh_at(
    now: DateTime<Utc>,
    cache: Option<Duration>,
    valid_until: Option<DateTime<Utc>>,
) -> DateTime<Utc> {
    let cached = now + cache.unwrap_or(CACHE).clamp(MIN_CACHE, MAX_CACHE);
    let Some(until) = valid_until else {
        return cached;
    };
    let in_time = if until - now > MIN_CACHE {
        until - MIN_CACHE
    } else {
        until
    };
    cached.min(in_time)
}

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
    if let Some(pinned) = &source.certificate_pem {
        let parsed = signed_idp_metadata(&xml, std::slice::from_ref(pinned))
            .map_err(|e| e.to_string())?
            .ok_or("it is not signed by the metadata certificate")?;
        return document(xml, parsed, true, now);
    }
    // Whoever saves the URL vouches for the certificates in it too.
    let parsed = parse_idp_metadata(&xml).map_err(|e| e.to_string())?;
    match signed_idp_metadata(&xml, &parsed.x509_certs_pem).map_err(|e| e.to_string())? {
        Some(parsed) => document(xml, parsed, true, now),
        None => document(xml, parsed, false, now),
    }
}

/// `xml` and what `parsed`, read from it, is to change.
fn document(
    xml: String,
    parsed: ParsedIdpMetadata,
    signed: bool,
    now: DateTime<Utc>,
) -> Result<Document, String> {
    if parsed.valid_until.is_some_and(|until| until <= now) {
        return Err("it has expired".into());
    }
    let sso_url = parsed
        .preferred_sso_url()
        .ok_or("it names no single sign-on URL")?;
    let update = MetadataUpdate {
        sso_url: validate_http_url("ssoUrl", sso_url).map_err(|e| e.to_string())?,
        x509_certs_pem: parsed.x509_certs_pem.clone(),
        valid_until: parsed.valid_until,
        refresh_at: refresh_at(now, parsed.cache_duration, parsed.valid_until),
        signed,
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
    let now = Utc::now();
    let mut document = match read(state, source, now).await {
        Ok(document) => document,
        Err(reason) => return Ok(Err(reason)),
    };
    // With a pinned certificate, `read` checked the signature.
    let mut known = source.certificate_pem.is_some();
    if !vouched && !known {
        // Then the document is what a known certificate signed of it.
        let signed = signed_idp_metadata(&document.xml, &provider.x509_certs_pem)
            .map_err(|e| e.to_string())
            .and_then(|signed| {
                signed
                    .map(|parsed| self::document(document.xml.clone(), parsed, true, now))
                    .transpose()
            });
        match signed {
            Ok(Some(signed)) => (document, known) = (signed, true),
            Ok(None) => {}
            Err(reason) => return Ok(Err(reason)),
        }
    }
    if document.parsed.entity_id != provider.entity_id {
        return Ok(Err("it describes another entityID".into()));
    }
    let changes = changes_trust(provider, &document.update);
    if !vouched {
        if !known && provider.metadata_signed {
            return Ok(Err(
                "no known certificate signed it, as one did an earlier document".into(),
            ));
        }
        if !known && changes {
            return Ok(Err(
                "it changes the certificates or the sign-on URL and no known certificate signed it"
                    .into(),
            ));
        }
        document.update.signed = known;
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
        let recorded = match refresh(state, &provider, &source, false).await? {
            Ok(Some((_, false))) | Ok(None) => None,
            Ok(Some((new, true))) => {
                let mut details = audited(&new);
                details["source"] = json!("metadata");
                Some((AuditEventType::SamlProviderUpdated, details))
            }
            Err(reason) => Some((
                AuditEventType::SamlMetadataRefused,
                json!({
                    "providerId": provider.id,
                    "alias": provider.alias,
                    "metadataUrl": source.url,
                    "reason": reason,
                }),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_document_is_read_again_before_it_expires() {
        let now = Utc::now();
        let after = |minutes| now + Duration::minutes(minutes);
        let day = Some(Duration::hours(24));
        assert_eq!(refresh_at(now, None, None), after(60));
        assert_eq!(
            refresh_at(now, Some(Duration::days(30)), None),
            after(24 * 60)
        );
        assert_eq!(refresh_at(now, Some(Duration::zero()), None), after(5));
        assert_eq!(
            refresh_at(now, day, Some(after(23 * 60))),
            after(23 * 60 - 5)
        );
        assert_eq!(refresh_at(now, None, Some(after(120))), after(60));
        // Too short to read it early.
        assert_eq!(refresh_at(now, day, Some(after(3))), after(3));
    }
}
