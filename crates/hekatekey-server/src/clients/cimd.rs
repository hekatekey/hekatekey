//! Resolving a client ID metadata document client
//! (draft-ietf-oauth-client-id-metadata-document): fetch the document at
//! the `client_id` URL through the [`Fetcher`] (SSRF-safe, no redirects,
//! size and time bounded), validate it (`hekatekey_identity::cimd`), and
//! cache it as its `Cache-Control` allows within the configured bounds.
//!
//! - Disabled by default (`clients.metadataDocuments.enabled`).
//! - The domain policy (global, or an organization's override) is checked
//!   before the cache, so tightening it takes effect at once.
//! - Only valid documents are cached; an error status, a timeout, a
//!   non-JSON or invalid document is never cached, so the next request
//!   fetches again.
//! - `no-store`/`no-cache` documents are used for the request at hand
//!   and not kept.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Instant;

use chrono::Utc;
use hekatekey_identity::cimd::{
    cache_lifetime, parse_client_id_url, validate_document, CimdError, DomainPolicy,
};
use hekatekey_identity::oauth_client::{OAuthClient, RegistrationPolicy};

use super::fetch::{get_json, FetchError, FetchLimits, Fetcher};
use super::settings::ClientSettings;

/// Past this many cached documents, expired entries are dropped, then the
/// one expiring first.
const MAX_ENTRIES: usize = 1000;

/// See the module doc comment.
#[derive(Default)]
pub struct CimdResolver {
    cache: Mutex<HashMap<String, (OAuthClient, Instant)>>,
}

impl CimdResolver {
    /// The client whose `client_id` is the metadata document URL
    /// `client_id`, under `settings` (an organization's, when the request
    /// is for one) and `domains` (the domain policy in force).
    pub async fn resolve(
        &self,
        fetcher: &dyn Fetcher,
        settings: &ClientSettings,
        policy: &RegistrationPolicy,
        domains: &DomainPolicy,
        client_id: &str,
    ) -> Result<OAuthClient, CimdError> {
        if !settings.metadata_documents_enabled {
            return Err(CimdError::Fetch(
                "client ID metadata documents are not accepted by this server".into(),
            ));
        }
        let url = parse_client_id_url(client_id)?;
        if !domains.permits(&url.host) {
            return Err(CimdError::HostNotAllowed);
        }
        if let Some((client, expires)) = self.cache.lock().expect("cimd cache lock").get(client_id)
        {
            if *expires > Instant::now() {
                return Ok(client.clone());
            }
        }
        let limits = FetchLimits {
            max_bytes: settings.metadata_document_max_bytes,
            timeout: settings.metadata_document_timeout,
        };
        let (document, response) = get_json(fetcher, &url.raw, limits)
            .await
            .map_err(|e: FetchError| CimdError::Fetch(e.to_string()))?;
        let client = validate_document(&url, &document, policy, Utc::now())?;
        if let Some(lifetime) = cache_lifetime(
            response.cache_control.as_deref(),
            &settings.metadata_document_cache,
        )
        .and_then(|lifetime| lifetime.to_std().ok())
        .filter(|lifetime| !lifetime.is_zero())
        {
            let now = Instant::now();
            let mut cache = self.cache.lock().expect("cimd cache lock");
            if cache.len() >= MAX_ENTRIES {
                cache.retain(|_, (_, expires)| *expires > now);
                if cache.len() >= MAX_ENTRIES {
                    if let Some(first) = cache
                        .iter()
                        .min_by_key(|(_, (_, expires))| *expires)
                        .map(|(id, _)| id.clone())
                    {
                        cache.remove(&first);
                    }
                }
            }
            cache.insert(client_id.to_string(), (client.clone(), now + lifetime));
        }
        Ok(client)
    }

    /// Drop every cached document (tests, or after a policy change).
    pub fn clear(&self) {
        self.cache.lock().expect("cimd cache lock").clear();
    }

    /// Whether `client_id` is cached and fresh.
    pub fn is_cached(&self, client_id: &str) -> bool {
        self.cache
            .lock()
            .expect("cimd cache lock")
            .get(client_id)
            .is_some_and(|(_, expires)| *expires > Instant::now())
    }
}
