//! Resolving a client ID metadata document client
//! (draft-ietf-oauth-client-id-metadata-document): fetch the document at
//! the `client_id` URL through the [`Fetcher`] (SSRF-safe, no redirects,
//! size and time bounded), validate it (`hekatekey_identity::cimd`), and
//! cache it as its `Cache-Control` allows within the configured bounds.
//!
//! - Disabled by default (`clients.metadataDocuments.enabled`).
//! - The domain policy (global, or an organization's override) is checked
//!   before the cache, so tightening it takes effect at once.
//! - A `sector_identifier_uri` is fetched too and must list every redirect
//!   URI, as at registration.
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
use serde_json::Value;

use super::fetch::{get_json, FetchError, FetchLimits, Fetcher};
use super::registration::confirm_sector;
use super::settings::ClientSettings;

/// Past this many cached documents, expired entries are dropped, then the
/// one expiring first.
const MAX_ENTRIES: usize = 1000;

/// See the module doc comment.
#[derive(Default)]
pub struct CimdResolver {
    cache: Mutex<HashMap<String, (Value, Instant)>>,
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
        let cached = self
            .cache
            .lock()
            .expect("cimd cache lock")
            .get(client_id)
            .and_then(|(document, expires)| (*expires > Instant::now()).then(|| document.clone()));
        if let Some(document) = cached {
            return validate_document(&url, &document, policy, Utc::now());
        }
        let limits = FetchLimits {
            max_bytes: settings.metadata_document_max_bytes,
            timeout: settings.metadata_document_timeout,
        };
        let (document, response) = get_json(fetcher, &url.raw, limits)
            .await
            .map_err(|e: FetchError| CimdError::Fetch(e.to_string()))?;
        let client = validate_document(&url, &document, policy, Utc::now())?;
        confirm_sector(
            fetcher,
            &client.metadata,
            settings.metadata_document_timeout,
        )
        .await
        .map_err(|e| CimdError::InvalidDocument(e.description))?;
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
            cache.insert(client_id.to_string(), (document, now + lifetime));
        }
        Ok(client)
    }

    /// Return a cached and fresh metadata document client without performing
    /// any outbound network fetch. Enforces `metadata_documents_enabled`,
    /// domain policy, and document validation against the caller's policy.
    pub fn resolve_cached(
        &self,
        settings: &ClientSettings,
        policy: &RegistrationPolicy,
        domains: &DomainPolicy,
        client_id: &str,
    ) -> Result<Option<OAuthClient>, CimdError> {
        if !settings.metadata_documents_enabled {
            return Err(CimdError::Fetch(
                "client ID metadata documents are not accepted by this server".into(),
            ));
        }
        let url = parse_client_id_url(client_id)?;
        if !domains.permits(&url.host) {
            return Err(CimdError::HostNotAllowed);
        }
        let cached = self
            .cache
            .lock()
            .expect("cimd cache lock")
            .get(client_id)
            .and_then(|(document, expires)| (*expires > Instant::now()).then(|| document.clone()));
        cached
            .map(|document| validate_document(&url, &document, policy, Utc::now()))
            .transpose()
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use crate::clients::fetch::FetchedResponse;

    struct CountingFetcher {
        body: Vec<u8>,
        hits: AtomicUsize,
    }

    #[async_trait]
    impl Fetcher for CountingFetcher {
        async fn get(
            &self,
            _url: &str,
            _limits: FetchLimits,
        ) -> Result<FetchedResponse, FetchError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            Ok(FetchedResponse {
                status: 200,
                content_type: Some("application/json".into()),
                cache_control: Some("max-age=600".into()),
                body: self.body.clone(),
            })
        }

        async fn check_url(&self, _url: &str) -> Result<(), FetchError> {
            Ok(())
        }

        async fn get_with_bearer(
            &self,
            _url: &str,
            _bearer: &str,
            _limits: FetchLimits,
        ) -> Result<FetchedResponse, FetchError> {
            Err(FetchError::Transport)
        }

        async fn post_form(
            &self,
            _url: &str,
            _form: &[(String, String)],
            _basic_auth: Option<(&str, &str)>,
            _limits: FetchLimits,
        ) -> Result<FetchedResponse, FetchError> {
            Err(FetchError::Transport)
        }
    }

    #[tokio::test]
    async fn cached_metadata_documents_are_revalidated_against_each_callers_policy() {
        let client_id = "https://app.example.com/client.json";
        let doc = json!({
            "client_id": client_id,
            "client_name": "Refresh App",
            "redirect_uris": ["https://app.example.com/cb"],
            "grant_types": ["authorization_code", "refresh_token"],
            "token_endpoint_auth_method": "none"
        });
        let fetcher = CountingFetcher {
            body: serde_json::to_vec(&doc).unwrap(),
            hits: AtomicUsize::new(0),
        };
        let resolver = CimdResolver::default();
        let settings = ClientSettings {
            metadata_documents_enabled: true,
            ..crate::clients::settings::ClientSettingsDocument::default().to_effective()
        };
        let domains = DomainPolicy::default();

        let permissive = RegistrationPolicy {
            grant_types: vec!["authorization_code".into(), "refresh_token".into()],
            ..RegistrationPolicy::default()
        };
        let strict = RegistrationPolicy {
            grant_types: vec!["authorization_code".into()],
            ..RegistrationPolicy::default()
        };

        assert!(resolver
            .resolve(&fetcher, &settings, &permissive, &domains, client_id)
            .await
            .is_ok());
        assert_eq!(fetcher.hits.load(Ordering::SeqCst), 1);

        assert!(resolver
            .resolve(&fetcher, &settings, &strict, &domains, client_id)
            .await
            .is_err());
        assert_eq!(fetcher.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn resolve_cached_never_fetches_and_enforces_domain_policy() {
        let client_id = "https://app.example.com/client.json";
        let doc = json!({
            "client_id": client_id,
            "client_name": "Cached App",
            "redirect_uris": ["https://app.example.com/cb"],
            "grant_types": ["authorization_code"],
            "token_endpoint_auth_method": "none"
        });
        let fetcher = CountingFetcher {
            body: serde_json::to_vec(&doc).unwrap(),
            hits: AtomicUsize::new(0),
        };
        let resolver = CimdResolver::default();
        let settings = ClientSettings {
            metadata_documents_enabled: true,
            ..crate::clients::settings::ClientSettingsDocument::default().to_effective()
        };
        let policy = RegistrationPolicy {
            grant_types: vec!["authorization_code".into()],
            ..RegistrationPolicy::default()
        };
        let open_domains = DomainPolicy::default();

        // Cache miss returns Ok(None) with zero network fetches.
        assert!(resolver
            .resolve_cached(&settings, &policy, &open_domains, client_id)
            .unwrap()
            .is_none());
        assert_eq!(fetcher.hits.load(Ordering::SeqCst), 0);

        // Once populated, resolve_cached returns the validated client without fetching.
        assert!(resolver
            .resolve(&fetcher, &settings, &policy, &open_domains, client_id)
            .await
            .is_ok());
        assert_eq!(fetcher.hits.load(Ordering::SeqCst), 1);
        let cached = resolver
            .resolve_cached(&settings, &policy, &open_domains, client_id)
            .unwrap()
            .expect("cached client");
        assert_eq!(cached.client_id, client_id);
        assert_eq!(fetcher.hits.load(Ordering::SeqCst), 1);

        // Tightened domain policy still blocks cached entries.
        let denied = DomainPolicy {
            allowed: Vec::new(),
            denied: vec!["app.example.com".into()],
        };
        assert!(matches!(
            resolver.resolve_cached(&settings, &policy, &denied, client_id),
            Err(CimdError::HostNotAllowed)
        ));
    }
}
