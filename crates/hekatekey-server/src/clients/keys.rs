//! Public keys fetched from a `jwks_uri` (a client's, or a trusted
//! assertion issuer's), cached per URL.
//!
//! - A key set is reused for as long as its `Cache-Control` allows, within
//!   [`JWKS_CACHE`]'s bounds.
//! - Key rotation: a JWT whose `kid` is not in the cached set (or whose
//!   signature fails with it) makes the caller ask again with
//!   `force = true`, which refetches — but at most once per
//!   [`FORCED_REFETCH_INTERVAL`] per URL, so a stream of JWTs with made-up
//!   `kid`s cannot turn into a stream of outbound fetches.
//! - Concurrent requests for the same URL coalesce through per-URL
//!   singleflight (`OnceCell`, bounded by [`MAX_INFLIGHT`]), preventing
//!   thundering-herd outbound fetch amplification.
//! - Transient fetch/parse failures are negatively cached for
//!   [`NEGATIVE_CACHE_TTL`] so repeated requests against an unreachable or
//!   broken `jwks_uri` do not hammer the remote endpoint.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use chrono::Duration;
use hekatekey_identity::cimd::{cache_lifetime, CacheBounds};
use hekatekey_identity::jose::{parse_public_jwk_set, JwkSet};
use tokio::sync::OnceCell;

use super::fetch::{get_json, FetchError, FetchLimits, Fetcher};

/// Reuse bounds for a fetched key set.
pub const JWKS_CACHE: CacheBounds = CacheBounds {
    min: Duration::seconds(60),
    max: Duration::hours(1),
    default: Duration::minutes(5),
};

/// A forced refetch of one URL happens at most this often.
pub const FORCED_REFETCH_INTERVAL: StdDuration = StdDuration::from_secs(10);

/// How long a failed fetch is remembered before trying again.
pub const NEGATIVE_CACHE_TTL: StdDuration = StdDuration::from_secs(3);

/// Largest key set fetched.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;

/// Past this many cached URLs, expired entries are dropped, then the
/// oldest.
const MAX_ENTRIES: usize = 1000;

/// Maximum distinct URLs fetched concurrently through this cache.
const MAX_INFLIGHT: usize = 256;

struct Entry {
    keys: Arc<JwkSet>,
    fetched: Instant,
    expires: Instant,
}

struct NegativeEntry {
    error: KeysError,
    expires: Instant,
}

/// Why a key set could not be had.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KeysError {
    #[error("the key set could not be fetched: {0}")]
    Fetch(#[from] FetchError),
    #[error("the key set is invalid: {0}")]
    Invalid(String),
}

type InflightCell = Arc<OnceCell<Result<Arc<JwkSet>, KeysError>>>;

/// See the module doc comment.
#[derive(Default)]
pub struct RemoteKeySets {
    entries: Mutex<HashMap<String, Entry>>,
    negative: Mutex<HashMap<String, NegativeEntry>>,
    inflight: Mutex<HashMap<String, InflightCell>>,
}

struct InflightGuard<'a> {
    map: &'a Mutex<HashMap<String, InflightCell>>,
    url: String,
    cell: InflightCell,
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        let mut inflight = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if inflight
            .get(&self.url)
            .is_some_and(|existing| Arc::ptr_eq(existing, &self.cell))
        {
            inflight.remove(&self.url);
        }
    }
}

impl RemoteKeySets {
    /// The keys at `url`, from the cache unless expired or `force`d (and
    /// the forced-refetch throttle allows).
    pub async fn get(
        &self,
        fetcher: &dyn Fetcher,
        url: &str,
        force: bool,
        timeout: StdDuration,
    ) -> Result<Arc<JwkSet>, KeysError> {
        {
            let entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = entries.get(url) {
                let fresh = entry.expires > Instant::now();
                let throttled = entry.fetched.elapsed() < FORCED_REFETCH_INTERVAL;
                if (fresh && !force) || throttled {
                    return Ok(entry.keys.clone());
                }
            }
        }
        {
            let negative = self.negative.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = negative.get(url) {
                if entry.expires > Instant::now() {
                    return Err(entry.error.clone());
                }
            }
        }
        let (cell, leader) = {
            let mut inflight = self.inflight.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = inflight.get(url) {
                (Arc::clone(existing), false)
            } else {
                if inflight.len() >= MAX_INFLIGHT {
                    return Err(KeysError::Fetch(FetchError::Timeout));
                }
                let cell = Arc::new(OnceCell::new());
                inflight.insert(url.to_string(), Arc::clone(&cell));
                (cell, true)
            }
        };
        let _guard = leader.then(|| InflightGuard {
            map: &self.inflight,
            url: url.to_string(),
            cell: Arc::clone(&cell),
        });
        let result = cell
            .get_or_init(|| async { self.fetch_and_cache(fetcher, url, timeout).await })
            .await;
        result.clone()
    }

    async fn fetch_and_cache(
        &self,
        fetcher: &dyn Fetcher,
        url: &str,
        timeout: StdDuration,
    ) -> Result<Arc<JwkSet>, KeysError> {
        let started = Instant::now();
        let fetched = async {
            let (value, response) = get_json(
                fetcher,
                url,
                FetchLimits {
                    max_bytes: MAX_JWKS_BYTES,
                    timeout,
                },
            )
            .await?;
            let keys = Arc::new(
                parse_public_jwk_set(&value).map_err(|e| KeysError::Invalid(e.to_string()))?,
            );
            Ok::<_, KeysError>((keys, response.cache_control))
        }
        .await;
        match fetched {
            Ok((keys, cache_control)) => {
                let lifetime =
                    cache_lifetime(cache_control.as_deref(), &JWKS_CACHE).unwrap_or(JWKS_CACHE.min);
                let now = Instant::now();
                let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
                if entries.len() >= MAX_ENTRIES {
                    entries.retain(|_, entry| entry.expires > now);
                    if entries.len() >= MAX_ENTRIES {
                        if let Some(oldest) = entries
                            .iter()
                            .min_by_key(|(_, entry)| entry.fetched)
                            .map(|(url, _)| url.clone())
                        {
                            entries.remove(&oldest);
                        }
                    }
                }
                entries.insert(
                    url.to_string(),
                    Entry {
                        keys: keys.clone(),
                        fetched: started,
                        expires: now + lifetime.to_std().unwrap_or(StdDuration::from_secs(60)),
                    },
                );
                self.negative
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(url);
                Ok(keys)
            }
            Err(err) => {
                let now = Instant::now();
                let mut negative = self.negative.lock().unwrap_or_else(|e| e.into_inner());
                if negative.len() >= MAX_ENTRIES {
                    negative.retain(|_, entry| entry.expires > now);
                }
                if negative.len() < MAX_ENTRIES {
                    negative.insert(
                        url.to_string(),
                        NegativeEntry {
                            error: err.clone(),
                            expires: now + NEGATIVE_CACHE_TTL,
                        },
                    );
                }
                Err(err)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use async_trait::async_trait;
    use serde_json::json;

    use super::*;
    use crate::clients::fetch::FetchedResponse;

    struct SlowFetcher {
        body: Option<Vec<u8>>,
        hits: AtomicUsize,
        delay: StdDuration,
    }

    #[async_trait]
    impl Fetcher for SlowFetcher {
        async fn get(
            &self,
            _url: &str,
            _limits: FetchLimits,
        ) -> Result<FetchedResponse, FetchError> {
            self.hits.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(self.delay).await;
            match &self.body {
                Some(body) => Ok(FetchedResponse {
                    status: 200,
                    content_type: Some("application/json".into()),
                    cache_control: Some("max-age=60".into()),
                    body: body.clone(),
                }),
                None => Err(FetchError::Connect),
            }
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
    async fn concurrent_fetches_for_same_url_coalesce_via_singleflight() {
        let jwks = json!({"keys": [{"kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]});
        let fetcher = Arc::new(SlowFetcher {
            body: Some(serde_json::to_vec(&jwks).unwrap()),
            hits: AtomicUsize::new(0),
            delay: StdDuration::from_millis(40),
        });
        let keys = Arc::new(RemoteKeySets::default());
        let url = "https://client.example/jwks.json";
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let fetcher = Arc::clone(&fetcher);
            let keys = Arc::clone(&keys);
            tasks.push(tokio::spawn(async move {
                keys.get(fetcher.as_ref(), url, false, StdDuration::from_secs(2))
                    .await
            }));
        }
        for task in tasks {
            assert!(task.await.unwrap().is_ok());
        }
        assert_eq!(fetcher.hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn failed_fetches_are_negatively_cached_briefly() {
        let fetcher = SlowFetcher {
            body: None,
            hits: AtomicUsize::new(0),
            delay: StdDuration::from_millis(5),
        };
        let keys = RemoteKeySets::default();
        let url = "https://broken.example/jwks.json";
        assert!(keys
            .get(&fetcher, url, false, StdDuration::from_secs(2))
            .await
            .is_err());
        assert!(keys
            .get(&fetcher, url, true, StdDuration::from_secs(2))
            .await
            .is_err());
        assert_eq!(fetcher.hits.load(Ordering::SeqCst), 1);
    }
}
