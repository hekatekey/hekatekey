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
//! - Only a successfully parsed, public-only key set is cached; a failed
//!   fetch is never cached.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration as StdDuration, Instant};

use chrono::Duration;
use hekatekey_identity::cimd::{cache_lifetime, CacheBounds};
use hekatekey_identity::jose::{parse_public_jwk_set, JwkSet};

use super::fetch::{get_json, FetchError, FetchLimits, Fetcher};

/// Reuse bounds for a fetched key set.
pub const JWKS_CACHE: CacheBounds = CacheBounds {
    min: Duration::seconds(60),
    max: Duration::hours(1),
    default: Duration::minutes(5),
};

/// A forced refetch of one URL happens at most this often.
pub const FORCED_REFETCH_INTERVAL: StdDuration = StdDuration::from_secs(10);

/// Largest key set fetched.
pub const MAX_JWKS_BYTES: usize = 64 * 1024;

/// Past this many cached URLs, expired entries are dropped, then the
/// oldest.
const MAX_ENTRIES: usize = 1000;

struct Entry {
    keys: Arc<JwkSet>,
    fetched: Instant,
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

/// See the module doc comment.
#[derive(Default)]
pub struct RemoteKeySets {
    entries: Mutex<HashMap<String, Entry>>,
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
            let entries = self.entries.lock().expect("jwks cache lock");
            if let Some(entry) = entries.get(url) {
                let fresh = entry.expires > Instant::now();
                let throttled = entry.fetched.elapsed() < FORCED_REFETCH_INTERVAL;
                if (fresh && !force) || throttled {
                    return Ok(entry.keys.clone());
                }
            }
        }
        let (value, response) = get_json(
            fetcher,
            url,
            FetchLimits {
                max_bytes: MAX_JWKS_BYTES,
                timeout,
            },
        )
        .await?;
        let keys =
            Arc::new(parse_public_jwk_set(&value).map_err(|e| KeysError::Invalid(e.to_string()))?);
        let lifetime = cache_lifetime(response.cache_control.as_deref(), &JWKS_CACHE)
            .unwrap_or(JWKS_CACHE.min);
        let now = Instant::now();
        let mut entries = self.entries.lock().expect("jwks cache lock");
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
                fetched: now,
                expires: now + lifetime.to_std().unwrap_or(StdDuration::from_secs(60)),
            },
        );
        Ok(keys)
    }
}
