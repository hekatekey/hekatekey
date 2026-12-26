//! The OpenID Shared Signals Framework 1.0 transmitter: CAEP 1.0 and RISC
//! 1.0 security events, delivered as Security Event Tokens (RFC 8417) to
//! receivers that subscribe with the Stream Management API, by push
//! (RFC 8935) or poll (RFC 8936).
//!
//! - [`routes`] — `/.well-known/ssf-configuration`, the SET key set, the
//!   Stream Management API, the poll endpoint, and the administrators'
//!   stream and key routes.
//! - [`worker`] — the delivery worker: fans the security event outbox out
//!   to streams, signs SETs, pushes them with retries.
//! - [`push`] — the push HTTP client (TLS verified, no redirects, no
//!   special-use destinations unless the operator allowed the host).
//! - [`events`] — what the rest of the server calls when something happens
//!   (a session ends, a password changes, an account is disabled, ...).
//! - [`settings`] — the `ssf` settings document.
//!
//! The rules themselves (what goes on which stream, what a SET contains)
//! are `hekatekey_identity::ssf`; storage is
//! `hekatekey_identity::ssf::store::SsfStore`.
//!
//! # Receivers
//!
//! A receiver is a client of an organization — an API key, or an OAuth
//! client using the client-credentials grant — holding the `ssf.manage`
//! scope (create, change, delete streams, subjects, verification) or
//! `ssf.read` (read configuration and status, poll). A stream belongs to
//! the credential that created it: another receiver, even of the same
//! organization, gets 404 for it. A stream carries only events about its
//! organization.

pub mod events;
pub mod push;
pub mod routes;
pub mod settings;
pub mod worker;

use std::sync::{Arc, Mutex};
use std::time::Instant;

use chrono::{Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::jose::JwsSigningKey;
use hekatekey_identity::security_event::SecurityEventSink;
use hekatekey_identity::security_event::EMITTED_EVENT_TYPES;
use hekatekey_identity::ssf::keys::{generate_set_signing_key, open_set_signing_key};
use hekatekey_identity::ssf::store::SsfStore;
use hekatekey_identity::ssf::Transmitter;
use hekatekey_identity::storage::Storage;
use serde_json::{json, Value};
use tokio::sync::Notify;

use crate::settings::EffectiveSettings;
use crate::state::HekatekeyState;

/// How long an instance keeps using the SET key it loaded before looking
/// again (another instance may have rotated).
const SIGNER_CACHE_SECONDS: u64 = 60;

/// How long a rotated-out SET key stays published. SETs are signed when
/// queued and a poll receiver may fetch one days later, so this is long.
pub const SET_KEY_RETIRE_WINDOW: Duration = Duration::days(7);

/// The event types this transmitter delivers.
pub fn events_supported() -> &'static [&'static str] {
    &EMITTED_EVENT_TYPES
}

/// The transmitter as configured, or `None` when it is off (not enabled,
/// or no issuer).
pub fn transmitter(settings: &EffectiveSettings) -> Option<Transmitter> {
    if !settings.ssf.enabled {
        return None;
    }
    Some(Transmitter {
        issuer: settings.issuer.clone()?,
        subject_format: settings.ssf.subject_format,
        default_subjects: settings.ssf.default_subjects,
    })
}

/// A SET signing key opened for signing.
pub(crate) struct SetSigner {
    pub kid: String,
    pub key: JwsSigningKey,
}

/// The transmitter's per-process state. One per process, shared through
/// [`HekatekeyState`].
pub struct SsfService {
    pub(crate) store: Arc<dyn SsfStore>,
    pub(crate) outbox: Arc<dyn SecurityEventSink>,
    /// Wakes this process's delivery worker, and only it, on every emitted
    /// event and queued SET, so it delivers at once instead of at the next
    /// tick.
    pub(crate) wake: Notify,
    /// Wakes every poll waiting in this process when SETs were signed.
    pub(crate) signed: Notify,
    /// Held while signing queued SETs: one task of this process at a time.
    pub(crate) signing: tokio::sync::Mutex<()>,
    signer: Mutex<Option<(Arc<SetSigner>, Instant)>>,
    pub(crate) last_prune: Mutex<Option<Instant>>,
}

/// The label a SET key's private half is sealed under.
fn key_label(kid: &str) -> String {
    format!("ssf-set-key:{kid}")
}

/// The label a stream's push `Authorization` header is sealed under.
pub(crate) fn push_authorization_label(stream_id: &str) -> String {
    format!("ssf-push-authorization:{stream_id}")
}

impl SsfService {
    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        SsfService {
            store: storage.ssf.clone(),
            outbox: storage.security_events.clone(),
            wake: Notify::new(),
            signed: Notify::new(),
            signing: tokio::sync::Mutex::new(()),
            signer: Mutex::new(None),
            last_prune: Mutex::new(None),
        }
    }

    /// Wake this process's delivery worker.
    pub fn wake(&self) {
        self.wake.notify_one();
    }

    /// The active SET signing key, bootstrapping one on a fresh deployment.
    /// Fails while sealed.
    pub(crate) async fn signer(&self, state: &HekatekeyState) -> Result<Arc<SetSigner>, Error> {
        if let Some((signer, loaded)) = &*self.signer.lock().expect("signer lock") {
            if loaded.elapsed().as_secs() < SIGNER_CACHE_SECONDS {
                return Ok(signer.clone());
            }
        }
        if state.tokens.is_sealed() {
            return Err(Error::Internal(
                "this server is sealed: SETs cannot be signed".to_string(),
            ));
        }
        let (key, sealed) = match self.store.active_set_key().await? {
            Some(active) => active,
            None => {
                self.install_new_key(state, None).await?;
                self.store
                    .active_set_key()
                    .await?
                    .ok_or_else(|| Error::Internal("no active SET key after bootstrap".into()))?
            }
        };
        let pkcs8 = state.tokens.open_secret(&key_label(&key.kid), &sealed)?;
        let signer = Arc::new(SetSigner {
            key: open_set_signing_key(&pkcs8)?,
            kid: key.kid,
        });
        *self.signer.lock().expect("signer lock") = Some((signer.clone(), Instant::now()));
        Ok(signer)
    }

    /// Generate, seal and install a key: the first one (`rotate` `None`,
    /// a no-op when one exists), or a rotation.
    async fn install_new_key(
        &self,
        state: &HekatekeyState,
        rotate: Option<Duration>,
    ) -> Result<hekatekey_identity::ssf::keys::SetSigningKey, Error> {
        let generated = tokio::task::spawn_blocking(generate_set_signing_key)
            .await
            .map_err(|e| Error::Internal(format!("generating a SET key: {e}")))??;
        let sealed = state
            .tokens
            .seal_secret(&key_label(&generated.kid), &generated.private_pkcs8)?;
        let key = self
            .store
            .install_set_key(
                &generated.kid,
                &generated.public_jwk,
                &sealed,
                Utc::now(),
                rotate,
            )
            .await?;
        *self.signer.lock().expect("signer lock") = None;
        Ok(key)
    }

    /// Rotate the SET signing key now. Fails while sealed.
    pub async fn rotate_signing_key(
        &self,
        state: &HekatekeyState,
    ) -> Result<hekatekey_identity::ssf::keys::SetSigningKey, Error> {
        if state.tokens.is_sealed() {
            return Err(Error::Internal("sealed".into()));
        }
        self.install_new_key(state, Some(SET_KEY_RETIRE_WINDOW))
            .await
    }

    /// The published SET key set (`jwks_uri`). Bootstraps the first key
    /// when there is none and this process is unsealed, so a receiver
    /// never sees an empty key set of a working transmitter.
    pub async fn jwks(&self, state: &HekatekeyState) -> Result<Value, Error> {
        let mut keys = self.store.list_set_keys().await?;
        if keys.is_empty() && !state.tokens.is_sealed() {
            self.signer(state).await?;
            keys = self.store.list_set_keys().await?;
        }
        let now = Utc::now();
        let published: Vec<Value> = keys
            .into_iter()
            .filter(|key| key.is_published(now))
            .map(|key| key.public_jwk)
            .collect();
        Ok(json!({ "keys": published }))
    }
}
