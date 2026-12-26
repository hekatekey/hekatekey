//! OpenID Connect logout: RP-Initiated Logout 1.0, Front-Channel Logout
//! 1.0 and Back-Channel Logout 1.0.
//!
//! - [`endpoint`] — the end-session endpoint (`GET|POST /oauth/logout`),
//!   its confirmation page and the pages after it (signed out, or the
//!   front-channel page with one iframe per RP).
//! - [`backchannel`] — the worker that notices ended sessions and sends
//!   Logout Tokens to the RPs that signed in through them.
//! - [`settings`] — the `logout` settings document.
//!
//! The OP session is a Hekatekey session (one user, one organization, one
//! browser cookie); its `sid` is the session's public reference, the one
//! ID tokens carry. Which RPs a session signed in to is recorded when the
//! authorization endpoint issues a code in it ([`record_grant`]).
//! Every path that ends sessions — this endpoint, `POST /auth/logout`,
//! administrators, disabled or deleted accounts, password resets, SCIM
//! deactivation, suspended organizations — revokes the session row; the
//! back-channel worker notices revoked sessions whichever path revoked
//! them, so no path can forget to notify RPs. [`wake`] makes this
//! process's worker look at once.

// Handlers answer with a finished `Response` as their error value, as in
// `crate::oauth`.
#![allow(clippy::result_large_err)]

pub mod backchannel;
pub mod endpoint;
pub mod session;
pub mod settings;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use hekatekey_identity::storage::{LogoutStore, Storage};
use hekatekey_postgres::PgPool;
use serde_json::{json, Value};
use tokio::sync::Notify;
use uuid::Uuid;

use crate::state::HekatekeyState;

/// The logout machinery's per-process state (as `HekatekeyState::logout`).
pub struct LogoutService {
    pub(crate) store: Arc<dyn LogoutStore>,
    /// Woken whenever this process ends a session.
    pub(crate) wake: Notify,
    client: Mutex<
        Option<(
            settings::LogoutSettings,
            Arc<backchannel::BackchannelClient>,
        )>,
    >,
    pub(crate) last_prune: Mutex<Option<Instant>>,
}

impl LogoutService {
    pub fn new(pool: PgPool) -> Self {
        Self::with_storage(&hekatekey_postgres::storage(pool))
    }

    /// The same over any backend.
    pub fn with_storage(storage: &Storage) -> Self {
        LogoutService {
            store: storage.logout.clone(),
            wake: Notify::new(),
            client: Mutex::new(None),
            last_prune: Mutex::new(None),
        }
    }

    /// The back-channel HTTP client for `settings`, rebuilt when they
    /// change.
    pub(crate) fn client_for(
        &self,
        settings: &settings::LogoutSettings,
    ) -> Result<Arc<backchannel::BackchannelClient>, String> {
        let mut current = self.client.lock().expect("logout client lock");
        if let Some((built_for, client)) = &*current {
            if built_for.backchannel_timeout == settings.backchannel_timeout
                && built_for.backchannel_trusted_certificates
                    == settings.backchannel_trusted_certificates
                && built_for.backchannel_allowed_private_hosts
                    == settings.backchannel_allowed_private_hosts
            {
                return Ok(client.clone());
            }
        }
        let client = Arc::new(backchannel::BackchannelClient::build(settings)?);
        *current = Some((settings.clone(), client.clone()));
        Ok(client)
    }
}

/// Make this process's back-channel worker look for ended sessions now.
pub fn wake(state: &HekatekeyState) {
    state.logout.wake.notify_one();
}

/// Record that `client_id` got a grant in `session_id` — the RPs a
/// front-channel page frames and back-channel logout notifies. Never
/// fails the caller (a failure is logged).
pub async fn record_grant(
    state: &HekatekeyState,
    session_id: Uuid,
    client_id: &str,
    user_id: Uuid,
    org_id: Uuid,
) {
    let realm = crate::keycloak::current().map(|realm| realm.name);
    if let Err(e) = state
        .logout
        .store
        .record_session_client(session_id, client_id, user_id, org_id, realm.as_deref())
        .await
    {
        tracing::error!(error = %e, %client_id, "could not record the session's client");
    }
}

/// The discovery metadata of the logout specifications (RP-Initiated
/// Logout §2.1, Front-Channel Logout §3, Back-Channel Logout §2.1) and
/// Session Management (§3.3), for an issuer whose endpoint URLs
/// `endpoint_url` builds.
pub fn discovery_metadata(endpoint_url: impl Fn(&str) -> String) -> BTreeMap<String, Value> {
    BTreeMap::from([
        (
            "end_session_endpoint".to_string(),
            json!(endpoint_url("/oauth/logout")),
        ),
        (
            "check_session_iframe".to_string(),
            json!(endpoint_url("/oauth/check_session")),
        ),
        ("frontchannel_logout_supported".to_string(), json!(true)),
        (
            "frontchannel_logout_session_supported".to_string(),
            json!(true),
        ),
        ("backchannel_logout_supported".to_string(), json!(true)),
        (
            "backchannel_logout_session_supported".to_string(),
            json!(true),
        ),
    ])
}

#[cfg(test)]
mod tests {
    use hekatekey_identity::client::ScopeSet;

    use crate::auth::token_routes::TokenConfig;
    use crate::oauth::discovery::discovery_document;

    // req: oidc-rp-initiated-logout-2.1-a, oidc-rp-initiated-logout-2.1-b, oidc-rp-initiated-logout-2.1-c
    #[test]
    fn the_end_session_endpoint_is_published_under_the_https_issuer() {
        let clients = crate::settings::EffectiveSettings::default().clients;
        let config = TokenConfig::new("https://id.example.test/tenant");
        let document = discovery_document(
            &config,
            &ScopeSet::empty(),
            &clients,
            &crate::oauth::OAuthConfig::default(),
        );
        let json = serde_json::to_value(&document).unwrap();
        assert_eq!(
            json["end_session_endpoint"],
            "https://id.example.test/tenant/oauth/logout"
        );
        assert!(json["end_session_endpoint"]
            .as_str()
            .unwrap()
            .starts_with("https://"));
        assert_eq!(json["backchannel_logout_supported"], true);
        assert_eq!(json["backchannel_logout_session_supported"], true);
        assert_eq!(json["frontchannel_logout_supported"], true);
        assert_eq!(json["frontchannel_logout_session_supported"], true);
    }

    // req: oidc-session-management-3.3-a, oidc-session-management-3.3-b, oidc-session-management-3.3-c
    #[test]
    fn the_check_session_iframe_is_published_under_the_https_issuer() {
        let clients = crate::settings::EffectiveSettings::default().clients;
        let config = TokenConfig::new("https://id.example.test");
        let document = discovery_document(
            &config,
            &ScopeSet::empty(),
            &clients,
            &crate::oauth::OAuthConfig::default(),
        );
        let json = serde_json::to_value(&document).unwrap();
        assert_eq!(
            json["check_session_iframe"],
            "https://id.example.test/oauth/check_session"
        );
    }
}
