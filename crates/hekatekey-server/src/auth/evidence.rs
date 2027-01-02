//! Whether a sign-in in progress may still be finished.
//!
//! Between its first factor and the session, a sign-in can stop at a page for
//! as long as its interaction lasts. It is finished only while what it proved
//! still holds: the password is the one that was typed, the user was not
//! signed out everywhere or there, no factor of theirs was removed, and the
//! identity provider that vouched for them still may. Otherwise the user
//! signs in again.
//!
//! Not known here is a password changed in a directory by other means than
//! this server.

use chrono::{DateTime, Utc};
use hekatekey_identity::admin::AccessState;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::mfa_challenge::{FirstFactor, FirstStep, MfaChallenge};
use hekatekey_identity::password_reset::PasswordReset;
use hekatekey_identity::session::{PasswordSeen, Proof, Session, SignInsEnded};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::login_hardening::{self, ClientContext};
use super::HekatekeyState;
use crate::broker::account::Protocol;
use crate::{internal_error, ApiError};

/// An account as a sign-in found it, before checking anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    /// By the storage's clock, like the events it is compared with.
    began_at: DateTime<Utc>,
    /// Compared for equality: a password being checked while it is replaced
    /// does not count, whatever the clocks say.
    password_set_at: Option<DateTime<Utc>>,
    /// The identity provider that vouched for the user, and where.
    #[serde(default)]
    provider: Option<Provider>,
    /// When its own user ended the others, from it.
    #[serde(default)]
    own_event_at: Option<DateTime<Utc>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Provider {
    org_id: Uuid,
    provider_id: Uuid,
    protocol: Protocol,
}

/// What a session may start on: a [`Proof`] that held when it was asked, and
/// with it the identity provider behind it. The storage checks the proof once
/// more as it creates the session, but knows nothing of providers. Made here
/// alone, so that no way in leaves the question out.
#[derive(Clone, Copy, Debug)]
pub struct Held(Proof);

impl Held {
    /// Of an open session: its provider was asked about when it started.
    pub(crate) fn by_session(session: &Session) -> Self {
        Held(Proof::by_session(session))
    }

    /// Of a sign-in that waits for its second factor, which none that came
    /// through a provider does. `None` if it has ended.
    pub(crate) async fn by_challenge(
        state: &HekatekeyState,
        challenge: &MfaChallenge,
    ) -> Result<Option<Self>, ApiError> {
        let held = Held(challenge.proof());
        let (user_id, org_id) = (challenge.user_id, Some(challenge.org_id));
        let holds = held.holds(state, user_id, org_id).await?;
        Ok(holds.then_some(held))
    }

    pub(crate) fn proof(&self) -> Proof {
        self.0
    }

    /// Whether it still does, in `org_id` once it is known.
    pub(crate) async fn holds(
        &self,
        state: &HekatekeyState,
        user_id: Uuid,
        org_id: Option<Uuid>,
    ) -> Result<bool, ApiError> {
        let access = access(state, user_id, org_id).await?;
        let password_set_at = password_set_at(state, user_id).await?;
        Ok(self.0.holds(&access, password_set_at))
    }
}

async fn password_set_at(
    state: &HekatekeyState,
    user_id: Uuid,
) -> Result<Option<DateTime<Utc>>, ApiError> {
    let set_at = state.credentials.password_set_at(user_id).await;
    set_at.map_err(|e| internal_error("reading the password's age", e))
}

async fn access(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Option<Uuid>,
) -> Result<AccessState, ApiError> {
    let org_id = org_id.unwrap_or_default();
    let access = state.storage.admin.access_state(Some(user_id), org_id);
    let access = access.await;
    access.map_err(|e| internal_error("checking account access", e))
}

impl Evidence {
    pub(crate) async fn of(state: &HekatekeyState, user_id: Uuid) -> Result<Self, ApiError> {
        Ok(Self {
            began_at: access(state, user_id, None).await?.read_at,
            password_set_at: password_set_at(state, user_id).await?,
            provider: None,
            own_event_at: None,
        })
    }

    /// Of a sign-in that [`begin`] was called for before it was known whose
    /// it is, and that checked no password kept here. `None` if one was set
    /// since, which ended it.
    pub(crate) async fn since(
        state: &HekatekeyState,
        user_id: Uuid,
        began_at: DateTime<Utc>,
    ) -> Result<Option<Self>, ApiError> {
        let password_set_at = password_set_at(state, user_id).await?;
        let ended = password_set_at.is_some_and(|set_at| began_at <= set_at);
        Ok((!ended).then_some(Self {
            began_at,
            password_set_at,
            provider: None,
            own_event_at: None,
        }))
    }

    /// What the open session `session_id` of `user_id` still proves, in its
    /// own organization and in `target_org` when given; `None` once the
    /// session is no longer active or something ended the sign-ins its own is
    /// one of. The session goes on, but how the account signs in is not
    /// changed from it.
    pub(crate) async fn by_session(
        state: &HekatekeyState,
        user_id: Uuid,
        session_id: Uuid,
        target_org: Option<Uuid>,
    ) -> Result<Option<Self>, ApiError> {
        let session = match state.sessions.get_session(session_id).await {
            Ok(session) => session,
            Err(e) if e.is_not_found() => return Ok(None),
            Err(e) => return Err(internal_error("reading the session", e)),
        };
        let now = Utc::now();
        if session.user_id != user_id
            || session.revoked_at.is_some()
            || session.expires_at <= now
            || session.idle_expires_at.is_some_and(|idle| idle <= now)
        {
            return Ok(None);
        }
        // Read first: one set after that is an event the check below finds.
        let password_set_at = password_set_at(state, user_id).await?;
        let proof = Proof::by_session(&session);
        let origin = access(state, user_id, Some(session.org_id)).await?;
        if !proof.holds(&origin, password_set_at) {
            return Ok(None);
        }
        if let Some(target_org) = target_org.filter(|org| *org != session.org_id) {
            let target = access(state, user_id, Some(target_org)).await?;
            if !proof.holds(&target, password_set_at) {
                return Ok(None);
            }
        }
        Ok(Some(Self {
            began_at: proof.began_at,
            password_set_at,
            provider: None,
            own_event_at: None,
        }))
    }

    /// What a reset link stands for.
    pub(crate) fn of_reset(reset: &PasswordReset) -> Self {
        Self {
            began_at: reset.created_at,
            password_set_at: reset.password_set_at,
            provider: None,
            own_event_at: None,
        }
    }

    /// Vouched for by `provider_id` of `org_id`.
    pub(crate) fn by_provider(self, org_id: Uuid, provider_id: Uuid, protocol: Protocol) -> Self {
        Self {
            provider: Some(Provider {
                org_id,
                provider_id,
                protocol,
            }),
            ..self
        }
    }

    /// Of a sign-in that goes on with a second factor.
    pub(crate) fn first_step(&self, factor: FirstFactor) -> FirstStep {
        FirstStep {
            factor,
            began_at: self.began_at,
            password_set_at: self.password_set_at,
        }
    }

    pub(crate) fn proof(&self) -> Proof {
        Proof {
            began_at: self.began_at,
            password: Some(self.password()),
            own_event: self.own_event_at,
        }
    }

    /// Whether its user ended the account's other sign-ins from it: a session
    /// on it proves no more than they do.
    pub(crate) fn has_own_event(&self) -> bool {
        self.own_event_at.is_some()
    }

    pub(crate) fn password(&self) -> PasswordSeen {
        PasswordSeen(self.password_set_at)
    }

    /// With the password set at `set_at`, which its user chose just now.
    pub(crate) fn with_password(self, set_at: Option<DateTime<Utc>>) -> Self {
        Self {
            password_set_at: set_at,
            ..self
        }
    }

    /// After its own user ended the sign-ins of the account from it; `None`
    /// if something had ended it by then.
    pub(crate) fn after_own(self, ended: SignInsEnded) -> Option<Self> {
        self.proof().outlives(ended.before).then_some(Self {
            own_event_at: Some(ended.at),
            ..self
        })
    }

    /// Its own user did something that ends the account's sign-ins in
    /// progress, but not this one. What it proves from now on; `None` if
    /// something else ended it meanwhile.
    pub(crate) async fn end_others(
        self,
        state: &HekatekeyState,
        user_id: Uuid,
    ) -> Result<Option<Self>, ApiError> {
        // Asked before this event hides an earlier one.
        let held = self.holds(state, user_id, None).await?;
        let ended = state.sessions.end_sign_ins(user_id, None).await;
        let ended = ended.map_err(|e| internal_error("ending sign-ins in progress", e))?;
        // Or since it was asked, just before this one.
        Ok(self.after_own(ended).filter(|_| held))
    }

    /// What a session may start on, in `org_id` once it is known; `None` if
    /// the sign-in has ended.
    pub(crate) async fn check(
        &self,
        state: &HekatekeyState,
        user_id: Uuid,
        org_id: Option<Uuid>,
    ) -> Result<Option<Held>, ApiError> {
        let held = Held(self.proof());
        if !held.holds(state, user_id, org_id).await? {
            return Ok(None);
        }
        let vouched = match self.provider {
            Some(provider) => still_vouches(state, user_id, provider).await?,
            None => true,
        };
        Ok(vouched.then_some(held))
    }

    /// Whether the sign-in may go on, in `org_id` once it is known.
    pub(crate) async fn holds(
        &self,
        state: &HekatekeyState,
        user_id: Uuid,
        org_id: Option<Uuid>,
    ) -> Result<bool, ApiError> {
        Ok(self.check(state, user_id, org_id).await?.is_some())
    }
}

async fn still_vouches(
    state: &HekatekeyState,
    user_id: Uuid,
    provider: Provider,
) -> Result<bool, ApiError> {
    let storage = &state.storage;
    let failed = |e| internal_error("checking the identity provider of a sign-in", e);
    let (org_id, id) = (provider.org_id, provider.provider_id);
    let (enabled, links) = match provider.protocol {
        Protocol::Oidc => {
            let found = storage.identity_providers.get_by_id(id).await;
            let enabled = found.map_err(failed)?.is_some_and(|p| p.enabled);
            (enabled, &storage.broker_identities)
        }
        Protocol::Saml => {
            let found = state.saml.store.get_provider(org_id, id).await;
            let enabled = found.map_err(failed)?.is_some_and(|p| p.enabled);
            (enabled, &storage.saml_identities)
        }
    };
    if !enabled {
        return Ok(false);
    }
    let links = links.list_for_account(org_id, user_id).await;
    Ok(links
        .map_err(failed)?
        .iter()
        .any(|link| link.provider_id == id))
}

/// When a sign-in begins, by the storage's clock.
pub(crate) async fn begin(state: &HekatekeyState) -> Result<DateTime<Utc>, ApiError> {
    let access = state.storage.admin.access_state(None, Uuid::nil()).await;
    let access = access.map_err(|e| internal_error("reading the storage's clock", e))?;
    Ok(access.read_at)
}

/// The evidence of a sign-in to `org_id` whose user is known by now, and what
/// a session may start on: `before`, or that of one begun at `began_at` when
/// nobody knew whose it was. `None` if it has ended, which is recorded.
pub(crate) async fn settle(
    state: &HekatekeyState,
    client: &ClientContext,
    user_id: Uuid,
    org_id: Uuid,
    before: Option<Evidence>,
    began_at: DateTime<Utc>,
) -> Result<Option<(Evidence, Held)>, ApiError> {
    let evidence = match before {
        Some(evidence) => Some(evidence),
        None => Evidence::since(state, user_id, began_at).await?,
    };
    if let Some(evidence) = evidence {
        if let Some(held) = evidence.check(state, user_id, Some(org_id)).await? {
            return Ok(Some((evidence, held)));
        }
    }
    record_ended(state, client, user_id, Some(org_id)).await;
    Ok(None)
}

/// Whether `org_id` accepts no sign-in at all until later: its `notBefore`
/// is in the future.
pub(crate) async fn not_yet(state: &HekatekeyState, org_id: Uuid) -> Result<bool, ApiError> {
    let access = state.storage.admin.access_state(None, org_id).await;
    let access = access.map_err(|e| internal_error("checking the organization", e))?;
    Ok(access.is_stale(access.read_at))
}

/// To whoever tries to finish a sign-in that has ended.
pub(crate) fn ended() -> ApiError {
    ApiError::sign_in_again("this sign-in has ended: sign in again")
}

/// Record that somebody tried to.
pub(crate) async fn record_ended(
    state: &HekatekeyState,
    client: &ClientContext,
    user_id: Uuid,
    org_id: Option<Uuid>,
) {
    let event = client
        .event(AuditEventType::LoginFailed)
        .maybe_org(org_id)
        .target_user(user_id)
        .metadata(serde_json::json!({ "reason": "sign_in_ended" }));
    login_hardening::record(state, event).await;
}
