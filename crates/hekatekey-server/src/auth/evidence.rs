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
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::HekatekeyState;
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
    provider: Option<(Uuid, Uuid)>,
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
        })
    }

    /// Vouched for by `provider_id` of `org_id`.
    pub(crate) fn by_provider(self, org_id: Uuid, provider_id: Uuid) -> Self {
        Self {
            provider: Some((org_id, provider_id)),
            ..self
        }
    }

    /// From now on: the user changed the password in this very sign-in.
    pub(crate) async fn renewed(
        self,
        state: &HekatekeyState,
        user_id: Uuid,
    ) -> Result<Self, ApiError> {
        Ok(Self {
            provider: self.provider,
            ..Self::of(state, user_id).await?
        })
    }

    /// Whether the sign-in may go on, in `org_id` once it is known.
    pub(crate) async fn holds(
        &self,
        state: &HekatekeyState,
        user_id: Uuid,
        org_id: Option<Uuid>,
    ) -> Result<bool, ApiError> {
        if access(state, user_id, org_id)
            .await?
            .has_ended(self.began_at)
            || password_set_at(state, user_id).await? != self.password_set_at
        {
            return Ok(false);
        }
        match self.provider {
            Some((org_id, provider_id)) => still_vouches(state, user_id, org_id, provider_id).await,
            None => Ok(true),
        }
    }
}

async fn still_vouches(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    provider_id: Uuid,
) -> Result<bool, ApiError> {
    let storage = &state.storage;
    let failed = |e| internal_error("checking the identity provider of a sign-in", e);
    let provider = storage.identity_providers.get_by_id(provider_id).await;
    if !provider.map_err(failed)?.is_some_and(|p| p.enabled) {
        return Ok(false);
    }
    let links = storage.broker_identities.list_for_account(org_id, user_id);
    let links = links.await.map_err(failed)?;
    Ok(links.iter().any(|link| link.provider_id == provider_id))
}

/// Whether what was proved at `proved_at`, by the storage's clock, no longer
/// lets `user_id` into `org_id`.
pub(crate) async fn ended_since(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    proved_at: DateTime<Utc>,
) -> Result<bool, ApiError> {
    let access = access(state, user_id, Some(org_id)).await?;
    let password = password_set_at(state, user_id).await?;
    Ok(access.has_ended(proved_at) || password.is_some_and(|set_at| proved_at <= set_at))
}
