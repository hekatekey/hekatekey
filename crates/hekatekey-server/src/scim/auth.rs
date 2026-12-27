//! Who is provisioning: authentication of SCIM requests.
//!
//! Three bearer credentials are accepted, all bound to one organization,
//! which must be the one in the URL (another organization's credential is
//! answered 404, like an organization that does not exist):
//!
//! - **A SCIM token** (`wsscim_...`), minted by an owner or admin for the
//!   organization's identity provider. It carries a provisioning domain
//!   (whose `externalId`s it sees) and may be read-only; expired and
//!   revoked tokens are refused.
//! - **An access token** from `/oauth/token` or `/auth/token`, or **an API
//!   key**, holding the `scim` scope. A user's token also needs the owner
//!   or admin role: SCIM changes other members. These act in the
//!   `default` provisioning domain.
//!
//! Every accepted caller maps onto an access-control subject (the token,
//! the user or the API key) and policy (read-write or read-only, within
//! one organization), and is the actor of the audit events its changes
//! record. A suspended organization's credentials stop working.

use axum::http::{header, HeaderMap, Method, Request};
use chrono::Utc;
use hekatekey_identity::audit::NewAuditEvent;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::token::{
    hash_scim_token, looks_like_scim_token, DEFAULT_PROVISIONING_DOMAIN,
};
use hekatekey_identity::scim::ScimError;
use uuid::Uuid;

use super::http::{internal, Failure};
use crate::auth::admin_routes::access_blocked;
use crate::auth::federated::acting_role;
use crate::{HekatekeyState, Principal};

/// The scope an access token or API key needs for SCIM.
pub const SCIM_SCOPE: &str = "scim";

/// Who is acting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Actor {
    /// A SCIM token (its id).
    Token(Uuid),
    /// A user, through an access token.
    User(Uuid),
    /// An API key (its client id).
    ApiKey(Uuid),
}

/// An authenticated SCIM caller.
#[derive(Clone, Debug)]
pub(crate) struct Caller {
    pub org_id: Uuid,
    /// The provisioning domain `externalId` values belong to.
    pub domain: String,
    pub read_only: bool,
    pub actor: Actor,
    /// The role the caller acts with on the organization's members.
    pub acting_as: Role,
}

impl Caller {
    /// Refuse a change from a read-only token.
    pub fn require_write(&self) -> Result<(), ScimError> {
        if self.read_only {
            return Err(ScimError::forbidden("this SCIM token is read-only"));
        }
        Ok(())
    }

    /// `event` attributed to this caller, in its organization.
    pub fn attribute(
        &self,
        event: NewAuditEvent,
        mut metadata: serde_json::Value,
    ) -> NewAuditEvent {
        let event = event.org(self.org_id);
        let event = match self.actor {
            Actor::User(user_id) => event.actor_user(user_id),
            Actor::ApiKey(client_id) => event.actor_client(client_id),
            Actor::Token(_) => event,
        };
        if let Some(object) = metadata.as_object_mut() {
            object.insert("channel".into(), "scim".into());
            object.insert("provisioningDomain".into(), self.domain.clone().into());
            if let Actor::Token(token_id) = self.actor {
                object.insert("provisioner".into(), token_id.to_string().into());
            }
        }
        event.metadata(metadata)
    }
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim())
        .filter(|token| !token.is_empty())
}

fn other_organization() -> Failure {
    ScimError::not_found("no such organization").into()
}

/// Authenticate a SCIM request to `org_id`.
#[tracing::instrument(skip_all, name = "scim.authenticate", fields(org_id = %org_id))]
pub(crate) async fn authenticate(
    state: &HekatekeyState,
    headers: &HeaderMap,
    org_id: Uuid,
    client: &crate::auth::login_hardening::ClientContext,
) -> Result<Caller, Failure> {
    let Some(token) = bearer(headers) else {
        state.metrics.record_auth_failure("scim_unauthorized");
        return Err(Failure::unauthenticated());
    };
    let caller = if looks_like_scim_token(token) {
        let store = &state.storage.scim;
        let found = store
            .find_token(&hash_scim_token(token))
            .await
            .map_err(|e| internal("looking up a SCIM token", e))?;
        let Some(found) = found.filter(|t| t.is_usable(Utc::now())) else {
            state.metrics.record_auth_failure("scim_unauthorized");
            return Err(Failure::invalid_token());
        };
        if found.org_id != org_id {
            return Err(other_organization());
        }
        if let Err(e) = store.touch_token(found.token_id).await {
            tracing::warn!(error = %e, "could not record a SCIM token use");
        }
        Caller {
            org_id,
            domain: found.provisioning_domain,
            read_only: found.read_only,
            actor: Actor::Token(found.token_id),
            acting_as: Role::Admin,
        }
    } else {
        // Guard Argon2id API-key verification against unauthenticated floods.
        if !hekatekey_identity::token::looks_like_jwt(token)
            && crate::auth::login_hardening::enforce_oauth_rate_limit(state, "scim-auth", client)
                .await
                .is_some()
        {
            return Err(ScimError::new(
                429,
                None,
                "too many authentication attempts; try again later",
            )
            .into());
        }
        // An access token or API key: resolved exactly as every other
        // route resolves it, from the Authorization header alone (no
        // cookie: SCIM is not a browser API).
        let (parts, ()) = Request::builder()
            .method(Method::GET)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(())
            .map_err(|e| internal("building an authentication request", e))?
            .into_parts();
        let resolved = match crate::auth::resolve(state, &parts).await {
            Ok(Some(resolved)) => resolved,
            Ok(None) => return Err(Failure::invalid_token()),
            Err(e) if e.status().as_u16() == 401 => return Err(Failure::invalid_token()),
            Err(e) => {
                return Err(
                    ScimError::new(e.status().as_u16(), None, e.message().to_string()).into(),
                )
            }
        };
        let agents = resolved.is_agents();
        let delegated = resolved.is_delegated();
        let principal = resolved.principal;
        if principal.org_id() != org_id {
            return Err(other_organization());
        }
        if !principal.allows(SCIM_SCOPE) {
            return Err(Failure::insufficient_scope(SCIM_SCOPE));
        }
        // Provisioning an organization's accounts is an identity
        // administrator's job (a SCIM token, an API key, an owner or admin);
        // an agent never does it, whatever scope it was minted and whoever
        // it acts for.
        if agents {
            return Err(ScimError::forbidden("agents do not provision users").into());
        }
        let (actor, acting_as) = match &principal {
            Principal::User {
                user_id,
                role,
                session_id,
                ..
            } => {
                if !role.can_manage() {
                    return Err(ScimError::forbidden(
                        "only owners and admins provision this organization's users",
                    )
                    .into());
                }
                let acting_as = if delegated {
                    Role::Admin
                } else {
                    acting_role(state, *role, *session_id)
                        .await
                        .map_err(|e| internal("reading the session", e.message().to_string()))?
                };
                (Actor::User(*user_id), acting_as)
            }
            Principal::ApiKey { client_id, .. } => (Actor::ApiKey(*client_id), Role::Admin),
            Principal::Agent { .. } => {
                return Err(ScimError::forbidden("agents do not provision users").into())
            }
        };
        Caller {
            org_id,
            domain: DEFAULT_PROVISIONING_DOMAIN.to_string(),
            read_only: false,
            actor,
            acting_as,
        }
    };
    if access_blocked(state, None, org_id)
        .await
        .map_err(|e| internal("checking the organization", e.message().to_string()))?
    {
        return Err(ScimError::forbidden("this organization is suspended").into());
    }
    Ok(caller)
}
