//! Which account an upstream identity signs in to, and what follows the
//! sign-in: the same rules for OpenID Connect and SAML providers.

use std::sync::Arc;

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    resolve_broker_identity, AccountResolution, AccountResolutionPolicy, BrokerError,
    ExistingUserMatch, FederatedIdentityStore, VerifiedUpstreamIdentity,
};
use hekatekey_identity::role::{MemberStatus, Role};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::auth::evidence::Evidence;
use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::required_actions;
use crate::auth::routes::{NewSession, SignedIn};
use crate::auth::sign_in_name;
use crate::oauth::interaction::{self, Authenticated, Interaction};
use crate::ui::required_action;
use crate::{internal_error, ApiError, HekatekeyState};

/// The provider that vouches for an identity.
#[derive(Clone, Copy)]
pub(crate) struct Voucher<'a> {
    pub org_id: Uuid,
    pub provider_id: Uuid,
    pub alias: &'a str,
    /// The OpenID Connect issuer, or the SAML entity id.
    pub issuer: &'a str,
    pub protocol: Protocol,
    pub policy: AccountResolutionPolicy,
}

/// The two protocols keep their links apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Oidc,
    Saml,
}

/// The account signed in to, and how it was found (for the audit log).
pub(crate) struct Resolved {
    pub user_id: Uuid,
    pub how: &'static str,
    pub provisioned: bool,
}

/// No sign-in. `reason` is for the audit log, `error` for the browser.
pub(crate) struct Refusal {
    pub reason: String,
    pub error: ApiError,
}

impl Refusal {
    pub fn new(reason: impl Into<String>, error: ApiError) -> Self {
        Refusal {
            reason: reason.into(),
            error,
        }
    }
}

impl From<ApiError> for Refusal {
    fn from(error: ApiError) -> Self {
        Refusal::new(error.message().to_string(), error)
    }
}

fn refuse(reason: &'static str, status: StatusCode, message: impl Into<String>) -> Refusal {
    Refusal::new(reason, ApiError::new(status, message))
}

impl Voucher<'_> {
    fn links<'s>(&self, state: &'s HekatekeyState) -> &'s Arc<dyn FederatedIdentityStore> {
        match self.protocol {
            Protocol::Oidc => &state.storage.broker_identities,
            Protocol::Saml => &state.storage.saml_identities,
        }
    }

    async fn linked(
        &self,
        state: &HekatekeyState,
        subject: &str,
    ) -> Result<Option<Uuid>, ApiError> {
        self.links(state)
            .find_by_subject(self.provider_id, subject)
            .await
            .map(|link| link.map(|l| l.account_id))
            .map_err(|e| internal_error("looking up a federated identity", e))
    }

    async fn link(
        &self,
        state: &HekatekeyState,
        user_id: Uuid,
        subject: &str,
        email: Option<&str>,
    ) -> Result<Uuid, ApiError> {
        self.links(state)
            .link(user_id, self.org_id, self.provider_id, subject, email)
            .await
            .map(|link| link.account_id)
            .map_err(|e| internal_error("linking a federated identity", e))
    }

    async fn record(
        &self,
        state: &HekatekeyState,
        ctx: &ClientContext,
        event: AuditEventType,
        user_id: Uuid,
    ) {
        login_hardening::record(
            state,
            ctx.event(event)
                .org(self.org_id)
                .actor_user(user_id)
                .target_user(user_id)
                .metadata(json!({
                    "providerId": self.provider_id,
                    "alias": self.alias,
                    "issuer": self.issuer,
                })),
        )
        .await;
    }
}

/// The account that has `email`, whatever organization it is in.
async fn account_with_email(
    state: &HekatekeyState,
    org_id: Uuid,
    email: &str,
) -> Result<Option<ExistingUserMatch>, ApiError> {
    let user_id = match state.orgs.get_user_by_email(email).await {
        Ok(user) => user.user_id,
        Err(e) if e.is_not_found() => return Ok(None),
        Err(e) => return Err(internal_error("looking up a user by email", e)),
    };
    Ok(Some(ExistingUserMatch {
        user_id,
        is_member_of_org: is_active_member(state, org_id, user_id).await,
        is_platform_operator: state
            .storage
            .admin
            .is_platform_admin(user_id)
            .await
            .map_err(|e| internal_error("checking platform operator", e))?,
    }))
}

async fn is_active_member(state: &HekatekeyState, org_id: Uuid, user_id: Uuid) -> bool {
    state
        .orgs
        .get_membership(org_id, user_id)
        .await
        .is_ok_and(|membership| membership.status == MemberStatus::Active)
}

/// Find the account of `identity`, or link or create one as the provider's
/// policy allows, and check that it may sign in.
pub(crate) async fn resolve(
    state: &HekatekeyState,
    ctx: &ClientContext,
    voucher: &Voucher<'_>,
    identity: &VerifiedUpstreamIdentity,
) -> Result<Resolved, Refusal> {
    let org_id = voucher.org_id;
    let linked = voucher.linked(state, &identity.subject).await?;
    let same_email = match identity.email.as_deref() {
        Some(email) if linked.is_none() => account_with_email(state, org_id, email).await?,
        _ => None,
    };
    let resolution = resolve_broker_identity(linked, same_email, identity, voucher.policy)
        .map_err(|e| {
            let status = match e {
                BrokerError::MissingEmail => StatusCode::BAD_REQUEST,
                _ => StatusCode::FORBIDDEN,
            };
            refuse("account_resolution_refused", status, e.to_string())
        })?;
    let resolved = match resolution {
        AccountResolution::ExistingLinked { user_id } => Resolved {
            user_id,
            how: "existing_link",
            provisioned: false,
        },
        AccountResolution::LinkExistingUser { user_id } => {
            crate::auth::admin_routes::refuse_disabled_account(state, user_id).await?;
            let user_id = voucher
                .link(state, user_id, &identity.subject, identity.email.as_deref())
                .await?;
            voucher
                .record(state, ctx, AuditEventType::BrokerIdentityLinked, user_id)
                .await;
            Resolved {
                user_id,
                how: "linked_by_verified_email",
                provisioned: false,
            }
        }
        AccountResolution::ProvisionNewUser {
            email,
            display_name,
        } => {
            // The account's email stays unverified: only this organization's
            // identity provider vouches for it, and every client would see it.
            if sign_in_name::taken_by_a_member(state, org_id, &email).await? {
                return Err(refuse(
                    "email_is_a_user_name",
                    StatusCode::CONFLICT,
                    "this email is another member's user name in this organization",
                ));
            }
            let user_id = state
                .orgs
                .upsert_user(Uuid::now_v7(), Some(&email), display_name.as_deref())
                .await
                .map_err(|e| internal_error("provisioning a user", e))?
                .user_id;
            state
                .orgs
                .add_member(org_id, user_id, Role::Member, MemberStatus::Active)
                .await
                .map_err(|e| internal_error("adding a provisioned user", e))?;
            let user_id = voucher
                .link(state, user_id, &identity.subject, Some(&email))
                .await?;
            voucher
                .record(state, ctx, AuditEventType::BrokerUserProvisioned, user_id)
                .await;
            Resolved {
                user_id,
                how: "jit_provisioned",
                provisioned: true,
            }
        }
    };
    if !is_active_member(state, org_id, resolved.user_id).await
        || crate::auth::admin_routes::access_blocked(state, Some(resolved.user_id), org_id).await?
    {
        return Err(refuse(
            "account_blocked",
            StatusCode::FORBIDDEN,
            "this account or organization is suspended or disabled",
        ));
    }
    // `IdentityBrokerService.validateUser`: a lockout holds here too.
    if login_hardening::is_locked_at(state, resolved.user_id, org_id, ctx).await? {
        return Err(refuse(
            "locked",
            StatusCode::FORBIDDEN,
            "this account cannot sign in to this organization now",
        ));
    }
    Ok(resolved)
}

/// Whether a sign-in through `org_id`'s provider can continue `interaction`:
/// not one that allows no page (`prompt=none`, a passive SAML request), nor
/// a SAML sign-in to another organization.
pub(crate) fn can_continue(interaction: &Interaction, org_id: Uuid) -> bool {
    let request = &interaction.state.request;
    !request.prompt.none && request.saml.as_ref().is_none_or(|s| s.org_id == org_id)
}

/// Since when the user must have been authenticated for `interaction`, if its
/// request does not take any earlier sign-in: `prompt=login`, `max_age`, a
/// service provider's `ForceAuthn`, or an action that wants a recent one.
pub(crate) fn authenticated_since(
    interaction: &Interaction,
    now: DateTime<Utc>,
) -> Option<DateTime<Utc>> {
    let request = &interaction.state.request;
    if request.prompt.login || required_action::requested(request).is_some() {
        return Some(now);
    }
    // An age before all time asks for nothing.
    Duration::try_seconds(request.max_age?).and_then(|age| now.checked_sub_signed(age))
}

/// Start a session for the user a provider of `org_id` vouched for. `None`
/// while the organization asks something of them first and `interaction` has
/// the pages for it: it starts the session after them. Without one there is
/// nowhere to ask, and the sign-in is refused.
pub(crate) async fn start_session(
    state: &HekatekeyState,
    ctx: &ClientContext,
    org_id: Uuid,
    user_id: Uuid,
    signed_in: &SignedIn,
    interaction: Option<&Interaction>,
) -> Result<Option<NewSession>, ApiError> {
    if interaction.is_some()
        && !required_actions::outstanding(state, org_id, user_id, &signed_in.amr)
            .await?
            .is_empty()
    {
        return Ok(None);
    }
    let started = crate::auth::routes::start_session(state, user_id, org_id, ctx, signed_in);
    started.await.map(Some)
}

/// Record in `interaction` that `user_id` signed in, with the session if it
/// has started.
pub(crate) async fn authenticate(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    org_id: Uuid,
    user_id: Uuid,
    session_id: Option<Uuid>,
    signed_in: SignedIn,
    evidence: Evidence,
) -> Result<(), ApiError> {
    // Whoever was signed in in it before: nothing of theirs is left.
    interaction.state.forget_sign_in();
    interaction.state.authenticated = Some(Authenticated {
        user_id,
        auth_time: signed_in.auth_time,
        amr: signed_in.amr,
        federated_org: Some(org_id),
        evidence: Some(evidence),
    });
    interaction.state.organization_id = Some(org_id);
    interaction.state.session_id = session_id;
    interaction::save(state, interaction).await
}
