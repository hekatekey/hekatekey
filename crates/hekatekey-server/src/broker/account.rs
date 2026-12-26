//! Which account an upstream identity signs in to, and what follows the
//! sign-in: the same rules for OpenID Connect and SAML providers.

use std::sync::Arc;

use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    resolve_broker_identity, AccountResolution, AccountResolutionPolicy, BrokerError,
    ExistingUserMatch, FederatedIdentityLink, FederatedIdentityStore, VerifiedUpstreamIdentity,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStoreError, UserWrite};
use serde_json::{json, Map};
use uuid::Uuid;

use crate::auth::login_hardening::{self, ClientContext};
use crate::auth::sign_in_name;
use crate::oauth::interaction::{self, Authenticated, Interaction};
use crate::ui::required_action::RequiredAction;
use crate::{internal_error, ApiError, HekatekeyState};

/// The provisioning domain of what providers write: they use no
/// `externalId`, and disturb nobody else's.
const DOMAIN: &str = "broker";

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
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    Oidc,
    Saml,
}

/// The account signed in to, and how it was found (for the audit log).
pub(crate) struct Resolved {
    pub user_id: Uuid,
    pub link_id: Uuid,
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
    ) -> Result<Option<FederatedIdentityLink>, ApiError> {
        self.links(state)
            .find_by_subject(self.provider_id, subject)
            .await
            .map_err(|e| internal_error("looking up a federated identity", e))
    }

    /// The link of `identity`, found by what it was known by before if need
    /// be.
    async fn link_of(
        &self,
        state: &HekatekeyState,
        identity: &VerifiedUpstreamIdentity,
    ) -> Result<Option<FederatedIdentityLink>, ApiError> {
        let subject = &identity.subject;
        let linked = self.linked(state, subject).await?;
        let Some(former) = identity
            .former_subject
            .as_deref()
            .filter(|_| linked.is_none())
        else {
            return Ok(linked);
        };
        self.links(state)
            .rename_subject(self.provider_id, former, subject)
            .await
            .map_err(|e| internal_error("renaming a federated identity", e))?;
        // Another sign-in may have been the one to rename it.
        self.linked(state, subject).await
    }

    async fn link(
        &self,
        state: &HekatekeyState,
        user_id: Uuid,
        subject: &str,
        email: Option<&str>,
    ) -> Result<FederatedIdentityLink, ApiError> {
        self.links(state)
            .link(user_id, self.org_id, self.provider_id, subject, email)
            .await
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

/// Whether `name` is the user name of a client's service account.
async fn is_service_account_name(
    state: &HekatekeyState,
    org_id: Uuid,
    name: &str,
) -> Result<bool, ApiError> {
    let Some(keycloak) = &state.storage.keycloak else {
        return Ok(false);
    };
    let accounts = keycloak.service_accounts(org_id).await;
    let accounts = accounts.map_err(|e| internal_error("listing service accounts", e))?;
    let name = name.to_lowercase();
    Ok(accounts.iter().any(|account| account.username == name))
}

/// Create a member known by `username`, or, when that is missing or
/// somebody's, by the provider and the subject.
async fn create_named(
    state: &HekatekeyState,
    voucher: &Voucher<'_>,
    username: Option<String>,
    display_name: Option<String>,
    subject: &str,
) -> Result<Uuid, Refusal> {
    let unique = format!("{}.{subject}", voucher.alias);
    let mut document = Map::new();
    if let Some(name) = &display_name {
        document.insert("displayName".into(), json!(name));
    }
    for user_name in username.into_iter().chain([unique]) {
        let user_name = user_name.trim().to_string();
        let Some(user_name_key) = user_name_key(&user_name) else {
            continue;
        };
        if is_service_account_name(state, voucher.org_id, &user_name).await? {
            continue;
        }
        let write = UserWrite {
            user_name,
            user_name_key,
            document: document.clone(),
            domain: DOMAIN.into(),
            external_id: None,
            role: None,
            active: None,
            password_hash: None,
            keep_passwords: 0,
            account_email: AccountEmail::Set(None),
            account_display_name: display_name.clone(),
        };
        let created = state.storage.scim.create_user(voucher.org_id, &write).await;
        match created {
            Ok(created) => return Ok(created.user_id),
            Err(ScimStoreError::Uniqueness(_)) => {}
            Err(e) => return Err(internal_error("provisioning a user", e).into()),
        }
    }
    Err(refuse(
        "user_name_taken",
        StatusCode::CONFLICT,
        "another member has this user name",
    ))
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
    let linked = voucher.link_of(state, identity).await?;
    let same_email = match identity.email.as_deref() {
        Some(email) if linked.is_none() => account_with_email(state, org_id, email).await?,
        _ => None,
    };
    let account = linked.as_ref().map(|link| link.account_id);
    let resolution = resolve_broker_identity(account, same_email, identity, voucher.policy)
        .map_err(|e| {
            let status = match e {
                BrokerError::MissingEmail => StatusCode::BAD_REQUEST,
                _ => StatusCode::FORBIDDEN,
            };
            refuse("account_resolution_refused", status, e.to_string())
        })?;
    use AuditEventType::{BrokerIdentityLinked, BrokerUserProvisioned};
    let (link, how, event) = match resolution {
        AccountResolution::ExistingLinked { user_id } => {
            let link = linked.filter(|link| link.account_id == user_id);
            let link = link.ok_or_else(|| internal_error("resolving an account", "no link"))?;
            (link, "existing_link", None)
        }
        AccountResolution::LinkExistingUser { user_id } => {
            crate::auth::admin_routes::refuse_disabled_account(state, user_id).await?;
            let link = voucher
                .link(state, user_id, &identity.subject, identity.email.as_deref())
                .await?;
            (link, "linked_by_verified_email", Some(BrokerIdentityLinked))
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
            let link = voucher
                .link(state, user_id, &identity.subject, Some(&email))
                .await?;
            (link, "jit_provisioned", Some(BrokerUserProvisioned))
        }
        AccountResolution::ProvisionNamedUser {
            username,
            display_name,
        } => {
            let subject = &identity.subject;
            let user_id = create_named(state, voucher, username, display_name, subject).await?;
            let link = voucher.link(state, user_id, subject, None).await?;
            if link.account_id == user_id {
                (link, "jit_provisioned", Some(BrokerUserProvisioned))
            } else {
                // Another sign-in of the same person was first.
                let deleted = state.storage.scim.delete_user(org_id, user_id).await;
                deleted.map_err(|e| internal_error("deleting a duplicate user", e))?;
                (link, "existing_link", None)
            }
        }
    };
    let resolved = Resolved {
        user_id: link.account_id,
        link_id: link.id,
        how,
        provisioned: event == Some(BrokerUserProvisioned),
    };
    if let Some(event) = event {
        voucher.record(state, ctx, event, resolved.user_id).await;
    }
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
    if request.prompt.login || RequiredAction::requested(request).is_some() {
        return Some(now);
    }
    // An age before all time asks for nothing.
    Duration::try_seconds(request.max_age?).and_then(|age| now.checked_sub_signed(age))
}

/// Record in `interaction` that session `session_id` signed `user_id` in.
pub(crate) async fn authenticate(
    state: &HekatekeyState,
    interaction: &mut Interaction,
    org_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    auth_time: DateTime<Utc>,
    amr: Vec<String>,
) -> Result<(), ApiError> {
    interaction.state.authenticated = Some(Authenticated {
        user_id,
        auth_time,
        amr,
        federated_org: Some(org_id),
    });
    interaction.state.organization_id = Some(org_id);
    interaction.state.session_id = Some(session_id);
    interaction.state.pending_second_factor = None;
    interaction::save(state, interaction).await
}
