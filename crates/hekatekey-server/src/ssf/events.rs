//! What the rest of the server calls when something a receiver should hear
//! about happens. Each helper builds the right
//! [`SecurityEvent`](hekatekey_identity::security_event::SecurityEvent) —
//! kind, subject, the organizations allowed to learn about it, who
//! initiated it — and emits it through
//! [`HekatekeyState::emit_security_event`], which never fails the caller's
//! request (a failure is logged).
//!
//! | Trigger | Event |
//! |---|---|
//! | Sign-out, a session ended by its user or an administrator, suspension, removal, password change or reset (other sessions), account disabled, organization suspended | CAEP `session-revoked` |
//! | Refresh-token reuse detected (the token family is revoked) | CAEP `session-revoked` (initiated by policy) |
//! | Sign-in completed | CAEP `session-established` |
//! | Password changed or reset; TOTP enrolled or removed | CAEP `credential-change` |
//! | TOTP enrolled or removed | CAEP `assurance-level-change` (NIST-AAL 1 ⇄ 2) |
//! | Member role changed (also ownership transfer) | CAEP `token-claims-change` (`role`) |
//! | Account disabled by an operator; membership suspended | RISC `account-disabled` |
//! | Account re-enabled; membership reactivated | RISC `account-enabled` |
//! | Member removed from, or left, an organization | RISC `account-purged` (for that organization's receivers) |
//! | SCIM: member deactivated | RISC `account-disabled` + CAEP `session-revoked` (that organization) |
//! | SCIM: member reactivated | RISC `account-enabled` |
//! | SCIM: member deleted (and the account, when the organization owned it) | RISC `account-purged` (+ CAEP `session-revoked` when the account remains) |
//! | SCIM: password set | CAEP `credential-change` + `session-revoked` (every session) |
//! | SCIM: role changed | CAEP `token-claims-change` |
//! | SCIM: the account's email changed | RISC `identifier-changed` |
//! | Agent kill switch | CAEP `session-revoked` + RISC `account-disabled` (subject: the agent) |
//! | Agent's sponsor disabled, suspended, deactivated or removed | the same (subject: each of their active agents); RISC `account-enabled` when the sponsor may act again |
//! | Agent's sponsor deleted with the account (SCIM) | CAEP `session-revoked` + RISC `account-purged` (subject: each of their agents) |
//! | Agent's client deleted | CAEP `session-revoked` + RISC `account-purged` (subject: the agent) |
//! | A refresh token revoked (RFC 7009); an access token revoked with tokens exchanged from it | CAEP `session-revoked` (the grant, named by its session reference) |

use chrono::Utc;
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::agent::Agent;
use hekatekey_identity::role::Role;
use hekatekey_identity::security_event::{
    AccountDisabledReason, CredentialChangeType, CredentialType, EventSubject, InitiatingEntity,
    SecurityEvent, SecurityEventKind,
};
use hekatekey_identity::session::Session;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::auth::token_routes::member_in_good_standing;
use crate::state::HekatekeyState;

/// Which organizations' receivers may learn about an account-level event.
#[derive(Clone, Debug)]
pub enum Audience {
    /// Every organization the account belongs to (a password, an account
    /// state: global to the account).
    AllOrganizations,
    /// Exactly one.
    Organization(Uuid),
}

async fn account(state: &HekatekeyState, user_id: Uuid) -> Option<EventSubject> {
    match state.orgs.get_user(user_id).await {
        Ok(user) => Some(EventSubject::user(user.user_id, user.email.as_deref())),
        Err(e) => {
            tracing::warn!(error = %e, %user_id, "security event: account not found");
            None
        }
    }
}

async fn organizations(state: &HekatekeyState, user_id: Uuid, audience: &Audience) -> Vec<Uuid> {
    match audience {
        Audience::Organization(org_id) => vec![*org_id],
        Audience::AllOrganizations => match state.orgs.list_organizations_for_user(user_id).await {
            Ok(orgs) => orgs.into_iter().map(|org| org.org_id).collect(),
            Err(e) => {
                tracing::warn!(error = %e, %user_id, "security event: organizations not found");
                Vec::new()
            }
        },
    }
}

/// An account-level event about `user_id`.
async fn about_account(
    state: &HekatekeyState,
    user_id: Uuid,
    audience: Audience,
    kind: SecurityEventKind,
    initiator: InitiatingEntity,
    reason: &str,
) {
    let Some(mut subject) = account(state, user_id).await else {
        return;
    };
    if let Audience::Organization(org_id) = audience {
        subject = subject.in_org(org_id);
    }
    let orgs = organizations(state, user_id, &audience).await;
    state
        .emit_security_event(
            SecurityEvent::new(kind, subject, orgs)
                .initiated_by(initiator)
                .reason_admin("en", reason),
        )
        .await;
}

/// One session ended.
pub async fn session_revoked(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Uuid,
    initiator: InitiatingEntity,
    reason: &str,
) {
    // Back-channel logout for the RPs of the ended session(s).
    crate::logout::wake(state);
    let Some(subject) = account(state, user_id).await else {
        return;
    };
    let subject = subject
        .with_session_ref(session_ref(session_id))
        .in_org(org_id);
    state
        .emit_security_event(
            SecurityEvent::new(SecurityEventKind::SessionRevoked, subject, vec![org_id])
                .initiated_by(initiator)
                .reason_admin("en", reason),
        )
        .await;
}

/// [`session_revoked`] for a stored session.
pub async fn session_row_revoked(
    state: &HekatekeyState,
    session: &Session,
    initiator: InitiatingEntity,
    reason: &str,
) {
    session_revoked(
        state,
        session.user_id,
        session.org_id,
        session.session_id,
        initiator,
        reason,
    )
    .await;
}

/// Every session of an account ended — in one organization, or in all.
pub async fn sessions_revoked(
    state: &HekatekeyState,
    user_id: Uuid,
    audience: Audience,
    initiator: InitiatingEntity,
    reason: &str,
) {
    crate::logout::wake(state);
    about_account(
        state,
        user_id,
        audience,
        SecurityEventKind::SessionRevoked,
        initiator,
        reason,
    )
    .await;
}

/// Every session in an organization ended (the organization was
/// suspended). The subject is the organization itself.
pub async fn organization_sessions_revoked(state: &HekatekeyState, org_id: Uuid, reason: &str) {
    crate::logout::wake(state);
    state
        .emit_security_event(
            SecurityEvent::new(
                SecurityEventKind::SessionRevoked,
                EventSubject::organization(org_id),
                vec![org_id],
            )
            .initiated_by(InitiatingEntity::Admin)
            .reason_admin("en", reason),
        )
        .await;
}

/// A refresh-token family was revoked because a used token was presented
/// again — the grant (and every access token of it) is gone.
pub async fn refresh_reuse_detected(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Uuid,
) {
    let Some(subject) = account(state, user_id).await else {
        return;
    };
    let subject = subject
        .with_session_ref(session_ref(session_id))
        .in_org(org_id);
    state
        .emit_security_event(
            SecurityEvent::new(SecurityEventKind::SessionRevoked, subject, vec![org_id])
                .initiated_by(InitiatingEntity::Policy)
                .reason_admin(
                    "en",
                    "Refresh token reuse detected: the token family was revoked",
                ),
        )
        .await;
}

/// A session started. `second_factor`: the method that completed it, if
/// any (`totp` or `backup_code`).
pub async fn session_established(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Uuid,
    second_factor: Option<&str>,
) {
    let Some(subject) = account(state, user_id).await else {
        return;
    };
    let mut amr = vec!["pwd".to_string()];
    match second_factor {
        Some("totp") => amr.extend(["otp".to_string(), "mfa".to_string()]),
        Some(_) => amr.push("mfa".to_string()),
        None => {}
    }
    let subject = subject
        .with_session_ref(session_ref(session_id))
        .in_org(org_id);
    state
        .emit_security_event(
            SecurityEvent::new(
                SecurityEventKind::SessionEstablished { amr, acr: None },
                subject,
                vec![org_id],
            )
            .initiated_by(InitiatingEntity::User),
        )
        .await;
}

/// A session started with explicit RFC 8176 `amr` and optional `acr`
/// (e.g. passwordless passkey sign-in).
pub async fn session_established_with_amr(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    session_id: Uuid,
    amr: Vec<String>,
    acr: Option<String>,
) {
    let Some(subject) = account(state, user_id).await else {
        return;
    };
    let subject = subject
        .with_session_ref(session_ref(session_id))
        .in_org(org_id);
    state
        .emit_security_event(
            SecurityEvent::new(
                SecurityEventKind::SessionEstablished { amr, acr },
                subject,
                vec![org_id],
            )
            .initiated_by(InitiatingEntity::User),
        )
        .await;
}

/// A credential of the account was created, changed or removed.
pub async fn credential_changed(
    state: &HekatekeyState,
    user_id: Uuid,
    credential_type: CredentialType,
    change_type: CredentialChangeType,
    initiator: InitiatingEntity,
    reason: &str,
) {
    let friendly_name = match credential_type {
        CredentialType::App => Some("Authenticator app".to_string()),
        _ => None,
    };
    about_account(
        state,
        user_id,
        Audience::AllOrganizations,
        SecurityEventKind::CredentialChange {
            credential_type,
            change_type,
            friendly_name,
        },
        initiator,
        reason,
    )
    .await;
}

/// The authenticator assurance the account can reach changed (a second
/// factor was enrolled or removed): NIST AAL1 ⇄ AAL2.
pub async fn assurance_changed(state: &HekatekeyState, user_id: Uuid, previous: u8, current: u8) {
    about_account(
        state,
        user_id,
        Audience::AllOrganizations,
        SecurityEventKind::nist_aal_change(previous, current),
        InitiatingEntity::User,
        if current > previous {
            "A second factor was enrolled"
        } else {
            "The second factor was removed"
        },
    )
    .await;
}

/// A member's role in `org_id` changed: tokens carry a different `role`.
pub async fn role_changed(
    state: &HekatekeyState,
    user_id: Uuid,
    org_id: Uuid,
    role: Role,
    initiator: InitiatingEntity,
) {
    let mut claims = Map::new();
    claims.insert("role".into(), Value::from(role.as_str()));
    about_account(
        state,
        user_id,
        Audience::Organization(org_id),
        SecurityEventKind::TokenClaimsChange { claims },
        initiator,
        "The member's role changed",
    )
    .await;
}

/// The active agents `user_id` sponsors in `org_id`.
pub async fn sponsored_agents(state: &HekatekeyState, user_id: Uuid, org_id: Uuid) -> Vec<Agent> {
    let now = Utc::now();
    match state.agents.list_agents(org_id).await {
        Ok(agents) => agents
            .into_iter()
            .filter(|agent| agent.sponsor_user_id == user_id && agent.is_active(now))
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, %user_id, "security event: agents not found");
            Vec::new()
        }
    }
}

/// An agent works only while its sponsor is a member in good standing:
/// when `user_id` no longer is, their agents stopped too.
async fn sponsor_stopped(
    state: &HekatekeyState,
    user_id: Uuid,
    orgs: &[Uuid],
    initiator: InitiatingEntity,
) {
    for org_id in orgs {
        for agent in sponsored_agents(state, user_id, *org_id).await {
            agent_stopped(
                state,
                agent.agent_id,
                *org_id,
                false,
                initiator,
                "The agent's sponsor is no longer an active member",
            )
            .await;
        }
    }
}

/// The agents of `user_id` work again, where the user is a member in good
/// standing.
async fn sponsor_restored(state: &HekatekeyState, user_id: Uuid, orgs: &[Uuid]) {
    for org_id in orgs {
        match member_in_good_standing(state, *org_id, user_id).await {
            Ok(Some(_)) => {}
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = ?e, %user_id, "security event: standing not found");
                continue;
            }
        }
        for agent in sponsored_agents(state, user_id, *org_id).await {
            state
                .emit_security_event(
                    SecurityEvent::new(
                        SecurityEventKind::AccountEnabled,
                        EventSubject::agent(agent.agent_id).in_org(*org_id),
                        vec![*org_id],
                    )
                    .initiated_by(InitiatingEntity::Admin)
                    .reason_admin("en", "The agent's sponsor is an active member again"),
                )
                .await;
        }
    }
}

/// The account may no longer act (everywhere, or in one organization), nor
/// may the agents it sponsors there.
pub async fn account_disabled(
    state: &HekatekeyState,
    user_id: Uuid,
    audience: Audience,
    reason: &str,
) {
    let orgs = organizations(state, user_id, &audience).await;
    about_account(
        state,
        user_id,
        audience,
        SecurityEventKind::AccountDisabled { reason: None },
        InitiatingEntity::Admin,
        reason,
    )
    .await;
    sponsor_stopped(state, user_id, &orgs, InitiatingEntity::Admin).await;
}

/// The account may act again, and so may the agents it sponsors.
pub async fn account_enabled(
    state: &HekatekeyState,
    user_id: Uuid,
    audience: Audience,
    reason: &str,
) {
    let orgs = organizations(state, user_id, &audience).await;
    about_account(
        state,
        user_id,
        audience,
        SecurityEventKind::AccountEnabled,
        InitiatingEntity::Admin,
        reason,
    )
    .await;
    sponsor_restored(state, user_id, &orgs).await;
}

/// A member about to be removed, read before the removal: that deletes an
/// account left without an email and an organization, and its agents.
pub struct LeavingMember {
    user_id: Uuid,
    org_id: Uuid,
    subject: Option<EventSubject>,
    agents: Vec<Agent>,
}

impl LeavingMember {
    pub async fn read(state: &HekatekeyState, user_id: Uuid, org_id: Uuid) -> Self {
        Self {
            user_id,
            org_id,
            subject: account(state, user_id).await,
            agents: sponsored_agents(state, user_id, org_id).await,
        }
    }

    /// Announce that the member was removed (or left), and their sessions in
    /// the organization with them.
    pub async fn removed(self, state: &HekatekeyState, initiator: InitiatingEntity, reason: &str) {
        crate::logout::wake(state);
        let Some(subject) = self.subject else { return };
        for kind in [
            SecurityEventKind::SessionRevoked,
            SecurityEventKind::AccountPurged,
        ] {
            state
                .emit_security_event(
                    SecurityEvent::new(
                        kind,
                        subject.clone().in_org(self.org_id),
                        vec![self.org_id],
                    )
                    .initiated_by(initiator)
                    .reason_admin("en", reason),
                )
                .await;
        }
        let deleted = matches!(
            state.orgs.get_user(self.user_id).await,
            Err(e) if e.is_not_found()
        );
        for agent in self.agents {
            agent_stopped(
                state,
                agent.agent_id,
                self.org_id,
                deleted,
                initiator,
                if deleted {
                    "The agent's sponsor was deleted"
                } else {
                    "The agent's sponsor is no longer an active member"
                },
            )
            .await;
        }
    }
}

/// The account's email — the identifier receivers may know it by —
/// changed from `old_email` to `new_email`. The subject names the old one;
/// every organization of the account is told. A first email replaces no
/// identifier, so it is no event; a removed one has no new value.
pub async fn identifier_changed(
    state: &HekatekeyState,
    user_id: Uuid,
    old_email: Option<&str>,
    new_email: Option<&str>,
    initiator: InitiatingEntity,
    reason: &str,
) {
    if old_email.is_none() {
        return;
    }
    let orgs = organizations(state, user_id, &Audience::AllOrganizations).await;
    state
        .emit_security_event(
            SecurityEvent::new(
                SecurityEventKind::IdentifierChanged {
                    new_value: new_email.map(str::to_string),
                },
                EventSubject::user(user_id, old_email),
                orgs,
            )
            .initiated_by(initiator)
            .reason_admin("en", reason),
        )
        .await;
}

/// Events about an agent (see `hekatekey_identity::agent`), for its
/// organization's receivers: every token of the agent (and delegated
/// through it) stopped working, and the agent itself is disabled
/// (`purged`: false — the kill switch) or gone (`purged`: true — its
/// client was deleted).
pub async fn agent_stopped(
    state: &HekatekeyState,
    agent_id: Uuid,
    org_id: Uuid,
    purged: bool,
    initiator: InitiatingEntity,
    reason: &str,
) {
    let subject = EventSubject::agent(agent_id).in_org(org_id);
    let reason = if reason.trim().is_empty() {
        if purged {
            "The agent was deleted"
        } else {
            "The agent was disabled (kill switch)"
        }
    } else {
        reason
    };
    for kind in [
        SecurityEventKind::SessionRevoked,
        if purged {
            SecurityEventKind::AccountPurged
        } else {
            SecurityEventKind::AccountDisabled {
                reason: None::<AccountDisabledReason>,
            }
        },
    ] {
        state
            .emit_security_event(
                SecurityEvent::new(kind, subject.clone(), vec![org_id])
                    .initiated_by(initiator)
                    .reason_admin("en", reason),
            )
            .await;
    }
}

/// An access token was revoked and the revocation reached tokens exchanged
/// from it (RFC 8693 delegation): the delegated grant is over. Announced
/// as session-revoked for the token's subject — a member (with the session
/// reference of the sign-in the token came from, when it came from one) or
/// an agent.
pub async fn delegated_tokens_revoked(
    state: &HekatekeyState,
    claims: &hekatekey_identity::token::AccessTokenClaims,
) {
    use hekatekey_identity::token::TokenSubjectKind;
    let reason = "Revoked with every token exchanged from it (token exchange, RFC 8693)";
    match claims.kind {
        TokenSubjectKind::User => {
            // `sub` may be a pairwise identifier. The grant names the account.
            let Some(family_id) = crate::auth::token_routes::refresh_family_id(claims) else {
                return;
            };
            let Some(status) = state
                .tokens
                .refresh
                .family_status(family_id)
                .await
                .ok()
                .flatten()
            else {
                return;
            };
            let Some(mut subject) = account(state, status.family.user_id).await else {
                return;
            };
            subject = subject.with_session_ref(session_ref(status.family.session_id));
            state
                .emit_security_event(
                    SecurityEvent::new(
                        SecurityEventKind::SessionRevoked,
                        subject.in_org(claims.org_id),
                        vec![claims.org_id],
                    )
                    .initiated_by(InitiatingEntity::User)
                    .reason_admin("en", reason),
                )
                .await;
        }
        TokenSubjectKind::Agent => {
            let Some(subject_id) = claims.subject_uuid() else {
                return;
            };
            state
                .emit_security_event(
                    SecurityEvent::new(
                        SecurityEventKind::SessionRevoked,
                        EventSubject::agent(subject_id).in_org(claims.org_id),
                        vec![claims.org_id],
                    )
                    .initiated_by(InitiatingEntity::User)
                    .reason_admin("en", reason),
                )
                .await;
        }
        TokenSubjectKind::Client => {}
    }
}
