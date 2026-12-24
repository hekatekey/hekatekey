//! Organization invitations: an invite, by email, to join one organization
//! with a role, redeemed with a single-use token.
//!
//! **The token is never stored.** [`generate_invitation_token`] returns 32
//! random bytes as hex — that plaintext is handed to the inviter exactly
//! once (to share as a link) — and only [`hash_invitation_token`]'s SHA-256
//! of it reaches storage. A fast hash is enough here, unlike a password:
//! the token carries 256 bits of entropy, so there is nothing to brute
//! force, and a lookup by hash has to be a plain indexed equality match.
//!
//! **Lifecycle.** An invitation is created pending; it ends accepted (the
//! invitee joined), revoked (an admin cancelled it) or expired (its
//! `expires_at` passed). Only the first two are stored transitions;
//! expiry is derived from the clock by [`invitation_state`], so an
//! invitation never needs a sweeper to become unusable. A store's
//! [`InvitationStore::mark_invitation_accepted`] must refuse anything not
//! pending at the moment it runs — that single conditional update is what
//! makes a token single-use under concurrent redemption.

use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use hekatekey_core::Error;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::role::Role;

/// How long an invitation stays redeemable unless a host picks otherwise.
pub const DEFAULT_INVITATION_TTL_DAYS: i64 = 7;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invitation {
    pub invitation_id: Uuid,
    pub org_id: Uuid,
    /// The address the invitation was sent to. Redeeming it creates (or
    /// joins) the account with this email — never a different one.
    pub email: String,
    pub role: Role,
    pub invited_by: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub accepted_at: Option<DateTime<Utc>>,
    pub revoked_at: Option<DateTime<Utc>>,
}

/// Where an invitation is in its lifecycle as of a given instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvitationState {
    Pending,
    Accepted,
    Revoked,
    Expired,
}

impl InvitationState {
    pub fn as_str(&self) -> &'static str {
        match self {
            InvitationState::Pending => "pending",
            InvitationState::Accepted => "accepted",
            InvitationState::Revoked => "revoked",
            InvitationState::Expired => "expired",
        }
    }
}

/// The state of `invitation` as of `now`. Accepted and revoked are final
/// and win over expiry; an untouched invitation past `expires_at` is
/// expired.
pub fn invitation_state(invitation: &Invitation, now: DateTime<Utc>) -> InvitationState {
    if invitation.accepted_at.is_some() {
        InvitationState::Accepted
    } else if invitation.revoked_at.is_some() {
        InvitationState::Revoked
    } else if invitation.expires_at <= now {
        InvitationState::Expired
    } else {
        InvitationState::Pending
    }
}

/// A fresh redemption token: 32 bytes from the operating system's CSPRNG,
/// as 64 lowercase hex characters (URL-safe as is).
pub fn generate_invitation_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    to_hex(&bytes)
}

/// What storage keeps for `token`: its SHA-256, as hex.
pub fn hash_invitation_token(token: &str) -> String {
    to_hex(&Sha256::digest(token.as_bytes()))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An invitation grants Admin, Member or Viewer. Owner is reached only by
/// an explicit ownership transfer (see [`crate::rules`]), and SuperAdmin is
/// a platform role, never an organization membership.
pub fn validate_invitation_role(role: Role) -> Result<(), Error> {
    match role {
        Role::Admin | Role::Member | Role::Viewer => Ok(()),
        Role::Owner | Role::SuperAdmin => Err(Error::bad_request(format!(
            "an invitation cannot grant the {} role",
            role.as_str()
        ))),
    }
}

/// What a host needs to implement to back invitations with its own
/// storage. Every method is scoped: the organization-facing ones take the
/// `org_id` they act within and must filter by it, so one organization's
/// admin can never read or revoke another organization's invitations by
/// guessing an id.
#[async_trait]
pub trait InvitationStore: Send + Sync {
    /// Record a pending invitation. `token_hash` must be the output of
    /// [`hash_invitation_token`]; this trait never sees the plaintext.
    async fn create_invitation(
        &self,
        org_id: Uuid,
        email: &str,
        role: Role,
        invited_by: Uuid,
        token_hash: &str,
        ttl: Duration,
    ) -> Result<Invitation, Error>;

    /// The invitation with this token hash, whatever its state (a caller
    /// runs [`invitation_state`] to decide what to do with it). Errors with
    /// [`Error::NotFound`] when no invitation matches.
    async fn get_invitation_by_token_hash(&self, token_hash: &str) -> Result<Invitation, Error>;

    /// The organization's invitations that were neither accepted nor
    /// revoked, oldest first — expired ones included, so an admin can see
    /// and resend them.
    async fn list_open_invitations(&self, org_id: Uuid) -> Result<Vec<Invitation>, Error>;

    /// Revoke an open invitation of `org_id`. Errors with
    /// [`Error::NotFound`] when it does not exist in that
    /// organization or is already accepted or revoked.
    async fn revoke_invitation(&self, org_id: Uuid, invitation_id: Uuid) -> Result<(), Error>;

    /// Mark the invitation accepted if, and only if, it is still pending
    /// right now (not accepted, not revoked, not expired) — one conditional
    /// update, so two concurrent redemptions cannot both succeed. Returns
    /// whether it was marked.
    async fn mark_invitation_accepted(&self, invitation_id: Uuid) -> Result<bool, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(
        accepted: bool,
        revoked: bool,
        expires_in: Duration,
        now: DateTime<Utc>,
    ) -> Invitation {
        Invitation {
            invitation_id: Uuid::nil(),
            org_id: Uuid::nil(),
            email: "ada@example.com".to_string(),
            role: Role::Member,
            invited_by: Uuid::nil(),
            created_at: now,
            expires_at: now + expires_in,
            accepted_at: accepted.then_some(now),
            revoked_at: revoked.then_some(now),
        }
    }

    #[test]
    fn state_follows_acceptance_revocation_and_the_clock() {
        let now = Utc::now();
        let day = Duration::days(1);
        assert_eq!(
            invitation_state(&sample(false, false, day, now), now),
            InvitationState::Pending
        );
        assert_eq!(
            invitation_state(&sample(false, false, -day, now), now),
            InvitationState::Expired
        );
        assert_eq!(
            invitation_state(&sample(true, false, -day, now), now),
            InvitationState::Accepted
        );
        assert_eq!(
            invitation_state(&sample(false, true, day, now), now),
            InvitationState::Revoked
        );
    }

    #[test]
    fn tokens_are_random_hex_and_hash_deterministically() {
        let first = generate_invitation_token();
        let second = generate_invitation_token();
        assert_eq!(first.len(), 64);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(first, second);
        assert_eq!(hash_invitation_token(&first), hash_invitation_token(&first));
        assert_ne!(hash_invitation_token(&first), first);
        assert_eq!(
            hash_invitation_token("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn invitations_cannot_grant_owner_or_super_admin() {
        assert!(validate_invitation_role(Role::Admin).is_ok());
        assert!(validate_invitation_role(Role::Member).is_ok());
        assert!(validate_invitation_role(Role::Viewer).is_ok());
        assert!(validate_invitation_role(Role::Owner).is_err());
        assert!(validate_invitation_role(Role::SuperAdmin).is_err());
    }
}
