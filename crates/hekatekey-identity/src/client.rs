//! Machine-to-machine service accounts (a confidential client using the
//! client-credentials grant): something a backend job, an integration, or
//! a backend service authenticates AS, that is not a human and never logs
//! in through [`crate::credential::Authenticator`].
//!
//! [`Client`] is the record; [`ClientStore`] is the trait boundary a host
//! implements over its own storage (`hekatekey-postgres`'s
//! `PgClientStore` is the reference implementation, over its own table,
//! `hekatekey_clients` — never [`crate::org_store::User`]'s table;
//! a client is not a user, it has no email, no display name, no personal
//! profile at all).
//!
//! # The secret is shown exactly once
//!
//! [`ClientStore::create_client`] and
//! [`ClientStore::rotate_client_secret`] both take an already-hashed secret
//! (produced by [`hash_client_secret`]) — same "the store's signature makes
//! persisting a plaintext a compile error" discipline
//! [`crate::credential::CredentialStore`]'s doc comment describes. The
//! CALLER (a host's service layer, not this trait) is responsible for: (1)
//! generating the plaintext secret (a CSPRNG-random string — this crate
//! does not prescribe a generator, unlike [`crate::session::Session`]'s
//! token, because a client secret's format is more often shaped by what the
//! calling integration's config file/env var expects), (2) hashing it with
//! [`hash_client_secret`] before ever calling this trait, and (3) handing
//! the PLAINTEXT to whoever is provisioning the integration EXACTLY ONCE,
//! at creation/rotation time — after that, only the hash exists anywhere
//! this crate touches, and the plaintext is unrecoverable, by design,
//! identical to a user password.
//!
//! # Revocation vs. rotation
//!
//! [`ClientStore::rotate_client_secret`] replaces the secret (the old
//! plaintext stops verifying, the client itself stays usable with the new
//! one) — the M2M analogue of a password change.
//! [`ClientStore::revoke_client`] kills the client entirely (no secret,
//! old or new, will ever verify again) — the M2M analogue of disabling an
//! account. Neither is reversible through this trait: there is no
//! `unrevoke_client`, the same one-way-door reasoning
//! [`crate::session::Session::revoked_at`]'s doc comment gives for
//! sessions.

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::secret_hash;

/// Longest scope name accepted.
pub const MAX_SCOPE_LEN: usize = 64;

/// Whether `name` is a well-formed scope: 1 to 64 characters, each a
/// lowercase ASCII letter, a digit, or one of `:` `.` `_` `-`.
///
/// Deliberately narrow. A scope travels in a space-separated `scope` claim
/// and form parameter, in a `TEXT[]` column and in JSON settings; nothing in
/// that alphabet needs escaping in any of them, and case folding can never
/// make two different spellings mean the same permission.
pub fn is_valid_scope_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SCOPE_LEN
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b':' | b'.' | b'_' | b'-')
        })
}

/// Why a scope list was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ScopeError {
    #[error("`{0}` is not a valid scope name: use 1 to 64 of a-z, 0-9, `:`, `.`, `_`, `-`")]
    Malformed(String),
    #[error("scope `{0}` is not registered in this deployment's scope catalog")]
    NotInCatalog(String),
}

impl From<ScopeError> for Error {
    fn from(e: ScopeError) -> Self {
        Error::invalid("scopes", e.to_string())
    }
}

/// One permission an API key or token may carry, e.g. `invoices:read`.
///
/// Scopes mean nothing to Hekatekey itself: it validates their spelling,
/// checks them against the deployment's catalog when a key is minted, and
/// carries them into tokens. What a scope allows is decided by the resource
/// server that receives the token.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Scope(String);

impl Scope {
    /// Parse one scope name, strictly (see [`is_valid_scope_name`]).
    pub fn parse(raw: &str) -> Result<Self, ScopeError> {
        if is_valid_scope_name(raw) {
            Ok(Scope(raw.to_string()))
        } else {
            Err(ScopeError::Malformed(raw.to_string()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The scopes one caller holds: a set, so a check cannot depend on order or
/// duplicates, and sorted, so it round-trips storage unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ScopeSet(BTreeSet<Scope>);

impl ScopeSet {
    /// No scopes.
    pub fn empty() -> Self {
        ScopeSet(BTreeSet::new())
    }

    /// Parse a list of names strictly: any malformed name refuses the whole
    /// list, so a typo is reported rather than silently granting less.
    pub fn parse<S: AsRef<str>>(names: &[S]) -> Result<Self, ScopeError> {
        names
            .iter()
            .map(|name| Scope::parse(name.as_ref()))
            .collect::<Result<BTreeSet<_>, _>>()
            .map(ScopeSet)
    }

    /// Build from what the database holds. A malformed stored name (written
    /// by hand, or by a newer build with a wider alphabet) grants nothing:
    /// it is dropped, never read as permission.
    pub fn from_stored<S: AsRef<str>>(stored: &[S]) -> Self {
        ScopeSet(
            stored
                .iter()
                .filter_map(|name| Scope::parse(name.as_ref()).ok())
                .collect(),
        )
    }

    /// Whether this set holds `scope`.
    pub fn allows(&self, scope: &str) -> bool {
        self.0.iter().any(|held| held.as_str() == scope)
    }

    pub fn with(mut self, scope: Scope) -> Self {
        self.0.insert(scope);
        self
    }

    pub fn insert(&mut self, scope: Scope) {
        self.0.insert(scope);
    }

    pub fn iter(&self) -> impl Iterator<Item = &Scope> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether this set grants nothing at all.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The scopes both sets hold.
    pub fn intersect(&self, other: &ScopeSet) -> ScopeSet {
        ScopeSet(self.0.intersection(&other.0).cloned().collect())
    }

    /// Whether every scope here is also in `granted`.
    pub fn is_subset_of(&self, granted: &ScopeSet) -> bool {
        self.0.is_subset(&granted.0)
    }

    /// The storage spelling, sorted.
    pub fn to_stored(&self) -> Vec<String> {
        self.0.iter().map(|scope| scope.0.clone()).collect()
    }
}

impl FromIterator<Scope> for ScopeSet {
    fn from_iter<I: IntoIterator<Item = Scope>>(iter: I) -> Self {
        ScopeSet(iter.into_iter().collect())
    }
}

// Serialized as the sorted list of names — `["billing:read","reports"]` —
// the same spelling the storage column, the API and the settings use.
impl Serialize for ScopeSet {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_stored().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ScopeSet {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Vec::<String>::deserialize(deserializer)?;
        ScopeSet::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// The scopes a deployment has registered — the only ones an API key can be
/// minted with. Empty by default, which means no key can carry any scope
/// until an operator registers some (see the settings documentation).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ScopeCatalog(ScopeSet);

impl ScopeCatalog {
    pub fn new(scopes: ScopeSet) -> Self {
        ScopeCatalog(scopes)
    }

    pub fn scopes(&self) -> &ScopeSet {
        &self.0
    }

    pub fn contains(&self, scope: &str) -> bool {
        self.0.allows(scope)
    }

    /// Parse `requested` strictly and check every name is registered. The
    /// first offending name is the error.
    pub fn check<S: AsRef<str>>(&self, requested: &[S]) -> Result<ScopeSet, ScopeError> {
        let set = ScopeSet::parse(requested)?;
        if let Some(unknown) = set.iter().find(|scope| !self.contains(scope.as_str())) {
            return Err(ScopeError::NotInCatalog(unknown.to_string()));
        }
        Ok(set)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Client {
    pub client_id: Uuid,
    pub org_id: Uuid,
    pub name: String,
    pub created_at: DateTime<Utc>,
    /// Stamped at creation and again on every
    /// [`ClientStore::rotate_client_secret`] call — lets a host flag
    /// clients running on a stale secret in an audit view without needing
    /// a separate rotation-history table.
    pub secret_rotated_at: DateTime<Utc>,
    /// `None` while usable; set the moment
    /// [`ClientStore::revoke_client`] is called. Never unset — see the
    /// module doc comment.
    pub revoked_at: Option<DateTime<Utc>>,
    /// What this key may do: a subset of the deployment's scope catalog at
    /// the time it was minted.
    pub scopes: ScopeSet,
}

/// Hash a plaintext client secret. Same Argon2id primitive
/// [`crate::credential::hash_password`] uses (see `secret_hash.rs`) — a
/// client secret and a user password are the same kind of thing
/// (caller-supplied plaintext that must never be stored or recoverable),
/// so they share one hashing implementation rather than two that could
/// drift apart.
pub fn hash_client_secret(plaintext_secret: &str) -> Result<String, Error> {
    secret_hash::hash(plaintext_secret)
}

/// Compare a plaintext client secret against a previously-
/// [`hash_client_secret`]ed string. Exposed for a [`ClientStore`]
/// implementation to build its [`ClientStore::verify_client_secret`]
/// default method on top of (via
/// [`ClientStore::get_client_secret_hash`]) — a host overriding that
/// default method (rather than using the provided one) uses this the same
/// way.
pub fn verify_client_secret_hash(plaintext_secret: &str, secret_hash: &str) -> bool {
    secret_hash::verify(plaintext_secret, secret_hash)
}

/// What a host needs to implement to back client/service-account data with
/// its own storage.
#[async_trait]
pub trait ClientStore: Send + Sync {
    /// Create a client under `org_id`. `secret_hash` must already be the
    /// output of [`hash_client_secret`] — see the module doc comment for
    /// why this trait never sees a plaintext secret at all.
    async fn create_client(
        &self,
        org_id: Uuid,
        name: &str,
        secret_hash: &str,
        scopes: ScopeSet,
    ) -> Result<Client, Error>;

    /// Errors with [`Error::NotFound`] if no client exists
    /// with this id WITHIN `org_id` — same org-scoping discipline
    /// [`crate::group::GroupStore::get_group`]'s doc comment describes; a
    /// `client_id` that belongs to a different org must be reported
    /// identically to one that doesn't exist anywhere.
    async fn get_client(&self, org_id: Uuid, client_id: Uuid) -> Result<Client, Error>;

    /// Errors with [`Error::NotFound`] if no client exists
    /// WITHIN `org_id`, OR if it exists but is already revoked — a revoked
    /// client's secret must never verify again, and folding "revoked" into
    /// "not found" here is what makes that automatic for anything built on
    /// [`verify_client_secret`](Self::verify_client_secret) without that
    /// caller needing to separately check `revoked_at` itself.
    ///
    /// **Trust boundary**: identical to
    /// [`crate::credential::CredentialStore::get_password_hash`] — a host
    /// MUST NEVER return this value from an API response, a log line, or
    /// an error message. The only sanctioned caller is
    /// [`verify_client_secret`](Self::verify_client_secret)'s default
    /// implementation (or a host's equivalent).
    async fn get_client_secret_hash(&self, org_id: Uuid, client_id: Uuid) -> Result<String, Error>;

    /// Replace `client_id`'s secret hash and bump
    /// [`Client::secret_rotated_at`] to now. The old plaintext secret stops
    /// verifying the instant this returns. Errors with
    /// [`Error::NotFound`] under the same conditions as
    /// [`get_client_secret_hash`](Self::get_client_secret_hash) (unknown OR
    /// already-revoked, scoped to `org_id`) — rotating a revoked client's
    /// secret is not a sanctioned way to un-revoke it; call
    /// [`create_client`](Self::create_client) for a fresh client instead.
    async fn rotate_client_secret(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        new_secret_hash: &str,
    ) -> Result<(), Error>;

    /// Revoke `client_id` permanently. Errors with
    /// [`Error::NotFound`] if it doesn't exist WITHIN
    /// `org_id`; idempotent if already revoked (succeeds, no state
    /// change).
    async fn revoke_client(&self, org_id: Uuid, client_id: Uuid) -> Result<(), Error>;

    /// Every client belonging to `org_id`, revoked or not (a caller
    /// building a client-management UI needs to show revoked clients too,
    /// e.g. greyed out — filtering those out is the caller's job, not this
    /// method's).
    async fn list_clients(&self, org_id: Uuid) -> Result<Vec<Client>, Error>;

    /// Verify a plaintext secret for `client_id` within `org_id`.
    /// Constant-time with respect to WHY verification failed (unknown
    /// client, revoked client, or wrong secret all take the same code path
    /// and produce the same `Ok(false)`) — same "burn the same Argon2 cost
    /// either way" discipline
    /// [`crate::credential::Authenticator::authenticate`]'s doc
    /// comment describes, via the same fixed-cost dummy-hash comparison
    /// `PasswordAuthenticator::authenticate` uses. A default method (built on
    /// [`get_client_secret_hash`](Self::get_client_secret_hash)) is
    /// provided so a conforming implementation gets this behavior for
    /// free; override it only if a host has a reason to (e.g. a storage
    /// backend where composing the default's two steps into one query is a
    /// meaningful performance win) — and if it does, it must preserve the
    /// same constant-time property.
    async fn verify_client_secret(
        &self,
        org_id: Uuid,
        client_id: Uuid,
        secret: &str,
    ) -> Result<bool, Error> {
        match self.get_client_secret_hash(org_id, client_id).await {
            Ok(hash) => Ok(verify_client_secret_hash(secret, &hash)),
            Err(_) => {
                let _ = verify_client_secret_hash(secret, secret_hash::dummy_hash());
                Ok(false)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_client_secret_then_verify_round_trips() {
        let hash = hash_client_secret("svc_9f2c...").unwrap();
        assert!(verify_client_secret_hash("svc_9f2c...", &hash));
        assert!(!verify_client_secret_hash("wrong-secret", &hash));
    }

    // ── scopes ───────────────────────────────────────────────────────────

    #[test]
    fn scope_names_are_validated() {
        for good in ["read", "invoices:read", "a.b_c-d:9", &"x".repeat(64)] {
            assert!(is_valid_scope_name(good), "{good}");
        }
        for bad in [
            "",
            "Read",
            "has space",
            "semi;colon",
            "é",
            &"x".repeat(65),
            "a/b",
        ] {
            assert!(!is_valid_scope_name(bad), "{bad}");
            assert!(Scope::parse(bad).is_err());
        }
    }

    #[test]
    fn a_malformed_stored_scope_grants_nothing() {
        let rows = vec!["read".to_string(), "Not Valid".to_string()];
        let scopes = ScopeSet::from_stored(&rows);
        assert!(scopes.allows("read"));
        assert_eq!(scopes.len(), 1);
    }

    #[test]
    fn a_scope_set_round_trips_through_storage_sorted() {
        let set = ScopeSet::parse(&["b:write", "a:read", "b:write"]).unwrap();
        assert_eq!(set.to_stored(), vec!["a:read", "b:write"]);
        assert_eq!(ScopeSet::from_stored(&set.to_stored()), set);
    }

    #[test]
    fn strict_parsing_refuses_the_whole_list() {
        assert_eq!(
            ScopeSet::parse(&["read", "BAD"]),
            Err(ScopeError::Malformed("BAD".to_string()))
        );
    }

    #[test]
    fn set_operations() {
        let all = ScopeSet::parse(&["a", "b", "c"]).unwrap();
        let some = ScopeSet::parse(&["a", "c", "z"]).unwrap();
        assert_eq!(all.intersect(&some), ScopeSet::parse(&["a", "c"]).unwrap());
        assert!(ScopeSet::parse(&["a"]).unwrap().is_subset_of(&all));
        assert!(!some.is_subset_of(&all));
        assert!(ScopeSet::empty().is_subset_of(&all));
    }

    #[test]
    fn the_catalog_admits_only_registered_scopes() {
        let catalog =
            ScopeCatalog::new(ScopeSet::parse(&["reports:read", "reports:write"]).unwrap());
        assert_eq!(
            catalog.check(&["reports:read"]).unwrap(),
            ScopeSet::parse(&["reports:read"]).unwrap()
        );
        assert_eq!(
            catalog.check(&["reports:read", "admin"]),
            Err(ScopeError::NotInCatalog("admin".to_string()))
        );
        assert!(matches!(
            catalog.check(&["Bad"]),
            Err(ScopeError::Malformed(_))
        ));
        // The default catalog is empty: nothing can be granted.
        assert!(ScopeCatalog::default().check(&["read"]).is_err());
        assert!(ScopeCatalog::default()
            .check::<&str>(&[])
            .unwrap()
            .is_empty());
    }

    #[test]
    fn scopes_serialize_as_their_names_and_deserialize_strictly() {
        let set = ScopeSet::parse(&["run", "read"]).unwrap();
        let json = serde_json::to_value(&set).unwrap();
        assert_eq!(json, serde_json::json!(["read", "run"]));
        let back: ScopeSet = serde_json::from_value(json).unwrap();
        assert_eq!(back, set);
        assert!(serde_json::from_value::<ScopeSet>(serde_json::json!(["NO"])).is_err());
    }
}
