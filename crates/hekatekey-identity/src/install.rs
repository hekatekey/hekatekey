//! Installation: what `hekatekey init` writes, and the port a storage
//! backend implements to prepare itself, write it and say whether it did.

use async_trait::async_trait;
use hekatekey_core::Error;
use uuid::Uuid;

use crate::authorization::ResourceServer;
use crate::oauth_client::NewOAuthClient;
use crate::role::Role;
use crate::seal::SealedRootKey;
use crate::storage::{NewAccount, StoredClientPolicy};

/// Prepares a backend and initializes it once.
#[async_trait]
pub trait Installer: Send + Sync {
    /// Bring the schema (tables, indexes) up to date. Idempotent, and safe
    /// to run from several processes at once.
    async fn migrate(&self) -> Result<(), Error>;

    /// Whether [`Self::initialize`] ever succeeded. `false`, not an error,
    /// on storage that was never migrated. Writes nothing.
    async fn is_initialized(&self) -> Result<bool, Error>;

    /// Initialize empty, migrated storage: everything in `install` exists
    /// afterwards, or none of it does. Of several concurrent runs one
    /// initializes and the others report
    /// [`InitOutcome::AlreadyInitialized`]. Storage that has accounts but
    /// was never initialized is refused.
    async fn initialize(&self, install: Installation<'_>) -> Result<InitOutcome, Error>;
}

/// Everything initialization writes.
pub struct Installation<'a> {
    /// The first operator's account (password already hashed).
    pub operator: NewAccount<'a>,
    pub organization_name: &'a str,
    /// A fixed id for the first organization; a fresh one otherwise.
    pub organization_id: Option<Uuid>,
    /// The global settings document, already validated by the caller.
    pub settings: serde_json::Value,
    /// The root key, already wrapped by a key provider.
    pub seal: SealedRootKey,
    /// Everything else the seed provisions, already validated.
    pub provisioning: Provisioning<'a>,
}

/// What a seed file provisions besides the operator and the first
/// organization. Validated by the caller; written here in the same
/// transaction.
#[derive(Default)]
pub struct Provisioning<'a> {
    /// More organizations, created empty (members come from `memberships`).
    pub organizations: Vec<(Uuid, &'a str)>,
    /// More accounts (passwords already hashed).
    pub accounts: Vec<NewAccount<'a>>,
    /// `(organization, email, role)`: the email is the operator's or one of
    /// `accounts`, already normalized. The operator already owns the first
    /// organization.
    pub memberships: Vec<(Uuid, &'a str, Role)>,
    pub resources: Vec<ResourceServer>,
    pub clients: Vec<(NewOAuthClient, StoredClientPolicy)>,
}

/// What [`Installer::initialize`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitOutcome {
    Initialized {
        operator_id: Uuid,
        org_id: Uuid,
    },
    /// The database was initialized before; nothing was written.
    AlreadyInitialized,
}
