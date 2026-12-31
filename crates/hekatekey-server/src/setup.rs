//! One-time initialization, and the checks `hekatekey serve` runs before it
//! listens.
//!
//! [`initialize`] is what `hekatekey init` does: migrate, then create the
//! first platform operator, the first organization, the global settings,
//! the sealed root key and whatever else the seed provisions
//! ([`Provisioning`]: organizations, accounts, memberships, resources, OAuth
//! clients) — validated first, then written in one transaction (see
//! [`hekatekey_identity::install::Installer`]). It refuses to touch a database that was
//! already initialized and reports [`InitResult::AlreadyInitialized`]
//! instead.
//!
//! [`ensure_initialized`] is what `hekatekey serve` checks first: a server
//! on an uninitialized database would have no operator and no seal, so it
//! refuses to start (without writing anything) and says to run
//! `hekatekey init`.

use std::collections::{BTreeSet, HashMap};

use chrono::Utc;
use hekatekey_core::Error;
use hekatekey_identity::authorization::{validate_resource_indicator, ResourceServer};
use hekatekey_identity::install::{self, InitOutcome, Installation};
use hekatekey_identity::oauth_client::{
    generate_client_id, looks_like_client_id, validate_metadata, ClientMetadata, ClientSource,
    NewOAuthClient, TokenEndpointAuthMethod,
};
use hekatekey_identity::role::Role;
use hekatekey_identity::seal::{KeyProvider, PassphraseKdfParams, PassphraseKeyProvider, RootKey};
use hekatekey_identity::session_lifetimes::ClientLifetimes;
use hekatekey_identity::storage::{NewAccount, Storage, StoredClientPolicy};
use uuid::Uuid;

use crate::auth::routes::{
    normalize_email, optional_display_name, parse_role, validate_name, validate_password,
};
use crate::oauth::resources::ClientPolicy;
use crate::settings::parse_global;

/// Everything `hekatekey init` asks for. Deliberately not `Debug`: it holds
/// a password and the unseal passphrase.
pub struct InitRequest {
    pub operator_email: String,
    pub operator_password: String,
    pub operator_display_name: Option<String>,
    pub organization_name: String,
    /// A fixed id for the first organization; a fresh one otherwise.
    pub organization_id: Option<Uuid>,
    /// The initial global settings document (camelCase JSON, see
    /// `docs/configuration.md`). Must set `issuer` or `publicUrl`.
    pub settings: serde_json::Value,
    /// The passphrase that will unseal every server of this deployment.
    pub unseal_passphrase: String,
    /// Argon2 costs for sealing; the default outside tests.
    pub kdf: PassphraseKdfParams,
    /// What else to create (a seed file's `organizations`, `users`,
    /// `resources` and `clients`); empty for an interactive `init`.
    pub provisioning: Provisioning,
}

/// What a seed provisions besides the operator and the first organization.
/// Everything is validated before anything is written, and written in the
/// same transaction as the rest of initialization.
#[derive(Default)]
pub struct Provisioning {
    /// Members of the first organization besides the operator (its owner).
    pub first_organization_members: Vec<SeedMember>,
    pub organizations: Vec<SeedOrganization>,
    pub accounts: Vec<SeedAccount>,
    pub resources: Vec<SeedResource>,
    pub clients: Vec<SeedClient>,
}

/// A membership: `email` is the operator's or a seeded account's.
pub struct SeedMember {
    pub email: String,
    /// `owner`, `admin`, `member` or `viewer`.
    pub role: String,
}

/// Another organization. It needs at least one owner among its members.
pub struct SeedOrganization {
    pub id: Option<Uuid>,
    pub name: String,
    pub members: Vec<SeedMember>,
}

/// Another account. Deliberately not `Debug`: it holds a password.
pub struct SeedAccount {
    pub email: String,
    pub password: String,
    pub display_name: Option<String>,
}

/// An API tokens may be issued for (RFC 8707).
pub struct SeedResource {
    pub resource: String,
    pub name: String,
    /// The id or name of a seeded organization; `None`: every organization.
    pub organization: Option<String>,
}

/// An OAuth client. Deliberately not `Debug`: it holds a secret.
pub struct SeedClient {
    /// A `wsc_` client id; a fresh one when `None`.
    pub client_id: Option<String>,
    /// The id or name of a seeded organization; the first one when `None`.
    pub organization: Option<String>,
    /// Client metadata, RFC 7591 names, validated exactly like the
    /// administrators' API validates it.
    pub metadata: serde_json::Value,
    /// The secret, for the secret-based authentication methods (at least 32
    /// characters). Hekatekey keeps only its hash.
    pub secret: Option<String>,
    /// The provider's policy for the client (`firstParty`,
    /// `allOrganizations`, ...; see `/admin/oauth-clients/{id}/policy`).
    pub policy: serde_json::Value,
}

/// Shortest client secret a seed may set.
pub const MIN_SEED_CLIENT_SECRET_LEN: usize = 32;

/// What [`initialize`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InitResult {
    Initialized {
        operator_id: Uuid,
        org_id: Uuid,
        /// The seeded clients' ids, in seed order.
        clients: Vec<String>,
    },
    /// Initialized before; nothing was changed.
    AlreadyInitialized,
}

/// Why a server may not start.
#[derive(Debug, thiserror::Error)]
pub enum NotReady {
    #[error(
        "this database has not been initialized: run `hekatekey init` against it first \
         (it creates the first operator, organization, settings and the sealed root key)"
    )]
    NotInitialized,
    #[error("checking the database: {0}")]
    Database(Error),
}

fn api(e: crate::ApiError) -> Error {
    Error::bad_request(e.message())
}

/// Initialize an empty database using [`PassphraseKeyProvider`]. See the module
/// doc comment.
pub async fn initialize(storage: &Storage, request: InitRequest) -> Result<InitResult, Error> {
    let provider = PassphraseKeyProvider::new(&request.unseal_passphrase)?.with_params(request.kdf);
    initialize_with_provider(storage, request, &provider).await
}

/// Initialize an empty database using an explicit root-key [`KeyProvider`]
/// (for example [`hekatekey_identity::seal::HybridMlKem768KeyProvider`] or
/// [`PassphraseKeyProvider`]).
pub async fn initialize_with_provider(
    storage: &Storage,
    request: InitRequest,
    provider: &dyn KeyProvider,
) -> Result<InitResult, Error> {
    let installer = &storage.installer;
    installer.migrate().await?;
    // Checked up front too, so a second run neither prompts for nor hashes
    // anything it will not use. The installer checks again as it writes,
    // which is what makes concurrent runs safe.
    if installer.is_initialized().await? {
        return Ok(InitResult::AlreadyInitialized);
    }

    let email = normalize_email(&request.operator_email).map_err(api)?;
    validate_password(&request.operator_password).map_err(api)?;
    let display_name =
        optional_display_name(request.operator_display_name.as_deref()).map_err(api)?;
    let organization_name =
        validate_name(&request.organization_name, "organization name").map_err(api)?;
    let settings = parse_global(&request.settings)?;
    if settings.issuer.is_none() && settings.public_url.is_none() {
        return Err(Error::invalid(
            "issuer",
            "set `issuer` (the URL this server is reached at) or `publicUrl`: \
             tokens need an issuer",
        ));
    }
    let settings_document =
        serde_json::to_value(&settings).map_err(|e| Error::Internal(e.to_string()))?;
    let org_id = request.organization_id.unwrap_or_else(Uuid::now_v7);
    let effective = settings.to_effective();
    let plan = plan(
        &request.provisioning,
        &email,
        org_id,
        &organization_name,
        &effective,
    )
    .await?;

    let password_hash = crate::auth::argon2_pool::hash_password(request.operator_password).await?;
    let root = RootKey::generate();
    let seal = provider.seal(&root).await?;

    let outcome = installer
        .initialize(Installation {
            operator: NewAccount {
                email: &email,
                display_name: display_name.as_deref(),
                password_hash: &password_hash,
            },
            organization_name: &organization_name,
            organization_id: Some(org_id),
            settings: settings_document,
            seal,
            provisioning: install::Provisioning {
                organizations: plan
                    .organizations
                    .iter()
                    .map(|(id, name)| (*id, name.as_str()))
                    .collect(),
                accounts: plan
                    .accounts
                    .iter()
                    .map(|account| NewAccount {
                        email: &account.email,
                        display_name: account.display_name.as_deref(),
                        password_hash: &account.password_hash,
                    })
                    .collect(),
                memberships: plan
                    .memberships
                    .iter()
                    .map(|(org, email, role)| (*org, email.as_str(), *role))
                    .collect(),
                resources: plan.resources,
                clients: plan.clients,
            },
        })
        .await?;
    Ok(match outcome {
        InitOutcome::Initialized {
            operator_id,
            org_id,
        } => InitResult::Initialized {
            operator_id,
            org_id,
            clients: plan.client_ids,
        },
        InitOutcome::AlreadyInitialized => InitResult::AlreadyInitialized,
    })
}

/// A validated [`Provisioning`], ready to write.
struct Plan {
    organizations: Vec<(Uuid, String)>,
    accounts: Vec<PlannedAccount>,
    memberships: Vec<(Uuid, String, Role)>,
    resources: Vec<ResourceServer>,
    clients: Vec<(NewOAuthClient, StoredClientPolicy)>,
    client_ids: Vec<String>,
}

struct PlannedAccount {
    email: String,
    display_name: Option<String>,
    password_hash: String,
}

fn seed_error(what: impl std::fmt::Display, message: impl std::fmt::Display) -> Error {
    Error::bad_request(format!("seed: {what}: {message}"))
}

async fn argon2(secret: String, client: bool) -> Result<String, Error> {
    if client {
        crate::auth::argon2_pool::hash_client_secret(secret).await
    } else {
        crate::auth::argon2_pool::hash_password(secret).await
    }
}

/// Check everything a seed provisions, hash its passwords and secrets, and
/// resolve its references. Nothing is written.
async fn plan(
    seed: &Provisioning,
    operator_email: &str,
    first_org: Uuid,
    first_org_name: &str,
    settings: &crate::settings::EffectiveSettings,
) -> Result<Plan, Error> {
    // Organizations, by id and by name.
    let mut organizations: Vec<(Uuid, String)> = Vec::new();
    let mut by_name: HashMap<String, Vec<Uuid>> = HashMap::new();
    by_name
        .entry(first_org_name.to_string())
        .or_default()
        .push(first_org);
    for (index, organization) in seed.organizations.iter().enumerate() {
        let what = format!("organizations[{index}]");
        let name = validate_name(&organization.name, "organization name")
            .map_err(|e| seed_error(&what, e.message()))?;
        let id = organization.id.unwrap_or_else(Uuid::now_v7);
        if id == first_org || organizations.iter().any(|(known, _)| *known == id) {
            return Err(seed_error(&what, format!("the id {id} is used twice")));
        }
        by_name.entry(name.clone()).or_default().push(id);
        organizations.push((id, name));
    }
    let known_orgs: BTreeSet<Uuid> = std::iter::once(first_org)
        .chain(organizations.iter().map(|(id, _)| *id))
        .collect();
    let resolve = |what: &str, raw: &str| -> Result<Uuid, Error> {
        if let Ok(id) = Uuid::parse_str(raw) {
            if known_orgs.contains(&id) {
                return Ok(id);
            }
        }
        match by_name.get(raw).map(Vec::as_slice) {
            Some([id]) => Ok(*id),
            Some(_) => Err(seed_error(
                what,
                format!("several organizations are named {raw:?}; use its id"),
            )),
            None => Err(seed_error(
                what,
                format!("{raw:?} is not an organization of this seed"),
            )),
        }
    };

    // Accounts.
    let mut accounts = Vec::new();
    let mut emails: BTreeSet<String> = BTreeSet::from([operator_email.to_string()]);
    for (index, account) in seed.accounts.iter().enumerate() {
        let what = format!("users[{index}]");
        let email = normalize_email(&account.email).map_err(|e| seed_error(&what, e.message()))?;
        if !emails.insert(email.clone()) {
            return Err(seed_error(&what, format!("{email} is used twice")));
        }
        validate_password(&account.password).map_err(|e| seed_error(&what, e.message()))?;
        let display_name = optional_display_name(account.display_name.as_deref())
            .map_err(|e| seed_error(&what, e.message()))?;
        accounts.push(PlannedAccount {
            email,
            display_name,
            password_hash: argon2(account.password.clone(), false).await?,
        });
    }

    // Memberships; every seeded organization needs an owner.
    let mut memberships: Vec<(Uuid, String, Role)> = Vec::new();
    let groups = std::iter::once((first_org, "organization", &seed.first_organization_members))
        .chain(
            organizations
                .iter()
                .zip(&seed.organizations)
                .map(|((id, _), org)| (*id, "organizations", &org.members)),
        );
    for (org_id, section, members) in groups {
        for (index, member) in members.iter().enumerate() {
            let what = format!("{section} {org_id} members[{index}]");
            let email =
                normalize_email(&member.email).map_err(|e| seed_error(&what, e.message()))?;
            if !emails.contains(&email) {
                return Err(seed_error(
                    &what,
                    format!("{email} is neither the operator nor one of the seed's users"),
                ));
            }
            if org_id == first_org && email == operator_email {
                return Err(seed_error(
                    &what,
                    "the operator already owns the first organization",
                ));
            }
            let role = parse_role(&member.role).map_err(|e| seed_error(&what, e.message()))?;
            if memberships
                .iter()
                .any(|(org, known, _)| *org == org_id && *known == email)
            {
                return Err(seed_error(&what, format!("{email} is listed twice")));
            }
            memberships.push((org_id, email, role));
        }
    }
    for (id, name) in &organizations {
        let owned = memberships
            .iter()
            .any(|(org, _, role)| org == id && *role == Role::Owner);
        if !owned {
            return Err(seed_error(
                format!("organization {name:?}"),
                "needs a member with the owner role",
            ));
        }
    }

    // Resources.
    let mut resources: Vec<ResourceServer> = Vec::new();
    for (index, resource) in seed.resources.iter().enumerate() {
        let what = format!("resources[{index}]");
        validate_resource_indicator(&resource.resource)
            .map_err(|_| seed_error(&what, "an absolute URI without a fragment"))?;
        let name = validate_name(&resource.name, "resource name")
            .map_err(|e| seed_error(&what, e.message()))?;
        let org_id = resource
            .organization
            .as_deref()
            .map(|raw| resolve(&what, raw))
            .transpose()?;
        if resources
            .iter()
            .any(|known| known.resource == resource.resource && known.org_id == org_id)
        {
            return Err(seed_error(&what, "registered twice"));
        }
        resources.push(ResourceServer {
            resource: resource.resource.clone(),
            org_id,
            name,
            created_at: Utc::now(),
        });
    }

    // Clients, validated like the administrators' API validates them.
    let registration = crate::clients::registration_policy(settings);
    let mut clients = Vec::new();
    let mut client_ids = Vec::new();
    for (index, client) in seed.clients.iter().enumerate() {
        let what = format!("clients[{index}]");
        let client_id = match &client.client_id {
            Some(id) if looks_like_client_id(id) => id.clone(),
            Some(id) => {
                return Err(seed_error(
                    &what,
                    format!("client_id {id:?} must be `wsc_` and 22 base64url characters"),
                ))
            }
            None => generate_client_id(),
        };
        if client_ids.contains(&client_id) {
            return Err(seed_error(&what, format!("{client_id} is used twice")));
        }
        let org_id = client
            .organization
            .as_deref()
            .map(|raw| resolve(&what, raw))
            .transpose()?
            .unwrap_or(first_org);
        let metadata = ClientMetadata::from_json(&client.metadata)
            .and_then(|metadata| validate_metadata(metadata, &registration))
            .map_err(|e| seed_error(&what, e.description))?;
        // Registration drops unknown scopes (RFC 7591 §2 lets it); a seed
        // is the operator's own intent, so a dropped scope is a mistake.
        let kept: BTreeSet<&str> = metadata
            .scope
            .as_deref()
            .unwrap_or_default()
            .split(' ')
            .collect();
        if let Some(dropped) = client
            .metadata
            .get("scope")
            .and_then(|scope| scope.as_str())
            .unwrap_or_default()
            .split(' ')
            .find(|scope| !scope.is_empty() && !kept.contains(scope))
        {
            return Err(seed_error(
                &what,
                format!(
                    "scope {dropped:?} is neither an OpenID Connect scope nor in the \
                     scopeCatalog setting"
                ),
            ));
        }
        if metadata.sector_identifier_uri.is_some() {
            return Err(seed_error(
                &what,
                "a sector_identifier_uri must be fetched: register this client through the API",
            ));
        }
        let method = metadata.auth_method();
        if method == TokenEndpointAuthMethod::ClientSecretJwt {
            return Err(seed_error(
                &what,
                "client_secret_jwt needs a sealed secret: register this client through the API",
            ));
        }
        let secret_hash = match (&client.secret, method.uses_secret()) {
            (Some(secret), true) => {
                if secret.chars().count() < MIN_SEED_CLIENT_SECRET_LEN
                    || secret.chars().any(|c| c.is_whitespace() || c.is_control())
                {
                    return Err(seed_error(
                        &what,
                        format!(
                            "the secret needs at least {MIN_SEED_CLIENT_SECRET_LEN} characters \
                             and no whitespace"
                        ),
                    ));
                }
                Some(argon2(secret.clone(), true).await?)
            }
            (None, true) => {
                return Err(seed_error(
                    &what,
                    format!("{} needs a secret", method.as_str()),
                ))
            }
            (Some(_), false) => {
                return Err(seed_error(
                    &what,
                    format!("{} takes no secret", method.as_str()),
                ))
            }
            (None, false) => None,
        };
        let policy: ClientPolicy = serde_json::from_value(if client.policy.is_null() {
            serde_json::json!({})
        } else {
            client.policy.clone()
        })
        .map_err(|e| seed_error(&what, format!("policy: {e}")))?;
        let problems = policy.problems(&ClientLifetimes::default(), &settings.tokens);
        if !problems.is_empty() {
            return Err(seed_error(&what, problems.join("; ")));
        }
        client_ids.push(client_id.clone());
        clients.push((
            NewOAuthClient {
                client_id,
                org_id,
                metadata,
                source: ClientSource::Admin,
                secret_hash,
                sealed_secret: None,
                secret_expires_at: None,
                registration_token_hash: None,
                created_by: None,
            },
            policy.stored(),
        ));
    }
    Ok(Plan {
        organizations,
        accounts,
        memberships,
        resources,
        clients,
        client_ids,
    })
}

/// Refuse unless the database was initialized, then migrate (so an
/// upgraded binary brings the schema up to date). An uninitialized database
/// is left untouched.
pub async fn ensure_initialized(storage: &Storage) -> Result<(), NotReady> {
    match storage.installer.is_initialized().await {
        Ok(true) => {}
        Ok(false) => return Err(NotReady::NotInitialized),
        Err(e) => return Err(NotReady::Database(e)),
    }
    storage
        .installer
        .migrate()
        .await
        .map_err(NotReady::Database)
}
