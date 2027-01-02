//! Migration from Keycloak: the pure half. Parses the realm representation
//! `kc.sh export --realm <realm> --users realm_file` writes (and the admin
//! console's partial export, which has no users and masks secrets) and
//! turns it into an [`ImportPlan`]: what Hekatekey creates, and a
//! [`Finding`] for every Keycloak setting, client, user or credential that
//! is not carried over unchanged. A backend's [`KeycloakImporter`] applies
//! a plan in one transaction. Zero I/O here.
//!
//! # Rules this module keeps
//!
//! - **Never silently widen.** A Keycloak redirect URI wildcard
//!   (`https://app/*`) has no OAuth 2.1 equivalent (exact matching, RFC
//!   9700 §2.1). It is a blocking [`Severity::Error`] unless the operator
//!   passes [`ImportOptions::drop_wildcard_redirects`], which drops it and
//!   reports it; it is never turned into a prefix match.
//! - **Never escalate.** Every imported user joins the organization as
//!   [`Role::Member`]. A Keycloak realm role grants a Hekatekey
//!   organization role only through an explicit
//!   [`ImportOptions::role_map`] entry, and never `super_admin`.
//! - **Passwords keep working, without a reset.** Keycloak's PBKDF2
//!   (`pbkdf2`, `pbkdf2-sha256`, `pbkdf2-sha512`) and Argon2 hashes become
//!   PHC strings [`crate::credential::verify_password`] checks in constant
//!   time; the first successful sign-in replaces them with Hekatekey's
//!   Argon2id (see [`crate::credential::PasswordAuthenticator`]).
//! - **Grants OAuth 2.1 removed stay removed.** The implicit flow and the
//!   resource owner password grant (Keycloak's "direct access grants") are
//!   reported, not enabled.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{DateTime, Utc};
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::backchannel::GRANT_CIBA;
use crate::broker::NewIdentityProvider;
use crate::browser_headers::BrowserHeaders;
use crate::brute_force::{self, BruteForce};
use crate::credential::{MAX_HASH_BYTES, MAX_PBKDF2_ITERATIONS};
use crate::delegation::TOKEN_EXCHANGE_GRANT;
use crate::device::GRANT_DEVICE_CODE;
use crate::idp_mapper;
use crate::keycloak_admin_roles::{AdminRole, REALM_MANAGEMENT};
use crate::keycloak_auth_flows;
use crate::keycloak_contents::partial::ResourceType;
use crate::keycloak_contents::{
    NewOrganization, NewOrganizationDomain, NewOrganizationMember, NewScope, ScopeNames,
};
use crate::keycloak_realm;
use crate::keycloak_representation::client::kept_fields;
use crate::keycloak_representation::scope;
use crate::keycloak_representation::scope_mapping::{
    by_owner, RoleScope, ScopeMapping, ScopeOwner,
};
use crate::keycloak_second_factors::{
    passkey_from_keycloak, recovery_codes_from_keycloak, ImportedPasskey, MAX_IMPORTED_PASSKEYS,
    RECOVERY_CODES, WEBAUTHN, WEBAUTHN_PASSWORDLESS,
};
use crate::keycloak_storage::{RealmMailServer, MAX_DEFAULT_GROUPS};
use crate::languages::{self, Languages};
use crate::ldap::component::STORAGE_PROVIDER;
use crate::ldap::import::{self, PlannedDirectory, PlannedLink};
use crate::oauth_client::{
    client_secret_seal_label, ClientMetadata, RegistrationPolicy, TokenEndpointAuthMethod,
    CLIENT_ID_PREFIX, GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_JWT_BEARER,
    GRANT_PASSWORD, GRANT_REFRESH_TOKEN, MAX_ASSERTION_MAX_EXP_SECONDS,
};
use crate::org_store::usable_email;
use crate::otp::{
    ImportedOtp, OtpAlgorithm, OtpKind, OtpParameters, MAX_OTP_DEVICES, MAX_OTP_LABEL_LEN,
};
use crate::otp_policy::{self, OtpPolicy};
use crate::password_rules::PasswordRules;
use crate::protocol_mapper::{check_count, ProtocolMapper};
use crate::required_actions::{RealmAction, RealmActions, RequiredAction};
use crate::role::Role;
use crate::saml::keycloak as saml_client;
use crate::saml::keycloak_key::{active_key, ExportedKey, KEY_PROVIDER};
use crate::saml::NewSamlIdentityProvider;
use crate::saml::UpdateSamlServiceProvider;
use crate::scim::precis::user_name_key;
use crate::session_lifetimes::{
    ClientLifetimes, LifetimeOverrides, MAX_LIFETIME_SECONDS, WHILE_SIGNED_IN,
};
use crate::signing_key::{seal_private_key, KeyEncryptionKey, SealedPrivateKey};
use crate::slug::{is_valid_slug, SLUG_RULE};
use crate::storage::StoredClientPolicy;
use crate::totp_seed::TotpSeedKeeper;
use zeroize::Zeroizing;

// ── applying a plan ──────────────────────────────────────────────────────

/// Writes an [`ImportPlan`] to a backend.
#[async_trait]
pub trait KeycloakImporter: Send + Sync {
    /// Apply `plan`, all of it or nothing. A backend whose transactions are
    /// too small for it says in its own documentation what it does instead: a
    /// new realm is still all or nothing. Clients are validated with
    /// `policy` (the deployment's registration policy, as the admin API
    /// validates them). Refuses a blocked plan. Running it again updates in
    /// place.
    async fn import(
        &self,
        plan: &ImportPlan,
        policy: &RegistrationPolicy,
        run: &ImportRun,
    ) -> Result<ImportSummary, Error>;
}

/// What [`KeycloakImporter::import`] did (or, in a dry run, would do).
#[derive(Clone, Debug, Default, Serialize)]
pub struct ImportSummary {
    pub org_id: Uuid,
    pub organization_created: bool,
    pub clients_created: usize,
    pub clients_updated: usize,
    pub users_created: usize,
    pub users_updated: usize,
    /// Accounts that existed (same email) and only joined.
    pub users_linked: usize,
    pub passwords_imported: usize,
    /// Passwords left alone because they changed since the last import.
    pub passwords_kept: usize,
    pub totp_imported: usize,
    pub passkeys_imported: usize,
    /// Users who kept the recovery codes they had not used.
    pub recovery_codes_imported: usize,
    pub service_accounts: usize,
    pub directories_created: usize,
    pub client_scopes: usize,
    pub groups: usize,
    pub roles: usize,
    /// Secrets generated for clients the export masked. Shown once.
    #[serde(skip)]
    pub generated_secrets: Vec<GeneratedSecret>,
    /// Findings only the database could tell (validation, existing data).
    pub findings: Vec<Finding>,
    pub dry_run: bool,
    /// Who holds a role that administers the realm since this import, and
    /// through what. Only of a new realm or a partial import.
    pub admin_grants: Vec<AdminGrant>,
    /// The ids a partial import gave what it wrote, by name (a group's path,
    /// `clientId-->role` for the role of a client).
    #[serde(skip)]
    pub written: BTreeMap<(ResourceType, String), Uuid>,
    /// Nothing was written: `findings` says what stands in the way of what
    /// [`ImportRun::new_realm`] or [`ImportRun::partial`] asks for.
    pub refused: bool,
}

/// A holder of roles of `realm-management`, by itself or through the roles
/// mapped to it.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct AdminGrant {
    /// `user`, `serviceAccount`, `group` or `role`.
    pub to: String,
    pub id: Uuid,
    /// The roles of `realm-management` it gives.
    pub roles: Vec<String>,
}

#[derive(Clone)]
pub struct GeneratedSecret {
    pub keycloak_client_id: String,
    pub client_id: String,
    pub secret: String,
}

impl std::fmt::Debug for GeneratedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GeneratedSecret")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// What becomes of the TOTP seeds of an import.
#[derive(Clone, Debug)]
pub enum TotpSeeds {
    /// Sealed with this before they are stored, and those an earlier import
    /// left too. What a running server passes.
    Sealed(Arc<TotpSeedKeeper>),
    /// Stored as they came, until a server is unsealed
    /// ([`crate::mfa::MfaStore::seal_stored_seeds`]) or the user's next code
    /// is accepted: only for the command line without the unseal passphrase.
    AsTheyCame,
}

/// How [`KeycloakImporter::import`] runs. Nothing is assumed about the TOTP
/// seeds: every run says.
#[derive(Clone, Debug)]
pub struct ImportRun {
    /// Roll back at the end.
    pub dry_run: bool,
    /// Also write the deployment-wide settings (signup, secure
    /// cookies), which affect every organization.
    pub apply_global_settings: bool,
    /// What the realm's SAML signing key is sealed with. Without it the key
    /// is reported and left out.
    pub kek: Option<Arc<KeyEncryptionKey>>,
    /// The realm does not exist yet and is made as this says, with all of
    /// the plan: whatever cannot be written as planned stops the import
    /// ([`ImportSummary::refused`]).
    pub new_realm: Option<NewRealm>,
    /// The plan adds to a realm that is there: nothing of it is changed but
    /// what [`PartialRun::replaced`] names, and what cannot be written as
    /// planned stops the import, as for a new one.
    pub partial: Option<PartialRun>,
    pub totp_seeds: TotpSeeds,
}

impl ImportRun {
    /// A run that writes the realm and nothing deployment-wide.
    pub fn new(totp_seeds: TotpSeeds) -> Self {
        ImportRun {
            dry_run: false,
            apply_global_settings: false,
            kek: None,
            totp_seeds,
            new_realm: None,
            partial: None,
        }
    }
}

/// An import into a realm that is there already.
#[derive(Clone, Debug)]
pub struct PartialRun {
    pub org_id: Uuid,
    /// The administrator who asks for it.
    pub actor: Option<Uuid>,
    /// Caller holds only `realm-management` roles, not full organization administration.
    pub limited: bool,
    /// Caller is a platform operator.
    pub operator: bool,
    pub replaced: Replaced,
}

/// What an import deletes before it writes, by id: what it writes takes its
/// place.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Replaced {
    /// Hekatekey `client_id`s.
    pub clients: Vec<String>,
    pub saml_clients: Vec<Uuid>,
    /// Roles of clients that stay, and of the realm.
    pub roles: Vec<Uuid>,
    /// Each with the groups under it.
    pub groups: Vec<Uuid>,
    /// Accounts of the realm's own, never one it shares.
    pub users: Vec<Uuid>,
    pub providers: Vec<Uuid>,
}

/// What a realm the Admin API creates has besides its contents.
#[derive(Clone, Debug)]
pub struct NewRealm {
    pub org_id: Uuid,
    /// The administrator who creates it.
    pub created_by: Option<Uuid>,
    /// The organization's settings, as they are stored.
    pub settings: Value,
    pub mail_server: Option<RealmMailServer>,
    pub tokens_not_before: Option<DateTime<Utc>>,
    pub enabled: bool,
    /// The fields of the representation kept as they are.
    pub document: Value,
}

/// A random secret for clients whose export masked theirs.
pub fn generate_secret() -> String {
    crate::oauth_client::generate_client_secret()
}

/// Seal a plaintext client secret under `kek` with the exact AAD label used by
/// the OAuth token endpoint authenticator (`oauth-client-secret:{client_id}`).
pub fn seal_client_secret(
    kek: &KeyEncryptionKey,
    client_id: &str,
    plaintext: &str,
) -> Result<SealedPrivateKey, Error> {
    seal_private_key(
        kek,
        &format!("oauth-client-secret:{client_id}"),
        plaintext.as_bytes(),
    )
}

// ── the export ───────────────────────────────────────────────────────────

/// Keycloak's `RealmRepresentation`. Members no release up to the one this
/// server follows has are ignored.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RealmExport {
    pub realm: String,
    pub display_name: Option<String>,
    pub enabled: Option<bool>,
    pub access_token_lifespan: Option<i64>,
    pub ssl_required: Option<String>,
    pub registration_allowed: Option<bool>,
    pub registration_email_as_username: Option<bool>,
    pub verify_email: Option<bool>,
    pub reset_password_allowed: Option<bool>,
    pub edit_username_allowed: Option<bool>,
    pub login_with_email_allowed: Option<bool>,
    pub duplicate_emails_allowed: Option<bool>,
    pub password_policy: Option<String>,
    pub default_signature_algorithm: Option<String>,
    pub roles: RolesExport,
    pub default_role: Option<Value>,
    pub groups: Vec<GroupExport>,
    pub default_groups: Vec<String>,
    pub clients: Vec<ClientExport>,
    pub client_scopes: Vec<Value>,
    pub default_default_client_scopes: Option<Vec<String>>,
    pub default_optional_client_scopes: Option<Vec<String>>,
    pub scope_mappings: Vec<ScopeMapping>,
    /// By the `clientId` whose roles they map.
    pub client_scope_mappings: BTreeMap<String, Vec<ScopeMapping>>,
    pub users: Vec<UserExport>,
    pub identity_providers: Vec<Value>,
    pub identity_provider_mappers: Vec<Value>,
    pub organizations: Vec<Value>,
    pub smtp_server: BTreeMap<String, Value>,
    /// `None` when the export omits the collection, so a partial import does
    /// not clear references already stored. `Some`, including an empty list,
    /// replaces them.
    pub authentication_flows: Option<Vec<Value>>,
    pub authenticator_config: Vec<Value>,
    pub required_actions: Vec<RequiredActionExport>,
    pub components: BTreeMap<String, Vec<Value>>,
    /// Everything else, by its Keycloak name.
    #[serde(flatten)]
    pub rest: Map<String, Value>,
}

/// Keycloak's `RequiredActionProviderRepresentation`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RequiredActionExport {
    pub alias: String,
    pub provider_id: Option<String>,
    pub name: Option<String>,
    pub enabled: bool,
    pub default_action: bool,
    pub priority: i32,
    pub config: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RolesExport {
    pub realm: Vec<RoleExport>,
    pub client: BTreeMap<String, Vec<RoleExport>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RoleExport {
    pub name: String,
    pub description: Option<String>,
    pub composite: bool,
    pub composites: Option<Value>,
    pub attributes: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GroupExport {
    pub name: String,
    pub path: Option<String>,
    pub description: Option<String>,
    pub sub_groups: Vec<GroupExport>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub realm_roles: Vec<String>,
    pub client_roles: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct FlowExport {
    pub alias: String,
    pub top_level: bool,
    pub built_in: bool,
    #[serde(default)]
    pub authentication_executions: Vec<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClientExport {
    pub id: Option<String>,
    pub client_id: String,
    pub name: Option<String>,
    pub enabled: Option<bool>,
    pub protocol: Option<String>,
    pub root_url: Option<String>,
    pub client_authenticator_type: Option<String>,
    pub secret: Option<String>,
    pub public_client: bool,
    pub bearer_only: bool,
    pub consent_required: bool,
    pub standard_flow_enabled: Option<bool>,
    pub implicit_flow_enabled: bool,
    pub direct_access_grants_enabled: bool,
    pub service_accounts_enabled: bool,
    pub frontchannel_logout: bool,
    pub redirect_uris: Vec<String>,
    pub web_origins: Vec<String>,
    pub attributes: BTreeMap<String, Value>,
    pub default_client_scopes: Option<Vec<String>>,
    pub optional_client_scopes: Option<Vec<String>>,
    pub protocol_mappers: Vec<Value>,
    pub full_scope_allowed: Option<bool>,
    /// Everything else, by its Keycloak name.
    #[serde(flatten)]
    pub rest: Map<String, Value>,
}

impl ClientExport {
    fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .get(name)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct UserExport {
    pub id: Option<String>,
    pub username: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub enabled: Option<bool>,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub credentials: Vec<CredentialExport>,
    pub required_actions: Vec<String>,
    pub realm_roles: Vec<String>,
    pub client_roles: BTreeMap<String, Vec<String>>,
    pub groups: Vec<String>,
    pub federation_link: Option<String>,
    pub service_account_client_id: Option<String>,
    pub federated_identities: Vec<Value>,
    pub client_consents: Vec<Value>,
    pub totp: bool,
    /// Keycloak's user `notBefore`. Absent leaves an existing clock.
    /// `Some(0)` clears it.
    pub not_before: Option<i64>,
}

/// One Keycloak credential. `secretData` and `credentialData` are JSON
/// documents serialized as strings.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct CredentialExport {
    #[serde(rename = "type")]
    pub kind: String,
    pub secret_data: Option<String>,
    pub credential_data: Option<String>,
    pub user_label: Option<String>,
    /// Milliseconds since the epoch.
    pub created_date: Option<i64>,
    pub priority: Option<i64>,
    pub temporary: Option<bool>,
}

impl std::fmt::Debug for CredentialExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialExport")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

/// Parse an export file's bytes.
pub fn parse_realm_export(json: &[u8]) -> Result<RealmExport, String> {
    let json = serde_json::from_slice(json).map_err(|e| {
        let (line, column) = (e.line(), e.column());
        format!("not a Keycloak realm export: not JSON at line {line}, column {column}")
    })?;
    realm_export(json)
}

/// The export `json` is. An error says where, and never the value: it may be
/// a secret.
pub fn realm_export(json: Value) -> Result<RealmExport, String> {
    let export: RealmExport = serde_path_to_error::deserialize(json).map_err(|e| {
        let place = place(e.path());
        format!("not a Keycloak realm export: `{place}` has a value of another type")
    })?;
    if export.realm.trim().is_empty() {
        return Err("not a Keycloak realm export: `realm` is missing".to_string());
    }
    Ok(export)
}

/// `path` with the names Keycloak gives, and `*` for those a realm gives.
fn place(path: &serde_path_to_error::Path) -> String {
    use serde_path_to_error::Segment;
    const NAMED_BY_THE_REALM: [&str; 5] = [
        "attributes",
        "client",
        "clientRoles",
        "components",
        "smtpServer",
    ];
    let mut place = String::new();
    let mut last = "";
    for segment in path.iter() {
        let own = NAMED_BY_THE_REALM.contains(&last);
        last = "";
        match segment {
            Segment::Seq { index } => place.push_str(&format!("[{index}]")),
            Segment::Map { key } => {
                if !place.is_empty() {
                    place.push('.');
                }
                place.push_str(if own { "*" } else { key });
                last = if own { "" } else { key };
            }
            _ => {}
        }
    }
    place
}

// ── the plan ─────────────────────────────────────────────────────────────

/// How serious a [`Finding`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Blocks the import: nothing is written.
    Error,
    /// The item (client, user, credential) is not imported.
    Skipped,
    /// A setting with no Hekatekey equivalent; nothing is written for it.
    Unmapped,
    /// Imported, but not exactly as Keycloak had it.
    Changed,
    /// For the record.
    Info,
}

/// One thing the operator should know about the import.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    /// `realm`, `client:<clientId>`, `user:<username>`, `role:<name>` ...
    pub subject: String,
    pub message: String,
}

/// What the operator chose.
#[derive(Clone, Debug, Default)]
pub struct ImportOptions {
    /// Drop redirect URIs with a `*` (and report them) instead of refusing
    /// the import.
    pub drop_wildcard_redirects: bool,
    /// Keycloak realm role → Hekatekey organization role. A user gets the
    /// highest role any of their realm roles maps to; `member` otherwise.
    pub role_map: BTreeMap<String, Role>,
    /// The organization's slug when the realm name is not a valid one.
    pub slug: Option<String>,
}

/// Keycloak `Constants.AUTHENTICATION_EXECUTION_REFERENCE_VALUE`.
pub const AMR_REFERENCE_VALUE: &str = "default.reference.value";
/// Keycloak `Constants.AUTHENTICATION_EXECUTION_REFERENCE_MAX_AGE`.
pub const AMR_REFERENCE_MAX_AGE: &str = "default.reference.maxAge";

pub const AMR_PASSWORD_FORM: &str = "auth-username-password-form";
pub const AMR_OTP_FORM: &str = "auth-otp-form";
const AMR_WEBAUTHN_PASSWORDLESS: &str = "webauthn-authenticator-passwordless";
const AMR_PASSKEYS: &str = "passkeys-authenticator";
/// User-session note: authenticator provider id → unix seconds it completed.
/// Keycloak stores execution ids in `authenticators-completed`. This server
/// has one password form and one OTP form, so the provider id is the key.
pub const AMR_COMPLETED_NOTE: &str = "authenticators-completed";

/// One `default.reference.value` linked from an authenticator execution.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AmrReference {
    /// Keycloak authenticator provider id (`auth-username-password-form`).
    pub authenticator: String,
    /// The reference written on `amr` while it is still inside the max age.
    pub value: String,
    /// Raw `default.reference.maxAge`. Absent is Keycloak's `"0"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_age: Option<String>,
}

/// References linked from `flows`, in execution priority. A config is kept
/// only when every key is `default.reference.value` or
/// `default.reference.maxAge`. An empty value is kept so issuance can drop
/// it and still know a reference was configured.
pub fn amr_references(flows: &[FlowExport], configs: Option<&Value>) -> Vec<AmrReference> {
    let mut by_alias = BTreeMap::new();
    if let Some(items) = configs.and_then(Value::as_array) {
        for item in items {
            let Some(alias) = item.get("alias").and_then(Value::as_str) else {
                continue;
            };
            let Some(config) = item.get("config").and_then(Value::as_object) else {
                continue;
            };
            let only_reference = config
                .keys()
                .all(|key| key == AMR_REFERENCE_VALUE || key == AMR_REFERENCE_MAX_AGE);
            if !only_reference {
                continue;
            }
            by_alias.insert(alias.to_string(), config);
        }
    }
    let mut references = Vec::new();
    for flow in flows {
        let mut executions = flow.authentication_executions.clone();
        executions.sort_by_key(|execution| {
            execution
                .get("priority")
                .and_then(Value::as_i64)
                .unwrap_or(0)
        });
        for execution in executions {
            let Some(alias) = execution.get("authenticatorConfig").and_then(Value::as_str) else {
                continue;
            };
            let Some(config) = by_alias.get(alias) else {
                continue;
            };
            let Some(authenticator) = execution.get("authenticator").and_then(Value::as_str) else {
                continue;
            };
            if authenticator.is_empty() {
                continue;
            }
            let Some(value) = config.get(AMR_REFERENCE_VALUE).and_then(Value::as_str) else {
                continue;
            };
            references.push(AmrReference {
                authenticator: authenticator.to_string(),
                value: value.to_string(),
                max_age: config
                    .get(AMR_REFERENCE_MAX_AGE)
                    .and_then(Value::as_str)
                    .map(str::to_string),
            });
        }
    }
    references
}

/// The `amr` claim when `references` is not empty.
///
/// `None` means nothing was configured, so the caller keeps the session's
/// own list. `Some` replaces that list. Every completed form ages from
/// `auth_time`. [`amr_from_references_at`] ages the password form and the
/// OTP form from their own completion times.
pub fn amr_from_references(
    internal: &[String],
    auth_time: Option<i64>,
    references: &[AmrReference],
    now: i64,
) -> Option<Vec<String>> {
    amr_from_references_at(internal, auth_time, &BTreeMap::new(), references, now)
}

/// [`amr_from_references`], with a completion time per authenticator provider
/// id. A missing clock falls back to `auth_time`. A passwordless passkey
/// (`hwk` and not `pwd`) still ages from `auth_time`. The second-factor
/// `webauthn-authenticator` is not matched. An empty value is dropped. A max
/// age that is not an integer is dropped. A missing max age is `"0"`, valid
/// only in the same second as that form's clock. `Some([])` is an empty claim.
pub fn amr_from_references_at(
    internal: &[String],
    auth_time: Option<i64>,
    clocks: &BTreeMap<String, i64>,
    references: &[AmrReference],
    now: i64,
) -> Option<Vec<String>> {
    if references.is_empty() {
        return None;
    }
    let mut issued = Vec::new();
    for (authenticator, completed) in [
        (
            AMR_PASSWORD_FORM,
            internal.iter().any(|method| method == "pwd"),
        ),
        (AMR_OTP_FORM, internal.iter().any(|method| method == "otp")),
    ] {
        if !completed {
            continue;
        }
        let at = clocks.get(authenticator).copied().or(auth_time);
        push_matching(&mut issued, references, authenticator, at, now);
    }
    let passwordless = internal.iter().any(|method| method == "hwk")
        && !internal.iter().any(|method| method == "pwd");
    if passwordless {
        for reference in references {
            if reference.authenticator != AMR_WEBAUTHN_PASSWORDLESS
                && reference.authenticator != AMR_PASSKEYS
            {
                continue;
            }
            if let Some(value) = reference_value(reference, auth_time, now) {
                issued.push(value);
            }
        }
    }
    for marker in ["fed", "imp"] {
        if internal.iter().any(|method| method == marker)
            && !issued.iter().any(|method| method == marker)
        {
            issued.push(marker.to_string());
        }
    }
    Some(issued)
}

/// Completion times stored in [`AMR_COMPLETED_NOTE`]. A missing or unreadable
/// note is an empty map, so issuance falls back to the session clock.
pub fn amr_execution_clocks(note: Option<&str>) -> BTreeMap<String, i64> {
    let Some(note) = note.filter(|note| !note.is_empty()) else {
        return BTreeMap::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(note) else {
        return BTreeMap::new();
    };
    let Some(object) = value.as_object() else {
        return BTreeMap::new();
    };
    object
        .iter()
        .filter_map(|(authenticator, at)| Some((authenticator.clone(), at.as_i64()?)))
        .collect()
}

fn push_matching(
    issued: &mut Vec<String>,
    references: &[AmrReference],
    authenticator: &str,
    auth_time: Option<i64>,
    now: i64,
) {
    for reference in references
        .iter()
        .filter(|reference| reference.authenticator == authenticator)
    {
        if let Some(value) = reference_value(reference, auth_time, now) {
            issued.push(value);
        }
    }
}

/// The reference value when it is still inside the max age.
fn reference_value(reference: &AmrReference, auth_time: Option<i64>, now: i64) -> Option<String> {
    if reference.value.is_empty() {
        return None;
    }
    let max_age = reference.max_age.as_deref().unwrap_or("0");
    let Ok(max_age) = max_age.parse::<i32>() else {
        return None;
    };
    let auth_time = auth_time?;
    (auth_time.saturating_add(i64::from(max_age)) >= now).then(|| reference.value.clone())
}

/// Organization-level settings (Hekatekey's `OrganizationSettings`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizationSettingsPatch {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sessions: Option<LifetimeOverrides>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization_code_ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interaction_ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_action_ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_code_ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_interval_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_link_ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admin_link_ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_ttl_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub brute_force: Option<BruteForce>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub otp_policy: Option<OtpPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub security_headers: Option<BrowserHeaders>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub languages: Option<Languages>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signing_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login_with_email_allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registration_email_as_username: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verify_email: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reset_password_allowed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edit_username_allowed: Option<bool>,
    /// Authenticator AMR references. `None` leaves a stored list alone.
    /// `Some`, including empty, replaces it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub amr_references: Option<Vec<AmrReference>>,
}

/// Settings that are deployment-wide in Hekatekey (`GlobalSettings`). The
/// import writes them only when the operator asks, since they affect every
/// organization.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalSettingsPatch {
    /// `signup`: `open` or `invite-only`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signup: Option<String>,
    /// `secureCookies`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secure_cookies: Option<bool>,
}

/// A client to create (or update on a re-run).
#[derive(Clone)]
pub struct PlannedClient {
    /// Keycloak's `clientId`, kept as an alias.
    pub keycloak_client_id: String,
    /// The Hekatekey id, derived from the realm and `clientId` so a re-run
    /// and a dry run name the same client ([`hekatekey_client_id`]).
    pub client_id: String,
    /// Not yet validated against the deployment's registration policy.
    pub metadata: ClientMetadata,
    /// The plaintext secret, for hashing. `None` for a public client.
    pub secret: Option<String>,
    /// Whether [`Self::secret`] was generated because the export masked
    /// Keycloak's.
    pub secret_generated: bool,
    /// Plaintext `client.secret.rotated`, hashed before the row is written.
    /// `None` when the export has none, or only a mask.
    pub rotated_secret: Option<String>,
    /// The export masked `client.secret.rotated`. On update the stored hash
    /// stays, and so does a creation or expiration time this metadata omits.
    /// On create a mask stores nothing.
    pub rotated_secret_masked: bool,
    /// [`Self::secret`] made ready before the import.
    pub issued: Option<IssuedSecret>,
    /// Consent, PKCE, its lifetimes, and its CORS origins besides the
    /// redirect URIs' own.
    pub policy: StoredClientPolicy,
    /// The fields of the representation kept as they are.
    pub extras: Map<String, Value>,
    /// Its client scopes; `None` for the realm's.
    pub scopes: Option<ScopeNames>,
    pub enabled: bool,
    /// Its `authorizationSettings`, when it has Authorization Services.
    pub authorization: Option<Value>,
    /// Its own protocol mappers.
    pub protocol_mappers: Vec<ProtocolMapper>,
}

/// A client secret as it is stored.
#[derive(Clone)]
pub struct IssuedSecret {
    pub hash: String,
    pub sealed: Option<SealedPrivateKey>,
    pub expires_at: Option<DateTime<Utc>>,
}

/// What [`seal_client_secret_jwt`] decided for one planned client.
pub enum ImportedClientSecret {
    /// This client does not authenticate with `client_secret_jwt`, or its
    /// secret is already sealed.
    Ready,
    /// Leave the client out. A hash alone cannot check the HMAC assertion.
    NeedsPassphrase,
    /// Seal this under the client's stored id before the row is written.
    Sealed(SealedPrivateKey),
}

/// Seal the plaintext secret of a `client_secret_jwt` client under `kek`,
/// bound to the label the token endpoint opens. `kek` is the import's
/// unseal key. A client that already carries a sealed secret is left as it is.
pub fn seal_client_secret_jwt(
    client: &PlannedClient,
    stored_client_id: &str,
    kek: Option<&KeyEncryptionKey>,
) -> Result<ImportedClientSecret, Error> {
    if client.metadata.auth_method() != TokenEndpointAuthMethod::ClientSecretJwt {
        return Ok(ImportedClientSecret::Ready);
    }
    if client
        .issued
        .as_ref()
        .is_some_and(|issued| issued.sealed.is_some())
    {
        return Ok(ImportedClientSecret::Ready);
    }
    let Some(kek) = kek else {
        return Ok(ImportedClientSecret::NeedsPassphrase);
    };
    let Some(secret) = client.secret.as_deref().filter(|secret| !secret.is_empty()) else {
        return Ok(ImportedClientSecret::NeedsPassphrase);
    };
    let sealed = seal_private_key(
        kek,
        &client_secret_seal_label(stored_client_id),
        secret.as_bytes(),
    )?;
    Ok(ImportedClientSecret::Sealed(sealed))
}

/// The roles in the scope of a client or of a client scope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedScopeMapping {
    pub scope: RoleScope,
    /// The membership roles its realm roles became ([`ImportOptions::role_map`]).
    pub membership: Vec<Role>,
}

/// A client scope to create, or to replace on a re-run.
#[derive(Clone, Debug, PartialEq)]
pub struct PlannedClientScope {
    pub name: String,
    /// As [`scope::parse`] keeps it.
    pub representation: Value,
    pub mappers: Vec<ProtocolMapper>,
}

impl std::fmt::Debug for PlannedClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedClient")
            .field("keycloak_client_id", &self.keycloak_client_id)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// A re-import whose `client.secret.rotated` is only a mask keeps the hash
/// already stored, and any creation or expiration time the new metadata left
/// out. The caller sets a new plaintext hash before this runs.
pub fn keep_masked_rotated_secret(metadata: &mut ClientMetadata, stored: &ClientMetadata) {
    if metadata.secret_rotated_hash.is_none() {
        metadata
            .secret_rotated_hash
            .clone_from(&stored.secret_rotated_hash);
    }
    if metadata.secret_rotated_creation_time.is_none() {
        metadata.secret_rotated_creation_time = stored.secret_rotated_creation_time;
    }
    if metadata.secret_rotated_expiration_time.is_none() {
        metadata.secret_rotated_expiration_time = stored.secret_rotated_expiration_time;
    }
}

/// A SAML client to create (or update on a re-run).
#[derive(Clone, Debug)]
pub struct PlannedSamlClient {
    /// Keycloak's `clientId`: the Service Provider's entity id.
    pub keycloak_client_id: String,
    pub client: UpdateSamlServiceProvider,
}

/// A realm or client role, kept for the realm-compatibility layer
/// (`realm_access` / `resource_access` claims).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlannedRole {
    /// `None` for a realm role; the Keycloak `clientId` for a client role.
    pub client: Option<String>,
    pub name: String,
    pub description: Option<String>,
    /// Attribute names to lists of values.
    pub attributes: Value,
    /// Keycloak's composite definition, as exported.
    pub composites: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlannedGroup {
    /// `/parent/child`.
    pub path: String,
    pub name: String,
    pub parent_path: Option<String>,
    pub description: Option<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub realm_roles: Vec<String>,
    pub client_roles: BTreeMap<String, Vec<String>>,
}

/// A link between an imported user and an upstream identity provider in the
/// same realm (`UserRepresentation.federatedIdentities`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlannedFederatedIdentity {
    /// Alias of the identity provider (OIDC or SAML).
    pub identity_provider: String,
    /// External subject (`userId`).
    pub user_id: String,
    /// External username/email (`userName`).
    pub user_name: Option<String>,
}

/// A pre-existing OAuth consent grant carried on an imported user
/// (`UserRepresentation.clientConsents`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PlannedConsent {
    /// Keycloak `clientId` of the OIDC client.
    pub client_id: String,
    /// Granted scope names.
    pub scopes: Vec<String>,
}

/// Composite roles attached to the realm's built-in `default-roles-{realm}`
/// role (`RealmRepresentation.defaultRole.composites`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct PlannedDefaultRoleComposites {
    pub realm: Vec<String>,
    pub client: BTreeMap<String, Vec<String>>,
}

impl PlannedDefaultRoleComposites {
    pub fn is_empty(&self) -> bool {
        self.realm.is_empty() && self.client.is_empty()
    }
}

/// A user to create (or update on a re-run).
#[derive(Clone, PartialEq, Eq)]
pub struct PlannedUser {
    pub keycloak_id: Option<String>,
    /// Lower case, as Keycloak stores it.
    pub username: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub enabled: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub display_name: Option<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub realm_roles: Vec<String>,
    pub client_roles: BTreeMap<String, Vec<String>>,
    /// Group paths.
    pub groups: Vec<String>,
    pub role: Role,
    /// A PHC string [`crate::credential::verify_password`] accepts.
    pub password_hash: Option<String>,
    /// Their authenticator apps, the preferred one first.
    pub otp: Vec<ImportedOtp>,
    pub passkeys: Vec<ImportedPasskey>,
    /// The unused recovery codes, as [`crate::mfa::verify_backup_code_hash`]
    /// checks them. Only with an authenticator app or a
    /// passkey.
    pub recovery_code_hashes: Vec<String>,
    /// The directory entry the user comes from.
    pub directory: Option<PlannedLink>,
    /// What the user must do before signing in, when the import makes them a
    /// member.
    pub required_actions: Vec<RequiredAction>,
    /// Pre-linked upstream identity provider accounts.
    pub federated_identities: Vec<PlannedFederatedIdentity>,
    /// Pre-granted OAuth client consents.
    pub consents: Vec<PlannedConsent>,
    /// `None` leaves a clock already stored. `Some(0)` clears it.
    pub not_before: Option<i64>,
}

impl std::fmt::Debug for PlannedUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PlannedUser")
            .field("username", &self.username)
            .field("email", &self.email)
            .field("has_password", &self.password_hash.is_some())
            .field("otp", &self.otp.len())
            .field("passkeys", &self.passkeys.len())
            .field("recovery_codes", &self.recovery_code_hashes.len())
            .finish_non_exhaustive()
    }
}

/// The service account of an imported client, as the export has it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedServiceAccount {
    /// The Keycloak `clientId` of its client.
    pub client: String,
    pub keycloak_id: Option<String>,
    pub enabled: bool,
    pub first_name: Option<String>,
    pub last_name: Option<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
    pub realm_roles: Vec<String>,
    pub client_roles: BTreeMap<String, Vec<String>>,
    /// Group paths.
    pub groups: Vec<String>,
}

/// Everything the import writes, and everything it reports.
#[derive(Clone, Debug, Default)]
pub struct ImportPlan {
    /// The realm name.
    pub realm: String,
    /// The organization's slug: the realm name, or [`ImportOptions::slug`].
    /// `/realms/{slug}/...` serves it.
    pub slug: String,
    pub display_name: String,
    pub organization_settings: OrganizationSettingsPatch,
    pub global_settings: GlobalSettingsPatch,
    pub required_actions: Vec<RealmAction>,
    /// Its client scopes; `None` leaves them to the first use of the realm.
    pub scopes: Option<Vec<NewScope>>,
    /// The configuration of its user profile, when it is not Keycloak's.
    pub user_profile: Option<Value>,
    /// Realm document fields persisted by CLI import (themes, events config,
    /// localizationTexts, webAuthnPolicy*, custom authenticationFlows and
    /// bindings, realm attributes, etc.).
    pub realm_document: Option<Value>,
    pub roles: Vec<PlannedRole>,
    /// Extra composites attached to the realm's built-in `default-roles-{realm}`.
    pub default_role_composites: PlannedDefaultRoleComposites,
    pub groups: Vec<PlannedGroup>,
    /// Canonical group paths (e.g. `/employees`) registered as realm default groups.
    pub default_groups: Vec<String>,
    /// The realm's client scopes, with the built-in ones the export's
    /// Keycloak did not have yet. Empty when the export names none.
    pub client_scopes: Vec<PlannedClientScope>,
    /// The scopes of the realm's new clients, when the export says.
    pub default_client_scopes: Option<ScopeNames>,
    pub scope_mappings: Vec<PlannedScopeMapping>,
    pub clients: Vec<PlannedClient>,
    pub directories: Vec<PlannedDirectory>,
    pub saml_clients: Vec<PlannedSamlClient>,
    /// The key the realm signs SAML with, when it has SAML clients.
    pub saml_key: Option<ExportedKey>,
    pub users: Vec<PlannedUser>,
    pub service_accounts: Vec<PlannedServiceAccount>,
    pub identity_providers: Vec<NewIdentityProvider>,
    pub saml_identity_providers: Vec<NewSamlIdentityProvider>,
    pub identity_provider_mappers: Vec<Value>,
    /// Keycloak sub-organizations carried by a CLI import (Admin API imports
    /// write them via `organizations::apply_imported` or this list).
    pub organizations: Vec<NewOrganization>,
    pub findings: Vec<Finding>,
}

/// A Keycloak user id as a UUID, when it is one (Keycloak's default). Not
/// one of the form this server derives from the id of a client
/// ([`crate::oauth_client::client_subject_uuid`]): those are its own.
pub(crate) fn uuid_of(keycloak_id: Option<&str>) -> Option<uuid::Uuid> {
    keycloak_id
        .and_then(|id| uuid::Uuid::parse_str(id).ok())
        .filter(|id| !id.is_nil() && id.get_version() != Some(uuid::Version::Custom))
}

impl PlannedServiceAccount {
    /// The id an import creates it with, kept for the `sub` of its tokens as
    /// [`PlannedUser::account_id`] is.
    pub fn account_id(&self) -> Option<uuid::Uuid> {
        uuid_of(self.keycloak_id.as_deref())
    }
}

impl PlannedUser {
    /// The account id an import creates for this user: Keycloak's own user
    /// id when it is a UUID (Keycloak's default), so the `sub` of their
    /// tokens, which migrated applications key their data on, stays the
    /// same (Keycloak `DefaultTokenManager` sets `sub` to the user id).
    /// `None` for any other id: the account gets a fresh one.
    pub fn account_id(&self) -> Option<uuid::Uuid> {
        uuid_of(self.keycloak_id.as_deref())
    }
}

impl ImportPlan {
    /// Whether a [`Severity::Error`] finding blocks the import.
    pub fn is_blocked(&self) -> bool {
        self.findings.iter().any(|f| f.severity == Severity::Error)
    }
}

/// Keycloak's own clients, which every realm has and Hekatekey replaces
/// with its own console and APIs.
pub const BUILT_IN_CLIENTS: [&str; 6] = [
    "account",
    "account-console",
    "admin-cli",
    "broker",
    "realm-management",
    "security-admin-console",
];

/// Realm roles every Keycloak realm has.
fn is_built_in_realm_role(realm: &str, name: &str) -> bool {
    name == "offline_access"
        || name == "uma_authorization"
        || name == format!("default-roles-{realm}")
}

/// Keycloak client scopes that are standard OpenID Connect / OAuth scopes
/// and keep their meaning in Hekatekey.
const STANDARD_SCOPES: [&str; 5] = ["profile", "email", "address", "phone", "offline_access"];

/// The Hekatekey client id for Keycloak client `client_id` of `realm`:
/// `wsc_` + 128 bits of SHA-256 over both, base64url — the shape
/// [`crate::oauth_client::looks_like_client_id`] accepts, stable across
/// runs.
pub fn hekatekey_client_id(realm: &str, client_id: &str) -> String {
    let mut digest = Sha256::new();
    digest.update(b"hekatekey keycloak import\0");
    digest.update(realm.as_bytes());
    digest.update(b"\0");
    digest.update(client_id.as_bytes());
    let bytes = digest.finalize();
    format!("{CLIENT_ID_PREFIX}{}", URL_SAFE_NO_PAD.encode(&bytes[..16]))
}

struct Report(Vec<Finding>);

impl Report {
    fn push(&mut self, severity: Severity, subject: impl Into<String>, message: impl Into<String>) {
        self.0.push(Finding {
            severity,
            subject: subject.into(),
            message: message.into(),
        });
    }
}

/// Turn `export` into a plan. Never fails: what cannot be imported becomes
/// a finding ([`ImportPlan::is_blocked`] tells whether anything blocks).
/// `generate_secret` supplies a fresh client secret where the export masked
/// one (the admin console's partial export).
pub fn plan_import(
    export: &RealmExport,
    options: &ImportOptions,
    generate_secret: &mut dyn FnMut() -> String,
) -> ImportPlan {
    let mut report = Report(Vec::new());
    let realm = export.realm.clone();
    let display_name = export
        .display_name
        .clone()
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| realm.clone());
    if export.enabled == Some(false) {
        report.push(
            Severity::Unmapped,
            "realm",
            "the realm is disabled in Keycloak; the organization is created active",
        );
    }
    let slug = options.slug.clone().unwrap_or_else(|| realm.clone());
    if !is_valid_slug(&slug) {
        report.push(
            Severity::Error,
            "realm",
            format!("{slug:?} cannot be an organization's slug ({SLUG_RULE}): pass --slug"),
        );
    }
    let (organization_settings, global_settings) = plan_settings(export, &mut report);
    let roles = plan_roles(export, options, &mut report);
    let default_role_composites = plan_default_role_composites(export, &mut report);
    let mut groups = Vec::new();
    for group in &export.groups {
        plan_group(group, None, &mut groups);
    }
    let default_groups = plan_default_groups(export, &groups, &mut report);
    let client_scopes = plan_client_scopes(export, &mut report);
    let default_client_scopes = plan_default_scopes(export);
    let scope_mappings = plan_scope_mappings(export, options);
    let clients: Vec<PlannedClient> = export
        .clients
        .iter()
        .filter_map(|client| plan_client(export, client, options, generate_secret, &mut report))
        .collect();
    let saml_clients: Vec<PlannedSamlClient> = export
        .clients
        .iter()
        .filter(|client| client.protocol.as_deref() == Some(saml_client::PROTOCOL))
        .filter_map(|client| plan_saml_client(client, options, &mut report))
        .collect();
    let saml_key = if saml_clients.is_empty() {
        None
    } else {
        plan_saml_key(export, &mut report)
    };
    for group in &groups {
        report_admin_roles(
            &format!("group:{}", group.path),
            &group.client_roles,
            &mut report,
        );
    }
    let directories = plan_directories(export, &mut report);
    let required_actions = plan_required_actions(export, &mut report);
    let actions = RealmActions::new(required_actions.clone());
    let oidc_client_ids: BTreeSet<&str> = clients
        .iter()
        .map(|c| c.keycloak_client_id.as_str())
        .collect();
    let users = plan_users(
        export,
        options,
        &groups,
        &directories,
        &actions,
        &oidc_client_ids,
        &mut report,
    );
    let service_accounts = plan_service_accounts(export, &groups, &mut report);
    let identity_provider_mappers = plan_identity_provider_mappers(export, &mut report);
    let organizations = plan_organizations(export, &mut report);
    let realm_document = plan_realm_document(export, &realm, &mut report);
    ImportPlan {
        realm,
        slug,
        display_name,
        organization_settings,
        global_settings,
        required_actions,
        scopes: None,
        user_profile: None,
        realm_document,
        identity_providers: Vec::new(),
        saml_identity_providers: Vec::new(),
        identity_provider_mappers,
        organizations,
        roles,
        default_role_composites,
        groups,
        default_groups,
        client_scopes,
        default_client_scopes,
        scope_mappings,
        clients,
        directories,
        saml_clients,
        saml_key,
        users,
        service_accounts,
        findings: report.0,
    }
}

// ── client scopes and protocol mappers ───────────────────────────────────

/// The roles in the scope of each client and client scope. Those Keycloak
/// ships are left out: everyone holds them, or they are of its own clients.
fn plan_scope_mappings(export: &RealmExport, options: &ImportOptions) -> Vec<PlannedScopeMapping> {
    let all = by_owner(&export.scope_mappings, &export.client_scope_mappings);
    let kept = all.into_iter().filter(|scope| {
        !matches!(&scope.owner, ScopeOwner::Client(id) if BUILT_IN_CLIENTS.contains(&id.as_str()))
    });
    kept.map(|mut scope| {
        let roles = scope.realm_roles.iter();
        let membership = roles.filter_map(|role| options.role_map.get(role).copied());
        let membership = membership.collect();
        scope
            .realm_roles
            .retain(|role| !is_built_in_realm_role(&export.realm, role));
        PlannedScopeMapping { scope, membership }
    })
    .collect()
}

/// The mappers of `subject` the server honours; the others are reported.
fn plan_mappers(mappers: &[Value], subject: &str, report: &mut Report) -> Vec<ProtocolMapper> {
    let mut kept: Vec<ProtocolMapper> = Vec::new();
    for representation in mappers {
        let name = representation
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let refused = match ProtocolMapper::parse(representation) {
            Ok(mapper) if kept.iter().any(|m| m.name == mapper.name) => {
                "another mapper has its name".to_string()
            }
            Ok(mapper) => match check_count(kept.len() + 1) {
                Ok(()) => {
                    kept.push(mapper);
                    continue;
                }
                Err(why) => why,
            },
            Err(why) => why,
        };
        report.push(
            Severity::Unmapped,
            subject,
            format!("protocol mapper {name:?} not imported: {refused}"),
        );
    }
    kept
}

fn plan_saml_mappers(mappers: &[Value], subject: &str, report: &mut Report) -> Vec<ProtocolMapper> {
    let mut kept: Vec<ProtocolMapper> = Vec::new();
    for representation in mappers {
        let name = representation
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let refused = match saml_client::parse_mapper(representation, None) {
            Ok(mapper) if kept.iter().any(|m| m.name == mapper.name) => {
                "another mapper has its name".to_string()
            }
            Ok(mapper) => match check_count(kept.len() + 1) {
                Ok(()) => {
                    kept.push(saml_client::to_protocol_mapper(mapper));
                    continue;
                }
                Err(why) => why,
            },
            Err(why) => why,
        };
        report.push(
            Severity::Unmapped,
            subject,
            format!("protocol mapper {name:?} not imported: {refused}"),
        );
    }
    kept
}

fn plan_client_scopes(export: &RealmExport, report: &mut Report) -> Vec<PlannedClientScope> {
    let mut planned: Vec<PlannedClientScope> = Vec::new();
    for scope in &export.client_scopes {
        let Some(mut scope) = scope.as_object().cloned() else {
            continue;
        };
        let is_saml = scope.get("protocol").and_then(Value::as_str) == Some(saml_client::PROTOCOL);
        let name = scope
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        let subject = format!("client-scope:{name}");
        let mappers = match scope.remove("protocolMappers") {
            Some(Value::Array(mappers)) => mappers,
            _ => Vec::new(),
        };
        match scope::parse(scope) {
            Ok((name, representation, _)) => planned.push(PlannedClientScope {
                name,
                representation,
                mappers: if is_saml {
                    plan_saml_mappers(&mappers, &subject, report)
                } else {
                    plan_mappers(&mappers, &subject, report)
                },
            }),
            Err(why) => report.push(Severity::Skipped, subject, why.message()),
        }
    }
    planned
}

fn plan_default_scopes(export: &RealmExport) -> Option<ScopeNames> {
    let default = export.default_default_client_scopes.clone();
    let optional = export.default_optional_client_scopes.clone();
    (default.is_some() || optional.is_some()).then(|| ScopeNames {
        default: with_new_builtins(export, default.unwrap_or_default()),
        optional: optional.unwrap_or_default(),
    })
}

/// The default scopes `names` and the built-in ones that carry claims an
/// older Keycloak wrote without a scope (`basic`, `acr`): its own upgrade
/// gives them to every client (`MigrateTo25_0_0`, `MigrateTo18_0_0`).
fn with_new_builtins(export: &RealmExport, mut names: Vec<String>) -> Vec<String> {
    let known = |name: &str| {
        export
            .client_scopes
            .iter()
            .any(|s| s.get("name").and_then(Value::as_str) == Some(name))
    };
    for name in ["acr", "basic"] {
        if !export.client_scopes.is_empty() && !known(name) && !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    }
    names
}

// ── realm settings ───────────────────────────────────────────────────────

/// The realm's session lifetimes; one out of range is reported and left to
/// the deployment.
fn plan_sessions(export: &RealmExport, report: &mut Report) -> Option<LifetimeOverrides> {
    let mut own = LifetimeOverrides::default();
    for (field, value) in &export.rest {
        if keycloak_realm::is_lifetime(field) && !value.is_null() {
            if let Err(problem) = keycloak_realm::set_lifetime(&mut own, field, value) {
                report.push(Severity::Changed, format!("realm.{field}"), problem);
            }
        }
    }
    (own != LifetimeOverrides::default()).then_some(own)
}

/// The other lifetimes, brought into the range each setting takes.
fn plan_lifetimes(export: &RealmExport, org: &mut OrganizationSettingsPatch, report: &mut Report) {
    for (field, own, min, max) in [
        (
            "accessCodeLifespan",
            &mut org.authorization_code_ttl_seconds,
            10,
            600,
        ),
        (
            "accessCodeLifespanLogin",
            &mut org.interaction_ttl_seconds,
            60,
            3600,
        ),
        (
            "accessCodeLifespanUserAction",
            &mut org.user_action_ttl_seconds,
            60,
            3600,
        ),
        (
            "oauth2DeviceCodeLifespan",
            &mut org.device_code_ttl_seconds,
            60,
            3600,
        ),
        (
            "oauth2DevicePollingInterval",
            &mut org.device_interval_seconds,
            1,
            60,
        ),
        (
            "actionTokenGeneratedByAdminLifespan",
            &mut org.admin_link_ttl_seconds,
            60,
            86_400,
        ),
        (
            "actionTokenGeneratedByUserLifespan",
            &mut org.user_link_ttl_seconds,
            60,
            86_400,
        ),
    ] {
        let Some(seconds) = export.rest.get(field).and_then(Value::as_i64) else {
            continue;
        };
        let clamped = seconds.clamp(min, max);
        *own = Some(clamped);
        if clamped != seconds {
            report.push(
                Severity::Changed,
                format!("realm.{field}"),
                format!("{seconds} s is outside {min} to {max} s; set to {clamped} s"),
            );
        }
    }
}

/// The realm's brute-force detection. A realm without it follows the
/// deployment's lockout: an import never turns protection off.
fn plan_brute_force(export: &RealmExport, report: &mut Report) -> Option<BruteForce> {
    match export.rest.get("bruteForceProtected") {
        Some(Value::Bool(true)) => {}
        Some(Value::Bool(false)) => {
            report.push(
                Severity::Changed,
                "realm.bruteForceProtected",
                "off in the realm; the organization follows the deployment's lockout until its \
                 `bruteForce.protected` is set to false",
            );
            return None;
        }
        _ => return None,
    }
    let mut own = BruteForce::default();
    for (field, value) in &export.rest {
        let one = Map::from_iter([(field.clone(), value.clone())]);
        if brute_force::is_brute_force(field) {
            match own.with(&one) {
                Ok(with) => own = with,
                Err(problem) => {
                    report.push(Severity::Changed, format!("realm.{field}"), problem);
                }
            }
        }
    }
    Some(own)
}

/// The realm's policy for one-time codes, if the export says one: a value
/// that cannot be is left at Keycloak's default.
fn plan_otp_policy(export: &RealmExport, report: &mut Report) -> Option<OtpPolicy> {
    let given = |(field, _): &(&String, &Value)| {
        otp_policy::is_otp_policy(field) || field.as_str() == "attributes"
    };
    let mut own = OtpPolicy::default();
    for (field, value) in export.rest.iter().filter(given) {
        match own.with(&Map::from_iter([(field.clone(), value.clone())])) {
            Ok(with) => own = with,
            Err(problem) => {
                report.push(Severity::Changed, format!("realm.{field}"), problem);
            }
        }
    }
    (own != OtpPolicy::default()).then_some(own)
}

/// The realm's password policy, without the rules that cannot be read.
fn plan_password_policy(export: &RealmExport, report: &mut Report) -> Option<String> {
    let policy = export.password_policy.as_deref()?.trim();
    let mut kept = Vec::new();
    for rule in policy.split(" and ").map(str::trim) {
        if rule.is_empty() {
            continue;
        }
        let name = rule.split('(').next().unwrap_or(rule);
        let subject = format!("realm.passwordPolicy.{name}");
        match PasswordRules::parse(rule) {
            Err(problem) => {
                let message = format!("password policy rule `{rule}` not carried over: {problem}");
                report.push(Severity::Unmapped, subject, message);
            }
            Ok(rules) => {
                if !rules.inert().is_empty() {
                    let message = match name {
                        "hashAlgorithm" | "hashIterations" => {
                            "Hekatekey hashes new passwords with Argon2id; imported hashes are \
                             verified as they are and rehashed at the first sign-in"
                        }
                        "passwordBlacklist" => {
                            "the built-in list of common passwords applies, not Keycloak's file"
                        }
                        _ => "kept without effect",
                    };
                    report.push(Severity::Unmapped, subject, message);
                }
                kept.push(rule);
            }
        }
    }
    (!kept.is_empty()).then(|| kept.join(" and "))
}

fn plan_security_headers(export: &RealmExport, report: &mut Report) -> Option<BrowserHeaders> {
    const FIELD: &str = "browserSecurityHeaders";
    let given = export.rest.get(FIELD)?.as_object()?;
    let problem = match BrowserHeaders::default().with(given) {
        Err(problem) => problem,
        Ok(own) => match own.problems().first() {
            None => {
                if own.framing_is_idle() {
                    let message = "has no effect while the policy's `frame-ancestors` is `'none'`";
                    let subject = format!("realm.{FIELD}.xFrameOptions");
                    report.push(Severity::Changed, subject, message);
                }
                return Some(own).filter(|own| *own != BrowserHeaders::default());
            }
            Some((field, message)) => format!("{field}: {message}"),
        },
    };
    let message = format!("not carried over; the deployment's apply: {problem}");
    report.push(Severity::Unmapped, format!("realm.{FIELD}"), message);
    None
}

fn plan_languages(export: &RealmExport, report: &mut Report) -> Option<Languages> {
    let given = |field: &str| export.rest.get(field).is_some_and(|value| !value.is_null());
    if !languages::FIELDS.into_iter().any(given) {
        return None;
    }
    let problem = match Languages::default().with(&export.rest) {
        Err(problem) => problem,
        Ok(own) => match own.problems().first() {
            None => return Some(own).filter(|own| *own != Languages::default()),
            Some((field, message)) => format!("{field}: {message}"),
        },
    };
    let message = format!("not carried over; pages come in every language: {problem}");
    report.push(Severity::Unmapped, "realm.supportedLocales", message);
    None
}

fn plan_settings(
    export: &RealmExport,
    report: &mut Report,
) -> (OrganizationSettingsPatch, GlobalSettingsPatch) {
    let mut org = OrganizationSettingsPatch::default();
    let mut global = GlobalSettingsPatch::default();

    // -1 is "as long as the session".
    if let Some(seconds) = export
        .access_token_lifespan
        .filter(|s| *s > 0 || *s == WHILE_SIGNED_IN)
    {
        let clamped = if seconds == WHILE_SIGNED_IN {
            3600
        } else {
            seconds.clamp(60, 3600)
        };
        org.access_token_ttl_seconds = Some(clamped);
        if clamped != seconds {
            report.push(
                Severity::Changed,
                "realm.accessTokenLifespan",
                format!("{seconds} s is outside Hekatekey's 60 to 3600 s; set to {clamped} s"),
            );
        }
    }
    org.sessions = plan_sessions(export, report);
    plan_lifetimes(export, &mut org, report);
    match export.ssl_required.as_deref() {
        Some("none") => report.push(
            Severity::Unmapped,
            "realm.sslRequired",
            "`none` is not carried over: Hekatekey expects HTTPS (secure cookies, https redirect \
             URIs except loopback)",
        ),
        Some(mode) => {
            global.secure_cookies = Some(true);
            report.push(
                Severity::Info,
                "realm.sslRequired",
                format!("`{mode}` maps to the deployment-wide secureCookies: true"),
            );
        }
        None => {}
    }
    org.login_with_email_allowed = export.login_with_email_allowed;
    org.registration_email_as_username = export.registration_email_as_username;
    org.verify_email = export.verify_email;
    org.reset_password_allowed = export.reset_password_allowed;
    org.edit_username_allowed = export.edit_username_allowed;
    if let Some(allowed) = export.registration_allowed {
        global.signup = Some(if allowed { "open" } else { "invite-only" }.to_string());
    }
    org.brute_force = plan_brute_force(export, report);
    org.password_policy = plan_password_policy(export, report);
    org.security_headers = plan_security_headers(export, report);
    org.languages = plan_languages(export, report);
    org.otp_policy = plan_otp_policy(export, report);
    if export.duplicate_emails_allowed == Some(true) {
        report.push(
            Severity::Unmapped,
            "realm.duplicateEmailsAllowed",
            "not carried over: an email names one account of the deployment, so of several users \
             with the same email only the first keeps it; the others sign in by user name",
        );
    }
    if let Some(raw) = export
        .default_signature_algorithm
        .as_deref()
        .map(str::trim)
        .filter(|alg| !alg.is_empty())
    {
        if let Some(alg) = crate::signing_key::SigningAlgorithm::parse(raw) {
            org.signing_algorithm = Some(alg.as_str().to_string());
            report.push(
                Severity::Info,
                "realm.defaultSignatureAlgorithm",
                format!(
                    "imported as this organization's signingAlgorithm ({}); clear the override to \
                     use the deployment default",
                    alg.as_str()
                ),
            );
        } else {
            report.push(
                Severity::Unmapped,
                "realm.defaultSignatureAlgorithm",
                format!(
                    "Keycloak signed with {raw}, which Hekatekey does not sign with; tokens will \
                     use the deployment's tokens.signingAlgorithm (supported per-realm values: \
                     ML-DSA-65, ML-DSA-87)"
                ),
            );
        }
    }
    if !export.identity_providers.is_empty() {
        report.push(
            Severity::Unmapped,
            "realm.identityProviders",
            format!(
                "{} identity provider(s) not imported: brokering is configured separately",
                export.identity_providers.len()
            ),
        );
        for provider in &export.identity_providers {
            let text = |name: &str| provider.get(name).and_then(Value::as_str);
            if text("providerId") == Some("twitter") {
                report.push(
                    Severity::Unmapped,
                    format!("identityProvider:{}", text("alias").unwrap_or("twitter")),
                    "Keycloak signs in to X with OAuth 1.0a and Hekatekey with OAuth 2.0: its \
                     consumer key and secret do not work here, so create an OAuth 2.0 client \
                     id and secret for the application at X",
                );
            }
        }
    }
    if !export.smtp_server.is_empty() {
        report.push(
            Severity::Unmapped,
            "realm.smtpServer",
            "not imported, because an export masks its password: set it on the realm with the \
             Keycloak Admin API; until then the deployment's mail server ([smtp] in \
             hekatekey.toml) delivers",
        );
    }
    if let Some(raw_flows) = &export.authentication_flows {
        let flows: Vec<FlowExport> = raw_flows
            .iter()
            .filter_map(|value| serde_json::from_value(value.clone()).ok())
            .collect();
        let configs = (!export.authenticator_config.is_empty())
            .then(|| Value::Array(export.authenticator_config.clone()));
        org.amr_references = Some(amr_references(
            &flows,
            configs
                .as_ref()
                .or_else(|| export.rest.get("authenticatorConfig")),
        ));
    }
    let federated = export.rest.get("federatedUsers").and_then(Value::as_array);
    if let Some(users) = federated.filter(|users| !users.is_empty()) {
        report.push(
            Severity::Skipped,
            "realm.federatedUsers",
            format!(
                "{} not imported: the roles, groups, credentials and consents Keycloak keeps for \
                 users it reads from elsewhere",
                users.len()
            ),
        );
    }
    let inert = keycloak_realm::realm_without_effect(&export.rest);
    if !inert.is_empty() {
        report.push(
            Severity::Unmapped,
            "realm",
            format!("without effect in Hekatekey: {}", inert.join(", ")),
        );
    }
    (org, global)
}

// ── roles and groups ─────────────────────────────────────────────────────

fn plan_roles(
    export: &RealmExport,
    options: &ImportOptions,
    report: &mut Report,
) -> Vec<PlannedRole> {
    let mut roles = Vec::new();
    let custom = export
        .roles
        .client
        .iter()
        .filter(|(client, _)| !BUILT_IN_CLIENTS.contains(&client.as_str()));
    for role in export
        .roles
        .realm
        .iter()
        .chain(custom.flat_map(|(_, roles)| roles))
    {
        let admin_roles = role
            .composites
            .as_ref()
            .and_then(|c| serde_json::from_value(c.get("client")?.clone()).ok())
            .unwrap_or_default();
        report_admin_roles(&format!("role:{}", role.name), &admin_roles, report);
    }
    for role in &export.roles.realm {
        if is_built_in_realm_role(&export.realm, &role.name) {
            continue;
        }
        if role.composite {
            report.push(
                Severity::Info,
                format!("role:{}", role.name),
                "composite role kept: its holders also hold every role it contains",
            );
        }
        roles.push(PlannedRole {
            client: None,
            name: role.name.clone(),
            description: role.description.clone(),
            attributes: json!(role.attributes),
            composites: role.composites.clone(),
        });
    }
    for (client, client_roles) in &export.roles.client {
        if BUILT_IN_CLIENTS.contains(&client.as_str()) {
            continue;
        }
        for role in client_roles {
            roles.push(PlannedRole {
                client: Some(client.clone()),
                name: role.name.clone(),
                description: role.description.clone(),
                attributes: json!(role.attributes),
                composites: role.composites.clone(),
            });
        }
    }
    for (keycloak, hekatekey) in &options.role_map {
        if !export.roles.realm.iter().any(|r| &r.name == keycloak) {
            report.push(
                Severity::Error,
                format!("role:{keycloak}"),
                "--map-role names a realm role the export does not have",
            );
        }
        if *hekatekey == Role::SuperAdmin {
            report.push(
                Severity::Error,
                format!("role:{keycloak}"),
                "a realm role never maps to super_admin (a platform operator)",
            );
        }
    }
    roles
}

fn plan_group(group: &GroupExport, parent: Option<&str>, out: &mut Vec<PlannedGroup>) {
    let path = group
        .path
        .clone()
        .unwrap_or_else(|| format!("{}/{}", parent.unwrap_or(""), group.name));
    out.push(PlannedGroup {
        path: path.clone(),
        name: group.name.clone(),
        parent_path: parent.map(str::to_string),
        description: group
            .description
            .as_deref()
            .filter(|d| !d.is_empty())
            .map(str::to_string),
        attributes: group.attributes.clone(),
        realm_roles: group.realm_roles.clone(),
        client_roles: group.client_roles.clone(),
    });
    for child in &group.sub_groups {
        plan_group(child, Some(&path), out);
    }
}

// ── clients ──────────────────────────────────────────────────────────────

/// Masked secrets in the admin console's partial export.
fn is_masked(secret: &str) -> bool {
    !secret.is_empty() && secret.chars().all(|c| c == '*')
}

/// Epoch seconds from a client attribute. A non-integer is reported and left
/// in the extras. Zero counts as set: a rotated secret with creation time 0
/// is still tried.
fn rotated_epoch(
    client: &ClientExport,
    name: &str,
    subject: &str,
    report: &mut Report,
) -> Option<i64> {
    let raw = client.attribute(name)?;
    match raw.parse::<i64>() {
        Ok(seconds) => Some(seconds),
        Err(_) => {
            report.push(
                Severity::Changed,
                subject,
                format!("{name} ({raw:?}) is not epoch seconds and was not imported"),
            );
            None
        }
    }
}

fn resolve_uri(client: &ClientExport, raw: &str) -> Result<String, String> {
    if raw.starts_with('/') {
        match client.root_url.as_deref() {
            Some(root) if root.starts_with("http") => {
                Ok(format!("{}{raw}", root.trim_end_matches('/')))
            }
            _ => Err(format!(
                "{raw:?} is relative and the client has no absolute rootUrl"
            )),
        }
    } else {
        Ok(raw.to_string())
    }
}

/// Exact URIs from a Keycloak URI list; wildcards are refused or dropped.
fn plan_uris(
    client: &ClientExport,
    subject: &str,
    field: &str,
    raw: &[String],
    options: &ImportOptions,
    report: &mut Report,
) -> Vec<String> {
    let mut out = Vec::new();
    for uri in raw {
        if uri.contains('*') {
            if options.drop_wildcard_redirects {
                report.push(
                    Severity::Changed,
                    subject,
                    format!(
                        "{field} {uri:?} dropped: a wildcard has no equivalent (URIs match \
                         exactly); register each exact URI"
                    ),
                );
            } else {
                report.push(
                    Severity::Error,
                    subject,
                    format!(
                        "{field} {uri:?} is a wildcard, which Hekatekey does not take (URIs \
                         match exactly). Replace it with exact URIs in Keycloak and export again, or \
                         pass --drop-wildcard-redirects to import without it"
                    ),
                );
            }
            continue;
        }
        match resolve_uri(client, uri) {
            Ok(uri) if crate::oauth_client::redirect_uri_carries_oidc_response_param(&uri) => {
                report.push(
                    Severity::Changed,
                    subject,
                    format!(
                        "{field} {uri:?} dropped: it already contains an OIDC response parameter"
                    ),
                );
            }
            Ok(uri) if !out.contains(&uri) => out.push(uri),
            Ok(_) => {}
            Err(e) => report.push(Severity::Changed, subject, format!("{field} dropped: {e}")),
        }
    }
    out
}

fn origin_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    match url.origin() {
        url::Origin::Tuple(..) => Some(url.origin().ascii_serialization()),
        url::Origin::Opaque(_) => None,
    }
}

/// The client's own lifetimes; an access token's is brought into Hekatekey's
/// 60 to 3600 seconds, and one the deployment does not reach is capped there.
/// One that cannot be kept is reported, and the others are.
fn plan_client_lifetimes(
    client: &ClientExport,
    subject: &str,
    report: &mut Report,
) -> ClientLifetimes {
    let attributes: Map<String, Value> = client.attributes.clone().into_iter().collect();
    let (mut own, problems) = keycloak_realm::client_lifetimes(&attributes);
    for problem in problems {
        let message = format!("not imported: {problem}");
        report.push(Severity::Changed, subject, message);
    }
    let asked = own.access_token_seconds;
    own.access_token_seconds = asked.map(|seconds| match seconds {
        WHILE_SIGNED_IN => seconds,
        seconds => seconds.clamp(60, 3600),
    });
    if own.access_token_seconds != asked {
        report.push(
            Severity::Changed,
            subject,
            "access.token.lifespan is brought into Hekatekey's 60 to 3600 s",
        );
    }
    let sessions = [
        &mut own.session_idle_seconds,
        &mut own.session_max_seconds,
        &mut own.offline_session_idle_seconds,
        &mut own.offline_session_max_seconds,
    ];
    let mut shortened = false;
    for seconds in sessions.into_iter().flatten() {
        shortened |= *seconds > MAX_LIFETIME_SECONDS;
        *seconds = MAX_LIFETIME_SECONDS.min(*seconds);
    }
    if shortened {
        report.push(
            Severity::Changed,
            subject,
            format!("its session lifetimes are at most {MAX_LIFETIME_SECONDS} s"),
        );
    }
    own
}

fn plan_saml_client(
    client: &ClientExport,
    options: &ImportOptions,
    report: &mut Report,
) -> Option<PlannedSamlClient> {
    let subject = format!("client:{}", client.client_id);
    let errors = |report: &Report| {
        let errors = report.0.iter().filter(|f| f.severity == Severity::Error);
        errors.count()
    };
    let before = errors(report);
    let redirect_uris = plan_uris(
        client,
        &subject,
        "redirect URI",
        &client.redirect_uris,
        options,
        report,
    );
    if errors(report) > before {
        return None;
    }
    let mut body = client.rest.clone();
    let known = json!({
        "clientId": client.client_id,
        "name": client.name.as_deref().filter(|n| !n.starts_with("${")),
        "enabled": client.enabled.unwrap_or(true),
        "rootUrl": client.root_url.as_deref().filter(|u| !u.starts_with("${")),
        "consentRequired": client.consent_required,
        "bearerOnly": client.bearer_only,
        "standardFlowEnabled": client.standard_flow_enabled.unwrap_or(true),
        "serviceAccountsEnabled": client.service_accounts_enabled,
        "frontchannelLogout": client.frontchannel_logout,
        "redirectUris": redirect_uris,
        "attributes": client.attributes,
        "protocolMappers": client.protocol_mappers,
    });
    if let Value::Object(known) = known {
        body.extend(known);
    }
    // An export of an old release has none: the default mapper applies.
    if let Some(scopes) = client
        .default_client_scopes
        .as_ref()
        .filter(|s| !s.is_empty())
    {
        body.insert("defaultClientScopes".to_string(), json!(scopes));
    }
    if let Some(scopes) = client
        .optional_client_scopes
        .as_ref()
        .filter(|s| !s.is_empty())
    {
        body.insert("optionalClientScopes".to_string(), json!(scopes));
    }
    if let Some(full) = client.full_scope_allowed {
        body.insert("fullScopeAllowed".to_string(), json!(full));
    }
    match saml_client::apply(&body, None) {
        Ok(wanted) => {
            for unsupported in wanted.unsupported {
                report.push(Severity::Changed, subject.clone(), unsupported);
            }
            Some(PlannedSamlClient {
                keycloak_client_id: client.client_id.clone(),
                client: wanted.client,
            })
        }
        Err(why) => {
            report.push(Severity::Skipped, subject, why);
            None
        }
    }
}

fn plan_saml_key(export: &RealmExport, report: &mut Report) -> Option<ExportedKey> {
    let providers = export.components.get(KEY_PROVIDER);
    let why = match providers.and_then(|providers| active_key(providers)) {
        Some(Ok(key)) => return Some(key),
        Some(Err(why)) => why,
        None => "the export has no active RS256 key".to_string(),
    };
    report.push(
        Severity::Changed,
        "realm.keys",
        format!(
            "the key the realm signs SAML with is not kept: {why}. Every service provider needs \
             the certificate of this server's metadata"
        ),
    );
    None
}

fn plan_client(
    export: &RealmExport,
    client: &ClientExport,
    options: &ImportOptions,
    generate_secret: &mut dyn FnMut() -> String,
    report: &mut Report,
) -> Option<PlannedClient> {
    let subject = format!("client:{}", client.client_id);
    if BUILT_IN_CLIENTS.contains(&client.client_id.as_str()) {
        report.push(
            Severity::Info,
            subject,
            if client.client_id == REALM_MANAGEMENT {
                "Keycloak built-in client: every realm has its own already"
            } else {
                "Keycloak built-in client, not imported (Hekatekey has its own console and APIs)"
            },
        );
        return None;
    }
    match client.protocol.as_deref() {
        None | Some("openid-connect") => {}
        // plan_saml_client
        Some(saml_client::PROTOCOL) => return None,
        Some(other) => {
            report.push(
                Severity::Skipped,
                subject,
                format!("clients of protocol {other:?} are not imported"),
            );
            return None;
        }
    }
    if client.bearer_only {
        report.push(
            Severity::Skipped,
            subject,
            "bearer-only: register the API as a Hekatekey resource server (RFC 8707) instead",
        );
        return None;
    }
    let mut metadata = ClientMetadata {
        client_name: client
            .name
            .clone()
            .filter(|n| !n.is_empty() && !n.starts_with("${")),
        ..ClientMetadata::default()
    };

    // Authentication.
    let mut secret = None;
    let mut secret_generated = false;
    if client.public_client {
        metadata.token_endpoint_auth_method = Some("none".to_string());
    } else {
        let authenticator = client
            .client_authenticator_type
            .as_deref()
            .unwrap_or("client-secret");
        match authenticator {
            "client-secret" | "client-secret-jwt" => {
                let hmac = authenticator == "client-secret-jwt";
                metadata.token_endpoint_auth_method = Some(
                    if hmac {
                        "client_secret_jwt"
                    } else {
                        "client_secret_basic"
                    }
                    .to_string(),
                );
                if hmac {
                    if let Some(alg) = client
                        .attribute("token.endpoint.auth.signing.alg")
                        .filter(|a| !matches!(*a, "any" | "unsigned"))
                    {
                        metadata.token_endpoint_auth_signing_alg = Some(alg.to_string());
                    }
                }
                report.push(
                    Severity::Info,
                    subject.clone(),
                    if hmac {
                        "client-secret-jwt: the secret is sealed when the import has the unseal \
                         passphrase, and the client is left out without it"
                    } else {
                        "client secret: registered for client_secret_basic (Keycloak also \
                         accepted client_secret_post)"
                    },
                );
                match client.secret.as_deref() {
                    Some(s) if !s.is_empty() && !is_masked(s) => secret = Some(s.to_string()),
                    _ => {
                        secret = Some(generate_secret());
                        secret_generated = true;
                        report.push(
                            Severity::Changed,
                            subject.clone(),
                            "the export has no readable secret (a partial export masks it): a \
                             new one was generated and is printed once",
                        );
                    }
                }
            }
            "client-jwt" => {
                metadata.token_endpoint_auth_method = Some("private_key_jwt".to_string());
                if let Some(alg) = client
                    .attribute("token.endpoint.auth.signing.alg")
                    .filter(|a| !matches!(*a, "any" | "unsigned"))
                {
                    metadata.token_endpoint_auth_signing_alg = Some(alg.to_string());
                }
                match client.attribute("jwks.url") {
                    Some(url) if client.attribute("use.jwks.url") != Some("false") => {
                        metadata.jwks_uri = Some(url.to_string())
                    }
                    _ => match client
                        .attribute("jwks.string")
                        .map(serde_json::from_str::<Value>)
                    {
                        Some(Ok(jwks)) => metadata.jwks = Some(jwks),
                        _ => {
                            let certificate = client.attribute("jwt.credential.certificate");
                            let public_key = client.attribute("jwt.credential.public.key");
                            match (certificate, public_key) {
                                (Some(pem), None)
                                    if crate::saml::jwk_from_certificate_pem(pem).is_ok() =>
                                {
                                    metadata.jwt_credential_certificate = Some(pem.to_string());
                                    metadata.jwt_credential_kid =
                                        client.attribute("jwt.credential.kid").map(str::to_string);
                                }
                                (None, Some(pem))
                                    if crate::saml::jwk_from_public_key_pem(pem).is_ok() =>
                                {
                                    metadata.jwt_credential_public_key = Some(pem.to_string());
                                    metadata.jwt_credential_kid =
                                        client.attribute("jwt.credential.kid").map(str::to_string);
                                }
                                (Some(_), Some(_)) => {
                                    report.push(
                                        Severity::Skipped,
                                        subject,
                                        "signed-JWT authentication has both \
                                         jwt.credential.certificate and \
                                         jwt.credential.public.key",
                                    );
                                    return None;
                                }
                                _ => {
                                    report.push(
                                        Severity::Skipped,
                                        subject,
                                        "signed-JWT authentication needs a JWKS, \
                                         jwt.credential.certificate, or \
                                         jwt.credential.public.key",
                                    );
                                    return None;
                                }
                            }
                        }
                    },
                }
            }
            "client-x509" => {
                let Some(subject_dn) = client
                    .attribute("x509.subjectdn")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    report.push(
                        Severity::Skipped,
                        subject,
                        "client-x509 client has no x509.subjectdn attribute",
                    );
                    return None;
                };
                let allow_regex =
                    client.attribute("x509.allow.regex.pattern.comparison") == Some("true");
                let issuer_dn = client
                    .attribute("x509.issuerdn")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let policy = crate::mtls::ClientX509Policy {
                    subject_dn: subject_dn.to_string(),
                    allow_regex,
                    issuer_dn: issuer_dn.clone(),
                };
                if let Err(why) = policy.validate() {
                    report.push(
                        Severity::Skipped,
                        subject,
                        format!("client-x509 configuration is invalid: {why}"),
                    );
                    return None;
                }
                metadata.token_endpoint_auth_method = Some("tls_client_auth".to_string());
                metadata.tls_client_auth_subject_dn = Some(subject_dn.to_string());
                if allow_regex {
                    metadata.tls_client_auth_subject_dn_regex = Some(true);
                }
                metadata.tls_client_auth_issuer_dn = issuer_dn;
            }
            other => {
                report.push(
                    Severity::Skipped,
                    subject,
                    format!(
                        "client authenticator `{other}` is not imported: register it in Hekatekey"
                    ),
                );
                return None;
            }
        }
    }

    // Grants. `use.refresh.tokens` does not remove the refresh grant:
    // Keycloak still accepts an old refresh token and omits the new one.
    metadata.use_refresh_tokens =
        crate::keycloak_client::use_refresh_tokens_enabled(client.attribute("use.refresh.tokens"));
    let mut grants = Vec::new();
    if client.standard_flow_enabled.unwrap_or(true) {
        grants.push(GRANT_AUTHORIZATION_CODE.to_string());
        grants.push(GRANT_REFRESH_TOKEN.to_string());
    }
    let asked = client.rest.get("authorizationServicesEnabled") == Some(&json!(true));
    if asked && client.public_client {
        report.push(
            Severity::Unmapped,
            subject.clone(),
            "authorization services on a public client: they need a confidential client",
        );
    }
    let authorization = (asked && !client.public_client).then(|| {
        let settings = client.rest.get("authorizationSettings");
        settings
            .filter(|s| s.is_object())
            .cloned()
            .unwrap_or(json!({}))
    });
    // As in Keycloak, a resource server has its service account.
    if client.service_accounts_enabled || authorization.is_some() {
        if client.public_client {
            report.push(
                Severity::Unmapped,
                subject.clone(),
                "service accounts on a public client: client_credentials needs a confidential \
                 client",
            );
        } else {
            grants.push(GRANT_CLIENT_CREDENTIALS.to_string());
        }
    }
    if client.implicit_flow_enabled {
        report.push(
            Severity::Unmapped,
            subject.clone(),
            "implicit flow not enabled: OAuth 2.1 removed it; use the authorization code flow \
             with PKCE",
        );
    }
    if client.direct_access_grants_enabled {
        grants.push(GRANT_PASSWORD.to_string());
        let refresh = GRANT_REFRESH_TOKEN.to_string();
        if !grants.contains(&refresh) {
            grants.push(refresh);
        }
    }
    // Device authorization. Keycloak `isOAuth2DeviceAuthorizationGrantEnabled`
    // is `Boolean.parseBoolean` (only the word true, any case). Absent stays
    // off. `attribute` does not trim, so a padded word stays off.
    if client
        .attribute("oauth2.device.authorization.grant.enabled")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        grants.push(GRANT_DEVICE_CODE.to_string());
    }
    // JWT authorization grant. Keycloak `getJWTAuthorizationGrantEnabled`
    // is `Boolean.parseBoolean` (only the word true, any case). Absent stays
    // off. `attribute` does not trim, so a padded word stays off.
    if client
        .attribute("oauth2.jwt.authorization.grant.enabled")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        grants.push(GRANT_JWT_BEARER.to_string());
    }
    // The allow-list. Keycloak splits on `##` and does not trim the ends.
    // `attribute` drops an empty string, so read the map: an empty value is
    // present and refuses every issuer. Absent stays unset.
    if let Some(value) = client
        .attributes
        .get("oauth2.jwt.authorization.grant.idp")
        .and_then(Value::as_str)
    {
        metadata.jwt_authorization_grant_idp = Some(value.to_string());
    }
    // The audience map. Keycloak deserializes a JSON list of `{key,value}`
    // and groups by identity-provider alias. `attribute` drops an empty
    // string, so read the map: an empty value is present and refuses.
    // The raw string is kept, including spaces. Absent stays unset.
    if let Some(value) = client
        .attributes
        .get("oauth2.jwt.authorization.grant.audience")
        .and_then(Value::as_str)
    {
        metadata.jwt_authorization_grant_audience = Some(value.to_string());
    }
    // Standard token exchange. Keycloak `isStandardTokenExchangeEnabled`
    // is `Boolean.parseBoolean` (only the word true, any case). Absent stays
    // off. `attribute` does not trim, so a padded word stays off. A client
    // that is only listed in the subject token `aud` still cannot exchange it.
    if client
        .attribute("standard.token.exchange.enabled")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        grants.push(TOKEN_EXCHANGE_GRANT.to_string());
    }
    // CIBA. Keycloak `CibaConfig.isOIDCCIBAGrantEnabled` is
    // `Boolean.parseBoolean` (only the word true, any case). Absent stays
    // off. `attribute` does not trim, so a padded word stays off.
    if client
        .attribute("oidc.ciba.grant.enabled")
        .is_some_and(|value| value.eq_ignore_ascii_case("true"))
    {
        grants.push(GRANT_CIBA.to_string());
        if let Some(mode) = client
            .attribute("ciba.backchannel.token.delivery.mode")
            .filter(|m| !matches!(*m, "any" | "unsigned"))
        {
            metadata.backchannel_token_delivery_mode = Some(mode.to_string());
        }
        if let Some(endpoint) = client.attribute("ciba.backchannel.client.notification.endpoint") {
            metadata.backchannel_client_notification_endpoint = Some(endpoint.to_string());
        }
        if let Some(alg) = client
            .attribute("ciba.backchannel.auth.request.signing.alg")
            .filter(|a| !matches!(*a, "any" | "unsigned"))
        {
            metadata.backchannel_authentication_request_signing_alg = Some(alg.to_string());
        }
        if let Some(flag) = client.attribute("ciba.backchannel.user.code.parameter") {
            metadata.backchannel_user_code_parameter = Some(flag.eq_ignore_ascii_case("true"));
        }
    }
    if grants.is_empty() {
        report.push(
            Severity::Skipped,
            subject,
            "no grant type OAuth 2.1 keeps is enabled",
        );
        return None;
    }
    let code_flow = grants.iter().any(|g| g == GRANT_AUTHORIZATION_CODE);
    metadata.response_types = Some(if code_flow {
        vec!["code".to_string()]
    } else {
        Vec::new()
    });
    metadata.grant_types = Some(grants);

    // Redirect URIs.
    metadata.redirect_uris = plan_uris(
        client,
        &subject,
        "redirect URI",
        &client.redirect_uris,
        options,
        report,
    );
    if code_flow && metadata.redirect_uris.is_empty() {
        // An Error already explains a refused wildcard; otherwise say why.
        if !report
            .0
            .iter()
            .any(|f| f.subject == subject && f.severity == Severity::Error)
        {
            report.push(
                Severity::Skipped,
                subject,
                "the authorization code flow is enabled but no exact redirect URI remains",
            );
        }
        return None;
    }

    // PKCE.
    let pkce = client.attribute("pkce.code.challenge.method");
    let require_pkce = client.public_client || pkce == Some("S256");
    match pkce {
        Some("S256") => {}
        Some(other) => report.push(
            Severity::Changed,
            subject.clone(),
            format!("PKCE method {other:?}: Hekatekey accepts S256 only"),
        ),
        None if client.public_client => report.push(
            Severity::Changed,
            subject.clone(),
            "PKCE (S256) becomes required: Hekatekey requires it from every public client",
        ),
        None => {}
    }

    let mut rest = client.rest.clone();
    rest.insert("attributes".into(), json!(client.attributes));
    let mut inert = keycloak_realm::client_without_effect(&rest);
    if authorization.is_some() {
        inert.retain(|field| field != "authorizationSettings");
    }
    if !inert.is_empty() {
        report.push(
            Severity::Unmapped,
            subject.clone(),
            format!("without effect in Hekatekey: {}", inert.join(", ")),
        );
    }
    let lifetimes = plan_client_lifetimes(client, &subject, report);
    if let Some(raw) = client.attribute("token.endpoint.auth.signing.max.exp") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            let parsed = trimmed
                .bytes()
                .all(|b| b.is_ascii_digit())
                .then(|| trimmed.parse::<i64>().ok())
                .flatten();
            match parsed {
                Some(seconds) if (1..=MAX_ASSERTION_MAX_EXP_SECONDS).contains(&seconds) => {
                    metadata.token_endpoint_auth_signing_max_exp = Some(seconds);
                }
                Some(seconds) if seconds > MAX_ASSERTION_MAX_EXP_SECONDS => {
                    metadata.token_endpoint_auth_signing_max_exp =
                        Some(MAX_ASSERTION_MAX_EXP_SECONDS);
                    report.push(
                        Severity::Changed,
                        subject.clone(),
                        format!(
                            "token.endpoint.auth.signing.max.exp ({seconds} s) exceeds \
                             Hekatekey's maximum of {MAX_ASSERTION_MAX_EXP_SECONDS} s; set to \
                             {MAX_ASSERTION_MAX_EXP_SECONDS} s"
                        ),
                    );
                }
                _ => {
                    report.push(
                        Severity::Changed,
                        subject.clone(),
                        format!(
                            "token.endpoint.auth.signing.max.exp ({raw:?}) is not a positive \
                             number of seconds and was not imported"
                        ),
                    );
                }
            }
        }
    }

    // Sender-constrained tokens. Keycloak `isUseDPoP` and `isUseMtlsHokToken`
    // are `Boolean.parseBoolean` (only the word true, any case). Absent stays
    // unset. `attribute` does not trim, so a padded word stays off.
    if let Some(value) = client.attribute("dpop.bound.access.tokens") {
        metadata.dpop_bound_access_tokens = Some(value.eq_ignore_ascii_case("true"));
    }
    if let Some(value) = client.attribute("tls.client.certificate.bound.access.tokens") {
        metadata.tls_client_certificate_bound_access_tokens =
            Some(value.eq_ignore_ascii_case("true"));
    }

    // Logout.
    if client.frontchannel_logout {
        if let Some(url) = client.attribute("frontchannel.logout.url") {
            metadata.frontchannel_logout_uri = Some(url.to_string());
            // Keycloak `isFrontChannelLogoutSessionRequired`: absent stays on.
            // A present value is `Boolean.parseBoolean` (only the word true,
            // any case). `attribute` does not trim, so a padded word stays off.
            let session = match client.attribute("frontchannel.logout.session.required") {
                None => true,
                Some(value) => value.eq_ignore_ascii_case("true"),
            };
            metadata.frontchannel_logout_session_required = Some(session);
        }
    }
    if let Some(url) = client.attribute("backchannel.logout.url") {
        metadata.backchannel_logout_uri = Some(url.to_string());
        // Keycloak `isBackchannelLogoutSessionRequired` is `Boolean.parseBoolean`.
        // Absent is off. Only the word true, any case, keeps `sid`.
        // `attribute` does not trim, so a padded word stays off.
        metadata.backchannel_logout_session_required = Some(
            client
                .attribute("backchannel.logout.session.required")
                .is_some_and(|value| value.eq_ignore_ascii_case("true")),
        );
    }
    if let Some(value) = client.attribute("logout.confirmation.enabled") {
        // Keycloak `isLogoutConfirmationEnabled` defaults to false and then
        // uses `Boolean.parseBoolean` (only the word true, any case).
        metadata.logout_confirmation_enabled = Some(value.eq_ignore_ascii_case("true"));
    }
    if let Some(value) = client.attribute("backchannel.logout.revoke.offline.tokens") {
        // Keycloak `getBackchannelLogoutRevokeOfflineTokens` is the same rule.
        metadata.backchannel_logout_revoke_offline_tokens =
            Some(value.eq_ignore_ascii_case("true"));
    }
    if let Some(value) = client.attribute("client.introspection.response.allow.jwt.claim.enabled") {
        metadata.introspection_response_jwt_claim = Some(value.eq_ignore_ascii_case("true"));
    }
    if let Some(raw) = client.attribute("client.secret.expiration.time") {
        match raw.parse::<i64>() {
            Ok(seconds) if seconds > 0 => metadata.secret_expiration_time = Some(seconds),
            Ok(_) => {}
            Err(_) => report.push(
                Severity::Changed,
                subject.clone(),
                format!(
                    "client.secret.expiration.time ({raw:?}) is not epoch seconds and was not \
                     imported"
                ),
            ),
        }
    }
    // Hashed by the store before the transaction. A mask keeps the stored
    // hash on update; absent or empty clears it, because the metadata is
    // replaced whole. The plaintext is removed below so it is not an extra.
    let mut rotated_secret = None;
    let mut rotated_secret_masked = false;
    match client.attribute("client.secret.rotated") {
        Some(value) if is_masked(value) => rotated_secret_masked = true,
        Some(value) => rotated_secret = Some(value.to_string()),
        None => {}
    }
    metadata.secret_rotated_creation_time = rotated_epoch(
        client,
        "client.secret.rotated.creation.time",
        &subject,
        report,
    );
    metadata.secret_rotated_expiration_time = rotated_epoch(
        client,
        "client.secret.rotated.expiration.time",
        &subject,
        report,
    );
    if let Some(raw) = client.attribute("post.logout.redirect.uris") {
        let mut listed: Vec<String> = Vec::new();
        for uri in raw.split("##").filter(|u| !u.is_empty()) {
            if uri == "+" {
                listed.extend(metadata.redirect_uris.iter().cloned());
            } else {
                listed.push(uri.to_string());
            }
        }
        let uris = plan_uris(
            client,
            &subject,
            "post-logout redirect URI",
            &listed,
            options,
            report,
        );
        if !uris.is_empty() {
            metadata.post_logout_redirect_uris = Some(uris);
        }
    }

    // Scopes.
    let mut scopes = vec!["openid".to_string()];
    for scope in client
        .default_client_scopes
        .iter()
        .chain(&client.optional_client_scopes)
        .flatten()
    {
        if STANDARD_SCOPES.contains(&scope.as_str()) && !scopes.contains(scope) {
            scopes.push(scope.clone());
        }
    }
    metadata.scope = Some(scopes.join(" "));
    let names = (client.default_client_scopes.is_some() || client.optional_client_scopes.is_some())
        .then(|| ScopeNames {
            default: with_new_builtins(
                export,
                client.default_client_scopes.clone().unwrap_or_default(),
            ),
            optional: client.optional_client_scopes.clone().unwrap_or_default(),
        });
    let protocol_mappers = plan_mappers(&client.protocol_mappers, &subject, report);

    // CORS. `+` is stored and expanded at issuance, so an explicit origin
    // that matches a redirect stays in the list.
    let mut web_origins = Vec::new();
    for origin in &client.web_origins {
        if origin == "+" {
            if !web_origins.iter().any(|kept| kept == "+") {
                web_origins.push("+".to_string());
            }
            continue;
        }
        if origin.contains('*') {
            report.push(
                Severity::Changed,
                subject.clone(),
                format!("web origin {origin:?} dropped: wildcards are not allowed"),
            );
            continue;
        }
        match origin_of(origin) {
            Some(canonical) => {
                if !web_origins.contains(&canonical) {
                    web_origins.push(canonical);
                }
            }
            None => report.push(
                Severity::Changed,
                subject.clone(),
                format!("web origin {origin:?} dropped: not an origin"),
            ),
        }
    }
    if client.consent_required {
        report.push(
            Severity::Info,
            subject.clone(),
            "consent required: Hekatekey shows its consent screen",
        );
    }

    let mut body = client.rest.clone();
    body.insert("webOrigins".into(), json!(client.web_origins));
    if let Some(root) = client.root_url.as_deref().filter(|u| !u.starts_with("${")) {
        body.insert("rootUrl".into(), root.into());
    }
    if client.frontchannel_logout {
        body.insert("frontchannelLogout".into(), true.into());
    }
    // One that asks for consent starts without the full scope.
    let full = client
        .full_scope_allowed
        .unwrap_or(!client.consent_required);
    body.insert("fullScopeAllowed".into(), full.into());
    let mut attributes: Map<String, Value> = client.attributes.clone().into_iter().collect();
    attributes.remove("token.endpoint.auth.signing.max.exp");
    attributes.remove("client.secret.rotated");
    // Strip owned grant toggle attributes so a padded/non-true value (e.g.
    // " true ") does not remain in extras and silently enable the grant on a
    // subsequent unrelated Admin API PUT.
    for grant_attr in [
        "oauth2.device.authorization.grant.enabled",
        "oidc.ciba.grant.enabled",
        "standard.token.exchange.enabled",
        "oauth2.jwt.authorization.grant.enabled",
    ] {
        attributes.remove(grant_attr);
    }
    if secret_generated && !attributes.contains_key("client.secret.creation.time") {
        attributes.insert(
            "client.secret.creation.time".into(),
            json!(chrono::Utc::now().timestamp().to_string()),
        );
    }
    let extras = kept_fields(&body, attributes, &metadata.to_json(), Map::new());
    Some(PlannedClient {
        keycloak_client_id: client.client_id.clone(),
        client_id: hekatekey_client_id(&export.realm, &client.client_id),
        metadata,
        secret,
        secret_generated,
        rotated_secret,
        rotated_secret_masked,
        issued: None,
        policy: StoredClientPolicy {
            first_party: !client.consent_required,
            require_pkce,
            lifetimes,
            web_origins,
            ..StoredClientPolicy::default()
        },
        extras,
        scopes: names,
        enabled: client.enabled != Some(false),
        authorization,
        protocol_mappers,
    })
}

// ── users and credentials ────────────────────────────────────────────────

fn role_rank(role: Role) -> u8 {
    match role {
        Role::Viewer => 0,
        Role::Member => 1,
        Role::Admin => 2,
        Role::Owner => 3,
        Role::SuperAdmin => 4,
    }
}

/// The user's groups that the export has.
fn known_groups(
    user: &UserExport,
    subject: &str,
    group_paths: &BTreeSet<&str>,
    report: &mut Report,
) -> Vec<String> {
    user.groups
        .iter()
        .filter(|path| {
            let known = group_paths.contains(path.as_str());
            if !known {
                report.push(
                    Severity::Skipped,
                    subject,
                    format!("group {path} is not in the export"),
                );
            }
            known
        })
        .cloned()
        .collect()
}

/// The user's realm roles besides Keycloak's built-in ones.
fn mapped_realm_roles(export: &RealmExport, user: &UserExport) -> Vec<String> {
    user.realm_roles
        .iter()
        .filter(|r| !is_built_in_realm_role(&export.realm, r))
        .cloned()
        .collect()
}

/// Name the `realm-management` roles held that open nothing here.
fn report_admin_roles(
    subject: &str,
    client_roles: &BTreeMap<String, Vec<String>>,
    report: &mut Report,
) {
    let unknown: Vec<&str> = client_roles
        .get(REALM_MANAGEMENT)
        .into_iter()
        .flatten()
        .map(String::as_str)
        .filter(|name| !AdminRole::ALL.iter().any(|r| r.name() == *name))
        .collect();
    if !unknown.is_empty() {
        report.push(
            Severity::Unmapped,
            subject,
            format!(
                "realm-management roles without a counterpart in Hekatekey: {}",
                unknown.join(", ")
            ),
        );
    }
}

fn plan_service_accounts(
    export: &RealmExport,
    groups: &[PlannedGroup],
    report: &mut Report,
) -> Vec<PlannedServiceAccount> {
    let group_paths: BTreeSet<&str> = groups.iter().map(|g| g.path.as_str()).collect();
    let mut accounts = Vec::new();
    for user in &export.users {
        let Some(client) = &user.service_account_client_id else {
            continue;
        };
        let subject = format!("user:{}", user.username);
        if !user.credentials.is_empty() || user.email.is_some() {
            report.push(
                Severity::Unmapped,
                subject.clone(),
                "a service account has no email and no credential of its own: they are not imported",
            );
        }
        report_admin_roles(&subject, &user.client_roles, report);
        accounts.push(PlannedServiceAccount {
            client: client.clone(),
            keycloak_id: user.id.clone(),
            enabled: user.enabled.unwrap_or(true),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            attributes: user.attributes.clone(),
            realm_roles: mapped_realm_roles(export, user),
            client_roles: user.client_roles.clone(),
            groups: known_groups(user, &subject, &group_paths, report),
        });
    }
    accounts
}

fn plan_directories(export: &RealmExport, report: &mut Report) -> Vec<PlannedDirectory> {
    let providers = export.components.get(STORAGE_PROVIDER);
    let (directories, notes) = import::plan(providers.map_or(&[], Vec::as_slice));
    for note in notes {
        let severity = if note.left_out {
            Severity::Skipped
        } else {
            Severity::Changed
        };
        report.push(severity, note.subject, note.message);
    }
    directories
}

/// The realm's required actions. One this server does not have is reported:
/// nobody will be asked for it.
fn plan_required_actions(export: &RealmExport, report: &mut Report) -> Vec<RealmAction> {
    const SUBJECT: &str = "realm.requiredActions";
    let mut actions = Vec::new();
    let mut absent = Vec::new();
    for exported in &export.required_actions {
        let provider = exported.provider_id.as_deref().unwrap_or(&exported.alias);
        let known = RequiredAction::parse(&exported.alias);
        let Some(action) = known.filter(|action| action.alias() == provider) else {
            if exported.enabled {
                absent.push(match exported.default_action {
                    true => format!("{} (a default action)", exported.alias),
                    false => exported.alias.clone(),
                });
            }
            continue;
        };
        if !exported.config.is_empty() {
            report.push(
                Severity::Unmapped,
                SUBJECT,
                format!(
                    "the configuration of {} is not carried over",
                    exported.alias
                ),
            );
        }
        if exported.default_action && !action.can_be_demanded() {
            report.push(
                Severity::Unmapped,
                SUBJECT,
                format!("{} cannot be a default action here", exported.alias),
            );
        }
        let initial = RealmAction::initial(action);
        actions.push(RealmAction {
            action,
            name: exported.name.clone().unwrap_or(initial.name),
            enabled: exported.enabled,
            default_action: exported.default_action && action.can_be_demanded(),
            priority: exported.priority,
        });
    }
    if !absent.is_empty() {
        report.push(
            Severity::Unmapped,
            SUBJECT,
            format!("actions this server does not have: {}", absent.join(", ")),
        );
    }
    actions
}

/// Whether `action` is one a user of `directory` can never do here: the
/// directory keeps their credentials, and their name and email.
fn is_directorys(
    action: RequiredAction,
    user: &UserExport,
    email: Option<&str>,
    directory: &PlannedDirectory,
) -> bool {
    if action.changes_credentials() {
        return action != RequiredAction::UpdatePassword || !directory.takes_passwords;
    }
    let has = |text: Option<&str>| text.is_some_and(|text| !text.trim().is_empty());
    let complete = has(email) && has(user.first_name.as_deref()) && has(user.last_name.as_deref());
    action == RequiredAction::UpdateProfile && !directory.unsynced && !complete
}

/// What `user` must do before signing in; what is left out is reported.
fn required_actions(
    user: &UserExport,
    subject: &str,
    actions: &RealmActions,
    email: Option<&str>,
    directory: Option<&PlannedDirectory>,
    report: &mut Report,
) -> Vec<RequiredAction> {
    let mut demanded = Vec::new();
    let (mut left_out, mut disabled) = (Vec::new(), Vec::new());
    let (mut impossible, mut waiting) = (Vec::new(), Vec::new());
    let theirs = |action| directory.is_some_and(|from| is_directorys(action, user, email, from));
    let gives_email = user.required_actions.iter().any(|alias| {
        RequiredAction::parse(alias) == Some(RequiredAction::UpdateProfile)
            && !theirs(RequiredAction::UpdateProfile)
    });
    let no_credentials = directory.is_none()
        && !user.federated_identities.is_empty()
        && user.credentials.iter().all(|own| own.kind != "password");
    for alias in &user.required_actions {
        match RequiredAction::parse(alias).filter(|action| action.can_be_demanded()) {
            None => left_out.push(alias.as_str()),
            Some(action) if demanded.contains(&action) => {}
            Some(RequiredAction::VerifyEmail) if email.is_none() && !gives_email => {
                impossible.push(alias.as_str())
            }
            Some(action) if theirs(action) => impossible.push(alias.as_str()),
            Some(action) => {
                if !actions.get(action).enabled {
                    disabled.push(alias.as_str());
                } else if no_credentials && action.changes_credentials() {
                    waiting.push(alias.as_str());
                }
                demanded.push(action);
            }
        }
    }
    for (severity, aliases, what) in [
        (
            Severity::Unmapped,
            left_out,
            "required actions not carried over",
        ),
        (
            Severity::Unmapped,
            impossible,
            "required actions not carried over, which the user could never do: their directory \
             keeps what they change, or there is no email to verify",
        ),
        (
            Severity::Changed,
            disabled,
            "required actions the realm has disabled, asked only if it enables them",
        ),
        (
            Severity::Changed,
            waiting,
            "required actions asked once the user has a password or passkey here",
        ),
    ] {
        if !aliases.is_empty() {
            report.push(severity, subject, format!("{what}: {}", aliases.join(", ")));
        }
    }
    demanded
}

/// The roles of an export that are, or contain, one of `realm-management`'s.
/// A role is one client's, or (`None`) the realm's.
struct AdminReach(BTreeSet<(Option<String>, String)>);

impl AdminReach {
    fn new(export: &RealmExport) -> Self {
        let parse_composites = |value: &Value| {
            let mut realm = Vec::new();
            let mut client = BTreeMap::new();
            let Some(obj) = value.as_object() else {
                return (realm, client);
            };
            if let Some(arr) = obj.get("realm").and_then(Value::as_array) {
                for name in arr.iter().filter_map(Value::as_str) {
                    realm.push(name.to_string());
                }
            }
            if let Some(map) = obj.get("client").and_then(Value::as_object) {
                for (id, arr) in map {
                    if let Some(arr) = arr.as_array() {
                        let names: Vec<String> = arr
                            .iter()
                            .filter_map(Value::as_str)
                            .map(str::to_string)
                            .collect();
                        if !names.is_empty() {
                            client.insert(id.clone(), names);
                        }
                    }
                }
            }
            (realm, client)
        };
        let realm = export.roles.realm.iter().map(|role| (None, role));
        let clients = export.roles.client.iter();
        let clients =
            clients.flat_map(|(id, roles)| roles.iter().map(move |role| (Some(id.clone()), role)));
        let composites: Vec<_> = realm
            .chain(clients)
            .filter_map(|(client, role)| {
                let (r, c) = parse_composites(role.composites.as_ref()?);
                Some(((client, role.name.clone()), r, c))
            })
            .collect();
        let built_in = AdminRole::ALL.into_iter();
        let mut reach = AdminReach(
            built_in
                .map(|role| (Some(REALM_MANAGEMENT.into()), role.name().into()))
                .collect(),
        );
        // Until a round over them finds no other.
        loop {
            let known = reach.0.len();
            for (role, realm_names, client_names) in &composites {
                if reach.any(realm_names, client_names) {
                    reach.0.insert(role.clone());
                }
            }
            if reach.0.len() == known {
                return reach;
            }
        }
    }

    fn has(&self, client: Option<&str>, role: &str) -> bool {
        self.0
            .contains(&(client.map(str::to_string), role.to_string()))
    }

    fn any(&self, realm: &[String], client: &BTreeMap<String, Vec<String>>) -> bool {
        realm.iter().any(|role| self.has(None, role))
            || client
                .iter()
                .any(|(id, roles)| roles.iter().any(|role| self.has(Some(id), role)))
    }

    /// Whether members of the group at `path` hold one of them, from it or
    /// from a group around it.
    fn in_group(&self, groups: &[PlannedGroup], path: &str) -> bool {
        let mut next = Some(path);
        while let Some(path) = next {
            let Some(group) = groups.iter().find(|group| group.path == path) else {
                return false;
            };
            if self.any(&group.realm_roles, &group.client_roles) {
                return true;
            }
            next = group.parent_path.as_deref();
        }
        false
    }
}

fn plan_users(
    export: &RealmExport,
    options: &ImportOptions,
    groups: &[PlannedGroup],
    directories: &[PlannedDirectory],
    actions: &RealmActions,
    oidc_client_ids: &BTreeSet<&str>,
    report: &mut Report,
) -> Vec<PlannedUser> {
    let mut users: Vec<PlannedUser> = Vec::new();
    let mut emails = BTreeSet::new();
    let group_paths: BTreeSet<&str> = groups.iter().map(|g| g.path.as_str()).collect();
    let reach = AdminReach::new(export);
    let admin_groups: BTreeSet<&str> = group_paths
        .iter()
        .copied()
        .filter(|path| reach.in_group(groups, path))
        .collect();
    for user in &export.users {
        let subject = format!("user:{}", user.username);
        if user.service_account_client_id.is_some() {
            continue; // plan_service_accounts
        }
        let username = user.username.trim().to_lowercase();
        if username.is_empty() {
            report.push(Severity::Skipped, subject, "no username");
            continue;
        }
        let mut email = user
            .email
            .as_deref()
            .map(str::trim)
            .filter(|e| !e.is_empty())
            .map(str::to_string);
        if let Some(raw) = email.take_if(|e| usable_email(e).is_none()) {
            report.push(
                Severity::Changed,
                subject.clone(),
                format!("{raw:?} is not an email address: imported without an email"),
            );
        }
        if let Some(raw) = email.take_if(|e| !emails.insert(e.to_lowercase())) {
            report.push(
                Severity::Changed,
                subject.clone(),
                format!(
                    "{raw} is used by another user of the realm: imported without an email, so \
                     the user signs in by user name and cannot reset the password by email"
                ),
            );
        }
        let mut federated_identities = Vec::new();
        for link in &user.federated_identities {
            let alias = link
                .get("identityProvider")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let ext_id = link.get("userId").and_then(Value::as_str).filter(|s| {
                !s.trim().is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)
            });
            let ext_name = link
                .get("userName")
                .and_then(Value::as_str)
                .filter(|s| {
                    !s.trim().is_empty() && s.len() <= 512 && !s.chars().any(char::is_control)
                })
                .map(str::to_string);
            match (alias, ext_id) {
                (Some(alias), Some(ext_id)) => {
                    if !federated_identities
                        .iter()
                        .any(|l: &PlannedFederatedIdentity| {
                            l.identity_provider.eq_ignore_ascii_case(alias)
                        })
                    {
                        federated_identities.push(PlannedFederatedIdentity {
                            identity_provider: alias.to_string(),
                            user_id: ext_id.to_string(),
                            user_name: ext_name,
                        });
                    }
                }
                _ => {
                    report.push(
                        Severity::Skipped,
                        subject.clone(),
                        "federated identity entry missing valid identityProvider or userId",
                    );
                }
            }
        }
        let mut user_groups = known_groups(user, &subject, &group_paths, report);
        let mut realm_roles = mapped_realm_roles(export, user);
        let mut client_roles = user.client_roles.clone();
        let federated = user.federation_link.as_deref();
        let directory = federated.and_then(|id| directories.iter().find(|d| d.component.id == id));
        if directory.is_some() {
            let mut refused = Vec::new();
            let mut keep = |administers: bool, name: String| {
                if administers {
                    refused.push(name);
                }
                !administers
            };
            realm_roles.retain(|role| keep(reach.has(None, role), role.clone()));
            for (client, roles) in &mut client_roles {
                roles
                    .retain(|role| keep(reach.has(Some(client), role), format!("{client}.{role}")));
            }
            client_roles.retain(|_, roles| !roles.is_empty());
            user_groups.retain(|path| keep(admin_groups.contains(path.as_str()), path.clone()));
            if !refused.is_empty() {
                report.push(
                    Severity::Skipped,
                    subject.clone(),
                    format!(
                        "whoever answers for a directory could sign in as its users, so none \
                         administers the realm: imported without {}",
                        refused.join(", ")
                    ),
                );
            }
        }
        let link = directory.and_then(|directory| {
            directory.link(&user.attributes, &user_groups, &realm_roles, &client_roles)
        });
        let from = directory.filter(|_| link.is_some());
        let mut required_actions =
            required_actions(user, &subject, actions, email.as_deref(), from, report);
        let mut password_hash = None;
        let mut otp: Vec<ImportedOtp> = Vec::new();
        let mut passkeys: Vec<ImportedPasskey> = Vec::new();
        let mut recovery_code_hashes = Vec::new();
        if federated.is_some() && link.is_none() {
            report.push(
                Severity::Skipped,
                subject.clone(),
                "password lives in a federated user store that is not imported, or the export \
                 does not say which of its entries the user is: imported without a password",
            );
        } else {
            // Under any other mode only the directory's password counts.
            let own_password = directory.is_none_or(|directory| directory.unsynced);
            let mut passwords: Vec<&CredentialExport> = user
                .credentials
                .iter()
                .filter(|c| c.kind == "password" && own_password)
                .collect();
            passwords.sort_by_key(|c| c.priority.unwrap_or(0));
            if let Some(credential) = passwords.first() {
                match password_hash_from_keycloak(credential) {
                    Ok(hash) => {
                        password_hash = Some(hash);
                        if credential.temporary == Some(true)
                            && !required_actions.contains(&RequiredAction::UpdatePassword)
                        {
                            required_actions.push(RequiredAction::UpdatePassword);
                        }
                    }
                    Err(e) => report.push(
                        Severity::Skipped,
                        subject.clone(),
                        format!("password not imported ({e}); the user resets it"),
                    ),
                }
            }
            let mut otps: Vec<&CredentialExport> = user
                .credentials
                .iter()
                .filter(|c| c.kind == "otp")
                .collect();
            otps.sort_by_key(|c| c.priority.unwrap_or(0));
            for credential in otps {
                let refused = match otp_from_keycloak(credential) {
                    Ok(_) if otp.len() == MAX_OTP_DEVICES => {
                        format!("an OTP device beyond the first {MAX_OTP_DEVICES} is not imported")
                    }
                    Ok(device) => {
                        otp.push(device);
                        continue;
                    }
                    Err(e) => {
                        format!("OTP credential not imported ({e}); the user enrolls again")
                    }
                };
                report.push(Severity::Skipped, subject.clone(), refused);
            }
            for other in &user.credentials {
                match other.kind.as_str() {
                    "password" | "otp" | RECOVERY_CODES => {}
                    WEBAUTHN | WEBAUTHN_PASSWORDLESS => match passkey_from_keycloak(other) {
                        Ok(passkey) => {
                            let known = passkeys
                                .iter()
                                .any(|own| own.credential_id == passkey.credential_id);
                            if passkeys.len() == MAX_IMPORTED_PASSKEYS {
                                report.push(
                                    Severity::Skipped,
                                    subject.clone(),
                                    format!(
                                        "a passkey beyond the first {MAX_IMPORTED_PASSKEYS} is \
                                         not imported"
                                    ),
                                );
                            } else if !known {
                                passkeys.push(passkey);
                            }
                        }
                        Err(e) => report.push(
                            Severity::Skipped,
                            subject.clone(),
                            format!("passkey not imported ({e}); the user registers it again"),
                        ),
                    },
                    kind => report.push(
                        Severity::Skipped,
                        subject.clone(),
                        format!("credential type `{kind}` is not imported"),
                    ),
                }
            }
            // Keycloak keeps one set.
            let recovery = user.credentials.iter().find(|c| c.kind == RECOVERY_CODES);
            match recovery.map(recovery_codes_from_keycloak) {
                None => {}
                Some(Ok(hashes)) if hashes.is_empty() => {}
                Some(Ok(_)) if otp.is_empty() && passkeys.is_empty() => report.push(
                    Severity::Skipped,
                    subject.clone(),
                    "recovery codes not imported: here they stand in for an authenticator app or \
                     a passkey, and the user has neither",
                ),
                Some(Ok(hashes)) => recovery_code_hashes = hashes,
                Some(Err(e)) => report.push(
                    Severity::Skipped,
                    subject.clone(),
                    format!("recovery codes not imported ({e}); the user makes new ones"),
                ),
            }
        }
        let mut role = Role::Member;
        for realm_role in &user.realm_roles {
            if let Some(mapped) = options.role_map.get(realm_role) {
                if *mapped != Role::SuperAdmin && role_rank(*mapped) > role_rank(role) {
                    role = *mapped;
                }
            }
        }
        if link.is_some() && role.can_manage() {
            report.push(
                Severity::Skipped,
                subject.clone(),
                format!(
                    "the role map gives {} to a user of a directory: whoever answers for the \
                     directory could sign in with it, so the user is imported as a member",
                    role.as_str()
                ),
            );
            role = Role::Member;
        }
        report_admin_roles(&subject, &client_roles, report);
        let not_before = match user.not_before {
            None => None,
            Some(seconds) if (0..=i64::from(i32::MAX)).contains(&seconds) => Some(seconds),
            Some(_) => {
                report.push(
                    Severity::Error,
                    subject.clone(),
                    "notBefore: seconds since the epoch, or 0 for no limit".to_string(),
                );
                continue;
            }
        };
        let display_name = match (&user.first_name, &user.last_name) {
            (Some(f), Some(l)) => Some(format!("{f} {l}")),
            (Some(n), None) | (None, Some(n)) => Some(n.clone()),
            (None, None) => None,
        };
        let consents = plan_user_consents(user, &subject, oidc_client_ids, report);
        users.push(PlannedUser {
            keycloak_id: user.id.clone(),
            username,
            email_verified: user.email_verified && email.is_some(),
            email,
            enabled: user.enabled.unwrap_or(true),
            first_name: user.first_name.clone(),
            last_name: user.last_name.clone(),
            display_name,
            attributes: user.attributes.clone(),
            realm_roles,
            client_roles,
            groups: user_groups,
            role,
            password_hash,
            otp,
            passkeys,
            recovery_code_hashes,
            directory: link,
            required_actions,
            federated_identities,
            consents,
            not_before,
        });
    }
    users
}

fn plan_user_consents(
    user: &UserExport,
    subject: &str,
    oidc_client_ids: &BTreeSet<&str>,
    report: &mut Report,
) -> Vec<PlannedConsent> {
    let mut consents: Vec<PlannedConsent> = Vec::new();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for raw in &user.client_consents {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let Some(client_id) = obj
            .get("clientId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if !oidc_client_ids.contains(client_id) {
            report.push(
                Severity::Unmapped,
                subject,
                format!("client consent for unknown or skipped client {client_id:?} not imported"),
            );
            continue;
        }
        let scopes: Vec<String> = obj
            .get("grantedClientScopes")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && !s.chars().any(char::is_whitespace) && s.len() <= 255)
            .map(str::to_string)
            .collect();
        if scopes.is_empty() {
            continue;
        }
        if let Some(&idx) = seen.get(client_id) {
            for s in scopes {
                if !consents[idx].scopes.contains(&s) && consents[idx].scopes.len() < 64 {
                    consents[idx].scopes.push(s);
                }
            }
        } else if consents.len() < 128 {
            seen.insert(client_id.to_string(), consents.len());
            let mut deduped = Vec::new();
            for s in scopes {
                if !deduped.contains(&s) && deduped.len() < 64 {
                    deduped.push(s);
                }
            }
            consents.push(PlannedConsent {
                client_id: client_id.to_string(),
                scopes: deduped,
            });
        }
    }
    consents
}

fn plan_default_groups(
    export: &RealmExport,
    groups: &[PlannedGroup],
    report: &mut Report,
) -> Vec<String> {
    let known: BTreeSet<&str> = groups.iter().map(|g| g.path.as_str()).collect();
    let mut out = Vec::new();
    for raw in &export.default_groups {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let path = format!("/{}", trimmed.trim_start_matches('/'));
        if !known.contains(path.as_str()) {
            report.push(
                Severity::Unmapped,
                "realm.defaultGroups",
                format!("default group {path:?} is not in the export"),
            );
            continue;
        }
        if !out.contains(&path) && out.len() < MAX_DEFAULT_GROUPS {
            out.push(path);
        }
    }
    out
}

fn plan_default_role_composites(
    export: &RealmExport,
    report: &mut Report,
) -> PlannedDefaultRoleComposites {
    let mut out = PlannedDefaultRoleComposites::default();
    let Some(default_role) = export.default_role.as_ref().and_then(Value::as_object) else {
        return out;
    };
    let Some(composites) = default_role.get("composites").and_then(Value::as_object) else {
        return out;
    };
    if let Some(realm_roles) = composites.get("realm").and_then(Value::as_array) {
        for r in realm_roles.iter().filter_map(Value::as_str) {
            let name = r.trim();
            if name.is_empty() || is_built_in_realm_role(&export.realm, name) {
                continue;
            }
            if !out.realm.iter().any(|existing| existing == name) {
                out.realm.push(name.to_string());
            }
        }
    }
    if let Some(client_map) = composites.get("client").and_then(Value::as_object) {
        for (cid, roles_val) in client_map {
            if BUILT_IN_CLIENTS.contains(&cid.as_str()) && cid != REALM_MANAGEMENT {
                continue;
            }
            let Some(arr) = roles_val.as_array() else {
                continue;
            };
            let names: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            if !names.is_empty() {
                if cid == REALM_MANAGEMENT {
                    report.push(
                        Severity::Unmapped,
                        "realm.defaultRole",
                        "realm-management roles in defaultRole composites are not imported automatically",
                    );
                    continue;
                }
                out.client.insert(cid.clone(), names);
            }
        }
    }
    out
}

fn plan_identity_provider_mappers(export: &RealmExport, report: &mut Report) -> Vec<Value> {
    let mut out = Vec::new();
    let mut seen: BTreeSet<(String, String)> = BTreeSet::new();
    for raw in &export.identity_provider_mappers {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let alias = obj
            .get("identityProviderAlias")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let kind = obj
            .get("identityProviderMapper")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        let subject = format!("identityProviderMapper:{alias}/{name}");
        if name.is_empty() || name.len() > idp_mapper::MAX_NAME_LEN || alias.is_empty() {
            report.push(
                Severity::Skipped,
                subject,
                "identity provider mapper missing valid name or identityProviderAlias",
            );
            continue;
        }
        if !idp_mapper::is_known_kind(kind) {
            report.push(
                Severity::Skipped,
                subject,
                format!("identity provider mapper kind {kind:?} is not supported"),
            );
            continue;
        }
        let config = match idp_mapper::validate_config(obj.get("config")) {
            Ok(cfg) => cfg,
            Err(why) => {
                report.push(Severity::Skipped, subject, why);
                continue;
            }
        };
        if !seen.insert((alias.to_ascii_lowercase(), name.to_ascii_lowercase())) {
            continue;
        }
        if out.len() >= idp_mapper::MAX_MAPPERS {
            report.push(
                Severity::Skipped,
                subject,
                "maximum number of identity provider mappers exceeded",
            );
            break;
        }
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .and_then(|s| Uuid::parse_str(s).ok())
            .unwrap_or_else(Uuid::now_v7)
            .to_string();
        out.push(json!({
            "id": id,
            "name": name,
            "identityProviderAlias": alias,
            "identityProviderMapper": kind,
            "config": config,
        }));
    }
    out
}

fn is_valid_org_redirect_url(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 4000 || raw.chars().any(char::is_control) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(raw) else {
        return false;
    };
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return false;
    }
    match parsed.scheme() {
        "https" => parsed.host().is_some(),
        "http" => match parsed.host() {
            Some(url::Host::Domain(host)) => host.eq_ignore_ascii_case("localhost"),
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            None => false,
        },
        _ => false,
    }
}

fn plan_organizations(export: &RealmExport, report: &mut Report) -> Vec<NewOrganization> {
    let mut out = Vec::new();
    let mut seen_names: BTreeSet<String> = BTreeSet::new();
    for raw in &export.organizations {
        let Some(obj) = raw.as_object() else {
            continue;
        };
        let name = obj
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .unwrap_or_default();
        if name.is_empty() || name.len() > 255 {
            report.push(
                Severity::Skipped,
                "organization",
                "organization missing valid name",
            );
            continue;
        }
        let alias = obj
            .get("alias")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 255)
            .unwrap_or(name);
        if !seen_names.insert(name.to_ascii_lowercase()) {
            continue;
        }
        let id = obj
            .get("id")
            .and_then(Value::as_str)
            .and_then(|s| uuid_of(Some(s)));
        let enabled = obj.get("enabled").and_then(Value::as_bool).unwrap_or(true);
        let description = obj
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 4000)
            .map(str::to_string);
        let redirect_url = obj
            .get("redirectUrl")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| is_valid_org_redirect_url(s))
            .map(str::to_string);
        let mut domains = Vec::new();
        if let Some(raw_domains) = obj.get("domains").and_then(Value::as_array) {
            for d in raw_domains.iter().take(100) {
                let Some(dobj) = d.as_object() else {
                    continue;
                };
                if let Some(dname) = dobj
                    .get("name")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && s.len() <= 255)
                {
                    let verified = dobj
                        .get("verified")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    domains.push(NewOrganizationDomain {
                        name: dname.to_ascii_lowercase(),
                        verified,
                    });
                }
            }
        }
        let mut attributes = BTreeMap::new();
        if let Some(raw_attrs) = obj.get("attributes").and_then(Value::as_object) {
            for (k, v) in raw_attrs.iter().take(100) {
                let vals: Vec<String> = match v {
                    Value::Array(arr) => arr
                        .iter()
                        .filter_map(Value::as_str)
                        .take(100)
                        .map(str::to_string)
                        .collect(),
                    Value::String(s) => vec![s.clone()],
                    _ => Vec::new(),
                };
                if !vals.is_empty() {
                    attributes.insert(k.clone(), vals);
                }
            }
        }
        let mut members = Vec::new();
        if let Some(raw_members) = obj.get("members").and_then(Value::as_array) {
            for m in raw_members.iter().take(10_000) {
                let Some(mobj) = m.as_object() else {
                    continue;
                };
                let mid = mobj
                    .get("id")
                    .and_then(Value::as_str)
                    .and_then(|s| uuid_of(Some(s)));
                let username = mobj
                    .get("username")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if mid.is_some() || username.is_some() {
                    members.push(NewOrganizationMember { id: mid, username });
                }
            }
        }
        let mut identity_providers = Vec::new();
        if let Some(raw_idps) = obj.get("identityProviders").and_then(Value::as_array) {
            for idp in raw_idps.iter().take(100) {
                let alias_val = idp.as_str().or_else(|| {
                    idp.as_object()
                        .and_then(|o| o.get("alias").and_then(Value::as_str))
                });
                if let Some(a) = alias_val.map(str::trim).filter(|s| !s.is_empty()) {
                    identity_providers.push(a.to_string());
                }
            }
        }
        if out.len() >= 1_000 {
            break;
        }
        out.push(NewOrganization {
            id,
            name: name.to_string(),
            alias: alias.to_string(),
            enabled,
            description,
            redirect_url,
            domains,
            attributes,
            members,
            identity_providers,
        });
    }
    out
}

/// Build the realm document fields persisted by CLI `import-keycloak` so
/// `GET /admin/realms/{realm}`, `GET /events/config`, `/localization`, and
/// custom `authenticationFlows` reflect the imported realm immediately.
fn plan_realm_document(export: &RealmExport, realm: &str, report: &mut Report) -> Option<Value> {
    const EXCLUDED: &[&str] = &[
        "id",
        "realm",
        "displayName",
        "enabled",
        "notBefore",
        "smtpServer",
        "defaultSignatureAlgorithm",
        "accessTokenLifespan",
        "accessCodeLifespan",
        "accessCodeLifespanLogin",
        "actionTokenGeneratedByAdminLifespan",
        "actionTokenGeneratedByUserLifespan",
        "oauth2DeviceCodeLifespan",
        "oauth2DevicePollingInterval",
        "registrationAllowed",
        "verifyEmail",
        "loginWithEmailAllowed",
        "registrationEmailAsUsername",
        "resetPasswordAllowed",
        "editUsernameAllowed",
        "duplicateEmailsAllowed",
        "passwordPolicy",
        "browserSecurityHeaders",
        "privateKey",
        "codeSecret",
    ];
    let mut doc = Map::new();
    for (key, value) in &export.rest {
        let k = key.as_str();
        if value.is_null()
            || k.starts_with("_hk")
            || EXCLUDED.contains(&k)
            || keycloak_realm::REALM_COLLECTIONS.contains(&k)
            || keycloak_realm::is_lifetime(k)
            || brute_force::is_brute_force(k)
            || otp_policy::is_otp_policy(k)
            || languages::FIELDS.contains(&k)
            || keycloak_auth_flows::FLOW_BINDING_DEFAULTS
                .iter()
                .any(|(b, _)| *b == k)
        {
            continue;
        }
        if k == "localizationTexts" {
            if let Err(why) = keycloak_realm::validate_localization_texts_structure(value) {
                report.push(Severity::Skipped, "realm.localizationTexts", why);
                continue;
            }
        }
        doc.insert(key.clone(), value.clone());
    }

    // Validate and normalize custom authentication flows, authenticator
    // configs, and flow bindings.
    let mut flow_body = Map::new();
    if let Some(flows) = export
        .authentication_flows
        .as_ref()
        .filter(|flows| !flows.is_empty())
    {
        flow_body.insert(
            keycloak_auth_flows::FIELD.into(),
            Value::Array(flows.clone()),
        );
    }
    if !export.authenticator_config.is_empty() {
        flow_body.insert(
            keycloak_auth_flows::CONFIG_FIELD.into(),
            Value::Array(export.authenticator_config.clone()),
        );
    }
    for (binding, _) in keycloak_auth_flows::FLOW_BINDING_DEFAULTS {
        if let Some(val) = export.rest.get(binding) {
            flow_body.insert(binding.to_string(), val.clone());
        }
    }
    if !flow_body.is_empty() {
        match keycloak_auth_flows::plan_imported_flows(
            realm,
            &flow_body,
            |_alias, flow| flow.get("builtIn").and_then(Value::as_bool) == Some(true),
            |_alias, _cfg| false,
        ) {
            Ok(imported_flows) => {
                let mut val = Value::Object(doc);
                imported_flows.apply_to_document(&mut val);
                doc = match val {
                    Value::Object(m) => m,
                    _ => Map::new(),
                };
            }
            Err(errs) => {
                for err in errs {
                    report.push(Severity::Skipped, "realm.authenticationFlows", err);
                }
            }
        }
    }

    (!doc.is_empty()).then_some(Value::Object(doc))
}

/// Render [`NewOrganization`] entries into the realm document's
/// `_hkOrganizations` representation, resolving member usernames/UUIDs against
/// `users_by_name` and `users_by_id`.
pub fn render_imported_organizations(
    organizations: &[NewOrganization],
    users_by_id: &BTreeSet<Uuid>,
    users_by_name: &BTreeMap<String, Uuid>,
) -> Vec<Value> {
    let mut out = Vec::with_capacity(organizations.len());
    for org in organizations {
        let id = org.id.unwrap_or_else(Uuid::now_v7).to_string();
        let mut resolved_members: Vec<String> = Vec::with_capacity(org.members.len());
        for member in &org.members {
            let found = member
                .id
                .filter(|uid| users_by_id.contains(uid))
                .or_else(|| {
                    member
                        .username
                        .as_deref()
                        .and_then(user_name_key)
                        .and_then(|key| users_by_name.get(&key).copied())
                });
            if let Some(uid) = found {
                let id_str = uid.to_string();
                if !resolved_members.contains(&id_str) {
                    resolved_members.push(id_str);
                }
            }
        }
        let domains: Vec<Value> = org
            .domains
            .iter()
            .map(|d| json!({ "name": d.name, "verified": d.verified }))
            .collect();
        let mut attrs = Map::new();
        for (k, v) in &org.attributes {
            attrs.insert(k.clone(), json!(v));
        }
        let mut entry = json!({
            "id": id,
            "name": org.name,
            "alias": org.alias,
            "enabled": org.enabled,
            "domains": domains,
            "attributes": Value::Object(attrs),
            "members": resolved_members,
            "identityProviders": org.identity_providers,
        });
        if let Some(description) = &org.description {
            entry["description"] = json!(description);
        }
        if let Some(redirect_url) = &org.redirect_url {
            entry["redirectUrl"] = json!(redirect_url);
        }
        out.push(entry);
    }
    out
}

#[derive(Deserialize)]
struct SecretData {
    value: String,
    #[serde(default)]
    salt: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct PasswordCredentialData {
    hash_iterations: Option<u32>,
    algorithm: Option<String>,
    additional_parameters: BTreeMap<String, Vec<String>>,
}

fn decode_b64(raw: &str, what: &str) -> Result<Vec<u8>, String> {
    STANDARD
        .decode(raw.trim())
        .or_else(|_| STANDARD_NO_PAD.decode(raw.trim().trim_end_matches('=')))
        .map_err(|_| format!("{what} is not base64"))
}

/// The most memory (KiB), passes and lanes an imported Argon2 hash may ask
/// for, and the most memory times passes: every sign-in attempt pays it.
/// Keycloak's defaults are 7168 KiB, 5 passes, 1 lane.
const MAX_ARGON2_MEMORY: u32 = 65_536;
const MAX_ARGON2_ITERATIONS: u32 = 10;
const MAX_ARGON2_PARALLELISM: u32 = 4;
const MAX_ARGON2_WORK: u64 = 262_144;

/// A Keycloak `password` credential as a PHC string
/// [`crate::credential::verify_password`] accepts:
/// `$pbkdf2-sha256$i=27500$<salt>$<hash>` for PBKDF2, `$argon2id$v=19$...`
/// for Argon2.
pub fn password_hash_from_keycloak(credential: &CredentialExport) -> Result<String, String> {
    let secret: SecretData = serde_json::from_str(credential.secret_data.as_deref().unwrap_or(""))
        .map_err(|_| "unreadable secretData".to_string())?;
    let data: PasswordCredentialData =
        serde_json::from_str(credential.credential_data.as_deref().unwrap_or("{}"))
            .map_err(|_| "unreadable credentialData".to_string())?;
    let hash = decode_b64(&secret.value, "the hash")?;
    let salt = decode_b64(secret.salt.as_deref().unwrap_or(""), "the salt")?;
    if salt.is_empty() || hash.len() < 16 {
        return Err("salt or hash missing".to_string());
    }
    if salt.len() > MAX_HASH_BYTES || hash.len() > MAX_HASH_BYTES {
        return Err(format!("salt or hash longer than {MAX_HASH_BYTES} bytes"));
    }
    let algorithm = data.algorithm.as_deref().unwrap_or("pbkdf2-sha256");
    let iterations = data.hash_iterations.unwrap_or(0);
    let param = |name: &str| {
        data.additional_parameters
            .get(name)
            .and_then(|v| v.first())
            .map(String::as_str)
    };
    let phc = match algorithm {
        "pbkdf2" | "pbkdf2-sha256" | "pbkdf2-sha512" => {
            let name = match algorithm {
                "pbkdf2" => "pbkdf2-sha1",
                other => other,
            };
            if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                return Err(format!(
                    "{iterations} iterations is outside 1 to {MAX_PBKDF2_ITERATIONS}"
                ));
            }
            format!(
                "${name}$i={iterations}${}${}",
                STANDARD_NO_PAD.encode(&salt),
                STANDARD_NO_PAD.encode(&hash)
            )
        }
        "argon2" => {
            let variant = match param("type").unwrap_or("id") {
                "id" => "argon2id",
                "i" => "argon2i",
                "d" => "argon2d",
                other => return Err(format!("Argon2 type {other:?}")),
            };
            let version = match param("version").unwrap_or("1.3") {
                "1.3" => 19,
                "1.0" => 16,
                other => return Err(format!("Argon2 version {other:?}")),
            };
            let memory: u32 = param("memory")
                .unwrap_or("7168")
                .parse()
                .map_err(|_| "Argon2 memory".to_string())?;
            let parallelism: u32 = param("parallelism")
                .unwrap_or("1")
                .parse()
                .map_err(|_| "Argon2 parallelism".to_string())?;
            let iterations = if iterations == 0 { 5 } else { iterations };
            let work = u64::from(memory) * u64::from(iterations);
            if memory > MAX_ARGON2_MEMORY
                || iterations > MAX_ARGON2_ITERATIONS
                || parallelism > MAX_ARGON2_PARALLELISM
                || work > MAX_ARGON2_WORK
            {
                return Err("Argon2 parameters beyond what a sign-in may cost".to_string());
            }
            let phc = format!(
                "${variant}$v={version}$m={memory},t={iterations},p={parallelism}${}${}",
                STANDARD_NO_PAD.encode(&salt),
                STANDARD_NO_PAD.encode(&hash)
            );
            argon2::password_hash::PasswordHash::new(&phc)
                .map_err(|e| format!("Argon2 parameters: {e}"))?;
            phc
        }
        other => return Err(format!("hash algorithm {other:?} is not supported")),
    };
    Ok(phc)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct OtpCredentialData {
    sub_type: Option<String>,
    digits: Option<i64>,
    period: Option<i64>,
    algorithm: Option<String>,
    secret_encoding: Option<String>,
    counter: Option<i64>,
}

/// A Keycloak `otp` credential, with the parameters it was made with.
/// Keycloak keys the HMAC with the secret string's bytes (its QR code shows
/// their base32), or with what the string decodes to when `secretEncoding` is
/// `BASE32`, so the same authenticator app keeps working. Errors never quote
/// it.
pub fn otp_from_keycloak(credential: &CredentialExport) -> Result<ImportedOtp, String> {
    let secret: SecretData = serde_json::from_str(credential.secret_data.as_deref().unwrap_or(""))
        .map_err(|_| "unreadable secretData".to_string())?;
    let data: OtpCredentialData =
        serde_json::from_str(credential.credential_data.as_deref().unwrap_or("{}"))
            .map_err(|_| "unreadable credentialData".to_string())?;
    let own = OtpParameters::default();
    let kind = OtpKind::parse(data.sub_type.as_deref().unwrap_or("totp"))
        .ok_or("neither TOTP nor HOTP")?;
    let algorithm = data.algorithm.as_deref().unwrap_or("HmacSHA1");
    let counter = match kind {
        OtpKind::Totp => 0,
        OtpKind::Hotp => data.counter.unwrap_or(0),
    };
    let parameters = OtpParameters {
        kind,
        algorithm: OtpAlgorithm::parse(algorithm).ok_or("an unknown algorithm")?,
        digits: match data.digits {
            None => own.digits,
            Some(digits) => u8::try_from(digits).unwrap_or(0),
        },
        period: match (kind, data.period) {
            (OtpKind::Totp, Some(period)) => u32::try_from(period).unwrap_or(0),
            // Keycloak's HOTP credentials say zero.
            _ => own.period,
        },
        initial_counter: u32::try_from(counter).map_err(|_| "its counter is out of range")?,
    };
    if let Some((field, why)) = parameters.problems().into_iter().next() {
        return Err(format!("{field} {why}"));
    }
    let bytes = match data.secret_encoding.as_deref() {
        None => secret.value.into_bytes(),
        Some("BASE32") => totp_rs::Secret::try_from_base32(secret.value.trim_end_matches('='))
            .map_err(|_| "the secret is not base32".to_string())?
            .as_bytes()
            .to_vec(),
        Some(_) => return Err("the encoding of the secret is not supported".to_string()),
    };
    if bytes.len() < 16 {
        return Err("the secret is shorter than 128 bits".to_string());
    }
    let secret = totp_rs::Secret::new(bytes.into_boxed_slice()).to_base32();
    let label = credential.user_label.as_deref().unwrap_or_default();
    let label: String = label.chars().filter(|c| !c.is_control()).collect();
    let created_at = credential.created_date;
    Ok(ImportedOtp {
        label: label.trim().chars().take(MAX_OTP_LABEL_LEN).collect(),
        parameters,
        secret_base32: Zeroizing::new(secret),
        next_counter: u64::from(parameters.initial_counter),
        created_at: created_at.and_then(DateTime::<Utc>::from_timestamp_millis),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::{password_needs_rehash, verify_password};

    fn credential(kind: &str, secret: Value, data: Value) -> CredentialExport {
        CredentialExport {
            kind: kind.to_string(),
            secret_data: Some(secret.to_string()),
            credential_data: Some(data.to_string()),
            priority: None,
            temporary: None,
            user_label: None,
            created_date: None,
        }
    }

    #[test]
    fn a_wrong_type_is_told_by_its_place_and_not_its_value() {
        for (json, place) in [
            (json!({ "realm": "a", "enabled": "s3cret" }), "`enabled`"),
            (
                json!({ "realm": "a", "clients": [{}, { "publicClient": "s3cret" }] }),
                "`clients[1].publicClient`",
            ),
            (
                json!({ "realm": "a", "users": [{ "attributes": { "s3cret": "s3cret" } }] }),
                "`users[0].attributes.*`",
            ),
        ] {
            let error = realm_export(json).unwrap_err();
            assert!(error.contains(place), "{error}");
            assert!(!error.contains("s3cret"), "{error}");
        }
    }

    #[test]
    fn users_from_elsewhere_are_reported() {
        let export = json!({ "realm": "a", "federatedUsers": [{ "id": "f:x:ana" }] });
        let export = realm_export(export).unwrap();
        let plan = plan_import(&export, &ImportOptions::default(), &mut || "s".to_string());
        let mut findings = plan.findings.iter();
        let found = findings.find(|f| f.subject == "realm.federatedUsers");
        assert_eq!(found.unwrap().severity, Severity::Skipped);
        assert!(!plan.is_blocked());
    }

    fn keycloak_pbkdf2(
        algorithm: aws_lc_rs::pbkdf2::Algorithm,
        name: &str,
        len: usize,
        iterations: u32,
        password: &str,
    ) -> CredentialExport {
        let salt = b"keycloak-salt-16";
        let mut out = vec![0u8; len];
        aws_lc_rs::pbkdf2::derive(
            algorithm,
            std::num::NonZeroU32::new(iterations).unwrap(),
            salt,
            password.as_bytes(),
            &mut out,
        );
        credential(
            "password",
            serde_json::json!({"value": STANDARD.encode(&out), "salt": STANDARD.encode(salt), "additionalParameters": {}}),
            serde_json::json!({"hashIterations": iterations, "algorithm": name, "additionalParameters": {}}),
        )
    }

    #[test]
    fn keycloak_pbkdf2_credentials_verify_with_the_original_password() {
        for (alg, name, len) in [
            (aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256, "pbkdf2-sha256", 32),
            (aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA512, "pbkdf2-sha512", 64),
            (aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA1, "pbkdf2", 64),
        ] {
            let hash =
                password_hash_from_keycloak(&keycloak_pbkdf2(alg, name, len, 1000, "pässwörd"))
                    .unwrap();
            assert!(verify_password("pässwörd", &hash), "{name}: {hash}");
            assert!(!verify_password("passwörd", &hash), "{name}");
            assert!(password_needs_rehash(&hash));
        }
    }

    #[test]
    fn keycloak_argon2_credential_verifies() {
        use argon2::password_hash::{PasswordHasher, SaltString};
        let params = argon2::Params::new(7168, 5, 1, Some(32)).unwrap();
        let salt = b"0123456789abcdef";
        let salt_string = SaltString::encode_b64(salt).unwrap();
        let argon =
            argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let phc = argon.hash_password(b"secret pw", &salt_string).unwrap();
        let raw = phc.hash.unwrap();
        let cred = credential(
            "password",
            serde_json::json!({"value": STANDARD.encode(raw.as_bytes()), "salt": STANDARD.encode(salt)}),
            serde_json::json!({"hashIterations": 5, "algorithm": "argon2", "additionalParameters": {"hashLength": ["32"], "memory": ["7168"], "type": ["id"], "version": ["1.3"], "parallelism": ["1"]}}),
        );
        let hash = password_hash_from_keycloak(&cred).unwrap();
        assert!(verify_password("secret pw", &hash));
        assert!(!verify_password("secret pW", &hash));
        assert!(password_needs_rehash(&hash));
    }

    #[test]
    fn unsupported_or_abusive_hashes_are_refused() {
        let md5 = credential(
            "password",
            serde_json::json!({"value": STANDARD.encode([0u8; 32]), "salt": "c2FsdA=="}),
            serde_json::json!({"hashIterations": 1, "algorithm": "md5"}),
        );
        assert!(password_hash_from_keycloak(&md5).is_err());
        let huge = credential(
            "password",
            serde_json::json!({"value": STANDARD.encode([0u8; 32]), "salt": "c2FsdA=="}),
            serde_json::json!({"hashIterations": 50_000_000, "algorithm": "pbkdf2-sha256"}),
        );
        assert!(password_hash_from_keycloak(&huge).is_err());
    }

    /// Every attempt to sign in pays for the hash.
    #[test]
    fn a_hash_costs_a_sign_in_so_much_at_most() {
        let pbkdf2 = |salt: usize, hash: usize| {
            let secret = json!({ "value": STANDARD.encode(vec![1u8; hash]),
                "salt": STANDARD.encode(vec![1u8; salt]) });
            let data = json!({ "hashIterations": 1000, "algorithm": "pbkdf2-sha256" });
            password_hash_from_keycloak(&credential("password", secret, data)).is_ok()
        };
        assert!(pbkdf2(16, 64) && pbkdf2(64, 64));
        assert!(!pbkdf2(16, 65) && !pbkdf2(65, 64));
        let argon2 = |memory: u32, iterations: u32, parallelism: u32| {
            let secret = json!({ "value": STANDARD.encode([1u8; 32]),
                "salt": STANDARD.encode([1u8; 16]) });
            let data = json!({ "hashIterations": iterations, "algorithm": "argon2",
                "additionalParameters": { "memory": [memory.to_string()],
                    "parallelism": [parallelism.to_string()] } });
            password_hash_from_keycloak(&credential("password", secret, data)).is_ok()
        };
        // Keycloak's, and those OWASP recommends.
        for (memory, iterations) in [(7168, 5), (9216, 4), (12288, 3), (19456, 2), (47104, 1)] {
            assert!(argon2(memory, iterations, 1), "{memory}");
        }
        assert!(argon2(65_536, 4, 4) && argon2(7168, 10, 1));
        assert!(!argon2(65_537, 1, 1) && !argon2(7168, 11, 1) && !argon2(7168, 1, 5));
        assert!(!argon2(65_536, 5, 1));
    }

    #[test]
    fn a_totp_secret_in_base32_is_not_encoded_again() {
        let own = |encoding: &str, value: &str| {
            otp_from_keycloak(&credential(
                "otp",
                json!({ "value": value }),
                json!({ "subType": "totp", "secretEncoding": encoding }),
            ))
        };
        let secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
        assert_eq!(
            own("BASE32", secret).unwrap().secret_base32.as_str(),
            secret
        );
        assert!(own("BASE32", "not base32 at all, but long enough").is_err());
        assert!(own("HEX", secret).is_err());
    }

    #[test]
    fn totp_secret_is_the_base32_of_keycloaks_secret_bytes() {
        let cred = credential(
            "otp",
            serde_json::json!({"value": "JBSWY3DPEHPK3PXPJBSW"}),
            serde_json::json!({"subType": "totp", "digits": 6, "period": 30, "algorithm": "HmacSHA1"}),
        );
        let b32 = otp_from_keycloak(&cred).unwrap().secret_base32;
        let back = totp_rs::Secret::try_from_base32(&b32).unwrap();
        assert_eq!(back.as_bytes(), b"JBSWY3DPEHPK3PXPJBSW");
    }

    #[test]
    fn the_realms_otp_policy_is_the_organizations() {
        let plan = |realm: Value| {
            plan_import(&export(realm), &ImportOptions::default(), &mut || {
                "x".to_string()
            })
        };
        let kept = plan(json!({
            "realm": "test", "otpPolicyType": "hotp", "otpPolicyDigits": 8,
            "otpPolicyPeriod": 500, "attributes": { "realmReusableOtpCode": "true" }
        }));
        let expected = OtpPolicy {
            kind: OtpKind::Hotp,
            digits: 8,
            code_reusable: true,
            ..OtpPolicy::default()
        };
        assert_eq!(kept.organization_settings.otp_policy, Some(expected));
        let told = |subject: &str| kept.findings.iter().any(|f| f.subject == subject);
        assert!(told("realm.otpPolicyPeriod") && !told("realm.otpPolicyType"));
    }

    #[test]
    fn an_otp_credential_keeps_its_parameters() {
        let own = |data: Value| {
            let mut own = credential("otp", json!({ "value": "JBSWY3DPEHPK3PXPJBSW" }), data);
            own.user_label = Some(" my\u{7}phone ".to_string());
            own.created_date = Some(1_700_000_000_123);
            otp_from_keycloak(&own)
        };
        let totp = own(json!({
            "subType": "totp", "digits": 8, "period": 60, "algorithm": "HmacSHA256", "counter": 9
        }))
        .unwrap();
        assert_eq!(totp.label, "myphone");
        assert_eq!(
            totp.created_at.unwrap().timestamp_millis(),
            1_700_000_000_123
        );
        let expected = OtpParameters {
            kind: OtpKind::Totp,
            algorithm: OtpAlgorithm::Sha256,
            digits: 8,
            period: 60,
            initial_counter: 0,
        };
        assert_eq!((totp.parameters, totp.next_counter), (expected, 0));
        let hotp = own(json!({ "subType": "hotp", "digits": 6, "period": 0, "counter": 42 }));
        let hotp = hotp.unwrap();
        assert_eq!(
            (hotp.parameters.kind, hotp.next_counter),
            (OtpKind::Hotp, 42)
        );
        for wrong in [
            json!({ "subType": "sms" }),
            json!({ "algorithm": "HmacMD5" }),
            json!({ "digits": 7 }),
            json!({ "digits": 262 }),
            json!({ "period": 0 }),
            json!({ "subType": "hotp", "counter": -1 }),
        ] {
            assert!(own(wrong.clone()).is_err(), "{wrong}");
        }
    }

    fn export(json: Value) -> RealmExport {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn wildcard_redirects_block_unless_dropped_and_are_never_widened() {
        let e = export(serde_json::json!({
            "realm": "test",
            "clients": [{"clientId": "spa", "publicClient": true,
                "redirectUris": ["https://spa.test/cb", "https://spa.test/*"]}]
        }));
        let mut gen = || "x".to_string();
        let plan = plan_import(&e, &ImportOptions::default(), &mut gen);
        assert!(plan.is_blocked());
        let plan = plan_import(
            &e,
            &ImportOptions {
                drop_wildcard_redirects: true,
                ..ImportOptions::default()
            },
            &mut gen,
        );
        assert!(!plan.is_blocked());
        assert_eq!(
            plan.clients[0].metadata.redirect_uris,
            vec!["https://spa.test/cb"]
        );
        assert!(plan.clients[0].policy.require_pkce);
    }

    #[test]
    fn a_redirect_that_already_carries_an_oidc_response_parameter_is_dropped() {
        let e = export(serde_json::json!({
            "realm": "test",
            "clients": [{
                "clientId": "web",
                "redirectUris": [
                    "https://w.test/cb",
                    "https://w.test/cb?state=kept",
                    "https://w.test/cb?from=desk"
                ],
                "attributes": {
                    "allow.oidc.params.in.redirect.uris": "true",
                    "post.logout.redirect.uris": "https://w.test/bye?iss=x##https://w.test/bye?from=desk"
                }
            }]
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        assert!(!plan.is_blocked());
        let metadata = &plan.clients[0].metadata;
        assert_eq!(
            metadata.redirect_uris,
            vec![
                "https://w.test/cb".to_string(),
                "https://w.test/cb?from=desk".to_string()
            ]
        );
        assert_eq!(
            metadata.post_logout_redirect_uris.as_deref(),
            Some(["https://w.test/bye?from=desk".to_string()].as_slice())
        );
        assert!(plan.findings.iter().any(|finding| {
            finding.severity == Severity::Changed
                && finding.message.contains("OIDC response parameter")
        }));
    }

    #[test]
    fn grants_follow_keycloak_flags_and_the_implicit_flow_is_reported() {
        let e = export(serde_json::json!({
            "realm": "test",
            "clients": [{"clientId": "web", "secret": "s", "serviceAccountsEnabled": true,
                "implicitFlowEnabled": true, "directAccessGrantsEnabled": true,
                "redirectUris": ["https://w.test/cb"], "webOrigins": ["+", "https://other.test"]}]
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        let c = &plan.clients[0];
        assert_eq!(
            c.metadata.grant_types.as_deref().unwrap(),
            [
                "authorization_code",
                "refresh_token",
                "client_credentials",
                "password"
            ]
        );
        assert_eq!(c.secret.as_deref(), Some("s"));
        assert_eq!(c.policy.web_origins, vec!["+", "https://other.test"]);
        assert!(c.client_id.starts_with("wsc_"));
        assert!(crate::oauth_client::looks_like_client_id(&c.client_id));
        assert_eq!(c.client_id, hekatekey_client_id("test", "web"));
        let unmapped: Vec<&str> = plan
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Unmapped)
            .map(|f| f.message.as_str())
            .collect();
        assert!(unmapped.iter().any(|m| m.contains("implicit")));
    }

    #[test]
    fn an_x_provider_is_named_for_its_new_credentials() {
        let e = export(serde_json::json!({
            "realm": "test",
            "identityProviders": [
                {"alias": "birds", "providerId": "twitter"},
                {"alias": "corp", "providerId": "oidc"},
            ]
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        let named: Vec<&str> = plan
            .findings
            .iter()
            .map(|f| f.subject.as_str())
            .filter(|subject| subject.starts_with("identityProvider:"))
            .collect();
        assert_eq!(named, ["identityProvider:birds"]);
    }

    #[test]
    fn masked_secret_is_regenerated_and_reported() {
        let e = export(serde_json::json!({
            "realm": "test",
            "clients": [{"clientId": "web", "secret": "**********", "redirectUris": ["https://w.test/cb"]}]
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "fresh".to_string());
        assert_eq!(plan.clients[0].secret.as_deref(), Some("fresh"));
        assert!(plan.clients[0].secret_generated);
    }

    #[test]
    fn roles_never_escalate_without_an_explicit_map() {
        let e = export(serde_json::json!({
            "realm": "test",
            "roles": {"realm": [{"name": "admin"}, {"name": "ops"}]},
            "users": [{"username": "a", "email": "a@x.test", "realmRoles": ["admin", "ops"]}]
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        assert_eq!(plan.users[0].role, Role::Member);
        let mut role_map = BTreeMap::new();
        role_map.insert("ops".to_string(), Role::Admin);
        let plan = plan_import(
            &e,
            &ImportOptions {
                role_map: role_map.clone(),
                ..ImportOptions::default()
            },
            &mut || "x".to_string(),
        );
        assert_eq!(plan.users[0].role, Role::Admin);
        role_map.insert("admin".to_string(), Role::SuperAdmin);
        let plan = plan_import(
            &e,
            &ImportOptions {
                role_map,
                ..ImportOptions::default()
            },
            &mut || "x".to_string(),
        );
        assert!(plan.is_blocked());
    }

    #[test]
    fn a_role_map_gives_no_administration_to_a_directorys_users() {
        let user = |name: &str, link: Option<&str>| {
            serde_json::json!({
                "username": name, "realmRoles": ["ops"], "federationLink": link,
                "attributes": { "LDAP_ID": [name], "LDAP_ENTRY_DN": ["uid=x,dc=test"] },
            })
        };
        let e = export(serde_json::json!({
            "realm": "test",
            "roles": {"realm": [{"name": "ops"}]},
            "users": [user("a", Some("corp")), user("b", Some("corp")), user("c", None)],
            "components": { "org.keycloak.storage.UserStorageProvider": [{
                "id": "corp", "name": "corp", "providerId": "ldap", "config": {
                    "connectionUrl": ["ldaps://ldap.test"], "usersDn": ["dc=test"],
                    "authType": ["none"], "editMode": ["READ_ONLY"], "trustEmail": ["true"],
                },
            }]},
        }));
        let role_map = BTreeMap::from([("ops".to_string(), Role::Admin)]);
        let options = ImportOptions {
            role_map,
            ..ImportOptions::default()
        };
        let plan = plan_import(&e, &options, &mut || "x".to_string());
        let roles: Vec<Role> = plan.users.iter().map(|user| user.role).collect();
        assert_eq!(
            roles,
            [Role::Member, Role::Member, Role::Admin],
            "{:?}",
            plan.findings
        );
        let said = |what: &str| {
            let findings = plan.findings.iter();
            findings.filter(|f| f.message.contains(what)).count()
        };
        assert_eq!(said("to a user of a directory"), 2, "each");
        assert_eq!(plan.directories.len(), 1);
        assert!(!plan.directories[0].component.flag("trustEmail"));
        assert!(said("trustEmail") > 0);
    }

    #[test]
    fn what_a_user_could_never_do_is_not_demanded() {
        let user = |name: &str, more: serde_json::Value| {
            let mut user = serde_json::json!({
                "username": name, "email": format!("{name}@x.test"),
                "firstName": "A", "lastName": "B",
                "requiredActions": ["UPDATE_PASSWORD", "UPDATE_PROFILE", "VERIFY_EMAIL"],
                "attributes": { "LDAP_ID": [name], "LDAP_ENTRY_DN": ["uid=x,dc=test"] },
            });
            for (key, value) in more.as_object().unwrap() {
                user[key] = value.clone();
            }
            user
        };
        let corp = |mode: &str| {
            serde_json::json!({ "id": mode, "name": mode, "providerId": "ldap", "config": {
                "connectionUrl": ["ldaps://ldap.test"], "usersDn": ["dc=test"],
                "authType": ["none"], "editMode": [mode],
            }})
        };
        let provider = serde_json::json!([{ "identityProvider": "x", "userId": "1" }]);
        let e = export(serde_json::json!({
            "realm": "test",
            "users": [
                user("own", serde_json::json!({})),
                user("read", serde_json::json!({ "federationLink": "READ_ONLY" })),
                user("written", serde_json::json!({
                    "federationLink": "WRITABLE", "lastName": null
                })),
                user("nowhere", serde_json::json!({
                    "email": null, "requiredActions": ["VERIFY_EMAIL"]
                })),
                user("asked", serde_json::json!({ "email": null })),
                user("linked", serde_json::json!({ "federatedIdentities": provider })),
            ],
            "components": { "org.keycloak.storage.UserStorageProvider":
                [corp("READ_ONLY"), corp("WRITABLE")] },
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        use RequiredAction::{UpdatePassword, UpdateProfile, VerifyEmail};
        let all = [UpdatePassword, UpdateProfile, VerifyEmail];
        let demanded: Vec<_> = plan
            .users
            .iter()
            .map(|u| u.required_actions.clone())
            .collect();
        assert_eq!(demanded[0], all);
        assert_eq!(demanded[1], [UpdateProfile, VerifyEmail]);
        assert_eq!(demanded[2], [UpdatePassword, VerifyEmail]);
        assert!(demanded[3].is_empty());
        assert_eq!(demanded[4], all);
        assert_eq!(demanded[5], all);
        let said = |name: &str, what: &str| {
            let subject = format!("user:{name}");
            let mut findings = plan.findings.iter().filter(|f| f.subject == subject);
            findings.any(|f| f.message.contains(what))
        };
        for name in ["read", "written", "nowhere"] {
            assert!(said(name, "could never do"), "{name}: {:?}", plan.findings);
        }
        assert!(said("linked", "once the user has a password"));
        assert!(!said("own", "required actions"));
    }

    #[test]
    fn a_directorys_users_are_imported_without_what_administers_the_realm() {
        let user = |name: &str, link: Option<&str>| {
            serde_json::json!({
                "username": name, "federationLink": link,
                "attributes": { "LDAP_ID": [name], "LDAP_ENTRY_DN": ["uid=x,dc=test"] },
                "realmRoles": ["ops", "chief", "staff"],
                "clientRoles": { "realm-management": ["manage-users"], "app": ["root", "reader"] },
                "groups": ["/admins/night", "/readers"],
            })
        };
        let e = export(serde_json::json!({
            "realm": "test",
            "roles": {
                "realm": [
                    // Listed before the role it contains.
                    { "name": "chief", "composite": true, "composites": { "realm": ["ops"] } },
                    { "name": "ops", "composite": true,
                      "composites": { "client": { "realm-management": ["view-users"] } } },
                    { "name": "staff" },
                ],
                "client": { "app": [
                    { "name": "root", "composite": true, "composites": { "realm": ["chief"] } },
                    { "name": "reader" },
                ] },
            },
            "groups": [
                { "name": "admins", "path": "/admins", "realmRoles": ["chief"],
                  "subGroups": [{ "name": "night", "path": "/admins/night" }] },
                { "name": "readers", "path": "/readers", "realmRoles": ["staff"] },
            ],
            "users": [user("a", Some("corp")), user("b", None)],
            "components": { "org.keycloak.storage.UserStorageProvider": [{
                "id": "corp", "name": "corp", "providerId": "ldap", "config": {
                    "connectionUrl": ["ldaps://ldap.test"], "usersDn": ["dc=test"],
                    "authType": ["none"], "editMode": ["READ_ONLY"],
                },
            }]},
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        let [linked, own] = &plan.users[..] else {
            panic!("{:?}", plan.users.len())
        };
        assert!(linked.directory.is_some());
        assert_eq!(linked.realm_roles, ["staff"]);
        assert_eq!(
            linked.client_roles,
            BTreeMap::from([("app".to_string(), vec!["reader".to_string()])])
        );
        assert_eq!(linked.groups, ["/readers"]);
        assert_eq!(own.realm_roles.len(), 3);
        assert_eq!(own.client_roles.len(), 2);
        assert_eq!(own.groups.len(), 2);
        let said = "ops, chief, app.root, realm-management.manage-users, /admins/night";
        let findings = &plan.findings;
        assert!(
            findings.iter().any(|f| f.message.ends_with(said)),
            "{findings:?}"
        );
    }

    #[test]
    fn realm_settings_map_or_are_reported() {
        let e = export(serde_json::json!({
            "realm": "test", "accessTokenLifespan": 30, "ssoSessionMaxLifespan": 36000,
            "ssoSessionIdleTimeout": 1800, "rememberMe": true, "accessCodeLifespan": 900,
            "offlineSessionMaxLifespan": -1, "refreshTokenMaxReuse": 2,
            "defaultSignatureAlgorithm": "RS256",
            "bruteForceProtected": true, "failureFactor": 5, "maxFailureWaitSeconds": 600,
            "registrationAllowed": true, "sslRequired": "external",
            "passwordPolicy": "length(12) and digits(1) and regexPattern((?=x)) and hashIterations(9)"
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        assert_eq!(
            plan.organization_settings.access_token_ttl_seconds,
            Some(60)
        );
        let sessions = plan.organization_settings.sessions.as_ref().unwrap();
        assert_eq!(sessions.max_seconds, Some(36000));
        assert_eq!(sessions.idle_seconds, Some(1800));
        assert_eq!(sessions.remember_me, Some(true));
        assert_eq!(sessions.offline_max_seconds, None);
        assert_eq!(
            plan.organization_settings.authorization_code_ttl_seconds,
            Some(600)
        );
        assert!(plan
            .findings
            .iter()
            .any(|f| f.message == "without effect in Hekatekey: refreshTokenMaxReuse"));
        assert_eq!(
            plan.organization_settings.signing_algorithm.as_deref(),
            Some("RS256")
        );
        let expected = BruteForce {
            failure_factor: 5,
            max_failure_wait_seconds: 600,
            ..BruteForce::default()
        };
        assert_eq!(plan.organization_settings.brute_force, Some(expected));
        // Keycloak's default, so nothing to say.
        assert_eq!(plan.organization_settings.otp_policy, None);
        assert_eq!(
            plan.organization_settings.password_policy.as_deref(),
            Some("length(12) and digits(1) and hashIterations(9)")
        );
        assert_eq!(plan.global_settings.signup.as_deref(), Some("open"));
        for rule in ["regexPattern", "hashIterations"] {
            let subject = format!("realm.passwordPolicy.{rule}");
            assert!(plan.findings.iter().any(|f| f.subject == subject));
        }

        let unsupported = export(serde_json::json!({
            "realm": "test", "defaultSignatureAlgorithm": "RS512", "bruteForceProtected": false
        }));
        let plan = plan_import(&unsupported, &ImportOptions::default(), &mut || {
            "x".to_string()
        });
        assert_eq!(plan.organization_settings.signing_algorithm, None);
        assert_eq!(plan.organization_settings.brute_force, None);
        assert!(plan
            .findings
            .iter()
            .any(|f| f.subject == "realm.bruteForceProtected"));
        assert!(plan.findings.iter().any(|f| {
            f.severity == Severity::Unmapped && f.subject == "realm.defaultSignatureAlgorithm"
        }));
    }

    #[test]
    fn users_without_an_email_of_their_own_are_planned_without_one() {
        let e = export(serde_json::json!({
            "realm": "test", "loginWithEmailAllowed": false, "duplicateEmailsAllowed": true,
            "registrationEmailAsUsername": false,
            "users": [
                {"username": "Ada", "email": "shared@x.test", "emailVerified": true},
                {"username": "bob", "email": "Shared@x.test", "emailVerified": true},
                {"username": "carol", "email": ""},
                {"username": "dan"}
            ]
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        let users: Vec<_> = plan
            .users
            .iter()
            .map(|u| (u.username.as_str(), u.email.as_deref(), u.email_verified))
            .collect();
        assert_eq!(
            users,
            [
                ("ada", Some("shared@x.test"), true),
                ("bob", None, false),
                ("carol", None, false),
                ("dan", None, false),
            ]
        );
        assert_eq!(
            plan.organization_settings.login_with_email_allowed,
            Some(false)
        );
        assert_eq!(
            plan.organization_settings.registration_email_as_username,
            Some(false)
        );
        let reported: Vec<&str> = plan.findings.iter().map(|f| f.subject.as_str()).collect();
        assert_eq!(reported, ["realm.duplicateEmailsAllowed", "user:bob"]);
    }

    #[test]
    fn a_service_account_is_planned_with_its_roles_and_never_as_a_user() {
        let e = export(serde_json::json!({
            "realm": "test",
            "roles": { "realm": [
                { "name": "auditor" },
                { "name": "chief", "composites":
                    { "client": { "realm-management": ["create-realm", "impersonation", "view-users"] } } }
            ] },
            "clients": [{"clientId": "job", "secret": "s", "serviceAccountsEnabled": true,
                         "standardFlowEnabled": false}],
            "users": [{
                "id": "0b7d5a52-6f0e-4a53-8d0a-3f0c2f6f7a11",
                "username": "service-account-job", "email": "job@example.test",
                "serviceAccountClientId": "job", "enabled": false,
                "realmRoles": ["auditor"],
                "clientRoles": { "realm-management": ["view-users", "create-client", "unknown-admin-role"] },
                "groups": ["/gone"]
            }]
        }));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        assert!(!plan.is_blocked(), "{:?}", plan.findings);
        assert!(plan.users.is_empty());
        let [account] = &plan.service_accounts[..] else {
            panic!("{:?}", plan.service_accounts)
        };
        assert_eq!(account.client, "job");
        assert!(!account.enabled);
        assert_eq!(account.realm_roles, ["auditor"]);
        assert!(account.groups.is_empty());
        let said = |subject: &str, what: &str| {
            plan.findings
                .iter()
                .any(|f| f.subject == subject && f.message.contains(what))
        };
        assert!(said("user:service-account-job", "no email"));
        assert!(!said("user:service-account-job", "create-client"));
        assert!(said("user:service-account-job", "unknown-admin-role"));
        assert!(said("user:service-account-job", "/gone"));
        assert!(!said("role:chief", "impersonation"));
        assert!(said("role:chief", "create-realm"));
    }

    #[test]
    fn a_realm_name_can_be_kept_or_given_another_slug() {
        let spaced = export(serde_json::json!({"realm": "My Realm"}));
        let plan = plan_import(&spaced, &ImportOptions::default(), &mut || "x".to_string());
        assert!(!plan.is_blocked());
        assert_eq!(plan.slug, "My Realm");
        let invalid = export(serde_json::json!({"realm": "My/Realm"}));
        let plan = plan_import(&invalid, &ImportOptions::default(), &mut || "x".to_string());
        assert!(plan.is_blocked());
        let plan = plan_import(
            &invalid,
            &ImportOptions {
                slug: Some("my-realm".to_string()),
                ..ImportOptions::default()
            },
            &mut || "x".to_string(),
        );
        assert!(!plan.is_blocked());
        assert_eq!(
            (plan.realm.as_str(), plan.slug.as_str()),
            ("My/Realm", "my-realm")
        );
        let e = export(serde_json::json!({"realm": "My_Realm.v2"}));
        let plan = plan_import(&e, &ImportOptions::default(), &mut || "x".to_string());
        assert_eq!(
            (plan.is_blocked(), plan.slug.as_str()),
            (false, "My_Realm.v2")
        );
    }

    #[test]
    fn security_headers_and_languages_are_the_organizations() {
        let of = |realm: Value| {
            plan_import(&export(realm), &ImportOptions::default(), &mut || {
                "x".to_string()
            })
        };
        let plan = of(serde_json::json!({
            "realm": "acme",
            "browserSecurityHeaders": {
                "xFrameOptions": "SAMEORIGIN", "xRobotsTag": "none", "xXSSProtection": "1"
            },
            "internationalizationEnabled": true,
            "supportedLocales": ["pt-BR", "eo"], "defaultLocale": "pt-BR",
            "smtpServer": { "host": "mail.acme.test", "password": "**********" }
        }));
        let settings = serde_json::to_value(&plan.organization_settings).unwrap();
        assert_eq!(settings["securityHeaders"]["xFrameOptions"], "SAMEORIGIN");
        assert_eq!(settings["securityHeaders"]["xRobotsTag"], "none");
        assert_eq!(settings["languages"]["default"], "pt-BR");
        let said = |subject: &str, words: &str| {
            let mut findings = plan.findings.iter();
            findings.any(|f| f.subject == subject && f.message.contains(words))
        };
        assert!(said("realm", "browserSecurityHeaders.xXSSProtection"));
        assert!(said("realm", "supportedLocales.eo"));
        assert!(said("realm.smtpServer", "Admin API"));

        let plan = of(serde_json::json!({
            "realm": "acme", "browserSecurityHeaders": { "xFrameOptions": "ALLOWALL" }
        }));
        assert_eq!(plan.organization_settings.security_headers, None);
        let subject = "realm.browserSecurityHeaders";
        assert!(plan.findings.iter().any(|f| f.subject == subject));
    }

    #[test]
    fn saml_client_with_non_loopback_http_acs_is_rejected_naming_the_field() {
        let realm = export(serde_json::json!({
            "realm": "acme",
            "clients": [{
                "clientId": "legacy-saml",
                "protocol": "saml",
                "enabled": true,
                "attributes": {
                    "saml_assertion_consumer_url_post": "http://sp.acme.test/acs"
                }
            }]
        }));
        let plan = plan_import(&realm, &ImportOptions::default(), &mut || "x".to_string());
        assert!(plan.saml_clients.is_empty());
        assert!(
            plan.findings.iter().any(|f| {
                f.subject == "client:legacy-saml"
                    && f.severity == Severity::Skipped
                    && f.message.contains("saml_assertion_consumer_url_post")
            }),
            "expected finding naming saml_assertion_consumer_url_post, got: {:?}",
            plan.findings
        );
    }

    #[test]
    fn organization_redirect_url_rejects_localhost_prefix_spoofing() {
        let realm = export(serde_json::json!({
            "realm": "acme",
            "organizations": [
                { "name": "Spoof", "alias": "spoof", "redirectUrl": "http://localhost.evil/cb" },
                { "name": "Loopback", "alias": "loopback", "redirectUrl": "http://localhost:3000/cb" },
                { "name": "Ipv4Loop", "alias": "ipv4loop", "redirectUrl": "http://127.0.0.1:8080/cb" },
                { "name": "HttpsOrg", "alias": "httpsorg", "redirectUrl": "https://example.com/cb" }
            ]
        }));
        let plan = plan_import(&realm, &ImportOptions::default(), &mut || "x".to_string());
        assert_eq!(plan.organizations.len(), 4);
        assert_eq!(plan.organizations[0].redirect_url, None);
        assert_eq!(
            plan.organizations[1].redirect_url.as_deref(),
            Some("http://localhost:3000/cb")
        );
        assert_eq!(
            plan.organizations[2].redirect_url.as_deref(),
            Some("http://127.0.0.1:8080/cb")
        );
        assert_eq!(
            plan.organizations[3].redirect_url.as_deref(),
            Some("https://example.com/cb")
        );
    }

    #[test]
    fn an_amr_reference_is_kept_when_the_flows_are_present() {
        let with_password = export(json!({
            "realm": "test",
            "authenticationFlows": [{
                "alias": "forms",
                "topLevel": false,
                "builtIn": true,
                "authenticationExecutions": [{
                    "authenticator": "auth-username-password-form",
                    "authenticatorConfig": "password-amr",
                    "priority": 10
                }]
            }],
            "authenticatorConfig": [{
                "alias": "password-amr",
                "config": {
                    "default.reference.value": "password",
                    "default.reference.maxAge": "120"
                }
            }]
        }));
        let plan = plan_import(&with_password, &ImportOptions::default(), &mut || {
            "x".to_string()
        });
        assert_eq!(
            plan.organization_settings.amr_references,
            Some(vec![AmrReference {
                authenticator: "auth-username-password-form".into(),
                value: "password".into(),
                max_age: Some("120".into()),
            }])
        );

        let absent = export(json!({ "realm": "test" }));
        let plan = plan_import(&absent, &ImportOptions::default(), &mut || "x".to_string());
        assert_eq!(plan.organization_settings.amr_references, None);

        let cleared = export(json!({
            "realm": "test",
            "authenticationFlows": [],
            "authenticatorConfig": []
        }));
        let plan = plan_import(&cleared, &ImportOptions::default(), &mut || "x".to_string());
        assert_eq!(plan.organization_settings.amr_references, Some(vec![]));
    }

    #[test]
    fn amr_from_references_keeps_a_valid_password_reference() {
        let now = 1_700_000_000_i64;
        let password = AmrReference {
            authenticator: "auth-username-password-form".into(),
            value: "password".into(),
            max_age: Some("120".into()),
        };
        let otp = AmrReference {
            authenticator: "auth-otp-form".into(),
            value: "totp".into(),
            max_age: Some("120".into()),
        };
        assert_eq!(
            amr_from_references(&["pwd".into()], Some(now), &[], now),
            None
        );
        assert_eq!(
            amr_from_references(
                &["pwd".into()],
                Some(now),
                std::slice::from_ref(&password),
                now
            ),
            Some(vec!["password".into()])
        );
        let expired = AmrReference {
            max_age: Some("-1".into()),
            ..password.clone()
        };
        assert_eq!(
            amr_from_references(&["pwd".into()], Some(now), &[expired], now),
            Some(vec![])
        );
        assert_eq!(
            amr_from_references(&["pwd".into()], Some(now), std::slice::from_ref(&otp), now),
            Some(vec![])
        );
        let empty = AmrReference {
            value: String::new(),
            ..password.clone()
        };
        assert_eq!(
            amr_from_references(&["pwd".into()], Some(now), &[empty], now),
            Some(vec![])
        );
        let bad = AmrReference {
            max_age: Some("nope".into()),
            ..password.clone()
        };
        assert_eq!(
            amr_from_references(&["pwd".into()], Some(now), &[bad], now),
            Some(vec![])
        );
        let missing_age = AmrReference {
            max_age: None,
            ..password.clone()
        };
        assert_eq!(
            amr_from_references(
                &["pwd".into()],
                Some(now),
                std::slice::from_ref(&missing_age),
                now
            ),
            Some(vec!["password".into()])
        );
        assert_eq!(
            amr_from_references(&["pwd".into()], Some(now - 1), &[missing_age], now),
            Some(vec![])
        );
        assert_eq!(
            amr_from_references(
                &["pwd".into(), "otp".into()],
                Some(now),
                &[otp.clone(), password.clone()],
                now
            ),
            Some(vec!["password".into(), "totp".into()])
        );
        let mut clocks = BTreeMap::new();
        clocks.insert(AMR_PASSWORD_FORM.to_string(), now - 10);
        clocks.insert(AMR_OTP_FORM.to_string(), now);
        let short = AmrReference {
            max_age: Some("1".into()),
            ..password
        };
        assert_eq!(
            amr_from_references_at(
                &["pwd".into(), "otp".into()],
                Some(now),
                &clocks,
                &[short, otp],
                now
            ),
            Some(vec!["totp".into()])
        );
    }

    #[test]
    fn amr_from_references_keeps_a_valid_passwordless_reference() {
        let now = 1_700_000_000_i64;
        let passkey = AmrReference {
            authenticator: "passkeys-authenticator".into(),
            value: "passkey".into(),
            max_age: Some("120".into()),
        };
        let webauthn = AmrReference {
            authenticator: "webauthn-authenticator-passwordless".into(),
            value: "webauthn".into(),
            max_age: Some("120".into()),
        };
        let second = AmrReference {
            authenticator: "webauthn-authenticator".into(),
            value: "second".into(),
            max_age: Some("120".into()),
        };
        let session = ["hwk".to_string(), "user".to_string(), "mfa".to_string()];
        assert_eq!(
            amr_from_references(&session, Some(now), std::slice::from_ref(&passkey), now),
            Some(vec!["passkey".into()])
        );
        assert_eq!(
            amr_from_references(&session, Some(now), std::slice::from_ref(&webauthn), now),
            Some(vec!["webauthn".into()])
        );
        assert_eq!(
            amr_from_references(
                &session,
                Some(now),
                &[passkey.clone(), webauthn.clone()],
                now
            ),
            Some(vec!["passkey".into(), "webauthn".into()])
        );
        assert_eq!(
            amr_from_references(&session, Some(now), &[webauthn, passkey.clone()], now),
            Some(vec!["webauthn".into(), "passkey".into()])
        );
        assert_eq!(
            amr_from_references(&session, Some(now), &[second], now),
            Some(vec![])
        );
        assert_eq!(
            amr_from_references(
                &["pwd".into()],
                Some(now),
                std::slice::from_ref(&passkey),
                now
            ),
            Some(vec![])
        );
        assert_eq!(
            amr_from_references(
                &["pwd".into(), "hwk".into(), "mfa".into()],
                Some(now),
                std::slice::from_ref(&passkey),
                now
            ),
            Some(vec![])
        );
        let expired = AmrReference {
            max_age: Some("-1".into()),
            ..passkey
        };
        assert_eq!(
            amr_from_references(&session, Some(now), &[expired], now),
            Some(vec![])
        );
        assert_eq!(amr_from_references(&session, Some(now), &[], now), None);
    }

    #[test]
    fn amr_from_references_preserves_fed_and_imp_markers() {
        let now = 1_700_000_000;
        let pwd = AmrReference {
            authenticator: AMR_PASSWORD_FORM.into(),
            value: "password".into(),
            max_age: Some("3600".into()),
        };
        assert_eq!(
            amr_from_references(
                &["pwd".into(), "imp".into()],
                Some(now),
                std::slice::from_ref(&pwd),
                now,
            ),
            Some(vec!["password".into(), "imp".into()])
        );
        assert_eq!(
            amr_from_references(&["fed".into()], Some(now), &[pwd], now),
            Some(vec!["fed".into()])
        );
    }
}
