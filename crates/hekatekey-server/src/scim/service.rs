//! The SCIM operations, independent of HTTP (the route handlers and
//! `/Bulk` both call them): read, create, replace, patch and delete Users
//! and Groups, with conditional requests, audit events, identity events,
//! and — when a member is deactivated or removed — the end of their
//! sessions, refresh-token families and access tokens in the organization.

use std::collections::HashSet;
use std::sync::Arc;

use axum::http::StatusCode;
use hekatekey_identity::admin::acts_on;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::ldap::config::EditMode;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::required_actions::RequiredAction;
use hekatekey_identity::role::Role;
use hekatekey_identity::rules::OrgRuleViolation;
use hekatekey_identity::scim::patch;
use hekatekey_identity::scim::precis::{prepare_password, user_name_key};
use hekatekey_identity::scim::projection::Projection;
use hekatekey_identity::scim::resource::{check_schemas, normalize};
use hekatekey_identity::scim::schema::ResourceKind;
use hekatekey_identity::scim::store::{
    AccountEmail, GroupWrite, ScimGroupRecord, ScimStoreError, ScimUserRecord, UserUpdate,
    UserWrite, PASSWORD_NOT_PROVISIONED,
};
use hekatekey_identity::scim::{ScimError, ScimType, ENTERPRISE_USER_SCHEMA};
use hekatekey_identity::security_event::{CredentialChangeType, CredentialType, InitiatingEntity};
use hekatekey_identity::storage::ScimStorage;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::auth::Caller;
use super::http::{internal, tag_matches};
use super::render::{self, Base};
use crate::auth::login_hardening::{record, ClientContext};
use crate::auth::new_password::{self, Holder};
use crate::auth::routes::normalize_email;
use crate::ldap::password::{keeper, read_only, Keeper};
use crate::settings::EffectiveSettings;
use crate::HekatekeyState;

/// How often a read-modify-write is retried when the resource changes
/// under it.
const WRITE_ATTEMPTS: usize = 5;

/// Everything an operation needs about its request.
#[derive(Clone)]
pub(crate) struct Ctx {
    pub state: HekatekeyState,
    pub caller: Caller,
    pub base: Base,
    pub settings: Arc<EffectiveSettings>,
    pub client: ClientContext,
    /// Whether an email-shaped `userName` is the email of a user whose
    /// `emails` has none. Identity providers send it as one; in the Keycloak
    /// APIs a user name is only a name.
    pub user_name_is_email: bool,
}

impl Ctx {
    pub fn store(&self) -> Arc<dyn ScimStorage> {
        self.state.storage.scim.clone()
    }

    async fn audit(&self, event: AuditEventType, target: Option<Uuid>, metadata: Value) {
        let entry = self
            .caller
            .attribute(self.client.event(event), metadata)
            .maybe_target_user(target);
        record(&self.state, entry).await;
    }
}

/// A resource an operation produced.
#[derive(Debug)]
pub(crate) struct Outcome {
    pub status: StatusCode,
    pub resource: Value,
    pub etag: String,
    pub location: String,
}

impl Outcome {
    fn new(status: StatusCode, (resource, etag): (Value, String), location: String) -> Self {
        Outcome {
            status,
            resource,
            etag,
            location,
        }
    }

    /// The resource as `projection` shapes it.
    pub fn project(mut self, kind: ResourceKind, projection: &Projection) -> Self {
        self.resource = projection.apply(kind, &self.resource);
        self
    }
}

fn parse_id(raw: &str) -> Result<Uuid, ScimError> {
    Uuid::parse_str(raw).map_err(|_| ScimError::not_found("no such resource"))
}

fn precondition(if_match: Option<&str>, etag: &str) -> Result<(), ScimError> {
    match if_match {
        Some(wanted) if !tag_matches(wanted, etag) => Err(ScimError::precondition_failed()),
        _ => Ok(()),
    }
}

fn store_error(e: ScimStoreError) -> ScimError {
    if let ScimStoreError::Storage(inner) = &e {
        return internal("storage", inner);
    }
    e.into()
}

// ── Users ────────────────────────────────────────────────────────────────

/// What a User body asks for, split into what the store keeps where.
#[derive(Clone, Debug, PartialEq)]
struct UserInput {
    user_name: String,
    key: String,
    document: Map<String, Value>,
    external_id: Option<String>,
    /// `None`: `roles` was not given.
    role: Option<Role>,
    /// `None`: `active` was not given.
    active: Option<bool>,
    password: Option<String>,
}

fn parse_role(raw: &str) -> Result<Role, ScimError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "owner" => Ok(Role::Owner),
        "admin" => Ok(Role::Admin),
        "member" => Ok(Role::Member),
        "viewer" => Ok(Role::Viewer),
        other => Err(ScimError::invalid_value(format!(
            "roles: {other:?} is not a role of this organization (admin, member, viewer)"
        ))),
    }
}

/// The one role `roles` names: its only value, or its primary one.
fn role_of(roles: &Value) -> Result<Role, ScimError> {
    let items = roles.as_array().cloned().unwrap_or_default();
    let mut distinct: Vec<(Role, bool)> = Vec::new();
    for item in &items {
        let Some(value) = item.get("value").and_then(Value::as_str) else {
            continue;
        };
        let role = parse_role(value)?;
        let primary = item.get("primary") == Some(&Value::Bool(true));
        match distinct.iter_mut().find(|(r, _)| *r == role) {
            Some(existing) => existing.1 |= primary,
            None => distinct.push((role, primary)),
        }
    }
    match distinct.as_slice() {
        [] => Err(ScimError::invalid_value("roles: give one role value")),
        [(role, _)] => Ok(*role),
        many => {
            let primaries: Vec<Role> = many.iter().filter(|(_, p)| *p).map(|(r, _)| *r).collect();
            match primaries.as_slice() {
                [role] => Ok(*role),
                _ => Err(ScimError::invalid_value(
                    "roles: a User holds exactly one role in an organization",
                )),
            }
        }
    }
}

fn user_input(mut document: Map<String, Value>) -> Result<UserInput, ScimError> {
    let user_name = document
        .remove("userName")
        .and_then(|v| v.as_str().map(str::to_string))
        .ok_or_else(|| ScimError::invalid_value("userName is required"))?;
    let key = user_name_key(&user_name)
        .ok_or_else(|| ScimError::invalid_value("userName must not be blank"))?;
    let external_id = document
        .remove("externalId")
        .and_then(|v| v.as_str().map(str::to_string));
    let active = document.remove("active").and_then(|v| v.as_bool());
    let password = document
        .remove("password")
        .and_then(|v| v.as_str().map(str::to_string));
    let role = match document.remove("roles") {
        Some(roles) => Some(role_of(&roles)?),
        None => None,
    };
    // The manager's $ref is derived from its value on every read.
    if let Some(manager) = document
        .get_mut(ENTERPRISE_USER_SCHEMA)
        .and_then(|extension| extension.get_mut("manager"))
        .and_then(Value::as_object_mut)
    {
        manager.remove("$ref");
    }
    Ok(UserInput {
        user_name,
        key,
        document,
        external_id,
        role,
        active,
        password,
    })
}

/// The email a User asks its account to have: the primary email, else the
/// first work email, else the first email, else (`user_name_is_email`) an
/// email-shaped `userName`. An email that cannot be used is an error, never
/// "no email": that would take the account's away.
fn account_email(input: &UserInput, user_name_is_email: bool) -> Result<Option<String>, ScimError> {
    let usable = |attribute: &str, value: Option<&str>| {
        value
            .and_then(|value| normalize_email(value).ok())
            .ok_or_else(|| {
                ScimError::invalid_value(format!("{attribute}: not a valid email address"))
            })
    };
    let mut emails: Vec<(&Value, String)> = Vec::new();
    let entries = input.document.get("emails").and_then(Value::as_array);
    for entry in entries.into_iter().flatten() {
        let value = entry.get("value").and_then(Value::as_str);
        emails.push((entry, usable("emails", value)?));
    }
    let primary = |e: &Value| e.get("primary") == Some(&Value::Bool(true));
    let work = |e: &Value| e.get("type").and_then(Value::as_str) == Some("work");
    let chosen = emails
        .iter()
        .find(|(entry, _)| primary(entry))
        .or_else(|| emails.iter().find(|(entry, _)| work(entry)))
        .or_else(|| emails.first());
    if let Some((_, email)) = chosen {
        return Ok(Some(email.clone()));
    }
    if user_name_is_email && input.user_name.contains('@') {
        return usable("userName", Some(&input.user_name)).map(Some);
    }
    Ok(None)
}

/// What a change of a User from `now` to `next` asks of the account's email:
/// nothing unless what the email is read from changed.
fn account_email_change(
    now: &UserInput,
    next: &UserInput,
    user_name_is_email: bool,
) -> Result<AccountEmail, ScimError> {
    let emails = |input: &UserInput| {
        let emails = input.document.get("emails").and_then(Value::as_array);
        emails.cloned().unwrap_or_default()
    };
    let same_emails = emails(now) == emails(next);
    if same_emails && (now.user_name == next.user_name || !emails(next).is_empty()) {
        return Ok(AccountEmail::Keep);
    }
    let email = account_email(next, user_name_is_email)?;
    // Stored before emails were checked, `now` may have none that is usable.
    let unchanged = matches!(account_email(now, user_name_is_email), Ok(was) if was == email);
    // Only `emails` going away takes the email away; a new `userName` that is
    // not one does not.
    Ok(if unchanged || (same_emails && email.is_none()) {
        AccountEmail::Keep
    } else {
        AccountEmail::Set(email)
    })
}

fn account_display_name(input: &UserInput) -> Option<String> {
    if let Some(name) = input.document.get("displayName").and_then(Value::as_str) {
        return Some(name.to_string());
    }
    let name = input.document.get("name")?;
    if let Some(formatted) = name.get("formatted").and_then(Value::as_str) {
        return Some(formatted.to_string());
    }
    let parts: Vec<&str> = ["givenName", "familyName"]
        .iter()
        .filter_map(|part| name.get(*part).and_then(Value::as_str))
        .collect();
    (!parts.is_empty()).then(|| parts.join(" "))
}

/// The password as it is stored, if the password rules accept it.
async fn check_new_password(
    ctx: &Ctx,
    holder: Holder<'_>,
    password: &str,
) -> Result<String, ScimError> {
    let prepared = prepare_password(password);
    new_password::check(&ctx.state, holder, &prepared)
        .await
        .map_err(|e| {
            ScimError::invalid_value(e.message().to_string())
                .with_keycloak_error(e.code(), e.policy_params().to_vec())
        })?;
    Ok(prepared)
}

/// Hash a password set through SCIM: the password rules, PRECIS OpaqueString
/// preparation, then Argon2id off the async executor.
async fn hash_new_password(
    ctx: &Ctx,
    holder: Holder<'_>,
    password: &str,
) -> Result<String, ScimError> {
    let prepared = check_new_password(ctx, holder, password).await?;
    crate::auth::argon2_pool::hash_password(prepared)
        .await
        .map_err(|e| internal("hashing a password", e))
}

fn of_directory(e: crate::ApiError) -> ScimError {
    let scim_type = (e.status() == StatusCode::BAD_REQUEST).then_some(ScimType::InvalidValue);
    ScimError::new(e.status().as_u16(), scim_type, e.message())
}

/// Refuse a change to what the member's directory keeps: the next
/// synchronization would undo it.
async fn directory_allows(ctx: &Ctx, user_id: Uuid) -> Result<(), ScimError> {
    let mode = crate::ldap::password::edit_mode(&ctx.state, user_id)
        .await
        .map_err(|e| internal("reading a member's directory", e))?;
    match mode {
        None | Some(EditMode::Unsynced) => Ok(()),
        Some(EditMode::ReadOnly | EditMode::Writable) => Err(ScimError::mutability(
            "the member's name and email are kept in the organization's directory: \
             change them there",
        )),
    }
}

/// Whether `password` is already the account's password (an identity
/// provider that pushes the password with every profile update must not
/// sign the user out each time).
async fn is_current_password(ctx: &Ctx, user_id: Uuid, password: &str) -> Result<bool, ScimError> {
    let stored = match ctx.state.credentials.get_password_hash(user_id).await {
        Ok(hash) => hash,
        Err(e) if e.is_not_found() => return Ok(false),
        Err(e) => return Err(internal("reading a password hash", e)),
    };
    let prepared = prepare_password(password);
    crate::auth::argon2_pool::verify_password(prepared, stored)
        .await
        .map_err(|e| internal("verifying a password", e))
}

impl UserInput {
    fn write(
        &self,
        caller: &Caller,
        password_hash: Option<String>,
        account_email: AccountEmail,
    ) -> UserWrite {
        UserWrite {
            user_name: self.user_name.clone(),
            user_name_key: self.key.clone(),
            document: self.document.clone(),
            domain: caller.domain.clone(),
            external_id: self.external_id.clone(),
            role: self.role,
            active: self.active,
            password_hash,
            keep_passwords: 0,
            account_email,
            account_display_name: account_display_name(self),
            allow_existing_account: true,
            acting_as: caller.acting_as,
            required_actions: Vec::new(),
        }
    }
}

async fn load_user(ctx: &Ctx, id: Uuid) -> Result<ScimUserRecord, ScimError> {
    ctx.store()
        .get_user(ctx.caller.org_id, &ctx.caller.domain, id)
        .await
        .map_err(|e| internal("loading a user", e))?
        .ok_or_else(|| ScimError::not_found("no such User"))
}

fn user_location(ctx: &Ctx, id: Uuid) -> String {
    ctx.base.resource(ResourceKind::User, id)
}

/// GET /Users/{id}.
pub(crate) async fn get_user(ctx: &Ctx, raw_id: &str) -> Result<Outcome, ScimError> {
    let id = parse_id(raw_id)?;
    let record = load_user(ctx, id).await?;
    Ok(Outcome::new(
        StatusCode::OK,
        render::user(&ctx.base, &record),
        user_location(ctx, id),
    ))
}

/// End a member's access to the organization: their sessions and their
/// refresh-token families there, offline ones included, and the access
/// tokens of both.
async fn end_member_access(ctx: &Ctx, user_id: Uuid) -> Result<(), ScimError> {
    let reason = FamilyRevocationReason::MembershipEnded;
    crate::auth::admin_routes::sign_out_in_org(&ctx.state, ctx.caller.org_id, user_id, reason)
        .await
        .map_err(|e| internal("signing a member out", e))?;
    Ok(())
}

/// After a password was set for someone, or a credential of theirs removed: sign them out everywhere, as a
/// password reset does.
pub(crate) async fn end_all_sessions(
    state: &HekatekeyState,
    user_id: Uuid,
) -> Result<(), ScimError> {
    state
        .sessions
        .revoke_all_sessions_for_user(user_id)
        .await
        .map_err(|e| internal("revoking sessions", e))?;
    state
        .tokens
        .refresh
        .revoke_families_for_user(user_id, None)
        .await
        .map_err(|e| internal("revoking refresh tokens", e))
}

/// What SCIM changes mean to receivers of security events (see
/// `crate::ssf::events`): announced with SCIM as the initiator on the
/// organization's side (`initiating_entity: admin`).
const SCIM_REASON: &str = "Changed by the organization's identity provider (SCIM)";

/// Fails when a sign-out the change calls for did; the events and the audit
/// entry of the change, which is stored by then, are recorded all the same.
async fn after_user_update(
    ctx: &Ctx,
    user_id: Uuid,
    update: UserUpdate,
    attributes: bool,
    before: &ScimUserRecord,
    after: &ScimUserRecord,
) -> Result<(), ScimError> {
    use crate::ssf::events::{self, Audience};
    let org_id = ctx.caller.org_id;
    let state = &ctx.state;
    let mut signed_out = Ok(());
    if update.deactivated {
        signed_out = end_member_access(ctx, user_id).await;
        events::account_disabled(state, user_id, Audience::Organization(org_id), SCIM_REASON).await;
        events::sessions_revoked(
            state,
            user_id,
            Audience::Organization(org_id),
            InitiatingEntity::Admin,
            SCIM_REASON,
        )
        .await;
    }
    if update.reactivated {
        events::account_enabled(state, user_id, Audience::Organization(org_id), SCIM_REASON).await;
    }
    if update.role_changed {
        events::role_changed(state, user_id, org_id, after.role, InitiatingEntity::Admin).await;
    }
    if update.password_changed {
        signed_out = signed_out.and(end_all_sessions(&ctx.state, user_id).await);
        events::credential_changed(
            state,
            user_id,
            CredentialType::Password,
            CredentialChangeType::Update,
            InitiatingEntity::Admin,
            SCIM_REASON,
        )
        .await;
        events::sessions_revoked(
            state,
            user_id,
            Audience::AllOrganizations,
            InitiatingEntity::Admin,
            "Signed out everywhere: the password was set through SCIM",
        )
        .await;
    }
    let lower = |r: &ScimUserRecord| r.email.as_deref().map(str::to_ascii_lowercase);
    if lower(before) != lower(after) {
        events::identifier_changed(
            state,
            user_id,
            before.email.as_deref(),
            after.email.as_deref(),
            InitiatingEntity::Admin,
            SCIM_REASON,
        )
        .await;
    }
    let mut changes = Vec::new();
    if attributes {
        changes.push("attributes");
    }
    if update.deactivated || update.reactivated {
        changes.push("active");
    }
    if update.role_changed {
        changes.push("role");
    }
    if update.password_changed {
        changes.push("password");
    }
    ctx.audit(
        AuditEventType::ScimUserUpdated,
        Some(user_id),
        serde_json::json!({ "changes": changes }),
    )
    .await;
    signed_out
}

/// Record audit and SSF events when an external LDAP directory password write
/// succeeded but the subsequent local user update failed.
async fn record_directory_password_change(ctx: &Ctx, user_id: Uuid) {
    use crate::ssf::events::{self, Audience};
    let state = &ctx.state;
    events::credential_changed(
        state,
        user_id,
        CredentialType::Password,
        CredentialChangeType::Update,
        InitiatingEntity::Admin,
        SCIM_REASON,
    )
    .await;
    events::sessions_revoked(
        state,
        user_id,
        Audience::AllOrganizations,
        InitiatingEntity::Admin,
        "Signed out everywhere: the password was set through SCIM",
    )
    .await;
    ctx.audit(
        AuditEventType::ScimUserUpdated,
        Some(user_id),
        serde_json::json!({ "changes": ["password"] }),
    )
    .await;
}

/// POST /Users.
pub(crate) async fn create_user(ctx: &Ctx, body: &Value) -> Result<Outcome, ScimError> {
    create_user_who_must(ctx, body, &[]).await
}

/// [`create_user`], who is not there without `required_actions` to do.
pub(crate) async fn create_user_who_must(
    ctx: &Ctx,
    body: &Value,
    required_actions: &[RequiredAction],
) -> Result<Outcome, ScimError> {
    create_user_with_account_policy(ctx, body, required_actions, true).await
}

/// The hash of the password `body` has, checked as [`create_user`] does, for a
/// User who must have something else before a password.
pub(crate) async fn hash_password_of_new(
    ctx: &Ctx,
    body: &Value,
) -> Result<Option<String>, ScimError> {
    let input = user_input(normalize(ResourceKind::User, body)?)?;
    let email = account_email(&input, ctx.user_name_is_email)?;
    let holder = Holder::Member {
        org_id: ctx.caller.org_id,
        user_name: Some(&input.user_name),
        email: email.as_deref(),
    };
    match &input.password {
        Some(password) => Ok(Some(hash_new_password(ctx, holder, password).await?)),
        None => Ok(None),
    }
}

/// Create only a new global account, never link one.
pub(crate) async fn create_user_who_must_be_new(
    ctx: &Ctx,
    body: &Value,
    required_actions: &[RequiredAction],
) -> Result<Outcome, ScimError> {
    create_user_with_account_policy(ctx, body, required_actions, false).await
}

async fn create_user_with_account_policy(
    ctx: &Ctx,
    body: &Value,
    required_actions: &[RequiredAction],
    allow_existing_account: bool,
) -> Result<Outcome, ScimError> {
    ctx.caller.require_write()?;
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a User is a JSON object"))?;
    check_schemas(ResourceKind::User, object)?;
    let input = user_input(normalize(ResourceKind::User, body)?)?;
    let email = account_email(&input, ctx.user_name_is_email)?;
    let holder = Holder::Member {
        org_id: ctx.caller.org_id,
        user_name: Some(&input.user_name),
        email: email.as_deref(),
    };
    let password_hash = match &input.password {
        Some(password) => Some(hash_new_password(ctx, holder, password).await?),
        None => None,
    };
    let mut write = input.write(&ctx.caller, password_hash, AccountEmail::Set(email));
    write.allow_existing_account = allow_existing_account;
    write.required_actions = required_actions.to_vec();
    let created = ctx
        .store()
        .create_user(ctx.caller.org_id, &write)
        .await
        .map_err(store_error)?;
    let record = load_user(ctx, created.user_id).await?;
    let mut signed_out = Ok(());
    if !created.account_created && record.suspended_at.is_some() && write.active == Some(false) {
        // Linking an existing member as inactive suspends them.
        signed_out = end_member_access(ctx, created.user_id).await;
    }
    ctx.audit(
        AuditEventType::ScimUserCreated,
        Some(created.user_id),
        serde_json::json!({ "accountCreated": created.account_created }),
    )
    .await;
    signed_out?;
    Ok(Outcome::new(
        StatusCode::CREATED,
        render::user(&ctx.base, &record),
        user_location(ctx, created.user_id),
    ))
}

/// How a replacement treats what the body leaves out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Semantics {
    /// PUT: omitted `roles` and `active` are not asserted (unchanged).
    Put,
    /// PATCH: the result is the whole resource; removed `roles` resets the
    /// role to `member`, and `active` cannot be removed.
    Patch,
}

/// Shared by PUT and PATCH: read, check `If-Match`, compute the new state
/// with `change`, write it if it differs, retry if the resource moved.
/// `required_email`: see [`patch_user_and_email`].
async fn update_user(
    ctx: &Ctx,
    raw_id: &str,
    if_match: Option<&str>,
    semantics: Semantics,
    required_email: Option<Option<&str>>,
    change: &(dyn Fn(&Value) -> Result<Value, ScimError> + Send + Sync),
) -> Result<Outcome, ScimError> {
    ctx.caller.require_write()?;
    let id = parse_id(raw_id)?;
    let mut hashed: Option<(String, String)> = None;
    let mut in_directory = false;
    for _ in 0..WRITE_ATTEMPTS {
        let record = load_user(ctx, id).await?;
        let (current, etag) = render::user(&ctx.base, &record);
        precondition(if_match, &etag)?;
        let proposed = change(&current)?;
        if semantics == Semantics::Patch && proposed.get("active").is_none() {
            return Err(ScimError::mutability(
                "active cannot be removed; set it to true or false",
            ));
        }
        let mut next = user_input(normalize(ResourceKind::User, &proposed)?)?;
        let now = user_input(normalize(ResourceKind::User, &current)?)?;
        let sets_active = next.active.is_some();
        match semantics {
            Semantics::Put => {
                if next.role.is_none() {
                    next.role = now.role;
                }
                if next.active.is_none() {
                    next.active = Some(record.suspended_at.is_none());
                }
            }
            Semantics::Patch => {
                if next.role.is_none() {
                    next.role = Some(Role::Member);
                }
            }
        }
        if let Some(password) = next.password.clone() {
            // First, and the same whatever the password is.
            if !acts_on(ctx.caller.acting_as, record.role) {
                return Err(store_error(ScimStoreError::OwnerProtected));
            }
            let may = ctx.store().may_set_password(ctx.caller.org_id, id).await;
            if !may.map_err(|e| internal("reading who may set a password", e))? {
                return Err(store_error(ScimStoreError::Mutability(
                    PASSWORD_NOT_PROVISIONED.into(),
                )));
            }
            if is_current_password(ctx, id, &password).await? {
                next.password = None;
            }
        }
        let current_active = Some(record.suspended_at.is_none());
        let email = match required_email {
            Some(email) => AccountEmail::Require(email.map(str::to_string)),
            None => account_email_change(&now, &next, ctx.user_name_is_email)?,
        };
        let unchanged = next.password.is_none()
            && required_email.is_none_or(|email| email == record.email.as_deref())
            && next.user_name == now.user_name
            && next.document == now.document
            && next.external_id == now.external_id
            && next.role == now.role
            && next.active == current_active;
        if unchanged {
            // Deactivating again finishes a sign-out that failed before.
            if next.active == Some(false) {
                // And lasts when it was only their directory's word.
                if sets_active {
                    if now.role == Some(Role::Owner) {
                        return Err(store_error(ScimStoreError::OwnerProtected));
                    }
                    let admin = &ctx.state.storage.admin;
                    let pinned = admin.set_member_suspended(ctx.caller.org_id, id, true);
                    pinned.await.map_err(|e| match OrgRuleViolation::of(&e) {
                        Some(violation) => ScimError::forbidden(violation.to_string()),
                        None => internal("suspending a member", e),
                    })?;
                }
                end_member_access(ctx, id).await?;
            }
            return Ok(Outcome::new(
                StatusCode::OK,
                (current, etag),
                user_location(ctx, id),
            ));
        }
        let attributes_changed = next.user_name != now.user_name
            || next.document != now.document
            || next.external_id != now.external_id;
        if next.user_name != now.user_name
            || next.document != now.document
            || required_email.is_some_and(|email| email != record.email.as_deref())
        {
            directory_allows(ctx, id).await?;
        }
        // Guard all protected owner mutations (password, role, active, login
        // name, emails) before hashing or writing to an external directory so a
        // forbidden request cannot mutate LDAP or drop sessions before storage
        // rejects the update.
        if !acts_on(ctx.caller.acting_as, record.role) {
            let current_name_key = match &record.provisioned {
                Some(p) => hekatekey_identity::scim::precis::user_name_key(&p.user_name),
                None => record
                    .email
                    .as_deref()
                    .and_then(hekatekey_identity::scim::precis::user_name_key),
            };
            let name_changed = current_name_key.as_deref() != Some(next.key.as_str());
            let emails_changed = match &record.provisioned {
                Some(p) => p.document.get("emails") != next.document.get("emails"),
                None => {
                    let next_emails: Option<Vec<String>> = match next.document.get("emails") {
                        None => Some(Vec::new()),
                        Some(Value::Array(items)) => items
                            .iter()
                            .map(|e| {
                                e.get("value")
                                    .and_then(Value::as_str)
                                    .map(|s| s.trim().to_ascii_lowercase())
                            })
                            .collect(),
                        Some(_) => None,
                    };
                    let expected: Vec<String> = record
                        .email
                        .as_deref()
                        .map(|s| vec![s.trim().to_ascii_lowercase()])
                        .unwrap_or_default();
                    next_emails.as_deref() != Some(expected.as_slice())
                }
            };
            if next.password.is_some()
                || next.role != now.role
                || next.active != current_active
                || name_changed
                || emails_changed
            {
                return Err(store_error(ScimStoreError::OwnerProtected));
            }
        }
        let keeper = match &next.password {
            Some(_) => keeper(&ctx.state, id).await.map_err(of_directory)?,
            None => Keeper::Here,
        };
        let password_hash = match &next.password {
            Some(_) if matches!(keeper, Keeper::ReadOnly) => {
                return Err(ScimError::mutability(read_only().message().to_string()));
            }
            Some(password) if matches!(keeper, Keeper::Directory(..)) => {
                check_new_password(ctx, Holder::Account(id), password).await?;
                None
            }
            Some(password) => match &hashed {
                Some((plain, hash)) if plain == password => Some(hash.clone()),
                _ => {
                    let hash = hash_new_password(ctx, Holder::Account(id), password).await?;
                    hashed = Some((password.clone(), hash.clone()));
                    Some(hash)
                }
            },
            None => None,
        };
        // First, as it may be refused: nothing else is changed then.
        if let (Keeper::Directory(directory, link), Some(password), false) =
            (&keeper, &next.password, in_directory)
        {
            let password = prepare_password(password);
            crate::ldap::password::write(&ctx.state, directory, link, &password)
                .await
                .map_err(|not_set| of_directory(not_set.into()))?;
            in_directory = true;
            // Whatever comes of the rest.
            end_all_sessions(&ctx.state, id).await?;
        }
        let mut write = next.write(&ctx.caller, password_hash, email);
        if write.password_hash.is_some() {
            write.keep_passwords = new_password::keeps(&ctx.state, id)
                .await
                .map_err(|e| internal("reading the password rules", e.message()))?;
        }
        match ctx
            .store()
            .update_user(ctx.caller.org_id, id, record.revision, &write)
            .await
        {
            Ok(mut update) => {
                update.password_changed |= in_directory;
                let updated = load_user(ctx, id).await?;
                after_user_update(ctx, id, update, attributes_changed, &record, &updated).await?;
                return Ok(Outcome::new(
                    StatusCode::OK,
                    render::user(&ctx.base, &updated),
                    user_location(ctx, id),
                ));
            }
            Err(ScimStoreError::RevisionMismatch) => continue,
            Err(e) => {
                if in_directory {
                    record_directory_password_change(ctx, id).await;
                }
                return Err(store_error(e));
            }
        }
    }
    if in_directory {
        record_directory_password_change(ctx, id).await;
    }
    Err(ScimError::conflict(
        "the resource kept changing; retry the request",
    ))
}

/// PUT /Users/{id}.
pub(crate) async fn replace_user(
    ctx: &Ctx,
    raw_id: &str,
    body: &Value,
    if_match: Option<&str>,
) -> Result<Outcome, ScimError> {
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a User is a JSON object"))?;
    check_schemas(ResourceKind::User, object)?;
    // Validate the body before touching anything (required attributes,
    // types), so a bad PUT fails the same whether or not the id exists.
    normalize(ResourceKind::User, body)?;
    let body = body.clone();
    update_user(ctx, raw_id, if_match, Semantics::Put, None, &move |_| {
        Ok(body.clone())
    })
    .await
}

/// PATCH /Users/{id}.
pub(crate) async fn patch_user(
    ctx: &Ctx,
    raw_id: &str,
    body: &Value,
    if_match: Option<&str>,
) -> Result<Outcome, ScimError> {
    patch_with(ctx, raw_id, body, if_match, None).await
}

/// [`patch_user`] that also gives the account itself `email` (`None`:
/// removes the one it has), whatever `body` does to the attributes. Nothing
/// is changed when this organization cannot change the account's email.
pub(crate) async fn patch_user_and_email(
    ctx: &Ctx,
    raw_id: &str,
    body: &Value,
    email: Option<&str>,
) -> Result<Outcome, ScimError> {
    patch_with(ctx, raw_id, body, None, Some(email)).await
}

async fn patch_with(
    ctx: &Ctx,
    raw_id: &str,
    body: &Value,
    if_match: Option<&str>,
    required_email: Option<Option<&str>>,
) -> Result<Outcome, ScimError> {
    let operations = patch::parse_request(body)?;
    let change = move |current: &Value| {
        let mut next = current.clone();
        patch::apply(ResourceKind::User, &mut next, &operations)?;
        Ok(next)
    };
    update_user(
        ctx,
        raw_id,
        if_match,
        Semantics::Patch,
        required_email,
        &change,
    )
    .await
}

/// DELETE /Users/{id}.
pub(crate) async fn delete_user(
    ctx: &Ctx,
    raw_id: &str,
    if_match: Option<&str>,
) -> Result<(), ScimError> {
    ctx.caller.require_write()?;
    let id = parse_id(raw_id)?;
    let record = load_user(ctx, id).await?;
    let (_, etag) = render::user(&ctx.base, &record);
    precondition(if_match, &etag)?;
    let leaving = crate::ssf::events::LeavingMember::read(&ctx.state, id, ctx.caller.org_id).await;
    let deleted = ctx
        .store()
        .delete_user(ctx.caller.org_id, id)
        .await
        .map_err(store_error)?;
    let mut signed_out = Ok(());
    if !deleted.account_deleted {
        signed_out = end_member_access(ctx, id).await;
    }
    ctx.audit(
        AuditEventType::ScimUserDeleted,
        Some(id),
        serde_json::json!({ "accountDeleted": deleted.account_deleted }),
    )
    .await;
    let reason = if deleted.account_deleted {
        "Deleted by the organization's identity provider (SCIM)"
    } else {
        "Removed by the organization's identity provider (SCIM)"
    };
    leaving
        .removed(&ctx.state, InitiatingEntity::Admin, reason)
        .await;
    signed_out
}

/// Every User of the organization, rendered.
pub(crate) async fn all_users(ctx: &Ctx, with_version: bool) -> Result<Vec<Value>, ScimError> {
    let records = ctx
        .store()
        .list_users(ctx.caller.org_id, &ctx.caller.domain)
        .await
        .map_err(|e| internal("listing users", e))?;
    Ok(records
        .iter()
        .map(|record| {
            if with_version {
                render::user(&ctx.base, record).0
            } else {
                render::user_without_version(&ctx.base, record)
            }
        })
        .collect())
}

// ── Groups ───────────────────────────────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq)]
struct GroupInput {
    display_name: String,
    members: Vec<Uuid>,
    external_id: Option<String>,
}

fn group_input(mut document: Map<String, Value>) -> Result<GroupInput, ScimError> {
    let display_name = document
        .remove("displayName")
        .and_then(|v| v.as_str().map(|s| s.trim().to_string()))
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ScimError::invalid_value("displayName is required"))?;
    let mut members = Vec::new();
    let mut named = HashSet::new();
    for member in document
        .remove("members")
        .and_then(|v| v.as_array().cloned())
        .unwrap_or_default()
    {
        if let Some(kind) = member.get("type").and_then(Value::as_str) {
            if !kind.eq_ignore_ascii_case("User") {
                return Err(ScimError::invalid_value(
                    "only Users can be members of a Group (nested groups are not supported)",
                ));
            }
        }
        // A member named only by `$ref` is resolved from its URI, with or
        // without a version segment (RFC 7643 §2.4: they are comparable).
        let from_ref = member
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(user_id_from_ref);
        let value = member
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or(from_ref)
            .ok_or_else(|| ScimError::invalid_value("each member needs a value"))?;
        let value = value.as_str();
        let id = Uuid::parse_str(value).map_err(|_| {
            ScimError::invalid_value(format!(
                "member {value:?} is not a User of this organization"
            ))
        })?;
        if named.insert(id) {
            members.push(id);
        }
    }
    Ok(GroupInput {
        display_name,
        members,
        external_id: document
            .remove("externalId")
            .and_then(|v| v.as_str().map(str::to_string)),
    })
}

/// The User id at the end of a `.../Users/{id}` reference.
fn user_id_from_ref(reference: &str) -> Option<String> {
    let path = reference.split(['?', '#']).next().unwrap_or_default();
    let mut segments = path.trim_end_matches('/').rsplit('/');
    let id = segments.next()?;
    segments
        .next()
        .filter(|endpoint| endpoint.eq_ignore_ascii_case("Users"))
        .map(|_| id.to_string())
}

impl GroupInput {
    fn write(&self, caller: &Caller) -> GroupWrite {
        GroupWrite {
            display_name: self.display_name.clone(),
            members: self.members.clone(),
            domain: caller.domain.clone(),
            external_id: self.external_id.clone(),
            acting_as: caller.acting_as,
        }
    }
}

async fn load_group(ctx: &Ctx, id: Uuid) -> Result<ScimGroupRecord, ScimError> {
    ctx.store()
        .get_group(ctx.caller.org_id, &ctx.caller.domain, id)
        .await
        .map_err(|e| internal("loading a group", e))?
        .ok_or_else(|| ScimError::not_found("no such Group"))
}

fn group_location(ctx: &Ctx, id: Uuid) -> String {
    ctx.base.resource(ResourceKind::Group, id)
}

/// GET /Groups/{id}.
pub(crate) async fn get_group(ctx: &Ctx, raw_id: &str) -> Result<Outcome, ScimError> {
    let id = parse_id(raw_id)?;
    let record = load_group(ctx, id).await?;
    Ok(Outcome::new(
        StatusCode::OK,
        render::group(&ctx.base, &record),
        group_location(ctx, id),
    ))
}

fn group_audit(id: Uuid, extra: Value) -> Value {
    let mut metadata = serde_json::json!({ "groupId": id.to_string() });
    if let (Some(target), Some(extra)) = (metadata.as_object_mut(), extra.as_object()) {
        target.extend(extra.clone());
    }
    metadata
}

/// POST /Groups.
pub(crate) async fn create_group(ctx: &Ctx, body: &Value) -> Result<Outcome, ScimError> {
    ctx.caller.require_write()?;
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a Group is a JSON object"))?;
    check_schemas(ResourceKind::Group, object)?;
    let input = group_input(normalize(ResourceKind::Group, body)?)?;
    let id = ctx
        .store()
        .create_group(ctx.caller.org_id, &input.write(&ctx.caller))
        .await
        .map_err(store_error)?;
    let record = load_group(ctx, id).await?;
    ctx.audit(
        AuditEventType::ScimGroupCreated,
        None,
        group_audit(id, serde_json::json!({ "members": input.members.len() })),
    )
    .await;
    Ok(Outcome::new(
        StatusCode::CREATED,
        render::group(&ctx.base, &record),
        group_location(ctx, id),
    ))
}

async fn update_group(
    ctx: &Ctx,
    raw_id: &str,
    if_match: Option<&str>,
    change: &(dyn Fn(&Value) -> Result<Value, ScimError> + Send + Sync),
) -> Result<Outcome, ScimError> {
    ctx.caller.require_write()?;
    let id = parse_id(raw_id)?;
    for _ in 0..WRITE_ATTEMPTS {
        let record = load_group(ctx, id).await?;
        let (current, etag) = render::group(&ctx.base, &record);
        precondition(if_match, &etag)?;
        let next = group_input(normalize(ResourceKind::Group, &change(&current)?)?)?;
        let now = group_input(normalize(ResourceKind::Group, &current)?)?;
        let same_members = {
            let mut a = next.members.clone();
            let mut b = now.members.clone();
            a.sort();
            b.sort();
            a == b
        };
        if same_members
            && next.display_name == now.display_name
            && next.external_id == now.external_id
        {
            return Ok(Outcome::new(
                StatusCode::OK,
                (current, etag),
                group_location(ctx, id),
            ));
        }
        match ctx
            .store()
            .update_group(
                ctx.caller.org_id,
                id,
                record.revision,
                &next.write(&ctx.caller),
            )
            .await
        {
            Ok(()) => {
                ctx.audit(
                    AuditEventType::ScimGroupUpdated,
                    None,
                    group_audit(
                        id,
                        serde_json::json!({
                            "renamed": next.display_name != now.display_name,
                            "membersChanged": !same_members,
                        }),
                    ),
                )
                .await;
                let record = load_group(ctx, id).await?;
                return Ok(Outcome::new(
                    StatusCode::OK,
                    render::group(&ctx.base, &record),
                    group_location(ctx, id),
                ));
            }
            Err(ScimStoreError::RevisionMismatch) => continue,
            Err(e) => return Err(store_error(e)),
        }
    }
    Err(ScimError::conflict(
        "the resource kept changing; retry the request",
    ))
}

/// PUT /Groups/{id}.
pub(crate) async fn replace_group(
    ctx: &Ctx,
    raw_id: &str,
    body: &Value,
    if_match: Option<&str>,
) -> Result<Outcome, ScimError> {
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a Group is a JSON object"))?;
    check_schemas(ResourceKind::Group, object)?;
    normalize(ResourceKind::Group, body)?;
    let body = body.clone();
    update_group(ctx, raw_id, if_match, &move |_| Ok(body.clone())).await
}

/// PATCH /Groups/{id}.
pub(crate) async fn patch_group(
    ctx: &Ctx,
    raw_id: &str,
    body: &Value,
    if_match: Option<&str>,
) -> Result<Outcome, ScimError> {
    let operations = patch::parse_request(body)?;
    update_group(ctx, raw_id, if_match, &move |current| {
        let mut next = current.clone();
        patch::apply(ResourceKind::Group, &mut next, &operations)?;
        Ok(next)
    })
    .await
}

/// DELETE /Groups/{id}.
pub(crate) async fn delete_group(
    ctx: &Ctx,
    raw_id: &str,
    if_match: Option<&str>,
) -> Result<(), ScimError> {
    ctx.caller.require_write()?;
    let id = parse_id(raw_id)?;
    let record = load_group(ctx, id).await?;
    let (_, etag) = render::group(&ctx.base, &record);
    precondition(if_match, &etag)?;
    ctx.store()
        .delete_group(ctx.caller.org_id, id, ctx.caller.acting_as)
        .await
        .map_err(store_error)?;
    ctx.audit(
        AuditEventType::ScimGroupDeleted,
        None,
        group_audit(id, serde_json::json!({})),
    )
    .await;
    Ok(())
}

/// Every Group of the organization, rendered.
pub(crate) async fn all_groups(ctx: &Ctx, with_version: bool) -> Result<Vec<Value>, ScimError> {
    let records = ctx
        .store()
        .list_groups(ctx.caller.org_id, &ctx.caller.domain)
        .await
        .map_err(|e| internal("listing groups", e))?;
    Ok(records
        .iter()
        .map(|record| {
            if with_version {
                render::group(&ctx.base, record).0
            } else {
                render::group_without_version(&ctx.base, record)
            }
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // req: rfc7643-2.4-d
    #[test]
    fn versioned_and_unversioned_user_references_name_the_same_user() {
        let id = "0190b8a0-0000-7000-8000-000000000001";
        for reference in [
            format!("https://id.example.com/scim/v2/org/Users/{id}"),
            format!("https://id.example.com/scim/org/Users/{id}"),
            format!("/scim/v3/org/Users/{id}/"),
            format!("../Users/{id}"),
        ] {
            assert_eq!(
                user_id_from_ref(&reference).as_deref(),
                Some(id),
                "{reference}"
            );
        }
        assert_eq!(
            user_id_from_ref("https://id.example.com/scim/v2/org/Groups/x"),
            None
        );
    }

    #[test]
    fn roles_name_one_role_or_a_primary_one() {
        assert_eq!(
            role_of(&json!([{ "value": "Admin" }])).unwrap(),
            Role::Admin
        );
        assert_eq!(
            role_of(&json!([{ "value": "viewer" }, { "value": "admin", "primary": true }]))
                .unwrap(),
            Role::Admin
        );
        assert!(role_of(&json!([{ "value": "viewer" }, { "value": "admin" }])).is_err());
        assert!(role_of(&json!([{ "value": "superuser" }])).is_err());
        assert!(role_of(&json!([])).is_err());
    }

    #[test]
    fn the_account_email_prefers_the_primary_then_work_then_any_then_the_user_name() {
        let input = |document: Value, user_name: &str| UserInput {
            user_name: user_name.into(),
            key: user_name.into(),
            document: document.as_object().unwrap().clone(),
            external_id: None,
            role: None,
            active: None,
            password: None,
        };
        let emails = json!({ "emails": [
            { "value": "home@x.org", "type": "home" },
            { "value": "work@x.org", "type": "work" },
            { "value": "main@x.org", "primary": true }
        ] });
        assert_eq!(
            account_email(&input(emails, "u"), true).unwrap().as_deref(),
            Some("main@x.org")
        );
        let emails = json!({ "emails": [
            { "value": "home@x.org", "type": "home" },
            { "value": "work@x.org", "type": "work" }
        ] });
        assert_eq!(
            account_email(&input(emails, "u"), true).unwrap().as_deref(),
            Some("work@x.org")
        );
        assert_eq!(
            account_email(&input(json!({}), "Bob@Example.org"), true)
                .unwrap()
                .as_deref(),
            Some("bob@example.org")
        );
        assert_eq!(account_email(&input(json!({}), "bob"), true).unwrap(), None);
        let named = input(json!({}), "Bob@Example.org");
        assert_eq!(account_email(&named, false).unwrap(), None, "only a name");

        // Never "no email", which would remove the account's.
        for unusable in ["", "ada", "ada@localhost", "ada@x."] {
            let emails = json!({ "emails": [{ "value": unusable }] });
            let refused = account_email(&input(emails, "u"), true).unwrap_err();
            assert_eq!(refused.status, 400, "{unusable:?}");
        }
        assert!(account_email(&input(json!({}), "ada@localhost"), true).is_err());
    }

    #[test]
    fn a_display_name_comes_from_display_name_or_the_name() {
        let input = |document: Value| UserInput {
            user_name: "u".into(),
            key: "u".into(),
            document: document.as_object().unwrap().clone(),
            external_id: None,
            role: None,
            active: None,
            password: None,
        };
        assert_eq!(
            account_display_name(&input(json!({ "displayName": "Babs" }))).as_deref(),
            Some("Babs")
        );
        assert_eq!(
            account_display_name(&input(
                json!({ "name": { "givenName": "Barbara", "familyName": "Jensen" } })
            ))
            .as_deref(),
            Some("Barbara Jensen")
        );
        assert_eq!(account_display_name(&input(json!({}))), None);
    }
}
