//! The SCIM operations, independent of HTTP (the route handlers and
//! `/Bulk` both call them): read, create, replace, patch and delete Users
//! and Groups, with conditional requests, audit events, identity events,
//! and — when a member is deactivated or removed — the end of their
//! sessions, refresh-token families and access tokens in the organization.

use std::sync::Arc;

use axum::http::StatusCode;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::refresh::FamilyRevocationReason;
use hekatekey_identity::role::Role;
use hekatekey_identity::scim::patch;
use hekatekey_identity::scim::precis::{prepare_password, user_name_key};
use hekatekey_identity::scim::projection::Projection;
use hekatekey_identity::scim::resource::{check_schemas, normalize};
use hekatekey_identity::scim::schema::ResourceKind;
use hekatekey_identity::scim::store::{
    GroupWrite, ScimGroupRecord, ScimStoreError, ScimUserRecord, UserUpdate, UserWrite,
};
use hekatekey_identity::scim::{ScimError, ENTERPRISE_USER_SCHEMA};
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

/// The email an account is created with (and, while the organization owns
/// it, kept at): the primary email, else the first work email, else the
/// first email, else (`user_name_is_email`) an email-shaped `userName`.
fn account_email(input: &UserInput, user_name_is_email: bool) -> Option<String> {
    let emails: Vec<&Value> = input
        .document
        .get("emails")
        .and_then(Value::as_array)
        .map(|items| items.iter().collect())
        .unwrap_or_default();
    let value = |e: &&Value| e.get("value").and_then(Value::as_str).map(str::to_string);
    let mut candidates: Vec<String> = Vec::new();
    candidates.extend(
        emails
            .iter()
            .filter(|e| e.get("primary") == Some(&Value::Bool(true)))
            .filter_map(value),
    );
    candidates.extend(
        emails
            .iter()
            .filter(|e| e.get("type").and_then(Value::as_str) == Some("work"))
            .filter_map(value),
    );
    candidates.extend(emails.iter().filter_map(value));
    if user_name_is_email {
        candidates.push(input.user_name.clone());
    }
    candidates
        .into_iter()
        .find_map(|candidate| normalize_email(&candidate).ok())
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

/// Hash a password set through SCIM: the password rules, PRECIS OpaqueString preparation, then Argon2id off the async executor.
async fn hash_new_password(
    ctx: &Ctx,
    holder: Holder<'_>,
    password: &str,
) -> Result<String, ScimError> {
    let prepared = prepare_password(password);
    new_password::check(&ctx.state, holder, &prepared)
        .await
        .map_err(|e| ScimError::invalid_value(e.message().to_string()))?;
    crate::auth::argon2_pool::hash_password(prepared)
        .await
        .map_err(|e| internal("hashing a password", e))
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
        account_email: Option<String>,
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
            account_email,
            account_display_name: account_display_name(self),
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

/// End a member's access to the organization: refresh-token families of
/// their sessions there, then the sessions (their access tokens stop
/// verifying with them, and the suspension or removal already blocks them).
pub(crate) async fn end_member_access(ctx: &Ctx, user_id: Uuid) {
    let admin = &ctx.state.storage.admin;
    let org_id = ctx.caller.org_id;
    match admin
        .list_active_sessions_for_org(org_id, Some(user_id))
        .await
    {
        Ok(sessions) => {
            for session in sessions {
                if let Err(e) = ctx
                    .state
                    .tokens
                    .refresh
                    .revoke_families_for_session(
                        session.session_id,
                        FamilyRevocationReason::MembershipEnded,
                    )
                    .await
                {
                    tracing::error!(error = %e, "scim: revoking refresh tokens");
                }
            }
        }
        Err(e) => tracing::error!(error = %e, "scim: listing sessions"),
    }
    if let Err(e) = admin.revoke_sessions_for_user_in_org(org_id, user_id).await {
        tracing::error!(error = %e, "scim: revoking sessions");
    }
}

/// After a password was set for someone: sign them out everywhere, as a
/// password reset does.
async fn end_all_sessions(ctx: &Ctx, user_id: Uuid) {
    let sessions = &ctx.state.sessions;
    let refresh = &ctx.state.tokens.refresh;
    if let Err(e) = refresh.revoke_families_for_user(user_id, None).await {
        tracing::error!(error = %e, "scim: revoking refresh tokens");
    }
    if let Err(e) = sessions.revoke_all_sessions_for_user(user_id).await {
        tracing::error!(error = %e, "scim: revoking sessions");
    }
}

/// What SCIM changes mean to receivers of security events (see
/// `crate::ssf::events`): announced with SCIM as the initiator on the
/// organization's side (`initiating_entity: admin`).
const SCIM_REASON: &str = "Changed by the organization's identity provider (SCIM)";

async fn after_user_update(
    ctx: &Ctx,
    user_id: Uuid,
    update: UserUpdate,
    attributes: bool,
    before: &ScimUserRecord,
    after: &ScimUserRecord,
) {
    use crate::ssf::events::{self, Audience};
    let org_id = ctx.caller.org_id;
    let state = &ctx.state;
    if update.deactivated {
        end_member_access(ctx, user_id).await;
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
        end_all_sessions(ctx, user_id).await;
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
}

/// POST /Users.
pub(crate) async fn create_user(ctx: &Ctx, body: &Value) -> Result<Outcome, ScimError> {
    ctx.caller.require_write()?;
    let object = body
        .as_object()
        .ok_or_else(|| ScimError::invalid_syntax("a User is a JSON object"))?;
    check_schemas(ResourceKind::User, object)?;
    let input = user_input(normalize(ResourceKind::User, body)?)?;
    let email = account_email(&input, ctx.user_name_is_email);
    let holder = Holder::Member {
        org_id: ctx.caller.org_id,
        user_name: Some(&input.user_name),
        email: email.as_deref(),
    };
    let password_hash = match &input.password {
        Some(password) => Some(hash_new_password(ctx, holder, password).await?),
        None => None,
    };
    let write = input.write(&ctx.caller, password_hash, email);
    let created = ctx
        .store()
        .create_user(ctx.caller.org_id, &write)
        .await
        .map_err(store_error)?;
    let record = load_user(ctx, created.user_id).await?;
    if !created.account_created && record.suspended_at.is_some() && write.active == Some(false) {
        // Linking an existing member as inactive suspends them.
        end_member_access(ctx, created.user_id).await;
    }
    ctx.audit(
        AuditEventType::ScimUserCreated,
        Some(created.user_id),
        serde_json::json!({ "accountCreated": created.account_created }),
    )
    .await;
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
async fn update_user(
    ctx: &Ctx,
    raw_id: &str,
    if_match: Option<&str>,
    semantics: Semantics,
    change: &(dyn Fn(&Value) -> Result<Value, ScimError> + Send + Sync),
) -> Result<Outcome, ScimError> {
    ctx.caller.require_write()?;
    let id = parse_id(raw_id)?;
    let mut hashed: Option<(String, String)> = None;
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
            if is_current_password(ctx, id, &password).await? {
                next.password = None;
            }
        }
        let current_active = Some(record.suspended_at.is_none());
        let unchanged = next.password.is_none()
            && next.user_name == now.user_name
            && next.document == now.document
            && next.external_id == now.external_id
            && next.role == now.role
            && next.active == current_active;
        if unchanged {
            return Ok(Outcome::new(
                StatusCode::OK,
                (current, etag),
                user_location(ctx, id),
            ));
        }
        let password_hash = match &next.password {
            Some(password) => match &hashed {
                Some((plain, hash)) if plain == password => Some(hash.clone()),
                _ => {
                    let hash = hash_new_password(ctx, Holder::Account(id), password).await?;
                    new_password::retire_current(&ctx.state, id)
                        .await
                        .map_err(|e| internal("keeping the previous password", e.message()))?;
                    hashed = Some((password.clone(), hash.clone()));
                    Some(hash)
                }
            },
            None => None,
        };
        let attributes_changed = next.user_name != now.user_name
            || next.document != now.document
            || next.external_id != now.external_id;
        // Another attribute's change leaves the account's email as it is,
        // even one this view of the user does not show.
        let email = account_email(&next, ctx.user_name_is_email);
        let email = if email == account_email(&now, ctx.user_name_is_email) {
            record.email.clone()
        } else {
            email
        };
        let write = next.write(&ctx.caller, password_hash, email);
        match ctx
            .store()
            .update_user(ctx.caller.org_id, id, record.revision, &write)
            .await
        {
            Ok(update) => {
                let updated = load_user(ctx, id).await?;
                after_user_update(ctx, id, update, attributes_changed, &record, &updated).await;
                return Ok(Outcome::new(
                    StatusCode::OK,
                    render::user(&ctx.base, &updated),
                    user_location(ctx, id),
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
    update_user(ctx, raw_id, if_match, Semantics::Put, &move |_| {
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
    let operations = patch::parse_request(body)?;
    update_user(ctx, raw_id, if_match, Semantics::Patch, &move |current| {
        let mut next = current.clone();
        patch::apply(ResourceKind::User, &mut next, &operations)?;
        Ok(next)
    })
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
    let agents = crate::ssf::events::sponsored_agents(&ctx.state, id, ctx.caller.org_id).await;
    let deleted = ctx
        .store()
        .delete_user(ctx.caller.org_id, id)
        .await
        .map_err(store_error)?;
    if !deleted.account_deleted {
        end_member_access(ctx, id).await;
    }
    ctx.audit(
        AuditEventType::ScimUserDeleted,
        Some(id),
        serde_json::json!({ "accountDeleted": deleted.account_deleted }),
    )
    .await;
    if deleted.account_deleted {
        crate::ssf::events::deleted_account_purged(
            &ctx.state,
            id,
            record.email.as_deref(),
            &agents,
            ctx.caller.org_id,
            InitiatingEntity::Admin,
            "Deleted by the organization's identity provider (SCIM)",
        )
        .await;
    } else {
        crate::ssf::events::sessions_revoked(
            &ctx.state,
            id,
            crate::ssf::events::Audience::Organization(ctx.caller.org_id),
            InitiatingEntity::Admin,
            "Removed by the organization's identity provider (SCIM)",
        )
        .await;
        crate::ssf::events::account_purged(
            &ctx.state,
            id,
            ctx.caller.org_id,
            InitiatingEntity::Admin,
            "Removed by the organization's identity provider (SCIM)",
        )
        .await;
    }
    Ok(())
}

/// Every User of the organization, rendered.
pub(crate) async fn all_users(ctx: &Ctx) -> Result<Vec<Value>, ScimError> {
    let records = ctx
        .store()
        .list_users(ctx.caller.org_id, &ctx.caller.domain)
        .await
        .map_err(|e| internal("listing users", e))?;
    Ok(records
        .iter()
        .map(|record| render::user(&ctx.base, record).0)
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
        if !members.contains(&id) {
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
        .delete_group(ctx.caller.org_id, id)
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
pub(crate) async fn all_groups(ctx: &Ctx) -> Result<Vec<Value>, ScimError> {
    let records = ctx
        .store()
        .list_groups(ctx.caller.org_id, &ctx.caller.domain)
        .await
        .map_err(|e| internal("listing groups", e))?;
    Ok(records
        .iter()
        .map(|record| render::group(&ctx.base, record).0)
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
            account_email(&input(emails, "u"), true).as_deref(),
            Some("main@x.org")
        );
        let emails = json!({ "emails": [
            { "value": "home@x.org", "type": "home" },
            { "value": "work@x.org", "type": "work" }
        ] });
        assert_eq!(
            account_email(&input(emails, "u"), true).as_deref(),
            Some("work@x.org")
        );
        assert_eq!(
            account_email(&input(json!({}), "Bob@Example.org"), true).as_deref(),
            Some("bob@example.org")
        );
        assert_eq!(account_email(&input(json!({}), "bob"), true), None);
        let named = input(json!({}), "Bob@Example.org");
        assert_eq!(account_email(&named, false), None, "only a name");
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
