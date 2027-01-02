//! `/admin/realms`: realms are organizations.
//!
//! A RealmRepresentation round-trips: `id`, `realm`, `displayName` and
//! `enabled` are the organization's, the token and session lifetimes and
//! the sign-in switches are its settings, and every other field is kept as
//! written (`hekatekey_identity::keycloak_storage`) and read back, as
//! Terraform and the admin client expect. A kept field that asks for what
//! this server does not do is named in the answer's `Hekatekey-Without-Effect`
//! header (`hekatekey_identity::keycloak_realm`). What the representation of a
//! new realm holds (`users`, `clients`, `roles`, `groups`, ...) is created
//! with it ([`super::contents`]); later it is managed through its own
//! endpoints, as in Keycloak's `RealmAdminResource.updateRealm`.

use axum::extract::{DefaultBodyLimit, FromRequest, Path, Query, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::browser_headers::BrowserHeaders;
use hekatekey_identity::brute_force::{is_brute_force, BruteForce};
use hekatekey_identity::keycloak_contents::{LeftOut, NewOrganization};
use hekatekey_identity::keycloak_import::{ImportPlan, ImportRun, NewRealm};
use hekatekey_identity::keycloak_realm::{self, REALM_COLLECTIONS};
use hekatekey_identity::keycloak_storage::KeycloakRealm;
use hekatekey_identity::languages;
use hekatekey_identity::otp_policy::{is_otp_policy, REUSABLE_ATTRIBUTE};
use hekatekey_identity::password_rules::PasswordRules;
use hekatekey_identity::signing_key::SigningAlgorithm;
use hekatekey_identity::slug::{is_valid_slug, SLUG_RULE};
use hekatekey_identity::storage::SettingsScope;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::actor;
use super::roles::default_role;
use super::{
    contents, created, db, ensure_master_realm, find_realm, log_without_effect, realm_name, typed,
    without_effect, Admin, KcError, KcResult, Kind, Realm, MASTER_ORG_ID, MASTER_REALM,
};
use crate::auth::admin_routes::sign_out_organization;
use crate::keycloak::mail;
use crate::settings::{load_stored, EffectiveSettings, OrganizationSettings};
use crate::HekatekeyState;

async fn load(state: &HekatekeyState, org_id: Uuid) -> KcResult<KeycloakRealm> {
    state
        .keycloak()
        .realm(org_id)
        .await
        .map_err(db("loading a realm"))?
        .ok_or_else(|| KcError::not_found("Realm not found."))
}

/// A RealmRepresentation, with the organization's effective token and
/// session lifetimes and any per-realm signing algorithm override.
async fn representation(state: &HekatekeyState, org: &KeycloakRealm) -> KcResult<Value> {
    let is_master = org.org_id == MASTER_ORG_ID;
    let id = if is_master {
        MASTER_REALM.to_string()
    } else {
        org.org_id.to_string()
    };
    let name = realm_name(org.org_id, org.slug.clone());
    let mut realm = realm_json(&id, &name, &org.name, is_master || !org.suspended);
    if let Value::Object(stored) = state.keycloak().realm_document(org.org_id).await? {
        let projected_flows = super::authentication_flows::project_realm_flows(&stored);
        // One kept before it had a place of its own is not in force.
        let kept = stored
            .into_iter()
            .filter(|(key, _)| !is_setting(key) && !key.starts_with("_hk"));
        for (key, value) in kept {
            realm[key] = value;
        }
        if let Some(flows) = projected_flows {
            realm["authenticationFlows"] = flows;
        }
    }
    if let Some(server) = state.keycloak().realm_mail_server(org.org_id).await? {
        realm[mail::FIELD] = Value::Object(server.fields);
    }
    realm["notBefore"] = json!(org.tokens_not_before.map_or(0, |at| at.timestamp()));
    let settings = state.org_settings(org.org_id).await?;
    let (own, _) = own_settings(state, org.org_id).await?;
    let deployment = state.global_settings().await?;
    lifetimes(&mut realm, &settings, &own, &deployment);
    sign_in(&mut realm, &settings);
    policies(&mut realm, &settings, &own);
    pages(&mut realm, &settings);
    if let Some(obj) = realm.as_object_mut() {
        obj.remove(SIGNING_ALGORITHM);
    }
    // Only when the organization has its own: the Terraform provider sees no
    // drift on realms that leave `default_signature_algorithm` unset.
    let algorithm = own.signing_algorithm.as_deref();
    if let Some(alg) = algorithm.and_then(SigningAlgorithm::parse) {
        realm[SIGNING_ALGORITHM] = json!(alg.as_str());
    }
    let of = Realm {
        org_id: org.org_id,
        name: realm_name(org.org_id, org.slug.clone()),
    };
    realm["defaultRole"] = default_role(state, &of).await?;
    realm["defaultGroups"] = json!(super::groups::default_group_paths(state, org.org_id).await?);
    Ok(realm)
}

/// The fields that are the organization's or its settings', never kept.
const LIVE: [&str; 5] = ["id", "realm", "displayName", "enabled", "notBefore"];

/// The realm signing algorithm, backed by `OrganizationSettings::signing_algorithm`.
const SIGNING_ALGORITHM: &str = "defaultSignatureAlgorithm";

/// A lifetime that is a setting of the organization's own.
struct Lifetime {
    field: &'static str,
    /// The seconds it can be.
    range: (i64, i64),
    own: fn(&mut OrganizationSettings) -> &mut Option<i64>,
    in_force: fn(&EffectiveSettings) -> i64,
}

const LIFETIMES: [Lifetime; 7] = [
    Lifetime {
        field: "accessCodeLifespan",
        range: (10, 600),
        own: |own| &mut own.authorization_code_ttl_seconds,
        in_force: |settings| settings.oauth.code_ttl.num_seconds(),
    },
    Lifetime {
        field: "accessCodeLifespanLogin",
        range: (60, 3600),
        own: |own| &mut own.interaction_ttl_seconds,
        in_force: |settings| settings.oauth.interaction_ttl.num_seconds(),
    },
    Lifetime {
        field: "accessCodeLifespanUserAction",
        range: (60, 3600),
        own: |own| &mut own.user_action_ttl_seconds,
        in_force: |settings| settings.oauth.user_action_ttl.num_seconds(),
    },
    Lifetime {
        field: "oauth2DeviceCodeLifespan",
        range: (60, 3600),
        own: |own| &mut own.device_code_ttl_seconds,
        in_force: |settings| settings.grants.device_code_ttl.num_seconds(),
    },
    Lifetime {
        field: "oauth2DevicePollingInterval",
        range: (1, 60),
        own: |own| &mut own.device_interval_seconds,
        in_force: |settings| settings.grants.device_interval,
    },
    Lifetime {
        field: "actionTokenGeneratedByAdminLifespan",
        range: (60, 86_400),
        own: |own| &mut own.admin_link_ttl_seconds,
        in_force: |settings| settings.admin_link_ttl.num_seconds(),
    },
    Lifetime {
        field: "actionTokenGeneratedByUserLifespan",
        range: (60, 86_400),
        own: |own| &mut own.user_link_ttl_seconds,
        in_force: |settings| settings.user_link_ttl.num_seconds(),
    },
];

const ACCESS_TOKEN_LIFESPAN: &str = "accessTokenLifespan";

/// How users sign in, from the settings (see [`sign_in`]).
const SIGN_IN: [&str; 7] = [
    "registrationAllowed",
    "verifyEmail",
    "loginWithEmailAllowed",
    "registrationEmailAsUsername",
    "resetPasswordAllowed",
    "editUsernameAllowed",
    "duplicateEmailsAllowed",
];

/// The organization's own settings, as stored, and their version.
async fn own_settings(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<(OrganizationSettings, Option<i64>)> {
    let scope = SettingsScope::Organization(org_id);
    let Some(row) = state.settings.store.get(scope).await? else {
        return Ok((OrganizationSettings::default(), None));
    };
    load_stored(&row.document)
        .map(|(settings, _)| (settings, Some(row.version)))
        .map_err(|e| KcError::internal("reading organization settings", e))
}

/// `own` with the lifetimes `body` changes. A field that repeats what is in
/// force changes nothing: a realm read and written back keeps following the
/// deployment.
fn set_lifetimes(
    body: &Map<String, Value>,
    own: &mut OrganizationSettings,
    in_force: &EffectiveSettings,
    deployment: &EffectiveSettings,
) -> KcResult<()> {
    let changed = |field: &str, current: i64| {
        body.get(field)
            .filter(|value| !value.is_null() && **value != json!(current))
            .cloned()
    };
    let checked = |field: &str, value: Value, (min, max): (i64, i64)| {
        let seconds = value.as_i64().filter(|s| (min..=max).contains(s));
        seconds.ok_or_else(|| {
            KcError::bad_request(format!("{field}: between {min} and {max} seconds"))
        })
    };
    // Signing keys are retired on the deployment's lifetime.
    let longest = deployment.tokens.access_token_ttl.num_seconds();
    let current = in_force.tokens.access_token_ttl.num_seconds();
    if let Some(value) = changed(ACCESS_TOKEN_LIFESPAN, current) {
        let seconds = checked(ACCESS_TOKEN_LIFESPAN, value, (60, longest))?;
        own.access_token_ttl_seconds = Some(seconds);
    }
    for lifetime in &LIFETIMES {
        if let Some(value) = changed(lifetime.field, (lifetime.in_force)(in_force)) {
            let seconds = checked(lifetime.field, value, lifetime.range)?;
            *(lifetime.own)(own) = Some(seconds);
        }
    }
    let before = own.sessions.clone().unwrap_or_default();
    let sessions = keycloak_realm::set_lifetimes(body, &before, &deployment.tokens.sessions)
        .map_err(KcError::bad_request)?;
    if sessions != before {
        own.sessions = Some(sessions);
    }
    Ok(())
}

const PASSWORD_POLICY: &str = "passwordPolicy";

/// `own` with the password rules, the brute-force settings and the policy for
/// one-time codes `body` changes. As with the lifetimes, what repeats what is in force changes
/// nothing.
fn set_policies(
    body: &Map<String, Value>,
    own: &mut OrganizationSettings,
    in_force: &EffectiveSettings,
) -> KcResult<()> {
    match body.get(PASSWORD_POLICY) {
        None | Some(Value::Null) => {}
        Some(Value::String(policy)) => {
            let normalized = policy.trim();
            let unchanged = own
                .password_policy
                .as_deref()
                .is_some_and(|prev| prev.trim() == normalized);
            if !unchanged {
                PasswordRules::parse(policy).map_err(KcError::bad_request)?;
                own.password_policy = Some(normalized.to_string()).filter(|p| !p.is_empty());
            }
        }
        Some(_) => {
            return Err(KcError::bad_request(format!("{PASSWORD_POLICY}: a string")));
        }
    }
    let current = brute_force(in_force);
    let wanted = current.with(body).map_err(KcError::bad_request)?;
    if wanted != current {
        own.brute_force = Some(wanted);
    }
    let wanted = in_force.otp.with(body).map_err(KcError::bad_request)?;
    if wanted != in_force.otp {
        own.otp_policy = Some(wanted);
    }
    Ok(())
}

/// The brute-force settings in force: with the protection off, its numbers
/// are still the realm's.
fn brute_force(settings: &EffectiveSettings) -> BruteForce {
    let own = settings.brute_force.clone();
    own.unwrap_or_else(|| BruteForce::of(settings.hardening.lockout.as_ref()))
}

/// What a new `passwordPolicy` of `org_id` cannot be met together with: an
/// account has one password, which follows the deployment's policy and the
/// rules of every organization it belongs to.
async fn contradictions(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<Vec<String>> {
    if !body.get(PASSWORD_POLICY).is_some_and(Value::is_string) {
        return Ok(Vec::new());
    }
    let snapshot = state.settings().await?;
    let settings = snapshot.for_org(org_id);
    let rules = &settings.password_rules;
    let told = |with: &str| format!("{PASSWORD_POLICY} (no password also meets {with})");
    let mut found = Vec::new();
    let deployment = &snapshot.global().password_policy;
    if rules.contradicts(&PasswordRules::between(
        deployment.min_length,
        deployment.max_length,
    )) {
        found.push(told("the deployment's policy"));
    }
    for (other, settings) in snapshot.organizations() {
        if other == org_id || !rules.contradicts(&settings.password_rules) {
            continue;
        }
        let slug = state.keycloak().realm(other).await?.and_then(|o| o.slug);
        found.push(told(&format!("that of realm {}", realm_name(other, slug))));
    }
    found.sort();
    Ok(found)
}

/// The realm's password rules, brute-force settings and policy for one-time
/// codes.
fn policies(realm: &mut Value, settings: &EffectiveSettings, own: &OrganizationSettings) {
    let fields = brute_force(settings).fields();
    for (field, value) in fields.into_iter().chain(settings.otp.fields()) {
        realm[field] = value;
    }
    if own.otp_policy.is_some() {
        // Where Keycloak keeps it, and shows it too.
        realm["attributes"][REUSABLE_ATTRIBUTE] = json!(settings.otp.code_reusable.to_string());
    }
    if let Some(policy) = &own.password_policy {
        realm[PASSWORD_POLICY] = json!(policy);
    }
}

const SECURITY_HEADERS: &str = "browserSecurityHeaders";

/// `own` with the security headers and languages of pages `body` changes.
fn set_pages(
    body: &Map<String, Value>,
    own: &mut OrganizationSettings,
    in_force: &EffectiveSettings,
) -> KcResult<()> {
    match body.get(SECURITY_HEADERS) {
        None | Some(Value::Null) => {}
        Some(Value::Object(given)) => {
            let wanted = in_force
                .security_headers
                .with(given)
                .map_err(|e| KcError::bad_request(format!("{SECURITY_HEADERS}.{e}")))?;
            if wanted != in_force.security_headers {
                own.security_headers =
                    Some(wanted).filter(|wanted| *wanted != BrowserHeaders::default());
            }
        }
        Some(_) => {
            return Err(KcError::bad_request(format!(
                "{SECURITY_HEADERS}: an object"
            )));
        }
    }
    let current = &in_force.languages;
    let wanted = current.with(body).map_err(KcError::bad_request)?;
    if wanted != *current {
        own.languages = Some(wanted);
    }
    Ok(())
}

/// The `xFrameOptions` of `body`, when the policy in force for `org_id`
/// leaves it without effect.
async fn idle_framing(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<Option<String>> {
    let named = body
        .get(SECURITY_HEADERS)
        .and_then(|h| h.get("xFrameOptions"));
    if named.is_none_or(Value::is_null) {
        return Ok(None);
    }
    let settings = state.org_settings(org_id).await?;
    let idle = settings.security_headers.framing_is_idle();
    Ok(idle.then(|| format!("{SECURITY_HEADERS}.xFrameOptions")))
}

/// The security headers and languages of the realm's pages.
fn pages(realm: &mut Value, settings: &EffectiveSettings) {
    realm[SECURITY_HEADERS] = Value::Object(settings.security_headers.fields());
    for (field, value) in settings.languages.fields() {
        realm[field] = value;
    }
}

/// Set the per-organization settings `body` changes: the lifetimes (see
/// [`set_lifetimes`]), the password rules and brute-force settings (see
/// [`set_policies`]), the headers and languages of pages (see
/// [`set_pages`]), `defaultSignatureAlgorithm` (`ML-DSA-65` or
/// `ML-DSA-87`) and the sign-in switches (see
/// [`sign_in_switches`]). Changing settings is a platform operator's act, as
/// at `PUT /admin/organizations/{id}/settings`.
async fn apply_settings(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<()> {
    // Another change in between is read again, not overwritten.
    for _ in 0..5 {
        if try_settings(state, admin, org_id, body).await? {
            return Ok(());
        }
    }
    Err(KcError::conflict(
        "the realm's settings are being changed by someone else: try again",
    ))
}

/// [`apply_settings`], unless the settings changed while it was deciding:
/// then `false`, and nothing is written.
async fn try_settings(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<bool> {
    // What `body` changes is judged by what is stored, not by a copy.
    let deployment = state
        .settings
        .reload()
        .await
        .map_err(|e| KcError::internal("reading settings", e))?
        .global();
    let (before, version) = own_settings(state, org_id).await?;
    let settings = changed_settings(admin, &before, &deployment, body)?;
    if settings == before {
        return Ok(true);
    }
    let document = serde_json::to_value(&settings)
        .map_err(|e| KcError::internal("writing organization settings", e))?;
    let by = actor(admin);
    let scope = SettingsScope::Organization(org_id);
    let store = &state.settings.store;
    if store
        .replace(scope, &document, version, by)
        .await?
        .is_none()
    {
        return Ok(false);
    }
    state
        .settings
        .reload()
        .await
        .map_err(|e| KcError::internal("reloading settings", e))?;
    Ok(true)
}

/// `before`, an organization's own settings, with what `body` changes.
fn changed_settings(
    admin: &Admin,
    before: &OrganizationSettings,
    deployment: &EffectiveSettings,
    body: &Map<String, Value>,
) -> KcResult<OrganizationSettings> {
    let in_force = before.apply(deployment);
    let mut settings = before.clone();
    set_lifetimes(body, &mut settings, &in_force, deployment)?;
    set_policies(body, &mut settings, &in_force)?;
    set_pages(body, &mut settings, &in_force)?;
    let algorithm = body
        .get(SIGNING_ALGORITHM)
        .filter(|v| !v.is_null() && v.as_str().is_none_or(|raw| !raw.trim().is_empty()));
    if let Some(raw) = algorithm {
        let wanted = raw
            .as_str()
            .and_then(|raw| SigningAlgorithm::parse(raw.trim()))
            .ok_or_else(|| {
                KcError::bad_request(
                    "defaultSignatureAlgorithm: must be `ML-DSA-65`, `ML-DSA-87`, `ES256`, \
                     `RS256` or `PS256`",
                )
            })?;
        if in_force.tokens.pqc_only && !wanted.is_post_quantum() {
            return Err(KcError::bad_request(
                "defaultSignatureAlgorithm: when `tokens.pqcOnly` is enabled, must be \
                 `ML-DSA-65` or `ML-DSA-87`",
            ));
        }
        // An operator who declares the realm's algorithm (Terraform's
        // `default_signature_algorithm`) reads it back, even when it is
        // also the deployment's.
        let declared = admin.operator && before.signing_algorithm.is_none();
        if wanted != in_force.tokens.signing_algorithm || declared {
            settings.signing_algorithm = Some(wanted.as_str().to_string());
            settings.response_signing_algorithm = None;
        }
    }
    let switches = sign_in_switches(body)?;
    let changed = |wanted: Option<bool>, current: bool| wanted.filter(|wanted| *wanted != current);
    if let Some(allowed) = changed(switches.registration_allowed, in_force.registration_allowed) {
        settings.registration_allowed = Some(allowed);
    }
    if let Some(allowed) = changed(
        switches.login_with_email_allowed,
        in_force.login_with_email_allowed,
    ) {
        settings.login_with_email_allowed = Some(allowed);
    }
    if let Some(email) = changed(
        switches.registration_email_as_username,
        in_force.registration_email_as_username,
    ) {
        settings.registration_email_as_username = Some(email);
    }
    if let Some(verify) = changed(switches.verify_email, in_force.verify_email) {
        settings.verify_email = Some(verify);
    }
    if let Some(reset) = changed(
        switches.reset_password_allowed,
        in_force.reset_password_allowed,
    ) {
        settings.reset_password_allowed = Some(reset);
    }
    if let Some(edit) = changed(
        switches.edit_username_allowed,
        in_force.edit_username_allowed,
    ) {
        settings.edit_username_allowed = Some(edit);
    }
    if let Some(flows_val) = body.get("authenticationFlows") {
        if let Ok(flows) = serde_json::from_value::<
            Vec<hekatekey_identity::keycloak_import::FlowExport>,
        >(flows_val.clone())
        {
            let refs = hekatekey_identity::keycloak_import::amr_references(
                &flows,
                body.get("authenticatorConfig"),
            );
            if !refs.is_empty() {
                settings.amr_references = Some(refs);
            }
        }
    }
    if settings != *before {
        if !admin.operator {
            return Err(KcError::forbidden());
        }
        settings
            .validate_against(Some(before))
            .map_err(|e| KcError::bad_request(format!("{:?}", e.0)))?;
    }
    Ok(settings)
}

struct SignInSwitches {
    registration_allowed: Option<bool>,
    verify_email: Option<bool>,
    login_with_email_allowed: Option<bool>,
    registration_email_as_username: Option<bool>,
    reset_password_allowed: Option<bool>,
    edit_username_allowed: Option<bool>,
}

/// The sign-in switches `body` sets. Two users of a realm never share an
/// email here: an account is one person's in every realm, found by its email.
fn sign_in_switches(body: &Map<String, Value>) -> KcResult<SignInSwitches> {
    let switch = |name: &str| match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(value)) => Ok(Some(*value)),
        Some(_) => Err(KcError::bad_request(format!("{name}: true or false"))),
    };
    if switch("duplicateEmailsAllowed")? == Some(true) {
        return Err(KcError::bad_request(
            "duplicateEmailsAllowed: not supported, because an email names one account in the \
             whole deployment; users who share an address can have none and sign in by username",
        ));
    }
    Ok(SignInSwitches {
        registration_allowed: switch("registrationAllowed")?,
        verify_email: switch("verifyEmail")?,
        login_with_email_allowed: switch("loginWithEmailAllowed")?,
        registration_email_as_username: switch("registrationEmailAsUsername")?,
        reset_password_allowed: switch("resetPasswordAllowed")?,
        edit_username_allowed: switch("editUsernameAllowed")?,
    })
}

/// The `notBefore` of `body`, when it has one: whole seconds since the
/// epoch, `0` for none (Keycloak's `int`). Like Keycloak, one in the future
/// is taken as it is, and refuses what is issued until then.
fn not_before(body: &serde_json::Map<String, Value>) -> KcResult<Option<Option<DateTime<Utc>>>> {
    let Some(value) = body.get("notBefore").filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let seconds = value
        .as_i64()
        .filter(|s| (0..=i64::from(i32::MAX)).contains(s))
        .ok_or_else(|| {
            KcError::bad_request("notBefore: seconds since the epoch, or 0 for no limit")
        })?;
    Ok(Some(
        DateTime::from_timestamp(seconds, 0).filter(|_| seconds > 0),
    ))
}

/// Keep the fields of `body` that are neither the organization's, its
/// settings' nor a collection, over the ones kept before (a field left
/// out or `null` stays as it was, as in Keycloak's `updateRealm`).
async fn keep_fields(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<()> {
    state
        .keycloak()
        .update_realm_document(org_id, &|doc| {
            let current = std::mem::replace(doc, Value::Null);
            *doc = kept_document(current, body);
            Ok(())
        })
        .await?;
    Ok(())
}

/// `document` with the fields of `body` to keep, see [`keep_fields`].
fn kept_document(mut document: Value, body: &Map<String, Value>) -> Value {
    if let Some(obj) = document.as_object_mut() {
        obj.retain(|key, _| !is_setting(key));
    }
    for (key, value) in body {
        let key = key.as_str();
        if value.is_null()
            || key.starts_with("_hk")
            || LIVE.contains(&key)
            || is_setting(key)
            || REALM_COLLECTIONS.contains(&key)
        {
            continue;
        }
        document[key] = value.clone();
    }
    document
}

/// Whether `field` has a place of its own: the mail server, or a setting of
/// the organization's: one of [`lifetimes`], [`policies`], [`pages`] or
/// [`sign_in`], or its signing algorithm.
fn is_setting(field: &str) -> bool {
    field == mail::FIELD
        || field == ACCESS_TOKEN_LIFESPAN
        || field == SIGNING_ALGORITHM
        || SIGN_IN.contains(&field)
        || field == PASSWORD_POLICY
        || field == SECURITY_HEADERS
        || languages::FIELDS.contains(&field)
        || is_brute_force(field)
        || is_otp_policy(field)
        || LIFETIMES.iter().any(|own| own.field == field)
        || keycloak_realm::is_lifetime(field)
}

/// The realm's lifetimes: what is in force for it.
fn lifetimes(
    realm: &mut Value,
    settings: &EffectiveSettings,
    own: &OrganizationSettings,
    deployment: &EffectiveSettings,
) {
    realm[ACCESS_TOKEN_LIFESPAN] = json!(settings.tokens.access_token_ttl.num_seconds());
    for lifetime in &LIFETIMES {
        realm[lifetime.field] = json!((lifetime.in_force)(settings));
    }
    let own = own.sessions.clone().unwrap_or_default();
    for (field, value) in keycloak_realm::lifetimes_of(&own, &deployment.tokens.sessions) {
        realm[field] = value;
    }
}

fn sign_in(realm: &mut Value, settings: &EffectiveSettings) {
    realm["registrationAllowed"] = json!(settings.registration_allowed);
    realm["verifyEmail"] = json!(settings.verify_email);
    realm["loginWithEmailAllowed"] = json!(settings.login_with_email_allowed);
    realm["registrationEmailAsUsername"] = json!(settings.registration_email_as_username);
    realm["resetPasswordAllowed"] = json!(settings.reset_password_allowed);
    realm["editUsernameAllowed"] = json!(settings.edit_username_allowed);
    realm["duplicateEmailsAllowed"] = json!(false);
}

fn realm_json(id: &str, realm: &str, display_name: &str, enabled: bool) -> Value {
    json!({
        "id": id,
        "realm": realm,
        "displayName": display_name,
        "enabled": enabled,
        "sslRequired": "external",
        "registrationAllowed": false,
        "registrationEmailAsUsername": false,
        "rememberMe": false,
        "verifyEmail": false,
        "loginWithEmailAllowed": true,
        "duplicateEmailsAllowed": false,
        "resetPasswordAllowed": true,
        "editUsernameAllowed": false,
        "revokeRefreshToken": true,
        "refreshTokenMaxReuse": 0,
        "notBefore": 0,
        "eventsEnabled": false,
        "adminEventsEnabled": false,
        "internationalizationEnabled": false,
        "attributes": {}
    })
}

/// The platform's own realm, for operators.
fn master() -> Value {
    realm_json(MASTER_REALM, MASTER_REALM, "Hekatekey", true)
}

/// The `master` realm representation: reads its stored organization if it has
/// been provisioned, otherwise returns the platform defaults without writing.
async fn master_representation(state: &HekatekeyState) -> KcResult<Value> {
    if let Some(org) = state
        .keycloak()
        .realm(MASTER_ORG_ID)
        .await
        .map_err(db("loading the master realm"))?
    {
        return representation(state, &org).await;
    }
    let mut realm = master();
    let settings = state.global_settings().await?;
    let own = OrganizationSettings::default();
    lifetimes(&mut realm, &settings, &own, &settings);
    sign_in(&mut realm, &settings);
    policies(&mut realm, &settings, &own);
    pages(&mut realm, &settings);
    Ok(realm)
}

/// Keycloak's `ModelToRepresentation.toBriefRepresentation`: `id`, `realm`,
/// `displayName`, `displayNameHtml` and `enabled`. A null field is left out.
fn brief_realm(full: &Value) -> Value {
    let mut brief = Map::new();
    if let Some(object) = full.as_object() {
        for key in ["id", "realm", "displayName", "displayNameHtml", "enabled"] {
            if let Some(value) = object.get(key).filter(|value| !value.is_null()) {
                brief.insert(key.to_string(), value.clone());
            }
        }
    }
    Value::Object(brief)
}

#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub(super) struct RealmListQuery {
    #[serde(default, deserialize_with = "super::lenient_bool")]
    brief_representation: Option<bool>,
}

pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Query(query): Query<RealmListQuery>,
) -> KcResult<Json<Value>> {
    // Keycloak defaults `briefRepresentation` to false.
    let brief = query.brief_representation.unwrap_or(false);
    let rows = state
        .keycloak()
        .realms()
        .await
        .map_err(db("listing realms"))?;
    let mut realms = Vec::new();
    if admin.operator {
        let master = master_representation(&state).await?;
        realms.push(if brief { brief_realm(&master) } else { master });
    }
    for org in rows
        .into_iter()
        .filter(|org| org.org_id != MASTER_ORG_ID && admin.lists(org.org_id))
    {
        realms.push(if admin.sees_realm() {
            let full = representation(&state, &org).await?;
            if brief {
                brief_realm(&full)
            } else {
                full
            }
        } else {
            // An administrator who cannot view the realm gets the name only,
            // whether or not the brief form was asked for.
            json!({ "realm": realm_name(org.org_id, org.slug) })
        });
    }
    if realms.is_empty() {
        return Err(KcError::forbidden());
    }
    Ok(Json(Value::Array(realms)))
}

pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Response> {
    if realm == MASTER_REALM {
        if !admin.operator {
            return Err(KcError::not_found("Realm not found."));
        }
        let shown = master_representation(&state).await?;
        let inert = shown.as_object().map(keycloak_realm::realm_without_effect);
        let response = Json(shown).into_response();
        return Ok(without_effect(response, &inert.unwrap_or_default()));
    }
    let realm = admin.realm(&state, &realm).await?;
    if !admin.sees_realm() {
        // What `RealmAdminResource.getRealm` shows any other administrator.
        let org = load(&state, realm.org_id).await?;
        return Ok(Json(json!({
            "id": org.org_id,
            "realm": realm.name,
            "displayName": org.name,
            "enabled": !org.suspended
        }))
        .into_response());
    }
    let shown = representation(&state, &load(&state, realm.org_id).await?).await?;
    let inert = shown.as_object().map(keycloak_realm::realm_without_effect);
    let response = Json(shown).into_response();
    Ok(without_effect(response, &inert.unwrap_or_default()))
}

fn checked_name(raw: &str) -> KcResult<String> {
    let name = raw;
    if name.eq_ignore_ascii_case(MASTER_REALM) {
        return Err(KcError::conflict("Conflict detected. See logs for details"));
    }
    if !is_valid_slug(name) {
        return Err(KcError::bad_request(format!("a realm's name: {SLUG_RULE}")));
    }
    Ok(name.to_string())
}

/// A field Keycloak does not have is refused, as there, and so is one that
/// must not be kept.
fn check_fields(body: &Map<String, Value>) -> KcResult<()> {
    if let Some(field) = keycloak_realm::realm_unknown(body).first() {
        return Err(KcError::bad_request(format!(
            "Unrecognized field {field:?} (class RealmRepresentation)"
        )));
    }
    if let Some(attrs) = body.get("attributes").and_then(Value::as_object) {
        if let Some(raw) = attrs
            .get(hekatekey_identity::oidc::ACR_LOA_MAP_ATTRIBUTE)
            .and_then(Value::as_str)
        {
            hekatekey_identity::oidc::AcrLoaMap::parse(raw).map_err(KcError::bad_request)?;
        }
        crate::ui::email_templates::validate_attributes_map(attrs).map_err(KcError::bad_request)?;
    }
    if let Some(texts) = body.get("localizationTexts") {
        super::localization::validate_realm_field(texts)?;
    }
    for list_field in ["eventsListeners", "enabledEventTypes"] {
        if let Some(val) = body.get(list_field).filter(|v| !v.is_null()) {
            let valid = val.as_array().is_some_and(|arr| {
                arr.len() <= 128
                    && arr.iter().all(|item| {
                        item.as_str().is_some_and(|s| {
                            !s.trim().is_empty()
                                && s.len() <= 255
                                && !s.chars().any(char::is_control)
                        })
                    })
            });
            if !valid {
                return Err(KcError::bad_request(format!(
                    "{list_field}: must be an array of valid strings"
                )));
            }
        }
    }
    if let Some(exp) = body.get("eventsExpiration").filter(|v| !v.is_null()) {
        if exp.as_i64().is_none_or(|n| n < 0) {
            return Err(KcError::bad_request(
                "eventsExpiration: must be a non-negative integer",
            ));
        }
    }
    let attributes = body.get("attributes").and_then(Value::as_object);
    if let Err(reason) = keycloak_realm::short_verification_uri(attributes) {
        return Err(KcError::bad_request(reason));
    }
    if let Err(reason) = keycloak_realm::frontend_url(attributes) {
        return Err(KcError::bad_request(reason));
    }
    if let Err(reason) = keycloak_realm::reset_credentials_lifespan(attributes) {
        return Err(KcError::bad_request(reason));
    }
    match keycloak_realm::realm_refused(body) {
        Some(reason) => Err(KcError::bad_request(reason)),
        None => Ok(()),
    }
}

/// The largest representation of a new realm: larger than any other body,
/// since it has the realm's users and clients in it.
const MAX_REALM_BYTES: usize = 8 * 1024 * 1024;

/// The JSON of a request that holds the items of a realm.
pub(super) async fn whole_realm(state: &HekatekeyState, mut request: Request) -> KcResult<Value> {
    DefaultBodyLimit::max(MAX_REALM_BYTES).apply(&mut request);
    Json::<Value>::from_request(request, state)
        .await
        .map(|Json(body)| body)
        .map_err(|rejection| KcError::raw(rejection.into_response()))
}

/// The realm's own fields.
pub(super) async fn shown(state: &HekatekeyState, realm: &Realm) -> KcResult<Value> {
    representation(state, &load(state, realm.org_id).await?).await
}

/// Create a realm: a new organization with that slug and all that the
/// representation holds ([`contents`]), or none of it. Platform operators
/// only (a realm is a tenant of the platform).
pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    request: Request,
) -> KcResult<Response> {
    // Before a body of that size is read.
    if !admin.operator {
        return Err(KcError::forbidden());
    }
    let mut body = typed(Kind::Realm, whole_realm(&state, request).await?)?;
    check_fields(&body)?;
    // Keycloak writes RS256 on every export. A representation that also
    // carries clients or users is that export: RS256 is not a request to
    // sign with RSA, so the new realm keeps the deployment algorithm.
    // A body that only names RS256 is still refused below. ES256, PS256 and
    // any other name are refused. An update that names RS256 is refused.
    let stock_rs256 = (body.get("clients").is_some() || body.get("users").is_some())
        && body
            .get(SIGNING_ALGORITHM)
            .and_then(Value::as_str)
            .is_some_and(|alg| alg.trim() == "RS256");
    if stock_rs256 {
        body.remove(SIGNING_ALGORITHM);
    }
    let name = body
        .get("realm")
        .and_then(Value::as_str)
        .ok_or_else(|| KcError::bad_request("realm is required"))?;
    let name = checked_name(name)?;
    let not_before = not_before(&body)?;
    if find_realm(&state, &name).await?.is_some() {
        return Err(KcError::conflict("Conflict detected. See logs for details"));
    }
    let display_name = body
        .get("displayName")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(&name)
        .to_string();
    let deployment = state
        .settings
        .reload()
        .await
        .map_err(|e| KcError::internal("reading settings", e))?
        .global();
    let own = OrganizationSettings::default();
    let settings = changed_settings(&admin, &own, &deployment, &body)?;
    let in_force = settings.apply(&deployment);
    let org_id = Uuid::now_v7();
    let (plan, organizations, auth_flows, left_out) =
        contents::plan(&state, &admin, (org_id, &name), &in_force, &body).await?;

    let mail = mail::change(&body, None).map_err(KcError::bad_request)?;
    let mail = mail.map(|mail| mail.seal(&state, org_id)).transpose()?;
    let settings = if settings == own {
        json!({})
    } else {
        serde_json::to_value(&settings)
            .map_err(|e| KcError::internal("writing organization settings", e))?
    };
    let enabled = body.get("enabled") != Some(&Value::Bool(false));
    let mut document = kept_document(json!({}), &body);
    if !plan.identity_provider_mappers.is_empty() {
        document[hekatekey_identity::idp_mapper::REALM_DOC_FIELD] =
            Value::Array(plan.identity_provider_mappers.clone());
    }
    auth_flows.apply_to_document(&mut document);
    let plan = ImportPlan {
        display_name: display_name.clone(),
        ..plan
    };
    let new_realm = NewRealm {
        org_id,
        created_by: actor(&admin),
        settings,
        mail_server: mail.flatten(),
        tokens_not_before: not_before.flatten(),
        enabled,
        document,
    };
    let location = format!("/admin/realms/{name}");
    let new = NewContents {
        settings: in_force,
        plan,
        realm: new_realm,
        organizations,
        left_out,
        body,
    };
    // Once begun it goes on, told and all, when the caller does not wait.
    let written = tokio::spawn(write_new(state.clone(), admin, new));
    let inert = written
        .await
        .map_err(|e| KcError::internal("creating a realm", e))??;
    Ok(without_effect(created(&state, &location).await, &inert))
}

struct NewContents {
    settings: EffectiveSettings,
    plan: ImportPlan,
    realm: NewRealm,
    organizations: Vec<NewOrganization>,
    left_out: LeftOut,
    body: Map<String, Value>,
}

/// Write the realm and tell it; what of its own fields has no effect. A
/// realm that is written is an answer of success, whatever fails after.
async fn write_new(state: HekatekeyState, admin: Admin, new: NewContents) -> KcResult<Vec<String>> {
    let NewContents {
        plan,
        organizations,
        body,
        ..
    } = new;
    let (org_id, enabled, name) = (new.realm.org_id, new.realm.enabled, &plan.slug);
    let run = ImportRun {
        new_realm: Some(new.realm),
        ..ImportRun::new(contents::totp_seeds(&state)?)
    };
    let summary = contents::write(&state, &new.settings, &plan, run).await?;

    // Grant the built-in `uma_protection` client role to any imported resource
    // server's service account so the UMA Protection API works immediately.
    for client in &plan.clients {
        if client.authorization.is_some() {
            if let Err(e) =
                crate::keycloak::uma::grant_protection(&state, org_id, &client.client_id).await
            {
                tracing::error!(
                    %org_id,
                    client_id = %client.client_id,
                    error = %e,
                    "keycloak admin: granting uma_protection on imported client"
                );
            }
        }
    }

    // Store imported Keycloak organizations on the realm document.
    if !organizations.is_empty() {
        super::organizations::apply_imported(&state, org_id, &organizations, &[], &summary).await?;
    }

    // What follows reads the settings of the new realm.
    if let Err(e) = state.settings.reload().await {
        tracing::error!(%org_id, error = %e, "keycloak admin: reloading the settings of a new realm");
    }
    let failed = |what: &str, e: KcError| {
        tracing::error!(%org_id, error = e.message(), "keycloak admin: {what} of a new realm");
    };
    let mut inert = keycloak_realm::realm_without_effect(&body);
    match idle_framing(&state, org_id, &body).await {
        Ok(idle) => inert.extend(idle),
        Err(e) => failed("reading the security headers", e),
    }
    match contradictions(&state, org_id, &body).await {
        Ok(contradictions) => inert.extend(contradictions),
        Err(e) => failed("reading the password policies", e),
    }
    let oidc = plan.identity_providers.iter().map(|p| &p.alias);
    let saml = plan.saml_identity_providers.iter().map(|p| &p.alias);
    let providers: Vec<&String> = oidc.chain(saml).collect();
    // The answer has no place for what was left out: the log has.
    let left_out = new.left_out.told();
    let told = json!({
        "name": plan.display_name,
        "clients": summary.clients_created,
        "roles": summary.roles,
        "groups": summary.groups,
        "users": summary.users_created,
        "organizations": organizations.len(),
        "identityProviders": providers,
        "adminGrants": summary.admin_grants,
        "leftOut": left_out,
    });
    let created_event = AuditEventType::OrganizationCreated;
    admin.audit(&state, org_id, created_event, None, told).await;
    if !enabled {
        let event = AuditEventType::OrganizationSuspended;
        admin.audit(&state, org_id, event, None, json!({})).await;
    }
    tracing::info!(%org_id, actor = %admin.principal.audit_id(), "keycloak admin: realm created");
    if !left_out.is_empty() {
        tracing::warn!(
            realm = name,
            ?left_out,
            "keycloak admin: not in the new realm"
        );
    }
    log_without_effect("realm", name, &inert);
    Ok(inert)
}

async fn set_enabled(
    state: &HekatekeyState,
    admin: &Admin,
    org_id: Uuid,
    enabled: bool,
) -> KcResult<()> {
    // Suspending a tenant is a platform operator's act, as at
    // `POST /admin/organizations/{id}/suspend`.
    if !admin.operator {
        return Err(KcError::forbidden());
    }
    let store = &state.storage.admin;
    store.set_organization_suspended(org_id, !enabled).await?;
    if !enabled {
        sign_out_organization(state, org_id).await?;
        crate::ssf::events::organization_sessions_revoked(
            state,
            org_id,
            "The organization was suspended by a platform operator",
        )
        .await;
    }
    let event_type = if enabled {
        AuditEventType::OrganizationReactivated
    } else {
        AuditEventType::OrganizationSuspended
    };
    admin
        .audit(state, org_id, event_type, None, json!({}))
        .await;
    Ok(())
}

/// Update a realm: `displayName` renames the organization, `realm` changes
/// its slug, `enabled` suspends or reactivates it (operators), the
/// lifetimes and sign-in switches change its settings (see
/// [`apply_settings`]), `smtpServer` its mail server (operators), `notBefore` refuses what was issued earlier, and
/// every other field is kept (see [`keep_fields`]).
pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let is_master = realm == MASTER_REALM;
    if is_master && !admin.operator {
        return Err(KcError::not_found("Realm not found."));
    }
    let body = typed(Kind::Realm, body)?;
    check_fields(&body)?;
    if is_master {
        if let Some(name) = body.get("realm").and_then(Value::as_str) {
            if name != MASTER_REALM {
                return Err(KcError::bad_request("the master realm cannot be renamed"));
            }
        }
        if body.get("enabled").and_then(Value::as_bool) == Some(false) {
            return Err(KcError::bad_request("the master realm cannot be disabled"));
        }
    }
    let realm: Realm = if is_master {
        ensure_master_realm(&state).await?
    } else {
        admin.realm(&state, &realm).await?
    };
    let current = load(&state, realm.org_id).await?;
    let before = representation(&state, &current).await?;
    let not_before = not_before(&body)?;
    let store = state.keycloak();
    let server = store.realm_mail_server(realm.org_id).await?;
    let mail = mail::change(&body, server).map_err(KcError::bad_request)?;
    // Whose words reach people's inboxes is the platform's business, as the
    // settings are.
    if mail.is_some() && !admin.operator {
        return Err(KcError::forbidden());
    }
    // Realm URL overrides redirect browser and device flows; only platform
    // operators may set or change them.
    if !admin.operator && body.contains_key("attributes") {
        let before_attrs = before.get("attributes").and_then(Value::as_object);
        let next_attrs = body.get("attributes").and_then(Value::as_object);
        let frontend_changed = keycloak_realm::frontend_url(before_attrs).ok().flatten()
            != keycloak_realm::frontend_url(next_attrs).ok().flatten();
        let device_uri_changed = keycloak_realm::short_verification_uri(before_attrs)
            .ok()
            .flatten()
            != keycloak_realm::short_verification_uri(next_attrs)
                .ok()
                .flatten();
        if frontend_changed || device_uri_changed {
            return Err(KcError::forbidden());
        }
    }
    let told = mail.as_ref().map(mail::Change::told).unwrap_or_default();
    // What can fail comes before anything is changed.
    super::authentication_flows::check_flow_bindings(&state, &admin, realm.org_id, &body).await?;
    let next_default_groups = match body.get("defaultGroups").filter(|v| !v.is_null()) {
        Some(raw) => {
            Some(super::groups::validate_default_group_paths(&state, &admin, &realm, raw).await?)
        }
        None => None,
    };
    let mail = mail
        .map(|mail| mail.seal(&state, realm.org_id))
        .transpose()?;
    apply_settings(&state, &admin, realm.org_id, &body).await?;
    if let Some(server) = &mail {
        store
            .set_realm_mail_server(realm.org_id, server.as_ref())
            .await?;
    }
    if let Some(at) = not_before.filter(|at| *at != current.tokens_not_before) {
        state
            .storage
            .admin
            .set_tokens_not_before(realm.org_id, at)
            .await?;
    }
    if let Some(display) = body.get("displayName").and_then(Value::as_str) {
        if !display.trim().is_empty() && display != current.name {
            state
                .orgs
                .rename_organization(realm.org_id, display.trim())
                .await?;
        }
    }
    if let Some(name) = body.get("realm").and_then(Value::as_str) {
        if name != realm.name {
            let name = checked_name(name)?;
            state
                .storage
                .oidc
                .set_organization_slug(realm.org_id, Some(&name))
                .await
                .map_err(|e| match e.status_code() {
                    400 => KcError::conflict("Conflict detected. See logs for details"),
                    _ => KcError::internal("renaming a realm", e),
                })?;
        }
    }
    if let Some(enabled) = body.get("enabled").and_then(Value::as_bool) {
        if enabled == current.suspended {
            set_enabled(&state, &admin, realm.org_id, enabled).await?;
        }
    }
    keep_fields(&state, realm.org_id, &body).await?;
    if let Some(ids) = next_default_groups {
        super::groups::store_default_group_ids(&state, realm.org_id, ids).await?;
    }
    let after = representation(&state, &load(&state, realm.org_id).await?).await?;
    let mut changes: Vec<&String> = after
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(key, value)| before.get(key.as_str()) != Some(*value))
        .map(|(key, _)| key)
        .collect();
    // A password reads the same before and after.
    changes.retain(|key| *key != mail::FIELD);
    changes.extend(&told);
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationUpdated,
            None,
            json!({ "changes": changes }),
        )
        .await;
    let mut inert = keycloak_realm::realm_without_effect(&body);
    inert.extend(idle_framing(&state, realm.org_id, &body).await?);
    inert.extend(contradictions(&state, realm.org_id, &body).await?);
    log_without_effect("realm", &realm.name, &inert);
    let response = StatusCode::NO_CONTENT.into_response();
    Ok(without_effect(response, &inert))
}

/// Delete a realm: the organization and everything in it. Platform
/// operators and the organization's owners.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Response> {
    if realm == MASTER_REALM {
        if !admin.operator {
            return Err(KcError::not_found("Realm not found."));
        }
        return Err(KcError::bad_request("the master realm cannot be deleted"));
    }
    let realm = admin.realm(&state, &realm).await?;
    let owner = admin.acting_as == hekatekey_identity::role::Role::Owner
        && admin.principal.org_id() == realm.org_id;
    if !admin.operator && !owner {
        return Err(KcError::forbidden());
    }
    // Accounts the organization created (and only it holds) go with it, as
    // when SCIM deletes such a member.
    let owned = state
        .keycloak()
        .owned_accounts(realm.org_id)
        .await
        .map_err(db("listing a realm's accounts"))?;
    state.orgs.delete_organization(realm.org_id).await?;
    state
        .keycloak()
        .delete_orphaned_accounts(&owned)
        .await
        .map_err(db("deleting a realm's accounts"))?;
    admin
        .audit(
            &state,
            realm.org_id,
            AuditEventType::OrganizationDeleted,
            None,
            json!({}),
        )
        .await;
    tracing::warn!(org_id = %realm.org_id, actor = %admin.principal.audit_id(), "keycloak admin: realm deleted");
    Ok(StatusCode::NO_CONTENT.into_response())
}
