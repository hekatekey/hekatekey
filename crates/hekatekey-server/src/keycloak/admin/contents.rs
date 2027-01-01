//! What the representation of a new realm holds, made ready to be written in
//! one transaction with it: read by the rules of the single routes
//! ([`hekatekey_identity::keycloak_contents`]), checked against the settings
//! the realm will have, its secrets sealed and hashed.

use std::future::Future;
use std::time::Duration;

use axum::http::StatusCode;
use futures_util::future::BoxFuture;
use futures_util::{stream, FutureExt, StreamExt, TryStreamExt};
use hekatekey_identity::keycloak_auth_flows::ImportedFlows;
use hekatekey_identity::keycloak_contents::partial::{read_partial, Known, Partial};
use hekatekey_identity::keycloak_contents::{
    self, without_values, Contents, LeftOut, NewClient, NewOrganization, NewUser, Refused, Rules,
};
use hekatekey_identity::keycloak_import::{
    hekatekey_client_id, ImportPlan, ImportRun, ImportSummary, IssuedSecret, PlannedClient,
    PlannedUser, Severity, TotpSeeds,
};
use hekatekey_identity::keycloak_representation::client::ClientParts;
use hekatekey_identity::oauth_client::generate_client_secret;
use hekatekey_identity::password_rules::PasswordOwner;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::clients::check_policy;
use super::identity_providers::{prepare, NewProvider};
use super::{Admin, KcError, KcResult};
use crate::auth::{argon2_pool, new_password};
use crate::clients::administrator_policy;
use crate::clients::registration::{issue_given_secret, prepare_metadata};
use crate::settings::EffectiveSettings;
use crate::HekatekeyState;

/// How many problems an answer lists.
const MAX_TOLD: usize = 50;

fn listed(status: StatusCode, mut problems: Vec<String>) -> KcError {
    let more = problems.len().saturating_sub(MAX_TOLD);
    problems.truncate(MAX_TOLD);
    if more > 0 {
        problems.push(format!("and {more} more"));
    }
    let message = format!("nothing was written: {}", problems.join("; "));
    KcError::new(status, message)
}

/// All that is wrong, under the status of the worst.
fn refused(refused: Refused) -> KcError {
    let status = if !refused.invalid.is_empty() {
        StatusCode::BAD_REQUEST
    } else if !refused.conflicts.is_empty() {
        StatusCode::CONFLICT
    } else {
        StatusCode::NOT_IMPLEMENTED
    };
    let unsupported = refused.unsupported.into_iter();
    let unsupported = unsupported.map(|item| format!("not supported: {item}"));
    let problems = refused.invalid.into_iter().chain(refused.conflicts);
    listed(status, problems.chain(unsupported).collect())
}

/// What the TOTP seeds of the users are sealed with: nothing is imported by
/// a server that cannot seal them.
pub(super) fn totp_seeds(state: &HekatekeyState) -> KcResult<TotpSeeds> {
    if state.is_sealed() {
        let message =
            "this server is sealed; unseal it before creating a realm or importing into one";
        return Err(KcError::new(StatusCode::SERVICE_UNAVAILABLE, message));
    }
    Ok(TotpSeeds::Sealed(state.totp_seeds.clone()))
}

/// How long the clients, passwords and providers of a realm may take to be
/// made ready: less than a request may.
const PREPARED_IN: Duration = Duration::from_secs(20);

/// `prepared`, in the time there is for it.
async fn in_time<T>(prepared: impl Future<Output = KcResult<T>>) -> KcResult<T> {
    tokio::time::timeout(PREPARED_IN, prepared)
        .await
        .unwrap_or_else(|_| {
            let message = "the clients, passwords and identity providers took too long to \
                           prepare: use `hekatekey import-keycloak`, or fewer of them";
            let status = StatusCode::GATEWAY_TIMEOUT;
            Err(listed(status, vec![message.to_string()]))
        })
}

/// `read` with the rules of a realm called `name` whose settings are
/// `settings`, off the async workers.
async fn read<T: Send + 'static>(
    name: &str,
    settings: &EffectiveSettings,
    read: impl FnOnce(Rules<'_>) -> Result<T, Refused> + Send + 'static,
) -> KcResult<T> {
    let policy = administrator_policy(settings);
    let fapi = settings.fapi_profile.is_fapi();
    let email_as_username = settings.registration_email_as_username;
    let realm = name.to_string();
    let read = tokio::task::spawn_blocking(move || {
        read(Rules {
            realm: &realm,
            registration: &policy,
            fapi,
            email_as_username,
        })
    });
    read.await
        .map_err(|e| KcError::internal("reading a realm", e))?
        .map_err(refused)
}

/// The plan for the new realm `org_id`, whose settings will be `settings`,
/// its imported Keycloak organizations, normalized authentication flows, and
/// what of `body` it leaves out.
pub(super) async fn plan(
    state: &HekatekeyState,
    admin: &Admin,
    (org_id, name): (Uuid, &str),
    settings: &EffectiveSettings,
    body: &Map<String, Value>,
) -> KcResult<(ImportPlan, Vec<NewOrganization>, ImportedFlows, LeftOut)> {
    totp_seeds(state)?;
    let whole = body.clone();
    in_time(async {
        let contents = read(name, settings, move |rules| {
            keycloak_contents::read(&whole, rules)
        });
        let mut contents = contents.await?;
        let left_out = std::mem::take(&mut contents.left_out);
        let scopes = std::mem::take(&mut contents.scopes);
        let organizations = std::mem::take(&mut contents.organizations);
        let auth_flows = std::mem::take(&mut contents.authentication_flows);
        let mut plan = made(state, admin, (org_id, name), settings, contents).await?;
        plan.scopes = Some(scopes);
        Ok((plan, organizations, auth_flows, left_out))
    })
    .await
}

/// The plan for what `body` adds to a realm that has `known`. The contents
/// of the answer are in the plan: what is left of them is what was left out
/// and any imported Keycloak organizations.
pub(super) async fn partial_plan(
    state: &HekatekeyState,
    admin: &Admin,
    (org_id, name): (Uuid, &str),
    settings: &EffectiveSettings,
    body: &Map<String, Value>,
    known: &Known,
) -> KcResult<(ImportPlan, Partial)> {
    totp_seeds(state)?;
    let (whole, known, operator) = (body.clone(), known.clone(), admin.operator);
    in_time(async {
        let partial = read(name, settings, move |rules| {
            read_partial(&whole, rules, &known, operator)
        });
        let mut partial = partial.await?;
        let left_out = std::mem::take(&mut partial.contents.left_out);
        let organizations = std::mem::take(&mut partial.contents.organizations);
        let contents = std::mem::take(&mut partial.contents);
        partial.contents.left_out = left_out;
        partial.contents.organizations = organizations;
        let plan = made(state, admin, (org_id, name), settings, contents).await?;
        Ok((plan, partial))
    })
    .await
}

/// `contents` with secrets sealed and hashed, but its client scopes.
async fn made(
    state: &HekatekeyState,
    admin: &Admin,
    (org_id, name): (Uuid, &str),
    settings: &EffectiveSettings,
    contents: Contents,
) -> KcResult<ImportPlan> {
    let clients = contents.clients.into_iter();
    let clients = clients.map(|new| client(state, admin, name, settings, new).boxed());
    let clients = at_once(clients.collect()).await?;
    let users = contents.users.into_iter();
    let users = users.map(|new| user(state, settings, new).boxed());
    let users = at_once(users.collect()).await?;
    let providers = contents.identity_providers.into_iter();
    let providers = providers.map(|new| provider(state, org_id, new).boxed());
    let (mut identity_providers, mut saml_identity_providers) = (Vec::new(), Vec::new());
    for provider in at_once(providers.collect()).await? {
        match provider {
            NewProvider::Oidc(provider) => identity_providers.push(*provider),
            NewProvider::Saml(provider) => saml_identity_providers.push(*provider),
        }
    }
    Ok(ImportPlan {
        realm: name.to_string(),
        slug: name.to_string(),
        roles: contents.roles,
        default_role_composites: contents.default_role_composites,
        groups: contents.groups,
        default_groups: contents.default_groups,
        clients,
        saml_clients: contents.saml_clients,
        users,
        service_accounts: contents.service_accounts,
        identity_providers,
        saml_identity_providers,
        identity_provider_mappers: contents.identity_provider_mappers,
        scope_mappings: contents.scope_mappings,
        user_profile: contents.user_profile,
        ..ImportPlan::default()
    })
}

/// How many clients, users or providers are made ready at a time: each waits
/// for a hash, or for the server of another.
const AT_ONCE: usize = 4;

async fn at_once<T>(all: Vec<BoxFuture<'_, KcResult<T>>>) -> KcResult<Vec<T>> {
    stream::iter(all).buffered(AT_ONCE).try_collect().await
}

async fn user(
    state: &HekatekeyState,
    settings: &EffectiveSettings,
    mut new: NewUser,
) -> KcResult<PlannedUser> {
    if let Some(password) = &new.password {
        let hash = hashed(state, settings, &new.user, password).await?;
        new.user.password_hash = Some(hash);
    }
    Ok(new.user)
}

async fn provider(
    state: &HekatekeyState,
    org_id: Uuid,
    new: keycloak_contents::NewProvider,
) -> KcResult<NewProvider> {
    prepare(state, org_id, &new.representation)
        .await
        .map_err(|e| {
            let message = without_values(e.message());
            let problem = format!("identityProviders {}: {message}", new.alias);
            listed(e.status(), vec![problem])
        })
}

/// As `POST /clients` prepares one.
async fn client(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &str,
    settings: &EffectiveSettings,
    new: NewClient,
) -> KcResult<PlannedClient> {
    let problem = |status: StatusCode, message: &str| {
        let message = without_values(message);
        listed(
            status,
            vec![format!("clients {}: {message}", new.client_id)],
        )
    };
    let fapi = settings.fapi_profile.is_fapi();
    let before = ClientParts::new(fapi).policy;
    let wanted = &new.parts.policy;
    check_policy(admin, &before, wanted, fapi, &settings.tokens)
        .map_err(|e| problem(e.status, &e.message))?;
    let policy = administrator_policy(settings);
    let mut raw = new.parts.metadata.clone();
    super::clients::absorb_rotated_secret(&mut raw)
        .await
        .map_err(|e| problem(e.status, &e.message))?;
    let metadata = prepare_metadata(state, settings, &policy, &raw)
        .await
        .map_err(|_| {
            let message = "its software statement or its sector_identifier_uri was refused";
            problem(StatusCode::BAD_REQUEST, message)
        })?;
    let client_id = hekatekey_client_id(realm, &new.client_id);
    let mut extras = new.parts.extras;
    let issued = if metadata.auth_method().uses_secret() {
        let generated = new.secret.is_none();
        let plaintext = new.secret.as_ref().map(|secret| secret.to_string());
        let plaintext = plaintext.unwrap_or_else(generate_client_secret);
        let ttl = settings.clients.secret_ttl;
        let issued = issue_given_secret(state, &client_id, true, ttl, plaintext)
            .await
            .map_err(|reply| KcError::raw(axum::response::IntoResponse::into_response(reply)))?;
        if generated {
            let attrs = extras
                .entry("attributes")
                .or_insert_with(|| serde_json::json!({}));
            if let Some(map) = attrs.as_object_mut() {
                map.entry("client.secret.creation.time".to_string())
                    .or_insert_with(|| {
                        serde_json::json!(chrono::Utc::now().timestamp().to_string())
                    });
            }
        }
        Some(IssuedSecret {
            hash: issued.hash,
            sealed: issued.sealed,
            expires_at: issued.expires_at,
        })
    } else {
        None
    };
    Ok(PlannedClient {
        keycloak_client_id: new.client_id,
        client_id,
        metadata,
        secret: None,
        secret_generated: false,
        rotated_secret: None,
        rotated_secret_masked: false,
        issued,
        policy: new.parts.policy,
        extras,
        scopes: new.scopes,
        enabled: new.enabled,
        authorization: new.authorization,
        protocol_mappers: new.mappers,
    })
}

/// The hash of a password in clear, if the rules of the new realm allow it.
async fn hashed(
    state: &HekatekeyState,
    settings: &EffectiveSettings,
    user: &PlannedUser,
    password: &str,
) -> KcResult<String> {
    let email = user.email.as_deref();
    let owner = PasswordOwner {
        user_name: Some(&user.username),
        email,
    };
    new_password::check_first(state, &settings.password_rules, owner, password)
        .await
        .map_err(|e| {
            let problem = format!("users {}: {}", user.username, e.message());
            listed(e.status(), vec![problem])
        })?;
    Ok(argon2_pool::hash_password(password.to_string()).await?)
}

/// Write all of `plan` as `run` says, or nothing.
pub(super) async fn write(
    state: &HekatekeyState,
    settings: &EffectiveSettings,
    plan: &ImportPlan,
    run: ImportRun,
) -> KcResult<ImportSummary> {
    let Some(importer) = state.storage.keycloak_importer.as_deref() else {
        let message = "this storage cannot import a realm";
        return Err(KcError::not_implemented(message));
    };
    let policy = administrator_policy(settings);
    let summary = importer.import(plan, &policy, &run).await?;
    if !summary.refused {
        return Ok(summary);
    }
    let findings = summary.findings.iter();
    let problems = findings
        .filter(|finding| finding.severity != Severity::Info)
        .map(|finding| format!("{}: {}", finding.subject, finding.message));
    Err(listed(StatusCode::CONFLICT, problems.collect()))
}
