//! What the representation of a new realm holds, made ready to be written in
//! one transaction with it: read by the rules of the single routes
//! ([`hekatekey_identity::keycloak_contents`]), checked against the settings
//! the realm will have, its secrets sealed and hashed.

use std::collections::BTreeSet;

use axum::http::StatusCode;
use hekatekey_identity::keycloak_contents::{self, without_values, Contents, NewClient, Refused};
use hekatekey_identity::keycloak_import::{
    hekatekey_client_id, ImportPlan, ImportRun, ImportSummary, IssuedSecret, NewRealm,
    PlannedClient, PlannedUser, Severity,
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
    let message = format!("the realm was not created: {}", problems.join("; "));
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

/// The plan for the new realm `org_id`, whose settings will be `settings`,
/// and what of `body` it leaves out.
pub(super) async fn plan(
    state: &HekatekeyState,
    admin: &Admin,
    (org_id, name): (Uuid, &str),
    settings: &EffectiveSettings,
    body: &Map<String, Value>,
) -> KcResult<(ImportPlan, BTreeSet<String>)> {
    let policy = administrator_policy(settings);
    let fapi = settings.fapi_profile.is_fapi();
    let contents = keycloak_contents::read(body, name, &policy, fapi).map_err(refused)?;
    let Contents {
        scopes,
        roles,
        groups,
        clients: new_clients,
        saml_clients,
        users: new_users,
        service_accounts,
        identity_providers: new_providers,
        user_profile,
        left_out,
    } = contents;
    let mut clients = Vec::new();
    for new in new_clients {
        clients.push(client(state, admin, name, settings, new).await?);
    }
    let mut users = Vec::new();
    for mut new in new_users {
        if let Some(password) = new.password {
            new.user.password_hash = Some(hashed(state, settings, &new.user, &password).await?);
        }
        users.push(new.user);
    }
    let (mut identity_providers, mut saml_identity_providers) = (Vec::new(), Vec::new());
    for new in new_providers {
        match prepare(state, org_id, &new.representation).await {
            Ok(NewProvider::Oidc(provider)) => identity_providers.push(*provider),
            Ok(NewProvider::Saml(provider)) => saml_identity_providers.push(*provider),
            Err(e) => {
                let message = without_values(e.message());
                let problem = format!("identityProviders {}: {message}", new.alias);
                return Err(listed(e.status(), vec![problem]));
            }
        }
    }
    let plan = ImportPlan {
        realm: name.to_string(),
        slug: name.to_string(),
        scopes: Some(scopes),
        roles,
        groups,
        clients,
        saml_clients,
        users,
        service_accounts,
        identity_providers,
        saml_identity_providers,
        user_profile,
        ..ImportPlan::default()
    };
    Ok((plan, left_out))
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
    let metadata = prepare_metadata(state, settings, &policy, &new.parts.metadata)
        .await
        .map_err(|_| {
            let message = "its software statement or its sector_identifier_uri was refused";
            problem(StatusCode::BAD_REQUEST, message)
        })?;
    let client_id = hekatekey_client_id(realm, &new.client_id);
    let issued = if metadata.auth_method().uses_secret() {
        let plaintext = new.secret.as_ref().map(|secret| secret.to_string());
        let plaintext = plaintext.unwrap_or_else(generate_client_secret);
        let ttl = settings.clients.secret_ttl;
        let issued = issue_given_secret(state, &client_id, true, ttl, plaintext)
            .await
            .map_err(|reply| KcError::raw(axum::response::IntoResponse::into_response(reply)))?;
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
        issued,
        policy: new.parts.policy,
        extras: new.parts.extras,
        scopes: new.scopes,
        enabled: new.enabled,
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

/// Create the realm with all of `plan`, or nothing.
pub(super) async fn write(
    state: &HekatekeyState,
    settings: &EffectiveSettings,
    plan: &ImportPlan,
    new_realm: NewRealm,
) -> KcResult<ImportSummary> {
    let Some(importer) = state.storage.keycloak_importer.as_deref() else {
        let message = "this storage cannot create a realm";
        return Err(KcError::not_implemented(message));
    };
    let run = ImportRun {
        new_realm: Some(new_realm),
        ..ImportRun::default()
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
