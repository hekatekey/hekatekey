//! Keycloak Admin REST API compatibility for Identity Providers:
//!
//! - `GET  /admin/realms/{realm}/identity-provider/instances`
//! - `POST /admin/realms/{realm}/identity-provider/instances`
//! - `GET  /admin/realms/{realm}/identity-provider/instances/{alias}`
//! - `PUT  /admin/realms/{realm}/identity-provider/instances/{alias}`
//! - `DELETE /admin/realms/{realm}/identity-provider/instances/{alias}`
//!
//! Translates Keycloak's `IdentityProviderRepresentation` JSON shape onto
//! HekateKey's [`hekatekey_identity::broker::IdentityProviderStore`]. Secrets
//! are envelope-encrypted under the sealed root key and masked as `"**********"`
//! on read (preserving the existing encrypted secret when `"**********"` or
//! absent is sent back on `PUT`, unless the token endpoint, the client id or the
//! client authentication changes, matching Keycloak's behavior).

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    IdentityProvider, NewIdentityProvider, ProviderPreset, UpdateIdentityProvider,
};
use hekatekey_identity::keycloak_contents::{unmapped, Unmapped};
use hekatekey_identity::keycloak_representation::identity_provider::{read, representation};
use hekatekey_identity::keycloak_representation::{string, switch};
use hekatekey_identity::saml::keycloak::certificate;
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_identity::saml::{NewSamlIdentityProvider, SamlIdentityProvider, SamlPrincipal};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{
    created, db, log_without_effect, object, typed, without_effect, Admin, KcError, KcResult, Kind,
    Realm,
};
use crate::auth::login_hardening::{self, ClientContext};
use crate::broker::prepare_provider;
use crate::saml::admin::{self as saml, SamlPrincipalType};
use crate::HekatekeyState;

/// A provider of either protocol, ready to be created.
pub(super) enum NewProvider {
    Oidc(Box<NewIdentityProvider>),
    Saml(Box<NewSamlIdentityProvider>),
}

/// The provider an IdentityProviderRepresentation describes, for `org_id`,
/// its secret sealed.
pub(super) async fn prepare(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<NewProvider> {
    if string(body, "providerId") == Some(SAML) {
        let provider = new_saml(state, org_id, body).await?;
        return Ok(NewProvider::Saml(Box::new(provider)));
    }
    let (input, _) = read(body, None)?;
    let provider = prepare_provider(state, org_id, Uuid::now_v7(), input, None).await?;
    Ok(NewProvider::Oidc(Box::new(provider)))
}

async fn new_saml(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<NewSamlIdentityProvider> {
    let alias = string(body, "alias").ok_or_else(|| KcError::bad_request("`alias` is required"))?;
    Ok(saml::new_provider(state, org_id, alias, saml_input(alias, body)?).await?)
}

/// Keycloak's `providerId` of a SAML provider.
const SAML: &str = "saml";

fn cfg_str(config: &Map<String, Value>, key: &str) -> Option<String> {
    let text = string(config, key).map(str::trim);
    text.filter(|text| !text.is_empty()).map(str::to_string)
}

/// A SAML provider as its own API takes it. `trustEmail` does not link
/// members by email: SAML does not say whether an email was verified.
fn saml_input(alias: &str, body: &Map<String, Value>) -> KcResult<saml::ProviderInput> {
    let empty = Map::new();
    let config = body.get("config").and_then(Value::as_object);
    let config = config.unwrap_or(&empty);
    // Neither on nor off is refused, not taken for off.
    let on = |key: &str| match config.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::String(text)) if text.trim().is_empty() => Ok(false),
        Some(value) => switch(value)
            .ok_or_else(|| KcError::bad_request(format!("config.{key}: true or false"))),
    };
    on("validateSignature")?;
    let follows = on("useMetadataDescriptorUrl")?;
    let metadata_url = cfg_str(config, "metadataDescriptorUrl").filter(|_| follows);
    // What the metadata says takes the place of these.
    let own = |key: &str| cfg_str(config, key).filter(|_| metadata_url.is_none());
    let certificates = own("signingCertificate").map(|list| {
        let each = list.split(',').map(certificate);
        each.collect::<Result<Vec<_>, _>>()
    });
    let certificates = certificates
        .transpose()
        .map_err(|e| KcError::bad_request(format!("config.signingCertificate: {e}")))?;
    let flag = |key: &str| body.get(key).and_then(Value::as_bool);
    let principal_type = match cfg_str(config, "principalType").as_deref() {
        None | Some("SUBJECT") => SamlPrincipalType::Subject,
        Some("ATTRIBUTE") => SamlPrincipalType::Attribute,
        Some("FRIENDLY_ATTRIBUTE") => SamlPrincipalType::FriendlyAttribute,
        Some(_) => {
            let message = "config.principalType: SUBJECT, ATTRIBUTE or FRIENDLY_ATTRIBUTE";
            return Err(KcError::bad_request(message));
        }
    };
    // Keycloak keeps the attribute of a provider that went back to SUBJECT.
    let principal_attribute = cfg_str(config, "principalAttribute")
        .filter(|_| principal_type != SamlPrincipalType::Subject);
    Ok(saml::ProviderInput {
        display_name: string(body, "displayName")
            .filter(|name| !name.trim().is_empty())
            .unwrap_or(alias)
            .to_string(),
        metadata_xml: None,
        entity_id: cfg_str(config, "idpEntityId"),
        sso_url: own("singleSignOnServiceUrl"),
        x509_certs_pem: certificates,
        name_id_format: cfg_str(config, "nameIDPolicyFormat"),
        want_assertions_signed: on("wantAssertionsSigned")?,
        enabled: flag("enabled") != Some(false),
        jit_provisioning: flag("linkOnly") != Some(true),
        link_by_email: false,
        allow_idp_initiated: false,
        group_mappings: Vec::new(),
        principal_type,
        principal_attribute,
        metadata_url,
        metadata_certificate_pem: None,
    })
}

fn saml_representation(p: &SamlIdentityProvider) -> Value {
    let certificates = p.x509_certs_pem.iter();
    let certificates = certificates.filter_map(|pem| cert_pem_to_base64_body(pem).ok());
    let mut config = json!({
        "idpEntityId": p.entity_id,
        "singleSignOnServiceUrl": p.sso_url,
        "signingCertificate": certificates.collect::<Vec<_>>().join(","),
        "nameIDPolicyFormat": p.name_id_format,
        "wantAssertionsSigned": p.want_assertions_signed.to_string(),
        "validateSignature": "true",
    });
    let (kind, attribute) = match &p.settings.principal {
        SamlPrincipal::Subject => ("SUBJECT", None),
        SamlPrincipal::Attribute(name) => ("ATTRIBUTE", Some(name)),
        SamlPrincipal::FriendlyAttribute(name) => ("FRIENDLY_ATTRIBUTE", Some(name)),
    };
    config["principalType"] = json!(kind);
    if let Some(name) = attribute {
        config["principalAttribute"] = json!(name);
    }
    if let Some(metadata) = &p.settings.metadata {
        config["metadataDescriptorUrl"] = json!(metadata.url);
        config["useMetadataDescriptorUrl"] = json!("true");
    }
    json!({
        "alias": p.alias,
        "displayName": p.display_name,
        "internalId": p.id,
        "providerId": SAML,
        "enabled": p.enabled,
        "trustEmail": false,
        "storeToken": false,
        "addReadTokenRoleOnCreate": false,
        "authenticateByDefault": false,
        "linkOnly": !p.jit_provisioning,
        "firstBrokerLoginFlowAlias": "first broker login",
        "config": config,
    })
}

/// The SAML provider `alias` of the realm.
async fn saml_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
) -> KcResult<Option<SamlIdentityProvider>> {
    let provider = state.saml.store.get_provider_by_alias(org_id, alias).await;
    provider.map_err(db("loading identity provider"))
}

/// An identity provider signs in whoever it vouches for, administrators
/// included, and its tokens are its users'. So only an owner or admin widens
/// what an existing one is trusted with ([`IdentityProvider::widened_by`]), or
/// adds one that finds accounts by email; one that does not, whoever holds
/// the whole realm.
fn check_trust(
    admin: &Admin,
    before: &IdentityProvider,
    after: &UpdateIdentityProvider,
) -> KcResult<()> {
    if before.widened_by(after) {
        admin.check_vouching()?;
    }
    Ok(())
}

/// Which credentials are OAuth 1.0a's cannot be told from them.
fn warn_of_x(before: Option<&IdentityProvider>, after: &IdentityProvider) {
    let x = ProviderPreset::X;
    if after.provider_preset == x && before.is_none_or(|p| p.provider_preset != x) {
        tracing::warn!(
            alias = after.alias,
            "keycloak admin: X is OAuth 2.0 here; the consumer key and secret that \
             Keycloak's twitter uses do not work"
        );
    }
}

/// `GET /admin/realms/{realm}/identity-provider/instances`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    Ok(Json(Value::Array(all(&state, realm.org_id).await?)))
}

/// The providers of both protocols.
async fn stored(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<(Vec<IdentityProvider>, Vec<SamlIdentityProvider>)> {
    let oidc = state.storage.identity_providers.list(org_id).await;
    let oidc = oidc.map_err(db("listing identity providers"))?;
    let saml = state.saml.store.list_providers(org_id).await;
    Ok((oidc, saml.map_err(db("listing identity providers"))?))
}

/// Their representations, without secrets.
pub(super) async fn all(state: &HekatekeyState, org_id: Uuid) -> KcResult<Vec<Value>> {
    let (oidc, saml) = stored(state, org_id).await?;
    let mut shown: Vec<Value> = oidc.iter().map(representation).collect();
    shown.extend(saml.iter().map(saml_representation));
    Ok(shown)
}

/// Their ids, by alias in lower case.
pub(super) async fn by_alias(
    state: &HekatekeyState,
    org_id: Uuid,
) -> KcResult<BTreeMap<String, Uuid>> {
    let (oidc, saml) = stored(state, org_id).await?;
    let oidc = oidc.iter().map(|p| (p.alias.to_lowercase(), p.id));
    let saml = saml.iter().map(|p| (p.alias.to_lowercase(), p.id));
    Ok(oidc.chain(saml).collect())
}

/// `POST /admin/realms/{realm}/identity-provider/instances`.
pub(super) async fn create(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client_ctx: ClientContext,
    Path(realm): Path<String>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    admin.check_everything()?;
    if body.get("providerId").and_then(Value::as_str) == Some(SAML) {
        return create_saml(&state, &admin, &realm, body).await;
    }
    let body = object(body)?;
    let (input, unread) = read(&body, None)?;
    if input.link_by_verified_email {
        admin.check_vouching()?;
    }
    let id = Uuid::now_v7();
    let prepared = prepare_provider(&state, realm.org_id, id, input, None).await?;
    if crate::broker::alias_taken(&state, realm.org_id, &prepared.alias).await? {
        return Err(KcError::conflict(format!(
            "Identity Provider {} already exists.",
            prepared.alias
        )));
    }
    let created_idp = state.storage.identity_providers.create(prepared).await?;

    let mut event = client_ctx
        .event(AuditEventType::IdentityProviderCreated)
        .org(realm.org_id)
        .metadata(json!({
            "providerId": created_idp.id,
            "alias": created_idp.alias,
            "preset": created_idp.provider_preset.as_str(),
            "issuer": created_idp.issuer_url,
        }));
    if let crate::Principal::User { user_id, .. } = admin.principal {
        event = event.actor_user(user_id);
    }
    login_hardening::record(&state, event).await;

    warn_of_x(None, &created_idp);
    log_without_effect("identity provider", &created_idp.alias, &unread);
    let path = format!(
        "/admin/realms/{}/identity-provider/instances/{}",
        realm.name, created_idp.alias
    );
    Ok(without_effect(created(&state, &path).await, &unread))
}

/// A SAML provider from its representation: one with a setting that keeps
/// people out, and that has no place here, is not made.
async fn create_saml(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    body: Value,
) -> KcResult<Response> {
    let body = typed(Kind::Provider, body)?;
    let Unmapped {
        unsupported,
        left_out,
    } = unmapped(&body);
    if !unsupported.is_empty() {
        let message = format!("not supported: {}", unsupported.join("; "));
        return Err(KcError::not_implemented(message));
    }
    let provider = new_saml(state, realm.org_id, &body).await?;
    let taken = &provider.alias;
    if crate::broker::alias_taken(state, realm.org_id, taken).await? {
        let message = format!("Identity Provider {taken} already exists.");
        return Err(KcError::conflict(message));
    }
    let made = state.saml.store.create_provider(&provider).await?;
    let event = AuditEventType::SamlProviderCreated;
    let mut told = saml::audited(&made);
    told["leftOut"] = json!(left_out);
    admin.audit(state, realm.org_id, event, None, told).await;
    log_without_effect("identity provider", taken, &left_out);
    let path = format!(
        "/admin/realms/{}/identity-provider/instances/{taken}",
        realm.name
    );
    Ok(without_effect(created(state, &path).await, &left_out))
}

/// `GET /admin/realms/{realm}/identity-provider/instances/{alias}`.
pub(super) async fn get(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    if let Some(provider) = saml_provider(&state, realm.org_id, &alias).await? {
        return Ok(Json(saml_representation(&provider)));
    }
    let provider = state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &alias)
        .await
        .map_err(db("loading identity provider"))?
        .ok_or_else(|| KcError::not_found("Identity provider not found"))?;
    Ok(Json(representation(&provider)))
}

/// `PUT /admin/realms/{realm}/identity-provider/instances/{alias}`.
pub(super) async fn update(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client_ctx: ClientContext,
    Path((realm, alias)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    if saml_provider(&state, realm.org_id, &alias).await?.is_some() {
        return Err(KcError::not_implemented(
            "a SAML provider is changed at /organizations/current/saml/providers",
        ));
    }
    let existing = state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &alias)
        .await
        .map_err(db("loading identity provider"))?
        .ok_or_else(|| KcError::not_found("Identity provider not found"))?;
    let body = object(body)?;
    let (input, unread) = read(&body, Some(&existing))?;
    // Before anything is asked of anybody, and again with the answer.
    check_trust(&admin, &existing, &input.asked_of(&existing))?;
    let prepared = prepare_provider(&state, realm.org_id, existing.id, input, Some(&existing));
    let update = UpdateIdentityProvider::from(prepared.await?);
    check_trust(&admin, &existing, &update)?;

    let providers = &state.storage.identity_providers;
    let updated = providers
        .update(realm.org_id, &existing.alias, update)
        .await?;
    let links_dropped = updated.links_dropped;
    let updated = updated.provider;

    let mut event = client_ctx
        .event(AuditEventType::IdentityProviderUpdated)
        .org(realm.org_id)
        .metadata(json!({
            "providerId": updated.id,
            "alias": updated.alias,
            "enabled": updated.enabled,
            "linksDropped": links_dropped,
        }));
    if let crate::Principal::User { user_id, .. } = admin.principal {
        event = event.actor_user(user_id);
    }
    login_hardening::record(&state, event).await;

    warn_of_x(Some(&existing), &updated);
    log_without_effect("identity provider", &updated.alias, &unread);
    Ok(without_effect(
        StatusCode::NO_CONTENT.into_response(),
        &unread,
    ))
}

/// `DELETE /admin/realms/{realm}/identity-provider/instances/{alias}`.
pub(super) async fn delete(
    State(state): State<HekatekeyState>,
    admin: Admin,
    client_ctx: ClientContext,
    Path((realm, alias)): Path<(String, String)>,
) -> KcResult<StatusCode> {
    let realm = admin.realm(&state, &realm).await?;
    if let Some(provider) = saml_provider(&state, realm.org_id, &alias).await? {
        state
            .saml
            .store
            .delete_provider(realm.org_id, provider.id)
            .await?;
        let event = AuditEventType::SamlProviderDeleted;
        let told = json!({ "providerId": provider.id, "alias": provider.alias });
        admin.audit(&state, realm.org_id, event, None, told).await;
        return Ok(StatusCode::NO_CONTENT);
    }
    let deleted = state
        .storage
        .identity_providers
        .delete(realm.org_id, &alias)
        .await
        .map_err(db("deleting identity provider"))?;
    if !deleted {
        return Err(KcError::not_found("Identity provider not found"));
    }

    let mut event = client_ctx
        .event(AuditEventType::IdentityProviderDeleted)
        .org(realm.org_id)
        .metadata(json!({ "alias": alias }));
    if let crate::Principal::User { user_id, .. } = admin.principal {
        event = event.actor_user(user_id);
    }
    login_hardening::record(&state, event).await;

    Ok(StatusCode::NO_CONTENT)
}
