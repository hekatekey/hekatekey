//! Keycloak Admin REST API compatibility for Identity Providers:
//!
//! - `GET  /admin/realms/{realm}/identity-provider/instances`
//! - `POST /admin/realms/{realm}/identity-provider/instances`
//! - `GET  /admin/realms/{realm}/identity-provider/instances/{alias}`
//! - `PUT  /admin/realms/{realm}/identity-provider/instances/{alias}`
//! - `DELETE /admin/realms/{realm}/identity-provider/instances/{alias}`
//! - `GET  /admin/realms/{realm}/identity-provider/instances/{alias}/export`
//! - `GET  /admin/realms/{realm}/identity-provider/providers/{provider_id}`
//!
//! Translates Keycloak's `IdentityProviderRepresentation` JSON shape onto
//! HekateKey's [`hekatekey_identity::broker::IdentityProviderStore`]. Secrets
//! are envelope-encrypted under the sealed root key and masked as `"**********"`
//! on read (preserving the existing encrypted secret when `"**********"` or
//! absent is sent back on `PUT`, unless the token endpoint, the client id or the
//! client authentication changes, matching Keycloak's behavior).

use std::collections::BTreeMap;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    IdentityProvider, NewIdentityProvider, ProviderPreset, UpdateIdentityProvider,
};
use hekatekey_identity::idp_mapper::SyncMode;
use hekatekey_identity::keycloak_contents::{unmapped, Unmapped};
use hekatekey_identity::keycloak_representation::identity_provider::{read, representation};
use hekatekey_identity::keycloak_representation::{string, switch};
use hekatekey_identity::saml::keycloak::certificate;
use hekatekey_identity::saml::metadata::generate_sp_metadata;
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_identity::saml::{NewSamlIdentityProvider, SamlIdentityProvider, SamlPrincipal};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{
    created, db, lenient_bool, log_without_effect, object, typed, without_effect, Admin, KcError,
    KcResult, Kind, Realm,
};
use crate::auth::login_hardening::{self, ClientContext};
use crate::broker::prepare_provider;
use crate::saml::admin::{self as saml, SamlPrincipalType};
use crate::saml::effective_base_url;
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
        let certs: Vec<_> = list
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(certificate)
            .collect::<Result<Vec<_>, _>>()?;
        if certs.is_empty() {
            return Err("at least one certificate is required".to_string());
        }
        Ok(certs)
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
    let sync_mode = match cfg_str(config, "syncMode") {
        None => SyncMode::Import,
        Some(raw) => SyncMode::parse(&raw)
            .ok_or_else(|| KcError::bad_request("config.syncMode: IMPORT, FORCE or LEGACY"))?,
    };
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
        sync_mode,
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
        "syncMode": p.settings.sync_mode.as_str(),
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

/// Maximum `search` query length on `GET /identity-provider/instances`.
const MAX_SEARCH_LEN: usize = 256;

/// Keycloak's default page size (`IdentityProvidersResource.java:233`).
const DEFAULT_MAX: usize = 100;

/// Maximum page size returned in a single listing.
const MAX_PAGE: usize = 1000;

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ListQuery {
    #[serde(rename = "type")]
    idp_type: Option<String>,
    capability: Option<String>,
    search: Option<String>,
    #[serde(default, deserialize_with = "lenient_bool")]
    brief_representation: Option<bool>,
    first: Option<i64>,
    max: Option<i64>,
    #[serde(default, deserialize_with = "lenient_bool")]
    realm_only: Option<bool>,
}

/// Keycloak's `IdentityProviderType` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdpType {
    Any,
    UserAuthentication,
    ClientAssertion,
    TrustMaterial,
    JwtAuthorizationGrant,
}

impl IdpType {
    fn parse(raw: &str) -> KcResult<Self> {
        match raw.trim() {
            "ANY" => Ok(Self::Any),
            "USER_AUTHENTICATION" => Ok(Self::UserAuthentication),
            "CLIENT_ASSERTION" => Ok(Self::ClientAssertion),
            "TRUST_MATERIAL" => Ok(Self::TrustMaterial),
            "JWT_AUTHORIZATION_GRANT" => Ok(Self::JwtAuthorizationGrant),
            other => Err(KcError::bad_request(format!(
                "Invalid identity provider type: {other}"
            ))),
        }
    }

    fn matches_user_auth(self) -> bool {
        matches!(self, Self::Any | Self::UserAuthentication)
    }
}

/// Keycloak's `IdentityProviderCapability` enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IdpCapability {
    UserLinking,
}

impl IdpCapability {
    fn parse(raw: &str) -> KcResult<Self> {
        match raw.trim() {
            "USER_LINKING" => Ok(Self::UserLinking),
            other => Err(KcError::bad_request(format!(
                "Invalid identity provider capability: {other}"
            ))),
        }
    }
}

/// Linear-time wildcard matcher for `*` patterns over ASCII/UTF-8 char slices.
fn wildcard_matches(pattern: &[char], text: &[char]) -> bool {
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;
    while ti < text.len() {
        if pi < pattern.len() && pattern[pi] == text[ti] {
            pi += 1;
            ti += 1;
        } else if pi < pattern.len() && pattern[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pattern.len() && pattern[pi] == '*' {
        pi += 1;
    }
    pi == pattern.len()
}

/// Match `alias` or `display_name` using Keycloak's IdP `search` rules:
/// `"exact"` for case-insensitive exact match, `*` wildcards when present, or
/// default prefix search when no `*` is given.
fn matches_search(search: &str, alias: &str, display_name: &str) -> bool {
    if search.len() >= 2 && search.starts_with('"') && search.ends_with('"') {
        let exact = search[1..search.len() - 1].to_lowercase();
        return alias.to_lowercase() == exact || display_name.to_lowercase() == exact;
    }
    let mut pattern_str = search.to_lowercase();
    if !pattern_str.contains('*') {
        pattern_str.push('*');
    }
    let pattern: Vec<char> = pattern_str.chars().collect();
    let alias_chars: Vec<char> = alias.to_lowercase().chars().collect();
    let display_chars: Vec<char> = display_name.to_lowercase().chars().collect();
    wildcard_matches(&pattern, &alias_chars) || wildcard_matches(&pattern, &display_chars)
}

/// Keycloak `ModelToRepresentation.toBriefRepresentation` for an identity
/// provider: `internalId`, `providerId`, `alias`, `displayName`, `enabled`.
fn brief_representation(full: &Value) -> Value {
    json!({
        "internalId": full.get("internalId").cloned().unwrap_or(Value::Null),
        "providerId": full.get("providerId").cloned().unwrap_or(Value::Null),
        "alias": full.get("alias").cloned().unwrap_or(Value::Null),
        "displayName": full.get("displayName").cloned().unwrap_or(Value::Null),
        "enabled": full.get("enabled").cloned().unwrap_or(Value::Bool(false)),
    })
}

/// Keycloak `IdentityProviderFactory` summary (`{ id, name }`).
fn provider_factory(provider_id: &str) -> Option<(&'static str, &'static str)> {
    match provider_id {
        SAML => Some((SAML, "SAML v2.0")),
        "oidc" => Some(("oidc", "OpenID Connect v1.0")),
        "keycloak-oidc" => Some(("keycloak-oidc", "Keycloak OpenID Connect")),
        "oauth2" => Some(("oauth2", "OAuth 2.0")),
        other => ProviderPreset::ALL
            .into_iter()
            .find(|preset| preset.keycloak_id() == other)
            .map(|preset| (preset.keycloak_id(), preset.display_name())),
    }
}

/// `GET /admin/realms/{realm}/identity-provider/instances`.
pub(super) async fn list(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path(realm): Path<String>,
    Query(query): Query<ListQuery>,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;

    let idp_type = query
        .idp_type
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(IdpType::parse)
        .transpose()?;
    let capability = query
        .capability
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(IdpCapability::parse)
        .transpose()?;
    let search = match query
        .search
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(term) if term.len() > MAX_SEARCH_LEN => {
            return Err(KcError::bad_request(format!(
                "search must be at most {MAX_SEARCH_LEN} bytes"
            )));
        }
        other => other,
    };
    let _realm_only = query.realm_only.unwrap_or(false);

    // Every OIDC/OAuth2/social/SAML provider here is a USER_AUTHENTICATION
    // provider supporting USER_LINKING. Non-matching types answer empty.
    if let Some(kind) = idp_type {
        if !kind.matches_user_auth() {
            return Ok(Json(Value::Array(Vec::new())));
        }
    } else if let Some(IdpCapability::UserLinking) = capability {
        // Supported by all user-authentication providers.
    }

    let mut shown = all(&state, realm.org_id).await?;
    shown.sort_by(|a, b| {
        let aa = a.get("alias").and_then(Value::as_str).unwrap_or_default();
        let ba = b.get("alias").and_then(Value::as_str).unwrap_or_default();
        aa.cmp(ba)
    });

    if let Some(term) = search {
        shown.retain(|item| {
            let alias = item
                .get("alias")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let display = item
                .get("displayName")
                .and_then(Value::as_str)
                .unwrap_or_default();
            matches_search(term, alias, display)
        });
    }

    let first = query.first.unwrap_or(0).max(0) as usize;
    let max = match query.max {
        None => DEFAULT_MAX,
        Some(m) if m < 0 => MAX_PAGE,
        Some(m) => (m as usize).min(MAX_PAGE),
    };
    let paged = shown.into_iter().skip(first).take(max);
    let result: Vec<Value> = if query.brief_representation == Some(true) {
        paged.map(|item| brief_representation(&item)).collect()
    } else {
        paged.collect()
    };
    Ok(Json(Value::Array(result)))
}

/// `GET /admin/realms/{realm}/identity-provider/providers/{provider_id}`.
pub(super) async fn provider(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, provider_id)): Path<(String, String)>,
) -> KcResult<Json<Value>> {
    admin.realm(&state, &realm).await?;
    let Some((id, name)) = provider_factory(&provider_id) else {
        return Err(KcError::bad_request(format!(
            "Invalid identity provider id {provider_id}"
        )));
    };
    Ok(Json(json!({ "id": id, "name": name })))
}

#[derive(Default, Deserialize)]
pub(super) struct ExportQuery {
    format: Option<String>,
}

/// `GET /admin/realms/{realm}/identity-provider/instances/{alias}/export`.
pub(super) async fn export(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, alias)): Path<(String, String)>,
    Query(query): Query<ExportQuery>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;
    if let Some(provider) = saml_provider(&state, realm.org_id, &alias).await? {
        if let Some(fmt) = query
            .format
            .as_deref()
            .map(str::trim)
            .filter(|f| !f.is_empty())
        {
            if fmt != "saml-broker-sp" {
                return Err(KcError::bad_request(format!(
                    "Unsupported export format: {fmt}"
                )));
            }
        }
        let base = effective_base_url(&state, realm.org_id).await?;
        let entity_id = format!("{base}/saml/{}/metadata", realm.org_id);
        let acs_url = format!("{base}/saml/{}/{}/acs", realm.org_id, provider.alias);
        let xml = generate_sp_metadata(&entity_id, &acs_url, &provider.name_id_format, None);
        let mut response = (StatusCode::OK, xml).into_response();
        response.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/xml; charset=utf-8"),
        );
        return Ok(response);
    }
    let oidc = state
        .storage
        .identity_providers
        .get_by_alias(realm.org_id, &alias)
        .await
        .map_err(db("loading identity provider"))?;
    if oidc.is_none() {
        return Err(KcError::not_found("Identity provider not found"));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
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

async fn update_saml(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    existing: &SamlIdentityProvider,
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
    let mut input = saml_input(&existing.alias, &body)?;
    // Preserve native-only SAML settings that Keycloak's representation does not carry.
    input.link_by_email = existing.settings.link_by_email;
    input.allow_idp_initiated = existing.settings.allow_idp_initiated;
    input.group_mappings = existing
        .settings
        .group_mappings
        .iter()
        .map(|m| saml::SamlGroupMapping {
            value: m.value.clone(),
            group_id: m.group_id,
        })
        .collect();
    input.metadata_certificate_pem = existing
        .settings
        .metadata
        .as_ref()
        .and_then(|m| m.certificate_pem.clone());

    let existing_metadata_url = existing.settings.metadata.as_ref().map(|m| m.url.as_str());
    let (existing_principal_type, existing_principal_attribute) = match &existing.settings.principal
    {
        SamlPrincipal::Subject => (SamlPrincipalType::Subject, None),
        SamlPrincipal::Attribute(attr) => (SamlPrincipalType::Attribute, Some(attr.as_str())),
        SamlPrincipal::FriendlyAttribute(attr) => {
            (SamlPrincipalType::FriendlyAttribute, Some(attr.as_str()))
        }
    };
    let requested_name_id_format = input
        .name_id_format
        .as_deref()
        .unwrap_or(hekatekey_identity::saml::NAMEID_FORMAT_EMAIL);
    let trust_changed = input.entity_id.as_deref() != Some(existing.entity_id.as_str())
        || input.sso_url.as_deref() != Some(existing.sso_url.as_str())
        || input.x509_certs_pem.as_deref() != Some(existing.x509_certs_pem.as_slice())
        || input.metadata_url.as_deref() != existing_metadata_url
        || input.want_assertions_signed != existing.want_assertions_signed
        || input.jit_provisioning != existing.jit_provisioning
        || (input.enabled && !existing.enabled)
        || requested_name_id_format != existing.name_id_format
        || (input.principal_type, input.principal_attribute.as_deref())
            != (existing_principal_type, existing_principal_attribute)
        || input.sync_mode != existing.settings.sync_mode;
    if trust_changed {
        admin.check_vouching()?;
    }

    let updated = saml::update_provider(state, realm.org_id, existing, input).await?;
    let mut told = saml::audited(&updated);
    told["leftOut"] = json!(left_out);
    admin
        .audit(
            state,
            realm.org_id,
            AuditEventType::SamlProviderUpdated,
            None,
            told,
        )
        .await;
    log_without_effect("identity provider", &updated.alias, &left_out);
    Ok(without_effect(
        StatusCode::NO_CONTENT.into_response(),
        &left_out,
    ))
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
    if let Some(existing) = saml_provider(&state, realm.org_id, &alias).await? {
        return update_saml(&state, &admin, &realm, &existing, body).await;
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
        super::idp_mappers::purge_for_provider(&state, realm.org_id, &provider.alias).await?;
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
    super::idp_mappers::purge_for_provider(&state, realm.org_id, &alias).await?;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idp_type_and_capability_parsing_fail_closed() {
        assert_eq!(IdpType::parse("ANY").unwrap(), IdpType::Any);
        assert_eq!(
            IdpType::parse("USER_AUTHENTICATION").unwrap(),
            IdpType::UserAuthentication
        );
        assert!(IdpType::UserAuthentication.matches_user_auth());
        assert!(!IdpType::ClientAssertion.matches_user_auth());
        assert!(!IdpType::TrustMaterial.matches_user_auth());
        assert!(!IdpType::JwtAuthorizationGrant.matches_user_auth());
        assert!(IdpType::parse("UNKNOWN").is_err());

        assert_eq!(
            IdpCapability::parse("USER_LINKING").unwrap(),
            IdpCapability::UserLinking
        );
        assert!(IdpCapability::parse("OTHER").is_err());
    }

    #[test]
    fn search_supports_prefix_infix_and_exact_matching() {
        // Default prefix search (case-insensitive)
        assert!(matches_search("corp", "corp-okta", "Corporate Okta"));
        assert!(!matches_search("okta", "corp-okta", "My Provider"));
        assert!(matches_search("okta", "corp-idp", "Okta Workforce"));

        // Contains (*term*) and suffix (*term)
        assert!(matches_search("*okta*", "corp-okta", "My Provider"));
        assert!(matches_search("*OKTA*", "corp-okta", "My Provider"));
        assert!(!matches_search("*google*", "corp-okta", "My Provider"));
        assert!(matches_search("*okta", "corp-okta", "My Provider"));
        assert!(!matches_search("*okta", "okta-corp", "My Provider"));

        // Exact ("term", case-insensitive)
        assert!(matches_search("\"corp-okta\"", "corp-okta", "Other"));
        assert!(matches_search("\"CORP-OKTA\"", "corp-okta", "Other"));
        assert!(!matches_search("\"corp\"", "corp-okta", "Other"));
        assert!(matches_search("\"Corp Okta\"", "corp-okta", "Corp Okta"));
        assert!(matches_search("\"corp okta\"", "corp-okta", "Corp Okta"));
    }

    #[test]
    fn provider_factory_matches_known_keycloak_ids() {
        assert_eq!(provider_factory("saml"), Some(("saml", "SAML v2.0")));
        assert_eq!(
            provider_factory("oidc"),
            Some(("oidc", "OpenID Connect v1.0"))
        );
        assert_eq!(
            provider_factory("keycloak-oidc"),
            Some(("keycloak-oidc", "Keycloak OpenID Connect"))
        );
        assert_eq!(provider_factory("google"), Some(("google", "Google")));
        assert_eq!(
            provider_factory("linkedin-openid-connect"),
            Some(("linkedin-openid-connect", "LinkedIn"))
        );
        assert_eq!(provider_factory("twitter"), Some(("twitter", "X")));
        assert_eq!(provider_factory("amazon"), Some(("amazon", "Amazon")));
        assert_eq!(provider_factory("tiktok"), Some(("tiktok", "TikTok")));
        assert_eq!(provider_factory("discord"), Some(("discord", "Discord")));
        assert_eq!(provider_factory("govbr"), Some(("govbr", "Gov.br")));
        assert_eq!(provider_factory("slack"), Some(("slack", "Slack")));
        assert_eq!(
            provider_factory("mercadolivre"),
            Some(("mercadolivre", "Mercado Livre"))
        );
        assert_eq!(provider_factory("nonexistent"), None);
    }

    #[test]
    fn brief_representation_keeps_only_summary_fields() {
        let full = json!({
            "internalId": "id-1",
            "providerId": "oidc",
            "alias": "corp",
            "displayName": "Corp SSO",
            "enabled": true,
            "trustEmail": true,
            "config": { "clientId": "abc", "clientSecret": "**********" }
        });
        let brief = brief_representation(&full);
        assert_eq!(
            brief,
            json!({
                "internalId": "id-1",
                "providerId": "oidc",
                "alias": "corp",
                "displayName": "Corp SSO",
                "enabled": true,
            })
        );
    }
}
