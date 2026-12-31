//! Organization admin CRUD endpoints for SAML 2.0:
//! - Upstream Identity Providers (`/organizations/current/saml/providers`)
//! - Downstream Service Provider clients (`/organizations/current/saml/clients`)

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::idp_mapper::SyncMode;
use hekatekey_identity::role::Role;
use hekatekey_identity::saml::metadata::parse_idp_metadata;
use hekatekey_identity::saml::models::{
    validate_alias, validate_entity_id, validate_http_url, validate_signing_certs,
    validate_x509_cert_pem, GroupMapping, MetadataSource, NewSamlIdentityProvider,
    NewSamlServiceProvider, SamlClientSettings, SamlIdentityProvider, SamlPrincipal,
    SamlProviderSettings, SamlServiceProvider, UpdateSamlIdentityProvider,
    UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::{
    certificate_fingerprint, name_id, SamlError, NAMEID_FORMAT_EMAIL, NAMEID_FORMAT_TRANSIENT,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use super::{audit_saml, group_sync, provider_metadata};
use crate::auth::login_hardening::ClientContext;
use crate::auth::CurrentUser;
use crate::state::HekatekeyState;
use crate::{internal_error, ApiError, ErrorResponse};

fn require_saml_manager(user: &CurrentUser) -> Result<(), ApiError> {
    if matches!(user.role, Role::SuperAdmin | Role::Owner | Role::Admin) {
        Ok(())
    } else {
        Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "only owners and admins may manage SAML 2.0 configurations",
        ))
    }
}

fn bad_request(msg: impl Into<String>) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, msg)
}

fn default_true() -> bool {
    true
}

// ── Wire types: SAML Identity Providers (SP Broker) ──────────────────────

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlProviderView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub alias: String,
    pub display_name: String,
    pub entity_id: String,
    pub sso_url: String,
    /// The certificates it may sign with. A signature by any is accepted.
    pub x509_certs_pem: Vec<String>,
    pub name_id_format: String,
    pub want_assertions_signed: bool,
    pub enabled: bool,
    pub jit_provisioning: bool,
    /// Its word on an email signs in to the member who has it.
    pub link_by_email: bool,
    /// Accepts responses to no request of this server.
    pub allow_idp_initiated: bool,
    /// The groups it decides about.
    pub group_mappings: Vec<SamlGroupMapping>,
    /// What tells its users apart.
    pub principal_type: SamlPrincipalType,
    pub principal_attribute: Option<String>,
    pub metadata_url: Option<String>,
    pub metadata_certificate_pem: Option<String>,
    /// Until when its metadata holds. Past it nobody signs in with it.
    pub metadata_valid_until: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Where an assertion says which user it is about.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SamlPrincipalType {
    /// In the `NameID` of its subject.
    #[default]
    Subject,
    /// In the attribute whose `Name` is `principalAttribute`.
    Attribute,
    /// In the attribute whose `FriendlyName` is `principalAttribute`.
    FriendlyAttribute,
}

fn principal_parts(principal: &SamlPrincipal) -> (SamlPrincipalType, Option<&str>) {
    match principal {
        SamlPrincipal::Subject => (SamlPrincipalType::Subject, None),
        SamlPrincipal::Attribute(name) => (SamlPrincipalType::Attribute, Some(name)),
        SamlPrincipal::FriendlyAttribute(name) => {
            (SamlPrincipalType::FriendlyAttribute, Some(name))
        }
    }
}

fn principal_of(
    kind: SamlPrincipalType,
    attribute: Option<String>,
    name_id_format: &str,
) -> Result<SamlPrincipal, ApiError> {
    let named = |attribute: Option<String>| match attribute {
        Some(name) if name.len() <= 256 => Ok(name),
        Some(_) => Err(bad_request("principalAttribute has at most 256 characters")),
        None => Err(bad_request("this principalType needs a principalAttribute")),
    };
    match kind {
        SamlPrincipalType::Subject if attribute.is_some() => Err(bad_request(
            "principalAttribute needs a principalType: attribute or friendly_attribute",
        )),
        // A new NameID at every sign-in would be a new user at every sign-in.
        SamlPrincipalType::Subject if name_id_format == NAMEID_FORMAT_TRANSIENT => {
            Err(bad_request(
                "a transient nameIdFormat says nothing of who the user is: choose another, or a \
                 principalType of attribute or friendly_attribute",
            ))
        }
        SamlPrincipalType::Subject => Ok(SamlPrincipal::Subject),
        SamlPrincipalType::Attribute => named(attribute).map(SamlPrincipal::Attribute),
        SamlPrincipalType::FriendlyAttribute => {
            named(attribute).map(SamlPrincipal::FriendlyAttribute)
        }
    }
}

impl From<SamlIdentityProvider> for SamlProviderView {
    fn from(p: SamlIdentityProvider) -> Self {
        let (principal_type, attribute) = principal_parts(&p.settings.principal);
        let principal_attribute = attribute.map(str::to_string);
        let (metadata_url, metadata_certificate_pem) = p
            .settings
            .metadata
            .map(|m| (m.url, m.certificate_pem))
            .unzip();
        Self {
            id: p.id,
            organization_id: p.org_id,
            alias: p.alias,
            display_name: p.display_name,
            entity_id: p.entity_id,
            sso_url: p.sso_url,
            x509_certs_pem: p.x509_certs_pem,
            name_id_format: p.name_id_format,
            want_assertions_signed: p.want_assertions_signed,
            enabled: p.enabled,
            jit_provisioning: p.jit_provisioning,
            link_by_email: p.settings.link_by_email,
            allow_idp_initiated: p.settings.allow_idp_initiated,
            group_mappings: p
                .settings
                .group_mappings
                .into_iter()
                .map(|m| SamlGroupMapping {
                    value: m.value,
                    group_id: m.group_id,
                })
                .collect(),
            principal_type,
            principal_attribute,
            metadata_url,
            metadata_certificate_pem: metadata_certificate_pem.flatten(),
            metadata_valid_until: p.metadata_valid_until,
            created_at: p.created_at,
            updated_at: p.updated_at,
        }
    }
}

/// Who the provider puts in its group `value` is in group `groupId` here, and
/// nobody else it signs in is.
#[derive(Clone, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SamlGroupMapping {
    pub value: String,
    pub group_id: Uuid,
}

/// Request to register an upstream SAML 2.0 Identity Provider.
/// Supply `metadataUrl` or `metadataXml` (either gives `entityId`, `ssoUrl`, `x509CertsPem`
/// with every signing certificate, `nameIdFormat`) or explicit manual fields.
#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSamlProviderRequest {
    pub alias: String,
    pub display_name: String,
    pub metadata_xml: Option<String>,
    pub entity_id: Option<String>,
    pub sso_url: Option<String>,
    /// The certificates it may sign with, one PEM per entry: several while it
    /// changes keys. At most 10.
    pub x509_certs_pem: Option<Vec<String>>,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub want_assertions_signed: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub jit_provisioning: bool,
    /// Sign in to the member who has the email it asserts. SAML does not say
    /// whether an email was verified: turn it on only for a provider that
    /// verifies them.
    #[serde(default)]
    pub link_by_email: bool,
    /// Accept responses to no request of this server. The user of the browser
    /// may then not know who they are signed in as.
    #[serde(default)]
    pub allow_idp_initiated: bool,
    /// The groups it decides about at every sign-in, none of which may
    /// administer the realm. Other groups it names are ignored.
    #[serde(default)]
    pub group_mappings: Vec<SamlGroupMapping>,
    /// What tells its users apart. An attribute must be one that never
    /// changes, that no two users share and that they cannot edit.
    #[serde(default)]
    pub principal_type: SamlPrincipalType,
    /// The attribute, unless `principalType` is `subject`.
    pub principal_attribute: Option<String>,
    /// Where its metadata is read from, `https` only, now and whenever it is
    /// due. `ssoUrl` and `x509CertsPem` come from it.
    pub metadata_url: Option<String>,
    /// The certificate that signs the metadata. Without it, a change of
    /// certificates or address must be signed with one it already uses.
    pub metadata_certificate_pem: Option<String>,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSamlProviderRequest {
    pub display_name: String,
    pub metadata_xml: Option<String>,
    pub entity_id: Option<String>,
    pub sso_url: Option<String>,
    /// The certificates it may sign with, one PEM per entry: several while it
    /// changes keys. At most 10.
    pub x509_certs_pem: Option<Vec<String>>,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub want_assertions_signed: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_true")]
    pub jit_provisioning: bool,
    /// Sign in to the member who has the email it asserts. SAML does not say
    /// whether an email was verified: turn it on only for a provider that
    /// verifies them.
    #[serde(default)]
    pub link_by_email: bool,
    /// Accept responses to no request of this server. The user of the browser
    /// may then not know who they are signed in as.
    #[serde(default)]
    pub allow_idp_initiated: bool,
    /// The groups it decides about at every sign-in, none of which may
    /// administer the realm. Other groups it names are ignored.
    #[serde(default)]
    pub group_mappings: Vec<SamlGroupMapping>,
    /// What tells its users apart. An attribute must be one that never
    /// changes, that no two users share and that they cannot edit.
    #[serde(default)]
    pub principal_type: SamlPrincipalType,
    /// The attribute, unless `principalType` is `subject`.
    pub principal_attribute: Option<String>,
    /// Where its metadata is read from, `https` only, now and whenever it is
    /// due. `ssoUrl` and `x509CertsPem` come from it.
    pub metadata_url: Option<String>,
    /// The certificate that signs the metadata. Without it, a change of
    /// certificates or address must be signed with one it already uses.
    pub metadata_certificate_pem: Option<String>,
}

// ── Wire types: SAML Service Providers (IdP Clients) ─────────────────────

#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct SamlClientView {
    pub id: Uuid,
    pub organization_id: Uuid,
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    pub sign_response: bool,
    pub sign_assertion: bool,
    pub name_id_format: String,
    pub enabled: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl From<SamlServiceProvider> for SamlClientView {
    fn from(sp: SamlServiceProvider) -> Self {
        Self {
            id: sp.id,
            organization_id: sp.org_id,
            entity_id: sp.entity_id,
            acs_url: sp.acs_url,
            slo_url: sp.slo_url,
            sp_x509_cert_pem: sp.sp_x509_cert_pem,
            sign_response: sp.sign_response,
            sign_assertion: sp.sign_assertion,
            name_id_format: sp.name_id_format,
            enabled: sp.enabled,
            created_at: sp.created_at,
            updated_at: sp.updated_at,
        }
    }
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateSamlClientRequest {
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    #[serde(default = "default_true")]
    pub sign_response: bool,
    #[serde(default = "default_true")]
    pub sign_assertion: bool,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateSamlClientRequest {
    pub entity_id: String,
    pub acs_url: String,
    pub slo_url: Option<String>,
    pub sp_x509_cert_pem: Option<String>,
    #[serde(default = "default_true")]
    pub sign_response: bool,
    #[serde(default = "default_true")]
    pub sign_assertion: bool,
    pub name_id_format: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

// ── IdP provider resolution helper ───────────────────────────────────────

/// What a create or an update says about the provider.
pub(crate) struct ProviderInput {
    pub display_name: String,
    pub metadata_xml: Option<String>,
    pub entity_id: Option<String>,
    pub sso_url: Option<String>,
    pub x509_certs_pem: Option<Vec<String>>,
    pub name_id_format: Option<String>,
    pub want_assertions_signed: bool,
    pub enabled: bool,
    pub jit_provisioning: bool,
    pub link_by_email: bool,
    pub allow_idp_initiated: bool,
    pub group_mappings: Vec<SamlGroupMapping>,
    pub principal_type: SamlPrincipalType,
    pub principal_attribute: Option<String>,
    pub metadata_url: Option<String>,
    pub metadata_certificate_pem: Option<String>,
    pub sync_mode: SyncMode,
}

fn given(value: Option<String>) -> Option<String> {
    value
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn metadata_unusable(reason: impl std::fmt::Display) -> ApiError {
    bad_request(format!(
        "the metadata at metadataUrl cannot be used: {reason}"
    ))
}

/// Check the input and complete it from the metadata. `existing` is the
/// provider it changes: with the same metadata URL and certificate, its
/// certificates and address stay as they are.
async fn prepare(
    state: &HekatekeyState,
    org_id: Uuid,
    input: ProviderInput,
    existing: Option<&SamlIdentityProvider>,
) -> Result<UpdateSamlIdentityProvider, ApiError> {
    let invalid = |e: SamlError| bad_request(e.to_string());
    let display_name = input.display_name.trim().to_string();
    if display_name.is_empty() || display_name.len() > 120 {
        return Err(bad_request("displayName must be 1 to 120 characters"));
    }
    let mut name_id_format = given(input.name_id_format);
    let metadata_xml = given(input.metadata_xml);
    let certificate_pem = given(input.metadata_certificate_pem)
        .map(|pem| validate_x509_cert_pem(&pem))
        .transpose()
        .map_err(invalid)?;
    let source = match given(input.metadata_url) {
        Some(url) => Some(MetadataSource {
            url: validate_http_url("metadataUrl", &url).map_err(invalid)?,
            certificate_pem,
        }),
        None if certificate_pem.is_some() => {
            return Err(bad_request("metadataCertificatePem needs a metadataUrl"))
        }
        None => None,
    };

    let (entity_id, sso_url, x509_certs_pem, valid_until, refresh_at, signed);
    if let Some(source) = &source {
        if metadata_xml.is_some() || input.sso_url.is_some() || input.x509_certs_pem.is_some() {
            return Err(bad_request(
                "metadataXml, ssoUrl and x509CertsPem cannot be given with metadataUrl",
            ));
        }
        let unchanged = existing.filter(|p| p.settings.metadata.as_ref() == Some(source));
        if let Some(provider) = unchanged {
            entity_id = provider.entity_id.clone();
            sso_url = provider.sso_url.clone();
            x509_certs_pem = provider.x509_certs_pem.clone();
            valid_until = provider.metadata_valid_until;
            refresh_at = Some(Utc::now());
            signed = provider.metadata_signed;
            name_id_format.get_or_insert_with(|| provider.name_id_format.clone());
        } else {
            let document = provider_metadata::read(state, source, Utc::now())
                .await
                .map_err(metadata_unusable)?;
            name_id_format
                .get_or_insert_with(|| document.parsed.preferred_name_id_format().to_string());
            entity_id = validate_entity_id(&document.parsed.entity_id).map_err(invalid)?;
            sso_url = document.update.sso_url;
            x509_certs_pem = document.update.x509_certs_pem;
            valid_until = document.update.valid_until;
            refresh_at = Some(document.update.refresh_at);
            signed = document.update.signed;
        }
        if input
            .entity_id
            .is_some_and(|expected| expected.trim() != entity_id)
        {
            return Err(bad_request(format!(
                "the metadata at metadataUrl describes {entity_id}, not entityId"
            )));
        }
    } else {
        let parsed = metadata_xml
            .map(|xml| parse_idp_metadata(&xml))
            .transpose()
            .map_err(invalid)?;
        let missing = |field: &str| {
            bad_request(format!(
                "{field} is required (or provide metadataUrl or metadataXml)"
            ))
        };
        let raw = input
            .entity_id
            .or_else(|| parsed.as_ref().map(|m| m.entity_id.clone()))
            .ok_or_else(|| missing("entityId"))?;
        entity_id = validate_entity_id(&raw).map_err(invalid)?;
        let raw = input
            .sso_url
            .or_else(|| {
                parsed
                    .as_ref()
                    .and_then(|m| m.preferred_sso_url().map(str::to_string))
            })
            .ok_or_else(|| missing("ssoUrl"))?;
        sso_url = validate_http_url("ssoUrl", &raw).map_err(invalid)?;
        let raw = input
            .x509_certs_pem
            .or_else(|| parsed.as_ref().map(|m| m.x509_certs_pem.clone()))
            .ok_or_else(|| missing("x509CertsPem"))?;
        x509_certs_pem = validate_signing_certs(&raw).map_err(invalid)?;
        if let Some(parsed) = &parsed {
            name_id_format.get_or_insert_with(|| parsed.preferred_name_id_format().to_string());
        }
        valid_until = None;
        refresh_at = None;
        signed = false;
    }

    let group_mappings: Vec<GroupMapping> = input
        .group_mappings
        .into_iter()
        .map(|m| GroupMapping {
            value: m.value,
            group_id: m.group_id,
        })
        .collect();
    let checked = existing.map_or(&[][..], |p| &p.settings.group_mappings);
    group_sync::check_mappings(state, org_id, &group_mappings, checked).await?;
    let name_id_format = name_id_format.unwrap_or_else(|| NAMEID_FORMAT_EMAIL.to_string());
    let attribute = given(input.principal_attribute);
    let principal = principal_of(input.principal_type, attribute, &name_id_format)?;
    Ok(UpdateSamlIdentityProvider {
        display_name,
        entity_id,
        sso_url,
        x509_certs_pem,
        name_id_format,
        want_assertions_signed: input.want_assertions_signed,
        enabled: input.enabled,
        jit_provisioning: input.jit_provisioning,
        settings: SamlProviderSettings {
            link_by_email: input.link_by_email,
            allow_idp_initiated: input.allow_idp_initiated,
            group_mappings,
            metadata: source,
            principal,
            sync_mode: input.sync_mode,
        },
        metadata_valid_until: valid_until,
        metadata_refresh_at: refresh_at,
        metadata_signed: signed,
    })
}

/// The provider `input` describes, to create in `org_id`.
pub(crate) async fn new_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    alias: &str,
    input: ProviderInput,
) -> Result<NewSamlIdentityProvider, ApiError> {
    let alias = validate_alias(alias).map_err(|e| bad_request(e.to_string()))?;
    let fields = prepare(state, org_id, input, None).await?;
    Ok(NewSamlIdentityProvider {
        org_id,
        alias,
        display_name: fields.display_name,
        entity_id: fields.entity_id,
        sso_url: fields.sso_url,
        x509_certs_pem: fields.x509_certs_pem,
        name_id_format: fields.name_id_format,
        want_assertions_signed: fields.want_assertions_signed,
        enabled: fields.enabled,
        jit_provisioning: fields.jit_provisioning,
        settings: fields.settings,
        metadata_valid_until: fields.metadata_valid_until,
        metadata_refresh_at: fields.metadata_refresh_at,
        metadata_signed: fields.metadata_signed,
    })
}

/// Update `existing` in `org_id` with `input`.
pub(crate) async fn update_provider(
    state: &HekatekeyState,
    org_id: Uuid,
    existing: &SamlIdentityProvider,
    input: ProviderInput,
) -> Result<SamlIdentityProvider, ApiError> {
    let fields = prepare(state, org_id, input, Some(existing)).await?;
    state
        .saml
        .store
        .update_provider(existing, &fields)
        .await
        .map_err(|e| internal_error("updating SAML provider", e))?
        .ok_or_else(changed_meanwhile)
}

/// What the audit log keeps of a provider: what decides who signs in.
pub(crate) fn audited(provider: &SamlIdentityProvider) -> serde_json::Value {
    let settings = &provider.settings;
    let certificates: Vec<String> = provider
        .x509_certs_pem
        .iter()
        .filter_map(|pem| certificate_fingerprint(pem).ok())
        .collect();
    let (principal_type, principal_attribute) = principal_parts(&settings.principal);
    json!({
        "providerId": provider.id,
        "alias": provider.alias,
        "principalType": principal_type,
        "principalAttribute": principal_attribute,
        "enabled": provider.enabled,
        "entityId": provider.entity_id,
        "ssoUrl": provider.sso_url,
        "certificateSha256": certificates,
        "wantAssertionsSigned": provider.want_assertions_signed,
        "metadataUrl": settings.metadata.as_ref().map(|m| &m.url),
        "jitProvisioning": provider.jit_provisioning,
        "linkByEmail": settings.link_by_email,
        "allowIdpInitiated": settings.allow_idp_initiated,
        "groupMappings": settings.group_mappings.iter().map(|m| {
            json!({ "value": m.value, "groupId": m.group_id })
        }).collect::<Vec<_>>(),
    })
}

/// Somebody else saved the provider between our reading and writing it.
fn changed_meanwhile() -> ApiError {
    ApiError::new(
        StatusCode::CONFLICT,
        "the provider was changed meanwhile; read it and try again",
    )
}

// ── Routes: SAML Identity Providers ──────────────────────────────────────

/// List upstream SAML 2.0 Identity Providers configured for the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/providers",
    tag = "saml",
    responses(
        (status = 200, description = "Configured SAML IdPs", body = [SamlProviderView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn list_saml_providers(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SamlProviderView>>, ApiError> {
    require_saml_manager(&user)?;
    let providers = state
        .saml
        .store
        .list_providers(user.org_id)
        .await
        .map_err(|e| internal_error("listing SAML providers", e))?;
    Ok(Json(providers.into_iter().map(Into::into).collect()))
}

/// Register a new upstream SAML 2.0 Identity Provider for the current organization.
#[utoipa::path(
    post,
    path = "/organizations/current/saml/providers",
    tag = "saml",
    request_body = CreateSamlProviderRequest,
    responses(
        (status = 201, description = "Created SAML IdP", body = SamlProviderView),
        (status = 400, description = "Invalid configuration or metadata XML", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn create_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Json(body): Json<CreateSamlProviderRequest>,
) -> Result<(StatusCode, Json<SamlProviderView>), ApiError> {
    require_saml_manager(&user)?;
    let alias = body.alias;
    let input = ProviderInput {
        display_name: body.display_name,
        metadata_xml: body.metadata_xml,
        entity_id: body.entity_id,
        sso_url: body.sso_url,
        x509_certs_pem: body.x509_certs_pem,
        name_id_format: body.name_id_format,
        want_assertions_signed: body.want_assertions_signed,
        enabled: body.enabled,
        jit_provisioning: body.jit_provisioning,
        link_by_email: body.link_by_email,
        allow_idp_initiated: body.allow_idp_initiated,
        group_mappings: body.group_mappings,
        principal_type: body.principal_type,
        principal_attribute: body.principal_attribute,
        metadata_url: body.metadata_url,
        metadata_certificate_pem: body.metadata_certificate_pem,
        sync_mode: SyncMode::Import,
    };
    let provider = new_provider(&state, user.org_id, &alias, input).await?;
    let created = state
        .saml
        .store
        .create_provider(&provider)
        .await
        .map_err(|e| {
            if e.status_code() == 400 {
                bad_request(e.to_string())
            } else {
                internal_error("creating SAML provider", e)
            }
        })?;

    audit_saml(
        &state,
        AuditEventType::SamlProviderCreated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        audited(&created),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created.into())))
}

/// Get one upstream SAML 2.0 Identity Provider of the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/providers/{provider_id}",
    tag = "saml",
    params(("provider_id" = Uuid, Path, description = "SAML IdP id")),
    responses(
        (status = 200, description = "SAML IdP", body = SamlProviderView),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn get_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(provider_id): Path<Uuid>,
) -> Result<Json<SamlProviderView>, ApiError> {
    require_saml_manager(&user)?;
    Ok(Json(find(&state, user.org_id, provider_id).await?.into()))
}

async fn find(
    state: &HekatekeyState,
    org_id: Uuid,
    provider_id: Uuid,
) -> Result<SamlIdentityProvider, ApiError> {
    state
        .saml
        .store
        .get_provider(org_id, provider_id)
        .await
        .map_err(|e| internal_error("loading SAML provider", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML provider not found"))
}

/// Read the provider's metadata URL now and take what it says.
///
/// Unlike when it is due, new certificates need no signature by a known one:
/// the administrator who asks vouches for them. With `metadataCertificatePem`
/// the document must be signed by it all the same.
#[utoipa::path(
    post,
    path = "/organizations/current/saml/providers/{provider_id}/metadata",
    tag = "saml",
    params(("provider_id" = Uuid, Path, description = "SAML IdP id")),
    responses(
        (status = 200, description = "The SAML IdP with what its metadata says now", body = SamlProviderView),
        (status = 400, description = "No metadata URL, or its document cannot be used", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
        (status = 409, description = "The provider was changed meanwhile", body = ErrorResponse),
    )
)]
pub async fn refresh_saml_provider_metadata(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(provider_id): Path<Uuid>,
) -> Result<Json<SamlProviderView>, ApiError> {
    require_saml_manager(&user)?;
    let provider = find(&state, user.org_id, provider_id).await?;
    let source = provider
        .settings
        .metadata
        .as_ref()
        .ok_or_else(|| bad_request("this provider has no metadataUrl"))?;
    let (updated, _) = provider_metadata::refresh(&state, &provider, source, true)
        .await?
        .map_err(metadata_unusable)?
        .ok_or_else(changed_meanwhile)?;
    let mut details = audited(&updated);
    // Whoever asked vouched for the keys in it.
    details["source"] = json!("metadata");
    details["vouched"] = json!(true);
    audit_saml(
        &state,
        AuditEventType::SamlProviderUpdated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        details,
    )
    .await;
    Ok(Json(updated.into()))
}

/// Update an upstream SAML 2.0 Identity Provider of the current organization.
#[utoipa::path(
    put,
    path = "/organizations/current/saml/providers/{provider_id}",
    tag = "saml",
    params(("provider_id" = Uuid, Path, description = "SAML IdP id")),
    request_body = UpdateSamlProviderRequest,
    responses(
        (status = 200, description = "Updated SAML IdP", body = SamlProviderView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
        (status = 409, description = "The provider was changed meanwhile", body = ErrorResponse),
    )
)]
pub async fn update_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(provider_id): Path<Uuid>,
    Json(body): Json<UpdateSamlProviderRequest>,
) -> Result<Json<SamlProviderView>, ApiError> {
    require_saml_manager(&user)?;
    let existing = find(&state, user.org_id, provider_id).await?;
    let input = ProviderInput {
        display_name: body.display_name,
        metadata_xml: body.metadata_xml,
        entity_id: body.entity_id,
        sso_url: body.sso_url,
        x509_certs_pem: body.x509_certs_pem,
        name_id_format: body.name_id_format,
        want_assertions_signed: body.want_assertions_signed,
        enabled: body.enabled,
        jit_provisioning: body.jit_provisioning,
        link_by_email: body.link_by_email,
        allow_idp_initiated: body.allow_idp_initiated,
        group_mappings: body.group_mappings,
        principal_type: body.principal_type,
        principal_attribute: body.principal_attribute,
        metadata_url: body.metadata_url,
        metadata_certificate_pem: body.metadata_certificate_pem,
        sync_mode: existing.settings.sync_mode,
    };
    let fields = prepare(&state, user.org_id, input, Some(&existing)).await?;
    let updated = state
        .saml
        .store
        .update_provider(&existing, &fields)
        .await
        .map_err(|e| internal_error("updating SAML provider", e))?
        .ok_or_else(changed_meanwhile)?;

    audit_saml(
        &state,
        AuditEventType::SamlProviderUpdated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        audited(&updated),
    )
    .await;

    Ok(Json(updated.into()))
}

/// Delete an upstream SAML 2.0 Identity Provider of the current organization.
#[utoipa::path(
    delete,
    path = "/organizations/current/saml/providers/{provider_id}",
    tag = "saml",
    params(("provider_id" = Uuid, Path, description = "SAML IdP id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn delete_saml_provider(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(provider_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_saml_manager(&user)?;
    let deleted = state
        .saml
        .store
        .delete_provider(user.org_id, provider_id)
        .await
        .map_err(|e| internal_error("deleting SAML provider", e))?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "SAML provider not found",
        ));
    }

    audit_saml(
        &state,
        AuditEventType::SamlProviderDeleted,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({ "providerId": provider_id }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

// ── Routes: SAML Service Provider Clients (IdP mode) ─────────────────────

struct ValidatedSpFields {
    entity_id: String,
    acs_url: String,
    slo_url: Option<String>,
    sp_x509_cert_pem: Option<String>,
    name_id_format: String,
}

fn validate_sp_fields(
    entity_id: &str,
    acs_url: &str,
    slo_url: Option<&str>,
    sp_x509_cert_pem: Option<&str>,
    name_id_format: Option<&str>,
    sign_response: bool,
    sign_assertion: bool,
) -> Result<ValidatedSpFields, ApiError> {
    if !sign_response && !sign_assertion {
        return Err(bad_request(
            "at least one of signResponse or signAssertion must be true",
        ));
    }
    let entity_id = validate_entity_id(entity_id).map_err(|e| bad_request(e.to_string()))?;
    let acs_url = validate_http_url("acsUrl", acs_url).map_err(|e| bad_request(e.to_string()))?;
    let slo_url = match slo_url.map(str::trim).filter(|s| !s.is_empty()) {
        Some(u) => Some(validate_http_url("sloUrl", u).map_err(|e| bad_request(e.to_string()))?),
        None => None,
    };
    let sp_x509_cert_pem = match sp_x509_cert_pem.map(str::trim).filter(|s| !s.is_empty()) {
        Some(c) => Some(validate_x509_cert_pem(c).map_err(|e| bad_request(e.to_string()))?),
        None => None,
    };
    let name_id_format = name_id_format
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(NAMEID_FORMAT_EMAIL)
        .to_string();
    if !name_id::FORMATS.contains(&name_id_format.as_str()) {
        return Err(bad_request(format!(
            "nameIdFormat must be one of {}",
            name_id::FORMATS.join(", ")
        )));
    }
    Ok(ValidatedSpFields {
        entity_id,
        acs_url,
        slo_url,
        sp_x509_cert_pem,
        name_id_format,
    })
}

/// List downstream SAML 2.0 Service Provider clients registered for the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/clients",
    tag = "saml",
    responses(
        (status = 200, description = "Registered SAML SP clients", body = [SamlClientView]),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn list_saml_clients(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<Vec<SamlClientView>>, ApiError> {
    require_saml_manager(&user)?;
    let clients = state
        .saml
        .store
        .list_service_providers(user.org_id)
        .await
        .map_err(|e| internal_error("listing SAML clients", e))?;
    Ok(Json(clients.into_iter().map(Into::into).collect()))
}

/// Register a downstream SAML 2.0 Service Provider client for the current organization.
#[utoipa::path(
    post,
    path = "/organizations/current/saml/clients",
    tag = "saml",
    request_body = CreateSamlClientRequest,
    responses(
        (status = 201, description = "Created SAML SP client", body = SamlClientView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
    )
)]
pub async fn create_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Json(body): Json<CreateSamlClientRequest>,
) -> Result<(StatusCode, Json<SamlClientView>), ApiError> {
    require_saml_manager(&user)?;
    let validated = validate_sp_fields(
        &body.entity_id,
        &body.acs_url,
        body.slo_url.as_deref(),
        body.sp_x509_cert_pem.as_deref(),
        body.name_id_format.as_deref(),
        body.sign_response,
        body.sign_assertion,
    )?;

    let created = state
        .saml
        .store
        .create_service_provider(&NewSamlServiceProvider {
            org_id: user.org_id,
            entity_id: validated.entity_id,
            acs_url: validated.acs_url,
            slo_url: validated.slo_url,
            sp_x509_cert_pem: validated.sp_x509_cert_pem,
            sign_response: body.sign_response,
            sign_assertion: body.sign_assertion,
            name_id_format: validated.name_id_format,
            enabled: body.enabled,
            settings: SamlClientSettings::default(),
        })
        .await
        .map_err(|e| {
            if e.status_code() == 400 {
                bad_request(e.to_string())
            } else {
                internal_error("creating SAML client", e)
            }
        })?;

    audit_saml(
        &state,
        AuditEventType::SamlClientCreated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({
            "clientId": super::sign_in::client_id(created.id),
            "entityId": created.entity_id,
            "acsUrl": created.acs_url,
        }),
    )
    .await;

    Ok((StatusCode::CREATED, Json(created.into())))
}

/// Get one downstream SAML 2.0 Service Provider client of the current organization.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/clients/{client_id}",
    tag = "saml",
    params(("client_id" = Uuid, Path, description = "SAML SP client id")),
    responses(
        (status = 200, description = "SAML SP client", body = SamlClientView),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn get_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    Path(client_id): Path<Uuid>,
) -> Result<Json<SamlClientView>, ApiError> {
    require_saml_manager(&user)?;
    let client = state
        .saml
        .store
        .get_service_provider(user.org_id, client_id)
        .await
        .map_err(|e| internal_error("loading SAML client", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML client not found"))?;
    Ok(Json(client.into()))
}

/// Update a downstream SAML 2.0 Service Provider client of the current organization.
#[utoipa::path(
    put,
    path = "/organizations/current/saml/clients/{client_id}",
    tag = "saml",
    params(("client_id" = Uuid, Path, description = "SAML SP client id")),
    request_body = UpdateSamlClientRequest,
    responses(
        (status = 200, description = "Updated SAML SP client", body = SamlClientView),
        (status = 400, description = "Invalid configuration", body = ErrorResponse),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn update_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(client_id): Path<Uuid>,
    Json(body): Json<UpdateSamlClientRequest>,
) -> Result<Json<SamlClientView>, ApiError> {
    require_saml_manager(&user)?;
    let validated = validate_sp_fields(
        &body.entity_id,
        &body.acs_url,
        body.slo_url.as_deref(),
        body.sp_x509_cert_pem.as_deref(),
        body.name_id_format.as_deref(),
        body.sign_response,
        body.sign_assertion,
    )?;

    let current = state
        .saml
        .store
        .get_service_provider(user.org_id, client_id)
        .await
        .map_err(|e| internal_error("loading SAML client", e))?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML client not found"))?;
    // The URLs are now what was given, not Keycloak's fallbacks.
    let settings = SamlClientSettings {
        acs_is_fallback: false,
        slo_is_fallback: false,
        ..current.settings
    };
    let updated = state
        .saml
        .store
        .update_service_provider(
            user.org_id,
            client_id,
            &UpdateSamlServiceProvider {
                entity_id: validated.entity_id,
                acs_url: validated.acs_url,
                slo_url: validated.slo_url,
                sp_x509_cert_pem: validated.sp_x509_cert_pem,
                sign_response: body.sign_response,
                sign_assertion: body.sign_assertion,
                name_id_format: validated.name_id_format,
                enabled: body.enabled,
                settings,
            },
        )
        .await
        .map_err(|e| {
            if e.status_code() == 400 {
                bad_request(e.to_string())
            } else {
                internal_error("updating SAML client", e)
            }
        })?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "SAML client not found"))?;

    audit_saml(
        &state,
        AuditEventType::SamlClientUpdated,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({
            "clientId": super::sign_in::client_id(updated.id),
            "entityId": updated.entity_id,
        }),
    )
    .await;

    Ok(Json(updated.into()))
}

/// Delete a downstream SAML 2.0 Service Provider client of the current organization.
#[utoipa::path(
    delete,
    path = "/organizations/current/saml/clients/{client_id}",
    tag = "saml",
    params(("client_id" = Uuid, Path, description = "SAML SP client id")),
    responses(
        (status = 204, description = "Deleted"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "Not found", body = ErrorResponse),
    )
)]
pub async fn delete_saml_client(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
    Path(client_id): Path<Uuid>,
) -> Result<StatusCode, ApiError> {
    require_saml_manager(&user)?;
    let deleted = state
        .saml
        .store
        .delete_service_provider(user.org_id, client_id)
        .await
        .map_err(|e| internal_error("deleting SAML client", e))?;
    if !deleted {
        return Err(ApiError::new(
            StatusCode::NOT_FOUND,
            "SAML client not found",
        ));
    }

    audit_saml(
        &state,
        AuditEventType::SamlClientDeleted,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        json!({ "clientId": super::sign_in::client_id(client_id) }),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

// ── Routes: the organization's own signing key ───────────────────────────

/// The key an organization signs SAML with instead of the deployment's.
#[derive(Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct OwnSamlSigningKeyView {
    pub kid: String,
    /// The certificate Service Providers trust.
    pub certificate_pem: String,
    pub created_at: DateTime<Utc>,
}

/// The signing key the organization brought from Keycloak, which its Service
/// Providers already trust. Never private material.
#[utoipa::path(
    get,
    path = "/organizations/current/saml/signing-key",
    tag = "saml",
    responses(
        (status = 200, description = "The organization's own key", body = OwnSamlSigningKeyView),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "The deployment's key signs", body = ErrorResponse),
    )
)]
pub async fn get_own_saml_signing_key(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
) -> Result<Json<OwnSamlSigningKeyView>, ApiError> {
    require_saml_manager(&user)?;
    let (key, _) = state
        .saml
        .store
        .realm_saml_key(user.org_id)
        .await
        .map_err(|e| internal_error("loading the realm's SAML signing key", e))?
        .ok_or_else(no_own_key)?;
    Ok(Json(OwnSamlSigningKeyView {
        kid: key.kid,
        certificate_pem: key.certificate_pem,
        created_at: key.created_at,
    }))
}

/// Give up the organization's own key and destroy it: the deployment's signs
/// from now on. Its certificates are in the metadata beforehand, for Service
/// Providers to learn.
#[utoipa::path(
    delete,
    path = "/organizations/current/saml/signing-key",
    tag = "saml",
    responses(
        (status = 204, description = "The deployment's key signs"),
        (status = 403, description = "Not an owner or admin", body = ErrorResponse),
        (status = 404, description = "The deployment's key signs already", body = ErrorResponse),
    )
)]
pub async fn delete_own_saml_signing_key(
    State(state): State<HekatekeyState>,
    user: CurrentUser,
    ctx: ClientContext,
) -> Result<StatusCode, ApiError> {
    require_saml_manager(&user)?;
    let (key, _) = state
        .saml
        .store
        .realm_saml_key(user.org_id)
        .await
        .map_err(|e| internal_error("loading the realm's SAML signing key", e))?
        .ok_or_else(no_own_key)?;
    state
        .saml
        .store
        .delete_realm_saml_key(user.org_id)
        .await
        .map_err(|e| internal_error("deleting the realm's SAML signing key", e))?;
    let event = AuditEventType::SamlSigningKeyRetired;
    let metadata = json!({ "kid": key.kid });
    audit_saml(
        &state,
        event,
        user.org_id,
        Some(user.user_id),
        None,
        &ctx,
        metadata,
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

fn no_own_key() -> ApiError {
    ApiError::new(
        StatusCode::NOT_FOUND,
        "the organization has no SAML signing key of its own",
    )
}
