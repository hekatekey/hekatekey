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
//! absent is sent back on `PUT`, unless the token endpoint or the client id
//! changes, matching Keycloak's behavior).

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::Json;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::broker::{
    IdentityProvider, NewIdentityProvider, ProviderPreset, UpdateIdentityProvider,
};
use hekatekey_identity::keycloak_contents::{unmapped, Unmapped};
use hekatekey_identity::keycloak_representation::string;
use hekatekey_identity::saml::keycloak::certificate;
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use hekatekey_identity::saml::{NewSamlIdentityProvider, SamlIdentityProvider};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::{
    created, db, log_without_effect, typed, without_effect, Admin, KcError, KcResult, Kind,
};
use crate::auth::login_hardening::{self, ClientContext};
use crate::broker::{prepare_provider, PreparedProvider, ProviderInput};
use crate::saml::admin as saml;
use crate::HekatekeyState;

/// What Keycloak shows in place of a stored secret.
pub(super) const MASKED_SECRET: &str = "**********";

fn keycloak_provider_id(preset: ProviderPreset) -> &'static str {
    match preset {
        ProviderPreset::Google => "google",
        ProviderPreset::Github => "github",
        ProviderPreset::Microsoft => "microsoft",
        ProviderPreset::Apple => "apple",
        ProviderPreset::GenericOidc => "oidc",
    }
}

fn representation(p: &IdentityProvider) -> Value {
    let mut config = Map::new();
    config.insert("issuer".into(), json!(p.issuer_url));
    config.insert("authorizationUrl".into(), json!(p.authorization_endpoint));
    config.insert("tokenUrl".into(), json!(p.token_endpoint));
    if let Some(jwks) = &p.jwks_uri {
        config.insert("jwksUrl".into(), json!(jwks));
        config.insert("useJwksUrl".into(), json!("true"));
    }
    if let Some(userinfo) = &p.userinfo_endpoint {
        config.insert("userInfoUrl".into(), json!(userinfo));
    }
    config.insert("clientId".into(), json!(p.client_id));
    if p.encrypted_client_secret.is_some() {
        config.insert("clientSecret".into(), json!(MASKED_SECRET));
    }
    config.insert("defaultScope".into(), json!(p.scopes.join(" ")));
    config.insert(
        "jitProvisioning".into(),
        json!(if p.jit_provisioning { "true" } else { "false" }),
    );
    config.insert(
        "linkByVerifiedEmail".into(),
        json!(if p.link_by_verified_email {
            "true"
        } else {
            "false"
        }),
    );

    json!({
        "alias": p.alias,
        "displayName": p.display_name,
        "internalId": p.id.to_string(),
        "providerId": keycloak_provider_id(p.provider_preset),
        "enabled": p.enabled,
        "trustEmail": p.link_by_verified_email,
        "storeToken": false,
        "addReadTokenRoleOnCreate": false,
        "authenticateByDefault": false,
        "linkOnly": !p.jit_provisioning,
        "firstBrokerLoginFlowAlias": "first broker login",
        "config": Value::Object(config),
    })
}

fn cfg_str(config: &Map<String, Value>, key: &str) -> Option<String> {
    config
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn cfg_bool(config: &Map<String, Value>, key: &str) -> Option<bool> {
    config.get(key).and_then(|v| match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

fn parse_kc_input(
    body: &Map<String, Value>,
    alias_override: Option<&str>,
    existing: Option<&IdentityProvider>,
) -> KcResult<ProviderInput> {
    let alias = alias_override
        .map(str::to_string)
        .or_else(|| {
            body.get("alias")
                .and_then(Value::as_str)
                .map(str::to_string)
        })
        .ok_or_else(|| KcError::bad_request("`alias` is required"))?;

    let provider_id_raw = body
        .get("providerId")
        .and_then(Value::as_str)
        .or_else(|| existing.map(|p| keycloak_provider_id(p.provider_preset)))
        .unwrap_or("oidc");
    let preset = ProviderPreset::parse(provider_id_raw).ok_or_else(|| {
        KcError::bad_request(format!("unsupported providerId {provider_id_raw:?}"))
    })?;

    let config = body
        .get("config")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();

    let display_name = body
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| existing.map(|p| p.display_name.clone()));

    let client_id = cfg_str(&config, "clientId")
        .or_else(|| existing.map(|p| p.client_id.clone()))
        .ok_or_else(|| KcError::bad_request("`config.clientId` is required"))?;

    let client_secret = match config.get("clientSecret").and_then(Value::as_str) {
        None => None,
        Some(MASKED_SECRET) => None, // Keep existing sealed secret unchanged.
        Some(other) => Some(other.to_string()),
    };

    let scopes = cfg_str(&config, "defaultScope")
        .map(|s| s.split_whitespace().map(str::to_string).collect::<Vec<_>>())
        .or_else(|| existing.map(|p| p.scopes.clone()));

    let enabled = body
        .get("enabled")
        .and_then(Value::as_bool)
        .or_else(|| existing.map(|p| p.enabled))
        .unwrap_or(true);

    let link_only = body.get("linkOnly").and_then(Value::as_bool);
    let jit_provisioning = cfg_bool(&config, "jitProvisioning")
        .or_else(|| link_only.map(|lo| !lo))
        .or_else(|| existing.map(|p| p.jit_provisioning))
        .unwrap_or(true);

    let link_by_verified_email = cfg_bool(&config, "linkByVerifiedEmail")
        .or_else(|| body.get("trustEmail").and_then(Value::as_bool))
        .or_else(|| existing.map(|p| p.link_by_verified_email))
        .unwrap_or(false);

    let discover = cfg_bool(&config, "discover").unwrap_or(false);

    Ok(ProviderInput {
        alias,
        display_name,
        preset,
        issuer_url: cfg_str(&config, "issuer").or_else(|| existing.map(|p| p.issuer_url.clone())),
        authorization_endpoint: cfg_str(&config, "authorizationUrl")
            .or_else(|| existing.map(|p| p.authorization_endpoint.clone())),
        token_endpoint: cfg_str(&config, "tokenUrl")
            .or_else(|| existing.map(|p| p.token_endpoint.clone())),
        jwks_uri: cfg_str(&config, "jwksUrl").or_else(|| existing.and_then(|p| p.jwks_uri.clone())),
        userinfo_endpoint: cfg_str(&config, "userInfoUrl")
            .or_else(|| existing.and_then(|p| p.userinfo_endpoint.clone())),
        client_id,
        client_secret,
        scopes,
        enabled,
        jit_provisioning,
        link_by_verified_email,
        discover,
    })
}

/// A provider of either protocol, ready to be created.
pub(super) enum NewProvider {
    Oidc(Box<NewIdentityProvider>),
    Saml(Box<NewSamlIdentityProvider>),
}

impl NewProvider {
    fn alias(&self) -> &str {
        match self {
            NewProvider::Oidc(provider) => &provider.alias,
            NewProvider::Saml(provider) => &provider.alias,
        }
    }
}

/// The provider an IdentityProviderRepresentation describes, for `org_id`,
/// its secret sealed.
pub(super) async fn prepare(
    state: &HekatekeyState,
    org_id: Uuid,
    body: &Map<String, Value>,
) -> KcResult<NewProvider> {
    if body.get("providerId").and_then(Value::as_str) == Some(SAML) {
        let alias = body.get("alias").and_then(Value::as_str);
        let alias = alias.ok_or_else(|| KcError::bad_request("`alias` is required"))?;
        let provider = saml::new_provider(state, org_id, alias, saml_input(alias, body)?).await?;
        return Ok(NewProvider::Saml(Box::new(provider)));
    }
    let input = parse_kc_input(body, None, None)?;
    let id = Uuid::now_v7();
    let prepared = prepare_provider(state, org_id, id, input, None).await?;
    Ok(NewProvider::Oidc(Box::new(NewIdentityProvider {
        id,
        org_id,
        alias: prepared.alias,
        display_name: prepared.display_name,
        provider_preset: prepared.preset,
        issuer_url: prepared.issuer_url,
        authorization_endpoint: prepared.authorization_endpoint,
        token_endpoint: prepared.token_endpoint,
        jwks_uri: prepared.jwks_uri,
        userinfo_endpoint: prepared.userinfo_endpoint,
        client_id: prepared.client_id,
        encrypted_client_secret: prepared.encrypted_client_secret,
        scopes: prepared.scopes,
        enabled: prepared.enabled,
        jit_provisioning: prepared.jit_provisioning,
        link_by_verified_email: prepared.link_by_verified_email,
    })))
}

/// Keycloak's `providerId` of a SAML provider.
const SAML: &str = "saml";

/// A SAML provider as its own API takes it. `trustEmail` does not link
/// members by email: SAML does not say whether an email was verified.
fn saml_input(alias: &str, body: &Map<String, Value>) -> KcResult<saml::ProviderInput> {
    let empty = Map::new();
    let config = body.get("config").and_then(Value::as_object);
    let config = config.unwrap_or(&empty);
    let follows = cfg_bool(config, "useMetadataDescriptorUrl") == Some(true);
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
        want_assertions_signed: cfg_bool(config, "wantAssertionsSigned") == Some(true),
        enabled: flag("enabled") != Some(false),
        jit_provisioning: flag("linkOnly") != Some(true),
        link_by_email: false,
        allow_idp_initiated: false,
        group_mappings: Vec::new(),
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
/// included. So a caller with less than the whole realm may not add one, nor
/// change who answers for an existing one or have it link members by email.
fn check_trust(admin: &Admin, before: &IdentityProvider, after: &PreparedProvider) -> KcResult<()> {
    let links = after.link_by_verified_email && !before.link_by_verified_email;
    let moved = before.provider_preset != after.preset
        || before.issuer_url != after.issuer_url
        || before.authorization_endpoint != after.authorization_endpoint
        || before.token_endpoint != after.token_endpoint
        || before.jwks_uri != after.jwks_uri
        || before.userinfo_endpoint != after.userinfo_endpoint
        || before.client_id != after.client_id;
    if links || moved {
        admin.check_everything()?;
    }
    Ok(())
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
    let body = typed(Kind::Provider, body)?;
    // An identity provider signs in whoever it vouches for.
    admin.check_everything()?;
    let saml = body.get("providerId").and_then(Value::as_str) == Some(SAML);
    let Unmapped {
        unsupported,
        left_out,
    } = unmapped(&body);
    if saml && !unsupported.is_empty() {
        let message = format!("not supported: {}", unsupported.join("; "));
        return Err(KcError::not_implemented(message));
    }
    // An OpenID Connect provider is made without them, and says so.
    let unread: Vec<String> = unsupported.into_iter().chain(left_out).collect();
    let provider = prepare(&state, realm.org_id, &body).await?;
    let taken = provider.alias().to_string();
    if crate::broker::alias_taken(&state, realm.org_id, &taken).await? {
        return Err(KcError::conflict(format!(
            "Identity Provider {taken} already exists."
        )));
    }
    let path = format!(
        "/admin/realms/{}/identity-provider/instances/{taken}",
        realm.name
    );
    let created_idp = match provider {
        NewProvider::Oidc(provider) => state.storage.identity_providers.create(*provider).await?,
        NewProvider::Saml(provider) => {
            let made = state.saml.store.create_provider(&provider).await?;
            let event = AuditEventType::SamlProviderCreated;
            let mut told = saml::audited(&made);
            told["leftOut"] = json!(unread);
            admin.audit(&state, realm.org_id, event, None, told).await;
            log_without_effect("identity provider", &taken, &unread);
            return Ok(without_effect(created(&state, &path).await, &unread));
        }
    };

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

    log_without_effect("identity provider", &taken, &unread);
    Ok(without_effect(created(&state, &path).await, &unread))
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
) -> KcResult<StatusCode> {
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
    let body = typed(Kind::Provider, body)?;
    let input = parse_kc_input(&body, Some(&existing.alias), Some(&existing))?;
    let prepared =
        prepare_provider(&state, realm.org_id, existing.id, input, Some(&existing)).await?;
    check_trust(&admin, &existing, &prepared)?;

    let updated = state
        .storage
        .identity_providers
        .update(
            realm.org_id,
            &alias,
            UpdateIdentityProvider {
                display_name: prepared.display_name,
                provider_preset: prepared.preset,
                issuer_url: prepared.issuer_url,
                authorization_endpoint: prepared.authorization_endpoint,
                token_endpoint: prepared.token_endpoint,
                jwks_uri: prepared.jwks_uri,
                userinfo_endpoint: prepared.userinfo_endpoint,
                client_id: prepared.client_id,
                encrypted_client_secret: prepared.encrypted_client_secret,
                scopes: prepared.scopes,
                enabled: prepared.enabled,
                jit_provisioning: prepared.jit_provisioning,
                link_by_verified_email: prepared.link_by_verified_email,
            },
        )
        .await?;

    let mut event = client_ctx
        .event(AuditEventType::IdentityProviderUpdated)
        .org(realm.org_id)
        .metadata(json!({
            "providerId": updated.id,
            "alias": updated.alias,
            "enabled": updated.enabled,
        }));
    if let crate::Principal::User { user_id, .. } = admin.principal {
        event = event.actor_user(user_id);
    }
    login_hardening::record(&state, event).await;

    Ok(StatusCode::NO_CONTENT)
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
