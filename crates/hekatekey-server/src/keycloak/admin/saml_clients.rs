//! The realm's SAML clients: the organization's Service Providers
//! ([`crate::saml`]) as Keycloak ClientRepresentations with
//! `protocol: saml`, served by the same routes as the OAuth clients
//! ([`super::clients`]).
//!
//! What each attribute means is [`hekatekey_identity::saml::keycloak`]'s. A
//! setting this server does not apply is refused.
//!
//! The rest of the API names a SAML client `saml:<id>`, as an OAuth client
//! is named by its Hekatekey id: its roles belong to that, and its
//! representation id is derived from it.

use axum::extract::{FromRequest, Multipart, Path, Request, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::Utc;
use hekatekey_identity::audit::AuditEventType;
use hekatekey_identity::keycloak_storage::MapperContainer;
use hekatekey_identity::oauth_client::{ClientMetadata, ClientSource, OAuthClient};
use hekatekey_identity::protocol_mapper::ProtocolMapper;
use hekatekey_identity::saml::keycloak::{self as rules, SIGNING_CERTIFICATE};
use hekatekey_identity::saml::keys::generate_saml_signing_key;
use hekatekey_identity::saml::models::{
    AssertionAttributes, NewSamlServiceProvider, SamlServiceProvider, UpdateSamlServiceProvider,
};
use hekatekey_identity::saml::xmldsig::cert_pem_to_base64_body;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::clients::{actor, client_uuid, org_clients};
use super::{mappers, Admin, KcError, KcResult, Realm};
use crate::auth::login_hardening::ClientContext;
use crate::clients::registration::audit;
use crate::saml::sign_in::client_id;
use crate::HekatekeyState;

/// The prefix of a certificate's attributes, and so of its routes.
const SIGNING: &str = "saml.signing";
const MAX_CERTIFICATE_BYTES: usize = 64 * 1024;

pub(super) async fn all(
    state: &HekatekeyState,
    realm: &Realm,
) -> KcResult<Vec<SamlServiceProvider>> {
    let store = &state.saml.store;
    Ok(store.list_service_providers(realm.org_id).await?)
}

/// The SAML client whose representation id is `raw`.
pub(super) async fn find(
    state: &HekatekeyState,
    realm: &Realm,
    raw: &str,
) -> KcResult<Option<SamlServiceProvider>> {
    let Ok(id) = Uuid::parse_str(raw) else {
        return Ok(None);
    };
    Ok(all(state, realm)
        .await?
        .into_iter()
        .find(|sp| client_uuid(&client_id(sp.id)) == id))
}

/// `sp` for the parts of the API that take any client: a holder of roles
/// that can do nothing by itself.
pub(super) fn as_client(sp: &SamlServiceProvider) -> OAuthClient {
    OAuthClient {
        client_id: client_id(sp.id),
        org_id: Some(sp.org_id),
        metadata: ClientMetadata::default(),
        source: ClientSource::Admin,
        enabled: sp.enabled,
        created_at: sp.created_at,
        updated_at: sp.updated_at,
        has_secret: false,
        secret_expires_at: None,
        last_used_at: None,
    }
}

pub(super) fn representation(sp: &SamlServiceProvider, own: &[ProtocolMapper]) -> Value {
    let mut map = rules::representation(sp);
    map.insert("id".into(), json!(client_uuid(&client_id(sp.id))));
    let mut value = Value::Object(map);
    mappers::show(&mut value, own);
    value
}

/// What the client's own mappers hang on.
pub(super) fn container(sp: &SamlServiceProvider) -> MapperContainer {
    MapperContainer::Client(client_id(sp.id))
}

pub(super) async fn mappers_of(
    state: &HekatekeyState,
    sp: &SamlServiceProvider,
) -> KcResult<Vec<ProtocolMapper>> {
    let store = state.keycloak();
    Ok(store.protocol_mappers(sp.org_id, &container(sp)).await?)
}

/// Make `wanted`, when given, the client's own mappers.
async fn replace_mappers(
    state: &HekatekeyState,
    sp: &SamlServiceProvider,
    wanted: Option<Vec<ProtocolMapper>>,
) -> KcResult<()> {
    if let Some(wanted) = wanted {
        let store = state.keycloak();
        store
            .replace_protocol_mappers(sp.org_id, &container(sp), &wanted)
            .await?;
    }
    Ok(())
}

/// What `body` asks for, all of it applied, or a refusal that says why not.
fn wanted(
    body: &Map<String, Value>,
    current: Option<&SamlServiceProvider>,
) -> KcResult<UpdateSamlServiceProvider> {
    let wanted = rules::apply(body, current).map_err(KcError::bad_request)?;
    if !wanted.unsupported.is_empty() {
        return Err(KcError::bad_request(format!(
            "not supported: {}",
            wanted.unsupported.join("; ")
        )));
    }
    Ok(wanted.client)
}

/// Refuse a `clientId`, or an IdP-initiated name, that another client has.
async fn check_free(
    state: &HekatekeyState,
    realm: &Realm,
    wanted: &UpdateSamlServiceProvider,
    current: Option<Uuid>,
) -> KcResult<()> {
    // The built-in client is there before its name can be taken.
    org_clients(state, realm).await?;
    let id = &wanted.entity_id;
    let keycloak = state.keycloak();
    let oauth = keycloak.hekatekey_client_id(realm.org_id, id).await?;
    let store = &state.saml.store;
    let same = store
        .get_service_provider_by_entity_id(realm.org_id, id)
        .await?;
    if oauth.is_some() || same.is_some_and(|sp| Some(sp.id) != current) {
        return Err(KcError::conflict(format!("Client {id} already exists")));
    }
    if let Some(name) = &wanted.settings.idp_initiated_url_name {
        let same = store
            .get_service_provider_by_url_name(realm.org_id, name)
            .await?;
        if same.is_some_and(|sp| Some(sp.id) != current) {
            return Err(KcError::conflict(format!(
                "saml_idp_initiated_sso_url_name: {name:?} is another client's"
            )));
        }
    }
    Ok(())
}

async fn audited(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    context: &ClientContext,
    event: AuditEventType,
    sp: &SamlServiceProvider,
) {
    let org = Some(realm.org_id);
    let id = client_id(sp.id);
    audit(
        state,
        event,
        org,
        actor(admin),
        context,
        &id,
        "keycloak-admin",
    )
    .await;
}

/// Create a client; returns its representation id.
pub(super) async fn create(
    state: &HekatekeyState,
    admin: &Admin,
    context: &ClientContext,
    realm: &Realm,
    body: &Map<String, Value>,
) -> KcResult<Uuid> {
    let wanted = wanted(body, None)?;
    let own = mappers::given(rules::PROTOCOL, body)?;
    admin.check_token_settings(wanted.settings.attributes != AssertionAttributes::Roles)?;
    admin.check_mappers(&[], own.as_deref().unwrap_or_default())?;
    check_free(state, realm, &wanted, None).await?;
    let sp = state
        .saml
        .store
        .create_service_provider(&NewSamlServiceProvider {
            org_id: realm.org_id,
            entity_id: wanted.entity_id,
            acs_url: wanted.acs_url,
            slo_url: wanted.slo_url,
            sp_x509_cert_pem: wanted.sp_x509_cert_pem,
            sign_response: wanted.sign_response,
            sign_assertion: wanted.sign_assertion,
            name_id_format: wanted.name_id_format,
            enabled: wanted.enabled,
            settings: wanted.settings,
        })
        .await?;
    replace_mappers(state, &sp, own).await?;
    let event = AuditEventType::SamlClientCreated;
    audited(state, admin, realm, context, event, &sp).await;
    Ok(client_uuid(&client_id(sp.id)))
}

pub(super) async fn update(
    state: &HekatekeyState,
    admin: &Admin,
    context: &ClientContext,
    realm: &Realm,
    sp: &SamlServiceProvider,
    body: &Map<String, Value>,
) -> KcResult<()> {
    admin.check_client(state, realm, &as_client(sp)).await?;
    if body.get("protocol").is_some_and(|p| p != rules::PROTOCOL) {
        return Err(KcError::not_implemented(
            "a client's protocol cannot change: create a new client",
        ));
    }
    let wanted = wanted(body, Some(sp))?;
    let own = mappers::given(rules::PROTOCOL, body)?;
    admin.check_token_settings(wanted.settings.attributes != sp.settings.attributes)?;
    if let Some(own) = &own {
        admin.check_mappers(&mappers_of(state, sp).await?, own)?;
    }
    check_free(state, realm, &wanted, Some(sp.id)).await?;
    save(state, admin, context, realm, sp, &wanted).await?;
    replace_mappers(state, sp, own).await
}

async fn save(
    state: &HekatekeyState,
    admin: &Admin,
    context: &ClientContext,
    realm: &Realm,
    sp: &SamlServiceProvider,
    wanted: &UpdateSamlServiceProvider,
) -> KcResult<()> {
    let updated = state
        .saml
        .store
        .update_service_provider(realm.org_id, sp.id, wanted)
        .await?
        .ok_or_else(not_found)?;
    let event = AuditEventType::SamlClientUpdated;
    audited(state, admin, realm, context, event, &updated).await;
    Ok(())
}

pub(super) async fn delete(
    state: &HekatekeyState,
    admin: &Admin,
    context: &ClientContext,
    realm: &Realm,
    sp: &SamlServiceProvider,
) -> KcResult<()> {
    admin.check_client(state, realm, &as_client(sp)).await?;
    let store = &state.saml.store;
    if !store.delete_service_provider(realm.org_id, sp.id).await? {
        return Err(not_found());
    }
    let event = AuditEventType::SamlClientDeleted;
    audited(state, admin, realm, context, event, sp).await;
    Ok(())
}

fn not_found() -> KcError {
    KcError::not_found("Could not find client")
}

// ── certificates (ClientAttributeCertificateResource) ────────────────────

type CertificatePath = Path<(String, String, String)>;

/// The SAML client of a certificate route. Its signing certificate is the
/// only one there is: assertions are not encrypted.
async fn certified(
    state: &HekatekeyState,
    realm: &Realm,
    id: &str,
    attribute: &str,
) -> KcResult<SamlServiceProvider> {
    let sp = find(state, realm, id).await?.ok_or_else(not_found)?;
    if attribute != SIGNING {
        return Err(KcError::not_implemented(format!(
            "a SAML client has a {SIGNING} certificate and no {attribute:?}"
        )));
    }
    Ok(sp)
}

/// Make `pem` the certificate `sp` signs its messages with.
async fn certify(
    state: &HekatekeyState,
    admin: &Admin,
    context: &ClientContext,
    realm: &Realm,
    sp: &SamlServiceProvider,
    pem: &str,
) -> KcResult<()> {
    let mut body = Map::new();
    body.insert("attributes".into(), json!({ SIGNING_CERTIFICATE: pem }));
    let wanted = wanted(&body, Some(sp))?;
    save(state, admin, context, realm, sp, &wanted).await
}

fn base64_body(pem: &str) -> KcResult<String> {
    cert_pem_to_base64_body(pem).map_err(|e| KcError::internal("reading a certificate", e))
}

/// `GET /clients/{id}/certificates/saml.signing`.
pub(super) async fn get_certificate(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, attribute)): CertificatePath,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let sp = certified(&state, &realm, &id, &attribute).await?;
    let pem = sp.sp_x509_cert_pem.as_deref();
    let certificate = pem.map(base64_body).transpose()?;
    Ok(Json(match certificate {
        Some(certificate) => json!({ "certificate": certificate }),
        None => json!({}),
    }))
}

/// `POST …/generate`: a key pair for the Service Provider. The certificate
/// is kept; the private key is in this answer and nowhere else.
pub(super) async fn generate_certificate(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id, attribute)): CertificatePath,
) -> KcResult<Json<Value>> {
    use base64::Engine as _;
    let realm = admin.realm(&state, &realm).await?;
    admin.check_everything()?;
    let sp = certified(&state, &realm, &id, &attribute).await?;
    let failed = |e: &dyn std::fmt::Display| KcError::internal("generating a key pair", e);
    let key = tokio::task::spawn_blocking(|| generate_saml_signing_key(Utc::now()))
        .await
        .map_err(|e| failed(&e))?
        .map_err(|e| failed(&e))?;
    certify(&state, &admin, &context, &realm, &sp, &key.certificate_pem).await?;
    let private = base64::engine::general_purpose::STANDARD.encode(&key.private_pkcs8);
    Ok(Json(json!({
        "privateKey": private,
        "certificate": base64_body(&key.certificate_pem)?,
    })))
}

/// `POST …/upload-certificate`: a form with `keystoreFormat` (only
/// `Certificate PEM`) and the `file`.
pub(super) async fn upload_certificate(
    State(state): State<HekatekeyState>,
    admin: Admin,
    context: ClientContext,
    Path((realm, id, attribute)): CertificatePath,
    request: Request,
) -> KcResult<Json<Value>> {
    let realm = admin.realm(&state, &realm).await?;
    let sp = certified(&state, &realm, &id, &attribute).await?;
    admin.check_client(&state, &realm, &as_client(&sp)).await?;
    // Read only for a caller who may send it.
    let mut form = Multipart::from_request(request, &state)
        .await
        .map_err(|e| KcError::bad_request(e.body_text()))?;
    let unreadable = |_| KcError::bad_request("the form could not be read");
    let (mut format, mut file) = (None, None);
    while let Some(field) = form.next_field().await.map_err(unreadable)? {
        let name = field.name().unwrap_or_default().to_string();
        let value = field.text().await.map_err(unreadable)?;
        match name.as_str() {
            "keystoreFormat" => format = Some(value),
            "file" => file = Some(value),
            _ => {}
        }
    }
    if format.as_deref() != Some("Certificate PEM") {
        return Err(KcError::not_implemented(
            "keystoreFormat: only \"Certificate PEM\" is supported",
        ));
    }
    let raw = file
        .filter(|raw| raw.len() <= MAX_CERTIFICATE_BYTES)
        .ok_or_else(|| KcError::bad_request("file: a certificate is required"))?;
    let pem = rules::certificate(&raw).map_err(KcError::bad_request)?;
    certify(&state, &admin, &context, &realm, &sp, &pem).await?;
    Ok(Json(json!({ "certificate": base64_body(&pem)? })))
}

/// `POST …/download` and `…/generate-and-download`: there are no keystores.
pub(super) async fn keystore(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, ..)): CertificatePath,
) -> KcResult<StatusCode> {
    admin.realm(&state, &realm).await?;
    Err(KcError::not_implemented(
        "keystores are not supported: use the PEM certificate",
    ))
}
