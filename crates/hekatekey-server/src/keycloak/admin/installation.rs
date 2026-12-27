//! `GET /admin/realms/{realm}/clients/{id}/installation/providers/{providerId}`
//! (Keycloak `ClientResource.java:254`).
//!
//! Generates adapter installation files for a client:
//! - `keycloak-oidc-keycloak-json` for OAuth 2.0 / OIDC clients (`keycloak.json`)
//! - `saml-sp-descriptor` for SAML 2.0 clients (SAML SP metadata XML)
//!
//! Client secrets are included only when the caller holds `manage-clients` (or
//! full realm administration) and passes [`Admin::check_client`], matching
//! Keycloak's `includeSecrets` check and Hekatekey's privilege boundaries.

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use hekatekey_identity::keycloak_admin_roles::{built_in_client_ids, AdminRole};
use hekatekey_identity::keycloak_representation::identity_provider::MASKED_SECRET;
use hekatekey_identity::oauth_client::TokenEndpointAuthMethod;
use hekatekey_identity::saml::metadata::generate_sp_metadata;
use serde_json::{json, Map, Value};

use super::clients::{client_by_uuid, ClientIds};
use super::{authz, db, saml_clients, Admin, KcError, KcResult, Realm};
use crate::clients::registration::current_secret;
use crate::HekatekeyState;

const OIDC_KEYCLOAK_JSON: &str = "keycloak-oidc-keycloak-json";
const SAML_SP_DESCRIPTOR: &str = "saml-sp-descriptor";

/// Base URL of the server (`auth-server-url` in `keycloak.json`).
async fn auth_server_url(state: &HekatekeyState, org_id: uuid::Uuid) -> String {
    let base = match state.org_settings(org_id).await {
        Ok(settings) => settings
            .issuer
            .clone()
            .or_else(|| settings.auth.public_url.clone())
            .unwrap_or_default(),
        Err(_) => String::new(),
    };
    let trimmed = base.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

/// `GET /admin/realms/{realm}/clients/{id}/installation/providers/{provider_id}`.
pub(super) async fn provider(
    State(state): State<HekatekeyState>,
    admin: Admin,
    Path((realm, id, provider_id)): Path<(String, String, String)>,
) -> KcResult<Response> {
    let realm = admin.realm(&state, &realm).await?;

    match provider_id.as_str() {
        OIDC_KEYCLOAK_JSON => oidc_keycloak_json(&state, &admin, &realm, &id).await,
        SAML_SP_DESCRIPTOR => saml_sp_descriptor(&state, &realm, &id).await,
        _ => {
            // Confirm client exists first so unknown clients return 404 consistently.
            let _ = super::clients::any_client_by_uuid(&state, &realm, &id).await?;
            Err(KcError::not_found("Unknown Provider"))
        }
    }
}

async fn oidc_keycloak_json(
    state: &HekatekeyState,
    admin: &Admin,
    realm: &Realm,
    id: &str,
) -> KcResult<Response> {
    if saml_clients::find(state, realm, id).await?.is_some() {
        return Err(KcError::bad_request(
            "keycloak-oidc-keycloak-json is only available for OpenID Connect clients",
        ));
    }
    let client = client_by_uuid(state, realm, id).await?;
    let ids = ClientIds::load(state, realm).await?;
    let resource = ids.of(&client.client_id);

    let mut doc = Map::new();
    doc.insert("realm".into(), json!(realm.name));
    doc.insert(
        "auth-server-url".into(),
        json!(auth_server_url(state, realm.org_id).await),
    );
    doc.insert("ssl-required".into(), json!("all"));
    doc.insert("resource".into(), json!(resource));

    if built_in_client_ids(realm.org_id).contains(&client.client_id) {
        doc.insert("bearer-only".into(), json!(true));
    } else if client.auth_method() == TokenEndpointAuthMethod::None {
        doc.insert("public-client".into(), json!(true));
    } else if client.auth_method().uses_secret() {
        let can_see_secret = !state.is_sealed()
            && admin.holds(&[AdminRole::ManageClients])
            && admin.check_client(state, realm, &client).await.is_ok();
        let secret = if can_see_secret {
            current_secret(state, &client)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| MASKED_SECRET.to_string())
        } else {
            MASKED_SECRET.to_string()
        };
        doc.insert("credentials".into(), json!({ "secret": secret }));
    }

    let has_client_roles = !state
        .keycloak()
        .roles(realm.org_id, Some(&client.client_id))
        .await
        .map_err(db("listing client roles"))?
        .is_empty();
    if has_client_roles {
        doc.insert("use-resource-role-mappings".into(), json!(true));
    }
    doc.insert("verify-token-audience".into(), json!(true));
    doc.insert("confidential-port".into(), json!(0));

    if authz::is_enabled(state, &client.client_id).await? {
        doc.insert("policy-enforcer".into(), json!({}));
    }

    let body = serde_json::to_string_pretty(&Value::Object(doc))
        .map_err(|e| KcError::internal("serializing keycloak.json", e))?;
    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    Ok(response)
}

async fn saml_sp_descriptor(state: &HekatekeyState, realm: &Realm, id: &str) -> KcResult<Response> {
    let Some(sp) = saml_clients::find(state, realm, id).await? else {
        // Check if it is an OIDC client (wrong protocol -> 400) vs unknown (404).
        let _ = client_by_uuid(state, realm, id).await?;
        return Err(KcError::bad_request(
            "saml-sp-descriptor is only available for SAML clients",
        ));
    };
    let xml = generate_sp_metadata(
        &sp.entity_id,
        &sp.acs_url,
        &sp.name_id_format,
        sp.sp_x509_cert_pem.as_deref(),
    );
    let mut response = (StatusCode::OK, xml).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/xml; charset=utf-8"),
    );
    Ok(response)
}
