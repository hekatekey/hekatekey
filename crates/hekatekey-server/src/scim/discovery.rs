//! Service provider discovery (RFC 7644 §4): `/ServiceProviderConfig`,
//! `/ResourceTypes` and `/Schemas`, readable without authentication
//! (RFC 7643 §5), and truthful — every feature advertised here is served,
//! with the limits the settings give it. Filtering is refused on these
//! endpoints (403), and sorting and paging parameters are ignored.

use hekatekey_identity::scim::query::list_response;
use hekatekey_identity::scim::schema::{schema_by_id, ResourceKind, ALL_SCHEMAS};
use hekatekey_identity::scim::{ScimError, SERVICE_PROVIDER_CONFIG_SCHEMA};
use serde_json::{json, Value};

use super::render::Base;
use super::settings::ScimSettings;

pub(crate) fn service_provider_config(base: &Base, settings: &ScimSettings) -> Value {
    json!({
        "schemas": [SERVICE_PROVIDER_CONFIG_SCHEMA],
        "patch": { "supported": true },
        "bulk": {
            "supported": settings.bulk_max_operations > 0,
            "maxOperations": settings.bulk_max_operations,
            "maxPayloadSize": settings.bulk_max_payload_bytes,
        },
        "filter": { "supported": true, "maxResults": settings.max_results },
        "changePassword": { "supported": true },
        "sort": { "supported": true },
        "etag": { "supported": true },
        "authenticationSchemes": [
            {
                "type": "oauthbearertoken",
                "name": "Bearer token",
                "description": "A SCIM token an owner or admin minted for the organization \
                    (POST /admin/organizations/{id}/scim-tokens), or an access token or API key \
                    of the organization holding the `scim` scope, sent as \
                    `Authorization: Bearer <token>`.",
                "specUri": "https://www.rfc-editor.org/rfc/rfc6750",
                "primary": true,
            }
        ],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": base.path("/ServiceProviderConfig"),
        },
    })
}

pub(crate) fn resource_types(base: &Base) -> Value {
    let types: Vec<Value> = ResourceKind::ALL
        .iter()
        .map(|kind| kind.to_json(&base.path(&format!("/ResourceTypes/{}", kind.name()))))
        .collect();
    list_response(types.len(), 1, types)
}

pub(crate) fn resource_type(base: &Base, name: &str) -> Result<Value, ScimError> {
    let kind = ResourceKind::from_name(name)
        .ok_or_else(|| ScimError::not_found(format!("no resource type {name:?}")))?;
    Ok(kind.to_json(&base.path(&format!("/ResourceTypes/{}", kind.name()))))
}

pub(crate) fn schemas(base: &Base) -> Value {
    let schemas: Vec<Value> = ALL_SCHEMAS
        .iter()
        .map(|schema| schema.to_json(&base.path(&format!("/Schemas/{}", schema.id))))
        .collect();
    list_response(schemas.len(), 1, schemas)
}

pub(crate) fn schema(base: &Base, id: &str) -> Result<Value, ScimError> {
    let schema =
        schema_by_id(id).ok_or_else(|| ScimError::not_found(format!("no schema {id:?}")))?;
    Ok(schema.to_json(&base.path(&format!("/Schemas/{}", schema.id))))
}

/// A discovery endpoint refuses a filter (RFC 7644 §4).
pub(crate) fn refuse_filter(
    params: &std::collections::HashMap<String, String>,
) -> Result<(), ScimError> {
    if params.keys().any(|k| k.eq_ignore_ascii_case("filter")) {
        return Err(ScimError::forbidden(
            "discovery endpoints do not support filtering",
        ));
    }
    Ok(())
}
