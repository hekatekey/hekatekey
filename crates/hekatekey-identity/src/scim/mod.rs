//! SCIM 2.0 (RFC 7643, RFC 7644) as pure domain logic: the schemas this
//! service provider implements, and everything that is a function of
//! them — filters, PATCH, projection, validation of resource bodies, list
//! queries, bulk bookkeeping and errors — plus the storage traits and the
//! provisioning token. No I/O: `hekatekey-postgres` stores, and
//! `hekatekey-server` serves `/scim/v2/{organization}`.
//!
//! - [`schema`] — `User` (with the enterprise extension) and `Group`, as
//!   static attribute definitions that drive every other module and are
//!   what `/Schemas` publishes.
//! - [`filter`] — the full filter grammar, parsed and evaluated.
//! - [`path`], [`patch`] — attribute paths and PATCH operations.
//! - [`resource`] — turning a client body into the stored document.
//! - [`projection`] — `attributes` / `excludedAttributes`.
//! - [`query`] — list parameters, sorting, paging, SearchRequest.
//! - [`bulk`] — bulk requests and `bulkId` references.
//! - [`precis`] — Unicode preparation of user names, passwords and
//!   compared strings.
//! - [`store`] — what an organization's Users and Groups are, and the
//!   storage traits; read its doc comment for the account model.
//! - [`token`] — the per-organization provisioning bearer token.
//! - [`error`] — RFC 7644 §3.12 errors.

pub mod bulk;
pub mod error;
pub mod filter;
pub mod patch;
pub mod path;
pub mod precis;
pub mod projection;
pub mod query;
pub mod resource;
pub mod schema;
pub mod store;
pub mod token;

pub use error::{ScimError, ScimType};

/// Core User schema.
pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// Enterprise User extension.
pub const ENTERPRISE_USER_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";
/// Core Group schema.
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
/// ServiceProviderConfig schema.
pub const SERVICE_PROVIDER_CONFIG_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
/// ResourceType schema.
pub const RESOURCE_TYPE_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
/// Schema schema.
pub const SCHEMA_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Schema";
/// ListResponse message.
pub const LIST_RESPONSE_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
/// SearchRequest message.
pub const SEARCH_REQUEST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:SearchRequest";
/// PatchOp message.
pub const PATCH_OP_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:PatchOp";
/// BulkRequest message.
pub const BULK_REQUEST_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:BulkRequest";
/// BulkResponse message.
pub const BULK_RESPONSE_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:BulkResponse";
/// Error message.
pub const ERROR_SCHEMA: &str = "urn:ietf:params:scim:api:messages:2.0:Error";

/// The media type of every SCIM request and response body (RFC 7644 §8.1).
pub const SCIM_MEDIA_TYPE: &str = "application/scim+json";

#[cfg(test)]
mod tests {
    use super::*;

    // req: rfc7644-3.1-a
    #[test]
    fn message_schemas_use_the_api_prefix() {
        for urn in [
            LIST_RESPONSE_SCHEMA,
            SEARCH_REQUEST_SCHEMA,
            PATCH_OP_SCHEMA,
            BULK_REQUEST_SCHEMA,
            BULK_RESPONSE_SCHEMA,
            ERROR_SCHEMA,
        ] {
            assert!(urn.starts_with("urn:ietf:params:scim:api:"), "{urn}");
        }
        // And none of them is a resource schema /Schemas would list.
        for schema in schema::ALL_SCHEMAS {
            assert!(!schema.id.starts_with("urn:ietf:params:scim:api:"));
        }
    }
}
