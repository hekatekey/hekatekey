//! The `keycloakAdmin` block of the global settings document.

use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

/// The Keycloak-compatible Admin REST API.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct KeycloakAdminSettings {
    /// Accept the resource owner password credentials grant at
    /// `POST /realms/master/protocol/openid-connect/token` with
    /// `client_id=admin-cli`, for platform operators only — the way
    /// Keycloak's admin tools sign in. OAuth 2.1 removes that grant (it
    /// hands a client the user's password), so it is off unless an
    /// operator turns it on, and nowhere else accepted.
    pub password_grant: bool,
}
