//! The `scim` block of the global settings document (see
//! `docs/configuration.md`).

use chrono::Duration;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::settings::SettingsErrors;

/// SCIM provisioning limits, as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ScimSettingsDocument {
    /// Most resources one list or search response returns (the
    /// ServiceProviderConfig `filter.maxResults`), 1–1000.
    pub max_results: i64,
    /// Most resources a filtered or server-root query may match before it is
    /// refused with `tooMany`, 1–1000000.
    pub max_filter_results: i64,
    pub bulk: ScimBulkSettingsDocument,
    /// Longest lifetime an administrator may give a SCIM token, in days
    /// (1–3650).
    pub token_max_lifetime_days: i64,
}

/// `/Bulk` limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ScimBulkSettingsDocument {
    /// Most operations in one bulk request, 0–1000; 0 turns bulk off.
    pub max_operations: i64,
    /// Largest bulk request body in bytes, 1024–10485760.
    pub max_payload_bytes: i64,
}

impl Default for ScimSettingsDocument {
    fn default() -> Self {
        ScimSettingsDocument {
            max_results: 200,
            max_filter_results: 10_000,
            bulk: ScimBulkSettingsDocument::default(),
            token_max_lifetime_days: 366,
        }
    }
}

impl Default for ScimBulkSettingsDocument {
    fn default() -> Self {
        ScimBulkSettingsDocument {
            max_operations: 100,
            max_payload_bytes: 1_048_576,
        }
    }
}

/// The runtime form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimSettings {
    pub max_results: usize,
    pub max_filter_results: usize,
    pub bulk_max_operations: usize,
    pub bulk_max_payload_bytes: usize,
    pub token_max_lifetime: Duration,
}

impl ScimSettingsDocument {
    pub(crate) fn validate(&self, errors: &mut SettingsErrors) {
        errors.range("scim.maxResults", self.max_results, 1, 1000);
        errors.range(
            "scim.maxFilterResults",
            self.max_filter_results,
            1,
            1_000_000,
        );
        errors.range("scim.bulk.maxOperations", self.bulk.max_operations, 0, 1000);
        errors.range(
            "scim.bulk.maxPayloadBytes",
            self.bulk.max_payload_bytes,
            1024,
            10_485_760,
        );
        errors.range(
            "scim.tokenMaxLifetimeDays",
            self.token_max_lifetime_days,
            1,
            3650,
        );
    }

    pub(crate) fn to_effective(&self) -> ScimSettings {
        ScimSettings {
            max_results: self.max_results.clamp(1, 1000) as usize,
            max_filter_results: self.max_filter_results.clamp(1, 1_000_000) as usize,
            bulk_max_operations: self.bulk.max_operations.clamp(0, 1000) as usize,
            bulk_max_payload_bytes: self.bulk.max_payload_bytes.clamp(1024, 10_485_760) as usize,
            token_max_lifetime: Duration::days(self.token_max_lifetime_days.clamp(1, 3650)),
        }
    }
}

impl Default for ScimSettings {
    fn default() -> Self {
        ScimSettingsDocument::default().to_effective()
    }
}
