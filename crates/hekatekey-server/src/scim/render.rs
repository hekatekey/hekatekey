//! Stored records as SCIM resources: the full representation of a User or
//! Group (everything returned by default), with `meta` (`resourceType`,
//! `created`, `lastModified`, `location`, `version`). Projection happens
//! afterwards; `password` is never part of a representation.

use chrono::{DateTime, SecondsFormat, Utc};
use hekatekey_identity::scim::resource::schemas_of;
use hekatekey_identity::scim::schema::ResourceKind;
use hekatekey_identity::scim::store::{ScimGroupRecord, ScimUserRecord};
use hekatekey_identity::scim::ENTERPRISE_USER_SCHEMA;
use serde_json::{json, Map, Value};
use uuid::Uuid;

use super::http::entity_tag;

/// `xsd:dateTime`, UTC, millisecond precision.
pub(crate) fn datetime(at: DateTime<Utc>) -> String {
    at.to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// The organization's SCIM base URL: `{issuer}/scim/v2/{org}`, or the
/// same path relative to this server when no issuer is configured.
#[derive(Clone, Debug)]
pub(crate) struct Base(pub String);

impl Base {
    pub fn new(issuer: Option<&str>, org_id: Uuid) -> Self {
        Base(format!(
            "{}/scim/v2/{org_id}",
            issuer.unwrap_or_default().trim_end_matches('/')
        ))
    }

    pub fn resource(&self, kind: ResourceKind, id: impl std::fmt::Display) -> String {
        format!("{}{}/{id}", self.0, kind.endpoint())
    }

    pub fn path(&self, path: &str) -> String {
        format!("{}{path}", self.0)
    }
}

/// Compute `meta.version` over a rendered resource that already carries `meta`
/// without `version`, insert it, and return both the resource and entity tag.
pub(crate) fn with_version(mut resource: Value) -> (Value, String) {
    let etag = entity_tag(&resource);
    resource["meta"]["version"] = Value::String(etag.clone());
    (resource, etag)
}

/// The document of a member no identity provider has written yet: the
/// account's own email and display name.
fn unprovisioned_document(record: &ScimUserRecord) -> Map<String, Value> {
    let mut document = Map::new();
    if let Some(email) = &record.email {
        document.insert(
            "emails".into(),
            json!([{ "value": email, "type": "work", "primary": true }]),
        );
    }
    if let Some(name) = &record.display_name {
        document.insert("displayName".into(), Value::String(name.clone()));
    }
    document
}

/// A User's representation without `meta.version` (so list queries can skip
/// SHA-256 ETag hashing for resources outside the returned page).
pub(crate) fn user_without_version(base: &Base, record: &ScimUserRecord) -> Value {
    let mut document = match &record.provisioned {
        Some(provisioned) => provisioned.document.clone(),
        None => unprovisioned_document(record),
    };
    // The enterprise manager's $ref points at its User.
    if let Some(manager) = document
        .get_mut(ENTERPRISE_USER_SCHEMA)
        .and_then(|ext| ext.get_mut("manager"))
        .and_then(Value::as_object_mut)
    {
        if let Some(id) = manager
            .get("value")
            .and_then(Value::as_str)
            .map(str::to_string)
        {
            manager.insert(
                "$ref".into(),
                Value::String(base.resource(ResourceKind::User, id)),
            );
        }
    }
    let mut resource = Map::new();
    resource.insert(
        "schemas".into(),
        Value::Array(schemas_of(ResourceKind::User, &document)),
    );
    resource.insert("id".into(), Value::String(record.user_id.to_string()));
    if let Some(external_id) = &record.external_id {
        resource.insert("externalId".into(), Value::String(external_id.clone()));
    }
    resource.insert(
        "userName".into(),
        Value::String(record.user_name().to_string()),
    );
    for (key, value) in document {
        resource.insert(key, value);
    }
    resource.insert("active".into(), Value::Bool(record.is_active()));
    resource.insert(
        "roles".into(),
        json!([{ "value": record.role.as_str(), "primary": true }]),
    );
    if !record.groups.is_empty() {
        resource.insert(
            "groups".into(),
            Value::Array(
                record
                    .groups
                    .iter()
                    .map(|(group_id, name)| {
                        json!({
                            "value": group_id.to_string(),
                            "$ref": base.resource(ResourceKind::Group, group_id),
                            "display": name,
                            "type": "direct",
                        })
                    })
                    .collect(),
            ),
        );
    }
    let (created, updated) = match &record.provisioned {
        Some(p) => (p.created_at, p.updated_at),
        None => (record.member_since, record.member_since),
    };
    let last_modified = [Some(updated), record.suspended_at]
        .into_iter()
        .flatten()
        .max()
        .unwrap_or(updated)
        .max(created);
    let mut value = Value::Object(resource);
    value["meta"] = json!({
        "resourceType": "User",
        "created": datetime(created),
        "lastModified": datetime(last_modified),
        "location": base.resource(ResourceKind::User, record.user_id),
    });
    value
}

/// A User's full representation and its entity tag.
pub(crate) fn user(base: &Base, record: &ScimUserRecord) -> (Value, String) {
    with_version(user_without_version(base, record))
}

/// A Group's representation without `meta.version` (for lazy list ETags).
pub(crate) fn group_without_version(base: &Base, record: &ScimGroupRecord) -> Value {
    let mut resource = json!({
        "schemas": [ResourceKind::Group.schema().id],
        "id": record.group_id.to_string(),
        "displayName": record.name,
    });
    if let Some(external_id) = &record.external_id {
        resource["externalId"] = Value::String(external_id.clone());
    }
    if !record.members.is_empty() {
        resource["members"] = Value::Array(
            record
                .members
                .iter()
                .map(|member| {
                    json!({
                        "value": member.user_id.to_string(),
                        "$ref": base.resource(ResourceKind::User, member.user_id),
                        "type": "User",
                        "display": member.display,
                    })
                })
                .collect(),
        );
    }
    resource["meta"] = json!({
        "resourceType": "Group",
        "created": datetime(record.created_at),
        "lastModified": datetime(record.updated_at.max(record.created_at)),
        "location": base.resource(ResourceKind::Group, record.group_id),
    });
    resource
}

/// A Group's full representation and its entity tag.
pub(crate) fn group(base: &Base, record: &ScimGroupRecord) -> (Value, String) {
    with_version(group_without_version(base, record))
}
