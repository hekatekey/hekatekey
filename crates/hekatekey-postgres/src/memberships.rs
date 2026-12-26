//! What ends with a membership.

use hekatekey_core::Error;
use uuid::Uuid;

/// 0026: who is in a group of an organization, or linked to one of its
/// identity providers, is its member, and stops being either with the
/// membership. The name of each constraint ends in `_membership`.
pub(crate) const MIGRATIONS: &str = r#"
DELETE FROM hekatekey_group_members t WHERE NOT EXISTS (
    SELECT 1 FROM hekatekey_memberships m WHERE m.org_id = t.org_id AND m.user_id = t.user_id
);
DELETE FROM hekatekey_federated_identities t WHERE NOT EXISTS (
    SELECT 1 FROM hekatekey_memberships m WHERE m.org_id = t.org_id AND m.user_id = t.user_id
);
DELETE FROM hekatekey_broker_federated_identities t WHERE NOT EXISTS (
    SELECT 1 FROM hekatekey_memberships m WHERE m.org_id = t.org_id AND m.user_id = t.account_id
);
DELETE FROM hekatekey_saml_federated_identities t WHERE NOT EXISTS (
    SELECT 1 FROM hekatekey_memberships m WHERE m.org_id = t.org_id AND m.user_id = t.account_id
);

ALTER TABLE hekatekey_group_members
    DROP CONSTRAINT IF EXISTS hekatekey_group_members_membership;
ALTER TABLE hekatekey_group_members
    ADD CONSTRAINT hekatekey_group_members_membership FOREIGN KEY (org_id, user_id)
    REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE;

ALTER TABLE hekatekey_federated_identities
    DROP CONSTRAINT IF EXISTS hekatekey_federated_identities_membership;
ALTER TABLE hekatekey_federated_identities
    ADD CONSTRAINT hekatekey_federated_identities_membership FOREIGN KEY (org_id, user_id)
    REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS hekatekey_federated_identities_user_idx
    ON hekatekey_federated_identities (org_id, user_id);

ALTER TABLE hekatekey_broker_federated_identities
    DROP CONSTRAINT IF EXISTS hekatekey_broker_federated_identities_membership;
ALTER TABLE hekatekey_broker_federated_identities
    ADD CONSTRAINT hekatekey_broker_federated_identities_membership
    FOREIGN KEY (org_id, account_id)
    REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE;

ALTER TABLE hekatekey_saml_federated_identities
    DROP CONSTRAINT IF EXISTS hekatekey_saml_federated_identities_membership;
ALTER TABLE hekatekey_saml_federated_identities
    ADD CONSTRAINT hekatekey_saml_federated_identities_membership
    FOREIGN KEY (org_id, account_id)
    REFERENCES hekatekey_memberships (org_id, user_id) ON DELETE CASCADE;
"#;

/// Whether `error` is that of a write that needs a membership there is not.
pub(crate) fn is_missing(error: &sqlx::Error) -> bool {
    error
        .as_database_error()
        .and_then(|e| e.constraint())
        .is_some_and(|name| name.ends_with("_membership"))
}

pub(crate) fn required(error: sqlx::Error, user_id: Uuid) -> Error {
    if is_missing(&error) {
        Error::not_found("Membership", user_id.to_string())
    } else {
        Error::Database(error.to_string())
    }
}
