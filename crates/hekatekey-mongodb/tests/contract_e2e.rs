//! The scenarios of the storage contract whose stores exist here. It becomes
//! `identity_contract!` with the last one.

mod support;

use std::sync::Arc;

use hekatekey_mongodb::store::*;
use hekatekey_storage_contract::Stores;
use support::{migrated, TestDb};

struct Guard(TestDb);

impl Guard {
    async fn cleanup(self) {
        self.0.drop().await;
    }
}

async fn open() -> Option<(Stores, Guard)> {
    let test = migrated().await?;
    let db = || test.db.clone();
    // What is missing has no database behind it: a scenario that uses it fails.
    let nowhere = sqlx::postgres::PgPoolOptions::new()
        .acquire_timeout(std::time::Duration::from_millis(100))
        .connect_lazy("postgres://127.0.0.1:1/none")
        .expect("pool");
    let stores = Stores {
        orgs: Arc::new(MongoOrganizationStore::new(db())),
        groups: Arc::new(MongoGroupStore::new(db())),
        lockouts: Arc::new(MongoLockoutStore::new(db())),
        rate_limits: Arc::new(MongoRateLimitStore::new(db())),
        audit: Arc::new(MongoAuditStore::new(db())),
        ..hekatekey_postgres::storage(nowhere).into()
    };
    Some((stores, Guard(test)))
}

hekatekey_storage_contract::contract_tests! { open;
    identity::create_org_and_add_members_with_different_roles,
    identity::organization_timezone_defaults_to_utc_and_can_be_updated,
    identity::add_member_rejects_super_admin,
    identity::the_last_owner_is_neither_removed_nor_demoted,
    identity::owners_going_at_once_leave_one,
    identity::ownership_goes_to_one_who_is_still_there,
    identity::invite_lifecycle_guards,
    identity::ownership_goes_from_an_owner_to_an_active_member,
    identity::create_group_hierarchy_and_list_members,
    identity::group_parent_must_belong_to_the_same_org,
    identity::groups_end_with_the_membership,
    identity::the_last_owner_keeps_their_groups,
    identity::an_account_without_an_email_belongs_to_one_organization,
    identity::an_empty_email_is_refused,
    identity::deleting_an_organization_deletes_its_accounts_without_an_email,
    login_hardening::lockout_counts_locks_and_clears,
    login_hardening::a_permanent_lock_ends_only_when_cleared,
    login_hardening::an_organizations_count_is_apart_from_the_deployments,
    login_hardening::concurrent_failures_are_all_counted,
    login_hardening::rate_limit_counts_exactly_under_concurrency,
    login_hardening::audit_events_are_recorded_sanitized_filtered_and_paginated,
}
