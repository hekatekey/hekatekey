//! Real-Postgres integration tests for `PgOrganizationStore`/
//! `PgPermissionCatalog` — no mocks, per the project's testing standard.
//! Each test creates its own
//! throwaway database (`hekatekey_test_<label>_<uuid>`), migrates
//! it, runs, and drops it — safe to run in parallel, and safe to run
//! repeatedly without accumulating state. Needs `HEKATEKEY_TEST_DATABASE_URL` pointed at
//! an admin-capable connection (used only to `CREATE DATABASE`/`DROP
//! DATABASE` the scratch db); skipped (not failed) when it isn't set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::client::{hash_client_secret, ClientStore, ScopeSet};
use hekatekey_identity::credential::{
    hash_password, Authenticator, CredentialStore, PasswordAuthenticator,
};
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::mfa::{generate_current_totp_code, MfaStore};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::permission::PermissionCatalog;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules;
use hekatekey_identity::session::{is_session_active, SessionStore};
use hekatekey_postgres::{
    PgClientStore, PgCredentialStore, PgGroupStore, PgMfaStore, PgOrganizationStore,
    PgPermissionCatalog, PgSessionStore,
};
use sqlx::postgres::PgConnectOptions;
use sqlx::ConnectOptions;
use uuid::Uuid;

struct TestDb {
    admin_opts: PgConnectOptions,
    db_name: String,
}

impl TestDb {
    async fn cleanup(self) {
        let Ok(mut admin_conn) = self.admin_opts.connect().await else {
            return;
        };
        let _ = sqlx::query(&format!(
            "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
            self.db_name
        ))
        .execute(&mut admin_conn)
        .await;
    }
}

async fn isolated_pool(label: &str) -> Option<(sqlx::PgPool, TestDb)> {
    let base_url = std::env::var("HEKATEKEY_TEST_DATABASE_URL").ok()?;
    let opts = PgConnectOptions::from_str(&base_url).expect("valid HEKATEKEY_TEST_DATABASE_URL");
    let admin_opts = opts.clone().database("postgres");
    let db_name = format!("hekatekey_test_{label}_{}", Uuid::new_v4().simple());

    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("connect to admin database to create a scratch db");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");

    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate scratch database");

    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

/// End-to-end shape of "create an org, add members at different roles,
/// list them back" — the basic use case everything else in this suite
/// builds on.
#[tokio::test]
async fn create_org_and_add_members_with_different_roles_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("create_org").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgOrganizationStore::new(pool);

    let org = store.create_organization("Acme Inc").await.unwrap();
    assert_eq!(org.name, "Acme Inc");

    let owner = store
        .upsert_user(Uuid::now_v7(), "owner@acme.test", Some("Owner Person"))
        .await
        .unwrap();
    let admin = store
        .upsert_user(Uuid::now_v7(), "admin@acme.test", Some("Admin Person"))
        .await
        .unwrap();
    let viewer = store
        .upsert_user(Uuid::now_v7(), "viewer@acme.test", None)
        .await
        .unwrap();

    store
        .add_member(org.org_id, owner.user_id, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    store
        .add_member(org.org_id, admin.user_id, Role::Admin, MemberStatus::Active)
        .await
        .unwrap();
    store
        .add_member(
            org.org_id,
            viewer.user_id,
            Role::Viewer,
            MemberStatus::Pending,
        )
        .await
        .unwrap();

    let members = store.list_members(org.org_id).await.unwrap();
    assert_eq!(members.len(), 3);

    let owner_row = members.iter().find(|m| m.user_id == owner.user_id).unwrap();
    assert_eq!(owner_row.role, Role::Owner);
    assert_eq!(owner_row.status, MemberStatus::Active);
    assert!(
        owner_row.joined_at.is_some(),
        "an Active member is stamped joined_at"
    );

    let viewer_row = members
        .iter()
        .find(|m| m.user_id == viewer.user_id)
        .unwrap();
    assert_eq!(viewer_row.role, Role::Viewer);
    assert_eq!(viewer_row.status, MemberStatus::Pending);
    assert!(
        viewer_row.joined_at.is_none(),
        "a Pending invite has no joined_at yet"
    );

    let orgs_for_owner = store
        .list_organizations_for_user(owner.user_id)
        .await
        .unwrap();
    assert_eq!(orgs_for_owner.len(), 1);
    assert_eq!(orgs_for_owner[0].org_id, org.org_id);

    db.cleanup().await;
}

/// A new organization defaults to `"UTC"` (unchanged behavior
/// for anyone who never touches this), `update_organization_timezone` with
/// a real IANA name persists and comes back on a fresh `get_organization`,
/// and an invalid name is rejected AND does not corrupt the stored value —
/// `validate_timezone` runs before the `UPDATE`, not after.
#[tokio::test]
async fn organization_timezone_defaults_to_utc_and_can_be_updated_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("org_timezone").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgOrganizationStore::new(pool);

    let org = store
        .create_organization("Northwind Pharmacies")
        .await
        .unwrap();
    assert_eq!(
        org.timezone, "UTC",
        "a new org must default to UTC — unchanged behavior for anyone who never configures this"
    );

    let updated = store
        .update_organization_timezone(org.org_id, "America/Sao_Paulo")
        .await
        .unwrap();
    assert_eq!(updated.timezone, "America/Sao_Paulo");

    // Comes back on a fresh read, not just in the UPDATE's own RETURNING.
    let reread = store.get_organization(org.org_id).await.unwrap();
    assert_eq!(reread.timezone, "America/Sao_Paulo");

    // An invalid IANA name is rejected...
    let err = store
        .update_organization_timezone(org.org_id, "Mars/Olympus_Mons")
        .await;
    assert!(
        err.is_err(),
        "an invalid IANA timezone name must be rejected"
    );

    // ...and does NOT silently overwrite the previously-valid value.
    let still_sao_paulo = store.get_organization(org.org_id).await.unwrap();
    assert_eq!(
        still_sao_paulo.timezone, "America/Sao_Paulo",
        "a rejected update must not corrupt the previously-stored valid timezone"
    );

    db.cleanup().await;
}

/// `SuperAdmin` must never be persisted as an org membership row — see
/// `OrganizationStore::add_member`'s doc comment.
#[tokio::test]
async fn add_member_rejects_super_admin_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("reject_super_admin").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgOrganizationStore::new(pool);
    let org = store.create_organization("Acme Inc").await.unwrap();
    let user = store
        .upsert_user(Uuid::now_v7(), "op@acme.test", None)
        .await
        .unwrap();

    let result = store
        .add_member(
            org.org_id,
            user.user_id,
            Role::SuperAdmin,
            MemberStatus::Active,
        )
        .await;
    assert!(
        result.is_err(),
        "SuperAdmin must be rejected as a membership role"
    );

    db.cleanup().await;
}

/// The core invariant this whole crate exists to protect: the sole active
/// owner of an organization can neither be removed nor demoted. This test
/// exercises the REAL round trip — `count_active_owners` read from
/// Postgres, fed into the pure `rules.rs` guard, which is what a host's
/// service layer is expected to do before calling a mutating store method.
#[tokio::test]
async fn last_active_owner_guard_blocks_removal_and_demotion_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("last_owner_guard").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgOrganizationStore::new(pool);
    let org = store.create_organization("Solo Owner Co").await.unwrap();
    let owner = store
        .upsert_user(Uuid::now_v7(), "solo@co.test", None)
        .await
        .unwrap();
    let admin = store
        .upsert_user(Uuid::now_v7(), "admin@co.test", None)
        .await
        .unwrap();

    store
        .add_member(org.org_id, owner.user_id, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    store
        .add_member(org.org_id, admin.user_id, Role::Admin, MemberStatus::Active)
        .await
        .unwrap();

    // Exactly one active owner right now.
    let active_owners = store.count_active_owners(org.org_id).await.unwrap();
    assert_eq!(active_owners, 1);

    let owner_membership = store
        .get_membership(org.org_id, owner.user_id)
        .await
        .unwrap();

    // Guard rejects removing the sole active owner...
    let removal = rules::validate_member_removal(
        owner_membership.role,
        owner_membership.status,
        active_owners,
    );
    assert!(
        removal.is_err(),
        "removing the last active owner must be rejected by the guard"
    );
    // ...and a caller that actually respects the guard never issues the
    // DELETE. (A caller that ignored the guard could still delete the row
    // directly — the guard is a service-layer precondition, not a DB
    // constraint — so this test only proves the guard itself says no.)

    // Guard rejects demoting the sole active owner to Admin...
    let demotion = rules::validate_role_change(
        owner_membership.role,
        owner_membership.status,
        Role::Admin,
        active_owners,
    );
    assert!(
        demotion.is_err(),
        "demoting the last active owner must be rejected by the guard"
    );

    // ...and rejects the owner leaving voluntarily.
    let leaving = rules::validate_leave(
        owner_membership.role,
        owner_membership.status,
        active_owners,
    );
    assert!(leaving.is_err(), "the last active owner cannot leave");

    // Promote the admin to a second active owner — now removing/demoting
    // the ORIGINAL owner is fine, proving the guard tracks the real count,
    // not a fixed "owner" identity.
    store
        .change_member_role(org.org_id, admin.user_id, Role::Owner)
        .await
        .unwrap();
    let active_owners_after = store.count_active_owners(org.org_id).await.unwrap();
    assert_eq!(active_owners_after, 2);

    let removal_after = rules::validate_member_removal(
        owner_membership.role,
        owner_membership.status,
        active_owners_after,
    );
    assert!(
        removal_after.is_ok(),
        "removal is fine once a second active owner exists"
    );

    // And it actually works end-to-end against real storage.
    store
        .remove_member(org.org_id, owner.user_id)
        .await
        .unwrap();
    let remaining = store.list_members(org.org_id).await.unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].user_id, admin.user_id);
    assert_eq!(remaining[0].role, Role::Owner);

    db.cleanup().await;
}

/// A `Pending` owner invite must never count toward `active_owner_count` —
/// otherwise inviting a second owner who hasn't accepted yet would
/// silently let the guard release its grip on the real (sole, active)
/// owner.
#[tokio::test]
async fn pending_owner_invite_does_not_count_as_an_active_owner_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("pending_not_active").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgOrganizationStore::new(pool);
    let org = store
        .create_organization("Pending Invite Co")
        .await
        .unwrap();
    let owner = store
        .upsert_user(Uuid::now_v7(), "owner@pending.test", None)
        .await
        .unwrap();
    let invitee = store
        .upsert_user(Uuid::now_v7(), "invitee@pending.test", None)
        .await
        .unwrap();

    store
        .add_member(org.org_id, owner.user_id, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    store
        .add_member(
            org.org_id,
            invitee.user_id,
            Role::Owner,
            MemberStatus::Pending,
        )
        .await
        .unwrap();

    let active_owners = store.count_active_owners(org.org_id).await.unwrap();
    assert_eq!(
        active_owners, 1,
        "a Pending owner invite must not count as active"
    );

    let owner_membership = store
        .get_membership(org.org_id, owner.user_id)
        .await
        .unwrap();
    let removal = rules::validate_member_removal(
        owner_membership.role,
        owner_membership.status,
        active_owners,
    );
    assert!(
        removal.is_err(),
        "the real active owner is still the sole one until the invite is accepted"
    );

    // Once accepted, it DOES count.
    store
        .set_member_status(org.org_id, invitee.user_id, MemberStatus::Active)
        .await
        .unwrap();
    let active_owners_after_accept = store.count_active_owners(org.org_id).await.unwrap();
    assert_eq!(active_owners_after_accept, 2);

    db.cleanup().await;
}

/// Invite-lifecycle guards: cancel/resend only make sense while an invite
/// is still `Pending`.
#[tokio::test]
async fn invite_lifecycle_guards_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("invite_lifecycle").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgOrganizationStore::new(pool);
    let org = store.create_organization("Invite Co").await.unwrap();
    let invitee = store
        .upsert_user(Uuid::now_v7(), "invitee@invite.test", None)
        .await
        .unwrap();

    store
        .add_member(
            org.org_id,
            invitee.user_id,
            Role::Member,
            MemberStatus::Pending,
        )
        .await
        .unwrap();

    let membership = store
        .get_membership(org.org_id, invitee.user_id)
        .await
        .unwrap();
    assert!(rules::validate_cancel_invite(membership.status).is_ok());
    assert!(rules::validate_resend_invite(membership.status).is_ok());

    store
        .set_member_status(org.org_id, invitee.user_id, MemberStatus::Active)
        .await
        .unwrap();
    let accepted = store
        .get_membership(org.org_id, invitee.user_id)
        .await
        .unwrap();
    assert!(rules::validate_cancel_invite(accepted.status).is_err());
    assert!(rules::validate_resend_invite(accepted.status).is_err());

    db.cleanup().await;
}

/// Ownership transfer preconditions: only the current owner may transfer,
/// and only to an already-active member.
#[tokio::test]
async fn transfer_ownership_guard_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("transfer_ownership").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let store = PgOrganizationStore::new(pool);
    let org = store.create_organization("Transfer Co").await.unwrap();
    let owner = store
        .upsert_user(Uuid::now_v7(), "owner@transfer.test", None)
        .await
        .unwrap();
    let pending_admin = store
        .upsert_user(Uuid::now_v7(), "pending@transfer.test", None)
        .await
        .unwrap();
    let active_admin = store
        .upsert_user(Uuid::now_v7(), "active@transfer.test", None)
        .await
        .unwrap();

    store
        .add_member(org.org_id, owner.user_id, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    store
        .add_member(
            org.org_id,
            pending_admin.user_id,
            Role::Admin,
            MemberStatus::Pending,
        )
        .await
        .unwrap();
    store
        .add_member(
            org.org_id,
            active_admin.user_id,
            Role::Admin,
            MemberStatus::Active,
        )
        .await
        .unwrap();

    let owner_membership = store
        .get_membership(org.org_id, owner.user_id)
        .await
        .unwrap();
    let pending_membership = store
        .get_membership(org.org_id, pending_admin.user_id)
        .await
        .unwrap();
    let active_membership = store
        .get_membership(org.org_id, active_admin.user_id)
        .await
        .unwrap();

    // Can't transfer to a still-pending invite.
    assert!(
        rules::validate_transfer_ownership(owner_membership.role, pending_membership.status)
            .is_err()
    );
    // Can transfer to an active member.
    assert!(
        rules::validate_transfer_ownership(owner_membership.role, active_membership.status).is_ok()
    );
    // A non-owner (even an Admin) can't initiate a transfer at all.
    assert!(
        rules::validate_transfer_ownership(active_membership.role, active_membership.status)
            .is_err()
    );

    db.cleanup().await;
}

/// `PgPermissionCatalog` falls back to the static seed for any role with
/// no override row, and a written override wins once one exists — both
/// against a real table, not an in-memory stand-in.
#[tokio::test]
async fn permission_catalog_resolves_via_static_seed_and_dynamic_override_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("permission_catalog").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let catalog = PgPermissionCatalog::new(pool);

    // No override rows yet: falls straight through to the static seed.
    assert_eq!(
        catalog.resolve(Role::Owner).await.unwrap(),
        vec!["*".to_string()]
    );
    assert_eq!(
        catalog.resolve(Role::Admin).await.unwrap(),
        vec!["*".to_string()]
    );
    assert!(catalog.resolve(Role::Member).await.unwrap().is_empty());
    assert!(catalog.resolve(Role::Viewer).await.unwrap().is_empty());

    // A host writes a dynamic override widening what Member can do —
    // resolve must now return exactly that, not the seed.
    catalog
        .put_override(
            Role::Member,
            &["workflows:read".to_string(), "runs:read".to_string()],
        )
        .await
        .unwrap();
    let member_permissions = catalog.resolve(Role::Member).await.unwrap();
    assert_eq!(
        member_permissions,
        vec!["workflows:read".to_string(), "runs:read".to_string()]
    );

    // Roles with no override are unaffected.
    assert_eq!(
        catalog.resolve(Role::Owner).await.unwrap(),
        vec!["*".to_string()]
    );

    db.cleanup().await;
}

/// Hierarchical groups: a parent/child pair within one org, membership
/// added, and `list_group_members`/`list_groups_for_user` both round-trip
/// against real storage.
#[tokio::test]
async fn create_group_hierarchy_and_list_members_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("group_hierarchy").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let group_store = PgGroupStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "eng@acme.test", Some("Eng Person"))
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let parent = group_store
        .create_group(org.org_id, "Engenharia", None)
        .await
        .unwrap();
    assert_eq!(parent.parent_group_id, None);

    let child = group_store
        .create_group(org.org_id, "Engenharia / Backend", Some(parent.group_id))
        .await
        .unwrap();
    assert_eq!(child.parent_group_id, Some(parent.group_id));

    group_store
        .add_group_member(org.org_id, child.group_id, user.user_id)
        .await
        .unwrap();

    let members = group_store
        .list_group_members(org.org_id, child.group_id)
        .await
        .unwrap();
    assert_eq!(members, vec![user.user_id]);

    // The parent group has no direct members — membership isn't inherited
    // upward by list_group_members (see GroupStore's doc comment: direct
    // members only).
    let parent_members = group_store
        .list_group_members(org.org_id, parent.group_id)
        .await
        .unwrap();
    assert!(parent_members.is_empty());

    let groups_for_org = group_store.list_groups_for_org(org.org_id).await.unwrap();
    assert_eq!(groups_for_org.len(), 2);

    let groups_for_user = group_store
        .list_groups_for_user(org.org_id, user.user_id)
        .await
        .unwrap();
    assert_eq!(groups_for_user.len(), 1);
    assert_eq!(groups_for_user[0].group_id, child.group_id);

    // Removing the member empties the group again.
    group_store
        .remove_group_member(org.org_id, child.group_id, user.user_id)
        .await
        .unwrap();
    assert!(group_store
        .list_group_members(org.org_id, child.group_id)
        .await
        .unwrap()
        .is_empty());

    db.cleanup().await;
}

/// Trust boundary: a group's parent must belong to the SAME org — a
/// `group_id` from a different org must be rejected exactly like a
/// nonexistent one (`EntityNotFound`), not silently accepted because the
/// FK alone can't tell the two orgs apart.
#[tokio::test]
async fn group_parent_must_belong_to_the_same_org_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("group_org_boundary").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let group_store = PgGroupStore::new(pool);

    let org_a = org_store.create_organization("Org A").await.unwrap();
    let org_b = org_store.create_organization("Org B").await.unwrap();

    let group_in_a = group_store
        .create_group(org_a.org_id, "A Team", None)
        .await
        .unwrap();

    // Attempting to create a group in Org B with Org A's group as parent
    // must fail — not silently attach across the org boundary.
    let result = group_store
        .create_group(org_b.org_id, "B Team", Some(group_in_a.group_id))
        .await;
    assert!(
        result.is_err(),
        "a parent group from a different org must be rejected"
    );

    db.cleanup().await;
}

/// Password authentication: correct password succeeds, wrong password and
/// a wholly unknown email both fail identically
/// (`AuthError::InvalidCredentials`) — a caller must not be able to tell
/// the two failure cases apart.
#[tokio::test]
async fn authenticate_with_correct_wrong_and_unknown_credentials_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("authenticate").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = std::sync::Arc::new(PgOrganizationStore::new(pool.clone()));
    let credential_store = std::sync::Arc::new(PgCredentialStore::new(pool));
    let authenticator = PasswordAuthenticator::new(org_store.clone(), credential_store.clone());

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "person@acme.test", Some("Person"))
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let hash = hash_password("correct horse battery staple").unwrap();
    credential_store
        .set_password_hash(user.user_id, &hash)
        .await
        .unwrap();

    // Correct password succeeds.
    let authenticated = authenticator
        .authenticate("person@acme.test", "correct horse battery staple")
        .await
        .unwrap();
    assert_eq!(authenticated.user_id, user.user_id);

    // Email lookup is case-insensitive, matching the unique index.
    let authenticated_mixed_case = authenticator
        .authenticate("Person@Acme.Test", "correct horse battery staple")
        .await
        .unwrap();
    assert_eq!(authenticated_mixed_case.user_id, user.user_id);

    // Wrong password for a REAL user fails.
    let wrong_password_err = authenticator
        .authenticate("person@acme.test", "wrong password")
        .await
        .unwrap_err();
    assert_eq!(
        wrong_password_err,
        hekatekey_identity::credential::AuthError::InvalidCredentials
    );

    // An email with no account at all fails with the EXACT SAME error —
    // this is the property that matters: the caller cannot distinguish
    // "no such user" from "wrong password" from the error value alone.
    let unknown_user_err = authenticator
        .authenticate("nobody@acme.test", "anything")
        .await
        .unwrap_err();
    assert_eq!(unknown_user_err, wrong_password_err);
    assert_eq!(
        unknown_user_err.to_string(),
        wrong_password_err.to_string(),
        "the public error message must not leak which case occurred"
    );

    db.cleanup().await;
}

/// A session, once created, is active; once revoked, `get_session` still
/// returns the row (see `SessionStore::get_session`'s doc comment) but
/// `is_session_active` now says no — and a second revoke call is a
/// harmless no-op.
#[tokio::test]
async fn session_created_then_revoked_is_no_longer_active_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("sessions").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let session_store = PgSessionStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "session@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let session = session_store
        .create_session(
            user.user_id,
            org.org_id,
            Duration::hours(1),
            Some("203.0.113.7"),
            Some("hekatekey-e2e-test/1.0"),
        )
        .await
        .unwrap();
    assert!(is_session_active(&session, Utc::now()));

    let active_sessions = session_store
        .list_active_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert_eq!(active_sessions.len(), 1);
    assert_eq!(active_sessions[0].session_id, session.session_id);

    session_store
        .touch_session(session.session_id)
        .await
        .unwrap();

    session_store
        .revoke_session(session.session_id)
        .await
        .unwrap();

    let fetched = session_store.get_session(session.session_id).await.unwrap();
    assert!(fetched.revoked_at.is_some());
    assert!(
        !is_session_active(&fetched, Utc::now()),
        "a revoked session must never be reported active"
    );

    // No longer shows up in the active-sessions listing either.
    let active_after_revoke = session_store
        .list_active_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert!(active_after_revoke.is_empty());

    // Revoking twice is a harmless no-op — still succeeds.
    session_store
        .revoke_session(session.session_id)
        .await
        .unwrap();

    // revoke_all_sessions_for_user on a user with zero active sessions
    // returns 0, not an error.
    let revoked_count = session_store
        .revoke_all_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert_eq!(revoked_count, 0);

    db.cleanup().await;
}

/// `revoke_all_sessions_for_user` ("sign out everywhere") revokes every
/// active session for that user in one call and reports how many it
/// revoked.
#[tokio::test]
async fn revoke_all_sessions_for_user_signs_out_everywhere_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("sessions_revoke_all").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let session_store = PgSessionStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "multi-device@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    for _ in 0..3 {
        session_store
            .create_session(user.user_id, org.org_id, Duration::hours(1), None, None)
            .await
            .unwrap();
    }
    assert_eq!(
        session_store
            .list_active_sessions_for_user(user.user_id)
            .await
            .unwrap()
            .len(),
        3
    );

    let revoked = session_store
        .revoke_all_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert_eq!(revoked, 3);
    assert!(session_store
        .list_active_sessions_for_user(user.user_id)
        .await
        .unwrap()
        .is_empty());

    db.cleanup().await;
}

/// A key minted with no scopes reads back with none, and the column never
/// holds NULL: an empty list is the only spelling of "nothing".
#[tokio::test]
async fn a_key_without_scopes_reads_back_empty_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("empty_scopes").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let client_store = PgClientStore::new(pool.clone());

    let org = org_store.create_organization("Empty Inc").await.unwrap();
    let hash = hash_client_secret("svc_empty_secret").unwrap();
    let client = client_store
        .create_client(org.org_id, "no-scopes", &hash, ScopeSet::empty())
        .await
        .unwrap();
    assert!(client.scopes.is_empty());

    let refused = sqlx::query("UPDATE hekatekey_clients SET scopes = NULL WHERE client_id = $1")
        .bind(client.client_id)
        .execute(&pool)
        .await;
    assert!(refused.is_err(), "scopes is NOT NULL");

    let listed = client_store.list_clients(org.org_id).await.unwrap();
    assert_eq!(listed.len(), 1);
    assert!(listed[0].scopes.is_empty());

    db.cleanup().await;
}

/// A rotated client secret invalidates the old one immediately, and a
/// revoked client's secret never verifies again even with the current
/// (correct, un-rotated) secret.
#[tokio::test]
async fn client_secret_rotation_invalidates_the_old_secret_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("client_secrets").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let client_store = PgClientStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();

    let original_secret = "svc_original_secret_value";
    let original_hash = hash_client_secret(original_secret).unwrap();
    let client = client_store
        .create_client(
            org.org_id,
            "workflow-runner",
            &original_hash,
            ScopeSet::parse(&["read", "run"]).unwrap(),
        )
        .await
        .unwrap();
    // The scopes asked for are the scopes stored — proven against real
    // Postgres, since the column is a TEXT[] round-tripping through sqlx.
    assert_eq!(client.scopes, ScopeSet::parse(&["read", "run"]).unwrap());
    assert!(!client.scopes.allows("author"));

    assert!(client_store
        .verify_client_secret(org.org_id, client.client_id, original_secret)
        .await
        .unwrap());
    assert!(!client_store
        .verify_client_secret(org.org_id, client.client_id, "totally wrong")
        .await
        .unwrap());

    // Rotate to a new secret.
    let new_secret = "svc_rotated_secret_value";
    let new_hash = hash_client_secret(new_secret).unwrap();
    client_store
        .rotate_client_secret(org.org_id, client.client_id, &new_hash)
        .await
        .unwrap();

    // The OLD secret no longer verifies...
    assert!(!client_store
        .verify_client_secret(org.org_id, client.client_id, original_secret)
        .await
        .unwrap());
    // ...but the NEW one does.
    assert!(client_store
        .verify_client_secret(org.org_id, client.client_id, new_secret)
        .await
        .unwrap());

    let rotated = client_store
        .get_client(org.org_id, client.client_id)
        .await
        .unwrap();
    assert!(rotated.secret_rotated_at >= client.secret_rotated_at);

    // Revoke the client entirely — even the CURRENT, correct secret must
    // now fail.
    client_store
        .revoke_client(org.org_id, client.client_id)
        .await
        .unwrap();
    assert!(!client_store
        .verify_client_secret(org.org_id, client.client_id, new_secret)
        .await
        .unwrap());

    let revoked = client_store
        .get_client(org.org_id, client.client_id)
        .await
        .unwrap();
    assert!(revoked.revoked_at.is_some());

    // Listing clients for the org still shows it (revoked, not deleted).
    let clients = client_store.list_clients(org.org_id).await.unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0].client_id, client.client_id);
    assert!(clients[0].revoked_at.is_some());

    db.cleanup().await;
}

/// TOTP enrollment: confirming with the correct code activates it, and a
/// user is not considered `is_totp_enabled` until that confirmation
/// happens — enrolling alone is not enough (see `MfaStore::enroll_totp`'s
/// doc comment).
#[tokio::test]
async fn totp_confirm_with_correct_code_activates_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("totp_confirm_correct").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let mfa_store = PgMfaStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "mfa-confirm@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Not enrolled at all yet.
    assert!(!mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id)
        .await
        .unwrap();
    assert!(enrollment.otpauth_url.starts_with("otpauth://totp/"));

    // Enrolled but NOT yet confirmed: still not "enabled".
    assert!(!mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    let now = Utc::now();
    let code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();

    mfa_store
        .confirm_totp_enrollment(user.user_id, &code)
        .await
        .unwrap();

    assert!(mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    db.cleanup().await;
}

/// A wrong code at confirmation time is rejected, and MFA is NOT activated
/// as a result — a real authenticator app must have been configured with
/// the right secret before this crate ever considers TOTP "on."
#[tokio::test]
async fn totp_confirm_with_wrong_code_is_rejected_and_does_not_activate_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("totp_confirm_wrong").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let mfa_store = PgMfaStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "mfa-confirm-wrong@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    mfa_store
        .enroll_totp(org.org_id, user.user_id)
        .await
        .unwrap();

    let result = mfa_store
        .confirm_totp_enrollment(user.user_id, "000000")
        .await;
    assert!(result.is_err(), "a wrong confirming code must be rejected");

    assert!(
        !mfa_store.is_totp_enabled(user.user_id).await.unwrap(),
        "a rejected confirmation must never activate MFA"
    );

    db.cleanup().await;
}

/// Login-time `verify_totp_code`: a valid code from the current window is
/// accepted, and replaying that EXACT SAME code again (same RFC 6238 time
/// step) is rejected — the replay-prevention guarantee
/// `hekatekey_identity::mfa`'s module doc comment documents.
#[tokio::test]
async fn totp_verify_accepts_current_code_and_rejects_replay_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("totp_verify_replay").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let mfa_store = PgMfaStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "mfa-verify@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id)
        .await
        .unwrap();
    let now = Utc::now();
    let confirm_code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &confirm_code)
        .await
        .unwrap();

    // A fresh code for "now" (the same instant the confirming code was
    // generated for, deliberately — this is exactly the replay scenario:
    // the SAME code confirm already consumed must not also verify).
    let replayed = mfa_store
        .verify_totp_code(user.user_id, &confirm_code)
        .await
        .unwrap();
    assert!(
        !replayed,
        "the code that confirmed enrollment must not verify again"
    );

    // A wrong code never verifies either.
    assert!(!mfa_store
        .verify_totp_code(user.user_id, "000000")
        .await
        .unwrap());

    // Advance to the NEXT time step and generate a genuinely new code —
    // this one must verify, exactly once.
    let next_step_time = now + Duration::seconds(30);
    let next_code = generate_current_totp_code(&enrollment.secret_base32, next_step_time).unwrap();

    // (verify_totp_code checks against the real system clock, so this only
    // reliably passes if `next_code` also matches "now" within the
    // library's skew window — which it does: default skew is 1 step either
    // side of the current one, so a code computed 30s in the future from
    // `now` still falls inside the window `verify_totp_code` checks a few
    // milliseconds after `now` was captured.)
    let first_check = mfa_store
        .verify_totp_code(user.user_id, &next_code)
        .await
        .unwrap();
    assert!(first_check, "a genuinely new code must verify");

    // Replaying that SAME new code again must now fail too.
    let second_check = mfa_store
        .verify_totp_code(user.user_id, &next_code)
        .await
        .unwrap();
    assert!(!second_check, "reusing the same accepted code must fail");

    db.cleanup().await;
}

/// RFC 6238 §5.2: a code is accepted once. Accepting only a counter
/// different from the last one let a used code verify again once an
/// older code still inside the skew window had moved the counter back:
/// the codes for the next and the previous step are both valid now, so
/// next → previous → next accepted the "next" code twice.
#[tokio::test]
async fn totp_verify_refuses_codes_not_newer_than_the_last_accepted_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("totp_verify_monotonic").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let mfa_store = PgMfaStore::new(pool);
    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "mfa-monotonic@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id)
        .await
        .unwrap();
    let now = Utc::now();
    let secret = &enrollment.secret_base32;
    let previous = generate_current_totp_code(secret, now - Duration::seconds(30)).unwrap();
    let current = generate_current_totp_code(secret, now).unwrap();
    let next = generate_current_totp_code(secret, now + Duration::seconds(30)).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &current)
        .await
        .unwrap();

    assert!(
        !mfa_store
            .verify_totp_code(user.user_id, &previous)
            .await
            .unwrap(),
        "a code older than the last accepted one must not verify"
    );
    assert!(mfa_store
        .verify_totp_code(user.user_id, &next)
        .await
        .unwrap());
    assert!(
        !mfa_store
            .verify_totp_code(user.user_id, &current)
            .await
            .unwrap(),
        "the confirming code must not verify after a newer one"
    );
    assert!(
        !mfa_store
            .verify_totp_code(user.user_id, &next)
            .await
            .unwrap(),
        "a used code must never verify again"
    );

    db.cleanup().await;
}

/// Backup codes: a freshly generated code verifies and consumes exactly
/// once — a second attempt with the SAME code fails.
#[tokio::test]
async fn totp_backup_code_is_single_use_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("totp_backup_codes").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let mfa_store = PgMfaStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "mfa-backup@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Backup codes require an ALREADY-active TOTP enrollment.
    let too_early = mfa_store.generate_backup_codes(user.user_id, 5).await;
    assert!(
        too_early.is_err(),
        "backup codes require TOTP to already be enabled"
    );

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id)
        .await
        .unwrap();
    let confirm_code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &confirm_code)
        .await
        .unwrap();

    let codes = mfa_store
        .generate_backup_codes(user.user_id, 5)
        .await
        .unwrap();
    assert_eq!(codes.len(), 5);
    // All 5 codes must be distinct.
    let mut unique = codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 5);

    let first_code = &codes[0];

    // First use succeeds.
    assert!(mfa_store
        .consume_backup_code(user.user_id, first_code)
        .await
        .unwrap());

    // Reusing the SAME code fails — single use, for real.
    assert!(!mfa_store
        .consume_backup_code(user.user_id, first_code)
        .await
        .unwrap());

    // A wrong/unknown code never verifies.
    assert!(!mfa_store
        .consume_backup_code(user.user_id, "00000-00000")
        .await
        .unwrap());

    // A DIFFERENT still-unused code from the same batch still works.
    let second_code = &codes[1];
    assert!(mfa_store
        .consume_backup_code(user.user_id, second_code)
        .await
        .unwrap());

    // Regenerating replaces the whole set — the remaining old codes no
    // longer work.
    let third_code = codes[2].clone();
    let new_codes = mfa_store
        .generate_backup_codes(user.user_id, 3)
        .await
        .unwrap();
    assert_eq!(new_codes.len(), 3);
    assert!(!mfa_store
        .consume_backup_code(user.user_id, &third_code)
        .await
        .unwrap());

    db.cleanup().await;
}

/// `disable_totp` actually deactivates MFA: `is_totp_enabled` flips back to
/// false, the previously valid secret no longer verifies anything, and
/// backup codes are gone too (they cascade with the TOTP row).
#[tokio::test]
async fn totp_disable_deactivates_mfa_and_backup_codes_against_real_postgres() {
    let Some((pool, db)) = isolated_pool("totp_disable").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let org_store = PgOrganizationStore::new(pool.clone());
    let mfa_store = PgMfaStore::new(pool);

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), "mfa-disable@acme.test", None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id)
        .await
        .unwrap();
    let confirm_code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &confirm_code)
        .await
        .unwrap();
    assert!(mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    let backup_codes = mfa_store
        .generate_backup_codes(user.user_id, 3)
        .await
        .unwrap();

    mfa_store.disable_totp(user.user_id).await.unwrap();

    assert!(!mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    // The old code no longer verifies against anything (no active secret
    // left at all).
    let now = Utc::now();
    let would_be_valid_code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();
    assert!(!mfa_store
        .verify_totp_code(user.user_id, &would_be_valid_code)
        .await
        .unwrap());

    // Backup codes are gone too.
    assert!(!mfa_store
        .consume_backup_code(user.user_id, &backup_codes[0])
        .await
        .unwrap());

    // disable_totp is idempotent — calling it again on an already-disabled
    // user is a harmless no-op, not an error.
    mfa_store.disable_totp(user.user_id).await.unwrap();

    db.cleanup().await;
}
