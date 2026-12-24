//! Real-Postgres tests for `PgAdminStore` (member suspension, account
//! disable, organization suspension, the platform-operator registry and
//! organization-scoped session administration). Same isolated scratch
//! database per test as `identity_e2e.rs`; skipped when `HEKATEKEY_TEST_DATABASE_URL`
//! isn't set.

use std::str::FromStr;

use chrono::Duration;
use hekatekey_identity::admin::{session_ref, MemberQuery, SessionAdminStore, UserAdminStore};
use hekatekey_identity::org_store::{Organization, OrganizationStore, User};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::SessionStore;
use hekatekey_postgres::{PgAdminStore, PgOrganizationStore, PgSessionStore};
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
    let db_name = format!("hekatekey_admin_{label}_{}", Uuid::new_v4().simple());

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

async fn user(orgs: &PgOrganizationStore, email: &str, name: Option<&str>) -> User {
    orgs.upsert_user(Uuid::now_v7(), email, name).await.unwrap()
}

/// An organization with an active owner, an active admin, an active member
/// and a pending viewer.
async fn seeded_org(orgs: &PgOrganizationStore, name: &str) -> (Organization, [User; 4]) {
    let org = orgs.create_organization(name).await.unwrap();
    let slug = name.to_ascii_lowercase().replace(' ', "");
    let owner = user(orgs, &format!("owner@{slug}.test"), Some("Olga Owner")).await;
    let admin = user(orgs, &format!("admin@{slug}.test"), Some("Adam Admin")).await;
    let member = user(
        orgs,
        &format!("member@{slug}.test"),
        Some("Mia 100%_Member"),
    )
    .await;
    let viewer = user(orgs, &format!("viewer@{slug}.test"), None).await;
    for (who, role, status) in [
        (&owner, Role::Owner, MemberStatus::Active),
        (&admin, Role::Admin, MemberStatus::Active),
        (&member, Role::Member, MemberStatus::Active),
        (&viewer, Role::Viewer, MemberStatus::Pending),
    ] {
        orgs.add_member(org.org_id, who.user_id, role, status)
            .await
            .unwrap();
    }
    (org, [owner, admin, member, viewer])
}

fn page(limit: u32) -> MemberQuery {
    MemberQuery {
        limit,
        ..Default::default()
    }
}

#[tokio::test]
async fn member_directory_searches_filters_pages_and_reports_activity() {
    let Some((pool, db)) = isolated_pool("directory").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let admin_store = PgAdminStore::new(pool.clone());
    let (org, [owner, admin, member, viewer]) = seeded_org(&orgs, "Acme").await;
    let (other, _) = seeded_org(&orgs, "Other Co").await;

    let (all, total) = admin_store
        .list_member_records(org.org_id, &page(50))
        .await
        .unwrap();
    assert_eq!(total, 4);
    assert_eq!(
        all.iter().map(|r| r.user.user_id).collect::<Vec<_>>(),
        vec![owner.user_id, admin.user_id, member.user_id, viewer.user_id],
        "oldest membership first, and never another organization's members"
    );
    assert!(all.iter().all(|r| r.last_sign_in_at.is_none()));

    // Pagination: total ignores limit/offset.
    let (second, total) = admin_store
        .list_member_records(
            org.org_id,
            &MemberQuery {
                limit: 2,
                offset: 2,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(total, 4);
    assert_eq!(second.len(), 2);
    assert_eq!(second[0].user.user_id, member.user_id);

    // Search matches email or display name, case-insensitively, and
    // treats % and _ literally.
    let search = |q: &str| MemberQuery {
        search: Some(q.to_string()),
        limit: 50,
        ..Default::default()
    };
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("ADAM"))
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].user.user_id, admin.user_id);
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("100%_"))
        .await
        .unwrap();
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].user.user_id, member.user_id);
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("%"))
        .await
        .unwrap();
    assert_eq!(hits.len(), 1, "a lone % is not a wildcard");
    let (hits, _) = admin_store
        .list_member_records(org.org_id, &search("viewer@acme"))
        .await
        .unwrap();
    assert_eq!(hits[0].user.user_id, viewer.user_id);

    // Status and suspension filters.
    let (pending, _) = admin_store
        .list_member_records(
            org.org_id,
            &MemberQuery {
                status: Some(MemberStatus::Pending),
                limit: 50,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    admin_store
        .set_member_suspended(org.org_id, member.user_id, true)
        .await
        .unwrap();
    let (suspended, total) = admin_store
        .list_member_records(
            org.org_id,
            &MemberQuery {
                suspended: Some(true),
                limit: 50,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!((suspended.len(), total), (1, 1));
    assert_eq!(suspended[0].user.user_id, member.user_id);
    assert!(suspended[0].suspended_at.is_some());

    // Activity comes from this organization's sessions only.
    let s = sessions
        .create_session(owner.user_id, org.org_id, Duration::hours(1), None, None)
        .await
        .unwrap();
    orgs.add_member(
        other.org_id,
        owner.user_id,
        Role::Member,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    let record = admin_store
        .get_member_record(org.org_id, owner.user_id)
        .await
        .unwrap();
    assert_eq!(record.last_sign_in_at, Some(s.created_at));
    assert!(record.last_seen_at.is_some());
    assert!(record.is_usable_owner());
    let elsewhere = admin_store
        .get_member_record(other.org_id, owner.user_id)
        .await
        .unwrap();
    assert_eq!(elsewhere.last_sign_in_at, None);

    // A member of another organization is not found here.
    let outsider = user(&orgs, "outsider@else.test", None).await;
    orgs.add_member(
        other.org_id,
        outsider.user_id,
        Role::Admin,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    let err = admin_store
        .get_member_record(org.org_id, outsider.user_id)
        .await
        .unwrap_err();
    assert_eq!(err.status_code(), 404);

    db.cleanup().await;
}

#[tokio::test]
async fn suspension_disable_and_org_suspension_drive_access_state_and_owner_count() {
    let Some((pool, db)) = isolated_pool("access").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let admin_store = PgAdminStore::new(pool.clone());
    let (org, [owner, admin, member, _]) = seeded_org(&orgs, "Blocky").await;

    assert!(!admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());
    assert_eq!(
        admin_store.count_usable_owners(org.org_id).await.unwrap(),
        1
    );

    // Member suspension: timestamp is sticky, then cleared.
    admin_store
        .set_member_suspended(org.org_id, member.user_id, true)
        .await
        .unwrap();
    let first = admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap();
    assert!(first.membership_suspended_at.is_some() && first.is_blocked());
    admin_store
        .set_member_suspended(org.org_id, member.user_id, true)
        .await
        .unwrap();
    let again = admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap();
    assert_eq!(first.membership_suspended_at, again.membership_suspended_at);
    admin_store
        .set_member_suspended(org.org_id, member.user_id, false)
        .await
        .unwrap();
    assert!(!admin_store
        .access_state(Some(member.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());
    // Suspending a non-member is a 404.
    assert_eq!(
        admin_store
            .set_member_suspended(org.org_id, Uuid::now_v7(), true)
            .await
            .unwrap_err()
            .status_code(),
        404
    );

    // Owner count excludes suspended owners and disabled accounts.
    let second_owner = user(&orgs, "second@blocky.test", None).await;
    orgs.add_member(
        org.org_id,
        second_owner.user_id,
        Role::Owner,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    assert_eq!(
        admin_store.count_usable_owners(org.org_id).await.unwrap(),
        2
    );
    admin_store
        .set_member_suspended(org.org_id, second_owner.user_id, true)
        .await
        .unwrap();
    assert_eq!(
        admin_store.count_usable_owners(org.org_id).await.unwrap(),
        1
    );
    admin_store
        .set_user_disabled(owner.user_id, true)
        .await
        .unwrap();
    assert_eq!(
        admin_store.count_usable_owners(org.org_id).await.unwrap(),
        0
    );
    // ...while the pre-existing active-owner count is unchanged.
    assert_eq!(orgs.count_active_owners(org.org_id).await.unwrap(), 2);

    // Account disable blocks the user in every organization.
    let state = admin_store
        .access_state(Some(owner.user_id), org.org_id)
        .await
        .unwrap();
    assert!(state.user_disabled_at.is_some() && state.is_blocked());
    admin_store
        .set_user_disabled(owner.user_id, false)
        .await
        .unwrap();
    assert!(!admin_store
        .access_state(Some(owner.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());
    assert_eq!(
        admin_store
            .set_user_disabled(Uuid::now_v7(), true)
            .await
            .unwrap_err()
            .status_code(),
        404
    );

    // Organization suspension blocks members and API keys (no user).
    admin_store
        .set_organization_suspended(org.org_id, true)
        .await
        .unwrap();
    assert!(admin_store
        .access_state(Some(admin.user_id), org.org_id)
        .await
        .unwrap()
        .is_blocked());
    assert!(admin_store
        .access_state(None, org.org_id)
        .await
        .unwrap()
        .is_blocked());
    admin_store
        .set_organization_suspended(org.org_id, false)
        .await
        .unwrap();
    assert!(!admin_store
        .access_state(None, org.org_id)
        .await
        .unwrap()
        .is_blocked());
    assert_eq!(
        admin_store
            .set_organization_suspended(Uuid::now_v7(), true)
            .await
            .unwrap_err()
            .status_code(),
        404
    );

    db.cleanup().await;
}

#[tokio::test]
async fn platform_admin_registry_grants_and_revokes_idempotently() {
    let Some((pool, db)) = isolated_pool("operators").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let admin_store = PgAdminStore::new(pool.clone());
    let operator = user(&orgs, "ops@platform.test", None).await;

    assert!(!admin_store
        .is_platform_admin(operator.user_id)
        .await
        .unwrap());
    admin_store
        .grant_platform_admin(operator.user_id)
        .await
        .unwrap();
    admin_store
        .grant_platform_admin(operator.user_id)
        .await
        .unwrap();
    assert!(admin_store
        .is_platform_admin(operator.user_id)
        .await
        .unwrap());
    admin_store
        .revoke_platform_admin(operator.user_id)
        .await
        .unwrap();
    admin_store
        .revoke_platform_admin(operator.user_id)
        .await
        .unwrap();
    assert!(!admin_store
        .is_platform_admin(operator.user_id)
        .await
        .unwrap());

    db.cleanup().await;
}

#[tokio::test]
async fn session_administration_never_crosses_the_organization_boundary() {
    let Some((pool, db)) = isolated_pool("sessions").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let sessions = PgSessionStore::new(pool.clone());
    let admin_store = PgAdminStore::new(pool.clone());
    let (org, [owner, _, member, _]) = seeded_org(&orgs, "Home").await;
    let (other, _) = seeded_org(&orgs, "Away").await;
    orgs.add_member(
        other.org_id,
        member.user_id,
        Role::Member,
        MemberStatus::Active,
    )
    .await
    .unwrap();

    let ttl = Duration::hours(1);
    let m1 = sessions
        .create_session(
            member.user_id,
            org.org_id,
            ttl,
            Some("10.0.0.1"),
            Some("ua-1"),
        )
        .await
        .unwrap();
    let m2 = sessions
        .create_session(member.user_id, org.org_id, ttl, None, None)
        .await
        .unwrap();
    let m_away = sessions
        .create_session(member.user_id, other.org_id, ttl, None, None)
        .await
        .unwrap();
    let o1 = sessions
        .create_session(owner.user_id, org.org_id, ttl, None, None)
        .await
        .unwrap();
    let expired = sessions
        .create_session(
            member.user_id,
            org.org_id,
            Duration::seconds(-1),
            None,
            None,
        )
        .await
        .unwrap();

    let listed = admin_store
        .list_active_sessions_for_org(org.org_id, None)
        .await
        .unwrap();
    let ids: Vec<Uuid> = listed.iter().map(|s| s.session_id).collect();
    assert_eq!(ids, vec![o1.session_id, m2.session_id, m1.session_id]);
    assert!(!ids.contains(&m_away.session_id) && !ids.contains(&expired.session_id));
    assert_eq!(listed[2].ip_address.as_deref(), Some("10.0.0.1"));
    assert_eq!(listed[2].user_agent.as_deref(), Some("ua-1"));

    let only_member = admin_store
        .list_active_sessions_for_org(org.org_id, Some(member.user_id))
        .await
        .unwrap();
    assert_eq!(only_member.len(), 2);
    assert_ne!(session_ref(m1.session_id), session_ref(m2.session_id));

    // Signing the member out of Home leaves their Away session alone.
    assert_eq!(
        admin_store
            .revoke_sessions_for_user_in_org(org.org_id, member.user_id)
            .await
            .unwrap(),
        2
    );
    assert!(sessions
        .get_session(m1.session_id)
        .await
        .unwrap()
        .revoked_at
        .is_some());
    assert!(sessions
        .get_session(m_away.session_id)
        .await
        .unwrap()
        .revoked_at
        .is_none());
    assert!(sessions
        .get_session(o1.session_id)
        .await
        .unwrap()
        .revoked_at
        .is_none());
    // Already revoked: nothing more to count.
    assert_eq!(
        admin_store
            .revoke_sessions_for_user_in_org(org.org_id, member.user_id)
            .await
            .unwrap(),
        0
    );

    // Revoking a whole organization's sessions leaves others alone.
    assert_eq!(
        admin_store
            .revoke_all_sessions_for_org(org.org_id)
            .await
            .unwrap(),
        1
    );
    assert!(admin_store
        .list_active_sessions_for_org(org.org_id, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        admin_store
            .list_active_sessions_for_org(other.org_id, None)
            .await
            .unwrap()
            .len(),
        1
    );

    db.cleanup().await;
}
