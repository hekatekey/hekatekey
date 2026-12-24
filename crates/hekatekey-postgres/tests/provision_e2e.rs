//! Real-Postgres tests for the account lifecycle pieces an organization
//! needs end to end: atomic signup (`PgProvisioner`), a caller-chosen
//! organization id, renaming, and invitations (`PgInvitationStore`) redeemed by a
//! new or an existing user. Same isolated scratch-database pattern as
//! `identity_e2e.rs`; skipped when `HEKATEKEY_TEST_DATABASE_URL` is not set.

use std::str::FromStr;

use chrono::{Duration, Utc};
use hekatekey_identity::credential::hash_password;
use hekatekey_identity::invitation::{
    generate_invitation_token, hash_invitation_token, invitation_state, InvitationState,
    InvitationStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_postgres::{NewAccount, PgInvitationStore, PgOrganizationStore, PgProvisioner};
use sqlx::postgres::PgConnectOptions;
use sqlx::{ConnectOptions, Row};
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

async fn count(pool: &sqlx::PgPool, table: &str) -> i64 {
    sqlx::query(&format!("SELECT COUNT(*) AS n FROM {table}"))
        .fetch_one(pool)
        .await
        .expect("count")
        .get("n")
}

fn account<'a>(email: &'a str, hash: &'a str) -> NewAccount<'a> {
    NewAccount {
        email,
        display_name: Some("Ada"),
        password_hash: hash,
    }
}

#[tokio::test]
async fn signup_is_atomic_and_rejects_a_taken_email_without_leftovers() {
    let Some((pool, db)) = isolated_pool("signup").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let provisioner = PgProvisioner::new(pool.clone());
    let orgs = PgOrganizationStore::new(pool.clone());
    let hash = hash_password("correct horse battery staple").unwrap();

    let (user, org, membership) = provisioner
        .create_account_with_organization(account("ada@example.com", &hash), "Acme", None)
        .await
        .expect("signup");
    assert_eq!(org.name, "Acme");
    assert_eq!(membership.role, Role::Owner);
    assert_eq!(membership.status, MemberStatus::Active);
    assert_eq!(orgs.count_active_owners(org.org_id).await.unwrap(), 1);
    assert_eq!(
        orgs.list_organizations_for_user(user.user_id)
            .await
            .unwrap()[0]
            .org_id,
        org.org_id
    );

    let organizations_before = count(&pool, "hekatekey_organizations").await;
    let taken = provisioner
        .create_account_with_organization(account("ADA@example.com", &hash), "Other", None)
        .await
        .expect_err("a taken email is rejected");
    assert_eq!(taken.status_code(), 400, "{taken}");
    assert_eq!(
        count(&pool, "hekatekey_organizations").await,
        organizations_before,
        "a failed signup leaves no organization behind"
    );
    assert_eq!(count(&pool, "hekatekey_users").await, 1);
    assert_eq!(count(&pool, "hekatekey_credentials").await, 1);

    db.cleanup().await;
}

#[tokio::test]
async fn an_organization_can_take_a_chosen_id_and_be_renamed() {
    let Some((pool, db)) = isolated_pool("chosen_id").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let provisioner = PgProvisioner::new(pool.clone());
    let orgs = PgOrganizationStore::new(pool.clone());
    let hash = hash_password("pw-one-two-three").unwrap();
    let chosen = Uuid::new_v4();

    let (_, org, _) = provisioner
        .create_account_with_organization(
            account("owner@example.com", &hash),
            "Legacy",
            Some(chosen),
        )
        .await
        .expect("signup with a chosen organization id");
    assert_eq!(org.org_id, chosen);

    let renamed = orgs
        .rename_organization(chosen, "Legacy Corp")
        .await
        .unwrap();
    assert_eq!(renamed.name, "Legacy Corp");
    assert!(orgs
        .rename_organization(Uuid::new_v4(), "Nope")
        .await
        .is_err());

    let direct = orgs
        .create_organization_with_id(Uuid::new_v4(), "Direct")
        .await
        .unwrap();
    assert_eq!(direct.timezone, "UTC");
    assert!(
        orgs.create_organization_with_id(chosen, "Duplicate")
            .await
            .is_err(),
        "an id already in use is refused"
    );

    db.cleanup().await;
}

#[tokio::test]
async fn an_invitation_is_redeemed_once_by_a_new_user() {
    let Some((pool, db)) = isolated_pool("invite_new").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let provisioner = PgProvisioner::new(pool.clone());
    let invitations = PgInvitationStore::new(pool.clone());
    let orgs = PgOrganizationStore::new(pool.clone());
    let hash = hash_password("owner-password").unwrap();
    let (owner, org, _) = provisioner
        .create_account_with_organization(account("owner@example.com", &hash), "Acme", None)
        .await
        .unwrap();

    let token = generate_invitation_token();
    let created = invitations
        .create_invitation(
            org.org_id,
            "grace@example.com",
            Role::Admin,
            owner.user_id,
            &hash_invitation_token(&token),
            Duration::days(7),
        )
        .await
        .unwrap();
    let fetched = invitations
        .get_invitation_by_token_hash(&hash_invitation_token(&token))
        .await
        .unwrap();
    assert_eq!(fetched.invitation_id, created.invitation_id);
    assert_eq!(
        invitation_state(&fetched, Utc::now()),
        InvitationState::Pending
    );
    assert!(invitations
        .get_invitation_by_token_hash(&hash_invitation_token("not-the-token"))
        .await
        .is_err());
    assert_eq!(
        invitations
            .list_open_invitations(org.org_id)
            .await
            .unwrap()
            .len(),
        1
    );

    // The account email must be the invited one.
    let grace_hash = hash_password("grace-password").unwrap();
    assert!(provisioner
        .create_account_from_invitation(account("someone@example.com", &grace_hash), &fetched)
        .await
        .is_err());

    let (grace, membership) = provisioner
        .create_account_from_invitation(account("grace@example.com", &grace_hash), &fetched)
        .await
        .expect("redeem");
    assert_eq!(membership.role, Role::Admin);
    assert_eq!(membership.status, MemberStatus::Active);
    assert_eq!(
        orgs.get_membership(org.org_id, grace.user_id)
            .await
            .unwrap()
            .role,
        Role::Admin
    );
    let after = invitations
        .get_invitation_by_token_hash(&hash_invitation_token(&token))
        .await
        .unwrap();
    assert_eq!(
        invitation_state(&after, Utc::now()),
        InvitationState::Accepted
    );
    assert!(invitations
        .list_open_invitations(org.org_id)
        .await
        .unwrap()
        .is_empty());

    // A second redemption fails and creates nothing.
    let users_before = count(&pool, "hekatekey_users").await;
    assert!(provisioner
        .create_account_from_invitation(account("grace@example.com", &grace_hash), &after)
        .await
        .is_err());
    assert_eq!(count(&pool, "hekatekey_users").await, users_before);

    db.cleanup().await;
}

#[tokio::test]
async fn an_existing_user_joins_and_a_failed_join_keeps_the_invitation_open() {
    let Some((pool, db)) = isolated_pool("invite_existing").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let provisioner = PgProvisioner::new(pool.clone());
    let invitations = PgInvitationStore::new(pool.clone());
    let orgs = PgOrganizationStore::new(pool.clone());
    let hash = hash_password("pw").unwrap();
    let (owner, acme, _) = provisioner
        .create_account_with_organization(account("owner@example.com", &hash), "Acme", None)
        .await
        .unwrap();
    let (linus, other, _) = provisioner
        .create_account_with_organization(account("linus@example.com", &hash), "Other", None)
        .await
        .unwrap();

    let token = generate_invitation_token();
    let invitation = invitations
        .create_invitation(
            acme.org_id,
            "linus@example.com",
            Role::Viewer,
            owner.user_id,
            &hash_invitation_token(&token),
            Duration::days(1),
        )
        .await
        .unwrap();
    let membership = provisioner
        .join_organization_from_invitation(linus.user_id, &invitation)
        .await
        .expect("join");
    assert_eq!(membership.role, Role::Viewer);
    assert_eq!(
        orgs.list_organizations_for_user(linus.user_id)
            .await
            .unwrap()
            .len(),
        2
    );

    // Already a member: the join fails and the new invitation stays open.
    let again = invitations
        .create_invitation(
            acme.org_id,
            "linus@example.com",
            Role::Member,
            owner.user_id,
            &hash_invitation_token(&generate_invitation_token()),
            Duration::days(1),
        )
        .await
        .unwrap();
    assert!(provisioner
        .join_organization_from_invitation(linus.user_id, &again)
        .await
        .is_err());
    let open = invitations
        .list_open_invitations(acme.org_id)
        .await
        .unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].invitation_id, again.invitation_id);

    // Revocation is scoped to the organization that owns the invitation.
    assert!(invitations
        .revoke_invitation(other.org_id, again.invitation_id)
        .await
        .is_err());
    invitations
        .revoke_invitation(acme.org_id, again.invitation_id)
        .await
        .unwrap();
    assert!(invitations
        .list_open_invitations(acme.org_id)
        .await
        .unwrap()
        .is_empty());
    assert!(!invitations
        .mark_invitation_accepted(again.invitation_id)
        .await
        .unwrap());

    db.cleanup().await;
}

#[tokio::test]
async fn an_expired_invitation_cannot_be_redeemed() {
    let Some((pool, db)) = isolated_pool("invite_expired").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let provisioner = PgProvisioner::new(pool.clone());
    let invitations = PgInvitationStore::new(pool.clone());
    let hash = hash_password("pw").unwrap();
    let (owner, org, _) = provisioner
        .create_account_with_organization(account("owner@example.com", &hash), "Acme", None)
        .await
        .unwrap();
    let token = generate_invitation_token();
    let expired = invitations
        .create_invitation(
            org.org_id,
            "late@example.com",
            Role::Member,
            owner.user_id,
            &hash_invitation_token(&token),
            Duration::seconds(-1),
        )
        .await
        .unwrap();
    assert_eq!(
        invitation_state(&expired, Utc::now()),
        InvitationState::Expired
    );
    assert!(provisioner
        .create_account_from_invitation(account("late@example.com", &hash), &expired)
        .await
        .is_err());
    assert_eq!(count(&pool, "hekatekey_users").await, 1);

    db.cleanup().await;
}
