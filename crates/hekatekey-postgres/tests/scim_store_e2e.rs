//! Real-Postgres tests for `PgScimStore`: the revision guard on
//! read-modify-write, organization scoping, owner protection inside the
//! transaction, account linking and deletion, and rows following the
//! membership. Isolated scratch database per test; skipped when
//! `HEKATEKEY_TEST_DATABASE_URL` isn't set.

use std::str::FromStr;

use hekatekey_identity::keycloak_storage::KeycloakStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{
    AccountEmail, GroupWrite, ScimStore, ScimStoreError, ScimTokenStore, UserWrite,
};
use hekatekey_identity::scim::token::{hash_scim_token, NewScimToken};
use hekatekey_postgres::{PgKeycloakStore, PgOrganizationStore, PgScimStore};
use serde_json::{json, Map, Value};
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
    let db_name = format!("hekatekey_scim_{label}_{}", Uuid::new_v4().simple());
    let mut admin_conn = admin_opts
        .clone()
        .connect()
        .await
        .expect("admin connection");
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&mut admin_conn)
        .await
        .expect("create scratch database");
    let pool = hekatekey_postgres::connect_and_migrate_with_options(
        hekatekey_postgres::PgPoolOptions::new().max_connections(10),
        opts.database(&db_name),
    )
    .await
    .expect("connect + migrate");
    Some((
        pool,
        TestDb {
            admin_opts,
            db_name,
        },
    ))
}

fn write(user_name: &str, email: &str) -> UserWrite {
    let mut document = Map::new();
    document.insert("emails".into(), json!([{ "value": email }]));
    UserWrite {
        user_name: user_name.into(),
        user_name_key: user_name_key(user_name).unwrap(),
        document,
        domain: "default".into(),
        external_id: None,
        role: None,
        active: None,
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(Some(email.into())),
        account_display_name: None,
        allow_existing_account: true,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    }
}

#[tokio::test]
async fn writes_check_the_revision_and_stay_in_their_organization() {
    let Some((pool, db)) = isolated_pool("revision").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let store = PgScimStore::new(pool.clone());
    let acme = orgs.create_organization("Acme").await.unwrap();
    let other = orgs.create_organization("Other").await.unwrap();

    let created = store
        .create_user(acme.org_id, &write("ann", "ann@example.com"))
        .await
        .unwrap();
    assert!(created.account_created);
    let record = store
        .get_user(acme.org_id, "default", created.user_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.revision, 1);
    assert_eq!(record.role, Role::Member);
    assert_eq!(record.status, MemberStatus::Active);

    let mut next = write("ann", "ann@example.com");
    next.document
        .insert("title".into(), Value::String("Guide".into()));
    store
        .update_user(acme.org_id, created.user_id, 1, &next)
        .await
        .unwrap();
    // A writer that read revision 1 lost the race.
    let stale = store
        .update_user(acme.org_id, created.user_id, 1, &next)
        .await;
    assert!(
        matches!(stale, Err(ScimStoreError::RevisionMismatch)),
        "{stale:?}"
    );

    // Another organization neither sees nor touches the user.
    assert!(store
        .get_user(other.org_id, "default", created.user_id)
        .await
        .unwrap()
        .is_none());
    let foreign = store
        .update_user(other.org_id, created.user_id, 2, &next)
        .await;
    assert!(
        matches!(foreign, Err(ScimStoreError::NotFound)),
        "{foreign:?}"
    );
    let foreign = store.delete_user(other.org_id, created.user_id).await;
    assert!(
        matches!(foreign, Err(ScimStoreError::NotFound)),
        "{foreign:?}"
    );
    assert!(store
        .list_users(other.org_id, "default")
        .await
        .unwrap()
        .is_empty());

    // Groups too.
    let group = store
        .create_group(
            acme.org_id,
            &GroupWrite {
                display_name: "Guides".into(),
                members: vec![created.user_id],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    assert!(store
        .get_group(other.org_id, "default", group)
        .await
        .unwrap()
        .is_none());
    let foreign = store
        .create_group(
            other.org_id,
            &GroupWrite {
                display_name: "Stolen".into(),
                members: vec![created.user_id],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await;
    assert!(
        matches!(foreign, Err(ScimStoreError::InvalidValue(_))),
        "{foreign:?}"
    );

    // A name changed by the Keycloak Admin API is a new revision, of a group
    // of that organization only.
    let keycloak = PgKeycloakStore::new(pool.clone());
    for (org, revision) in [(other.org_id, 1), (acme.org_id, 2)] {
        keycloak.rename_group(org, group, "Leads").await.unwrap();
        let read = store.get_group(acme.org_id, "default", group).await;
        assert_eq!(read.unwrap().unwrap().revision, revision);
    }

    // Removing the membership another way takes the SCIM rows with it.
    orgs.remove_member(acme.org_id, created.user_id)
        .await
        .unwrap();
    assert!(store
        .get_user(acme.org_id, "default", created.user_id)
        .await
        .unwrap()
        .is_none());
    let rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM hekatekey_scim_users WHERE user_id = $1")
            .bind(created.user_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(rows, 0);
    db.cleanup().await;
}

#[tokio::test]
async fn owners_are_protected_and_linked_accounts_survive_deletion() {
    let Some((pool, db)) = isolated_pool("owners").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let store = PgScimStore::new(pool.clone());
    let acme = orgs.create_organization("Acme").await.unwrap();
    let owner = orgs
        .upsert_user(Uuid::now_v7(), Some("owner@example.com"), None)
        .await
        .unwrap();
    orgs.add_member(
        acme.org_id,
        owner.user_id,
        Role::Owner,
        MemberStatus::Active,
    )
    .await
    .unwrap();

    // Linking the owner cannot rename them without owner authority; with it,
    // they stay owner and demoting or deactivating is refused.
    assert!(matches!(
        store
            .create_user(acme.org_id, &write("boss", "OWNER@example.com"))
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    let mut link_as_owner = write("boss", "OWNER@example.com");
    link_as_owner.acting_as = Role::Owner;
    let linked = store
        .create_user(acme.org_id, &link_as_owner)
        .await
        .unwrap();
    assert_eq!(linked.user_id, owner.user_id);
    assert!(!linked.account_created);
    let mut demote = write("boss", "owner@example.com");
    demote.role = Some(Role::Member);
    assert!(matches!(
        store
            .update_user(acme.org_id, owner.user_id, 1, &demote)
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    let mut deactivate = write("boss", "owner@example.com");
    deactivate.active = Some(false);
    assert!(matches!(
        store
            .update_user(acme.org_id, owner.user_id, 1, &deactivate)
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    assert!(matches!(
        store.delete_user(acme.org_id, owner.user_id).await,
        Err(ScimStoreError::OwnerProtected)
    ));
    let mut promote = write("cat", "cat@example.com");
    promote.role = Some(Role::Owner);
    assert!(matches!(
        store.create_user(acme.org_id, &promote).await,
        Err(ScimStoreError::Forbidden(_))
    ));

    // Group membership changes on an owner require owner authority.
    let member = store
        .create_user(acme.org_id, &write("mem", "mem@example.com"))
        .await
        .unwrap();
    assert!(matches!(
        store
            .create_group(
                acme.org_id,
                &GroupWrite {
                    display_name: "Leadership".into(),
                    members: vec![owner.user_id],
                    domain: "default".into(),
                    external_id: None,
                    acting_as: Role::Admin,
                },
            )
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    let group = store
        .create_group(
            acme.org_id,
            &GroupWrite {
                display_name: "Leadership".into(),
                members: vec![owner.user_id],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Owner,
            },
        )
        .await
        .unwrap();
    // Admin may rename and add/remove non-owners while keeping the owner untouched.
    store
        .update_group(
            acme.org_id,
            group,
            1,
            &GroupWrite {
                display_name: "Core".into(),
                members: vec![owner.user_id, member.user_id],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    // Admin cannot remove the owner or delete the group while the owner is in it.
    assert!(matches!(
        store
            .update_group(
                acme.org_id,
                group,
                2,
                &GroupWrite {
                    display_name: "Core".into(),
                    members: vec![member.user_id],
                    domain: "default".into(),
                    external_id: None,
                    acting_as: Role::Admin,
                },
            )
            .await,
        Err(ScimStoreError::OwnerProtected)
    ));
    assert!(matches!(
        store.delete_group(acme.org_id, group, Role::Admin).await,
        Err(ScimStoreError::OwnerProtected)
    ));
    // Owner can remove themselves from the group, and then an Admin can delete it.
    store
        .update_group(
            acme.org_id,
            group,
            2,
            &GroupWrite {
                display_name: "Core".into(),
                members: vec![member.user_id],
                domain: "default".into(),
                external_id: None,
                acting_as: Role::Owner,
            },
        )
        .await
        .unwrap();
    store
        .delete_group(acme.org_id, group, Role::Admin)
        .await
        .unwrap();

    // Another organization cannot link an existing account through SCIM
    // until the user is already a member (e.g. after accepting an invitation).
    let other = orgs.create_organization("Other").await.unwrap();
    assert!(matches!(
        store
            .create_user(other.org_id, &write("o", "owner@example.com"))
            .await,
        Err(ScimStoreError::Conflict(_))
    ));
    orgs.add_member(
        other.org_id,
        owner.user_id,
        Role::Member,
        MemberStatus::Active,
    )
    .await
    .unwrap();
    let linked_elsewhere = store
        .create_user(other.org_id, &write("o", "owner@example.com"))
        .await
        .unwrap();
    assert!(!linked_elsewhere.account_created);
    let deleted = store
        .delete_user(other.org_id, owner.user_id)
        .await
        .unwrap();
    assert!(!deleted.account_deleted);
    assert!(orgs.get_user(owner.user_id).await.is_ok());
    db.cleanup().await;
}

#[tokio::test]
async fn tokens_are_found_by_hash_and_revoked_per_organization() {
    let Some((pool, db)) = isolated_pool("tokens").await else {
        eprintln!("skipping: HEKATEKEY_TEST_DATABASE_URL not set");
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let store = PgScimStore::new(pool.clone());
    let acme = orgs.create_organization("Acme").await.unwrap();
    let other = orgs.create_organization("Other").await.unwrap();
    let token = store
        .create_token(&NewScimToken {
            org_id: acme.org_id,
            name: "entra".into(),
            provisioning_domain: "entra".into(),
            read_only: false,
            created_by: None,
            expires_at: chrono::Utc::now() + chrono::Duration::days(1),
            token_hash: hash_scim_token("wsscim_x"),
        })
        .await
        .unwrap();
    let found = store
        .find_token(&hash_scim_token("wsscim_x"))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found.token_id, token.token_id);
    assert!(store
        .find_token(&hash_scim_token("wsscim_y"))
        .await
        .unwrap()
        .is_none());
    // Another organization cannot revoke it.
    assert!(!store
        .revoke_token(other.org_id, token.token_id)
        .await
        .unwrap());
    assert!(store
        .revoke_token(acme.org_id, token.token_id)
        .await
        .unwrap());
    assert!(!store
        .revoke_token(acme.org_id, token.token_id)
        .await
        .unwrap());
    let found = store
        .find_token(&hash_scim_token("wsscim_x"))
        .await
        .unwrap()
        .unwrap();
    assert!(found.revoked_at.is_some());
    store.touch_token(token.token_id).await.unwrap();
    db.cleanup().await;
}

/// Data from before a name and an email were checked together: the member
/// can still be edited and deactivated, and only a new value is checked.
#[tokio::test]
async fn an_old_collision_does_not_block_other_changes() {
    let Some((pool, db)) = isolated_pool("collision").await else {
        return;
    };
    let orgs = PgOrganizationStore::new(pool.clone());
    let store = PgScimStore::new(pool.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let ann = write("ann", "ann@example.com");
    let ann = store.create_user(acme, &ann).await.unwrap().user_id;
    let bob = write("bob", "bob@example.com");
    let bob = store.create_user(acme, &bob).await.unwrap().user_id;
    for key in ["user_name", "user_name_key"] {
        let sql = format!("UPDATE hekatekey_scim_users SET {key} = $1 WHERE user_id = $2");
        let stored = sqlx::query(&sql).bind("bob@example.com").bind(ann);
        stored.execute(&pool).await.unwrap();
    }

    // Ann is called what Bob's email is.
    let mut next = write("bob@example.com", "ann@example.com");
    next.active = Some(false);
    let updated = store.update_user(acme, ann, 1, &next).await.unwrap();
    assert!(updated.deactivated);
    let mut next = write("bob", "bob@example.com");
    next.active = Some(false);
    let updated = store.update_user(acme, bob, 1, &next).await.unwrap();
    assert!(updated.deactivated);
    // A new collision is refused all the same.
    for next in [
        write("bob", "ann@example.com"),
        write("ann@example.com", "bob@example.com"),
    ] {
        let refused = store.update_user(acme, bob, 2, &next).await;
        assert!(
            matches!(refused, Err(ScimStoreError::Uniqueness(_))),
            "{refused:?}"
        );
    }
    db.cleanup().await;
}

/// An account loses its email while it joins another organization: whoever is
/// second sees what the first did, so it never has two organizations and no
/// email.
#[tokio::test(flavor = "multi_thread")]
async fn an_account_cannot_lose_its_email_while_it_joins_an_organization() {
    let Some((pool, db)) = isolated_pool("race").await else {
        return;
    };
    let orgs = std::sync::Arc::new(PgOrganizationStore::new(pool.clone()));
    let store = std::sync::Arc::new(PgScimStore::new(pool.clone()));
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let globex = orgs.create_organization("Globex").await.unwrap().org_id;
    let waiting = async |wanted: i64| loop {
        let blocked: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity \
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
        if blocked == wanted {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    for removal_first in [true, false] {
        let email = format!("ann-{removal_first}@example.com");
        let ann = store.create_user(acme, &write(&email, &email)).await;
        let ann = ann.unwrap().user_id;
        // Both queue behind this lock, in the order they came.
        let mut gate = pool.begin().await.unwrap();
        sqlx::query("SELECT 1 FROM hekatekey_users WHERE user_id = $1 FOR UPDATE")
            .bind(ann)
            .execute(&mut *gate)
            .await
            .unwrap();
        let mut remove = write("ann", &email);
        remove.account_email = AccountEmail::Require(None);
        remove.user_name = format!("ann-{removal_first}");
        remove.user_name_key = user_name_key(&remove.user_name).unwrap();
        let (one, two) = (store.clone(), orgs.clone());
        let removal = async move { one.update_user(acme, ann, 1, &remove).await };
        let join = async move {
            two.add_member(globex, ann, Role::Member, MemberStatus::Active)
                .await
        };
        let (removal, join) = if removal_first {
            let removal = tokio::spawn(removal);
            waiting(1).await;
            let join = tokio::spawn(join);
            waiting(2).await;
            (removal, join)
        } else {
            let join = tokio::spawn(join);
            waiting(1).await;
            let removal = tokio::spawn(removal);
            waiting(2).await;
            (removal, join)
        };
        gate.commit().await.unwrap();
        let removed = removal.await.unwrap();
        let joined = join.await.unwrap();
        if removal_first {
            removed.unwrap();
            assert!(joined.is_err(), "{joined:?}");
        } else {
            joined.unwrap();
            assert!(
                matches!(removed, Err(ScimStoreError::Mutability(_))),
                "{removed:?}"
            );
        }
    }
    let lost: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM hekatekey_users u WHERE email IS NULL AND 1 < \
         (SELECT count(*) FROM hekatekey_memberships m WHERE m.user_id = u.user_id)",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(lost, 0);
    db.cleanup().await;
}
