//! MongoDB-specific tests for [`MongoSessionStore`] and [`MongoAdminStore`]:
//! linearizable authorizing reads, epoch-based revocation visibility before the
//! stamping pass completes, and parent-liveness hiding on organization deletion.

use chrono::{Duration, Utc};
use hekatekey_identity::admin::{SessionAdminStore, UserAdminStore};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionStore};
use hekatekey_identity::storage::AdminStorage;
use hekatekey_mongodb::bson::{doc, Document};
use hekatekey_mongodb::store::{MongoAdminStore, MongoOrganizationStore, MongoSessionStore};
use uuid::Uuid;

use crate::support::migrated;

#[tokio::test]
async fn authorizing_reads_of_sessions_and_admin_are_linearizable() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let sessions = MongoSessionStore::new(test.db.clone());
    let admin = MongoAdminStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), Some("Ada"))
        .await
        .unwrap();
    orgs.add_member(org, ada, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    admin.grant_platform_admin(ada).await.unwrap();

    let access = admin.access_state(Some(ada), org).await.unwrap();
    let session = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: ada,
            org_id: org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: Some("127.0.0.1"),
            user_agent: Some("test"),
            proof: Proof {
                began_at: access.read_at,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();

    test.sent.lock().unwrap().clear();
    let _ = sessions.get_session(session.session_id).await.unwrap();
    let _ = admin.member_standing(org, ada).await.unwrap();
    let _ = admin.is_platform_admin(ada).await.unwrap();

    let linearizable: Vec<String> = test
        .sent
        .lock()
        .unwrap()
        .iter()
        .filter(|c| {
            c.command_name == "find"
                && c.command
                    .get_document("readConcern")
                    .and_then(|rc| rc.get_str("level"))
                    .ok()
                    == Some("linearizable")
        })
        .filter_map(|c| c.command.get_str("find").ok().map(str::to_string))
        .collect();

    // get_session: sessions + users + organizations + session_activity (4)
    // member_standing: memberships + users + organizations + session_activity (4)
    // is_platform_admin: platform_admins + users (2)
    assert_eq!(
        linearizable.len(),
        10,
        "expected 10 linearizable reads, got {linearizable:?}"
    );
    assert!(linearizable.contains(&"sessions".to_string()));
    assert!(linearizable.contains(&"session_activity".to_string()));
    assert!(linearizable.contains(&"platform_admins".to_string()));

    test.drop().await;
}

#[tokio::test]
async fn epoch_revocation_takes_effect_even_if_stamping_is_interrupted() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let sessions = MongoSessionStore::new(test.db.clone());
    let admin = MongoAdminStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), None)
        .await
        .unwrap();
    orgs.add_member(org, ada, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();

    let access = admin.access_state(Some(ada), org).await.unwrap();
    let session = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: ada,
            org_id: org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: access.read_at,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();

    // Interrupt the post-commit stamping pass on `sessions` after the epoch
    // gate transaction commits.
    let fault = test
        .fail_after(
            2,
            doc! {
                "failCommands": ["update"],
                "errorCode": 8000,
            },
        )
        .await;
    let res = admin.revoke_all_sessions_for_org(org).await;
    fault.clear().await;
    assert!(
        res.is_err(),
        "expected stamping update failure to surface: {res:?}"
    );

    // Confirm the raw session document was NOT stamped yet.
    let raw = test
        .db
        .collection::<Document>("sessions")
        .find_one(doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*session.session_id.as_bytes()) })
        .await
        .unwrap()
        .unwrap();
    assert!(
        raw.get("revoked_at").is_none_or(|v| v.as_null().is_some()),
        "raw session should still have revoked_at: null before stamping"
    );

    // Even before stamping finishes, get_session and list_active see the moved
    // org_epoch and treat the session as revoked.
    let fetched = sessions.get_session(session.session_id).await.unwrap();
    assert!(fetched.revoked_at.is_some());
    assert!(sessions
        .list_active_sessions_for_user(ada)
        .await
        .unwrap()
        .is_empty());

    // Deleting the organization hides the session and membership immediately.
    orgs.delete_organization(org).await.unwrap();
    assert!(sessions
        .get_session(session.session_id)
        .await
        .unwrap_err()
        .is_not_found());
    let (member, _) = admin.member_standing(org, ada).await.unwrap();
    assert!(member.is_none());

    test.drop().await;
}

#[tokio::test]
async fn member_events_stay_ahead_of_a_future_organization_clock() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let sessions = MongoSessionStore::new(test.db.clone());
    let admin = MongoAdminStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let ada = Uuid::now_v7();
    let bob = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), None)
        .await
        .unwrap();
    orgs.upsert_user(bob, Some("bob@acme.test"), None)
        .await
        .unwrap();
    orgs.add_member(org, ada, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    orgs.add_member(org, bob, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Move ONLY organizations.sign_ins_since into the future (clock skew).
    let future = Utc::now() + Duration::hours(2);
    test.db
        .collection::<Document>("organizations")
        .update_one(
            doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*org.as_bytes()) },
            doc! { "$set": { "sign_ins_since": future.timestamp_micros() } },
        )
        .await
        .unwrap();

    // Case 1: revoke_sessions_for_user_in_org must both stamp an active 1h
    // session (returning 1, not 0) and advance sign_ins_since past the future
    // org clock so a sign-in begun before revocation cannot finish.
    let began_before_revoke = admin.access_state(Some(bob), org).await.unwrap().read_at;
    let active_session = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: bob,
            org_id: org,
            limits: SessionLimits {
                max: Duration::hours(1),
                idle: Some(Duration::minutes(15)),
                remember_me: false,
            },
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: began_before_revoke,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();
    let revoked_count = admin
        .revoke_sessions_for_user_in_org(org, bob)
        .await
        .unwrap();
    assert_eq!(
        revoked_count, 1,
        "active 1h session must be stamped even under +2h org clock skew"
    );
    let raw_after = test
        .db
        .collection::<Document>("sessions")
        .find_one(doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*active_session.session_id.as_bytes()) })
        .await
        .unwrap()
        .unwrap();
    assert!(
        raw_after
            .get("revoked_at")
            .is_some_and(|v| v.as_i64().is_some()),
        "raw session must have revoked_at stamped under +2h org clock skew"
    );
    let refused = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: bob,
            org_id: org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: began_before_revoke,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap();
    assert!(
        refused.is_none(),
        "sign-in begun before member revocation must be refused even under future org clock"
    );

    // Case 2: remove_member + re-add must also advance sign_ins_since past the
    // future org clock so a sign-in begun before removal cannot finish.
    let began_before_remove = admin.access_state(Some(bob), org).await.unwrap().read_at;
    orgs.remove_member(org, bob).await.unwrap();
    orgs.add_member(org, bob, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let refused = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: bob,
            org_id: org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: began_before_remove,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap();
    assert!(
        refused.is_none(),
        "sign-in begun before remove_member must be refused even under future org clock"
    );

    test.drop().await;
}
