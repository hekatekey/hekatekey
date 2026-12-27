//! MongoDB-specific tests for [`MongoLogoutStore`] and
//! [`MongoSamlStore`]'s [`SamlSessionStore`]: linearizable reads, atomic
//! session + participant stamping, account deletion preserving logout
//! delivery, and cross-tenant non-starvation on deleted organizations.

use chrono::{Duration, Utc};
use hekatekey_identity::admin::{SessionAdminStore, UserAdminStore};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::models::{NewSamlServiceProvider, SamlClientSettings};
use hekatekey_identity::saml::store::{
    NewSamlParticipant, SamlServiceProviderStore, SamlSessionStore,
};
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionStore};
use hekatekey_identity::storage::LogoutStore;
use hekatekey_mongodb::bson::doc;
use hekatekey_mongodb::store::{
    MongoAdminStore, MongoLogoutStore, MongoOrganizationStore, MongoSamlStore, MongoSessionStore,
};
use serde_json::json;
use uuid::Uuid;

use crate::support::migrated;

#[tokio::test]
async fn logout_requests_and_saml_participant_lookups_are_linearizable() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let sessions = MongoSessionStore::new(test.db.clone());
    let admin = MongoAdminStore::new(test.db.clone());
    let logout = MongoLogoutStore::new(test.db.clone());
    let saml = MongoSamlStore::new(test.db.clone());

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

    let sp = saml
        .create_service_provider(&NewSamlServiceProvider {
            org_id: org,
            entity_id: "https://sp.acme.test".into(),
            acs_url: "https://sp.acme.test/acs".into(),
            slo_url: Some("https://sp.acme.test/slo".into()),
            sp_x509_cert_pem: None,
            sign_response: true,
            sign_assertion: true,
            name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".into(),
            enabled: true,
            settings: SamlClientSettings::default(),
        })
        .await
        .unwrap();
    saml.record_participant(&NewSamlParticipant {
        session_id: session.session_id,
        org_id: org,
        user_id: ada,
        sp_id: sp.id,
        idp_entity_id: "https://idp.acme.test".into(),
        session_index: "idx-1".into(),
        name_id: "ada@acme.test".into(),
        name_id_format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress".into(),
    })
    .await
    .unwrap();

    let req_id = Uuid::new_v4();
    logout
        .create_request(req_id, None, &json!({}), Utc::now() + Duration::minutes(5))
        .await
        .unwrap();

    test.sent.lock().unwrap().clear();
    assert!(logout
        .open_request(req_id, Utc::now())
        .await
        .unwrap()
        .is_some());
    assert!(saml
        .participant_by_index(org, sp.id, "idx-1")
        .await
        .unwrap()
        .is_some());
    assert_eq!(
        saml.participants_by_name_id(org, sp.id, "ada@acme.test")
            .await
            .unwrap()
            .len(),
        1
    );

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
    assert!(linearizable.contains(&"ephemeral".to_string()));
    assert!(linearizable.contains(&"logout_participants".to_string()));
    assert!(linearizable.contains(&"saml_service_providers".to_string()));

    test.drop().await;
}

#[tokio::test]
async fn account_deletion_marks_logout_participants_ended_and_deleted_org_does_not_starve_live_orgs(
) {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let sessions = MongoSessionStore::new(test.db.clone());
    let admin = MongoAdminStore::new(test.db.clone());
    let logout = MongoLogoutStore::new(test.db.clone());

    let dead_org = orgs.create_organization("Dead").await.unwrap().org_id;
    let live_org = orgs.create_organization("Live").await.unwrap().org_id;
    let owner = Uuid::now_v7();
    let bob = Uuid::now_v7();
    orgs.upsert_user(owner, Some("owner@live.test"), None)
        .await
        .unwrap();
    // Email-less account so removing its last membership deletes the account (Job::Account).
    orgs.upsert_user(bob, None, None).await.unwrap();
    orgs.add_member(dead_org, owner, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    orgs.add_member(live_org, owner, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    orgs.add_member(live_org, bob, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let access_dead = admin.access_state(Some(owner), dead_org).await.unwrap();
    let dead_session = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: owner,
            org_id: dead_org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: access_dead.read_at,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();
    logout
        .record_session_client(dead_session.session_id, "dead-rp", owner, dead_org, None)
        .await
        .unwrap();
    sessions
        .revoke_session(dead_session.session_id)
        .await
        .unwrap();

    let access_bob = admin.access_state(Some(bob), live_org).await.unwrap();
    let bob_session = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: bob,
            org_id: live_org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: access_bob.read_at,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();
    logout
        .record_session_client(bob_session.session_id, "live-rp", bob, live_org, None)
        .await
        .unwrap();

    // Removing bob's sole membership triggers Job::Account, which must mark his
    // logout participants ended rather than deleting them.
    orgs.remove_member(live_org, bob).await.unwrap();

    // Delete dead_org directly without running its cleanup sweep to simulate a
    // delayed Job::Organization: ended_grants(1) must still return live_org's
    // grant and not starve behind dead_org's orphaned grant.
    test.db
        .collection::<hekatekey_mongodb::bson::Document>("organizations")
        .delete_one(doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*dead_org.as_bytes()) })
        .await
        .unwrap();

    let grants = logout.ended_grants(1).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].org_id, live_org);
    assert_eq!(grants[0].client_id, "live-rp");

    // Verify end_grant + revoke_all_sessions_for_org atomic stamping path.
    assert!(logout
        .end_grant(&grants[0], Some("https://rp.live.test/logout"))
        .await
        .unwrap());
    let claimed = logout
        .claim_backchannel(1, Duration::minutes(5))
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    logout
        .backchannel_delivered(claimed[0].logout_id)
        .await
        .unwrap();
    // Stale retry failure after delivery must NOT resurrect a delivered logout.
    logout
        .backchannel_failed(claimed[0].logout_id, Some(Duration::zero()), "late timeout")
        .await
        .unwrap();
    assert!(logout
        .claim_backchannel(1, Duration::minutes(5))
        .await
        .unwrap()
        .is_empty());

    // Org-wide revocation stamps sessions and logout_participants atomically.
    let access_owner = admin.access_state(Some(owner), live_org).await.unwrap();
    let owner_session = sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id: owner,
            org_id: live_org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: access_owner.read_at,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();
    logout
        .record_session_client(owner_session.session_id, "org-rp", owner, live_org, None)
        .await
        .unwrap();
    assert_eq!(
        admin.revoke_all_sessions_for_org(live_org).await.unwrap(),
        1
    );
    let org_grants = logout.ended_grants(10).await.unwrap();
    assert_eq!(org_grants.len(), 1);
    assert_eq!(org_grants[0].client_id, "org-rp");

    test.drop().await;
}
