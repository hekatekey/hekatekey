//! MongoDB-specific tests for [`MongoRefreshTokenStore`] and
//! [`MongoTokenBindingStore`]: linearizable authorizing reads and immediate
//! epoch-based revocation visibility even if post-commit stamping is
//! interrupted.

use chrono::{Duration, Utc};
use hekatekey_identity::admin::UserAdminStore;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::refresh::{
    hash_refresh_token, AccessTokenDenylist, FamilyRevocationReason, NewRefreshFamily,
    RefreshExchange, RefreshPolicy, RefreshRejection, RefreshRule, RefreshTokenStore,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionRule, SessionStore};
use hekatekey_identity::storage::{RefreshTokenStorage, TokenBindingStore};
use hekatekey_mongodb::bson::doc;
use hekatekey_mongodb::store::{
    MongoAdminStore, MongoOrganizationStore, MongoRefreshTokenStore, MongoSessionStore,
    MongoTokenBindingStore,
};
use uuid::Uuid;

use crate::support::migrated;

#[tokio::test]
async fn authorizing_reads_of_refresh_and_bindings_are_linearizable() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let sessions = MongoSessionStore::new(test.db.clone());
    let admin = MongoAdminStore::new(test.db.clone());
    let refresh = MongoRefreshTokenStore::new(test.db.clone());
    let bindings = MongoTokenBindingStore::new(test.db.clone());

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

    let hash = hash_refresh_token("first-token");
    let family = refresh
        .create_family(
            NewRefreshFamily {
                org_id: org,
                user_id: ada,
                session_id: session.session_id,
                scopes: ScopeSet::parse(&["read"]).unwrap(),
                absolute_expires_at: Utc::now() + Duration::days(7),
                client_id: "app".to_string(),
                offline: false,
                context: None,
            },
            &hash,
            Utc::now() + Duration::days(1),
        )
        .await
        .unwrap();
    let jti = Uuid::new_v4();
    refresh
        .deny(jti, org, Utc::now() + Duration::minutes(10))
        .await
        .unwrap();

    test.sent.lock().unwrap().clear();
    let _ = refresh.inspect_bound(&hash).await.unwrap();
    let _ = refresh.is_denied(jti).await.unwrap();
    let _ = bindings.family_jkt(family.family_id).await.unwrap();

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

    assert!(linearizable.contains(&"refresh_tokens".to_string()));
    assert!(linearizable.contains(&"refresh_families".to_string()));
    assert!(linearizable.contains(&"revoked_access_tokens".to_string()));
    assert!(linearizable.contains(&"client_family_epochs".to_string()));

    test.drop().await;
}

#[tokio::test]
async fn epoch_family_revocation_takes_effect_even_if_stamping_is_interrupted() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let sessions = MongoSessionStore::new(test.db.clone());
    let admin = MongoAdminStore::new(test.db.clone());
    let refresh = MongoRefreshTokenStore::new(test.db.clone());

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

    let hash = hash_refresh_token("tok-1");
    let family = refresh
        .create_family(
            NewRefreshFamily {
                org_id: org,
                user_id: ada,
                session_id: session.session_id,
                scopes: ScopeSet::parse(&["read"]).unwrap(),
                absolute_expires_at: Utc::now() + Duration::days(7),
                client_id: "app".to_string(),
                offline: true,
                context: None,
            },
            &hash,
            Utc::now() + Duration::days(1),
        )
        .await
        .unwrap();

    // Interrupt the stamping update on `refresh_families` right after the gate
    // transaction commits.
    let fault = test
        .fail_after(
            2,
            doc! {
                "failCommands": ["update"],
                "errorCode": 8000,
            },
        )
        .await;
    let _ = refresh
        .revoke_families_in_org(org, None, FamilyRevocationReason::Revoked)
        .await;
    fault.clear().await;

    // Even before stamping finishes, family_status and exchange see the moved
    // org family_epoch and treat the family as revoked.
    let status = refresh
        .family_status(family.family_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        status.family.revoked_reason,
        Some(FamilyRevocationReason::Revoked)
    );
    let rule = RefreshRule {
        policy: RefreshPolicy {
            idle_timeout: Duration::days(7),
            absolute_lifetime: Duration::days(30),
        },
        session: SessionRule::every(SessionLimits::lasting(Duration::days(30))),
    };
    let outcome = refresh
        .exchange(&hash, &hash_refresh_token("tok-2"), &rule)
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        RefreshExchange::Rejected {
            rejection: RefreshRejection::FamilyRevoked,
            ..
        }
    ));

    test.drop().await;
}
