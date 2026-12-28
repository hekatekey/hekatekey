//! Keycloak online and offline session administration on DynamoDB.

use chrono::{Duration, Utc};
use hekatekey_dynamodb::store::{
    DynamoKeycloakStore, DynamoOAuthClientStore, DynamoOrganizationStore, DynamoRefreshTokenStore,
    DynamoSessionStore,
};
use hekatekey_identity::admin::session_ref;
use hekatekey_identity::client::ScopeSet;
use hekatekey_identity::keycloak_storage::{ClientRefreshPolicy, SessionPage, SessionQuery};
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::refresh::{
    generate_refresh_token, hash_refresh_token, NewRefreshFamily, RefreshPolicy, RefreshTokenStore,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::session::{NewSession, Proof, SessionLimits, SessionRule, SessionStore};
use serde_json::json;
use uuid::Uuid;

mod support;

async fn session(sessions: &DynamoSessionStore, org_id: Uuid, user_id: Uuid) -> Uuid {
    sessions
        .create_session(NewSession {
            session_id: Uuid::new_v4(),
            user_id,
            org_id,
            limits: SessionLimits::lasting(Duration::days(30)),
            ip_address: Some("127.0.0.1"),
            user_agent: None,
            proof: Proof {
                began_at: Utc::now(),
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap()
        .session_id
}

async fn family(
    refresh: &DynamoRefreshTokenStore,
    org_id: Uuid,
    user_id: Uuid,
    session_id: Uuid,
    client_id: &str,
    offline: bool,
) {
    let token = generate_refresh_token();
    refresh
        .create_family(
            NewRefreshFamily {
                org_id,
                user_id,
                session_id,
                scopes: ScopeSet::parse(&["openid"]).unwrap(),
                absolute_expires_at: Utc::now() + Duration::days(7),
                client_id: client_id.to_string(),
                offline,
                context: None,
            },
            &hash_refresh_token(&token),
            Utc::now() + Duration::days(1),
        )
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn online_and_offline_sessions_are_listed_counted_and_revoked() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let orgs = DynamoOrganizationStore::new(table.clone());
    let sessions = DynamoSessionStore::new(table.clone());
    let refresh = DynamoRefreshTokenStore::new(table.clone());
    let store = DynamoKeycloakStore::new(table.clone());
    let acme = orgs.create_organization("Acme").await.unwrap().org_id;
    let clients = DynamoOAuthClientStore::new(table.clone());
    for client_id in ["app-a", "app-b"] {
        clients
            .create(NewOAuthClient {
                client_id: client_id.to_string(),
                org_id: acme,
                metadata: ClientMetadata::from_json(&json!({ "redirect_uris": [] })).unwrap(),
                source: ClientSource::Admin,
                secret_hash: None,
                sealed_secret: None,
                secret_expires_at: None,
                registration_token_hash: None,
                created_by: None,
            })
            .await
            .unwrap();
    }
    let mut users = Vec::new();
    for email in ["ada@acme.test", "eve@acme.test"] {
        let user = orgs
            .upsert_user(Uuid::now_v7(), Some(email), None)
            .await
            .unwrap()
            .user_id;
        orgs.add_member(acme, user, Role::Member, MemberStatus::Active)
            .await
            .unwrap();
        users.push(user);
    }
    let (ada, eve) = (users[0], users[1]);
    let first = session(&sessions, acme, ada).await;
    let second = session(&sessions, acme, ada).await;
    let elsewhere = session(&sessions, acme, eve).await;
    family(&refresh, acme, ada, first, "app-a", true).await;
    family(&refresh, acme, ada, first, "app-b", true).await;
    family(&refresh, acme, ada, second, "app-a", false).await;
    family(&refresh, acme, eve, elsewhere, "app-a", true).await;

    let rule = SessionRule::every(SessionLimits::lasting(Duration::days(30)));
    let query = SessionQuery {
        org_id: acme,
        user_id: None,
        reference: None,
        client_id: None,
        now: Utc::now(),
    };
    let online = store
        .online_sessions(&query, &rule, SessionPage::default())
        .await
        .unwrap();
    assert_eq!(online.len(), 3);
    assert!(online
        .iter()
        .any(|session| session.session_id == first && session.clients == ["app-a", "app-b"]));
    let counts = store.online_session_counts(&query, &rule).await.unwrap();
    assert_eq!(counts["app-a"], 3);
    assert_eq!(counts["app-b"], 1);

    let policies = vec![
        ClientRefreshPolicy {
            client_id: "app-a".to_string(),
            policy: RefreshPolicy::default(),
        },
        ClientRefreshPolicy {
            client_id: "app-b".to_string(),
            policy: RefreshPolicy::default(),
        },
    ];
    let offline = store
        .offline_sessions(&query, &policies, SessionPage::default())
        .await
        .unwrap();
    assert_eq!(offline.len(), 2);
    assert!(offline
        .iter()
        .any(|session| session.session_id == first && session.clients == ["app-a", "app-b"]));
    assert!(offline
        .iter()
        .any(|session| session.session_id == elsewhere));
    let counts = store
        .offline_session_counts(&query, &policies)
        .await
        .unwrap();
    assert_eq!(counts["app-a"], 2);
    assert_eq!(counts["app-b"], 1);
    let clients = store.offline_clients(&query).await.unwrap();
    assert_eq!(clients.len(), 2);

    let own = SessionQuery {
        user_id: Some(ada),
        ..query
    };
    assert_eq!(
        store
            .offline_sessions(&own, &policies, SessionPage::default())
            .await
            .unwrap()
            .len(),
        1
    );
    let reference = SessionQuery {
        reference: Some(session_ref(first)),
        ..query
    };
    assert_eq!(
        store
            .offline_sessions(&reference, &policies, SessionPage::default())
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store
            .offline_sessions(
                &query,
                &policies,
                SessionPage {
                    first: 0,
                    max: Some(1),
                },
            )
            .await
            .unwrap()
            .len(),
        1
    );

    assert_eq!(
        store
            .revoke_client_offline_families(acme, ada, "app-a")
            .await
            .unwrap(),
        1
    );
    let counts = store
        .offline_session_counts(&query, &policies)
        .await
        .unwrap();
    assert_eq!(counts["app-a"], 1);
    assert_eq!(counts["app-b"], 1);
    let remaining = store
        .offline_sessions(&query, &policies, SessionPage::default())
        .await
        .unwrap();
    assert!(remaining
        .iter()
        .any(|session| session.session_id == first && session.clients == ["app-b"]));

    support::drop_table(table).await;
}
