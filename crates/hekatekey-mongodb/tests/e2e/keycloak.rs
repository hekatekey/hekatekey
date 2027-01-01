//! MongoDB-specific tests for [`MongoKeycloakStore`]: fail-closed inclusion
//! projections on `realm_settings`, partial updates preserving sibling fields,
//! linearizable authorization reads, and cascading cleanups on parent deletion.

use chrono::{DateTime, Utc};
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::keycloak_storage::{
    BuiltinScope, ClientScopeRow, KeycloakRole, KeycloakStore, RealmMailServer, RoleHolder,
    ServiceAccount,
};
use hekatekey_identity::oauth_client::{
    client_subject_uuid, generate_client_id, ClientMetadata, ClientSource, NewOAuthClient,
    OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::models::{NewSamlServiceProvider, SamlClientSettings};
use hekatekey_identity::saml::store::SamlServiceProviderStore;
use hekatekey_identity::saml::NAMEID_FORMAT_PERSISTENT;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, ScimStore, UserWrite};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_mongodb::bson::{doc, Bson, Document, Uuid as BsonUuid};
use hekatekey_mongodb::store::{
    MongoCredentialStore, MongoGroupStore, MongoKeycloakStore, MongoOAuthClientStore,
    MongoOrganizationStore, MongoSamlStore, MongoScimStore,
};
use hekatekey_mongodb::Db;
use serde_json::json;
use uuid::Uuid;

use crate::support::migrated;

#[tokio::test]
async fn realm_settings_projection_and_partial_updates_isolate_mail_password() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let keycloak = MongoKeycloakStore::new(test.db.clone());
    let org = orgs.create_organization("Acme").await.unwrap().org_id;

    let mail = RealmMailServer {
        fields: json!({ "host": "smtp.acme.test", "port": "587" })
            .as_object()
            .unwrap()
            .clone(),
        password: Some(SealedPrivateKey {
            kek_id: "kek-1".into(),
            wrapped_dek: vec![1; 32],
            dek_nonce: vec![2; 12],
            ciphertext: vec![3, 4, 5],
            nonce: vec![6; 12],
        }),
    };
    keycloak
        .set_realm_mail_server(org, Some(&mail))
        .await
        .unwrap();
    keycloak
        .set_realm_document(org, &json!({ "displayName": "Acme Realm" }))
        .await
        .unwrap();
    keycloak
        .set_user_profile_config(org, &json!({ "attributes": [{ "name": "department" }] }))
        .await
        .unwrap();

    // Updating realm_document or user_profile_config must preserve mail_server
    // and each other.
    assert_eq!(
        keycloak.realm_document(org).await.unwrap(),
        json!({ "displayName": "Acme Realm" })
    );
    assert_eq!(
        keycloak.user_profile_config(org).await.unwrap(),
        Some(json!({ "attributes": [{ "name": "department" }] }))
    );
    let stored_mail = keycloak.realm_mail_server(org).await.unwrap().unwrap();
    assert_eq!(stored_mail.fields, mail.fields);
    assert_eq!(stored_mail.password, mail.password);

    // Clear recorded commands and assert fail-closed inclusion projections on
    // non-secret reads of `realm_settings`.
    test.sent.lock().unwrap().clear();
    let _ = keycloak.realm_document(org).await.unwrap();
    let _ = keycloak.user_profile_config(org).await.unwrap();
    {
        let sent = test.sent.lock().unwrap();
        let realm_reads: Vec<_> = sent
            .iter()
            .filter(|c| {
                c.command_name == "find" && c.command.get_str("find").ok() == Some("realm_settings")
            })
            .collect();
        assert_eq!(realm_reads.len(), 2);
        for cmd in &realm_reads {
            let projection = cmd
                .command
                .get_document("projection")
                .expect("realm_settings read must send explicit inclusion projection");
            assert!(
                !projection.contains_key("mail_server"),
                "non-secret realm_settings read must not project mail_server: {projection:?}"
            );
        }
    }

    // Clearing mail_server must preserve realm_document and user_profile_config.
    keycloak.set_realm_mail_server(org, None).await.unwrap();
    assert!(keycloak.realm_mail_server(org).await.unwrap().is_none());
    assert_eq!(
        keycloak.realm_document(org).await.unwrap(),
        json!({ "displayName": "Acme Realm" })
    );
    assert_eq!(
        keycloak.user_profile_config(org).await.unwrap(),
        Some(json!({ "attributes": [{ "name": "department" }] }))
    );

    // Deleting the organization hides all realm_settings immediately.
    orgs.delete_organization(org).await.unwrap();
    assert_eq!(keycloak.realm_document(org).await.unwrap(), json!({}));
    assert!(keycloak.user_profile_config(org).await.unwrap().is_none());
    assert!(keycloak.realm_mail_server(org).await.unwrap().is_none());

    test.drop().await;
}

#[tokio::test]
async fn scopes_roles_service_accounts_and_orphans_respect_liveness_and_linearizability() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let groups = MongoGroupStore::new(test.db.clone());
    let clients = MongoOAuthClientStore::new(test.db.clone());
    let creds = MongoCredentialStore::new(test.db.clone());
    let saml = MongoSamlStore::new(test.db.clone());
    let keycloak = MongoKeycloakStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;

    // 1. Built-in scopes are seeded once; deleting one does not bring it back.
    let builtins = [
        BuiltinScope {
            name: "email",
            representation: json!({ "protocol": "openid-connect" }),
            optional: Some(false),
            mappers: Vec::new(),
        },
        BuiltinScope {
            name: "phone",
            representation: json!({ "protocol": "openid-connect" }),
            optional: Some(true),
            mappers: Vec::new(),
        },
    ];
    keycloak.seed_client_scopes(org, &builtins).await.unwrap();
    let scopes = keycloak.client_scopes(org).await.unwrap();
    assert_eq!(scopes.len(), 2);
    let email_scope = scopes.iter().find(|s| s.name == "email").unwrap().clone();
    keycloak
        .delete_client_scope(org, email_scope.scope_id)
        .await
        .unwrap();
    keycloak.seed_client_scopes(org, &builtins).await.unwrap();
    assert_eq!(keycloak.client_scopes(org).await.unwrap().len(), 1);

    // 2. Custom scope update & duplicate check + client_scope_in_use.
    let mut custom = ClientScopeRow {
        scope_id: Uuid::now_v7(),
        name: "billing".into(),
        representation: json!({ "description": "v1" }),
    };
    assert!(keycloak
        .create_client_scope(org, &custom, &[])
        .await
        .unwrap());
    assert!(!keycloak
        .create_client_scope(org, &custom, &[])
        .await
        .unwrap());
    custom.name = "phone".into();
    assert!(!keycloak.update_client_scope(org, &custom).await.unwrap());
    custom.name = "invoices".into();
    custom.representation = json!({ "description": "v2" });
    assert!(keycloak.update_client_scope(org, &custom).await.unwrap());
    assert!(!keycloak.client_scope_in_use(custom.scope_id).await.unwrap());

    let client_id = generate_client_id();
    let meta = ClientMetadata::from_json(&json!({
        "redirect_uris": ["https://app.acme.test/cb"],
        "grant_types": ["authorization_code", "client_credentials"]
    }))
    .unwrap();
    clients
        .create(NewOAuthClient {
            client_id: client_id.clone(),
            org_id: org,
            metadata: meta,
            source: ClientSource::Admin,
            secret_hash: Some("hash".into()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
            created_by: None,
        })
        .await
        .unwrap();
    keycloak
        .set_client_scope_link(&client_id, custom.scope_id, true)
        .await
        .unwrap();
    assert!(keycloak.client_scope_in_use(custom.scope_id).await.unwrap());
    keycloak
        .set_client_extras(&client_id, &json!({ "rootUrl": "https://app.acme.test" }))
        .await
        .unwrap();
    assert_eq!(
        keycloak.client_extras(&client_id).await.unwrap(),
        Some(json!({ "rootUrl": "https://app.acme.test" }))
    );
    let (redirects, _) = keycloak.client_origin_sources(&client_id).await.unwrap();
    assert_eq!(redirects, ["https://app.acme.test/cb"]);

    // 3. SAML SP deletion cascades its client roles and frees unique role names.
    let sp = saml
        .create_service_provider(&NewSamlServiceProvider {
            org_id: org,
            entity_id: "saml-app.test".into(),
            acs_url: "https://saml-app.test/acs".into(),
            slo_url: None,
            sp_x509_cert_pem: None,
            sign_response: true,
            sign_assertion: false,
            name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
            enabled: true,
            settings: SamlClientSettings::default(),
        })
        .await
        .unwrap();
    let saml_client = format!("saml:{}", sp.id);
    let saml_role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: Some(saml_client.clone()),
        name: "viewer".into(),
        description: None,
        attributes: json!({}),
    };
    assert!(keycloak.create_role(org, &saml_role).await.unwrap());
    assert!(saml.delete_service_provider(org, sp.id).await.unwrap());
    assert!(keycloak
        .roles(org, Some(&saml_client))
        .await
        .unwrap()
        .is_empty());

    // 4. Linearizable authorization reads on effective_roles & role_claims.
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), None)
        .await
        .unwrap();
    orgs.add_member(org, ada, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    creds
        .set_password_hash(ada, "hash-1", 3, None)
        .await
        .unwrap();
    let dates = keycloak.credential_dates(ada).await.unwrap();
    assert!(dates.password.is_some());
    assert!(dates.totp_confirmed_at.is_none());

    let group = groups.create_group(org, "ops", None).await.unwrap();
    keycloak
        .rename_group(org, group.group_id, "platform")
        .await
        .unwrap();
    assert_eq!(
        groups.get_group(org, group.group_id).await.unwrap().name,
        "platform"
    );

    let sa = ServiceAccount {
        user_id: client_subject_uuid(&client_id),
        client_id: client_id.clone(),
        username: "service-account-app".into(),
        enabled: true,
        first_name: None,
        last_name: None,
        attributes: json!({}),
        created_at: DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap(),
    };
    assert!(keycloak.create_service_account(org, &sa).await.unwrap());

    test.sent.lock().unwrap().clear();
    let _ = keycloak.effective_roles(org, ada).await.unwrap();
    let _ = keycloak.role_claims(org, ada).await.unwrap();
    let _ = keycloak.client_service_account(&client_id).await.unwrap();
    {
        let sent = test.sent.lock().unwrap();
        let linearizable_orgs = sent
            .iter()
            .filter(|c| {
                c.command_name == "find"
                    && c.command.get_str("find").ok() == Some("organizations")
                    && c.command
                        .get_document("readConcern")
                        .and_then(|rc| rc.get_str("level"))
                        .ok()
                        == Some("linearizable")
            })
            .count();
        assert!(
            linearizable_orgs >= 3,
            "effective_roles, role_claims, and client_service_account must perform linearizable org reads"
        );
    }

    // 5. delete_orphaned_accounts deletes only true orphans and frees email.
    let orphan = Uuid::now_v7();
    orgs.upsert_user(orphan, Some("orphan@acme.test"), None)
        .await
        .unwrap();
    let admin = Uuid::now_v7();
    orgs.upsert_user(admin, Some("admin@acme.test"), None)
        .await
        .unwrap();
    test.db
        .collection::<Document>("platform_admins")
        .insert_one(doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*admin.as_bytes()) })
        .await
        .unwrap();
    keycloak
        .delete_orphaned_accounts(&[ada, orphan, admin])
        .await
        .unwrap();
    assert!(orgs.get_user(ada).await.is_ok());
    assert!(orgs.get_user(admin).await.is_ok());
    assert!(orgs.get_user(orphan).await.unwrap_err().is_not_found());
    // Email of deleted orphan can be claimed again.
    let replacement = Uuid::now_v7();
    orgs.upsert_user(replacement, Some("orphan@acme.test"), None)
        .await
        .unwrap();

    // 6. Deleting a group before Job::Groups completes immediately revokes
    // its roles and removes it from service_account_groups / held_roles.
    let role = KeycloakRole {
        role_id: Uuid::now_v7(),
        client_id: None,
        name: "ops-admin".into(),
        description: None,
        attributes: json!({}),
    };
    assert!(keycloak.create_role(org, &role).await.unwrap());
    keycloak
        .set_role_mapping(org, RoleHolder::Group(group.group_id), role.role_id, true)
        .await
        .unwrap();
    groups
        .add_group_member(org, group.group_id, ada)
        .await
        .unwrap();
    keycloak
        .set_service_account_group(sa.user_id, group.group_id, true)
        .await
        .unwrap();
    assert!(keycloak
        .effective_roles(org, ada)
        .await
        .unwrap()
        .contains(&role.role_id));
    assert!(keycloak
        .effective_roles(org, sa.user_id)
        .await
        .unwrap()
        .contains(&role.role_id));
    assert_eq!(
        keycloak.service_account_groups(sa.user_id).await.unwrap(),
        [group.group_id]
    );

    // Delete only the `groups` document to simulate delayed `Job::Groups`.
    test.db
        .collection::<Document>("groups")
        .delete_one(
            doc! { "_id": hekatekey_mongodb::bson::Uuid::from_bytes(*group.group_id.as_bytes()) },
        )
        .await
        .unwrap();
    assert!(keycloak.effective_roles(org, ada).await.unwrap().is_empty());
    assert!(keycloak
        .effective_roles(org, sa.user_id)
        .await
        .unwrap()
        .is_empty());
    assert!(keycloak
        .role_claims(org, ada)
        .await
        .unwrap()
        .realm
        .is_empty());
    assert!(keycloak
        .held_roles(org, RoleHolder::Group(group.group_id))
        .await
        .unwrap()
        .is_empty());
    assert!(keycloak
        .service_account_groups(sa.user_id)
        .await
        .unwrap()
        .is_empty());

    test.drop().await;
}

fn bson_uuid(id: Uuid) -> Bson {
    Bson::from(BsonUuid::from_bytes(*id.as_bytes()))
}

async fn stored_clocks(db: &Db, org: Uuid) -> u64 {
    db.collection::<Document>("user_not_before")
        .count_documents(doc! { "org_id": bson_uuid(org) })
        .await
        .unwrap()
}

#[tokio::test]
async fn leaving_a_realm_drops_the_user_not_before_clock() {
    let Some(test) = migrated().await else { return };
    let orgs = MongoOrganizationStore::new(test.db.clone());
    let keycloak = MongoKeycloakStore::new(test.db.clone());
    let scim = MongoScimStore::new(test.db.clone());

    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let ada = Uuid::now_v7();
    orgs.upsert_user(ada, Some("ada@acme.test"), Some("Ada"))
        .await
        .unwrap();
    orgs.add_member(org, ada, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    keycloak.set_user_not_before(org, ada, 1).await.unwrap();

    orgs.remove_member(org, ada).await.unwrap();
    assert!(
        keycloak
            .user_not_before(org, &[ada])
            .await
            .unwrap()
            .is_empty(),
        "removing the member leaves the clock"
    );
    assert_eq!(stored_clocks(&test.db, org).await, 0);
    orgs.add_member(org, ada, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    assert!(
        keycloak
            .user_not_before(org, &[ada])
            .await
            .unwrap()
            .is_empty(),
        "re-adding the member resurrects the old clock"
    );

    let write = UserWrite {
        user_name: "bob".into(),
        user_name_key: user_name_key("bob").unwrap(),
        document: serde_json::Map::new(),
        domain: String::new(),
        external_id: None,
        role: Some(Role::Member),
        active: Some(true),
        password_hash: None,
        keep_passwords: 0,
        account_email: AccountEmail::Set(Some("bob@acme.test".into())),
        account_display_name: Some("Bob".into()),
        acting_as: Role::Owner,
        required_actions: Vec::new(),
        allow_existing_account: false,
    };
    let bob = scim.create_user(org, &write).await.unwrap();
    keycloak
        .set_user_not_before(org, bob.user_id, 1)
        .await
        .unwrap();
    scim.delete_user(org, bob.user_id).await.unwrap();
    assert_eq!(stored_clocks(&test.db, org).await, 0);

    let other = orgs.create_organization("Other").await.unwrap().org_id;
    let cio = Uuid::now_v7();
    orgs.upsert_user(cio, Some("cio@other.test"), Some("Cio"))
        .await
        .unwrap();
    orgs.add_member(other, cio, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    keycloak.set_user_not_before(other, cio, 1).await.unwrap();
    orgs.delete_organization(other).await.unwrap();
    assert_eq!(stored_clocks(&test.db, other).await, 0);

    test.drop().await;
}
