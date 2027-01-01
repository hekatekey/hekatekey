//! Defensive invariant tests for the DynamoDB storage backend:
//! SCIM cross-org isolation, email verification reset, atomic user creation and
//! deletion, optimistic revision checks, atomic provider link-epoch invalidation
//! (SAML and OIDC), and paginated back-channel OIDC logout / SAML SLO delivery.

mod support;

use chrono::{Duration, Utc};
use hekatekey_identity::broker::{
    NewIdentityProvider, ProviderPreset, ProviderSettings, ProviderVersion, UpdateIdentityProvider,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::models::{
    NewSamlIdentityProvider, SamlProviderSettings, UpdateSamlIdentityProvider,
};
use hekatekey_identity::saml::store::NewSamlParticipant;
use hekatekey_identity::saml::NAMEID_FORMAT_PERSISTENT;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{AccountEmail, GroupWrite, ScimStoreError, UserWrite};
use hekatekey_identity::session::{NewSession, Proof, SessionLimits};
use hekatekey_identity::signing_key::SealedPrivateKey;
use uuid::Uuid;

fn user_write(name: &str, email: AccountEmail, active: Option<bool>) -> UserWrite {
    UserWrite {
        user_name: name.into(),
        user_name_key: user_name_key(name).expect("valid userName"),
        document: serde_json::Map::new(),
        domain: "default".into(),
        external_id: None,
        role: None,
        active,
        password_hash: None,
        keep_passwords: 0,
        account_email: email,
        account_display_name: None,
        allow_existing_account: true,
        acting_as: Role::Admin,
        required_actions: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn scim_create_user_rejects_external_org_account_without_invitation() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::ports::storage(table.clone());
    let org_a = s.orgs.create_organization("Org A").await.unwrap().org_id;
    let org_b = s.orgs.create_organization("Org B").await.unwrap().org_id;

    let bob = s
        .scim
        .create_user(
            org_b,
            &user_write("bob", AccountEmail::Set(Some("bob@b.test".into())), None),
        )
        .await
        .unwrap()
        .user_id;
    assert!(s.scim.may_set_password(org_b, bob).await.unwrap());

    // Provisioning an existing external-org email without membership must fail
    // with Conflict and leave org B's exclusive management intact.
    let err = s
        .scim
        .create_user(
            org_a,
            &user_write("bob", AccountEmail::Set(Some("bob@b.test".into())), None),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ScimStoreError::Conflict(_)),
        "expected Conflict for external account, got {err:?}"
    );
    assert!(s.orgs.get_membership(org_a, bob).await.is_err());
    assert!(s.scim.may_set_password(org_b, bob).await.unwrap());

    // Once the user actually joins org A (e.g. via invitation), SCIM can link
    // the existing membership without claiming account ownership or setting password.
    s.orgs
        .add_member(org_a, bob, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let mut with_pw = user_write("bob", AccountEmail::Set(Some("bob@b.test".into())), None);
    with_pw.password_hash = Some("hash".into());
    let pw_err = s.scim.create_user(org_a, &with_pw).await.unwrap_err();
    assert!(
        matches!(pw_err, ScimStoreError::Mutability(_)),
        "expected Mutability when setting password on linked account, got {pw_err:?}"
    );

    let linked = s
        .scim
        .create_user(
            org_a,
            &user_write("bob", AccountEmail::Set(Some("bob@b.test".into())), None),
        )
        .await
        .unwrap();
    assert_eq!(linked.user_id, bob);
    assert!(!linked.account_created);
    assert!(!s.scim.may_set_password(org_a, bob).await.unwrap());

    support::drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn email_change_resets_verification_propagates_errors_and_checks_revision() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::ports::storage(table.clone());
    let org = s.orgs.create_organization("Acme").await.unwrap().org_id;

    let eve = s
        .scim
        .create_user(
            org,
            &user_write("eve", AccountEmail::Set(Some("eve@a.test".into())), None),
        )
        .await
        .unwrap()
        .user_id;
    let other = s
        .scim
        .create_user(
            org,
            &user_write(
                "other",
                AccountEmail::Set(Some("taken@a.test".into())),
                None,
            ),
        )
        .await
        .unwrap()
        .user_id;
    assert_ne!(eve, other);

    // 1. Direct upsert_user clears email_verified when email changes.
    s.oidc.set_email_verified(eve, true).await.unwrap();
    assert_eq!(
        s.oidc
            .user_profile(eve)
            .await
            .unwrap()
            .unwrap()
            .email_verified,
        Some(true)
    );
    s.orgs
        .upsert_user(eve, Some("eve2@a.test"), Some("Eve"))
        .await
        .unwrap();
    let profile = s.oidc.user_profile(eve).await.unwrap().unwrap();
    assert_eq!(profile.email.as_deref(), Some("eve2@a.test"));
    assert_eq!(profile.email_verified, Some(false));

    // 2. SCIM update_user clears email_verified on email change.
    s.oidc.set_email_verified(eve, true).await.unwrap();
    let rev1 = s
        .scim
        .get_user(org, "default", eve)
        .await
        .unwrap()
        .unwrap()
        .revision;
    s.scim
        .update_user(
            org,
            eve,
            rev1,
            &user_write("eve", AccountEmail::Set(Some("eve3@a.test".into())), None),
        )
        .await
        .unwrap();
    let profile = s.oidc.user_profile(eve).await.unwrap().unwrap();
    assert_eq!(profile.email.as_deref(), Some("eve3@a.test"));
    assert_eq!(profile.email_verified, Some(false));

    // 3. SCIM update_user propagates email uniqueness errors instead of swallowing them.
    let rev2 = s
        .scim
        .get_user(org, "default", eve)
        .await
        .unwrap()
        .unwrap()
        .revision;
    let dup = s
        .scim
        .update_user(
            org,
            eve,
            rev2,
            &user_write("eve", AccountEmail::Set(Some("taken@a.test".into())), None),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(dup, ScimStoreError::Uniqueness(_)),
        "expected Uniqueness error on duplicate email, got {dup:?}"
    );
    assert_eq!(
        s.scim
            .get_user(org, "default", eve)
            .await
            .unwrap()
            .unwrap()
            .revision,
        rev2,
        "failed update must not advance revision"
    );

    // 4. Stale revision with role + suspension + password leaves everything untouched.
    let mut stale_write = user_write(
        "eve",
        AccountEmail::Set(Some("eve4@a.test".into())),
        Some(false),
    );
    stale_write.role = Some(Role::Admin);
    stale_write.password_hash = Some("stale-hash".into());
    let stale = s
        .scim
        .update_user(org, eve, rev1, &stale_write)
        .await
        .unwrap_err();
    assert!(matches!(stale, ScimStoreError::RevisionMismatch));
    let after_stale = s.scim.get_user(org, "default", eve).await.unwrap().unwrap();
    assert_eq!(after_stale.role, Role::Member);
    assert!(after_stale.suspended_at.is_none());
    assert!(s.credentials.get_password_hash(eve).await.is_err());

    // 4b. Duplicate email with role + suspension + password aborts atomically
    //     without changing role, suspension, password, or revision.
    let mut conflict_write = user_write(
        "eve",
        AccountEmail::Set(Some("taken@a.test".into())),
        Some(false),
    );
    conflict_write.role = Some(Role::Admin);
    conflict_write.password_hash = Some("conflict-hash".into());
    let conflict = s
        .scim
        .update_user(org, eve, rev2, &conflict_write)
        .await
        .unwrap_err();
    assert!(matches!(conflict, ScimStoreError::Uniqueness(_)));
    let after_conflict = s.scim.get_user(org, "default", eve).await.unwrap().unwrap();
    assert_eq!(after_conflict.role, Role::Member);
    assert!(after_conflict.suspended_at.is_none());
    assert!(s.credentials.get_password_hash(eve).await.is_err());

    // 4c. Valid update with role + suspension + password commits atomically.
    let mut atomic_write = user_write("eve", AccountEmail::Keep, Some(false));
    atomic_write.role = Some(Role::Admin);
    atomic_write.password_hash = Some("atomic-hash-1".into());
    let atomic_out = s
        .scim
        .update_user(org, eve, rev2, &atomic_write)
        .await
        .unwrap();
    assert!(atomic_out.role_changed);
    assert!(atomic_out.deactivated);
    assert!(atomic_out.password_changed);
    let after_atomic = s.scim.get_user(org, "default", eve).await.unwrap().unwrap();
    assert_eq!(after_atomic.role, Role::Admin);
    assert!(after_atomic.suspended_at.is_some());
    assert_eq!(
        s.credentials.get_password_hash(eve).await.unwrap(),
        "atomic-hash-1"
    );
    let rev3 = after_atomic.revision;
    assert_eq!(rev3, rev2 + 1);

    // 5. Removing email releases the email sentinel and clears email_verified.
    let mut clear_write = user_write("eve", AccountEmail::Set(None), Some(true));
    clear_write.role = Some(Role::Member);
    s.scim
        .update_user(org, eve, rev3, &clear_write)
        .await
        .unwrap();
    let cleared = s.oidc.user_profile(eve).await.unwrap().unwrap();
    assert_eq!(cleared.email, None);
    assert_eq!(cleared.email_verified, None);
    // Released address can now be claimed by a new user.
    let reused = s
        .scim
        .create_user(
            org,
            &user_write(
                "reused",
                AccountEmail::Set(Some("eve3@a.test".into())),
                None,
            ),
        )
        .await
        .unwrap();
    assert!(reused.account_created);

    support::drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn scim_inactive_creation_atomic_deletion_and_group_revision_guard() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::ports::storage(table.clone());
    let org = s.orgs.create_organization("Acme").await.unwrap().org_id;

    // 1. active: false creates user already suspended atomically.
    let created = s
        .scim
        .create_user(
            org,
            &user_write(
                "inactive-u",
                AccountEmail::Set(Some("inactive@a.test".into())),
                Some(false),
            ),
        )
        .await
        .unwrap();
    assert!(created.account_created);
    let rec = s
        .scim
        .get_user(org, "default", created.user_id)
        .await
        .unwrap()
        .unwrap();
    assert!(
        rec.suspended_at.is_some(),
        "user created with active=false must be suspended atomically"
    );
    let standing = s
        .admin
        .access_state(Some(created.user_id), org)
        .await
        .unwrap();
    assert!(standing.membership_suspended_at.is_some());

    // 2. Atomic delete_user cleans user, membership, username sentinel, and email sentinel.
    let deleted = s.scim.delete_user(org, created.user_id).await.unwrap();
    assert!(deleted.account_deleted);
    assert!(s
        .scim
        .get_user(org, "default", created.user_id)
        .await
        .unwrap()
        .is_none());
    assert!(s.orgs.get_user(created.user_id).await.is_err());
    assert!(matches!(
        s.scim.delete_user(org, created.user_id).await,
        Err(ScimStoreError::NotFound)
    ));
    // Both userName and email can be reused immediately.
    let recreated = s
        .scim
        .create_user(
            org,
            &user_write(
                "inactive-u",
                AccountEmail::Set(Some("inactive@a.test".into())),
                Some(true),
            ),
        )
        .await
        .unwrap();
    assert!(recreated.account_created);

    // 3. update_group enforces revision and never resurrects a deleted group.
    let gid = s
        .scim
        .create_group(
            org,
            &GroupWrite {
                display_name: "Eng".into(),
                domain: "default".into(),
                external_id: None,
                members: vec![recreated.user_id],
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    let g1 = s
        .scim
        .get_group(org, "default", gid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g1.revision, 1);

    s.scim
        .update_group(
            org,
            gid,
            1,
            &GroupWrite {
                display_name: "Engineering".into(),
                domain: "default".into(),
                external_id: None,
                members: vec![recreated.user_id],
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    let g2 = s
        .scim
        .get_group(org, "default", gid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g2.revision, 2);

    // Stale revision rejected without mutating member edges.
    let stale_g = s
        .scim
        .update_group(
            org,
            gid,
            1,
            &GroupWrite {
                display_name: "Stale".into(),
                domain: "default".into(),
                external_id: None,
                members: vec![],
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_g, ScimStoreError::RevisionMismatch));
    let still_intact = s
        .scim
        .get_group(org, "default", gid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_intact.revision, 2);
    assert_eq!(still_intact.members.len(), 1);
    assert_eq!(still_intact.members[0].user_id, recreated.user_id);

    // Valid revision atomically swaps membership edges in the same transaction.
    let member_two = s
        .scim
        .create_user(
            org,
            &user_write(
                "member-two",
                AccountEmail::Set(Some("m2@a.test".into())),
                Some(true),
            ),
        )
        .await
        .unwrap()
        .user_id;
    s.scim
        .update_group(
            org,
            gid,
            2,
            &GroupWrite {
                display_name: "Platform".into(),
                domain: "default".into(),
                external_id: None,
                members: vec![member_two],
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap();
    let g3 = s
        .scim
        .get_group(org, "default", gid)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(g3.revision, 3);
    assert_eq!(g3.members.len(), 1);
    assert_eq!(g3.members[0].user_id, member_two);

    // Delete group, then attempt update with previous revision -> NotFound, not resurrected.
    s.scim.delete_group(org, gid, Role::Admin).await.unwrap();
    let ghost = s
        .scim
        .update_group(
            org,
            gid,
            3,
            &GroupWrite {
                display_name: "Resurrected".into(),
                domain: "default".into(),
                external_id: None,
                members: vec![],
                acting_as: Role::Admin,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(ghost, ScimStoreError::NotFound));
    assert!(s
        .scim
        .get_group(org, "default", gid)
        .await
        .unwrap()
        .is_none());

    support::drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_identity_change_atomically_invalidates_saml_and_oidc_subject_links() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::ports::storage(table.clone());
    let org = s.orgs.create_organization("Acme").await.unwrap().org_id;
    let u1 = s
        .scim
        .create_user(
            org,
            &user_write("u1", AccountEmail::Set(Some("u1@a.test".into())), None),
        )
        .await
        .unwrap()
        .user_id;
    let u2 = s
        .scim
        .create_user(
            org,
            &user_write("u2", AccountEmail::Set(Some("u2@a.test".into())), None),
        )
        .await
        .unwrap()
        .user_id;

    // 1. SAML IdP entityID change atomically invalidates prior subject links.
    let saml_idp = s
        .saml
        .create_provider(&NewSamlIdentityProvider {
            org_id: org,
            alias: "corp-saml".into(),
            display_name: "Corp SAML".into(),
            entity_id: "https://idp-old.test".into(),
            sso_url: "https://idp-old.test/sso".into(),
            x509_certs_pem: vec!["cert-1".into()],
            name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
            want_assertions_signed: true,
            enabled: true,
            jit_provisioning: false,
            settings: SamlProviderSettings::default(),
            metadata_valid_until: None,
            metadata_refresh_at: None,
            metadata_signed: false,
        })
        .await
        .unwrap();
    s.saml_identities
        .link(
            u1,
            org,
            ProviderVersion {
                id: saml_idp.id,
                updated_at: saml_idp.updated_at,
            },
            "shared-sub",
            Some("u1@a.test"),
        )
        .await
        .unwrap()
        .unwrap();

    let saml_updated = s
        .saml
        .update_provider(
            &saml_idp,
            &UpdateSamlIdentityProvider {
                display_name: "Corp SAML New".into(),
                entity_id: "https://idp-new.test".into(),
                sso_url: "https://idp-new.test/sso".into(),
                x509_certs_pem: vec!["cert-2".into()],
                name_id_format: saml_idp.name_id_format.clone(),
                want_assertions_signed: true,
                enabled: true,
                jit_provisioning: false,
                settings: SamlProviderSettings::default(),
                metadata_valid_until: None,
                metadata_refresh_at: None,
                metadata_signed: false,
            },
        )
        .await
        .unwrap()
        .unwrap();

    assert!(s
        .saml_identities
        .find_by_subject(saml_idp.id, "shared-sub")
        .await
        .unwrap()
        .is_none());
    assert!(s
        .saml_identities
        .list_for_account(org, u1)
        .await
        .unwrap()
        .is_empty());

    // Linking the same subject under the new epoch maps cleanly to u2.
    s.saml_identities
        .link(
            u2,
            org,
            ProviderVersion {
                id: saml_updated.id,
                updated_at: saml_updated.updated_at,
            },
            "shared-sub",
            Some("u2@a.test"),
        )
        .await
        .unwrap()
        .unwrap();
    let found_saml = s
        .saml_identities
        .find_by_subject(saml_idp.id, "shared-sub")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found_saml.account_id, u2);

    // 2. OIDC IdP issuer change atomically invalidates prior links & stored tokens.
    let oidc_settings = ProviderSettings {
        store_tokens: true,
        ..Default::default()
    };
    let oidc_idp = s
        .identity_providers
        .create(NewIdentityProvider {
            id: Uuid::now_v7(),
            org_id: org,
            alias: "corp-oidc".into(),
            display_name: "Corp OIDC".into(),
            provider_preset: ProviderPreset::GenericOidc,
            issuer_url: "https://oidc-old.test".into(),
            authorization_endpoint: "https://oidc-old.test/auth".into(),
            token_endpoint: "https://oidc-old.test/token".into(),
            jwks_uri: Some("https://oidc-old.test/jwks".into()),
            userinfo_endpoint: None,
            client_id: "cid".into(),
            encrypted_client_secret: None,
            scopes: vec!["openid".into()],
            enabled: true,
            jit_provisioning: false,
            link_by_verified_email: false,
            settings: oidc_settings.clone(),
        })
        .await
        .unwrap();
    let oidc_link = s
        .broker_identities
        .link(
            u1,
            org,
            ProviderVersion {
                id: oidc_idp.id,
                updated_at: oidc_idp.updated_at,
            },
            "oidc-sub-1",
            Some("u1@a.test"),
        )
        .await
        .unwrap()
        .unwrap();
    assert!(s
        .broker_tokens
        .put(
            ProviderVersion {
                id: oidc_idp.id,
                updated_at: oidc_idp.updated_at,
            },
            oidc_link.id,
            &SealedPrivateKey {
                kek_id: "v1".into(),
                wrapped_dek: vec![1; 32],
                dek_nonce: vec![2; 12],
                ciphertext: vec![3; 16],
                nonce: vec![4; 12],
            },
        )
        .await
        .unwrap());

    let oidc_updated = s
        .identity_providers
        .update(
            org,
            "corp-oidc",
            UpdateIdentityProvider {
                display_name: "Corp OIDC New".into(),
                provider_preset: ProviderPreset::GenericOidc,
                issuer_url: "https://oidc-new.test".into(),
                authorization_endpoint: "https://oidc-new.test/auth".into(),
                token_endpoint: "https://oidc-new.test/token".into(),
                jwks_uri: Some("https://oidc-new.test/jwks".into()),
                userinfo_endpoint: None,
                client_id: "cid".into(),
                encrypted_client_secret: None,
                scopes: vec!["openid".into()],
                enabled: true,
                jit_provisioning: false,
                link_by_verified_email: false,
                settings: oidc_settings,
            },
        )
        .await
        .unwrap();
    assert_eq!(oidc_updated.links_dropped, 1);
    assert!(s
        .broker_identities
        .find_by_subject(oidc_idp.id, "oidc-sub-1")
        .await
        .unwrap()
        .is_none());
    assert!(s
        .broker_identities
        .list_for_account(org, u1)
        .await
        .unwrap()
        .is_empty());
    assert!(s
        .broker_tokens
        .get(org, u1, oidc_idp.id)
        .await
        .unwrap()
        .is_none());

    // Re-linking same subject under new issuer maps cleanly to u2.
    s.broker_identities
        .link(
            u2,
            org,
            ProviderVersion {
                id: oidc_updated.provider.id,
                updated_at: oidc_updated.provider.updated_at,
            },
            "oidc-sub-1",
            Some("u2@a.test"),
        )
        .await
        .unwrap()
        .unwrap();
    let found_oidc = s
        .broker_identities
        .find_by_subject(oidc_idp.id, "oidc-sub-1")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(found_oidc.account_id, u2);

    support::drop_table(table).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn backchannel_logout_and_saml_slo_paginate_past_active_sessions() {
    let Some(table) = support::test_table().await else {
        return;
    };
    let s = hekatekey_dynamodb::ports::storage(table.clone());
    let org = s.orgs.create_organization("Acme").await.unwrap().org_id;
    let user = s
        .scim
        .create_user(
            org,
            &user_write(
                "alice",
                AccountEmail::Set(Some("alice@a.test".into())),
                None,
            ),
        )
        .await
        .unwrap()
        .user_id;

    let sp_id = Uuid::now_v7();
    let now_ts = Utc::now();

    // Seed 150 active sessions ahead of the revoked session. Because live
    // sessions are never indexed into `Work`, zero head-of-line scanning occurs.
    for i in 0..150 {
        let sess = s
            .sessions
            .create_session(NewSession {
                session_id: Uuid::now_v7(),
                user_id: user,
                org_id: org,
                limits: SessionLimits::lasting(Duration::hours(1)),
                ip_address: None,
                user_agent: None,
                proof: Proof {
                    began_at: now_ts,
                    password: None,
                    own_event: None,
                },
            })
            .await
            .unwrap()
            .unwrap();
        s.logout
            .record_session_client(sess.session_id, "rp-1", user, org, Some("acme"))
            .await
            .unwrap();
        s.saml
            .record_participant(&NewSamlParticipant {
                org_id: org,
                session_id: sess.session_id,
                user_id: user,
                sp_id,
                idp_entity_id: "https://idp.test".into(),
                session_index: format!("idx-{i}"),
                name_id: "alice".into(),
                name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
            })
            .await
            .unwrap();
    }

    // Create and revoke one newer session after the 80 active ones.
    let revoked = s
        .sessions
        .create_session(NewSession {
            session_id: Uuid::now_v7(),
            user_id: user,
            org_id: org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: now_ts,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();
    s.logout
        .record_session_client(revoked.session_id, "rp-1", user, org, Some("acme"))
        .await
        .unwrap();
    s.saml
        .record_participant(&NewSamlParticipant {
            org_id: org,
            session_id: revoked.session_id,
            user_id: user,
            sp_id,
            idp_entity_id: "https://idp.test".into(),
            session_index: "idx-revoked".into(),
            name_id: "alice".into(),
            name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
        })
        .await
        .unwrap();
    s.sessions.revoke_session(revoked.session_id).await.unwrap();

    // Verify zero live-session entries appear in `ended_grants` / `claim_ended_participants`,
    // and verify bulk `revoke_all_sessions_for_user` also enqueues Work entries.
    let bulk_user = s
        .scim
        .create_user(
            org,
            &user_write(
                "bulk-u",
                AccountEmail::Set(Some("bulk@a.test".into())),
                None,
            ),
        )
        .await
        .unwrap()
        .user_id;
    let bulk_sess = s
        .sessions
        .create_session(NewSession {
            session_id: Uuid::now_v7(),
            user_id: bulk_user,
            org_id: org,
            limits: SessionLimits::lasting(Duration::hours(1)),
            ip_address: None,
            user_agent: None,
            proof: Proof {
                began_at: now_ts,
                password: None,
                own_event: None,
            },
        })
        .await
        .unwrap()
        .unwrap();
    s.logout
        .record_session_client(
            bulk_sess.session_id,
            "rp-bulk",
            bulk_user,
            org,
            Some("acme"),
        )
        .await
        .unwrap();
    s.saml
        .record_participant(&NewSamlParticipant {
            org_id: org,
            session_id: bulk_sess.session_id,
            user_id: bulk_user,
            sp_id,
            idp_entity_id: "https://idp.test".into(),
            session_index: "idx-bulk".into(),
            name_id: "bulk-u".into(),
            name_id_format: NAMEID_FORMAT_PERSISTENT.into(),
        })
        .await
        .unwrap();
    // Before revoking `bulk_user`, neither `ended_grants` nor `claim_ended_participants`
    // sees `bulk_sess` (only `revoked` is visible).
    let grants = s.logout.ended_grants(10).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].session_id, revoked.session_id);
    assert!(s.logout.end_grant(&grants[0], None).await.unwrap());

    let claimed = s
        .saml
        .claim_ended_participants(10, Duration::seconds(60))
        .await
        .unwrap();
    assert_eq!(claimed.len(), 1);
    assert_eq!(claimed[0].participant.session_id, revoked.session_id);

    // Revoking all sessions for `bulk_user` enqueues both its OIDC grant and SAML participant.
    assert_eq!(
        s.sessions
            .revoke_all_sessions_for_user(bulk_user)
            .await
            .unwrap(),
        1
    );
    let bulk_grants = s.logout.ended_grants(10).await.unwrap();
    assert_eq!(bulk_grants.len(), 1);
    assert_eq!(bulk_grants[0].session_id, bulk_sess.session_id);

    let bulk_claimed = s
        .saml
        .claim_ended_participants(10, Duration::seconds(60))
        .await
        .unwrap();
    assert_eq!(bulk_claimed.len(), 1);
    assert_eq!(bulk_claimed[0].participant.session_id, bulk_sess.session_id);

    support::drop_table(table).await;
}
