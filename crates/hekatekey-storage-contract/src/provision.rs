//! See the crate documentation.

use chrono::{Duration, Utc};
use hekatekey_identity::credential::hash_password;
use hekatekey_identity::invitation::{
    generate_invitation_token, hash_invitation_token, invitation_state, InvitationState,
};
use hekatekey_identity::role::{MemberStatus, Role};
use uuid::Uuid;

use hekatekey_identity::storage::NewAccount;

use crate::Stores;

fn account<'a>(email: &'a str, hash: &'a str) -> NewAccount<'a> {
    NewAccount {
        email,
        display_name: Some("Ada"),
        password_hash: hash,
    }
}

pub async fn signup_is_atomic_and_rejects_a_taken_email_without_leftovers(stores: &Stores) {
    let provisioner = stores.provisioner.clone();
    let orgs = stores.orgs.clone();
    let hash = hash_password("correct horse battery staple").unwrap();

    let (user, org, membership) = provisioner
        .create_account_with_organization(account("ada@example.com", &hash), "Acme", None)
        .await
        .expect("signup");
    assert_eq!(org.name, "Acme");
    assert_eq!(membership.role, Role::Owner);
    assert_eq!(membership.status, MemberStatus::Active);
    assert_eq!(
        orgs.list_organizations_for_user(user.user_id)
            .await
            .unwrap()[0]
            .org_id,
        org.org_id
    );

    let other_id = Uuid::now_v7();
    let taken = provisioner
        .create_account_with_organization(
            account("ADA@example.com", &hash),
            "Other",
            Some(other_id),
        )
        .await
        .expect_err("a taken email is rejected");
    assert_eq!(taken.status_code(), 400, "{taken}");
    assert_eq!(
        orgs.get_organization(other_id)
            .await
            .unwrap_err()
            .status_code(),
        404,
        "a failed signup leaves no organization behind"
    );
    assert_eq!(
        orgs.get_user_by_email("ada@example.com").await.unwrap(),
        user
    );
}

/// In a deployment without accounts.
pub async fn of_several_first_accounts_one_is_created(stores: &Stores) {
    let hash = hash_password("correct horse battery staple").unwrap();
    assert!(!stores.provisioner.any_account_exists().await.unwrap());
    let mut signups = Vec::new();
    for n in 0..6 {
        let (provisioner, hash) = (stores.provisioner.clone(), hash.clone());
        signups.push(tokio::spawn(async move {
            let email = format!("first-{n}@example.com");
            let account = account(&email, &hash);
            let name = format!("Org {n}");
            provisioner
                .create_first_account_with_organization(account, &name)
                .await
                .expect("a first account, or none")
        }));
    }
    let mut created = Vec::new();
    for (n, signup) in signups.into_iter().enumerate() {
        match signup.await.unwrap() {
            Some(first) => created.push(first),
            None => {
                let email = format!("first-{n}@example.com");
                let missing = stores.orgs.get_user_by_email(&email).await.unwrap_err();
                assert_eq!(missing.status_code(), 404, "{missing}");
            }
        }
    }
    assert_eq!(created.len(), 1, "{created:?}");
    let (user, org, membership) = &created[0];
    assert_eq!(
        (membership.org_id, membership.role),
        (org.org_id, Role::Owner)
    );
    let theirs = stores.orgs.list_organizations_for_user(user.user_id).await;
    assert_eq!(theirs.unwrap().len(), 1);

    // Nor later, whatever the email.
    for email in ["later@example.com", user.email.as_deref().unwrap()] {
        let later = stores
            .provisioner
            .create_first_account_with_organization(account(email, &hash), "Later")
            .await;
        assert!(later.unwrap().is_none(), "{email}");
    }
}

pub async fn an_organization_can_take_a_chosen_id_and_be_renamed(stores: &Stores) {
    let provisioner = stores.provisioner.clone();
    let orgs = stores.orgs.clone();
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
}

pub async fn an_invitation_is_redeemed_once_by_a_new_user(stores: &Stores) {
    let provisioner = stores.provisioner.clone();
    let invitations = stores.invitations.clone();
    let orgs = stores.orgs.clone();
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
    let members_before = orgs.list_members(org.org_id).await.unwrap();
    assert!(provisioner
        .create_account_from_invitation(account("grace@example.com", &grace_hash), &after)
        .await
        .is_err());
    assert_eq!(orgs.list_members(org.org_id).await.unwrap(), members_before);
    assert_eq!(
        orgs.get_user_by_email("grace@example.com").await.unwrap(),
        grace
    );
}

pub async fn an_existing_user_joins_and_a_failed_join_keeps_the_invitation_open(stores: &Stores) {
    let provisioner = stores.provisioner.clone();
    let invitations = stores.invitations.clone();
    let orgs = stores.orgs.clone();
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
}

pub async fn an_expired_invitation_cannot_be_redeemed(stores: &Stores) {
    let provisioner = stores.provisioner.clone();
    let invitations = stores.invitations.clone();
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
    assert_eq!(
        stores
            .orgs
            .get_user_by_email("late@example.com")
            .await
            .unwrap_err()
            .status_code(),
        404
    );
}
