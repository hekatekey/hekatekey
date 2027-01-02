//! See the crate documentation.

use chrono::{Duration, Utc};
use hekatekey_core::Error;
use hekatekey_identity::credential::{hash_password, Authenticator, PasswordAuthenticator};
use hekatekey_identity::mfa::generate_current_totp_code;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules;
use hekatekey_identity::session::{is_session_active, PasswordSeen, SessionLimits, SessionRule};
use uuid::Uuid;

use crate::{last_owner, Stores};

/// End-to-end shape of "create an org, add members at different roles,
/// list them back" — the basic use case everything else in this suite
/// builds on.
pub async fn create_org_and_add_members_with_different_roles(stores: &Stores) {
    let store = stores.orgs.clone();

    let org = store.create_organization("Acme Inc").await.unwrap();
    assert_eq!(org.name, "Acme Inc");

    let owner = store
        .upsert_user(
            Uuid::now_v7(),
            Some("owner@acme.test"),
            Some("Owner Person"),
        )
        .await
        .unwrap();
    let admin = store
        .upsert_user(
            Uuid::now_v7(),
            Some("admin@acme.test"),
            Some("Admin Person"),
        )
        .await
        .unwrap();
    let viewer = store
        .upsert_user(Uuid::now_v7(), Some("viewer@acme.test"), None)
        .await
        .unwrap();

    store
        .add_member(org.org_id, owner.user_id, Role::Owner, MemberStatus::Active)
        .await
        .unwrap();
    store
        .add_member(org.org_id, admin.user_id, Role::Admin, MemberStatus::Active)
        .await
        .unwrap();
    store
        .add_member(
            org.org_id,
            viewer.user_id,
            Role::Viewer,
            MemberStatus::Pending,
        )
        .await
        .unwrap();

    let members = store.list_members(org.org_id).await.unwrap();
    assert_eq!(members.len(), 3);

    let owner_row = members.iter().find(|m| m.user_id == owner.user_id).unwrap();
    assert_eq!(owner_row.role, Role::Owner);
    assert_eq!(owner_row.status, MemberStatus::Active);
    assert!(
        owner_row.joined_at.is_some(),
        "an Active member is stamped joined_at"
    );

    let viewer_row = members
        .iter()
        .find(|m| m.user_id == viewer.user_id)
        .unwrap();
    assert_eq!(viewer_row.role, Role::Viewer);
    assert_eq!(viewer_row.status, MemberStatus::Pending);
    assert!(
        viewer_row.joined_at.is_none(),
        "a Pending invite has no joined_at yet"
    );

    let orgs_for_owner = store
        .list_organizations_for_user(owner.user_id)
        .await
        .unwrap();
    assert_eq!(orgs_for_owner.len(), 1);
    assert_eq!(orgs_for_owner[0].org_id, org.org_id);
}

/// A new organization defaults to `"UTC"` (unchanged behavior
/// for anyone who never touches this), `update_organization_timezone` with
/// a real IANA name persists and comes back on a fresh `get_organization`,
/// and an invalid name is rejected AND does not corrupt the stored value —
/// `validate_timezone` runs before the `UPDATE`, not after.
pub async fn organization_timezone_defaults_to_utc_and_can_be_updated(stores: &Stores) {
    let store = stores.orgs.clone();

    let org = store
        .create_organization("Northwind Pharmacies")
        .await
        .unwrap();
    assert_eq!(
        org.timezone, "UTC",
        "a new org must default to UTC — unchanged behavior for anyone who never configures this"
    );

    let updated = store
        .update_organization_timezone(org.org_id, "America/Sao_Paulo")
        .await
        .unwrap();
    assert_eq!(updated.timezone, "America/Sao_Paulo");

    // Comes back on a fresh read, not just in the UPDATE's own RETURNING.
    let reread = store.get_organization(org.org_id).await.unwrap();
    assert_eq!(reread.timezone, "America/Sao_Paulo");

    // An invalid IANA name is rejected...
    let err = store
        .update_organization_timezone(org.org_id, "Mars/Olympus_Mons")
        .await;
    assert!(
        err.is_err(),
        "an invalid IANA timezone name must be rejected"
    );

    // ...and does NOT silently overwrite the previously-valid value.
    let still_sao_paulo = store.get_organization(org.org_id).await.unwrap();
    assert_eq!(
        still_sao_paulo.timezone, "America/Sao_Paulo",
        "a rejected update must not corrupt the previously-stored valid timezone"
    );
}

/// `SuperAdmin` must never be persisted as an org membership row — see
/// `OrganizationStore::add_member`'s doc comment.
pub async fn add_member_rejects_super_admin(stores: &Stores) {
    let store = stores.orgs.clone();
    let org = store.create_organization("Acme Inc").await.unwrap();
    let user = store
        .upsert_user(Uuid::now_v7(), Some("op@acme.test"), None)
        .await
        .unwrap();

    let result = store
        .add_member(
            org.org_id,
            user.user_id,
            Role::SuperAdmin,
            MemberStatus::Active,
        )
        .await;
    assert!(
        result.is_err(),
        "SuperAdmin must be rejected as a membership role"
    );
}

/// Nor does a member become one: the membership keeps the role it had.
pub async fn change_member_role_rejects_super_admin(stores: &Stores) {
    let orgs = &stores.orgs;
    let org = orgs.create_organization("Acme Inc").await.unwrap().org_id;
    let admin = member(
        stores,
        org,
        "op@acme.test",
        Role::Admin,
        MemberStatus::Active,
    )
    .await;
    let changed = orgs.change_member_role(org, admin, Role::SuperAdmin).await;
    assert!(
        matches!(changed, Err(Error::Validation { .. })),
        "{changed:?}"
    );
    let members = orgs.list_members(org).await.unwrap();
    assert_eq!(members[0].role, Role::Admin);
}

/// An organization with an owner per `emails`, active: its id and theirs.
async fn owned(stores: &Stores, name: &str, emails: &[String]) -> (Uuid, Vec<Uuid>) {
    let org = stores.orgs.create_organization(name).await.unwrap().org_id;
    let mut owners = Vec::new();
    for email in emails {
        owners.push(member(stores, org, email, Role::Owner, MemberStatus::Active).await);
    }
    (org, owners)
}

async fn member(stores: &Stores, org: Uuid, email: &str, role: Role, status: MemberStatus) -> Uuid {
    let user = stores.orgs.upsert_user(Uuid::now_v7(), Some(email), None);
    let user = user.await.unwrap().user_id;
    let added = stores.orgs.add_member(org, user, role, status).await;
    added.unwrap();
    user
}

/// The owners who accepted, able to act or not.
async fn active_owners(stores: &Stores, org: Uuid) -> Vec<Uuid> {
    let members = stores.orgs.list_members(org).await.unwrap();
    let owners = members
        .iter()
        .filter(|member| member.role == Role::Owner && member.status == MemberStatus::Active);
    owners.map(|owner| owner.user_id).collect()
}

/// The owners who can act.
async fn usable_owners(stores: &Stores, org: Uuid) -> Vec<Uuid> {
    let mut owners = Vec::new();
    for membership in stores.orgs.list_members(org).await.unwrap() {
        let record = stores.admin.get_member_record(org, membership.user_id);
        if record.await.unwrap().standing().is_usable_owner() {
            owners.push(membership.user_id);
        }
    }
    owners
}

/// The last owner is refused, with nothing changed, until there is another
/// who accepted.
pub async fn the_last_owner_is_neither_removed_nor_demoted(stores: &Stores) {
    let (orgs, active) = (&stores.orgs, MemberStatus::Active);
    let (org, owners) = owned(stores, "Solo Owner Co", &["solo@co.test".into()]).await;
    let owner = owners[0];
    let admin = member(stores, org, "admin@co.test", Role::Admin, active).await;
    let (invited, pending) = ("invited@co.test", MemberStatus::Pending);
    let invited = member(stores, org, invited, Role::Owner, pending).await;

    let before = orgs.get_membership(org, owner).await.unwrap();
    last_owner(orgs.remove_member(org, owner).await);
    last_owner(orgs.change_member_role(org, owner, Role::Admin).await);
    last_owner(orgs.set_member_status(org, owner, pending).await);
    assert_eq!(orgs.get_membership(org, owner).await.unwrap(), before);
    assert_eq!(active_owners(stores, org).await, [owner]);
    // Owner again, or active again, is no loss.
    let again = orgs.change_member_role(org, owner, Role::Owner).await;
    assert_eq!(again.unwrap(), before);
    orgs.set_member_status(org, owner, active).await.unwrap();

    // Accepting makes the invited one count.
    orgs.set_member_status(org, invited, active).await.unwrap();
    orgs.remove_member(org, owner).await.unwrap();
    last_owner(orgs.remove_member(org, invited).await);
    orgs.change_member_role(org, admin, Role::Owner)
        .await
        .unwrap();
    let demoted = orgs.change_member_role(org, invited, Role::Member).await;
    assert_eq!(demoted.unwrap().role, Role::Member);
    assert_eq!(active_owners(stores, org).await, [admin]);
    let nobody = orgs.remove_member(org, Uuid::now_v7()).await.unwrap_err();
    assert_eq!(nobody.status_code(), 404);
}

/// Every owner goes at the same time, each in another way: one is refused,
/// and stays.
pub async fn owners_going_at_once_leave_one(stores: &Stores) {
    everybody_goes(stores, false).await;
}

/// The same when some are suspended.
pub async fn owners_suspended_at_once_leave_one(stores: &Stores) {
    everybody_goes(stores, true).await;
}

async fn everybody_goes(stores: &Stores, suspending: bool) {
    for round in 0..4 {
        let emails: Vec<String> = (0..6).map(|n| format!("o{n}@r{round}.test")).collect();
        let (org, owners) = owned(stores, "Everybody Out", &emails).await;
        let going = owners.iter().enumerate().map(|(n, &owner)| {
            let stores = stores.clone();
            tokio::spawn(async move {
                match n % 3 {
                    0 => stores.orgs.remove_member(org, owner).await,
                    1 => {
                        let demoted = stores.orgs.change_member_role(org, owner, Role::Admin);
                        demoted.await.map(|_| ())
                    }
                    _ if suspending => stores.admin.set_member_suspended(org, owner, true).await,
                    _ => {
                        let pending = MemberStatus::Pending;
                        let undone = stores.orgs.set_member_status(org, owner, pending);
                        undone.await.map(|_| ())
                    }
                }
            })
        });
        let mut stayed = Vec::new();
        for (owner, gone) in owners.iter().zip(going.collect::<Vec<_>>()) {
            if let Err(refused) = gone.await.unwrap() {
                last_owner(Err::<(), _>(refused));
                stayed.push(*owner);
            }
        }
        assert_eq!(stayed.len(), 1);
        if suspending {
            assert_eq!(usable_owners(stores, org).await, stayed);
        } else {
            assert_eq!(active_owners(stores, org).await, stayed);
        }
    }
}

/// An owner whose account is disabled is suspended while the account is
/// enabled again and the other owner leaves: whoever counted on them, and
/// whoever did not, one of the two can act.
pub async fn an_account_enabled_meanwhile_does_not_leave_nobody(stores: &Stores) {
    for round in 0..12 {
        let emails = [
            format!("back@e{round}.test"),
            format!("other@e{round}.test"),
        ];
        let (org, owners) = owned(stores, "Back Again", &emails).await;
        let (back, other) = (owners[0], owners[1]);
        stores.admin.set_user_disabled(back, true).await.unwrap();
        let (admin, enabler, orgs) = (
            stores.admin.clone(),
            stores.admin.clone(),
            stores.orgs.clone(),
        );
        let suspended =
            tokio::spawn(async move { admin.set_member_suspended(org, back, true).await });
        let left = tokio::spawn(async move {
            enabler.set_user_disabled(back, false).await.unwrap();
            orgs.remove_member(org, other).await
        });
        let (suspended, left) = (suspended.await.unwrap(), left.await.unwrap());
        let stays = match (&suspended, &left) {
            (Ok(()), Err(_)) => other,
            (Err(_), Ok(())) => back,
            both => panic!("round {round}: {both:?}"),
        };
        for refused in [suspended, left].into_iter().filter(Result::is_err) {
            last_owner(refused);
        }
        assert_eq!(usable_owners(stores, org).await, [stays]);
    }
}

/// An owner hands over to two at once, while one of them is being removed.
pub async fn ownership_goes_to_one_who_is_still_there(stores: &Stores) {
    for round in 0..4 {
        let (org, owners) = owned(stores, "Heirs", &[format!("o@h{round}.test")]).await;
        let mut heirs = Vec::new();
        for n in 0..2 {
            let email = format!("heir{n}@h{round}.test");
            let active = MemberStatus::Active;
            heirs.push(member(stores, org, &email, Role::Admin, active).await);
        }
        let to = |heir: Uuid| {
            let (orgs, owner) = (stores.orgs.clone(), owners[0]);
            tokio::spawn(async move { orgs.transfer_ownership(org, owner, heir).await })
        };
        let orgs = stores.orgs.clone();
        let first = heirs[0];
        let (one, other, removed) = (
            to(heirs[0]),
            to(heirs[1]),
            tokio::spawn(async move { orgs.remove_member(org, first).await }),
        );
        let transferred = [one.await.unwrap().is_ok(), other.await.unwrap().is_ok()];
        let removed = removed.await.unwrap().is_ok();
        // Whoever lost found an owner no more, or an heir no more.
        let heir = match transferred {
            [true, false] => heirs[0],
            [false, true] => heirs[1],
            _ => panic!("round {round}: {transferred:?}"),
        };
        assert_eq!(active_owners(stores, org).await, [heir]);
        assert_eq!(removed, heir == heirs[1]);
        let was = stores.orgs.get_membership(org, owners[0]).await.unwrap();
        assert_eq!(was.role, Role::Admin);
    }
}

/// Invite-lifecycle guards: cancel/resend only make sense while an invite
/// is still `Pending`.
pub async fn invite_lifecycle_guards(stores: &Stores) {
    let store = stores.orgs.clone();
    let org = store.create_organization("Invite Co").await.unwrap();
    let invitee = store
        .upsert_user(Uuid::now_v7(), Some("invitee@invite.test"), None)
        .await
        .unwrap();

    store
        .add_member(
            org.org_id,
            invitee.user_id,
            Role::Member,
            MemberStatus::Pending,
        )
        .await
        .unwrap();

    let membership = store
        .get_membership(org.org_id, invitee.user_id)
        .await
        .unwrap();
    assert!(rules::validate_cancel_invite(membership.status).is_ok());
    assert!(rules::validate_resend_invite(membership.status).is_ok());

    store
        .set_member_status(org.org_id, invitee.user_id, MemberStatus::Active)
        .await
        .unwrap();
    let accepted = store
        .get_membership(org.org_id, invitee.user_id)
        .await
        .unwrap();
    assert!(rules::validate_cancel_invite(accepted.status).is_err());
    assert!(rules::validate_resend_invite(accepted.status).is_err());
}

/// Only an owner hands over, and only to another member who accepted.
pub async fn ownership_goes_from_an_owner_to_an_active_member(stores: &Stores) {
    use rules::OrgRuleViolation as V;
    let (orgs, active) = (&stores.orgs, MemberStatus::Active);
    let (org, owners) = owned(stores, "Transfer Co", &["owner@transfer.test".into()]).await;
    let owner = owners[0];
    let (pending, admin) = (MemberStatus::Pending, Role::Admin);
    let invited = member(stores, org, "invited@transfer.test", admin, pending).await;
    let heir = member(stores, org, "heir@transfer.test", admin, active).await;

    for (from, to, refused) in [
        (owner, invited, V::TargetNotActiveMember),
        (heir, owner, V::OnlyOwnerCanTransferOwnership),
        (owner, owner, V::TransferToSelf),
    ] {
        assert_eq!(transfer(stores, org, from, to).await, Err(Some(refused)));
    }
    let nobody = orgs.transfer_ownership(org, owner, Uuid::now_v7()).await;
    assert_eq!(nobody.unwrap_err().status_code(), 404);
    assert_eq!(active_owners(stores, org).await, [owner]);

    // Another owner beside them does not make it a way to step down.
    let second = member(stores, org, "second@transfer.test", Role::Owner, active).await;
    let to_self = transfer(stores, org, owner, owner).await;
    assert_eq!(to_self, Err(Some(V::TransferToSelf)));
    assert_eq!(active_owners(stores, org).await.len(), 2);
    orgs.remove_member(org, second).await.unwrap();

    transfer(stores, org, owner, heir).await.unwrap();
    assert_eq!(active_owners(stores, org).await, [heir]);
    let was = orgs.get_membership(org, owner).await.unwrap();
    assert_eq!(was.role, Role::Admin);
}

/// Ownership does not go to who is suspended or disabled, also when another
/// owner could still act.
pub async fn ownership_goes_only_to_who_can_act(stores: &Stores) {
    let (admin, active) = (Role::Admin, MemberStatus::Active);
    let emails = ["one@able.test".into(), "two@able.test".into()];
    let (org, owners) = owned(stores, "Able Co", &emails).await;
    let suspended = member(stores, org, "suspended@able.test", admin, active).await;
    let suspend = stores.admin.set_member_suspended(org, suspended, true);
    suspend.await.unwrap();
    let disabled = member(stores, org, "disabled@able.test", admin, active).await;
    let disable = stores.admin.set_user_disabled(disabled, true);
    disable.await.unwrap();
    for heir in [suspended, disabled] {
        let refused = transfer(stores, org, owners[0], heir).await;
        let cannot_act = rules::OrgRuleViolation::TargetCannotAct;
        assert_eq!(refused, Err(Some(cannot_act)));
        let kept = stores.orgs.get_membership(org, heir).await.unwrap();
        assert_eq!(kept.role, Role::Admin);
    }
    assert_eq!(usable_owners(stores, org).await.len(), 2);
}

async fn transfer(
    stores: &Stores,
    org: Uuid,
    from: Uuid,
    to: Uuid,
) -> Result<(), Option<rules::OrgRuleViolation>> {
    let transferred = stores.orgs.transfer_ownership(org, from, to).await;
    transferred.map_err(|refused| rules::OrgRuleViolation::of(&refused))
}

/// Hierarchical groups: a parent/child pair within one org, membership
/// added, and `list_group_members`/`list_groups_for_user` both round-trip
/// against real storage.
pub async fn create_group_hierarchy_and_list_members(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let group_store = stores.groups.clone();

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("eng@acme.test"), Some("Eng Person"))
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let parent = group_store
        .create_group(org.org_id, "Engenharia", None)
        .await
        .unwrap();
    assert_eq!(parent.parent_group_id, None);

    let child = group_store
        .create_group(org.org_id, "Engenharia / Backend", Some(parent.group_id))
        .await
        .unwrap();
    assert_eq!(child.parent_group_id, Some(parent.group_id));

    group_store
        .add_group_member(org.org_id, child.group_id, user.user_id)
        .await
        .unwrap();

    let members = group_store
        .list_group_members(org.org_id, child.group_id)
        .await
        .unwrap();
    assert_eq!(members, vec![user.user_id]);

    // The parent group has no direct members — membership isn't inherited
    // upward by list_group_members (see GroupStore's doc comment: direct
    // members only).
    let parent_members = group_store
        .list_group_members(org.org_id, parent.group_id)
        .await
        .unwrap();
    assert!(parent_members.is_empty());

    let groups_for_org = group_store.list_groups_for_org(org.org_id).await.unwrap();
    assert_eq!(groups_for_org.len(), 2);

    let groups_for_user = group_store
        .list_groups_for_user(org.org_id, user.user_id)
        .await
        .unwrap();
    assert_eq!(groups_for_user.len(), 1);
    assert_eq!(groups_for_user[0].group_id, child.group_id);

    // Removing the member empties the group again.
    group_store
        .remove_group_member(org.org_id, child.group_id, user.user_id)
        .await
        .unwrap();
    assert!(group_store
        .list_group_members(org.org_id, child.group_id)
        .await
        .unwrap()
        .is_empty());
}

/// Trust boundary: a group's parent must belong to the SAME org — a
/// `group_id` from a different org must be rejected exactly like a
/// nonexistent one (`EntityNotFound`), not silently accepted because the
/// FK alone can't tell the two orgs apart.
pub async fn group_parent_must_belong_to_the_same_org(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let group_store = stores.groups.clone();

    let org_a = org_store.create_organization("Org A").await.unwrap();
    let org_b = org_store.create_organization("Org B").await.unwrap();

    let group_in_a = group_store
        .create_group(org_a.org_id, "A Team", None)
        .await
        .unwrap();

    // Attempting to create a group in Org B with Org A's group as parent
    // must fail — not silently attach across the org boundary.
    let result = group_store
        .create_group(org_b.org_id, "B Team", Some(group_in_a.group_id))
        .await;
    assert!(
        result.is_err(),
        "a parent group from a different org must be rejected"
    );
}

/// Password authentication: correct password succeeds, wrong password and
/// a wholly unknown email both fail identically
/// (`AuthError::InvalidCredentials`) — a caller must not be able to tell
/// the two failure cases apart.
pub async fn authenticate_with_correct_wrong_and_unknown_credentials(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let credential_store = stores.credentials.clone();
    let authenticator = PasswordAuthenticator::new(org_store.clone(), credential_store.clone());

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("person@acme.test"), Some("Person"))
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let hash = hash_password("correct horse battery staple").unwrap();
    credential_store
        .set_password_hash(user.user_id, &hash, 0, None)
        .await
        .unwrap();

    // Correct password succeeds.
    let authenticated = authenticator
        .authenticate("person@acme.test", "correct horse battery staple")
        .await
        .unwrap();
    assert_eq!(authenticated.user_id, user.user_id);

    // Email lookup is case-insensitive, matching the unique index.
    let authenticated_mixed_case = authenticator
        .authenticate("Person@Acme.Test", "correct horse battery staple")
        .await
        .unwrap();
    assert_eq!(authenticated_mixed_case.user_id, user.user_id);

    // Wrong password for a REAL user fails.
    let wrong_password_err = authenticator
        .authenticate("person@acme.test", "wrong password")
        .await
        .unwrap_err();
    assert_eq!(
        wrong_password_err,
        hekatekey_identity::credential::AuthError::InvalidCredentials
    );

    // An email with no account at all fails with the EXACT SAME error —
    // this is the property that matters: the caller cannot distinguish
    // "no such user" from "wrong password" from the error value alone.
    let unknown_user_err = authenticator
        .authenticate("nobody@acme.test", "anything")
        .await
        .unwrap_err();
    assert_eq!(unknown_user_err, wrong_password_err);
    assert_eq!(
        unknown_user_err.to_string(),
        wrong_password_err.to_string(),
        "the public error message must not leak which case occurred"
    );

    // Hashing the same password again replaces only the hash it was read as.
    let rehash = |current: &'static str, new: &'static str| {
        let store = credential_store.clone();
        async move {
            store
                .rehash_password(user.user_id, current, new)
                .await
                .unwrap();
            store.get_password_hash(user.user_id).await.unwrap()
        }
    };
    let set = credential_store.set_password_hash(user.user_id, "first", 0, None);
    set.await.unwrap();
    assert_eq!(rehash("first", "second").await, "second");
    assert_eq!(rehash("first", "third").await, "second");
}

pub async fn previous_passwords_are_kept_newest_first(stores: &Stores) {
    let store = stores.credentials.clone();
    let user = stores
        .orgs
        .upsert_user(Uuid::now_v7(), Some("previous@acme.test"), None)
        .await
        .unwrap();
    let id = user.user_id;
    let kept = || async {
        let kept = store.previous_passwords(id).await.unwrap();
        let hashes: Vec<String> = kept.into_iter().map(|p| p.password_hash).collect();
        hashes
    };

    // Nothing to keep yet.
    assert_eq!(store.password_set_at(id).await.unwrap(), None);
    store.set_password_hash(id, "one", 3, None).await.unwrap();
    assert!(kept().await.is_empty());

    for hash in ["two", "three", "four"] {
        store.set_password_hash(id, hash, 2, None).await.unwrap();
    }
    assert_eq!(kept().await, ["three", "two"]);

    // Hashing it again is not setting it.
    let set_at = store.password_set_at(id).await.unwrap();
    assert!(set_at.is_some());
    store.rehash_password(id, "four", "4").await.unwrap();
    assert_eq!(store.password_set_at(id).await.unwrap(), set_at);

    // Of changes at once, each keeps the one it replaced.
    let set = |hash| {
        let store = store.clone();
        async move { store.set_password_hash(id, hash, 10, None).await.unwrap() }
    };
    tokio::join!(set("five"), set("six"), set("seven"));
    let mut all = kept().await;
    assert_eq!(all.len(), 5);
    all.push(store.get_password_hash(id).await.unwrap());
    all.sort();
    assert_eq!(all, ["4", "five", "seven", "six", "three", "two"]);

    store.set_password_hash(id, "eight", 0, None).await.unwrap();
    assert!(kept().await.is_empty());
}

/// Of two changes that saw the same password, one is made.
pub async fn a_password_is_replaced_only_as_it_was_seen(stores: &Stores) {
    let store = stores.credentials.clone();
    let id = Uuid::now_v7();
    let user = stores
        .orgs
        .upsert_user(id, Some("seen@acme.test"), None)
        .await;
    user.unwrap();
    let seen = || async { PasswordSeen(store.password_set_at(id).await.unwrap()) };

    let nothing = seen().await;
    let set = store.set_password_hash(id, "one", 5, Some(nothing)).await;
    assert!(set.unwrap());
    let one = seen().await;
    let stale = store.set_password_hash(id, "late", 5, Some(nothing)).await;
    assert!(!stale.unwrap());
    let raced = tokio::join!(
        store.set_password_hash(id, "two", 5, Some(one)),
        store.set_password_hash(id, "three", 5, Some(one)),
    );
    let raced = (raced.0.unwrap(), raced.1.unwrap());
    assert_ne!(raced.0, raced.1, "one of them");
    let expected = if raced.0 { "two" } else { "three" };
    assert_eq!(store.get_password_hash(id).await.unwrap(), expected);
    // What was refused is not among the previous ones either.
    let kept = store.previous_passwords(id).await.unwrap();
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].password_hash, "one");

    // Removed meanwhile.
    let last = seen().await;
    store.delete_password_hash(id).await.unwrap();
    let gone = store.set_password_hash(id, "four", 5, Some(last)).await;
    assert!(!gone.unwrap());
    assert_eq!(seen().await, nothing);
}

/// A session, once created, is active; once revoked, `get_session` still
/// returns the row (see `SessionStore::get_session`'s doc comment) but
/// `is_session_active` now says no — and a second revoke call is a
/// harmless no-op.
pub async fn session_created_then_revoked_is_no_longer_active(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let session_store = stores.sessions.clone();
    let hour = SessionRule::every(SessionLimits::lasting(Duration::hours(1)));

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("session@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let session = session_store
        .create_session(crate::started(
            Uuid::new_v4(),
            user.user_id,
            org.org_id,
            SessionLimits::lasting(Duration::hours(1)),
            Some("203.0.113.7"),
            Some("hekatekey-e2e-test/1.0"),
        ))
        .await
        .unwrap()
        .unwrap();
    assert!(is_session_active(&session, &hour, Utc::now()));

    let active_sessions = session_store
        .list_active_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert_eq!(active_sessions.len(), 1);
    assert_eq!(active_sessions[0].session_id, session.session_id);

    session_store
        .touch_session(session.session_id, None)
        .await
        .unwrap();

    session_store
        .revoke_session(session.session_id)
        .await
        .unwrap();

    let fetched = session_store.get_session(session.session_id).await.unwrap();
    assert!(fetched.revoked_at.is_some());
    assert!(
        !is_session_active(&fetched, &hour, Utc::now()),
        "a revoked session must never be reported active"
    );

    // No longer shows up in the active-sessions listing either.
    let active_after_revoke = session_store
        .list_active_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert!(active_after_revoke.is_empty());

    // Revoking twice is a harmless no-op — still succeeds.
    session_store
        .revoke_session(session.session_id)
        .await
        .unwrap();

    // revoke_all_sessions_for_user on a user with zero active sessions
    // returns 0, not an error.
    let revoked_count = session_store
        .revoke_all_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert_eq!(revoked_count, 0);
}

/// A session past its idle limit is over: using it moves the limit, not
/// using it ends it, and nothing brings it back.
pub async fn an_idle_session_ends_and_never_comes_back(stores: &Stores) {
    let sessions = &stores.sessions;
    let org = stores.orgs.create_organization("Idle").await.unwrap();
    let user = Uuid::now_v7();
    let account = stores.orgs.upsert_user(user, Some("idle@acme.test"), None);
    account.await.unwrap();
    let member = stores
        .orgs
        .add_member(org.org_id, user, Role::Member, MemberStatus::Active);
    member.await.unwrap();
    let start = |idle| {
        let limits = SessionLimits {
            max: Duration::hours(10),
            idle,
            remember_me: true,
        };
        sessions.create_session(crate::started(
            Uuid::new_v4(),
            user,
            org.org_id,
            limits,
            None,
            None,
        ))
    };
    let listed = || async {
        let own = sessions.list_active_sessions_for_user(user).await.unwrap();
        let list = stores
            .admin
            .list_active_sessions_for_org(org.org_id, Some(user));
        assert_eq!(list.await.unwrap().len(), own.len());
        own.len()
    };

    let long = SessionRule::every(SessionLimits::lasting(Duration::hours(10)));

    let live = start(Some(Duration::minutes(30))).await.unwrap().unwrap();
    assert!(live.remember_me);
    let first = live.idle_expires_at.unwrap();
    let read = |id| async move { sessions.get_session(id).await.unwrap() };
    let id = live.session_id;
    sessions
        .touch_session(id, Some(Duration::hours(1)))
        .await
        .unwrap();
    let used = read(id).await;
    assert!(used.remember_me);
    assert!(used.idle_expires_at.unwrap() > first);
    assert_eq!(used.expires_at, live.expires_at);
    // The organization no longer has a limit.
    sessions.touch_session(id, None).await.unwrap();
    assert_eq!(read(id).await.idle_expires_at, None);
    assert_eq!(listed().await, 1);

    let ended = start(Some(Duration::seconds(-1))).await.unwrap().unwrap();
    assert!(!is_session_active(&ended, &long, Utc::now()));
    assert_eq!(listed().await, 1);
    for idle in [Some(Duration::hours(1)), None] {
        sessions
            .touch_session(ended.session_id, idle)
            .await
            .unwrap();
        assert!(!is_session_active(
            &read(ended.session_id).await,
            &long,
            Utc::now()
        ));
    }
    assert_eq!(listed().await, 1);
}

/// `revoke_all_sessions_for_user` ("sign out everywhere") revokes every
/// active session for that user in one call and reports how many it
/// revoked.
pub async fn revoke_all_sessions_for_user_signs_out_everywhere(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let session_store = stores.sessions.clone();

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("multi-device@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    for _ in 0..3 {
        session_store
            .create_session(crate::started(
                Uuid::new_v4(),
                user.user_id,
                org.org_id,
                SessionLimits::lasting(Duration::hours(1)),
                None,
                None,
            ))
            .await
            .unwrap()
            .unwrap();
    }
    assert_eq!(
        session_store
            .list_active_sessions_for_user(user.user_id)
            .await
            .unwrap()
            .len(),
        3
    );

    let revoked = session_store
        .revoke_all_sessions_for_user(user.user_id)
        .await
        .unwrap();
    assert_eq!(revoked, 3);
    assert!(session_store
        .list_active_sessions_for_user(user.user_id)
        .await
        .unwrap()
        .is_empty());
}

/// TOTP enrollment: confirming with the correct code activates it, and a
/// user is not considered `is_totp_enabled` until that confirmation
/// happens — enrolling alone is not enough (see `MfaStore::enroll_totp`'s
/// doc comment).
pub async fn totp_confirm_with_correct_code_activates(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let mfa_store = stores.mfa.clone();

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("mfa-confirm@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Not enrolled at all yet.
    assert!(!mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id, Default::default())
        .await
        .unwrap();
    assert!(enrollment
        .otpauth_url("Acme", "ada")
        .starts_with("otpauth://totp/"));

    // Enrolled but NOT yet confirmed: still not "enabled".
    assert!(!mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    let now = Utc::now();
    let code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();

    mfa_store
        .confirm_totp_enrollment(user.user_id, &code, "")
        .await
        .unwrap();

    assert!(mfa_store.is_totp_enabled(user.user_id).await.unwrap());
}

/// A wrong code at confirmation time is rejected, and MFA is NOT activated
/// as a result — a real authenticator app must have been configured with
/// the right secret before this crate ever considers TOTP "on."
pub async fn totp_confirm_with_wrong_code_is_rejected_and_does_not_activate(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let mfa_store = stores.mfa.clone();

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("mfa-confirm-wrong@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    mfa_store
        .enroll_totp(org.org_id, user.user_id, Default::default())
        .await
        .unwrap();

    let result = mfa_store
        .confirm_totp_enrollment(user.user_id, "000000", "")
        .await;
    assert!(result.is_err(), "a wrong confirming code must be rejected");

    assert!(
        !mfa_store.is_totp_enabled(user.user_id).await.unwrap(),
        "a rejected confirmation must never activate MFA"
    );
}

/// Login-time `verify_totp_code`: a valid code from the current window is
/// accepted, and replaying that EXACT SAME code again (same RFC 6238 time
/// step) is rejected — the replay-prevention guarantee
/// `hekatekey_identity::mfa`'s module doc comment documents.
pub async fn totp_verify_accepts_current_code_and_rejects_replay(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let mfa_store = stores.mfa.clone();

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("mfa-verify@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id, Default::default())
        .await
        .unwrap();
    let now = Utc::now();
    let confirm_code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &confirm_code, "")
        .await
        .unwrap();

    // A fresh code for "now" (the same instant the confirming code was
    // generated for, deliberately — this is exactly the replay scenario:
    // the SAME code confirm already consumed must not also verify).
    let replayed = mfa_store
        .verify_totp_code(user.user_id, &confirm_code, &Default::default())
        .await
        .unwrap();
    assert!(
        !replayed,
        "the code that confirmed enrollment must not verify again"
    );

    // A wrong code never verifies either.
    assert!(!mfa_store
        .verify_totp_code(user.user_id, "000000", &Default::default())
        .await
        .unwrap());

    // Advance to the NEXT time step and generate a genuinely new code —
    // this one must verify, exactly once.
    let next_step_time = now + Duration::seconds(30);
    let next_code = generate_current_totp_code(&enrollment.secret_base32, next_step_time).unwrap();

    // (verify_totp_code checks against the real system clock, so this only
    // reliably passes if `next_code` also matches "now" within the
    // library's skew window — which it does: default skew is 1 step either
    // side of the current one, so a code computed 30s in the future from
    // `now` still falls inside the window `verify_totp_code` checks a few
    // milliseconds after `now` was captured.)
    let first_check = mfa_store
        .verify_totp_code(user.user_id, &next_code, &Default::default())
        .await
        .unwrap();
    assert!(first_check, "a genuinely new code must verify");

    // Replaying that SAME new code again must now fail too.
    let second_check = mfa_store
        .verify_totp_code(user.user_id, &next_code, &Default::default())
        .await
        .unwrap();
    assert!(!second_check, "reusing the same accepted code must fail");
}

/// RFC 6238 §5.2: a code is accepted once. Accepting only a counter
/// different from the last one let a used code verify again once an
/// older code still inside the skew window had moved the counter back:
/// the codes for the next and the previous step are both valid now, so
/// next → previous → next accepted the "next" code twice.
pub async fn totp_verify_refuses_codes_not_newer_than_the_last_accepted(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let mfa_store = stores.mfa.clone();
    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("mfa-monotonic@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id, Default::default())
        .await
        .unwrap();
    let now = Utc::now();
    let secret = &enrollment.secret_base32;
    let previous = generate_current_totp_code(secret, now - Duration::seconds(30)).unwrap();
    let current = generate_current_totp_code(secret, now).unwrap();
    let next = generate_current_totp_code(secret, now + Duration::seconds(30)).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &current, "")
        .await
        .unwrap();

    assert!(
        !mfa_store
            .verify_totp_code(user.user_id, &previous, &Default::default())
            .await
            .unwrap(),
        "a code older than the last accepted one must not verify"
    );
    assert!(mfa_store
        .verify_totp_code(user.user_id, &next, &Default::default())
        .await
        .unwrap());
    assert!(
        !mfa_store
            .verify_totp_code(user.user_id, &current, &Default::default())
            .await
            .unwrap(),
        "the confirming code must not verify after a newer one"
    );
    assert!(
        !mfa_store
            .verify_totp_code(user.user_id, &next, &Default::default())
            .await
            .unwrap(),
        "a used code must never verify again"
    );
}

/// Backup codes: a freshly generated code verifies and consumes exactly
/// once — a second attempt with the SAME code fails.
pub async fn totp_backup_code_is_single_use(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let mfa_store = stores.mfa.clone();

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("mfa-backup@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    // Backup codes require an ALREADY-active TOTP enrollment.
    let too_early = mfa_store.generate_backup_codes(user.user_id, 5).await;
    assert!(
        too_early.is_err(),
        "backup codes require TOTP to already be enabled"
    );

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id, Default::default())
        .await
        .unwrap();
    let confirm_code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &confirm_code, "")
        .await
        .unwrap();

    let codes = mfa_store
        .generate_backup_codes(user.user_id, 5)
        .await
        .unwrap();
    assert_eq!(codes.len(), 5);
    // All 5 codes must be distinct.
    let mut unique = codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 5);

    let first_code = &codes[0];

    // First use succeeds.
    assert!(mfa_store
        .consume_backup_code(user.user_id, first_code)
        .await
        .unwrap());

    // Reusing the SAME code fails — single use, for real.
    assert!(!mfa_store
        .consume_backup_code(user.user_id, first_code)
        .await
        .unwrap());

    // A wrong/unknown code never verifies.
    assert!(!mfa_store
        .consume_backup_code(user.user_id, "00000-00000")
        .await
        .unwrap());

    // A DIFFERENT still-unused code from the same batch still works.
    let second_code = &codes[1];
    assert!(mfa_store
        .consume_backup_code(user.user_id, second_code)
        .await
        .unwrap());

    // Regenerating replaces the whole set — the remaining old codes no
    // longer work.
    let third_code = codes[2].clone();
    let new_codes = mfa_store
        .generate_backup_codes(user.user_id, 3)
        .await
        .unwrap();
    assert_eq!(new_codes.len(), 3);
    assert!(!mfa_store
        .consume_backup_code(user.user_id, &third_code)
        .await
        .unwrap());
}

/// `disable_totp` actually deactivates MFA: `is_totp_enabled` flips back to
/// false, the previously valid secret no longer verifies anything, and
/// backup codes are gone too (they cascade with the TOTP row).
pub async fn totp_disable_deactivates_mfa_and_backup_codes(stores: &Stores) {
    let org_store = stores.orgs.clone();
    let mfa_store = stores.mfa.clone();

    let org = org_store.create_organization("Acme Inc").await.unwrap();
    let user = org_store
        .upsert_user(Uuid::now_v7(), Some("mfa-disable@acme.test"), None)
        .await
        .unwrap();
    org_store
        .add_member(org.org_id, user.user_id, Role::Member, MemberStatus::Active)
        .await
        .unwrap();

    let enrollment = mfa_store
        .enroll_totp(org.org_id, user.user_id, Default::default())
        .await
        .unwrap();
    let confirm_code = generate_current_totp_code(&enrollment.secret_base32, Utc::now()).unwrap();
    mfa_store
        .confirm_totp_enrollment(user.user_id, &confirm_code, "")
        .await
        .unwrap();
    assert!(mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    let backup_codes = mfa_store
        .generate_backup_codes(user.user_id, 3)
        .await
        .unwrap();

    mfa_store.disable_totp(user.user_id).await.unwrap();

    assert!(!mfa_store.is_totp_enabled(user.user_id).await.unwrap());

    // The old code no longer verifies against anything (no active secret
    // left at all).
    let now = Utc::now();
    let would_be_valid_code = generate_current_totp_code(&enrollment.secret_base32, now).unwrap();
    assert!(!mfa_store
        .verify_totp_code(user.user_id, &would_be_valid_code, &Default::default())
        .await
        .unwrap());

    // Backup codes are gone too.
    assert!(!mfa_store
        .consume_backup_code(user.user_id, &backup_codes[0])
        .await
        .unwrap());

    // disable_totp is idempotent — calling it again on an already-disabled
    // user is a harmless no-op, not an error.
    mfa_store.disable_totp(user.user_id).await.unwrap();
}

/// A second factor belongs to the organization its user enrolled in, even if
/// they are in others.
pub async fn deleting_an_organization_preserves_second_factors_of_active_accounts(stores: &Stores) {
    let org = stores.orgs.create_organization("Acme").await.unwrap();
    let other = stores.orgs.create_organization("Other").await.unwrap();
    let mut users = Vec::new();
    for (email, enrolled_in) in [("ada@acme.test", &org), ("bob@acme.test", &other)] {
        let user = stores
            .orgs
            .upsert_user(Uuid::now_v7(), Some(email), None)
            .await;
        let id = user.unwrap().user_id;
        for org in [&org, &other] {
            stores
                .orgs
                .add_member(org.org_id, id, Role::Member, MemberStatus::Active)
                .await
                .unwrap();
        }
        // Started in one organization and again in another: the last counts.
        let mut secret = String::new();
        for org in [&org, &other, enrolled_in] {
            let enrollment = stores
                .mfa
                .enroll_totp(org.org_id, id, Default::default())
                .await
                .unwrap();
            secret = enrollment.secret_base32.clone();
        }
        let code = generate_current_totp_code(&secret, Utc::now()).unwrap();
        let confirm = stores.mfa.confirm_totp_enrollment(id, &code, "");
        confirm.await.unwrap();
        let codes = stores.mfa.generate_backup_codes(id, 2).await.unwrap();
        users.push((id, codes[0].clone()));
    }

    // An email-less account belongs only to `org` and is deleted with it,
    // taking its second factor along.
    let solo = stores
        .orgs
        .upsert_user(Uuid::now_v7(), None, Some("Solo"))
        .await
        .unwrap()
        .user_id;
    stores
        .orgs
        .add_member(org.org_id, solo, Role::Member, MemberStatus::Active)
        .await
        .unwrap();
    let solo_enrollment = stores
        .mfa
        .enroll_totp(org.org_id, solo, Default::default())
        .await
        .unwrap();
    let solo_code = generate_current_totp_code(&solo_enrollment.secret_base32, Utc::now()).unwrap();
    stores
        .mfa
        .confirm_totp_enrollment(solo, &solo_code, "")
        .await
        .unwrap();

    stores.orgs.delete_organization(org.org_id).await.unwrap();

    let (ada, code) = &users[0];
    assert!(stores.mfa.is_totp_enabled(*ada).await.unwrap());
    assert_eq!(stores.mfa.count_unused_backup_codes(*ada).await.unwrap(), 2);
    assert!(stores.mfa.consume_backup_code(*ada, code).await.unwrap());
    assert!(stores
        .mfa
        .enroll_totp(other.org_id, *ada, Default::default())
        .await
        .is_err());

    let (bob, code) = &users[1];
    assert!(stores.mfa.is_totp_enabled(*bob).await.unwrap());
    assert!(stores.mfa.consume_backup_code(*bob, code).await.unwrap());

    assert!(!stores.mfa.is_totp_enabled(solo).await.unwrap());
}

/// An account can have no email: it is then in exactly one organization, and
/// goes with its membership.
pub async fn an_account_without_an_email_belongs_to_one_organization(stores: &Stores) {
    let orgs = &stores.orgs;
    let first = orgs.create_organization("First").await.unwrap().org_id;
    let second = orgs.create_organization("Second").await.unwrap().org_id;
    let id = Uuid::now_v7();
    let user = orgs.upsert_user(id, None, Some("Ada")).await.unwrap();
    assert_eq!(user.email, None);
    let other = orgs.upsert_user(Uuid::now_v7(), None, None).await.unwrap();
    assert_eq!(other.email, None, "accounts without an email never clash");
    let read = orgs.get_user(id).await.unwrap();
    assert_eq!(
        (read.email, read.display_name.as_deref()),
        (None, Some("Ada"))
    );

    let join = |org| orgs.add_member(org, id, Role::Member, MemberStatus::Active);
    join(first).await.unwrap();
    assert_eq!(join(second).await.unwrap_err().status_code(), 400);
    assert!(orgs.get_membership(second, id).await.is_err());

    // With an email it may join, and then cannot lose it.
    orgs.upsert_user(id, Some("ada@acme.test"), None)
        .await
        .unwrap();
    join(second).await.unwrap();
    let removed = orgs.upsert_user(id, None, None).await;
    assert_eq!(removed.unwrap_err().status_code(), 400);
    orgs.remove_member(second, id).await.unwrap();
    orgs.upsert_user(id, None, None).await.unwrap();
    let found = orgs.get_user_by_email("ada@acme.test").await;
    assert_eq!(found.unwrap_err().status_code(), 404);
    // The address is free again.
    let next = orgs.upsert_user(Uuid::now_v7(), Some("ada@acme.test"), None);
    next.await.unwrap();

    orgs.remove_member(first, id).await.unwrap();
    assert_eq!(orgs.get_user(id).await.unwrap_err().status_code(), 404);
}

/// An empty string is not an email: two accounts "without" one would share it.
pub async fn an_empty_email_is_refused(stores: &Stores) {
    for email in ["", "   "] {
        let user = stores.orgs.upsert_user(Uuid::now_v7(), Some(email), None);
        assert_eq!(user.await.unwrap_err().status_code(), 400, "{email:?}");
    }
    let found = stores.orgs.get_user_by_email("").await;
    assert_eq!(found.unwrap_err().status_code(), 404);
}

pub async fn deleting_an_organization_deletes_its_accounts_without_an_email(stores: &Stores) {
    let orgs = &stores.orgs;
    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let (named, reachable) = (Uuid::now_v7(), Uuid::now_v7());
    orgs.upsert_user(named, None, None).await.unwrap();
    let email = Some("ada@acme.test");
    orgs.upsert_user(reachable, email, None).await.unwrap();
    for id in [named, reachable] {
        orgs.add_member(org, id, Role::Member, MemberStatus::Active)
            .await
            .unwrap();
    }
    orgs.delete_organization(org).await.unwrap();
    assert_eq!(orgs.get_user(named).await.unwrap_err().status_code(), 404);
    orgs.get_user(reachable).await.unwrap();
}

pub async fn groups_end_with_the_membership(stores: &Stores) {
    let (orgs, groups) = (&stores.orgs, &stores.groups);
    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let (ada, bob) = (Uuid::now_v7(), Uuid::now_v7());
    let join = |user| orgs.add_member(org, user, Role::Member, MemberStatus::Active);
    // More than one DynamoDB transaction can hold.
    let mut all = Vec::new();
    for n in 0..60 {
        let group = groups.create_group(org, &format!("Group {n}"), None).await;
        all.push(group.unwrap().group_id);
    }
    for (user, email) in [(ada, "ada@acme.test"), (bob, "bob@acme.test")] {
        orgs.upsert_user(user, Some(email), None).await.unwrap();
        join(user).await.unwrap();
        for group in &all {
            groups.add_group_member(org, *group, user).await.unwrap();
        }
    }

    orgs.remove_member(org, ada).await.unwrap();
    join(ada).await.unwrap();

    let of = |user| groups.list_groups_for_user(org, user);
    assert!(of(ada).await.unwrap().is_empty());
    assert_eq!(of(bob).await.unwrap().len(), all.len());
    for group in [all[0], all[59]] {
        let members = groups.list_group_members(org, group).await.unwrap();
        assert_eq!(members, [bob]);
    }
}

/// A removal that is refused takes nothing away.
pub async fn the_last_owner_keeps_their_groups(stores: &Stores) {
    let (org, owners) = owned(stores, "Grouped Co", &["owner@grouped.test".into()]).await;
    let mut all = Vec::new();
    // More than one DynamoDB transaction can hold.
    for n in 0..60 {
        let name = format!("Group {n}");
        let group = stores.groups.create_group(org, &name, None).await;
        let group = group.unwrap().group_id;
        let added = stores.groups.add_group_member(org, group, owners[0]).await;
        added.unwrap();
        all.push(group);
    }
    last_owner(stores.orgs.remove_member(org, owners[0]).await);
    let kept = stores.groups.list_groups_for_user(org, owners[0]).await;
    assert_eq!(kept.unwrap().len(), all.len());
    for group in [all[0], all[59]] {
        let members = stores.groups.list_group_members(org, group).await;
        assert_eq!(members.unwrap(), owners);
    }
}

pub async fn links_end_with_the_membership(stores: &Stores) {
    let (orgs, links) = (&stores.orgs, &stores.federated_identities);
    let org = orgs.create_organization("Acme").await.unwrap().org_id;
    let (ada, bob) = (Uuid::now_v7(), Uuid::now_v7());
    let join = |user| orgs.add_member(org, user, Role::Member, MemberStatus::Active);
    let link = |subject, user| links.link(org, "https://idp", subject, user);
    let holder = |subject| links.find(org, "https://idp", subject);
    for (user, email) in [(ada, "ada@acme.test"), (bob, "bob@acme.test")] {
        orgs.upsert_user(user, Some(email), None).await.unwrap();
        let refused = link(email, user).await;
        assert!(refused.unwrap_err().is_not_found(), "not a member yet");
        join(user).await.unwrap();
        assert_eq!(link(email, user).await.unwrap(), user);
    }

    orgs.remove_member(org, ada).await.unwrap();
    join(ada).await.unwrap();

    assert_eq!(holder("ada@acme.test").await.unwrap(), None);
    assert_eq!(holder("bob@acme.test").await.unwrap(), Some(bob));
    // The subject is free, and stays with who takes it.
    assert_eq!(link("ada@acme.test", bob).await.unwrap(), bob);
    orgs.remove_member(org, ada).await.unwrap();
    assert_eq!(holder("ada@acme.test").await.unwrap(), Some(bob));
}
