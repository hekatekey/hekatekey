//! What the storage contract cannot see: races, interrupted deletions and the
//! read concern of the reads that authorize.

use crate::support::{migrated, TestDb};
use chrono::{Duration, Utc};
use futures_util::future::join_all;
use hekatekey_core::Error;
use hekatekey_identity::agent::{Agent, AgentStore, DelegationScope, NewAgent};
use hekatekey_identity::client::{ClientStore, ScopeSet};
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::invitation::{Invitation, InvitationStore};
use hekatekey_identity::lockout::{FailedFactor, LockoutKey, LockoutPolicy, LockoutStore};
use hekatekey_identity::mfa::{generate_current_totp_code, MfaStore};
use hekatekey_identity::mfa_challenge::MfaChallengeStore;
use hekatekey_identity::oauth_client::{
    ClientMetadata, ClientSource, NewOAuthClient, OAuthClientStore,
};
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::password_reset::PasswordResetStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::saml::store::SamlNameIdStore;
use hekatekey_identity::storage::{
    InitialAccessTokenStore, MfaChallengeStorage, NewAccount, OAuthClientStorage, Provisioner,
};
use hekatekey_identity::totp_seed::TotpSeedKeeper;
use hekatekey_mongodb::bson::{doc, Bson, Document, Uuid as BsonUuid};
use hekatekey_mongodb::store::*;
use hekatekey_mongodb::{schema, work, Db};
use serde_json::json;
use uuid::Uuid;

struct World {
    test: TestDb,
    orgs: MongoOrganizationStore,
    groups: MongoGroupStore,
    lockouts: MongoLockoutStore,
    credentials: MongoCredentialStore,
    invitations: MongoInvitationStore,
    resets: MongoPasswordResetStore,
    provisioner: MongoProvisioner,
    mfa: MongoMfaStore,
    challenges: MongoMfaChallengeStore,
    clients: MongoOAuthClientStore,
    agents: MongoAgentStore,
}

async fn world() -> Option<World> {
    let test = migrated().await?;
    let db = || test.db.clone();
    let mfa = MongoMfaStore::new(db());
    mfa.install_seed_key(&[7; 32]);
    Some(World {
        mfa,
        challenges: MongoMfaChallengeStore::new(db()),
        clients: MongoOAuthClientStore::new(db()),
        agents: MongoAgentStore::new(db()),
        orgs: MongoOrganizationStore::new(db()),
        groups: MongoGroupStore::new(db()),
        lockouts: MongoLockoutStore::new(db()),
        credentials: MongoCredentialStore::new(db()),
        invitations: MongoInvitationStore::new(db()),
        resets: MongoPasswordResetStore::new(db()),
        provisioner: MongoProvisioner::new(db()),
        test,
    })
}

impl World {
    async fn org(&self) -> Uuid {
        let org = self.orgs.create_organization("Acme").await.expect("org");
        org.org_id
    }

    async fn user(&self, email: Option<&str>) -> Uuid {
        let id = Uuid::now_v7();
        self.orgs.upsert_user(id, email, None).await.expect("user");
        id
    }

    async fn join(&self, org_id: Uuid, user_id: Uuid) {
        self.orgs
            .add_member(org_id, user_id, Role::Member, MemberStatus::Active)
            .await
            .expect("member");
    }

    async fn invite(&self, org_id: Uuid, by: Uuid, email: &str) -> Invitation {
        let (role, week) = (Role::Member, Duration::days(7));
        self.invitations
            .create_invitation(org_id, email, role, by, &format!("token of {email}"), week)
            .await
            .expect("invitation")
    }

    /// A confirmed second factor. Returns its secret.
    async fn second_factor(&self, org_id: Uuid, user_id: Uuid) -> String {
        let enrolled = self
            .mfa
            .enroll_totp(org_id, user_id, Default::default())
            .await
            .expect("enroll");
        let code = generate_current_totp_code(&enrolled.secret_base32, Utc::now()).expect("code");
        let confirmed = self.mfa.confirm_totp_enrollment(user_id, &code, "");
        confirmed.await.expect("confirm");
        enrolled.secret_base32.clone()
    }

    /// A client that registered itself, with a secret.
    async fn client(&self, org_id: Uuid, client_id: &str) {
        let metadata = json!({ "redirect_uris": ["https://app.test/cb"] });
        let new = NewOAuthClient {
            client_id: client_id.to_string(),
            org_id,
            metadata: ClientMetadata::from_json(&metadata).expect("metadata"),
            source: ClientSource::Dynamic,
            secret_hash: Some("hash".into()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: Some(format!("token of {client_id}")),
            created_by: None,
        };
        self.clients.create(new).await.expect("client");
    }

    async fn agent(&self, org_id: Uuid, sponsor: Uuid, client_id: &str) -> Result<Agent, Error> {
        let new = NewAgent {
            client_id: client_id.to_string(),
            org_id,
            sponsor_user_id: sponsor,
            name: "Reporter".to_string(),
            description: String::new(),
            allowed_scopes: ScopeSet::empty(),
            allowed_resources: Vec::new(),
            may_act_for: DelegationScope::Sponsor,
            created_by: sponsor,
            expires_at: None,
        };
        self.agents.create_agent(new).await
    }

    /// A password and a reset of it.
    async fn password(&self, user_id: Uuid) {
        let user = self.orgs.get_user(user_id).await.expect("account");
        let email = user.email.unwrap_or("nobody@acme.test".to_string());
        let set = self.credentials.set_password_hash(user_id, "hash", 0, None);
        set.await.expect("password");
        let (token, hour) = (format!("reset {user_id}"), Duration::hours(1));
        let reset = self
            .resets
            .create_password_reset(user_id, &email, &token, hour, None);
        reset.await.expect("reset");
    }
}

async fn count(db: &Db, collection: &str) -> u64 {
    let documents = db.collection::<Document>(collection);
    documents.count_documents(doc! {}).await.expect("count")
}

#[tokio::test]
async fn one_of_several_accounts_gets_an_email() {
    let Some(w) = world().await else { return };
    let claims = (0..6).map(|_| {
        w.orgs
            .upsert_user(Uuid::now_v7(), Some("Ada@acme.test"), None)
    });
    let made: Vec<_> = join_all(claims).await.into_iter().flatten().collect();
    assert_eq!(made.len(), 1);
    let found = w.orgs.get_user_by_email("ada@ACME.test").await.unwrap();
    assert_eq!(found.user_id, made[0].user_id);
    assert_eq!(count(&w.test.db, "users").await, 1);

    // The address follows the account, and is free after.
    let id = found.user_id;
    let other = Some("other@acme.test");
    w.orgs.upsert_user(id, other, None).await.unwrap();
    assert!(w.orgs.get_user_by_email("ada@acme.test").await.is_err());
    w.user(Some("ada@acme.test")).await;
    w.test.drop().await;
}

/// Each has one organization when it looks, and would have two after.
#[tokio::test]
async fn an_account_without_an_email_cannot_join_two_organizations_at_once() {
    let Some(w) = world().await else { return };
    let (first, second) = (w.org().await, w.org().await);
    for _ in 0..5 {
        let user = w.user(None).await;
        let join = |org| {
            w.orgs
                .add_member(org, user, Role::Member, MemberStatus::Active)
        };
        let (a, b) = tokio::join!(join(first), join(second));
        assert!(a.is_ok() != b.is_ok(), "{a:?} {b:?}");
    }
    w.test.drop().await;
}

/// Nor lose its email while it joins the second one.
#[tokio::test]
async fn an_email_is_not_removed_while_its_account_joins() {
    let Some(w) = world().await else { return };
    let (first, second) = (w.org().await, w.org().await);
    for n in 0..5 {
        let user = w.user(Some(&format!("u{n}@acme.test"))).await;
        w.join(first, user).await;
        let (joined, removed) = tokio::join!(
            w.orgs
                .add_member(second, user, Role::Member, MemberStatus::Active),
            w.orgs.upsert_user(user, None, None),
        );
        assert!(joined.is_ok() != removed.is_ok(), "{joined:?} {removed:?}");
    }
    w.test.drop().await;
}

#[tokio::test]
async fn deleting_a_group_deletes_those_below_it_also_one_being_added() {
    let Some(w) = world().await else { return };
    let (org, ada) = (w.org().await, w.user(Some("ada@acme.test")).await);
    w.join(org, ada).await;
    let create = |name: &'static str, parent| w.groups.create_group(org, name, parent);
    let kept = create("Kept", None).await.unwrap().group_id;
    for _ in 0..3 {
        let top = create("Top", None).await.unwrap().group_id;
        let below = create("Below", Some(top)).await.unwrap().group_id;
        w.groups.add_group_member(org, below, ada).await.unwrap();
        let (added, deleted) =
            tokio::join!(create("Late", Some(below)), w.groups.delete_group(org, top));
        deleted.unwrap();
        // Added before, and deleted too, or refused.
        assert!(added.is_ok() || added.is_err_and(|e| e.is_not_found()));
        let left = w.groups.list_groups_for_org(org).await.unwrap();
        assert_eq!(left.iter().map(|g| g.group_id).collect::<Vec<_>>(), [kept]);
    }
    assert_eq!(count(&w.test.db, "group_members").await, 0);
    w.test.drop().await;
}

/// The first pass fails: what is left grants nothing, and the second pass
/// deletes it.
#[tokio::test]
async fn an_interrupted_deletion_is_finished_later() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    let (named, ada) = (w.user(None).await, w.user(Some("ada@acme.test")).await);
    for user in [named, ada] {
        w.join(org, user).await;
    }
    let group = w.groups.create_group(org, "Staff", None).await.unwrap();
    let group = group.group_id;
    w.groups.add_group_member(org, group, ada).await.unwrap();
    w.second_factor(org, ada).await;
    w.password(named).await;
    w.password(ada).await;
    w.invite(org, ada, "grace@acme.test").await;
    let key = LockoutKey::organization(ada, org);
    let (policy, now) = (LockoutPolicy::default(), Utc::now());
    let failed = FailedFactor::Password;
    w.lockouts
        .record_failed_attempt(key, &policy, failed, now)
        .await
        .unwrap();

    // Not retried by the driver: 8000 is no network error.
    let fault = w
        .test
        .fail(1, doc! { "failCommands": ["find"], "errorCode": 8000 })
        .await;
    w.orgs.delete_organization(org).await.unwrap();
    fault.clear().await;

    let db = &w.test.db;
    assert_eq!(count(db, "memberships").await, 2, "it was interrupted");
    assert!(w.orgs.get_organization(org).await.is_err());
    assert!(w.orgs.get_membership(org, ada).await.is_err());
    assert!(w.orgs.list_members(org).await.unwrap().is_empty());
    assert!(w.groups.get_group(org, group).await.is_err());
    let left = w.groups.list_groups_for_org(org).await;
    assert!(left.unwrap().is_empty());
    let left = w.groups.list_groups_for_user(org, ada).await;
    assert!(left.unwrap().is_empty());
    let left = w.groups.list_group_members(org, group).await;
    assert!(left.unwrap().is_empty());
    assert!(w
        .orgs
        .list_organizations_for_user(ada)
        .await
        .unwrap()
        .is_empty());
    let token = "token of grace@acme.test";
    let left = w.invitations.get_invitation_by_token_hash(token).await;
    assert!(left.unwrap_err().is_not_found());
    assert!(w.mfa.is_totp_enabled(ada).await.unwrap());
    let again = w.orgs.create_organization_with_id(org, "Again").await;
    assert!(again.is_err(), "its members would be the old ones");

    assert_eq!(work::finish_due(db, Utc::now()).await.unwrap(), 0);
    let later = Utc::now() + Duration::minutes(11);
    assert_eq!(work::finish_due(db, later).await.unwrap(), 1);
    for collection in [
        "memberships",
        "groups",
        "group_members",
        "login_lockouts",
        "invitations",
    ] {
        assert_eq!(count(db, collection).await, 0, "{collection}");
    }
    // Those of the account that stays.
    for collection in ["credentials", "password_resets", "mfa"] {
        assert_eq!(count(db, collection).await, 1, "{collection}");
    }
    assert!(w.orgs.get_user(named).await.is_err());
    w.orgs.get_user(ada).await.unwrap();
    // The account that went with it left work of its own.
    let last = later + Duration::minutes(11);
    assert_eq!(work::finish_due(db, last).await.unwrap(), 1);
    w.orgs
        .create_organization_with_id(org, "Again")
        .await
        .unwrap();
    w.test.drop().await;
}

/// More of them than are read at once.
#[tokio::test]
async fn deletions_that_fail_do_not_hold_up_the_rest() {
    let Some(w) = world().await else { return };
    let db = &w.test.db;
    let broken = (0..500).map(|n| doc! { "_id": format!("broken:{n}"), "due": n as i64 });
    let jobs = db.collection::<Document>("work");
    jobs.insert_many(broken).await.unwrap();
    w.orgs.delete_organization(w.org().await).await.unwrap();

    let due = Utc::now() + Duration::minutes(11);
    assert!(work::finish_due(db, due).await.is_err());
    assert_eq!(count(db, "work").await, 501);
    assert_eq!(work::finish_due(db, due).await.unwrap(), 1);
    assert_eq!(count(db, "work").await, 500, "they are tried again later");
    w.test.drop().await;
}

#[tokio::test]
async fn an_invitation_is_redeemed_once_by_several_at_once() {
    let Some(w) = world().await else { return };
    let (org, ada) = (w.org().await, w.user(Some("ada@acme.test")).await);
    let invitation = w.invite(org, ada, "grace@acme.test").await;
    let mut users = Vec::new();
    for n in 0..4 {
        users.push(w.user(Some(&format!("{n}@acme.test"))).await);
    }
    let join = |user| {
        w.provisioner
            .join_organization_from_invitation(user, &invitation)
    };
    let account = NewAccount {
        email: "grace@acme.test",
        display_name: None,
        password_hash: "hash",
    };
    let new = w
        .provisioner
        .create_account_from_invitation(account, &invitation);
    let (joined, new) = tokio::join!(join_all(users.into_iter().map(join)), new);
    let joined = joined.iter().filter(|joined| joined.is_ok()).count();
    assert_eq!(joined + usize::from(new.is_ok()), 1);
    assert_eq!(w.orgs.list_members(org).await.unwrap().len(), 1);
    // Who came too late has no account either.
    let grace = w.orgs.get_user_by_email("grace@acme.test").await;
    assert_eq!(grace.is_ok(), new.is_ok());
    w.test.drop().await;
}

#[tokio::test]
async fn an_organization_goes_with_its_clients() {
    let Some(w) = world().await else { return };
    let db = &w.test.db;
    let (org, ada) = (w.org().await, w.user(Some("ada@acme.test")).await);
    // More than one transaction deletes.
    for n in 0..60 {
        w.client(org, &format!("client-{n}")).await;
    }
    w.agent(org, ada, "client-7").await.unwrap();
    let keys = MongoClientStore::new(db.clone());
    let key = keys.create_client(org, "svc", "hash", ScopeSet::empty());
    let key = key.await.unwrap().client_id;
    let initial = MongoInitialAccessTokenStore::new(db.clone());
    let hour = Utc::now() + Duration::hours(1);
    let token = initial.create(org, "initial", hour, None, None).await;
    token.unwrap();
    let taken = count(db, "unique").await;

    // Before any of it is deleted it already grants nothing.
    let gone = db.collection::<Document>("organizations");
    let gone = gone.find_one_and_delete(doc! {}).await.unwrap().unwrap();
    assert!(w.clients.get("client-7").await.unwrap().is_none());
    let secret = w.clients.secret_hash("client-7").await;
    assert_eq!(secret.unwrap(), None);
    let secret = w.clients.get_with_secret_hash("client-7").await;
    assert!(secret.unwrap().is_none());
    let found = w.clients.find_by_registration_token("token of client-7");
    assert!(found.await.unwrap().is_none());
    let agent = w.agents.find_by_client("client-7").await;
    assert_eq!(agent.unwrap(), None);
    let secret = keys.get_client_secret_hash(org, key).await;
    assert!(secret.unwrap_err().is_not_found());
    assert_eq!(initial.consume("initial").await.unwrap(), None);
    let back = db.collection::<Document>("organizations");
    back.insert_one(gone).await.unwrap();
    assert!(w.clients.get("client-7").await.unwrap().is_some());

    w.orgs.delete_organization(org).await.unwrap();
    for collection in [
        "oauth_clients",
        "oauth_client_secrets",
        "agents",
        "clients",
        "initial_access_tokens",
    ] {
        assert_eq!(count(db, collection).await, 0, "{collection}");
    }
    // A name and a registration token of each.
    assert_eq!(count(db, "unique").await, taken - 120);
    let org = w.org().await;
    w.client(org, "client-7").await;
    w.test.drop().await;
}

/// The secret is read apart from its client, which may lose it in between.
#[tokio::test]
async fn a_client_that_has_no_secret_returns_none() {
    let Some(w) = world().await else { return };
    w.client(w.org().await, "app").await;
    let found = w.clients.get_with_secret_hash("app").await.unwrap();
    assert_eq!(found.unwrap().1.as_deref(), Some("hash"));
    let clients = w.test.db.collection::<Document>("oauth_clients");
    let lost = doc! { "$set": { "has_secret": false } };
    clients.update_one(doc! {}, lost).await.unwrap();
    let found = w.clients.get_with_secret_hash("app").await.unwrap();
    assert_eq!(found.unwrap().1, None);
    assert_eq!(w.clients.secret_hash("app").await.unwrap(), None);
    w.test.drop().await;
}

#[tokio::test]
async fn an_agent_never_outlives_its_client_or_sponsor() {
    let Some(w) = world().await else { return };
    let (org, other) = (w.org().await, w.org().await);
    let ada = w.user(Some("ada@acme.test")).await;
    for n in 0..5 {
        let id = format!("client-{n}");
        w.client(org, &id).await;
        let (agent, deleted) = tokio::join!(w.agent(org, ada, &id), w.clients.delete(&id));
        assert!(deleted.unwrap(), "{agent:?}");
        assert_eq!(count(&w.test.db, "agents").await, 0);
    }

    // Nor is it an agent of an organization that is not its client's.
    w.client(org, "elsewhere").await;
    let refused = w.agent(other, ada, "elsewhere").await;
    assert!(refused.unwrap_err().is_not_found());

    // An account without an email goes with its only membership.
    let bob = w.user(None).await;
    w.join(other, bob).await;
    w.client(org, "sponsored").await;
    let agent = w.agent(org, bob, "sponsored").await.unwrap();
    w.orgs.remove_member(other, bob).await.unwrap();
    let found = w.agents.get_agent(org, agent.agent_id).await;
    assert!(found.unwrap_err().is_not_found());
    assert_eq!(count(&w.test.db, "agents").await, 0);
    w.test.drop().await;
}

#[tokio::test]
async fn a_client_has_one_registration_token_however_many_are_set_at_once() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    w.client(org, "client").await;
    w.client(org, "other").await;
    let tokens: Vec<String> = (0..5).map(|n| format!("new-{n}")).collect();
    let set = |token| w.clients.set_registration_token("client", token);
    for set in join_all(tokens.iter().map(|token| set(token.as_str()))).await {
        set.unwrap();
    }
    let find = |token| w.clients.find_by_registration_token(token);
    let found = join_all(tokens.iter().map(|token| find(token.as_str()))).await;
    let found = found.into_iter().filter_map(|found| found.unwrap());
    assert_eq!(found.count(), 1);
    assert!(find("token of client").await.unwrap().is_none());
    assert!(set("token of other").await.is_err(), "it is another's");
    let other = find("token of other").await.unwrap().unwrap();
    assert_eq!(other.client_id, "other");
    w.test.drop().await;
}

/// It is used after it was found, and before it would be deleted.
#[tokio::test]
async fn a_client_used_meanwhile_is_not_purged() {
    let Some(w) = world().await else { return };
    let org = w.org().await;
    w.client(org, "used").await;
    w.client(org, "abandoned").await;
    let cutoff = Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let (used, purged) = tokio::join!(w.clients.touch("used"), w.clients.purge_abandoned(cutoff));
    used.unwrap();
    // Whichever came first, a client that says it was used is still there.
    let left = count(&w.test.db, "oauth_clients").await;
    assert_eq!(left + purged.unwrap(), 2);
    assert!(w.clients.get("abandoned").await.unwrap().is_none());
    assert_eq!(w.clients.purge_abandoned(cutoff).await.unwrap(), 0);
    w.test.drop().await;
}

#[tokio::test]
async fn a_second_factor_is_accepted_once_by_several_at_once() {
    let Some(w) = world().await else { return };
    let (org, ada) = (w.org().await, w.user(Some("ada@acme.test")).await);
    let secret = w.second_factor(org, ada).await;
    let backup = w.mfa.generate_backup_codes(ada, 2).await.unwrap();

    // Confirming used the current code. The next one is good already.
    let next = generate_current_totp_code(&secret, Utc::now() + Duration::seconds(30)).unwrap();
    let check = Default::default();
    let verified = join_all((0..4).map(|_| w.mfa.verify_totp_code(ada, &next, &check))).await;
    let accepted = verified.into_iter().filter(|v| *v.as_ref().unwrap());
    assert_eq!(accepted.count(), 1);
    let used = join_all((0..4).map(|_| w.mfa.consume_backup_code(ada, &backup[0]))).await;
    assert_eq!(used.into_iter().filter(|u| *u.as_ref().unwrap()).count(), 1);
    assert_eq!(w.mfa.count_unused_backup_codes(ada).await.unwrap(), 1);
    w.test.drop().await;
}

/// The ports say that a password is replaced only when it is still the one
/// that was hashed again, and that its history outlives it.
#[tokio::test]
async fn a_password_keeps_its_history() {
    let Some(w) = world().await else { return };
    let ada = w.user(Some("ada@acme.test")).await;
    let set = |hash| w.credentials.set_password_hash(ada, hash, 5, None);
    set("one").await.unwrap();
    set("two").await.unwrap();
    w.credentials
        .rehash_password(ada, "one", "stale")
        .await
        .unwrap();
    let hash = || w.credentials.get_password_hash(ada);
    assert_eq!(hash().await.unwrap(), "two");

    w.credentials.delete_password_hash(ada).await.unwrap();
    assert!(hash().await.unwrap_err().is_not_found());
    assert_eq!(w.credentials.password_set_at(ada).await.unwrap(), None);
    set("three").await.unwrap();
    let previous = w.credentials.previous_passwords(ada).await.unwrap();
    let previous: Vec<_> = previous.iter().map(|p| p.password_hash.as_str()).collect();
    assert_eq!(previous, ["one"]);

    let nobody = w
        .credentials
        .set_password_hash(Uuid::now_v7(), "hash", 5, None);
    assert!(nobody.await.unwrap_err().is_not_found());
    w.test.drop().await;
}

/// Until sessions are stored here only the mark shows it: what a sign-in
/// proved with a password or a factor ends when that goes.
#[tokio::test]
async fn what_takes_away_a_proof_ends_the_sign_ins_in_progress() {
    let Some(w) = world().await else { return };
    let (org, ada) = (w.org().await, w.user(Some("ada@acme.test")).await);
    w.join(org, ada).await;
    let since = async || {
        let users = w.test.db.collection::<Document>("users");
        let user = users.find_one(doc! { "email": "ada@acme.test" }).await;
        user.unwrap().unwrap().get_i64("sign_ins_since").ok()
    };
    // There was none.
    w.credentials.delete_password_hash(ada).await.unwrap();
    assert_eq!(since().await, None);

    w.password(ada).await;
    w.second_factor(org, ada).await;
    assert_eq!(since().await, None);
    w.mfa.generate_backup_codes(ada, 2).await.unwrap();
    let codes = since().await;
    assert!(codes.is_some());
    w.mfa.disable_totp(ada).await.unwrap();
    let factor = since().await;
    assert!(factor > codes);
    w.credentials.delete_password_hash(ada).await.unwrap();
    assert!(since().await > factor);
    w.test.drop().await;
}

#[tokio::test]
async fn reads_that_authorize_are_linearizable() {
    let Some(w) = world().await else { return };
    let (org, ada) = (w.org().await, w.user(Some("ada@acme.test")).await);
    w.join(org, ada).await;
    w.password(ada).await;
    w.invite(org, ada, "grace@acme.test").await;
    w.second_factor(org, ada).await;
    let minute = Duration::minutes(1);
    let (challenges, now) = (&w.challenges, Utc::now());
    let challenge = challenges.create_challenge(ada, org, "challenge", minute, by_password(now));
    challenge.await.unwrap();
    w.client(org, "client").await;
    w.agent(org, ada, "client").await.unwrap();
    let keys = MongoClientStore::new(w.test.db.clone());
    let key = keys.create_client(org, "svc", "hash", ScopeSet::empty());
    let api_key = key.await.unwrap().client_id;
    w.test.sent.lock().unwrap().clear();

    w.credentials.get_password_hash(ada).await.unwrap();
    assert!(w.mfa.is_totp_enabled(ada).await.unwrap());
    let challenge = w.challenges.find_open_challenge("challenge", Utc::now());
    assert!(challenge.await.unwrap().is_some());
    let token = "token of grace@acme.test";
    let invitation = w.invitations.get_invitation_by_token_hash(token);
    invitation.await.unwrap();
    let token = format!("reset {ada}");
    let reset = w.resets.get_password_reset_by_token_hash(&token);
    reset.await.unwrap();
    w.orgs.get_organization(org).await.unwrap();
    w.orgs.get_membership(org, ada).await.unwrap();
    w.orgs.get_user(ada).await.unwrap();
    w.orgs.get_user_by_email("ada@acme.test").await.unwrap();
    let key = LockoutKey::deployment(ada);
    w.lockouts.get_lockout_state(key).await.unwrap();
    assert!(w.groups.get_group(org, ada).await.is_err());
    keys.get_client_secret_hash(org, api_key).await.unwrap();
    assert!(w.clients.get("client").await.unwrap().is_some());
    let client = w.clients.get_with_secret_hash("client").await;
    assert!(client.unwrap().is_some());
    let agent = w.agents.find_by_client("client").await;
    assert!(agent.unwrap().is_some());

    let sent = w.test.sent.lock().unwrap().clone();
    let mut reads = Vec::new();
    for event in sent.iter().filter(|event| event.command_name == "find") {
        let level = event.command.get_document("readConcern").unwrap();
        let level = level.get_str("level").unwrap();
        reads.push((event.command.get_str("find").unwrap(), level));
    }
    reads.sort_unstable();
    drop_last_unique(&mut reads);
    assert_eq!(reads.len(), 30, "{reads:?}");
    assert!(
        reads.iter().all(|(_, level)| *level == "linearizable"),
        "{reads:?}"
    );
    w.test.drop().await;
}

/// They read many documents, so they end with the revision of the organization.
#[tokio::test]
async fn lists_that_authorize_confirm_that_nothing_changed() {
    let Some(w) = world().await else { return };
    let (org, ada) = (w.org().await, w.user(Some("ada@acme.test")).await);
    w.join(org, ada).await;
    let group = w.groups.create_group(org, "Staff", None).await.unwrap();
    let group = group.group_id;
    w.groups.add_group_member(org, group, ada).await.unwrap();

    let confirmed = |list: &str| {
        let mut sent = w.test.sent.lock().unwrap();
        let last = sent.iter().rfind(|e| e.command_name == "find").unwrap();
        let level = last.command.get_document("readConcern").unwrap();
        assert_eq!(
            last.command.get_str("find").unwrap(),
            "organizations",
            "{list}"
        );
        assert_eq!(level.get_str("level").unwrap(), "linearizable", "{list}");
        sent.clear();
    };
    assert_eq!(w.orgs.list_members(org).await.unwrap().len(), 1);
    confirmed("list_members");
    let found = w.groups.list_groups_for_org(org).await.unwrap();
    assert_eq!(found.len(), 1);
    confirmed("list_groups_for_org");
    let found = w.groups.list_groups_for_user(org, ada).await.unwrap();
    assert_eq!(found.len(), 1);
    confirmed("list_groups_for_user");
    let found = w.groups.list_group_members(org, group).await.unwrap();
    assert_eq!(found, [ada]);
    confirmed("list_group_members");
    w.test.drop().await;
}

/// An instance looks for what to delete, and is slow to read it. By then the
/// deletion is over and the id is that of a new organization.
#[tokio::test]
async fn a_late_deletion_spares_a_new_organization_with_the_same_id() {
    let Some(w) = world().await else { return };
    let ada = w.user(Some("ada@acme.test")).await;
    let org = w.org().await;
    w.orgs.delete_organization(org).await.unwrap();
    let due = Utc::now() + Duration::minutes(11);
    let app = format!("late-{org}");
    let (late, sent) = w.test.instance_named(&app).await;
    let fault = w
        .test
        .fail_after(
            1,
            doc! {
                "failCommands": ["find"], "blockConnection": true,
                "blockTimeMS": 8000, "appName": &app,
            },
        )
        .await;

    let slow = work::finish_due(&late, due);
    let meanwhile = async {
        let finds = || {
            let sent = sent.lock().unwrap();
            sent.iter().filter(|e| e.command_name == "find").count()
        };
        while finds() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(work::finish_due(&w.test.db, due).await.unwrap(), 1);
        let again = w.orgs.create_organization_with_id(org, "Again").await;
        again.unwrap();
        w.join(org, ada).await;
        w.groups.create_group(org, "Staff", None).await.unwrap();
        fault.clear().await;
    };
    let (finished, ()) = tokio::join!(slow, meanwhile);

    assert_eq!(finished.unwrap(), 0);
    assert_eq!(w.orgs.list_members(org).await.unwrap().len(), 1);
    assert_eq!(w.groups.list_groups_for_org(org).await.unwrap().len(), 1);
    w.test.drop().await;
}

/// The search for the owner of an email, which decides nothing.
fn drop_last_unique(reads: &mut Vec<(&str, &str)>) {
    let before = reads.len();
    reads.retain(|read| *read != ("unique", "majority"));
    assert_eq!(before - reads.len(), 1, "{reads:?}");
}

#[tokio::test]
async fn deleted_parents_refuse_mfa_challenges_invitations_resets_and_name_ids() {
    let Some(w) = world().await else { return };
    let db = &w.test.db;
    let saml = MongoSamlStore::new(db.clone());
    let org = w.org().await;
    let ada = w.user(Some("ada@acme.test")).await;
    w.join(org, ada).await;

    let now = Utc::now();
    let challenge = w
        .challenges
        .create_challenge(
            ada,
            org,
            "mfa-live-hash",
            Duration::minutes(5),
            by_password(now),
        )
        .await
        .unwrap();
    let expired = w
        .challenges
        .create_challenge(
            ada,
            org,
            "mfa-expired-hash",
            Duration::seconds(-10),
            by_password(now),
        )
        .await
        .unwrap();
    assert_eq!(
        w.challenges.purge_expired(now).await.unwrap(),
        1,
        "expired challenge purged via ttl index"
    );
    assert!(w
        .challenges
        .find_open_challenge("mfa-expired-hash", now)
        .await
        .unwrap()
        .is_none());
    assert!(w
        .challenges
        .find_open_challenge("mfa-live-hash", now)
        .await
        .unwrap()
        .is_some());
    assert_ne!(expired.challenge_id, challenge.challenge_id);

    let invite = w.invite(org, ada, "grace@acme.test").await;
    let reset = w
        .resets
        .create_password_reset(
            ada,
            "ada@acme.test",
            "reset-hash-1",
            Duration::minutes(10),
            None,
        )
        .await
        .unwrap();
    assert_eq!(
        saml.persistent_name_id(org, ada, "https://sp.example", "pid-1")
            .await
            .unwrap(),
        "pid-1"
    );

    // Delete only the organization document (before Job::Organization runs).
    let org_bin = Bson::from(BsonUuid::from_bytes(*org.as_bytes()));
    db.collection::<Document>("organizations")
        .delete_one(doc! { "_id": org_bin })
        .await
        .unwrap();

    assert!(w
        .challenges
        .create_challenge(
            ada,
            org,
            "mfa-after-org",
            Duration::minutes(5),
            by_password(now)
        )
        .await
        .unwrap_err()
        .is_not_found());
    assert!(w
        .challenges
        .find_open_challenge("mfa-live-hash", now)
        .await
        .unwrap()
        .is_none());
    assert!(!w
        .challenges
        .consume_challenge(challenge.challenge_id, now)
        .await
        .unwrap());
    assert!(!w
        .invitations
        .mark_invitation_accepted(invite.invitation_id)
        .await
        .unwrap());
    assert!(saml
        .persistent_name_id(org, ada, "https://sp.example", "pid-2")
        .await
        .unwrap_err()
        .is_not_found());

    // Delete only the account documents (before Job::Account runs).
    // Use a second account so `used` stays `newest: true` when testing `unmark`.
    let bob = w.user(Some("bob@acme.test")).await;
    let used = w
        .resets
        .create_password_reset(
            bob,
            "bob@acme.test",
            "reset-hash-2",
            Duration::minutes(10),
            None,
        )
        .await
        .unwrap();
    assert!(w
        .resets
        .mark_password_reset_used(used.reset_id)
        .await
        .unwrap());
    let fresh = w
        .resets
        .create_password_reset(
            ada,
            "ada@acme.test",
            "reset-hash-3",
            Duration::minutes(10),
            None,
        )
        .await
        .unwrap();
    for uid in [ada, bob] {
        let user_bin = Bson::from(BsonUuid::from_bytes(*uid.as_bytes()));
        db.collection::<Document>("users")
            .delete_one(doc! { "_id": user_bin })
            .await
            .unwrap();
    }

    assert!(!w
        .resets
        .mark_password_reset_used(fresh.reset_id)
        .await
        .unwrap());
    assert!(!w
        .resets
        .unmark_password_reset_used(used.reset_id)
        .await
        .unwrap());
    assert!(!w
        .resets
        .mark_password_reset_used(reset.reset_id)
        .await
        .unwrap());

    w.test.drop().await;
}

#[tokio::test]
async fn client_writes_check_org_liveness_and_secret_rotation_tracks_secret_rev() {
    let Some(w) = world().await else { return };
    let api_keys = MongoClientStore::new(w.test.db.clone());
    let org = w.org().await;

    let api_key = api_keys
        .create_client(org, "backend", "hash-1", ScopeSet::default())
        .await
        .unwrap();
    let oauth_id = "oauth-liveness-client";
    w.clients
        .create(NewOAuthClient {
            client_id: oauth_id.into(),
            org_id: org,
            metadata: ClientMetadata::default(),
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: Some("secret-v1".into()),
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap();

    // Rotating secret increments secret_rev atomically on both documents.
    w.clients
        .set_secret(oauth_id, Some(("secret-v2", None)), None)
        .await
        .unwrap();
    assert_eq!(
        w.clients.secret_hash(oauth_id).await.unwrap().as_deref(),
        Some("secret-v2")
    );
    let client_doc = w
        .test
        .db
        .collection::<Document>("oauth_clients")
        .find_one(doc! { "_id": oauth_id })
        .await
        .unwrap()
        .unwrap();
    let secret_doc = w
        .test
        .db
        .collection::<Document>("oauth_client_secrets")
        .find_one(doc! { "_id": oauth_id })
        .await
        .unwrap()
        .unwrap();
    assert_eq!(client_doc.get_i64("secret_rev").unwrap(), 2);
    assert_eq!(secret_doc.get_i64("secret_rev").unwrap(), 2);

    // Delete only the organization document (before Job::Organization runs):
    // every mutating client/OAuth-client write must fail with NotFound.
    let org_bin = Bson::from(BsonUuid::from_bytes(*org.as_bytes()));
    w.test
        .db
        .collection::<Document>("organizations")
        .delete_one(doc! { "_id": org_bin })
        .await
        .unwrap();

    assert!(api_keys
        .create_client(org, "after-delete", "hash-2", ScopeSet::default())
        .await
        .unwrap_err()
        .is_not_found());
    assert!(api_keys
        .rotate_client_secret(org, api_key.client_id, "hash-rotated")
        .await
        .unwrap_err()
        .is_not_found());
    assert!(api_keys
        .revoke_client(org, api_key.client_id)
        .await
        .unwrap_err()
        .is_not_found());
    assert!(w
        .clients
        .create(NewOAuthClient {
            client_id: "after-delete-oauth".into(),
            org_id: org,
            metadata: ClientMetadata::default(),
            source: ClientSource::Admin,
            created_by: None,
            secret_hash: None,
            sealed_secret: None,
            secret_expires_at: None,
            registration_token_hash: None,
        })
        .await
        .unwrap_err()
        .is_not_found());
    assert!(w
        .clients
        .set_secret(oauth_id, Some(("secret-v3", None)), None)
        .await
        .unwrap_err()
        .is_not_found());
    assert!(w
        .clients
        .set_registration_token(oauth_id, "reg-token-hash")
        .await
        .unwrap_err()
        .is_not_found());
    assert!(w
        .clients
        .set_enabled(oauth_id, false)
        .await
        .unwrap_err()
        .is_not_found());

    w.test.drop().await;
}

fn by_password(began_at: chrono::DateTime<Utc>) -> hekatekey_identity::mfa_challenge::FirstStep {
    hekatekey_identity::mfa_challenge::FirstStep {
        factor: hekatekey_identity::mfa_challenge::FirstFactor::Password,
        began_at,
        password_set_at: None,
    }
}

/// A database from when each account had one secret: who had confirmed it has
/// one device with it, whose used codes stay used, and the backup codes stay.
#[tokio::test(flavor = "multi_thread")]
async fn the_one_secret_of_an_account_becomes_its_device() {
    let Some(w) = world().await else {
        return;
    };
    let org = w.orgs.create_organization("Acme").await.unwrap().org_id;
    let keeper = TotpSeedKeeper::default();
    keeper.install_key(&[7; 32]);
    w.mfa.install_seed_key(&[7; 32]);
    let seed = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    let used = Utc::now().timestamp() / 30;
    let (ada, bob) = (Uuid::now_v7(), Uuid::now_v7());
    let id = |id: Uuid| hekatekey_mongodb::bson::Uuid::from_bytes(*id.as_bytes());
    for (user, email, confirmed) in [
        (ada, "ada@example.com", true),
        (bob, "b@example.com", false),
    ] {
        w.orgs.upsert_user(user, Some(email), None).await.unwrap();
        let at = hekatekey_mongodb::bson::Bson::Int64(Utc::now().timestamp_micros());
        let old = doc! {
            "_id": id(user), "org_id": id(org),
            "secret_base32": keeper.seal(user, seed).unwrap(),
            "confirmed_at": confirmed.then_some(at),
            "last_accepted_counter": confirmed.then_some(used),
            "sign_ins_since": null, "backup_codes": ["a hash"],
        };
        w.test
            .db
            .collection::<Document>("mfa")
            .insert_one(old)
            .await
            .unwrap();
    }
    let before = doc! { "$set": { "version": schema::VERSION - 1 } };
    let schema = w.test.db.collection::<Document>("schema");
    let set = schema.update_one(doc! {}, before).await;
    assert_eq!(set.unwrap().matched_count, 1);

    schema::migrate(&w.test.db).await.unwrap();

    assert_eq!(w.mfa.otp_devices(ada).await.unwrap().len(), 1);
    assert_eq!(w.mfa.count_unused_backup_codes(ada).await.unwrap(), 1);
    assert!(!w.mfa.is_totp_enabled(bob).await.unwrap());
    for (step, counts) in [(used, false), (used + 1, true)] {
        let at = chrono::DateTime::from_timestamp(step * 30, 0).unwrap();
        let code = generate_current_totp_code(seed, at).unwrap();
        let verified = w
            .mfa
            .verify_totp_code(ada, &code, &Default::default())
            .await;
        assert_eq!(verified.unwrap(), counts, "{step}");
    }
    w.test.drop().await;
}
