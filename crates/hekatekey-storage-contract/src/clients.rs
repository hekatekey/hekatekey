//! Who asks for tokens: API keys, OAuth clients, agents, and what registers
//! and links them.

use chrono::{Duration, Utc};
use hekatekey_identity::agent::{DelegationScope, NewAgent};
use hekatekey_identity::client::{hash_client_secret, ScopeSet};
use hekatekey_identity::oauth_client::{
    generate_client_id, ClientMetadata, ClientSource, NewOAuthClient, OAuthClient,
};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::signing_key::SealedPrivateKey;
use hekatekey_identity::storage::ClientTokenSettings;
use serde_json::json;
use uuid::Uuid;

use crate::Stores;

async fn org(stores: &Stores, name: &str) -> Uuid {
    let org = stores.orgs.create_organization(name).await.unwrap();
    org.org_id
}

async fn user(stores: &Stores, email: &str) -> Uuid {
    let user = stores
        .orgs
        .upsert_user(Uuid::now_v7(), Some(email), None)
        .await;
    user.unwrap().user_id
}

fn metadata(uri: &str) -> ClientMetadata {
    ClientMetadata::from_json(&json!({
        "redirect_uris": [uri], "client_name": "App", "client_name#fr": "Appli"
    }))
    .unwrap()
}

fn new_client(org_id: Uuid, source: ClientSource, token_hash: Option<&str>) -> NewOAuthClient {
    NewOAuthClient {
        client_id: generate_client_id(),
        org_id,
        metadata: metadata("https://app.example.com/cb"),
        source,
        secret_hash: Some("argon2-hash".into()),
        sealed_secret: None,
        secret_expires_at: None,
        registration_token_hash: token_hash.map(str::to_string),
        created_by: None,
    }
}

async fn client(stores: &Stores, org_id: Uuid, source: ClientSource) -> OAuthClient {
    let new = new_client(org_id, source, None);
    stores.oauth_clients.create(new).await.unwrap()
}

/// A rotated secret invalidates the old one immediately, and a revoked key's
/// secret never verifies again.
pub async fn api_key_secret_rotation_and_revocation(stores: &Stores) {
    let keys = &stores.clients;
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let scopes = ScopeSet::parse(&["read", "run"]).unwrap();
    let (old, new) = ("svc_original_secret", "svc_rotated_secret");
    let hash = hash_client_secret(old).unwrap();
    let key = keys.create_client(acme, "runner", &hash, scopes.clone());
    let key = key.await.unwrap();
    let id = key.client_id;
    assert_eq!(key.scopes, scopes);
    assert_eq!(keys.get_client(acme, id).await.unwrap(), key);
    let verify = |org, secret| keys.verify_client_secret(org, id, secret);
    assert!(verify(acme, old).await.unwrap());
    assert!(!verify(acme, "totally wrong").await.unwrap());

    // Another organization cannot see it or change it.
    assert!(!matches!(verify(other, old).await, Ok(true)));
    assert!(keys.get_client(other, id).await.unwrap_err().is_not_found());
    let rotate = keys.rotate_client_secret(other, id, "hash").await;
    assert!(rotate.unwrap_err().is_not_found());
    let revoke = keys.revoke_client(other, id).await;
    assert!(revoke.unwrap_err().is_not_found());

    let hash = hash_client_secret(new).unwrap();
    keys.rotate_client_secret(acme, id, &hash).await.unwrap();
    assert!(!verify(acme, old).await.unwrap());
    assert!(verify(acme, new).await.unwrap());
    let rotated = keys.get_client(acme, id).await.unwrap();
    assert!(rotated.secret_rotated_at >= key.secret_rotated_at);

    keys.revoke_client(acme, id).await.unwrap();
    assert!(!matches!(verify(acme, new).await, Ok(true)));
    let hash = keys.get_client_secret_hash(acme, id).await;
    assert!(hash.unwrap_err().is_not_found());
    let rotate = keys.rotate_client_secret(acme, id, "hash").await;
    assert!(rotate.unwrap_err().is_not_found());
    // Revoked, not deleted; again keeps the first time.
    let revoked = keys.get_client(acme, id).await.unwrap();
    assert!(revoked.revoked_at.is_some());
    keys.revoke_client(acme, id).await.unwrap();

    let empty = keys.create_client(acme, "none", "hash", ScopeSet::empty());
    let empty = empty.await.unwrap();
    assert!(empty.scopes.is_empty());
    let listed = keys.list_clients(acme).await.unwrap();
    assert_eq!(listed, [revoked, empty]);
    assert!(keys.list_clients(other).await.unwrap().is_empty());
}

pub async fn api_key_token_settings(stores: &Stores) {
    let acme = org(stores, "Acme").await;
    let key = stores
        .clients
        .create_client(acme, "svc", "hash", ScopeSet::empty());
    let id = key.await.unwrap().client_id;
    let bindings = &stores.token_bindings;
    let read = || async { bindings.client_token_settings(id).await.unwrap().unwrap() };
    let settings = |dpop, uri: Option<&str>| ClientTokenSettings {
        dpop_bound_access_tokens: dpop,
        resource_uri: uri.map(str::to_string),
    };
    assert_eq!(read().await, settings(false, None));
    for new in [settings(true, Some("https://api")), settings(false, None)] {
        let set = bindings.set_client_token_settings(acme, id, &new);
        set.await.unwrap();
        assert_eq!(read().await, new);
    }
    let new = settings(true, None);
    let elsewhere = bindings.set_client_token_settings(Uuid::now_v7(), id, &new);
    assert!(elsewhere.await.unwrap_err().is_not_found());
    let unknown = bindings.client_token_settings(Uuid::now_v7()).await;
    assert_eq!(unknown.unwrap(), None);

    let tokens = &stores.refresh_tokens;
    assert_eq!(tokens.client_org(id).await.unwrap(), Some(acme));
    assert_eq!(tokens.client_org(Uuid::now_v7()).await.unwrap(), None);
}

// req: rfc7592-2.2-b, rfc7592-2.3-a, rfc7592-5-f, rfc7591-5-f
pub async fn oauth_clients_round_trip_and_deletion_removes_every_credential(stores: &Stores) {
    let store = &stores.oauth_clients;
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let new = new_client(acme, ClientSource::Dynamic, Some("rat-hash-1"));
    let created = store.create(new).await.unwrap();
    let id = created.client_id.as_str();
    let mut same_id = new_client(acme, ClientSource::Admin, None);
    same_id.client_id = id.to_string();
    assert!(store.create(same_id).await.is_err());
    let homeless = new_client(Uuid::now_v7(), ClientSource::Admin, None);
    assert!(store.create(homeless).await.is_err());

    assert!(created.has_secret);
    assert_eq!(created.org_id, Some(acme));
    assert_eq!(created.metadata.localized["client_name#fr"], "Appli");
    assert_eq!(store.get(id).await.unwrap().as_ref(), Some(&created));
    let (read, hash) = store.get_with_secret_hash(id).await.unwrap().unwrap();
    assert_eq!(
        (read, hash.as_deref()),
        (created.clone(), Some("argon2-hash"))
    );
    // Another organization's client reads as missing.
    let elsewhere = store.get_in_org(other, id).await;
    assert!(elsewhere.unwrap_err().is_not_found());
    assert_eq!(store.list(acme).await.unwrap().len(), 1);
    assert!(store.list(other).await.unwrap().is_empty());

    // Update replaces the whole document.
    let new = metadata("https://app.example.com/new");
    let replaced = store.update_metadata(id, &new).await.unwrap();
    assert_eq!(replaced.metadata, new);
    assert!(replaced.updated_at > created.updated_at);
    assert!(replaced.enabled);
    store.set_enabled(id, false).await.unwrap();
    assert!(!store.get(id).await.unwrap().unwrap().enabled);
    store.set_enabled(id, true).await.unwrap();
    assert!(store.get(id).await.unwrap().unwrap().enabled);
    let nobody = store.set_enabled("nobody", false).await;
    assert!(nobody.unwrap_err().is_not_found());
    let missing = store.update_metadata("nobody", &new).await;
    assert!(missing.unwrap_err().is_not_found());

    // Registration token rotation: the old hash stops resolving.
    let by_token = |hash| async move {
        let found = store.find_by_registration_token(hash).await.unwrap();
        found.map(|c| c.client_id)
    };
    assert_eq!(by_token("rat-hash-1").await.as_deref(), Some(id));
    store
        .set_registration_token(id, "rat-hash-2")
        .await
        .unwrap();
    assert_eq!(by_token("rat-hash-1").await, None);
    assert_eq!(by_token("rat-hash-2").await.as_deref(), Some(id));

    // Secrets, with a sealed copy.
    let sealed = SealedPrivateKey {
        kek_id: "kek".into(),
        wrapped_dek: vec![1],
        dek_nonce: vec![2; 12],
        ciphertext: vec![3],
        nonce: vec![4; 12],
    };
    assert_eq!(store.sealed_secret(id).await.unwrap(), None);
    let expiry = Utc::now() + Duration::days(1);
    let secret = Some(("hash-2", Some(&sealed)));
    store.set_secret(id, secret, Some(expiry)).await.unwrap();
    let hash = store.secret_hash(id).await.unwrap();
    assert_eq!(hash.as_deref(), Some("hash-2"));
    assert_eq!(store.sealed_secret(id).await.unwrap(), Some(sealed));
    let read = store.get(id).await.unwrap().unwrap();
    assert!(read.secret_expires_at.is_some());
    store.set_secret(id, None, None).await.unwrap();
    let read = store.get(id).await.unwrap().unwrap();
    assert!(!read.has_secret && read.secret_expires_at.is_none());
    assert_eq!(store.secret_hash(id).await.unwrap(), None);

    assert_eq!(read.last_used_at, None);
    store.touch(id).await.unwrap();
    let used = store.get(id).await.unwrap().unwrap().last_used_at;
    assert!(used.is_some());
    // At most once a minute.
    store.touch(id).await.unwrap();
    assert_eq!(store.get(id).await.unwrap().unwrap().last_used_at, used);
    store.touch("nobody").await.unwrap();

    // Deletion: client, secret and registration token all gone.
    let secret = Some(("hash-3", None));
    store.set_secret(id, secret, None).await.unwrap();
    assert!(store.delete(id).await.unwrap());
    assert!(store.get(id).await.unwrap().is_none());
    assert!(store.get_with_secret_hash(id).await.unwrap().is_none());
    assert_eq!(store.secret_hash(id).await.unwrap(), None);
    assert_eq!(by_token("rat-hash-2").await, None);
    assert!(!store.delete(id).await.unwrap());
}

/// Admin-created clients are never swept.
pub async fn abandoned_registrations_are_swept(stores: &Stores) {
    let acme = org(stores, "Acme").await;
    let store = &stores.oauth_clients;
    let stale = client(stores, acme, ClientSource::Dynamic).await.client_id;
    let used = client(stores, acme, ClientSource::Dynamic).await.client_id;
    let admin = client(stores, acme, ClientSource::Admin).await.client_id;
    let before = Utc::now() - Duration::days(1);
    assert_eq!(store.purge_abandoned(before).await.unwrap(), 0);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    let cutoff = Utc::now();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    store.touch(&used).await.unwrap();
    // A backend may find a new registration with some delay.
    let mut purged = 0;
    for _ in 0..50 {
        purged += store.purge_abandoned(cutoff).await.unwrap();
        if purged > 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(purged, 1);
    assert_eq!(store.purge_abandoned(cutoff).await.unwrap(), 0);
    assert!(store.get(&stale).await.unwrap().is_none());
    assert!(store.get(&used).await.unwrap().is_some());
    assert!(store.get(&admin).await.unwrap().is_some());
}

pub async fn initial_access_tokens_are_counted_atomically(stores: &Stores) {
    let acme = org(stores, "Acme").await;
    let tokens = &stores.initial_access_tokens;
    let later = Utc::now() + Duration::hours(1);
    let create = |hash, at, uses| tokens.create(acme, hash, at, uses, None);
    create("single", later, Some(1)).await.unwrap();
    let (a, b) = tokio::join!(tokens.consume("single"), tokens.consume("single"));
    let used = [a.unwrap(), b.unwrap()];
    assert_eq!(used.iter().flatten().count(), 1);
    let past = Utc::now() - Duration::seconds(1);
    create("expired", past, None).await.unwrap();
    assert_eq!(tokens.consume("expired").await.unwrap(), None);
    let many = create("many", later, None).await.unwrap();
    assert_eq!(tokens.consume("many").await.unwrap(), Some(acme));
    assert_eq!(tokens.consume("many").await.unwrap(), Some(acme));
    assert!(tokens.revoke(acme, many.token_id).await.unwrap());
    assert_eq!(tokens.consume("many").await.unwrap(), None);
    assert!(tokens.revoke(acme, many.token_id).await.unwrap());
    assert!(!tokens.revoke(Uuid::now_v7(), many.token_id).await.unwrap());
    let listed = tokens.list(acme).await.unwrap();
    let uses: Vec<i32> = listed.iter().map(|t| t.uses).collect();
    assert_eq!(uses, [2, 0, 1], "newest first");
    assert!(listed[0].revoked_at.is_some());
    assert_eq!(tokens.consume("unknown").await.unwrap(), None);
}

// req: rfc7523-3-m
pub async fn a_jti_is_accepted_once_until_it_expires(stores: &Stores) {
    let replay = &stores.jwt_replay;
    let exp = Utc::now() + Duration::minutes(5);
    let past = Utc::now() - Duration::seconds(1);
    assert!(replay.record("client:a", "j1", exp).await.unwrap());
    assert!(!replay.record("client:a", "j1", exp).await.unwrap());
    // Namespaces are separate.
    assert!(replay.record("client:b", "j1", exp).await.unwrap());
    // Concurrent double use: exactly one wins.
    let (x, y) = tokio::join!(
        replay.record("client:a", "j2", exp),
        replay.record("client:a", "j2", exp)
    );
    assert_eq!([x.unwrap(), y.unwrap()].iter().filter(|b| **b).count(), 1);
    // An expired record no longer blocks.
    assert!(replay.record("client:a", "old", past).await.unwrap());
    assert!(replay.record("client:a", "old", exp).await.unwrap());
    assert!(!replay.record("client:a", "old", exp).await.unwrap());

    let seen = &stores.token_bindings;
    assert!(seen.insert_seen("proof", past).await.unwrap());
    assert!(seen.insert_seen("proof", exp).await.unwrap());
    assert!(!seen.insert_seen("proof", exp).await.unwrap());
}

pub async fn federated_links_and_the_pairwise_salt(stores: &Stores) {
    let acme = org(stores, "Acme").await;
    let ada = user(stores, "Ada@Example.com").await;
    let role = (Role::Member, MemberStatus::Active);
    let add = stores.orgs.add_member(acme, ada, role.0, role.1);
    add.await.unwrap();
    let links = &stores.federated_identities;
    let by_email = |org| links.member_by_email(org, "ada@example.com");
    assert_eq!(by_email(acme).await.unwrap(), Some(ada));
    assert_eq!(by_email(Uuid::now_v7()).await.unwrap(), None);
    let find = || links.find(acme, "https://idp", "s1");
    assert_eq!(find().await.unwrap(), None);
    let link = |user| links.link(acme, "https://idp", "s1", user);
    let nobody = link(Uuid::now_v7()).await;
    assert!(nobody.unwrap_err().is_not_found());
    assert_eq!(link(ada).await.unwrap(), ada);
    assert_eq!(find().await.unwrap(), Some(ada));
    // A second link attempt keeps the first user.
    let bob = user(stores, "bob@example.com").await;
    assert_eq!(link(bob).await.unwrap(), ada);
    assert_eq!(by_email(acme).await.unwrap(), Some(ada));
    let suspend = stores.admin.set_member_suspended(acme, ada, true).await;
    suspend.unwrap();
    assert_eq!(by_email(acme).await.unwrap(), None);

    // Disabled accounts and deleted organizations are refused too.
    stores
        .orgs
        .add_member(acme, bob, role.0, role.1)
        .await
        .unwrap();
    let carol = user(stores, "carol@example.com").await;
    stores
        .orgs
        .add_member(acme, carol, role.0, role.1)
        .await
        .unwrap();
    assert_eq!(
        links
            .member_by_email(acme, "bob@example.com")
            .await
            .unwrap(),
        Some(bob)
    );
    stores.admin.set_user_disabled(bob, true).await.unwrap();
    assert_eq!(
        links
            .member_by_email(acme, "bob@example.com")
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        links
            .member_by_email(acme, "carol@example.com")
            .await
            .unwrap(),
        Some(carol)
    );
    stores.orgs.delete_organization(acme).await.unwrap();
    assert_eq!(
        links
            .member_by_email(acme, "carol@example.com")
            .await
            .unwrap(),
        None
    );

    let salts = &stores.subject_salt;
    let first = salts.get_or_create(&[1u8; 32]).await.unwrap();
    assert_eq!(first, [1u8; 32]);
    assert_eq!(salts.get_or_create(&[2u8; 32]).await.unwrap(), first);
}

fn new_agent(org_id: Uuid, sponsor: Uuid, client_id: &str) -> NewAgent {
    NewAgent {
        client_id: client_id.to_string(),
        org_id,
        sponsor_user_id: sponsor,
        name: "Reporter".to_string(),
        description: "Writes reports".to_string(),
        allowed_scopes: ScopeSet::parse(&["read"]).unwrap(),
        allowed_resources: vec!["https://api".to_string()],
        may_act_for: DelegationScope::Sponsor,
        created_by: sponsor,
        expires_at: None,
    }
}

pub async fn agents_are_disabled_once_and_go_with_their_client(stores: &Stores) {
    let agents = &stores.agents;
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let ada = user(stores, "ada@example.com").await;
    let id = client(stores, acme, ClientSource::Admin).await.client_id;
    let second = client(stores, acme, ClientSource::Admin).await.client_id;
    for (sponsor, client) in [(Uuid::now_v7(), id.as_str()), (ada, "nobody")] {
        let orphan = agents.create_agent(new_agent(acme, sponsor, client));
        assert!(orphan.await.is_err());
    }
    let agent = agents
        .create_agent(new_agent(acme, ada, &id))
        .await
        .unwrap();
    assert_eq!(agent.may_act_for, DelegationScope::Sponsor);
    let taken = agents.create_agent(new_agent(acme, ada, &id)).await;
    assert!(taken.is_err(), "one agent per client");
    let newer = agents.create_agent(new_agent(acme, ada, &second)).await;
    let newer = newer.unwrap();
    let agent_id = agent.agent_id;
    assert_eq!(agents.get_agent(acme, agent_id).await.unwrap(), agent);
    let elsewhere = agents.get_agent(other, agent_id).await;
    assert!(elsewhere.unwrap_err().is_not_found());
    let found = agents.find_by_client(&id).await.unwrap();
    assert_eq!(found.as_ref(), Some(&agent));
    assert_eq!(agents.find_by_client("nobody").await.unwrap(), None);
    let listed = agents.list_agents(acme).await.unwrap();
    assert_eq!(listed, [newer.clone(), agent]);
    assert!(agents.list_agents(other).await.unwrap().is_empty());

    let disable = |org, id, reason| agents.disable_agent(org, id, reason);
    assert!(disable(acme, agent_id, "sponsor left").await.unwrap());
    assert!(!disable(acme, agent_id, "again").await.unwrap());
    let elsewhere = disable(other, agent_id, "x").await;
    assert!(elsewhere.unwrap_err().is_not_found());
    let disabled = agents.get_agent(acme, agent_id).await.unwrap();
    assert!(disabled.disabled_at.is_some());
    assert_eq!(disabled.disabled_reason.as_deref(), Some("sponsor left"));

    assert!(stores.oauth_clients.delete(&id).await.unwrap());
    let gone = agents.get_agent(acme, agent_id).await;
    assert!(gone.unwrap_err().is_not_found());
    assert_eq!(agents.find_by_client(&id).await.unwrap(), None);
    assert_eq!(agents.list_agents(acme).await.unwrap(), [newer]);
}

pub async fn deleting_an_organization_deletes_its_clients(stores: &Stores) {
    let (acme, other) = (org(stores, "Acme").await, org(stores, "Other").await);
    let ada = user(stores, "ada@example.com").await;
    let new = new_client(acme, ClientSource::Dynamic, Some("rat"));
    let id = stores.oauth_clients.create(new).await.unwrap().client_id;
    let kept = client(stores, other, ClientSource::Admin).await.client_id;
    let agent = stores.agents.create_agent(new_agent(acme, ada, &id));
    let agent = agent.await.unwrap().agent_id;
    let key = stores
        .clients
        .create_client(acme, "svc", "hash", ScopeSet::empty());
    let key = key.await.unwrap().client_id;
    let expires = Utc::now() + Duration::hours(1);
    let initial = &stores.initial_access_tokens;
    let token = initial.create(acme, "initial", expires, None, None).await;
    token.unwrap();
    let member = (Role::Member, MemberStatus::Active);
    let join = stores.orgs.add_member(acme, ada, member.0, member.1);
    join.await.unwrap();
    let links = &stores.federated_identities;
    links.link(acme, "https://idp", "s1", ada).await.unwrap();

    stores.orgs.delete_organization(acme).await.unwrap();

    let clients = &stores.oauth_clients;
    assert!(clients.get(&id).await.unwrap().is_none());
    assert_eq!(clients.secret_hash(&id).await.unwrap(), None);
    let by_token = clients.find_by_registration_token("rat").await;
    assert!(by_token.unwrap().is_none());
    assert!(clients.list(acme).await.unwrap().is_empty());
    assert!(clients.get(&kept).await.unwrap().is_some());
    let agent = stores.agents.get_agent(acme, agent).await;
    assert!(agent.unwrap_err().is_not_found());
    assert_eq!(stores.agents.find_by_client(&id).await.unwrap(), None);
    let api_key = stores.clients.get_client(acme, key).await;
    assert!(api_key.unwrap_err().is_not_found());
    let tokens = &stores.refresh_tokens;
    assert_eq!(tokens.client_org(key).await.unwrap(), None);
    assert_eq!(initial.consume("initial").await.unwrap(), None);
    let link = links.find(acme, "https://idp", "s1").await;
    assert_eq!(link.unwrap(), None);
}
