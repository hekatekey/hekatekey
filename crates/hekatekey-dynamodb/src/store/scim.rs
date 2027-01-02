//! SCIM 2.0 provisioning storage (`ScimStore` and `ScimTokenStore`) on DynamoDB.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::admin::acts_on;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::rules::MemberStanding;
use hekatekey_identity::scim::precis::user_name_key;
use hekatekey_identity::scim::store::{
    AccountEmail, CreatedUser, DeletedUser, GroupMember, GroupWrite, ProvisionedUser,
    ScimGroupRecord, ScimStore, ScimStoreError, ScimTokenStore, ScimUserRecord, UserUpdate,
    UserWrite, PASSWORD_NOT_PROVISIONED,
};
use hekatekey_identity::scim::token::{NewScimToken, ScimToken};
use serde_json::{Map, Value};
use uuid::Uuid;

use super::admin::DynamoAdminStore;
use super::credential::stage_password_hash;
use super::group::{group_key, group_member_key, user_group_key, DynamoGroupStore};
use super::org::{
    create_member_with_suspension, create_user, email_sentinel, membership_from, normalized,
    tie_to_member, tied_to_member, user_by_email, user_from, DynamoOrganizationStore,
};
use super::owners;
use super::required_actions::{self, DynamoRequiredActionStore};
use super::session::next_event;
use super::{
    activity_key, from_json, live, lost_race, member_key, now, org_is_live, org_key, org_pk,
    query_org, to_json, user_key, user_org_key, user_pk, MAX_RACES,
};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::tx::{backoff, Expr, Tx, MAX_ACTIONS};
use crate::unique::Unique;
use crate::TxError;

store! {
    /// SCIM 2.0 Users, Groups and bearer tokens on DynamoDB.
    DynamoScimStore
}

pub(crate) fn scim_user_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SCIMUSER#{user_id}"))
}

pub(crate) fn doc_email_lower(document: &Map<String, Value>) -> Option<String> {
    document
        .get("emails")?
        .as_array()?
        .first()?
        .get("value")?
        .as_str()
        .map(normalized)
}

fn scim_ext_key(org_id: Uuid, domain: &str, kind: &str, id: Uuid) -> Key {
    Key::new(
        org_pk(org_id),
        format!("SCIMEXT#{}#{kind}#{id}", hashed(&[domain])),
    )
}

fn scim_token_key(org_id: Uuid, token_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SCIMTOKEN#{token_id}"))
}

fn scim_token_hash_key(token_hash: &str) -> Key {
    Key::meta(format!("SCIMTHASH#{token_hash}"))
}

pub(crate) fn scim_username_sentinel<'a>(parts: &'a [&'a str]) -> Unique<'a> {
    Unique {
        kind: "SCIM_USER",
        value: parts,
    }
}

fn token_from(item: &Item) -> Result<ScimToken, Error> {
    Ok(ScimToken {
        token_id: item.uuid("token_id")?,
        org_id: item.uuid("org_id")?,
        name: item.str("name")?.to_string(),
        provisioning_domain: item.str("domain")?.to_string(),
        read_only: item.flag("read_only")?,
        created_by: item.opt_uuid("created_by")?,
        created_at: item.time("created_at")?,
        expires_at: item.time("expires_at")?,
        last_used_at: item.opt_time("last_used_at")?,
        revoked_at: item.opt_time("revoked_at")?,
    })
}

fn provisioned_from(item: &Item) -> Result<ProvisionedUser, Error> {
    let document: Map<String, Value> = from_json(item, "document")?;
    Ok(ProvisionedUser {
        user_name: item.str("user_name")?.to_string(),
        document,
        owns_account: item.flag("owns_account")?,
        created_at: item.time("created_at")?,
        updated_at: item.time("updated_at")?,
    })
}

impl DynamoScimStore {
    async fn owns_exclusively(&self, org_id: Uuid, user_id: Uuid) -> Result<bool, Error> {
        let Some(scim) = self.table.get(scim_user_key(org_id, user_id)).await? else {
            return Ok(false);
        };
        if !scim.flag("owns_account")? {
            return Ok(false);
        }
        let orgs = self.table.query(&user_pk(user_id), "ORG#").await?;
        if orgs.len() > 1 {
            return Ok(false);
        }
        let admin = DynamoAdminStore::new(self.table.clone());
        use hekatekey_identity::admin::UserAdminStore;
        Ok(!admin.is_platform_admin(user_id).await?)
    }

    /// Snapshot every DynamoDB item that [`ScimStore::delete_user`] removes for
    /// `(org_id, user_id)` so a rolled-back partial import can restore the user,
    /// membership, SCIM record, unique sentinels, group/role/federation ties,
    /// and credentials verbatim.
    pub(crate) async fn snapshot_user_delete(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<Vec<Item>, Error> {
        let org_str = org_id.to_string();
        let Some(member_item) = self.table.get(member_key(org_id, user_id)).await? else {
            return Ok(Vec::new());
        };
        let owns = self.owns_exclusively(org_id, user_id).await?;
        let scim_item = self.table.get(scim_user_key(org_id, user_id)).await?;
        let user_item = if owns {
            self.table.get(user_key(user_id)).await?
        } else {
            None
        };
        let mut keys = vec![user_org_key(user_id, org_id), activity_key(org_id, user_id)];
        for (key, _) in tied_to_member(&self.table, org_id, user_id).await? {
            keys.push(key);
        }
        let mut items = vec![member_item];
        for ext in query_org(&self.table, org_id, "SCIMEXT#").await? {
            if ext.opt_uuid("target_id")? == Some(user_id) {
                items.push(ext);
            }
        }
        if let Some(scim) = scim_item {
            if let Some(key) = scim.opt_str("user_name_key")? {
                keys.push(scim_username_sentinel(&[&org_str, key]).key());
            }
            items.push(scim);
        }
        if owns {
            if let Some(u) = user_item {
                if let Some(email) = u.opt_str("email")? {
                    let lower = normalized(email);
                    keys.push(email_sentinel(&[&lower]).key());
                }
                if let Some(phone) = u.opt_str("verified_phone_number")? {
                    keys.push(super::oidc::phone_sentinel(&[phone]).key());
                }
                keys.push(super::credential::credential_key(user_id));
                items.push(u);
            }
        }
        items.extend(self.table.get_many(&keys).await?.into_iter().flatten());
        Ok(items)
    }

    #[allow(clippy::too_many_arguments)]
    async fn build_user_record(
        &self,
        org_id: Uuid,
        domain: &str,
        member_item: &Item,
        user_item: &Item,
        scim_item: Option<&Item>,
        ext_item: Option<&Item>,
        group_names: &HashMap<Uuid, String>,
    ) -> Result<ScimUserRecord, Error> {
        let membership = membership_from(member_item)?;
        let user = user_from(user_item)?;
        let provisioned = scim_item.map(provisioned_from).transpose()?;
        let revision = scim_item
            .and_then(|item| item.opt_int("scim_rev").ok().flatten())
            .unwrap_or(0);
        let external_id = ext_item
            .and_then(|item| item.opt_str("external_id").ok().flatten())
            .map(str::to_string);
        let ug_items =
            query_org(&self.table, org_id, &format!("UG#{}#", membership.user_id)).await?;
        let mut groups = Vec::new();
        for ug in ug_items {
            let gid = ug.uuid("group_id")?;
            if let Some(name) = group_names.get(&gid) {
                groups.push((gid, name.clone()));
            }
        }
        groups.sort_by(|a, b| a.1.cmp(&b.1));
        let _ = domain;
        Ok(ScimUserRecord {
            user_id: user.user_id,
            email: user.email,
            display_name: user.display_name,
            role: membership.role,
            status: membership.status,
            suspended_at: member_item.opt_time("suspended_at")?,
            disabled_at: user_item.opt_time("disabled_at")?,
            member_since: membership.invited_at,
            joined_at: membership.joined_at,
            provisioned,
            external_id,
            groups,
            revision,
        })
    }

    /// Undo a SCIM link on a pre-existing member during import rollback without
    /// deleting their membership or account.
    pub(crate) async fn unlink_scim_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        user_name_key: &str,
    ) -> Result<(), Error> {
        let org_str = org_id.to_string();
        let owner = user_id.to_string();
        let mut tx = Tx::new();
        tx.delete(&self.table, scim_user_key(org_id, user_id), None);
        scim_username_sentinel(&[&org_str, user_name_key]).release(&self.table, &mut tx, &owner);
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("unlink scim user"))
    }
}

#[async_trait]
impl ScimStore for DynamoScimStore {
    async fn list_users(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimUserRecord>, Error> {
        let members = query_org(&self.table, org_id, "MEMBER#").await?;
        if members.is_empty() {
            return Ok(Vec::new());
        }
        let scim_items = query_org(&self.table, org_id, "SCIMUSER#").await?;
        let mut scim_by_user: HashMap<Uuid, Item> = HashMap::new();
        for item in scim_items {
            scim_by_user.insert(item.uuid("user_id")?, item);
        }
        let ext_prefix = format!("SCIMEXT#{}#USER#", hashed(&[domain]));
        let ext_items = query_org(&self.table, org_id, &ext_prefix).await?;
        let mut ext_by_user: HashMap<Uuid, Item> = HashMap::new();
        for item in ext_items {
            ext_by_user.insert(item.uuid("target_id")?, item);
        }
        let groups_store = DynamoGroupStore::new(self.table.clone());
        let group_names: HashMap<Uuid, String> = groups_store
            .list_groups_for_org(org_id)
            .await?
            .into_iter()
            .map(|g| (g.group_id, g.name))
            .collect();

        let user_keys: Vec<Key> = members
            .iter()
            .map(|m| Ok(user_key(m.uuid("user_id")?)))
            .collect::<Result<_, Error>>()?;
        let user_items = self.table.get_many(&user_keys).await?;

        let mut records = Vec::with_capacity(members.len());
        for (member, user) in members.iter().zip(user_items.iter()) {
            let Some(user) = user else { continue };
            let uid = member.uuid("user_id")?;
            records.push(
                self.build_user_record(
                    org_id,
                    domain,
                    member,
                    user,
                    scim_by_user.get(&uid),
                    ext_by_user.get(&uid),
                    &group_names,
                )
                .await?,
            );
        }
        records.sort_by_key(|a| (a.member_since, a.user_id));
        Ok(records)
    }

    async fn get_user(
        &self,
        org_id: Uuid,
        domain: &str,
        user_id: Uuid,
    ) -> Result<Option<ScimUserRecord>, Error> {
        if live(self.table.get(org_key(org_id)).await?)?.is_none() {
            return Ok(None);
        }
        let Some(member) = self.table.get(member_key(org_id, user_id)).await? else {
            return Ok(None);
        };
        let Some(user) = self.table.get(user_key(user_id)).await? else {
            return Ok(None);
        };
        let scim = self.table.get(scim_user_key(org_id, user_id)).await?;
        let ext = self
            .table
            .get(scim_ext_key(org_id, domain, "USER", user_id))
            .await?;
        let groups_store = DynamoGroupStore::new(self.table.clone());
        let group_names: HashMap<Uuid, String> = groups_store
            .list_groups_for_org(org_id)
            .await?
            .into_iter()
            .map(|g| (g.group_id, g.name))
            .collect();
        self.build_user_record(
            org_id,
            domain,
            &member,
            &user,
            scim.as_ref(),
            ext.as_ref(),
            &group_names,
        )
        .await
        .map(Some)
    }

    async fn user_name(&self, org_id: Uuid, user_id: Uuid) -> Result<Option<String>, Error> {
        let Some(scim) = self.table.get(scim_user_key(org_id, user_id)).await? else {
            return Ok(None);
        };
        Ok(scim.opt_str("user_name")?.map(str::to_string))
    }

    async fn member_named(
        &self,
        org_id: Uuid,
        key: &str,
        by_email: bool,
    ) -> Result<Option<Uuid>, Error> {
        if !org_is_live(&self.table, org_id).await? {
            return Ok(None);
        }
        let org_str = org_id.to_string();
        if by_email {
            if let Some(user_item) = user_by_email(&self.table, key).await? {
                let uid = user_item.uuid("user_id")?;
                if self.table.get(member_key(org_id, uid)).await?.is_some() {
                    return Ok(Some(uid));
                }
            }
        }
        if let Some(owner) = scim_username_sentinel(&[&org_str, key])
            .owner(&self.table)
            .await?
        {
            if let Ok(uid) = Uuid::parse_str(&owner) {
                if self.table.get(member_key(org_id, uid)).await?.is_some() {
                    return Ok(Some(uid));
                }
            }
        }
        if by_email {
            let needle = normalized(key);
            let scim_items = query_org(&self.table, org_id, "SCIMUSER#").await?;
            let mut candidates = Vec::new();
            for item in scim_items {
                let doc_email = match item.opt_str("doc_email_lower")? {
                    Some(lower) => Some(lower.to_string()),
                    None => from_json::<Map<String, Value>>(&item, "document")
                        .ok()
                        .and_then(|doc| doc_email_lower(&doc)),
                };
                if doc_email.as_deref() == Some(needle.as_str()) {
                    candidates.push(item.uuid("user_id")?);
                }
            }
            if !candidates.is_empty() {
                let mut keys = Vec::with_capacity(candidates.len() * 2);
                for &uid in &candidates {
                    keys.push(member_key(org_id, uid));
                    keys.push(user_key(uid));
                }
                let fetched = self.table.get_many(&keys).await?;
                let mut active = Vec::new();
                for (i, uid) in candidates.into_iter().enumerate() {
                    let member = &fetched[i * 2];
                    let user = &fetched[i * 2 + 1];
                    if let (Some(member), Some(user)) = (member, user) {
                        if user.opt_str("email")?.is_none()
                            && member.opt_time("suspended_at")?.is_none()
                        {
                            active.push(uid);
                        }
                    }
                }
                if active.len() == 1 {
                    return Ok(Some(active[0]));
                }
            }
        }
        Ok(None)
    }

    async fn may_set_password(&self, org_id: Uuid, user_id: Uuid) -> Result<bool, Error> {
        self.owns_exclusively(org_id, user_id).await
    }

    async fn create_user(
        &self,
        org_id: Uuid,
        write: &UserWrite,
    ) -> Result<CreatedUser, ScimStoreError> {
        if write.role == Some(Role::Owner) {
            return Err(ScimStoreError::Forbidden(
                "SCIM cannot grant the owner role".to_string(),
            ));
        }
        let org_str = org_id.to_string();
        let role = write.role.unwrap_or(Role::Member);
        let ts = now();

        // Check if an existing user matches the account email.
        let email = write.account_email.address();
        let existing_user = match email {
            Some(email) => user_by_email(&self.table, email).await?,
            None => None,
        };

        let (user_id, account_created) = match existing_user {
            Some(user_item) => {
                if !write.allow_existing_account {
                    return Err(ScimStoreError::Conflict(
                        "an account with this email already exists".to_string(),
                    ));
                }
                let uid = user_item.uuid("user_id")?;
                let Some(member_item) = self.table.get(member_key(org_id, uid)).await? else {
                    return Err(ScimStoreError::Conflict(
                        "an account with this email already exists outside this organization: \
                         the user must accept an invitation before SCIM provisioning can link it"
                            .to_string(),
                    ));
                };
                if self.table.get(scim_user_key(org_id, uid)).await?.is_some() {
                    return Err(ScimStoreError::Uniqueness(
                        "a User with this email already exists in this organization".to_string(),
                    ));
                }
                if write.password_hash.is_some() {
                    return Err(ScimStoreError::Mutability(
                        "an account with this email already exists and is not managed by this \
                         organization: its password cannot be set through SCIM"
                            .to_string(),
                    ));
                }
                let membership = membership_from(&member_item)?;
                if membership.role == Role::Owner
                    && !acts_on(write.acting_as, membership.role)
                    && (write.active == Some(false) || write.role.is_some_and(|r| r != Role::Owner))
                {
                    return Err(ScimStoreError::OwnerProtected);
                }
                let mut tx = Tx::new();
                tx.check(&self.table, org_key(org_id), Expr::live());
                let member_check = tx.check(
                    &self.table,
                    member_key(org_id, uid),
                    Expr::at_revision(member_item.revision()?),
                );
                let claim = scim_username_sentinel(&[&org_str, &write.user_name_key]).claim(
                    &self.table,
                    &mut tx,
                    &uid.to_string(),
                );
                let doc_email = doc_email_lower(&write.document);
                let mut scim = Item::new(scim_user_key(org_id, uid), "scim_user")
                    .with("org_id", org_id)
                    .with("user_id", uid)
                    .with("user_name", write.user_name.as_str())
                    .with("user_name_key", write.user_name_key.as_str())
                    .with("document", &to_json(&write.document)?)
                    .with_opt("doc_email_lower", doc_email.as_deref())
                    .with("owns_account", false)
                    .with("scim_rev", 1_i64)
                    .with("created_at", ts)
                    .with("updated_at", ts);
                if write.active == Some(false) {
                    scim = scim.with("deactivated", true);
                }
                let scim_put = tx.put(&self.table, scim, Some(Expr::absent()));
                if let Some(ext) = &write.external_id {
                    let ext_item =
                        Item::new(scim_ext_key(org_id, &write.domain, "USER", uid), "scim_ext")
                            .with("target_id", uid)
                            .with("external_id", ext.as_str());
                    tx.put(&self.table, ext_item, None);
                }
                match self.table.commit(tx).await {
                    Ok(()) => {}
                    Err(e) if e.failed_at(claim) => {
                        return Err(ScimStoreError::Uniqueness(
                            "userName is already taken in this organization".to_string(),
                        ));
                    }
                    Err(e) if e.failed_at(scim_put) => {
                        return Err(ScimStoreError::Uniqueness(
                            "a User with this email already exists in this organization"
                                .to_string(),
                        ));
                    }
                    Err(e) if e.failed_at(member_check) => {
                        return Err(ScimStoreError::Conflict(
                            "membership changed concurrently during SCIM link".to_string(),
                        ));
                    }
                    Err(e) => {
                        return Err(ScimStoreError::Storage(e.unexpected("create scim user")))
                    }
                }
                if let Some(new_role) = write.role {
                    if new_role != membership.role {
                        DynamoOrganizationStore::new(self.table.clone())
                            .change_member_role(org_id, uid, new_role)
                            .await?;
                    }
                }
                if let Some(active) = write.active {
                    let want_suspended = !active;
                    let currently_suspended = member_item.opt_time("suspended_at")?.is_some();
                    if want_suspended != currently_suspended {
                        use hekatekey_identity::admin::UserAdminStore;
                        DynamoAdminStore::new(self.table.clone())
                            .set_member_suspended(org_id, uid, want_suspended)
                            .await?;
                    }
                }
                if !write.required_actions.is_empty() {
                    use hekatekey_identity::required_actions::RequiredActionStore;
                    DynamoRequiredActionStore::new(self.table.clone())
                        .change_demanded(org_id, uid, &write.required_actions, &[])
                        .await?;
                }
                (uid, false)
            }
            None => {
                let uid = Uuid::now_v7();
                let doc_email = doc_email_lower(&write.document);
                let mut committed = false;
                for attempt in 0..MAX_RACES {
                    let mut tx = Tx::new();
                    tx.check(&self.table, org_key(org_id), Expr::live());
                    let new_user = create_user(
                        &self.table,
                        &mut tx,
                        uid,
                        email,
                        write.account_display_name.as_deref(),
                        false,
                    )
                    .await?;
                    if let Some(hash) = &write.password_hash {
                        tx.put(
                            &self.table,
                            super::credential::credential_item(uid, hash, None),
                            None,
                        );
                    }
                    let claim = scim_username_sentinel(&[&org_str, &write.user_name_key]).claim(
                        &self.table,
                        &mut tx,
                        &uid.to_string(),
                    );
                    // Persist initial suspension atomically in the same transaction
                    // when `active: false` so the user is never momentarily active.
                    let initial_suspended = (write.active == Some(false)).then_some(ts);
                    create_member_with_suspension(
                        &self.table,
                        &mut tx,
                        org_id,
                        uid,
                        role,
                        MemberStatus::Active,
                        initial_suspended,
                    )?;
                    let mut scim = Item::new(scim_user_key(org_id, uid), "scim_user")
                        .with("org_id", org_id)
                        .with("user_id", uid)
                        .with("user_name", write.user_name.as_str())
                        .with("user_name_key", write.user_name_key.as_str())
                        .with("document", &to_json(&write.document)?)
                        .with_opt("doc_email_lower", doc_email.as_deref())
                        .with("owns_account", true)
                        .with("scim_rev", 1_i64)
                        .with("created_at", ts)
                        .with("updated_at", ts);
                    if write.active == Some(false) {
                        scim = scim.with("deactivated", true);
                    }
                    tx.put(&self.table, scim, Some(Expr::absent()));
                    if let Some(ext) = &write.external_id {
                        let ext_item =
                            Item::new(scim_ext_key(org_id, &write.domain, "USER", uid), "scim_ext")
                                .with("target_id", uid)
                                .with("external_id", ext.as_str());
                        tx.put(&self.table, ext_item, None);
                    }
                    let realm_check = required_actions::stage_new_member_actions(
                        &self.table,
                        &mut tx,
                        org_id,
                        uid,
                        true,
                        &write.required_actions,
                    )
                    .await?;
                    match self.table.commit(tx).await {
                        Ok(()) => {
                            committed = true;
                            break;
                        }
                        Err(e) if new_user.email_taken(&e) => {
                            return Err(ScimStoreError::Uniqueness(
                                "an account with this email already exists".to_string(),
                            ));
                        }
                        Err(e) if e.failed_at(claim) => {
                            return Err(ScimStoreError::Uniqueness(
                                "userName is already taken in this organization".to_string(),
                            ));
                        }
                        Err(e) if realm_check.is_some_and(|idx| e.failed_at(idx)) => {
                            backoff(attempt).await;
                        }
                        Err(e) => {
                            return Err(ScimStoreError::Storage(e.unexpected("create scim user")));
                        }
                    }
                }
                if !committed {
                    return Err(ScimStoreError::Storage(lost_race("create scim user")));
                }
                (uid, true)
            }
        };

        Ok(CreatedUser {
            user_id,
            account_created,
        })
    }

    async fn update_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        expected_revision: i64,
        write: &UserWrite,
    ) -> Result<UserUpdate, ScimStoreError> {
        let Some(member_item) = self.table.get(member_key(org_id, user_id)).await? else {
            return Err(ScimStoreError::NotFound);
        };
        let Some(user_item) = self.table.get(user_key(user_id)).await? else {
            return Err(ScimStoreError::NotFound);
        };
        let membership = membership_from(&member_item)?;
        let current_suspended = member_item.opt_time("suspended_at")?.is_some();
        let scim_item = self.table.get(scim_user_key(org_id, user_id)).await?;
        let current_rev = scim_item
            .as_ref()
            .and_then(|item| item.opt_int("scim_rev").ok().flatten())
            .unwrap_or(0);
        if current_rev != expected_revision {
            return Err(ScimStoreError::RevisionMismatch);
        }
        if membership.role == Role::Owner
            && !acts_on(write.acting_as, membership.role)
            && (write.active == Some(false) || write.role.is_some_and(|r| r != Role::Owner))
        {
            return Err(ScimStoreError::OwnerProtected);
        }
        if write.role == Some(Role::Owner) && membership.role != Role::Owner {
            return Err(ScimStoreError::Forbidden(
                "SCIM cannot grant the owner role".to_string(),
            ));
        }

        let owns = self.owns_exclusively(org_id, user_id).await?;
        let can_manage_account = owns && acts_on(write.acting_as, membership.role);
        if write.password_hash.is_some() && !can_manage_account {
            return Err(ScimStoreError::Forbidden(
                PASSWORD_NOT_PROVISIONED.to_string(),
            ));
        }

        let cur_email_raw = user_item.opt_str("email")?.map(str::to_string);
        let cur_email_norm = cur_email_raw.as_deref().map(normalized);
        let target_email_opt: Option<Option<&str>> = match &write.account_email {
            AccountEmail::Keep => None,
            AccountEmail::Set(e) | AccountEmail::Require(e) => Some(e.as_deref()),
        };
        let email_changed = match target_email_opt {
            None => false,
            Some(target) => cur_email_norm != target.map(normalized),
        };
        if matches!(write.account_email, AccountEmail::Require(_))
            && email_changed
            && !can_manage_account
        {
            return Err(ScimStoreError::Mutability(
                "account email cannot be changed by this organization".to_string(),
            ));
        }

        let validated_email = if email_changed && can_manage_account {
            let next_email = target_email_opt.flatten();
            let checked = hekatekey_identity::org_store::check_email(next_email)
                .map_err(|e| ScimStoreError::InvalidValue(e.to_string()))?;
            if checked.is_none() && self.table.query(&user_pk(user_id), "ORG#").await?.len() > 1 {
                return Err(ScimStoreError::Mutability(
                    hekatekey_identity::org_store::one_organization_only().to_string(),
                ));
            }
            Some(checked)
        } else {
            None
        };

        let org_str = org_id.to_string();
        let old_key = scim_item
            .as_ref()
            .and_then(|item| item.opt_str("user_name_key").ok().flatten())
            .map(str::to_string);
        let ts = now();
        let created_at = scim_item
            .as_ref()
            .and_then(|item| item.opt_time("created_at").ok().flatten())
            .unwrap_or(ts);
        let owns_flag = scim_item
            .as_ref()
            .and_then(|item| item.flag("owns_account").ok())
            .unwrap_or(false);

        let next_role = write.role.unwrap_or(membership.role);
        let role_changed = next_role != membership.role;
        let next_suspended = write
            .active
            .map(|active| !active)
            .unwrap_or(current_suspended);
        let suspension_changed = next_suspended != current_suspended;

        let mut tx = Tx::new();
        let member_action = if role_changed || suspension_changed {
            let change = owners::check_change(
                &self.table,
                &mut tx,
                (org_id, user_id),
                None,
                move |standing| {
                    Some(MemberStanding {
                        role: next_role,
                        suspended: next_suspended,
                        ..standing
                    })
                },
            )
            .await?;
            let member_update = match (role_changed, suspension_changed, next_suspended) {
                (true, true, true) => {
                    let (at, _) = next_event(Some(&change.member))?;
                    Expr::new(
                        "SET member_role = :role, suspended_at = if_not_exists(suspended_at, :susp_at), \
                         sign_ins_since = :susp_at",
                    )
                    .value(":role", next_role.as_str())
                    .value(":susp_at", at)
                }
                (true, true, false) => Expr::new("SET member_role = :role REMOVE suspended_at")
                    .value(":role", next_role.as_str()),
                (true, false, _) => {
                    Expr::new("SET member_role = :role").value(":role", next_role.as_str())
                }
                (false, true, true) => {
                    let (at, _) = next_event(Some(&change.member))?;
                    Expr::new(
                        "SET suspended_at = if_not_exists(suspended_at, :susp_at), \
                         sign_ins_since = :susp_at",
                    )
                    .value(":susp_at", at)
                }
                (false, true, false) => Expr::new("REMOVE suspended_at"),
                (false, false, _) => unreachable!("guarded by role_changed || suspension_changed"),
            };
            tx.update(
                &self.table,
                member_key(org_id, user_id),
                member_update,
                Some(change.unchanged),
            )
        } else {
            tx.check(&self.table, member_key(org_id, user_id), Expr::exists())
        };

        let mut username_claim = None;
        if old_key.as_deref() != Some(write.user_name_key.as_str()) {
            if let Some(old) = &old_key {
                scim_username_sentinel(&[&org_str, old]).release(
                    &self.table,
                    &mut tx,
                    &user_id.to_string(),
                );
            }
            username_claim = Some(
                scim_username_sentinel(&[&org_str, &write.user_name_key]).claim(
                    &self.table,
                    &mut tx,
                    &user_id.to_string(),
                ),
            );
        }

        let mut email_claim = None;
        let mut user_update_idx = None;
        if let Some(next_email) = validated_email {
            let next_display = write
                .account_display_name
                .as_deref()
                .or(user_item.opt_str("display_name")?);
            let update_expr = match (next_email, next_display) {
                (Some(_), Some(_)) => {
                    "SET email = :email, display_name = :name, email_verified = :unverified, v = v + :one"
                }
                (Some(_), None) => {
                    "SET email = :email, email_verified = :unverified, v = v + :one REMOVE display_name"
                }
                (None, Some(_)) => {
                    "SET display_name = :name, email_verified = :unverified, v = v + :one REMOVE email"
                }
                (None, None) => {
                    "SET email_verified = :unverified, v = v + :one REMOVE email, display_name"
                }
            };
            let update = Expr::new(update_expr)
                .value(":one", 1)
                .value(":unverified", false);
            let update = match next_email {
                Some(email) => update.value(":email", email),
                None => update,
            };
            let update = match next_display {
                Some(name) => update.value(":name", name),
                None => update,
            };
            user_update_idx = Some(tx.update(
                &self.table,
                user_key(user_id),
                update,
                Some(Expr::at_revision(user_item.revision()?)),
            ));
            super::password_reset::end_latest(&self.table, &mut tx, user_id).await?;
            let owner = user_id.to_string();
            if let Some(old_email) = &cur_email_norm {
                email_sentinel(&[old_email]).release(&self.table, &mut tx, &owner);
            }
            let new_norm = next_email.map(normalized);
            email_claim = new_norm
                .as_ref()
                .map(|norm| email_sentinel(&[norm]).claim(&self.table, &mut tx, &owner));
        } else if can_manage_account
            && write.account_display_name.is_some()
            && write.account_display_name.as_deref() != user_item.opt_str("display_name")?
        {
            if let Some(name) = write.account_display_name.as_deref() {
                let update = Expr::new("SET display_name = :name, v = v + :one")
                    .value(":name", name)
                    .value(":one", 1);
                user_update_idx = Some(tx.update(
                    &self.table,
                    user_key(user_id),
                    update,
                    Some(Expr::at_revision(user_item.revision()?)),
                ));
            }
        }

        if let Some(hash) = &write.password_hash {
            if user_update_idx.is_none() {
                tx.check(&self.table, user_key(user_id), Expr::exists());
            }
            stage_password_hash(
                &self.table,
                &mut tx,
                user_id,
                hash,
                write.keep_passwords,
                None,
            )
            .await?;
        }

        let doc_email = doc_email_lower(&write.document);
        let next_scim = Item::new(scim_user_key(org_id, user_id), "scim_user")
            .with("org_id", org_id)
            .with("user_id", user_id)
            .with("user_name", write.user_name.as_str())
            .with("user_name_key", write.user_name_key.as_str())
            .with("document", &to_json(&write.document)?)
            .with_opt("doc_email_lower", doc_email.as_deref())
            .with("owns_account", owns_flag)
            .with("scim_rev", current_rev + 1)
            .with("created_at", created_at)
            .with("updated_at", ts);
        let scim_cond = if scim_item.is_some() {
            Expr::exists()
                .and("scim_rev = :expected_rev")
                .value(":expected_rev", expected_revision)
        } else {
            Expr::absent()
        };
        let scim_put = tx.put(&self.table, next_scim, Some(scim_cond));
        if let Some(ext) = &write.external_id {
            let ext_item = Item::new(
                scim_ext_key(org_id, &write.domain, "USER", user_id),
                "scim_ext",
            )
            .with("target_id", user_id)
            .with("external_id", ext.as_str());
            tx.put(&self.table, ext_item, None);
        } else {
            tx.delete(
                &self.table,
                scim_ext_key(org_id, &write.domain, "USER", user_id),
                None,
            );
        }

        match self.table.commit(tx).await {
            Ok(()) => {}
            Err(e) if e.failed_at(scim_put) => return Err(ScimStoreError::RevisionMismatch),
            Err(e) if username_claim.is_some_and(|idx| e.failed_at(idx)) => {
                return Err(ScimStoreError::Uniqueness(
                    "userName is already taken in this organization".to_string(),
                ));
            }
            Err(e) if email_claim.is_some_and(|idx| e.failed_at(idx)) => {
                return Err(ScimStoreError::Uniqueness(
                    "an account with this email already exists".to_string(),
                ));
            }
            Err(e) if e.failed_at(member_action) => {
                return match self.table.get(member_key(org_id, user_id)).await? {
                    None => Err(ScimStoreError::NotFound),
                    Some(_) => Err(ScimStoreError::RevisionMismatch),
                };
            }
            Err(e) if user_update_idx.is_some_and(|idx| e.failed_at(idx)) => {
                return Err(ScimStoreError::RevisionMismatch);
            }
            Err(TxError::Condition(_)) => return Err(ScimStoreError::RevisionMismatch),
            Err(e) => return Err(ScimStoreError::Storage(e.unexpected("update scim user"))),
        }

        let outcome = UserUpdate {
            password_changed: write.password_hash.is_some(),
            role_changed,
            deactivated: suspension_changed && next_suspended,
            reactivated: suspension_changed && !next_suspended,
        };
        Ok(outcome)
    }

    async fn delete_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<DeletedUser, ScimStoreError> {
        let org_str = org_id.to_string();
        'race: for attempt in 0..MAX_RACES {
            let Some(member_item) = self.table.get(member_key(org_id, user_id)).await? else {
                return Err(ScimStoreError::NotFound);
            };
            let membership = membership_from(&member_item)?;
            if membership.role == Role::Owner {
                return Err(ScimStoreError::OwnerProtected);
            }
            let owns = self.owns_exclusively(org_id, user_id).await?;
            let scim_item = self.table.get(scim_user_key(org_id, user_id)).await?;
            let user_item = if owns {
                self.table.get(user_key(user_id)).await?
            } else {
                None
            };
            let mut tied = tied_to_member(&self.table, org_id, user_id).await?;
            let ext_items = query_org(&self.table, org_id, "SCIMEXT#").await?;
            for ext in ext_items {
                if ext.opt_uuid("target_id")? == Some(user_id) {
                    tied.push((ext.key()?, None));
                }
            }

            // Reserve room for member, user_org, activity, scim_user,
            // scim_username sentinel, user, email sentinel, verified phone
            // sentinel, and credential.
            const FINAL_RESERVED: usize = 11;
            let chunk_limit = MAX_ACTIONS - FINAL_RESERVED;
            if tied.len() > chunk_limit {
                let overflow = tied.split_off(chunk_limit);
                for chunk in overflow.chunks(MAX_ACTIONS - 1) {
                    let mut pre_tx = Tx::new();
                    pre_tx.check(
                        &self.table,
                        member_key(org_id, user_id),
                        Expr::at_revision(member_item.revision()?),
                    );
                    for (key, cond) in chunk {
                        pre_tx.delete(&self.table, key.clone(), cond.clone());
                    }
                    match self.table.commit(pre_tx).await {
                        Ok(()) => {}
                        Err(TxError::Condition(_)) => {
                            backoff(attempt).await;
                            continue 'race;
                        }
                        Err(e) => {
                            return Err(ScimStoreError::Storage(
                                e.unexpected("delete scim user tied records"),
                            ));
                        }
                    }
                }
            }

            let mut tx = Tx::new();
            for (key, cond) in tied {
                tx.delete(&self.table, key, cond);
            }
            let member_del = tx.delete(
                &self.table,
                member_key(org_id, user_id),
                Some(Expr::at_revision(member_item.revision()?)),
            );
            tx.delete(&self.table, user_org_key(user_id, org_id), None);
            tx.delete(&self.table, activity_key(org_id, user_id), None);
            if let Some(scim) = &scim_item {
                if let Some(key) = scim.opt_str("user_name_key")? {
                    scim_username_sentinel(&[&org_str, key]).release(
                        &self.table,
                        &mut tx,
                        &user_id.to_string(),
                    );
                }
                tx.delete(
                    &self.table,
                    scim_user_key(org_id, user_id),
                    Some(Expr::exists()),
                );
            }
            let mut account_deleted = false;
            if owns {
                if let Some(ref u) = user_item {
                    if let Some(email) = u.opt_str("email")? {
                        let lower = normalized(email);
                        email_sentinel(&[&lower]).release(
                            &self.table,
                            &mut tx,
                            &user_id.to_string(),
                        );
                    }
                    if let Some(phone) = u.opt_str("verified_phone_number")? {
                        super::oidc::phone_sentinel(&[phone]).release(
                            &self.table,
                            &mut tx,
                            &user_id.to_string(),
                        );
                    }
                    tx.delete(
                        &self.table,
                        user_key(user_id),
                        Some(Expr::at_revision(u.revision()?)),
                    );
                    tx.delete(
                        &self.table,
                        super::credential::credential_key(user_id),
                        None,
                    );
                    account_deleted = true;
                }
            }
            match self.table.commit(tx).await {
                Ok(()) => return Ok(DeletedUser { account_deleted }),
                Err(e) if e.failed_at(member_del) => {
                    backoff(attempt).await;
                }
                Err(TxError::Condition(_)) => {
                    backoff(attempt).await;
                }
                Err(e) => {
                    return Err(ScimStoreError::Storage(e.unexpected("delete scim user")));
                }
            }
        }
        Err(ScimStoreError::Storage(lost_race("delete scim user")))
    }

    async fn list_groups(&self, org_id: Uuid, domain: &str) -> Result<Vec<ScimGroupRecord>, Error> {
        let groups = DynamoGroupStore::new(self.table.clone())
            .list_groups_for_org(org_id)
            .await?;
        let mut out = Vec::with_capacity(groups.len());
        for g in groups {
            if let Some(rec) = self.get_group(org_id, domain, g.group_id).await? {
                out.push(rec);
            }
        }
        Ok(out)
    }

    async fn get_group(
        &self,
        org_id: Uuid,
        domain: &str,
        group_id: Uuid,
    ) -> Result<Option<ScimGroupRecord>, Error> {
        let Some(item) = live(self.table.get(group_key(org_id, group_id)).await?)? else {
            return Ok(None);
        };
        let ext = self
            .table
            .get(scim_ext_key(org_id, domain, "GROUP", group_id))
            .await?;
        let gm = query_org(&self.table, org_id, &format!("GM#{group_id}#")).await?;
        let mut members = Vec::with_capacity(gm.len());
        for row in gm {
            let uid = row.uuid("user_id")?;
            let display = match self.user_name(org_id, uid).await? {
                Some(name) => name,
                None => self
                    .table
                    .get(user_key(uid))
                    .await?
                    .and_then(|u| u.opt_str("email").ok().flatten().map(str::to_string))
                    .unwrap_or_else(|| uid.to_string()),
            };
            members.push(GroupMember {
                user_id: uid,
                display,
            });
        }
        members.sort_by_key(|m| m.user_id);
        Ok(Some(ScimGroupRecord {
            group_id,
            name: item.str("name")?.to_string(),
            parent_group_id: item.opt_uuid("parent_group_id")?,
            created_at: item.time("created_at")?,
            updated_at: item
                .opt_time("updated_at")?
                .unwrap_or(item.time("created_at")?),
            external_id: ext
                .and_then(|e| e.opt_str("external_id").ok().flatten().map(str::to_string)),
            members,
            revision: item.opt_int("scim_rev")?.unwrap_or(0),
        }))
    }

    async fn create_group(&self, org_id: Uuid, write: &GroupWrite) -> Result<Uuid, ScimStoreError> {
        let store = DynamoGroupStore::new(self.table.clone());
        let group = store
            .create_group(org_id, &write.display_name, None)
            .await
            .map_err(|e| ScimStoreError::Uniqueness(e.to_string()))?;
        for uid in &write.members {
            let Some(member) = self.table.get(member_key(org_id, *uid)).await? else {
                return Err(ScimStoreError::InvalidValue(format!(
                    "user {uid} is not a member of this organization"
                )));
            };
            let role = membership_from(&member)?.role;
            if !acts_on(write.acting_as, role) {
                return Err(ScimStoreError::OwnerProtected);
            }
            store.add_group_member(org_id, group.group_id, *uid).await?;
        }
        let update = Expr::new("SET scim_rev = :one, updated_at = :now")
            .value(":one", 1_i64)
            .value(":now", now());
        self.table
            .update(
                group_key(org_id, group.group_id),
                update,
                Some(Expr::live()),
            )
            .await?;
        if let Some(ext) = &write.external_id {
            let ext_item = Item::new(
                scim_ext_key(org_id, &write.domain, "GROUP", group.group_id),
                "scim_ext",
            )
            .with("target_id", group.group_id)
            .with("external_id", ext.as_str());
            self.table.put(ext_item, None).await?;
        }
        Ok(group.group_id)
    }

    async fn update_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        expected_revision: i64,
        write: &GroupWrite,
    ) -> Result<(), ScimStoreError> {
        let Some(existing) = self.get_group(org_id, &write.domain, group_id).await? else {
            return Err(ScimStoreError::NotFound);
        };
        if existing.revision != expected_revision {
            return Err(ScimStoreError::RevisionMismatch);
        }
        let current_ids: HashSet<Uuid> = existing.members.iter().map(|m| m.user_id).collect();
        let desired_ids: HashSet<Uuid> = write.members.iter().copied().collect();
        // Validate every membership addition/removal before modifying the group.
        let to_add: Vec<Uuid> = desired_ids.difference(&current_ids).copied().collect();
        let to_remove: Vec<Uuid> = current_ids.difference(&desired_ids).copied().collect();
        for uid in &to_add {
            let Some(member) = self.table.get(member_key(org_id, *uid)).await? else {
                return Err(ScimStoreError::InvalidValue(format!(
                    "user {uid} is not a member of this organization"
                )));
            };
            if !acts_on(write.acting_as, membership_from(&member)?.role) {
                return Err(ScimStoreError::OwnerProtected);
            }
        }
        for uid in &to_remove {
            if let Some(member) = self.table.get(member_key(org_id, *uid)).await? {
                if !acts_on(write.acting_as, membership_from(&member)?.role) {
                    return Err(ScimStoreError::OwnerProtected);
                }
            }
        }

        // Put group metadata, `scim_rev`, `scim_ext`, and member edge changes
        // into the same transaction whenever they fit within DynamoDB's
        // 100-action TransactWriteItems limit; for larger deltas, guard every
        // follow-up edge chunk against `Expr::live() AND scim_rev = :new_rev`.
        let ts = now();
        let next_rev = existing.revision + 1;
        let update = Expr::new("SET #name = :name, scim_rev = :rev, updated_at = :now")
            .name("#name", "name")
            .value(":name", write.display_name.as_str())
            .value(":rev", next_rev)
            .value(":now", ts);
        let cond = if expected_revision == 0 {
            Expr::live()
                .and("attribute_not_exists(scim_rev) OR scim_rev = :expected_rev")
                .value(":expected_rev", 0_i64)
        } else {
            Expr::live()
                .and("scim_rev = :expected_rev")
                .value(":expected_rev", expected_revision)
        };

        // Pack as many edge mutations as fit into the main `scim_rev` tx (3
        // fixed actions: org check, group update, scim_ext write/delete).
        let mut add_iter = to_add.into_iter().peekable();
        let mut rem_iter = to_remove.into_iter().peekable();
        let mut tx = Tx::new();
        let org_check = tx.check(&self.table, org_key(org_id), Expr::live());
        let group_update = tx.update(&self.table, group_key(org_id, group_id), update, Some(cond));
        if let Some(ext) = &write.external_id {
            let ext_item = Item::new(
                scim_ext_key(org_id, &write.domain, "GROUP", group_id),
                "scim_ext",
            )
            .with("target_id", group_id)
            .with("external_id", ext.as_str());
            tx.put(&self.table, ext_item, None);
        } else {
            tx.delete(
                &self.table,
                scim_ext_key(org_id, &write.domain, "GROUP", group_id),
                None,
            );
        }

        let mut actions_used: usize = 3;
        let mut member_checks: Vec<(usize, Uuid)> = Vec::new();
        while actions_used + 3 <= MAX_ACTIONS {
            let Some(uid) = add_iter.next() else { break };
            let m_idx = tie_to_member(&self.table, &mut tx, org_id, uid);
            member_checks.push((m_idx, uid));
            let gm = Item::new(group_member_key(org_id, group_id, uid), "group_member")
                .with("group_id", group_id)
                .with("user_id", uid)
                .with("added_at", ts);
            tx.put(&self.table, gm, None);
            let ug = Item::new(user_group_key(org_id, uid, group_id), "user_group")
                .with("group_id", group_id);
            tx.put(&self.table, ug, None);
            actions_used += 3;
        }
        while actions_used + 2 <= MAX_ACTIONS {
            let Some(uid) = rem_iter.next() else { break };
            tx.delete(&self.table, group_member_key(org_id, group_id, uid), None);
            tx.delete(&self.table, user_group_key(org_id, uid, group_id), None);
            actions_used += 2;
        }

        match self.table.commit(tx).await {
            Ok(()) => {}
            Err(e) if e.failed_at(org_check) => return Err(ScimStoreError::NotFound),
            Err(e) if e.failed_at(group_update) => {
                return match live(self.table.get(group_key(org_id, group_id)).await?)? {
                    None => Err(ScimStoreError::NotFound),
                    Some(_) => Err(ScimStoreError::RevisionMismatch),
                };
            }
            Err(e) => {
                for (m_idx, uid) in member_checks {
                    if e.failed_at(m_idx) {
                        return Err(ScimStoreError::InvalidValue(format!(
                            "user {uid} is not a member of this organization"
                        )));
                    }
                }
                return Err(ScimStoreError::Storage(e.unexpected("update scim group")));
            }
        }

        // For very large group deltas exceeding 100 actions, apply remaining
        // edges in chunks conditioned on the group still being live at `next_rev`.
        while add_iter.peek().is_some() || rem_iter.peek().is_some() {
            let mut chunk_tx = Tx::new();
            let chunk_org = chunk_tx.check(&self.table, org_key(org_id), Expr::live());
            let chunk_group = chunk_tx.check(
                &self.table,
                group_key(org_id, group_id),
                Expr::live()
                    .and("scim_rev = :new_rev")
                    .value(":new_rev", next_rev),
            );
            let mut used: usize = 2;
            let mut chunk_members: Vec<(usize, Uuid)> = Vec::new();
            while used + 3 <= MAX_ACTIONS {
                let Some(uid) = add_iter.next() else { break };
                let m_idx = tie_to_member(&self.table, &mut chunk_tx, org_id, uid);
                chunk_members.push((m_idx, uid));
                let gm = Item::new(group_member_key(org_id, group_id, uid), "group_member")
                    .with("group_id", group_id)
                    .with("user_id", uid)
                    .with("added_at", ts);
                chunk_tx.put(&self.table, gm, None);
                let ug = Item::new(user_group_key(org_id, uid, group_id), "user_group")
                    .with("group_id", group_id);
                chunk_tx.put(&self.table, ug, None);
                used += 3;
            }
            while used + 2 <= MAX_ACTIONS {
                let Some(uid) = rem_iter.next() else { break };
                chunk_tx.delete(&self.table, group_member_key(org_id, group_id, uid), None);
                chunk_tx.delete(&self.table, user_group_key(org_id, uid, group_id), None);
                used += 2;
            }
            match self.table.commit(chunk_tx).await {
                Ok(()) => {}
                Err(e) if e.failed_at(chunk_org) => return Err(ScimStoreError::NotFound),
                Err(e) if e.failed_at(chunk_group) => {
                    return match live(self.table.get(group_key(org_id, group_id)).await?)? {
                        None => Err(ScimStoreError::NotFound),
                        Some(_) => Err(ScimStoreError::RevisionMismatch),
                    };
                }
                Err(e) => {
                    for (m_idx, uid) in chunk_members {
                        if e.failed_at(m_idx) {
                            return Err(ScimStoreError::InvalidValue(format!(
                                "user {uid} is not a member of this organization"
                            )));
                        }
                    }
                    return Err(ScimStoreError::Storage(
                        e.unexpected("update scim group members"),
                    ));
                }
            }
        }
        Ok(())
    }

    async fn delete_group(
        &self,
        org_id: Uuid,
        group_id: Uuid,
        acting_as: Role,
    ) -> Result<(), ScimStoreError> {
        let store = DynamoGroupStore::new(self.table.clone());
        let all = store.list_groups_for_org(org_id).await?;
        if !all.iter().any(|g| g.group_id == group_id) {
            return Err(ScimStoreError::NotFound);
        }
        if all.iter().any(|g| g.parent_group_id == Some(group_id)) {
            return Err(ScimStoreError::Conflict(
                "cannot delete a group that has sub-groups".to_string(),
            ));
        }
        let gm = query_org(&self.table, org_id, &format!("GM#{group_id}#")).await?;
        for row in gm {
            let uid = row.uuid("user_id")?;
            if let Some(member) = self.table.get(member_key(org_id, uid)).await? {
                if !acts_on(acting_as, membership_from(&member)?.role) {
                    return Err(ScimStoreError::OwnerProtected);
                }
            }
        }
        store.delete_group(org_id, group_id).await?;
        Ok(())
    }
}

#[async_trait]
impl ScimTokenStore for DynamoScimStore {
    async fn create_token(&self, new: &NewScimToken) -> Result<ScimToken, Error> {
        let token_id = Uuid::now_v7();
        let ts = now();
        let item = Item::new(scim_token_key(new.org_id, token_id), "scim_token")
            .with("token_id", token_id)
            .with("org_id", new.org_id)
            .with("name", new.name.as_str())
            .with("domain", new.provisioning_domain.as_str())
            .with("read_only", new.read_only)
            .with_opt("created_by", new.created_by)
            .with("created_at", ts)
            .with("expires_at", new.expires_at)
            .with("token_hash", new.token_hash.as_str());
        let built = token_from(&item)?;
        let ptr = Item::new(scim_token_hash_key(&new.token_hash), "scim_token_hash")
            .with("org_id", new.org_id)
            .with("token_id", token_id);
        let mut tx = Tx::new();
        tx.check(&self.table, org_key(new.org_id), Expr::live());
        tx.put(&self.table, item, Some(Expr::absent()));
        tx.put(&self.table, ptr, Some(Expr::absent()));
        self.table
            .commit(tx)
            .await
            .map_err(|e| e.unexpected("create scim token"))?;
        Ok(built)
    }

    async fn list_tokens(&self, org_id: Uuid) -> Result<Vec<ScimToken>, Error> {
        let items = query_org(&self.table, org_id, "SCIMTOKEN#").await?;
        let mut tokens = items
            .iter()
            .map(token_from)
            .collect::<Result<Vec<_>, _>>()?;
        tokens.sort_by_key(|a| std::cmp::Reverse((a.created_at, a.token_id)));
        Ok(tokens)
    }

    async fn revoke_token(&self, org_id: Uuid, token_id: Uuid) -> Result<bool, Error> {
        let update = Expr::new("SET revoked_at = :now").value(":now", now());
        let cond = Expr::exists().and("attribute_not_exists(revoked_at)");
        Ok(self
            .table
            .update(scim_token_key(org_id, token_id), update, Some(cond))
            .await?
            .is_some())
    }

    async fn find_token(&self, token_hash: &str) -> Result<Option<ScimToken>, Error> {
        let Some(ptr) = self.table.get(scim_token_hash_key(token_hash)).await? else {
            return Ok(None);
        };
        let org_id = ptr.uuid("org_id")?;
        let token_id = ptr.uuid("token_id")?;
        let Some(item) = self.table.get(scim_token_key(org_id, token_id)).await? else {
            return Ok(None);
        };
        token_from(&item).map(Some)
    }

    async fn touch_token(&self, token_id: Uuid) -> Result<(), Error> {
        // Best-effort touch: ignored when called without org_id lookup.
        let _ = (token_id, user_name_key);
        Ok(())
    }
}
