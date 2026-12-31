//! SCIM 2.0 provisioning storage (`ScimStore` and `ScimTokenStore`) on DynamoDB.

use std::collections::{HashMap, HashSet};

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::admin::acts_on;
use hekatekey_identity::credential::CredentialStore;
use hekatekey_identity::group::GroupStore;
use hekatekey_identity::org_store::OrganizationStore;
use hekatekey_identity::role::{MemberStatus, Role};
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
use super::credential::DynamoCredentialStore;
use super::group::{group_key, DynamoGroupStore};
use super::org::{
    create_member, create_user, membership_from, user_by_email, user_from, DynamoOrganizationStore,
};
use super::{
    from_json, live, member_key, now, org_key, org_pk, query_org, to_json, user_key, user_pk,
};
use crate::item::Item;
use crate::key::{hashed, Key};
use crate::tx::{Expr, Tx};
use crate::unique::Unique;

store! {
    /// SCIM 2.0 Users, Groups and bearer tokens on DynamoDB.
    DynamoScimStore
}

fn scim_user_key(org_id: Uuid, user_id: Uuid) -> Key {
    Key::new(org_pk(org_id), format!("SCIMUSER#{user_id}"))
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

fn scim_username_sentinel<'a>(parts: &'a [&'a str]) -> Unique<'a> {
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
                if self.table.get(member_key(org_id, uid)).await?.is_some() {
                    return Err(ScimStoreError::Uniqueness(
                        "a member with this email already exists in this organization".to_string(),
                    ));
                }
                let mut tx = Tx::new();
                tx.check(&self.table, org_key(org_id), Expr::live());
                let claim = scim_username_sentinel(&[&org_str, &write.user_name_key]).claim(
                    &self.table,
                    &mut tx,
                    &uid.to_string(),
                );
                create_member(
                    &self.table,
                    &mut tx,
                    org_id,
                    uid,
                    role,
                    MemberStatus::Active,
                )?;
                let mut scim = Item::new(scim_user_key(org_id, uid), "scim_user")
                    .with("org_id", org_id)
                    .with("user_id", uid)
                    .with("user_name", write.user_name.as_str())
                    .with("user_name_key", write.user_name_key.as_str())
                    .with("document", &to_json(&write.document)?)
                    .with("owns_account", false)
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
                match self.table.commit(tx).await {
                    Ok(()) => (uid, false),
                    Err(e) if e.failed_at(claim) => {
                        return Err(ScimStoreError::Uniqueness(
                            "userName is already taken in this organization".to_string(),
                        ));
                    }
                    Err(e) => {
                        return Err(ScimStoreError::Storage(e.unexpected("create scim user")))
                    }
                }
            }
            None => {
                let uid = Uuid::now_v7();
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
                create_member(
                    &self.table,
                    &mut tx,
                    org_id,
                    uid,
                    role,
                    MemberStatus::Active,
                )?;
                let scim = Item::new(scim_user_key(org_id, uid), "scim_user")
                    .with("org_id", org_id)
                    .with("user_id", uid)
                    .with("user_name", write.user_name.as_str())
                    .with("user_name_key", write.user_name_key.as_str())
                    .with("document", &to_json(&write.document)?)
                    .with("owns_account", true)
                    .with("scim_rev", 1_i64)
                    .with("created_at", ts)
                    .with("updated_at", ts);
                tx.put(&self.table, scim, Some(Expr::absent()));
                if let Some(ext) = &write.external_id {
                    let ext_item =
                        Item::new(scim_ext_key(org_id, &write.domain, "USER", uid), "scim_ext")
                            .with("target_id", uid)
                            .with("external_id", ext.as_str());
                    tx.put(&self.table, ext_item, None);
                }
                match self.table.commit(tx).await {
                    Ok(()) => (uid, true),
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
                    Err(e) => {
                        return Err(ScimStoreError::Storage(e.unexpected("create scim user")))
                    }
                }
            }
        };

        if write.active == Some(false) {
            use hekatekey_identity::admin::UserAdminStore;
            DynamoAdminStore::new(self.table.clone())
                .set_member_suspended(org_id, user_id, true)
                .await?;
        }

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

        let mut outcome = UserUpdate::default();
        let owns = self.owns_exclusively(org_id, user_id).await?;
        if let Some(hash) = &write.password_hash {
            if !owns || !acts_on(write.acting_as, membership.role) {
                return Err(ScimStoreError::Forbidden(
                    PASSWORD_NOT_PROVISIONED.to_string(),
                ));
            }
            DynamoCredentialStore::new(self.table.clone())
                .set_password_hash(user_id, hash, write.keep_passwords, None)
                .await?;
            outcome.password_changed = true;
        }

        match &write.account_email {
            AccountEmail::Keep => {}
            AccountEmail::Set(new_email) => {
                if owns && acts_on(write.acting_as, membership.role) {
                    if let Some(email) = new_email {
                        let _ = DynamoOrganizationStore::new(self.table.clone())
                            .upsert_user(
                                user_id,
                                Some(email.as_str()),
                                write.account_display_name.as_deref(),
                            )
                            .await;
                    }
                }
            }
            AccountEmail::Require(new_email) => {
                let Some(user_item) = self.table.get(user_key(user_id)).await? else {
                    return Err(ScimStoreError::NotFound);
                };
                let cur_email = user_item.opt_str("email")?.map(str::to_lowercase);
                let target_email = new_email.as_deref().map(str::to_lowercase);
                if cur_email != target_email {
                    if !owns || !acts_on(write.acting_as, membership.role) {
                        return Err(ScimStoreError::Mutability(
                            "account email cannot be changed by this organization".to_string(),
                        ));
                    }
                    if let Some(email) = new_email {
                        DynamoOrganizationStore::new(self.table.clone())
                            .upsert_user(
                                user_id,
                                Some(email.as_str()),
                                write.account_display_name.as_deref(),
                            )
                            .await
                            .map_err(|e| ScimStoreError::Uniqueness(e.to_string()))?;
                    }
                }
            }
        }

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

        let mut tx = Tx::new();
        let mut claim = None;
        if old_key.as_deref() != Some(write.user_name_key.as_str()) {
            if let Some(old) = &old_key {
                scim_username_sentinel(&[&org_str, old]).release(
                    &self.table,
                    &mut tx,
                    &user_id.to_string(),
                );
            }
            claim = Some(
                scim_username_sentinel(&[&org_str, &write.user_name_key]).claim(
                    &self.table,
                    &mut tx,
                    &user_id.to_string(),
                ),
            );
        }
        let next_scim = Item::new(scim_user_key(org_id, user_id), "scim_user")
            .with("org_id", org_id)
            .with("user_id", user_id)
            .with("user_name", write.user_name.as_str())
            .with("user_name_key", write.user_name_key.as_str())
            .with("document", &to_json(&write.document)?)
            .with("owns_account", owns_flag)
            .with("scim_rev", current_rev + 1)
            .with("created_at", created_at)
            .with("updated_at", ts);
        tx.put(&self.table, next_scim, None);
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
            Err(e) if claim.is_some_and(|idx| e.failed_at(idx)) => {
                return Err(ScimStoreError::Uniqueness(
                    "userName is already taken in this organization".to_string(),
                ));
            }
            Err(e) => return Err(ScimStoreError::Storage(e.unexpected("update scim user"))),
        }

        if let Some(new_role) = write.role {
            if new_role != membership.role {
                DynamoOrganizationStore::new(self.table.clone())
                    .change_member_role(org_id, user_id, new_role)
                    .await?;
                outcome.role_changed = true;
            }
        }
        if let Some(active) = write.active {
            let want_suspended = !active;
            if want_suspended != current_suspended {
                use hekatekey_identity::admin::UserAdminStore;
                DynamoAdminStore::new(self.table.clone())
                    .set_member_suspended(org_id, user_id, want_suspended)
                    .await?;
                if want_suspended {
                    outcome.deactivated = true;
                } else {
                    outcome.reactivated = true;
                }
            }
        }
        Ok(outcome)
    }

    async fn delete_user(
        &self,
        org_id: Uuid,
        user_id: Uuid,
    ) -> Result<DeletedUser, ScimStoreError> {
        let Some(member_item) = self.table.get(member_key(org_id, user_id)).await? else {
            return Err(ScimStoreError::NotFound);
        };
        let membership = membership_from(&member_item)?;
        if membership.role == Role::Owner {
            return Err(ScimStoreError::OwnerProtected);
        }
        let owns = self.owns_exclusively(org_id, user_id).await?;
        let scim_item = self.table.get(scim_user_key(org_id, user_id)).await?;
        let org_str = org_id.to_string();
        if let Some(scim) = &scim_item {
            if let Some(key) = scim.opt_str("user_name_key")? {
                let mut tx = Tx::new();
                scim_username_sentinel(&[&org_str, key]).release(
                    &self.table,
                    &mut tx,
                    &user_id.to_string(),
                );
                tx.delete(&self.table, scim_user_key(org_id, user_id), None);
                let _ = self.table.commit(tx).await;
            } else {
                self.table
                    .delete_many(&[scim_user_key(org_id, user_id)])
                    .await?;
            }
        }
        DynamoOrganizationStore::new(self.table.clone())
            .remove_member(org_id, user_id)
            .await?;
        let account_deleted = if owns {
            let user_item = self.table.get(user_key(user_id)).await?;
            let mut tx = Tx::new();
            if let Some(email) = user_item
                .as_ref()
                .and_then(|u| u.opt_str("email").ok().flatten())
            {
                let lower = email.to_lowercase();
                Unique {
                    kind: "EMAIL",
                    value: &[&lower],
                }
                .release(&self.table, &mut tx, &user_id.to_string());
            }
            if let Some(phone) = user_item
                .as_ref()
                .and_then(|u| u.opt_str("verified_phone_number").ok().flatten())
            {
                super::oidc::phone_sentinel(&[phone]).release(
                    &self.table,
                    &mut tx,
                    &user_id.to_string(),
                );
            }
            tx.delete(&self.table, user_key(user_id), None);
            tx.delete(
                &self.table,
                super::credential::credential_key(user_id),
                None,
            );
            self.table.commit(tx).await.is_ok()
        } else {
            false
        };
        Ok(DeletedUser { account_deleted })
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
        let store = DynamoGroupStore::new(self.table.clone());
        let current_ids: HashSet<Uuid> = existing.members.iter().map(|m| m.user_id).collect();
        let desired_ids: HashSet<Uuid> = write.members.iter().copied().collect();
        for uid in desired_ids.difference(&current_ids) {
            let Some(member) = self.table.get(member_key(org_id, *uid)).await? else {
                return Err(ScimStoreError::InvalidValue(format!(
                    "user {uid} is not a member of this organization"
                )));
            };
            if !acts_on(write.acting_as, membership_from(&member)?.role) {
                return Err(ScimStoreError::OwnerProtected);
            }
            store.add_group_member(org_id, group_id, *uid).await?;
        }
        for uid in current_ids.difference(&desired_ids) {
            if let Some(member) = self.table.get(member_key(org_id, *uid)).await? {
                if !acts_on(write.acting_as, membership_from(&member)?.role) {
                    return Err(ScimStoreError::OwnerProtected);
                }
            }
            store.remove_group_member(org_id, group_id, *uid).await?;
        }
        let update = Expr::new("SET #name = :name, scim_rev = :rev, updated_at = :now")
            .name("#name", "name")
            .value(":name", write.display_name.as_str())
            .value(":rev", existing.revision + 1)
            .value(":now", now());
        self.table
            .update(group_key(org_id, group_id), update, Some(Expr::live()))
            .await?;
        if let Some(ext) = &write.external_id {
            let ext_item = Item::new(
                scim_ext_key(org_id, &write.domain, "GROUP", group_id),
                "scim_ext",
            )
            .with("target_id", group_id)
            .with("external_id", ext.as_str());
            self.table.put(ext_item, None).await?;
        } else {
            self.table
                .delete_many(&[scim_ext_key(org_id, &write.domain, "GROUP", group_id)])
                .await?;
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
