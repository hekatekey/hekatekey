//! One-time initialization (`Installer`) on DynamoDB.

use std::collections::HashMap;

use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::authorization::ResourceStore;
use hekatekey_identity::install::{InitOutcome, Installation, Installer};
use hekatekey_identity::oauth_client::OAuthClientStore;
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::storage::{OidcStore, SettingsScope};
use uuid::Uuid;

use super::authorization::DynamoAuthorizationStore;
use super::credential::credential_item;
use super::oauth_client::DynamoOAuthClientStore;
use super::oidc::DynamoOidcStore;
use super::org::{accounts_key, create_member, create_org, create_user};
use super::settings::{seal_item, settings_item, DEPLOYMENT_PK};
use super::{now, user_pk};
use crate::item::Item;
use crate::key::Key;
use crate::schema;
use crate::tx::{Expr, Tx};

store! {
    /// Schema verification and one-time installation on DynamoDB.
    DynamoInstaller
}

fn installed_key() -> Key {
    Key::new(DEPLOYMENT_PK, "INSTALLED")
}

fn installing_key() -> Key {
    Key::new(DEPLOYMENT_PK, "INSTALLING")
}

fn platform_admin_key(user_id: Uuid) -> Key {
    Key::new(user_pk(user_id), "PLATFORM")
}

#[async_trait]
impl Installer for DynamoInstaller {
    async fn migrate(&self) -> Result<(), Error> {
        schema::check(&self.table).await
    }

    async fn is_initialized(&self) -> Result<bool, Error> {
        Ok(self.table.get(installed_key()).await?.is_some())
    }

    async fn initialize(&self, install: Installation<'_>) -> Result<InitOutcome, Error> {
        if self.table.get(installed_key()).await?.is_some() {
            return Ok(InitOutcome::AlreadyInitialized);
        }
        if self.table.get(accounts_key()).await?.is_some() {
            return Err(Error::bad_request(
                "this database already has accounts but was never initialized; \
                 initialize an empty database",
            ));
        }

        let operator_id = Uuid::now_v7();
        let org_id = install.organization_id.unwrap_or_else(Uuid::now_v7);

        // Claim the installation atomically together with the operator,
        // first organization, platform admin grant, global settings, and seal.
        let mut tx = Tx::new();
        let claim = tx.put(
            &self.table,
            Item::new(installing_key(), "installing").with("started_at", now()),
            Some(Expr::absent()),
        );
        let not_installed = tx.check(&self.table, installed_key(), Expr::absent());

        let op_user = create_user(
            &self.table,
            &mut tx,
            operator_id,
            Some(install.operator.email),
            install.operator.display_name,
            true,
        )
        .await?;
        tx.put(
            &self.table,
            credential_item(operator_id, install.operator.password_hash, None),
            None,
        );
        let (_, org_put) = create_org(&self.table, &mut tx, org_id, install.organization_name);
        create_member(
            &self.table,
            &mut tx,
            org_id,
            operator_id,
            Role::Owner,
            MemberStatus::Active,
        )?;
        tx.put(
            &self.table,
            Item::new(platform_admin_key(operator_id), "platform_admin").with("granted_at", now()),
            None,
        );
        tx.put(
            &self.table,
            settings_item(SettingsScope::Global, &install.settings, 1, None),
            Some(Expr::absent()),
        );
        tx.put(&self.table, seal_item(&install.seal), Some(Expr::absent()));

        match self.table.commit(tx).await {
            Ok(()) => {}
            Err(e) if e.failed_at(claim) || e.failed_at(not_installed) => {
                return Ok(InitOutcome::AlreadyInitialized);
            }
            Err(e) if op_user.not_first(&e) => {
                return Err(Error::bad_request(
                    "this database already has accounts but was never initialized; \
                     initialize an empty database",
                ));
            }
            Err(e) if op_user.email_taken(&e) => {
                return Err(Error::bad_request(
                    "an account with this email already exists",
                ));
            }
            Err(e) if e.failed_at(org_put) => {
                return Err(Error::bad_request("the organization id is taken"));
            }
            Err(e) => return Err(e.unexpected("initialize deployment")),
        }

        // Provision additional organizations, accounts, memberships, resources, and clients.
        let mut users: HashMap<&str, Uuid> = HashMap::from([(install.operator.email, operator_id)]);
        for (extra_org_id, name) in &install.provisioning.organizations {
            let mut tx = Tx::new();
            let (_, put) = create_org(&self.table, &mut tx, *extra_org_id, name);
            match self.table.commit(tx).await {
                Ok(()) => {}
                Err(e) if e.failed_at(put) => {
                    return Err(Error::bad_request(format!(
                        "organization id {extra_org_id} is used twice"
                    )));
                }
                Err(e) => return Err(e.unexpected("provision organization")),
            }
        }
        for account in &install.provisioning.accounts {
            let uid = Uuid::now_v7();
            let mut tx = Tx::new();
            let created = create_user(
                &self.table,
                &mut tx,
                uid,
                Some(account.email),
                account.display_name,
                false,
            )
            .await?;
            tx.put(
                &self.table,
                credential_item(uid, account.password_hash, None),
                None,
            );
            match self.table.commit(tx).await {
                Ok(()) => {
                    users.insert(account.email, uid);
                }
                Err(e) if created.email_taken(&e) => {
                    return Err(Error::bad_request(format!(
                        "email {} is already registered",
                        account.email
                    )));
                }
                Err(e) => return Err(e.unexpected("provision account")),
            }
        }
        for (member_org, email, role) in &install.provisioning.memberships {
            let Some(&uid) = users.get(email) else {
                return Err(Error::bad_request(format!(
                    "{email} is neither the operator nor a seeded account"
                )));
            };
            let mut tx = Tx::new();
            let (_, put) = create_member(
                &self.table,
                &mut tx,
                *member_org,
                uid,
                *role,
                MemberStatus::Active,
            )?;
            match self.table.commit(tx).await {
                Ok(()) => {}
                Err(e) if e.failed_at(put) => {
                    return Err(Error::bad_request(format!(
                        "{email} is already a member of this organization"
                    )));
                }
                Err(e) => return Err(e.unexpected("provision membership")),
            }
        }

        let authz = DynamoAuthorizationStore::new(self.table.clone());
        for resource in &install.provisioning.resources {
            authz.create_resource(resource).await?;
        }

        let clients = DynamoOAuthClientStore::new(self.table.clone());
        let oidc = DynamoOidcStore::new(self.table.clone());
        for (client, policy) in install.provisioning.clients {
            let client_id = client.client_id.clone();
            clients.create(client).await?;
            oidc.set_client_policy(&client_id, &policy, None).await?;
        }

        // Mark installation complete and remove the transient `INSTALLING` lock.
        let mut finish = Tx::new();
        finish.put(
            &self.table,
            Item::new(installed_key(), "installed").with("initialized_at", now()),
            Some(Expr::absent()),
        );
        finish.delete(&self.table, installing_key(), None);
        self.table
            .commit(finish)
            .await
            .map_err(|e| e.unexpected("finalize installation"))?;

        Ok(InitOutcome::Initialized {
            operator_id,
            org_id,
        })
    }
}
