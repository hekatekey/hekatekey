use async_trait::async_trait;
use hekatekey_core::Error;
use hekatekey_identity::invitation::Invitation;
use hekatekey_identity::org_store::{Membership, Organization, User};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::storage::{NewAccount, Provisioner};
use uuid::Uuid;

use super::credential::credential_item;
use super::org::{accounts_key, check_join, create_member, create_org, create_user, NewUser};
use super::{invitation, lost_race, org_key, required_actions, MAX_RACES};
use crate::table::Table;
use crate::tx::{backoff, Expr, Tx};

store! {
    /// All-or-nothing account creation.
    DynamoProvisioner
}

async fn create_account(
    table: &Table,
    tx: &mut Tx,
    account: &NewAccount<'_>,
    only_first: bool,
) -> Result<NewUser, Error> {
    let user_id = Uuid::now_v7();
    let new = create_user(
        table,
        tx,
        user_id,
        Some(account.email),
        account.display_name,
        only_first,
    )
    .await?;
    tx.put(
        table,
        credential_item(user_id, account.password_hash, None),
        None,
    );
    Ok(new)
}

fn accept(table: &Table, tx: &mut Tx, accepted: &Invitation) -> usize {
    let (key, update, pending) = invitation::accept(accepted.invitation_id);
    tx.update(table, key, update, Some(pending))
}

fn email_taken() -> Error {
    Error::bad_request("an account with this email already exists")
}
fn no_longer_valid() -> Error {
    Error::bad_request("this invitation is no longer valid")
}

#[async_trait]
impl Provisioner for DynamoProvisioner {
    /// Stays `true` once there was an account, even if all are deleted.
    async fn any_account_exists(&self) -> Result<bool, Error> {
        Ok(self.table.get(accounts_key()).await?.is_some())
    }

    async fn create_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
        organization_id: Option<Uuid>,
    ) -> Result<(User, Organization, Membership), Error> {
        let table = &self.table;
        let mut tx = Tx::new();
        let new = create_account(table, &mut tx, &account, false).await?;
        let org_id = organization_id.unwrap_or_else(Uuid::now_v7);
        let (organization, _) = create_org(table, &mut tx, org_id, organization_name);
        let (membership, _) = create_member(
            table,
            &mut tx,
            org_id,
            new.user.user_id,
            Role::Owner,
            MemberStatus::Active,
        )?;
        match table.commit(tx).await {
            Ok(()) => Ok((new.user, organization, membership)),
            Err(e) if new.email_taken(&e) => Err(email_taken()),
            Err(e) => Err(e.unexpected("the organization id is taken")),
        }
    }

    async fn create_first_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
    ) -> Result<Option<(User, Organization, Membership)>, Error> {
        let table = &self.table;
        let mut tx = Tx::new();
        let new = create_account(table, &mut tx, &account, true).await?;
        if new.accounts.is_none() {
            return Ok(None);
        }
        let org_id = Uuid::now_v7();
        let (organization, _) = create_org(table, &mut tx, org_id, organization_name);
        let (role, status) = (Role::Owner, MemberStatus::Active);
        let user_id = new.user.user_id;
        let (membership, _) = create_member(table, &mut tx, org_id, user_id, role, status)?;
        match table.commit(tx).await {
            Ok(()) => Ok(Some((new.user, organization, membership))),
            Err(e) if new.not_first(&e) => Ok(None),
            Err(e) if new.email_taken(&e) => Err(email_taken()),
            Err(e) => Err(e.unexpected("create the first account")),
        }
    }

    async fn create_account_from_invitation(
        &self,
        account: NewAccount<'_>,
        invitation: &Invitation,
    ) -> Result<(User, Membership), Error> {
        if !account.email.eq_ignore_ascii_case(&invitation.email) {
            return Err(Error::bad_request(
                "the account email must match the invitation",
            ));
        }
        let table = &self.table;
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            let accepted = accept(table, &mut tx, invitation);
            let new = create_account(table, &mut tx, &account, false).await?;
            let org = tx.check(table, org_key(invitation.org_id), Expr::live());
            let (membership, _) = create_member(
                table,
                &mut tx,
                invitation.org_id,
                new.user.user_id,
                invitation.role,
                MemberStatus::Active,
            )?;
            let realm_check = required_actions::stage_new_member_actions(
                table,
                &mut tx,
                invitation.org_id,
                new.user.user_id,
                true,
                &[],
            )
            .await?;
            match table.commit(tx).await {
                Ok(()) => return Ok((new.user, membership)),
                Err(e) if e.failed_at(accepted) || e.failed_at(org) => {
                    return Err(no_longer_valid());
                }
                Err(e) if new.email_taken(&e) => return Err(email_taken()),
                Err(e) if realm_check.is_some_and(|idx| e.failed_at(idx)) => {
                    backoff(attempt).await;
                }
                Err(e) => return Err(e.unexpected("redeem invitation")),
            }
        }
        Err(lost_race("invitation"))
    }

    async fn join_organization_from_invitation(
        &self,
        user_id: Uuid,
        invitation: &Invitation,
    ) -> Result<Membership, Error> {
        let table = &self.table;
        for attempt in 0..MAX_RACES {
            let mut tx = Tx::new();
            let accepted = accept(table, &mut tx, invitation);
            let org = tx.check(table, org_key(invitation.org_id), Expr::live());
            check_join(table, &mut tx, invitation.org_id, user_id).await?;
            let (membership, member) = create_member(
                table,
                &mut tx,
                invitation.org_id,
                user_id,
                invitation.role,
                MemberStatus::Active,
            )?;
            let realm_check = required_actions::stage_new_member_actions(
                table,
                &mut tx,
                invitation.org_id,
                user_id,
                true,
                &[],
            )
            .await?;
            match table.commit(tx).await {
                Ok(()) => return Ok(membership),
                Err(e) if e.failed_at(accepted) || e.failed_at(org) => {
                    return Err(no_longer_valid());
                }
                Err(e) if e.failed_at(member) => {
                    return Err(Error::bad_request("already a member of this organization"));
                }
                Err(e) if realm_check.is_some_and(|idx| e.failed_at(idx)) => {
                    backoff(attempt).await;
                }
                Err(e) => return Err(e.unexpected("the user does not exist")),
            }
        }
        Err(lost_race("invitation"))
    }
}
