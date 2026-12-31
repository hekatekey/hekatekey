//! Creating an account with all it needs, or nothing.

use async_trait::async_trait;
use bson::doc;
use hekatekey_core::Error;
use hekatekey_identity::invitation::Invitation;
use hekatekey_identity::org_store::{check_email, Membership, Organization, User};
use hekatekey_identity::role::{MemberStatus, Role};
use hekatekey_identity::storage::{NewAccount, Provisioner};
use uuid::Uuid;

use super::credential::create_password;
use super::org::{create_member, create_org, is_member, put_user};
use super::{invitation, USERS};
use crate::db::Db;
use crate::transaction;
use crate::tx::{Tx, TxError};

#[derive(Clone, Debug)]
pub struct FirestoreProvisioner {
    db: Db,
}

fn email_taken() -> Error {
    Error::bad_request("an account with this email already exists")
}

pub(super) async fn create_account(
    tx: &mut Tx,
    user_id: Uuid,
    account: &NewAccount<'_>,
) -> Result<User, TxError> {
    let email = check_email(Some(account.email))?;
    let user = put_user(tx, user_id, email, account.display_name, email_taken).await?;
    create_password(tx, user_id, account.password_hash).await?;
    Ok(user)
}

async fn accept(tx: &mut Tx, invitation: &Invitation) -> Result<(), TxError> {
    if invitation::accept(tx, invitation).await? {
        Ok(())
    } else {
        Err(Error::bad_request("this invitation is no longer valid").into())
    }
}

impl FirestoreProvisioner {
    pub fn new(db: Db) -> Self {
        Self { db }
    }
}

#[async_trait]
impl Provisioner for FirestoreProvisioner {
    #[tracing::instrument(skip(self))]
    async fn any_account_exists(&self) -> Result<bool, Error> {
        Ok(self.db.read(USERS, doc! {}).await?.is_some())
    }

    #[tracing::instrument(skip_all)]
    async fn create_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
        organization_id: Option<Uuid>,
    ) -> Result<(User, Organization, Membership), Error> {
        let user_id = Uuid::now_v7();
        let org_id = organization_id.unwrap_or_else(Uuid::now_v7);
        transaction!(&self.db, |tx| {
            let user = create_account(tx, user_id, &account).await?;
            let org = create_org(tx, org_id, organization_name).await?;
            let (role, status) = (Role::Owner, MemberStatus::Active);
            let owner = create_member(tx, org_id, user_id, role, status).await?;
            Ok((user, org, owner))
        })
    }

    #[tracing::instrument(skip_all)]
    async fn create_first_account_with_organization(
        &self,
        account: NewAccount<'_>,
        organization_name: &str,
    ) -> Result<Option<(User, Organization, Membership)>, Error> {
        let (user_id, org_id) = (Uuid::now_v7(), Uuid::now_v7());
        transaction!(&self.db, |tx| {
            // Check before taking the lock so concurrent losers see the
            // winner on retry and return without contending on it.
            if tx.find(USERS, doc! {}).await?.is_some() {
                return Ok(None);
            }
            // Two that read no user write the same document, and one runs
            // again.
            tx.lock("first-account").await?;
            let user = create_account(tx, user_id, &account).await?;
            let org = create_org(tx, org_id, organization_name).await?;
            let (role, status) = (Role::Owner, MemberStatus::Active);
            let owner = create_member(tx, org_id, user_id, role, status).await?;
            Ok(Some((user, org, owner)))
        })
    }

    #[tracing::instrument(skip_all, fields(invitation_id = %invitation.invitation_id))]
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
        let user_id = Uuid::now_v7();
        let (org_id, role) = (invitation.org_id, invitation.role);
        transaction!(&self.db, |tx| {
            accept(tx, invitation).await?;
            let user = create_account(tx, user_id, &account).await?;
            let member = create_member(tx, org_id, user_id, role, MemberStatus::Active).await?;
            Ok((user, member))
        })
    }

    #[tracing::instrument(skip_all, fields(%user_id, invitation_id = %invitation.invitation_id))]
    async fn join_organization_from_invitation(
        &self,
        user_id: Uuid,
        invitation: &Invitation,
    ) -> Result<Membership, Error> {
        let (org_id, role) = (invitation.org_id, invitation.role);
        transaction!(&self.db, |tx| {
            accept(tx, invitation).await?;
            if is_member(tx, org_id, user_id).await? {
                return Err(Error::bad_request("already a member of this organization").into());
            }
            create_member(tx, org_id, user_id, role, MemberStatus::Active).await
        })
    }
}
