//! What a member must do before signing in to a realm (Keycloak's required
//! actions), and which actions a realm uses.
//!
//! An action is demanded of a member in one realm: it stops them there and
//! nowhere else, and is lifted by doing it there or by an administrator of
//! that realm.

use std::collections::HashMap;

use async_trait::async_trait;
use hekatekey_core::Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// An action this server can carry out, by its Keycloak alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RequiredAction {
    UpdatePassword,
    UpdateProfile,
    VerifyEmail,
    UpdateEmail,
    ConfigureTotp,
    WebAuthnRegister,
    TermsAndConditions,
    DeleteAccount,
}

impl RequiredAction {
    pub const ALL: [RequiredAction; 8] = [
        RequiredAction::UpdatePassword,
        RequiredAction::UpdateProfile,
        RequiredAction::VerifyEmail,
        RequiredAction::UpdateEmail,
        RequiredAction::ConfigureTotp,
        RequiredAction::WebAuthnRegister,
        RequiredAction::TermsAndConditions,
        RequiredAction::DeleteAccount,
    ];

    /// Keycloak's alias (`UserModel.RequiredAction`, `DeleteAccount.PROVIDER_ID`).
    pub fn alias(self) -> &'static str {
        match self {
            RequiredAction::UpdatePassword => "UPDATE_PASSWORD",
            RequiredAction::UpdateProfile => "UPDATE_PROFILE",
            RequiredAction::VerifyEmail => "VERIFY_EMAIL",
            RequiredAction::UpdateEmail => "UPDATE_EMAIL",
            RequiredAction::ConfigureTotp => "CONFIGURE_TOTP",
            RequiredAction::WebAuthnRegister => "webauthn-register",
            RequiredAction::TermsAndConditions => "TERMS_AND_CONDITIONS",
            RequiredAction::DeleteAccount => "delete_account",
        }
    }

    /// The action an alias names (exactly, as Keycloak looks it up).
    pub fn parse(alias: &str) -> Option<RequiredAction> {
        Self::ALL.into_iter().find(|action| action.alias() == alias)
    }

    /// Whether someone else may demand it. Deleting an account is for its
    /// user to start.
    pub fn can_be_demanded(self) -> bool {
        self != RequiredAction::DeleteAccount
    }

    /// Whether registering it stores a credential (`CredentialRegistrator`).
    /// Configure OTP and WebAuthn Register do. Update Password, the profile,
    /// email verification, terms and delete account do not.
    pub fn registers_credential(self) -> bool {
        matches!(
            self,
            RequiredAction::ConfigureTotp | RequiredAction::WebAuthnRegister
        )
    }

    /// Whether it sets how the account signs in, which a session vouched for
    /// by an identity provider may not do.
    pub fn changes_credentials(self) -> bool {
        matches!(
            self,
            RequiredAction::UpdatePassword
                | RequiredAction::ConfigureTotp
                | RequiredAction::WebAuthnRegister
                | RequiredAction::UpdateEmail
        )
    }
}

/// How a realm uses an action.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmAction {
    pub action: RequiredAction,
    pub name: String,
    /// A disabled action is not asked of anyone, even if demanded before.
    pub enabled: bool,
    /// Demanded of everyone who becomes a member from now on.
    pub default_action: bool,
    /// Lower comes first.
    pub priority: i32,
}

impl RealmAction {
    /// As a new Keycloak realm has it (`DefaultRequiredActions.java`).
    pub fn initial(action: RequiredAction) -> Self {
        let (name, enabled, priority) = match action {
            RequiredAction::TermsAndConditions => ("Terms and Conditions", false, 20),
            RequiredAction::UpdateProfile => ("Update Profile", true, 40),
            RequiredAction::VerifyEmail => ("Verify Email", true, 50),
            RequiredAction::UpdateEmail => ("Update Email", true, 53),
            RequiredAction::ConfigureTotp => ("Configure OTP", true, 54),
            RequiredAction::UpdatePassword => ("Update Password", true, 57),
            RequiredAction::DeleteAccount => ("Delete Account", false, 60),
            RequiredAction::WebAuthnRegister => ("Webauthn Register", true, 80),
        };
        Self {
            action,
            name: name.to_string(),
            enabled,
            default_action: false,
            priority,
        }
    }
}

/// The actions of a realm, in the order they are asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RealmActions(Vec<RealmAction>);

impl RealmActions {
    /// `changed` over what a new realm has.
    pub fn new(changed: Vec<RealmAction>) -> Self {
        let mut all: Vec<RealmAction> = RequiredAction::ALL
            .into_iter()
            .map(|action| {
                let own = changed.iter().find(|own| own.action == action);
                own.cloned().unwrap_or_else(|| RealmAction::initial(action))
            })
            .collect();
        all.sort_by_key(|own| (own.priority, own.action.alias()));
        Self(all)
    }

    pub fn iter(&self) -> impl Iterator<Item = &RealmAction> {
        self.0.iter()
    }

    pub fn get(&self, action: RequiredAction) -> &RealmAction {
        let found = self.iter().find(|own| own.action == action);
        found.expect("a realm has every action")
    }

    /// Those of `demanded` to ask now, in order.
    pub fn asked(&self, demanded: &[RequiredAction]) -> Vec<RequiredAction> {
        self.iter()
            .filter(|own| own.enabled && demanded.contains(&own.action))
            .map(|own| own.action)
            .collect()
    }

    /// What changes when `action` trades places with the one before it, or
    /// after it; nothing at the end of the list.
    pub fn moved(&self, action: RequiredAction, earlier: bool) -> Vec<RealmAction> {
        let Some(at) = self.0.iter().position(|own| own.action == action) else {
            return Vec::new();
        };
        let other = if earlier {
            at.checked_sub(1)
        } else {
            Some(at + 1).filter(|next| *next < self.0.len())
        };
        let Some(other) = other else {
            return Vec::new();
        };
        let mut order = self.0.clone();
        order.swap(at, other);
        // Between two of the same priority, a trade would move nothing.
        let mut priorities: Vec<i32> = self.0.iter().map(|own| own.priority).collect();
        for i in 1..priorities.len() {
            priorities[i] = priorities[i].max(priorities[i - 1].saturating_add(1));
        }
        order
            .into_iter()
            .zip(priorities)
            .map(|(own, priority)| RealmAction { priority, ..own })
            .filter(|own| self.get(own.action) != own)
            .collect()
    }
}

/// The actions of realms and what they demand of their members.
///
/// Whoever becomes a member of a realm, in any way but an import, has its
/// enabled default actions demanded in the same transaction.
#[async_trait]
pub trait RequiredActionStore: Send + Sync {
    /// What `org_id` changed, for [`RealmActions::new`], in no order.
    async fn realm_actions(&self, org_id: Uuid) -> Result<Vec<RealmAction>, Error>;

    /// Write `actions` of `org_id`, all or none, if what it changed is still
    /// `seen` ([`RequiredActionStore::realm_actions`]). Whether it was: with
    /// `false` nothing is written.
    async fn set_realm_actions(
        &self,
        org_id: Uuid,
        seen: &[RealmAction],
        actions: &[RealmAction],
    ) -> Result<bool, Error>;

    /// What is demanded of each of `users` in `org_id`, whether or not it is
    /// enabled. Without an entry, nothing is.
    async fn demanded(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, Vec<RequiredAction>>, Error>;

    /// What was demanded of `user_id` in every realm by
    /// [`RequiredActionStore::change_demanded`] or on creating them, and not
    /// by a realm's defaults alone.
    async fn demanded_by_someone(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<(Uuid, RequiredAction)>, Error>;

    /// Demand `add` of a member and lift `lift`, all or none; not found for
    /// someone who is not a member. Returns those of `add` that were not
    /// demanded before.
    async fn change_demanded(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        add: &[RequiredAction],
        lift: &[RequiredAction],
    ) -> Result<Vec<RequiredAction>, Error>;

    /// The user did `action` in `org_id`; whether it was demanded there. What
    /// other organizations demand stays.
    async fn completed(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        action: RequiredAction,
    ) -> Result<bool, Error>;

    /// The address each of `users` proved in `org_id`, for one that is not
    /// their account's own, whose mark the account keeps
    /// ([`crate::storage::OidcStore::verify_email`]). Without an entry, none.
    async fn verified_emails(
        &self,
        org_id: Uuid,
        users: &[Uuid],
    ) -> Result<HashMap<Uuid, String>, Error>;

    /// Keep `address` as the one the member proved in `org_id`, in place of
    /// any before it; `None`: no address. Whether they are a member. It goes
    /// with the membership.
    async fn set_verified_email(
        &self,
        org_id: Uuid,
        user_id: Uuid,
        address: Option<&str>,
    ) -> Result<bool, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use RequiredAction::*;

    #[test]
    fn aliases_are_keycloaks_and_exact() {
        for action in RequiredAction::ALL {
            assert_eq!(RequiredAction::parse(action.alias()), Some(action));
        }
        assert_eq!(RequiredAction::parse("update_password"), None);
        assert_eq!(RequiredAction::parse("DELETE_ACCOUNT"), None);
    }

    fn order(actions: &RealmActions) -> Vec<RequiredAction> {
        actions.iter().map(|own| own.action).collect()
    }

    #[test]
    fn a_new_realm_asks_in_keycloaks_order_what_is_enabled() {
        let realm = RealmActions::new(Vec::new());
        assert_eq!(
            realm.asked(&RequiredAction::ALL),
            [
                UpdateProfile,
                VerifyEmail,
                UpdateEmail,
                ConfigureTotp,
                UpdatePassword,
                WebAuthnRegister
            ]
        );
        let terms = RealmAction {
            enabled: true,
            ..RealmAction::initial(TermsAndConditions)
        };
        let realm = RealmActions::new(vec![terms]);
        assert_eq!(
            realm.asked(&[UpdatePassword, TermsAndConditions]),
            [TermsAndConditions, UpdatePassword]
        );
    }

    #[test]
    fn an_action_moves_one_place_even_among_equal_priorities() {
        let equal: Vec<RealmAction> = RequiredAction::ALL
            .into_iter()
            .map(|action| RealmAction {
                priority: 7,
                ..RealmAction::initial(action)
            })
            .collect();
        for changed in [Vec::new(), equal] {
            let realm = RealmActions::new(changed);
            let before = order(&realm);
            assert!(realm.moved(before[0], true).is_empty());
            assert!(realm.moved(before[before.len() - 1], false).is_empty());
            let mut stored: Vec<RealmAction> = realm.iter().cloned().collect();
            for own in realm.moved(before[3], true) {
                *stored.iter_mut().find(|s| s.action == own.action).unwrap() = own.clone();
            }
            let mut wanted = before.clone();
            wanted.swap(2, 3);
            let after = RealmActions::new(stored);
            assert_eq!(order(&after), wanted);
            for own in after.iter() {
                assert_eq!(own.name, realm.get(own.action).name);
            }
        }
    }
}
