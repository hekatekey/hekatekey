//! Users and the service accounts of clients.

use super::*;
use crate::keycloak_import::{
    password_hash_from_keycloak, totp_secret_from_keycloak, uuid_of, CredentialExport,
};
use crate::keycloak_representation::user;
use crate::oauth_client::GRANT_CLIENT_CREDENTIALS;
use crate::role::Role;
use crate::scim::precis::user_name_key;

/// Attributes, as `user::attributes` leaves them.
pub(super) fn lists(attributes: &Value) -> BTreeMap<String, Vec<String>> {
    serde_json::from_value(attributes.clone()).unwrap_or_default()
}

/// What a user signs in with.
#[derive(Default)]
struct Credentials {
    password: Option<Zeroizing<String>>,
    password_hash: Option<String>,
    totp_secret_base32: Option<Zeroizing<String>>,
}

const KNOWN: [&str; 20] = [
    "id",
    "username",
    "email",
    "emailVerified",
    "enabled",
    "firstName",
    "lastName",
    "attributes",
    "credentials",
    "realmRoles",
    "clientRoles",
    "groups",
    "serviceAccountClientId",
    // Computed by Keycloak.
    "self",
    "origin",
    "totp",
    "disableableCredentialTypes",
    "access",
    "userProfileMetadata",
    "notBefore",
];

/// Reported: when they were made. `notBefore` is stored on the user.
const DROPPED: [&str; 1] = ["createdTimestamp"];

impl Reader<'_> {
    pub(super) fn users(&mut self) {
        let mut names = BTreeSet::new();
        let mut emails = BTreeSet::new();
        let accounts: BTreeSet<String> = self
            .accounts
            .iter()
            .map(|client| service_account_username(client))
            .collect();
        for body in self.list(self.body, "users") {
            let service_account = string(body, "serviceAccountClientId");
            let name = match service_account {
                None if self.rules.email_as_username => "email",
                _ => "username",
            };
            let username = string(body, name).unwrap_or_default();
            let username = username.trim().to_lowercase();
            let Some(key) = user_name_key(&username) else {
                self.refused.invalid("users", "User name is missing");
                continue;
            };
            let subject = format!("users {username}");
            let class = "UserRepresentation";
            self.fields(Of::User, class, &subject, body, &KNOWN, &DROPPED);
            let reserved = service_account.is_none() && accounts.contains(&username);
            if !names.insert(key) || reserved {
                self.refused
                    .conflict(&subject, "another user has this username");
                continue;
            }
            if let Some(client) = service_account {
                self.service_account(&subject, client, &username, body);
                continue;
            }
            let given = string(body, "email")
                .map(str::trim)
                .filter(|email| !email.is_empty());
            let email = match given.map(user::email).transpose() {
                Ok(email) => email,
                Err(refusal) => {
                    self.refused.refusal(&subject, &refusal);
                    None
                }
            };
            if email
                .as_ref()
                .is_some_and(|email| !emails.insert(email.clone()))
            {
                self.refused
                    .conflict(&subject, "another user has this email");
            }
            self.user(&subject, username, email, body);
        }
    }

    fn user(
        &mut self,
        subject: &str,
        username: String,
        email: Option<String>,
        body: &Map<String, Value>,
    ) {
        let credentials = self.credentials(subject, body);
        let mapped = self.mapped(subject, body, "realmRoles", "clientRoles", true);
        let id = self.account_id(body);
        let name = |field: &str| {
            let name = string(body, field).filter(|name| !name.is_empty());
            name.map(str::to_string)
        };
        let (first_name, last_name) = (name("firstName"), name("lastName"));
        let both: Vec<&str> = [&first_name, &last_name]
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        let user = PlannedUser {
            keycloak_id: id,
            username,
            email_verified: flag(body, "emailVerified") == Some(true) && email.is_some(),
            email,
            // Keycloak's `UserRepresentation.enabled`, false unless given.
            enabled: flag(body, "enabled") == Some(true),
            display_name: (!both.is_empty()).then(|| both.join(" ")),
            first_name,
            last_name,
            attributes: self.attributes(subject, body),
            realm_roles: mapped.realm,
            client_roles: mapped.client,
            groups: self.groups_of(subject, body),
            role: Role::Member,
            password_hash: credentials.password_hash,
            totp_secret_base32: credentials.totp_secret_base32,
            directory: None,
            required_actions: Vec::new(),
            not_before: self.not_before(subject, body),
        };
        self.contents.users.push(NewUser {
            user,
            password: credentials.password,
        });
    }

    /// Keycloak's id, kept when it is a UUID.
    fn account_id(&mut self, body: &Map<String, Value>) -> Option<String> {
        let given = string(body, "id")?;
        if uuid_of(Some(given)).is_some() {
            return Some(given.to_string());
        }
        self.left_out("users.id (not a UUID of Keycloak's: a new one is made)");
        None
    }

    /// `None` when the field is absent: an existing clock stays. `Some(0)`
    /// clears it. Anything outside `0..=i32::MAX` refuses the user.
    fn not_before(&mut self, subject: &str, body: &Map<String, Value>) -> Option<i64> {
        match body.get("notBefore") {
            None | Some(Value::Null) => None,
            Some(value) => match value.as_i64() {
                Some(seconds) if (0..=i64::from(i32::MAX)).contains(&seconds) => Some(seconds),
                _ => {
                    self.refused.invalid(
                        subject,
                        "notBefore: seconds since the epoch, or 0 for no limit",
                    );
                    None
                }
            },
        }
    }

    fn attributes(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
    ) -> BTreeMap<String, Vec<String>> {
        let given = body.get("attributes").filter(|value| !value.is_null());
        match given.map(user::attributes).transpose() {
            Ok(attributes) => attributes.as_ref().map(lists).unwrap_or_default(),
            Err(refusal) => {
                self.refused.refusal(subject, &refusal);
                BTreeMap::new()
            }
        }
    }

    fn groups_of(&mut self, subject: &str, body: &Map<String, Value>) -> Vec<String> {
        let mut groups = Vec::new();
        for given in self.names(subject, body, "groups") {
            let path = format!("/{}", given.trim_start_matches('/'));
            if self.groups.contains(&path) {
                groups.push(path);
            } else {
                let message = format!("no group {path} in the representation");
                self.refused.invalid(subject, &message);
            }
        }
        groups
    }

    fn credentials(&mut self, subject: &str, body: &Map<String, Value>) -> Credentials {
        const KNOWN: [&str; 8] = [
            "id",
            "type",
            "createdDate",
            "secretData",
            "credentialData",
            "priority",
            "value",
            "temporary",
        ];
        // Fields of the form `hashedSaltedValue` belongs to.
        const DROPPED: [&str; 10] = [
            "device",
            "salt",
            "hashIterations",
            "counter",
            "algorithm",
            "digits",
            "period",
            "config",
            "federationLink",
            "userLabel",
        ];
        let mut own = Credentials::default();
        let mut given: Vec<_> = self.list(body, "credentials");
        given.sort_by_key(|credential| credential.get("priority").and_then(Value::as_i64));
        for credential in given {
            let class = "CredentialRepresentation";
            let (of, known) = (Of::Credential, &KNOWN);
            self.fields(of, class, subject, credential, known, &DROPPED);
            let text = |name: &str| string(credential, name).filter(|text| !text.is_empty());
            let kind = text("type").unwrap_or("password");
            let clear = text("value").map(|value| Zeroizing::new(value.to_string()));
            let hashed = || CredentialExport {
                kind: kind.to_string(),
                secret_data: text("secretData").map(str::to_string),
                credential_data: text("credentialData").map(str::to_string),
                priority: None,
            };
            match kind {
                "password" if own.password.is_some() || own.password_hash.is_some() => {
                    self.refused.invalid(subject, "more than one password");
                }
                "password" if clear.is_some() => own.password = clear,
                "password" => match password_hash_from_keycloak(&hashed()) {
                    Ok(hash) => own.password_hash = Some(hash),
                    // What it says quotes the credential.
                    Err(_) => {
                        let message = "a password hash that cannot be verified here";
                        self.refused.unsupported(subject, message);
                    }
                },
                "otp" if own.totp_secret_base32.is_some() => {
                    self.refused
                        .unsupported(subject, "more than one OTP device");
                }
                "otp" => match totp_secret_from_keycloak(&hashed()) {
                    Ok(secret) => own.totp_secret_base32 = Some(secret),
                    Err(_) => {
                        let message = "an OTP credential other than TOTP, SHA-1, 6 digits, 30 s";
                        self.refused.unsupported(subject, message);
                    }
                },
                _ => {
                    let message = "credentials other than password and otp";
                    self.refused.unsupported(subject, message);
                }
            }
        }
        own
    }

    fn service_account(
        &mut self,
        subject: &str,
        client: &str,
        username: &str,
        body: &Map<String, Value>,
    ) {
        let known = self.accounts.contains(client);
        if !known || username != service_account_username(client) {
            let message = "not the service account of a client with serviceAccountsEnabled";
            return self.refused.invalid(subject, message);
        }
        let credentials = body.get("credentials").is_some_and(not_supported::holds);
        if credentials || string(body, "email").is_some_and(|email| !email.is_empty()) {
            let message = "an email or credentials of a service account";
            self.refused.unsupported(subject, message);
        }
        let mapped = self.mapped(subject, body, "realmRoles", "clientRoles", true);
        let account = PlannedServiceAccount {
            client: client.to_string(),
            keycloak_id: self.account_id(body),
            enabled: flag(body, "enabled") == Some(true),
            first_name: string(body, "firstName").map(str::to_string),
            last_name: string(body, "lastName").map(str::to_string),
            attributes: self.attributes(subject, body),
            realm_roles: mapped.realm,
            client_roles: mapped.client,
            groups: self.groups_of(subject, body),
        };
        self.contents.service_accounts.push(account);
    }
}

pub(super) fn has_service_account(client: &ClientParts) -> bool {
    let grants = client.metadata.get("grant_types");
    let mut grants = grants.and_then(Value::as_array).into_iter().flatten();
    grants.any(|grant| grant == GRANT_CLIENT_CREDENTIALS)
}
