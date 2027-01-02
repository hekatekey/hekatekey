//! Users and the service accounts of clients.

use super::*;
use crate::keycloak_import::{
    otp_from_keycloak, password_hash_from_keycloak, uuid_of, CredentialExport, PlannedConsent,
    PlannedFederatedIdentity,
};
use crate::keycloak_representation::user;
use crate::keycloak_second_factors::{
    passkey_from_keycloak, recovery_codes_from_keycloak, ImportedPasskey, MAX_IMPORTED_PASSKEYS,
    RECOVERY_CODES, WEBAUTHN, WEBAUTHN_PASSWORDLESS,
};
use crate::oauth_client::GRANT_CLIENT_CREDENTIALS;
use crate::otp::{ImportedOtp, MAX_OTP_DEVICES};
use crate::required_actions::{RealmActions, RequiredAction};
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
    temporary_password: bool,
    otp: Vec<ImportedOtp>,
    passkeys: Vec<ImportedPasskey>,
    recovery_code_hashes: Option<Vec<String>>,
}

const KNOWN: [&str; 23] = [
    "id",
    "username",
    "email",
    "emailVerified",
    "enabled",
    "firstName",
    "lastName",
    "attributes",
    "credentials",
    "requiredActions",
    "federatedIdentities",
    "clientConsents",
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

/// Maximum length for an external federated identity `userId` or `userName`.
const MAX_EXTERNAL_FIELD_LEN: usize = 512;

/// Reported: when they were made. `notBefore` is stored on the user.
const DROPPED: [&str; 1] = ["createdTimestamp"];

impl Reader<'_> {
    pub(super) fn users(&mut self) {
        let mut names = BTreeSet::new();
        let mut emails = BTreeSet::new();
        let mut federated_keys: BTreeSet<(String, String)> = BTreeSet::new();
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
            self.user(&subject, username, email, body, &mut federated_keys);
        }
    }

    fn user(
        &mut self,
        subject: &str,
        username: String,
        email: Option<String>,
        body: &Map<String, Value>,
        federated_keys: &mut BTreeSet<(String, String)>,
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
        let required_actions = self.required_actions(
            subject,
            body,
            email.is_some(),
            credentials.temporary_password,
        );
        let federated_identities = self.federated_identities(subject, body, federated_keys);
        let consents = self.client_consents(subject, body);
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
            otp: credentials.otp,
            passkeys: credentials.passkeys,
            recovery_code_hashes: credentials.recovery_code_hashes.unwrap_or_default(),
            directory: None,
            required_actions,
            federated_identities,
            consents,
            not_before: self.not_before(subject, body),
        };
        self.contents.users.push(NewUser {
            user,
            password: credentials.password,
        });
    }

    fn required_actions(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
        has_email: bool,
        temporary_password: bool,
    ) -> Vec<RequiredAction> {
        let mut aliases = match user::required_actions(body) {
            Ok(Some(aliases)) => aliases,
            Ok(None) => Vec::new(),
            Err(refusal) => {
                self.refused.refusal(subject, &refusal);
                Vec::new()
            }
        };
        if temporary_password {
            aliases.push(RequiredAction::UpdatePassword.alias().to_string());
        }
        if aliases.is_empty() {
            return Vec::new();
        }
        let actions = RealmActions::new(Vec::new());
        let demanded = match user::demandable(&actions, &aliases, &[]) {
            Ok(demanded) => demanded,
            Err(refusal) => {
                self.refused.refusal(subject, &refusal);
                return Vec::new();
            }
        };
        if !has_email
            && !demanded.contains(&RequiredAction::UpdateProfile)
            && demanded.contains(&RequiredAction::VerifyEmail)
        {
            self.refused
                .invalid(subject, "VERIFY_EMAIL: the user has no email");
        }
        demanded
    }

    fn federated_identities(
        &mut self,
        subject: &str,
        body: &Map<String, Value>,
        seen_global: &mut BTreeSet<(String, String)>,
    ) -> Vec<PlannedFederatedIdentity> {
        let mut links = Vec::new();
        let mut seen_providers = BTreeSet::new();
        for link in self.list(body, "federatedIdentities") {
            let alias = string(link, "identityProvider")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(alias) = alias else {
                self.refused
                    .invalid(subject, "federatedIdentities: identityProvider is required");
                continue;
            };
            let alias_lower = alias.to_lowercase();
            if !self.providers.contains(&alias_lower) {
                self.refused.invalid(
                    subject,
                    "federatedIdentities: no such identity provider in the realm",
                );
                continue;
            }
            if !seen_providers.insert(alias_lower.clone()) {
                self.refused.conflict(
                    subject,
                    "federatedIdentities: linked twice to the same identity provider",
                );
                continue;
            }
            let ext_id = string(link, "userId").filter(|s| !s.trim().is_empty());
            let Some(ext_id) = ext_id else {
                self.refused
                    .invalid(subject, "federatedIdentities: userId is required");
                continue;
            };
            if ext_id.len() > MAX_EXTERNAL_FIELD_LEN || ext_id.chars().any(char::is_control) {
                self.refused
                    .invalid(subject, "federatedIdentities: userId is invalid");
                continue;
            }
            let ext_name = match link.get("userName") {
                None | Some(Value::Null) => None,
                Some(Value::String(text)) if text.trim().is_empty() => None,
                Some(Value::String(text)) => {
                    if text.len() > MAX_EXTERNAL_FIELD_LEN || text.chars().any(char::is_control) {
                        self.refused
                            .invalid(subject, "federatedIdentities: userName is invalid");
                        continue;
                    }
                    Some(text.clone())
                }
                Some(_) => {
                    self.refused
                        .invalid(subject, "federatedIdentities: userName must be a string");
                    continue;
                }
            };
            if !seen_global.insert((alias_lower, ext_id.to_string())) {
                self.refused.conflict(
                    subject,
                    "federatedIdentities: another user has this federated identity",
                );
                continue;
            }
            links.push(PlannedFederatedIdentity {
                identity_provider: alias.to_string(),
                user_id: ext_id.to_string(),
                user_name: ext_name,
            });
        }
        links
    }

    fn client_consents(&mut self, subject: &str, body: &Map<String, Value>) -> Vec<PlannedConsent> {
        const MAX_CONSENTS_PER_USER: usize = 128;
        const MAX_SCOPES_PER_CONSENT: usize = 64;

        let mut consents = Vec::new();
        let mut seen_clients = BTreeSet::new();
        let items = self.list(body, "clientConsents");
        if items.len() > MAX_CONSENTS_PER_USER {
            self.refused.invalid(
                subject,
                &format!("clientConsents: at most {MAX_CONSENTS_PER_USER} consents per user"),
            );
            return Vec::new();
        }
        for item in items {
            let client_id = string(item, "clientId")
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(client_id) = client_id else {
                self.refused
                    .invalid(subject, "clientConsents: clientId is required");
                continue;
            };
            if !self.oidc_clients.contains(client_id) {
                self.refused.invalid(
                    subject,
                    "clientConsents: no such OpenID Connect client in the realm",
                );
                continue;
            }
            if !seen_clients.insert(client_id.to_string()) {
                self.refused.conflict(
                    subject,
                    "clientConsents: duplicate consent entry for the same client",
                );
                continue;
            }
            let raw_scopes = match item.get("grantedClientScopes") {
                Some(Value::Array(arr)) if arr.iter().all(Value::is_string) => arr,
                None | Some(Value::Null) => {
                    self.refused.invalid(
                        subject,
                        "clientConsents: grantedClientScopes must be a non-empty list of scope names",
                    );
                    continue;
                }
                Some(_) => {
                    self.refused.invalid(
                        subject,
                        "clientConsents: grantedClientScopes must be a list of strings",
                    );
                    continue;
                }
            };
            let mut scopes = Vec::new();
            for val in raw_scopes {
                let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    self.refused
                        .invalid(subject, "clientConsents: empty scope name");
                    continue;
                };
                if s.len() > 255 || s.chars().any(|c| c.is_whitespace() || c.is_control()) {
                    self.refused
                        .invalid(subject, "clientConsents: invalid scope name");
                    continue;
                }
                if !scopes.iter().any(|existing| existing == s) {
                    if scopes.len() >= MAX_SCOPES_PER_CONSENT {
                        self.refused.invalid(
                            subject,
                            &format!(
                                "clientConsents: at most {MAX_SCOPES_PER_CONSENT} scopes per consent"
                            ),
                        );
                        break;
                    }
                    scopes.push(s.to_string());
                }
            }
            if scopes.is_empty() {
                self.refused.invalid(
                    subject,
                    "clientConsents: grantedClientScopes must not be empty",
                );
                continue;
            }
            consents.push(PlannedConsent {
                client_id: client_id.to_string(),
                scopes,
            });
        }
        consents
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
        const KNOWN: [&str; 9] = [
            "id",
            "type",
            "userLabel",
            "createdDate",
            "secretData",
            "credentialData",
            "priority",
            "value",
            "temporary",
        ];
        // Fields of the form `hashedSaltedValue` belongs to.
        const DROPPED: [&str; 9] = [
            "device",
            "salt",
            "hashIterations",
            "counter",
            "algorithm",
            "digits",
            "period",
            "config",
            "federationLink",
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
            let temporary = flag(credential, "temporary") == Some(true);
            let hashed = || CredentialExport {
                kind: kind.to_string(),
                secret_data: text("secretData").map(str::to_string),
                credential_data: text("credentialData").map(str::to_string),
                user_label: text("userLabel").map(str::to_string),
                created_date: credential.get("createdDate").and_then(Value::as_i64),
                priority: None,
                temporary: Some(temporary),
            };
            match kind {
                "password" if own.password.is_some() || own.password_hash.is_some() => {
                    self.refused.invalid(subject, "more than one password");
                }
                "password" if clear.is_some() => {
                    own.password = clear;
                    own.temporary_password = temporary;
                }
                "password" => match password_hash_from_keycloak(&hashed()) {
                    Ok(hash) => {
                        own.password_hash = Some(hash);
                        own.temporary_password = temporary;
                    }
                    // What it says quotes the credential.
                    Err(_) => {
                        let message = "a password hash that cannot be verified here";
                        self.refused.unsupported(subject, message);
                    }
                },
                "otp" if own.otp.len() == MAX_OTP_DEVICES => {
                    let message = format!("more than {MAX_OTP_DEVICES} OTP devices");
                    self.refused.invalid(subject, &message);
                }
                "otp" => match otp_from_keycloak(&hashed()) {
                    Ok(device) => own.otp.push(device),
                    Err(_) => {
                        let message = "an OTP credential that cannot be verified here";
                        self.refused.unsupported(subject, message);
                    }
                },
                WEBAUTHN | WEBAUTHN_PASSWORDLESS => match passkey_from_keycloak(&hashed()) {
                    Ok(passkey) => self.passkey(subject, passkey, &mut own.passkeys),
                    Err(_) => {
                        let message = "a passkey that cannot be verified here";
                        self.refused.unsupported(subject, message);
                    }
                },
                RECOVERY_CODES if own.recovery_code_hashes.is_some() => {
                    let message = "more than one set of recovery codes";
                    self.refused.invalid(subject, message);
                }
                RECOVERY_CODES => match recovery_codes_from_keycloak(&hashed()) {
                    Ok(hashes) => own.recovery_code_hashes = Some(hashes),
                    Err(_) => {
                        let message = "recovery codes that cannot be verified here";
                        self.refused.unsupported(subject, message);
                    }
                },
                _ => {
                    let message =
                        "credentials other than password, otp, passkeys and recovery codes";
                    self.refused.unsupported(subject, message);
                }
            }
        }
        let alone = own.otp.is_empty() && own.passkeys.is_empty();
        if alone
            && own
                .recovery_code_hashes
                .as_ref()
                .is_some_and(|codes| !codes.is_empty())
        {
            let message = "recovery codes without an OTP device or a passkey";
            self.refused.unsupported(subject, message);
        }
        own
    }

    /// Add `passkey` to a user's `own`: it is one user's, and once.
    fn passkey(&mut self, subject: &str, passkey: ImportedPasskey, own: &mut Vec<ImportedPasskey>) {
        if own.len() == MAX_IMPORTED_PASSKEYS {
            let message = format!("more than {MAX_IMPORTED_PASSKEYS} passkeys");
            self.refused.invalid(subject, &message);
        } else if self.passkeys.insert(passkey.credential_id.clone()) {
            own.push(passkey);
        } else {
            self.refused
                .conflict(subject, "a passkey is in the representation twice");
        }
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
        let federated = body
            .get("federatedIdentities")
            .is_some_and(not_supported::holds);
        let actions = body
            .get("requiredActions")
            .is_some_and(not_supported::holds);
        if credentials
            || federated
            || actions
            || string(body, "email").is_some_and(|email| !email.is_empty())
        {
            let message = "an email, credentials, required actions or federated identities of a service account";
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
