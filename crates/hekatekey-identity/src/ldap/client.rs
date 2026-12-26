//! The port to a directory server.

use std::collections::BTreeMap;

use async_trait::async_trait;

use super::config::Directory;
use super::filter::Filter;

/// An entry, or as much of it as was asked for.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    /// As the server wrote it.
    pub dn: String,
    /// By lowercase name, without options.
    pub attributes: BTreeMap<String, Vec<Vec<u8>>>,
}

impl Entry {
    pub fn values(&self, attribute: &str) -> &[Vec<u8>] {
        self.attributes
            .get(&attribute.to_ascii_lowercase())
            .map_or(&[], Vec::as_slice)
    }

    /// Its values that are text.
    pub fn texts(&self, attribute: &str) -> impl Iterator<Item = &str> {
        self.values(attribute)
            .iter()
            .filter_map(|value| std::str::from_utf8(value).ok())
    }

    pub fn text(&self, attribute: &str) -> Option<&str> {
        self.texts(attribute)
            .map(str::trim)
            .find(|value| !value.is_empty())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Base,
    OneLevel,
    Subtree,
}

#[derive(Debug, Clone)]
pub struct Search {
    pub base: String,
    pub scope: Scope,
    pub filter: Filter,
    pub attributes: Vec<String>,
    /// More entries than this are [`DirectoryError::TooMany`].
    pub limit: usize,
}

/// What a server said about a password.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bind {
    Accepted,
    /// The password is right, and must be changed (Active Directory).
    MustChange,
    Refused,
    /// Refused because the account is disabled, locked or expired.
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Add(String, Vec<Vec<u8>>),
    /// No value: the whole attribute.
    Delete(String, Vec<Vec<u8>>),
    Replace(String, Vec<Vec<u8>>),
}

/// Why a directory gave no answer. The texts hold no secret and no value a
/// person typed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DirectoryError {
    #[error("the directory's address is not one this server connects to")]
    ForbiddenAddress,
    #[error("unencrypted LDAP is not allowed: use ldaps:// or StartTLS")]
    Plaintext,
    #[error("the directory's host name does not resolve")]
    UnknownHost,
    #[error("could not connect to the directory")]
    Connect,
    #[error("the TLS connection to the directory failed: {0}")]
    Tls(String),
    #[error("the directory did not answer in time")]
    Timeout,
    #[error("the directory refused the bind credential")]
    Credential,
    #[error("the bind DN is not a distinguished name")]
    InvalidBindDn,
    #[error("the directory answered {code}: {message}")]
    Result { code: u32, message: String },
    #[error("the directory's answer is not valid LDAP")]
    Protocol,
    #[error("the directory's answer is too large")]
    TooLarge,
    #[error("the directory returned more entries than the limit")]
    TooMany,
    /// A change was sent and its answer lost: it may have been made.
    #[error("the directory did not confirm the change")]
    Unconfirmed,
}

impl DirectoryError {
    /// The code Keycloak answers with (`LDAPServerCapabilitiesManager.java`).
    pub fn code(&self) -> &'static str {
        match self {
            DirectoryError::UnknownHost => "UnknownHost",
            DirectoryError::Tls(_) => "SSLHandshakeFailed",
            DirectoryError::Credential => "AuthenticationFailure",
            DirectoryError::InvalidBindDn => "InvalidBindDN",
            DirectoryError::ForbiddenAddress
            | DirectoryError::Plaintext
            | DirectoryError::Connect => "ConnectionFailed",
            DirectoryError::Timeout
            | DirectoryError::Protocol
            | DirectoryError::TooLarge
            | DirectoryError::Unconfirmed => "CommunicationError",
            DirectoryError::Result { .. } | DirectoryError::TooMany => "NamingError",
        }
    }
}

/// The rest of a paged search. It holds a connection: some servers only
/// know their cookie there.
#[async_trait]
pub trait Pages: Send {
    /// The next entries, `None` after the last.
    async fn next(&mut self) -> Result<Option<Vec<Entry>>, DirectoryError>;
}

/// A directory server, spoken to as the directory's bind DN except where a
/// method says otherwise. Referrals are never followed: an answer that is
/// one is an error, a reference among the results is skipped.
#[async_trait]
pub trait DirectoryClient: Send + Sync {
    /// Entries page by page, up to `search.limit`.
    async fn pages(
        &self,
        directory: &Directory,
        search: &Search,
    ) -> Result<Box<dyn Pages>, DirectoryError>;

    /// Every entry found, `search.limit` at most.
    async fn search(
        &self,
        directory: &Directory,
        search: &Search,
    ) -> Result<Vec<Entry>, DirectoryError>;

    /// Bind as `dn`, on a connection used for nothing else. An empty
    /// password is refused without asking: a server takes it for an
    /// anonymous bind and accepts it (RFC 4513 §5.1.2).
    async fn bind(
        &self,
        directory: &Directory,
        dn: &str,
        password: &str,
    ) -> Result<Bind, DirectoryError>;

    /// Change an entry. [`DirectoryError::Unconfirmed`] when nobody can say
    /// whether it was; after any other error it was not.
    async fn modify(
        &self,
        directory: &Directory,
        dn: &str,
        changes: &[Change],
    ) -> Result<(), DirectoryError>;

    /// The password modify operation (RFC 3062).
    async fn set_password(
        &self,
        directory: &Directory,
        dn: &str,
        password: &str,
    ) -> Result<(), DirectoryError>;

    /// Open a connection, and bind if `authenticate`.
    async fn test(&self, directory: &Directory, authenticate: bool) -> Result<(), DirectoryError>;
}

/// What Active Directory says in a refused bind:
/// `80090308: LdapErr: DSID-..., comment: AcceptSecurityContext error, data 532, v4563`.
pub fn bind_refusal(message: &str) -> Bind {
    let data = message
        .split_once("AcceptSecurityContext error, data ")
        .map(|(_, rest)| {
            rest.split(|c: char| !c.is_ascii_hexdigit())
                .next()
                .unwrap_or_default()
        });
    match data {
        // Password expired; must be changed at the next sign-in. Only said
        // when the password is right.
        Some("532" | "773") => Bind::MustChange,
        // Not now, not here, disabled, expired, locked.
        Some("530" | "531" | "533" | "701" | "775") => Bind::Closed,
        _ => Bind::Refused,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn active_directory_says_why_it_refuses() {
        let message = |data: &str| {
            format!("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data {data}, v3839")
        };
        assert_eq!(bind_refusal(&message("52e")), Bind::Refused);
        assert_eq!(bind_refusal(&message("773")), Bind::MustChange);
        assert_eq!(bind_refusal(&message("533")), Bind::Closed);
        assert_eq!(bind_refusal("Invalid credentials, data 773"), Bind::Refused);
    }
}
