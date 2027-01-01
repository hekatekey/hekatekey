//! The directory client: a bounded pool of connections per directory, over
//! [`Connection`].

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use hekatekey_identity::ldap::client::{
    bind_refusal, Bind, Change, DirectoryClient, DirectoryError, Entry, Pages, Search,
};
use hekatekey_identity::ldap::config::Directory;
use hekatekey_identity::ldap::dn::Dn;
use rasn_ldap::ResultCode;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use uuid::Uuid;

use super::connection::{Connection, Paging};
use crate::outbound::Outbound;

/// Connections to one directory at a time, users' binds included.
const MAX_CONNECTIONS: usize = 32;
/// Kept open between operations.
const MAX_IDLE: usize = 8;
/// Directories cut idle connections; this is before the usual limits.
const IDLE_FOR: Duration = Duration::from_secs(60);
/// After a directory could not be reached, further requests fail at once for
/// this long, instead of each waiting for the timeout.
const REST: Duration = Duration::from_secs(5);

struct Pool {
    permits: Arc<Semaphore>,
    /// Bound as the directory's own account, and which revision of its
    /// settings opened them.
    idle: Vec<(Uuid, Instant, Connection)>,
    down: Option<(Uuid, Instant, DirectoryError)>,
}

impl Default for Pool {
    fn default() -> Self {
        Pool {
            permits: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            idle: Vec::new(),
            down: None,
        }
    }
}

type Pools = Arc<Mutex<HashMap<(Uuid, String), Pool>>>;

#[derive(Clone)]
pub(crate) struct LdapClient {
    outbound: Arc<Outbound>,
    pools: Pools,
}

/// Runs an LDAP network operation on a fresh Tokio task so deep HTTP/OAuth
/// handler call stacks do not overflow a worker stack during PQ TLS 1.3 or
/// ASN.1 I/O in debug builds.
async fn spawn_ldap<T: Send + 'static>(
    fut: impl std::future::Future<Output = Result<T, DirectoryError>> + Send + 'static,
) -> Result<T, DirectoryError> {
    tokio::spawn(fut)
        .await
        .map_err(|_| DirectoryError::Connect)?
}

/// A bound connection, and the right to have it open.
struct Lease {
    connection: Connection,
    _permit: OwnedSemaphorePermit,
}

impl LdapClient {
    pub(crate) fn new(outbound: Arc<Outbound>) -> Self {
        LdapClient {
            outbound,
            pools: Pools::default(),
        }
    }

    fn with_pool<T>(&self, directory: &Directory, use_it: impl FnOnce(&mut Pool) -> T) -> T {
        with_pool(
            &self.pools,
            (directory.org_id, directory.id.clone()),
            use_it,
        )
    }

    async fn permit(&self, directory: &Directory) -> Result<OwnedSemaphorePermit, DirectoryError> {
        let permits = self.with_pool(directory, |pool| match &pool.down {
            Some((revision, until, error))
                if *revision == directory.revision && *until > Instant::now() =>
            {
                Err(error.clone())
            }
            _ => Ok(pool.permits.clone()),
        })?;
        tokio::time::timeout(
            directory.connection.connect_timeout,
            permits.acquire_owned(),
        )
        .await
        .map_err(|_| DirectoryError::Timeout)?
        .map_err(|_| DirectoryError::Connect)
    }

    async fn open(&self, directory: &Directory) -> Result<Connection, DirectoryError> {
        let opened = Connection::open(&self.outbound, &directory.connection).await;
        self.noted(directory, opened)
    }

    /// `result`, remembered if the directory was not there to give it.
    fn noted<T>(
        &self,
        directory: &Directory,
        result: Result<T, DirectoryError>,
    ) -> Result<T, DirectoryError> {
        if let Err(e) = &result {
            if !matches!(
                e,
                DirectoryError::Result { .. }
                    | DirectoryError::Credential
                    | DirectoryError::InvalidBindDn
            ) {
                self.with_pool(directory, |pool| {
                    pool.down = Some((directory.revision, Instant::now() + REST, e.clone()));
                });
            }
        }
        result
    }

    /// Bind as the directory's own account.
    async fn authenticate(
        directory: &Directory,
        connection: &mut Connection,
    ) -> Result<(), DirectoryError> {
        let Some(account) = &directory.connection.bind else {
            return Ok(());
        };
        if account.password.is_empty() {
            return Err(DirectoryError::Credential);
        }
        let (code, message) = connection.bind(&account.dn, &account.password).await?;
        match code {
            ResultCode::Success => Ok(()),
            ResultCode::InvalidDnSyntax => Err(DirectoryError::InvalidBindDn),
            ResultCode::InvalidCredentials
            | ResultCode::NoSuchObject
            | ResultCode::InappropriateAuthentication => Err(DirectoryError::Credential),
            code => Err(DirectoryError::Result {
                code: code as u32,
                message: message
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect(),
            }),
        }
    }

    /// A new connection, bound as the directory's own account.
    async fn fresh(&self, directory: &Directory) -> Result<Lease, DirectoryError> {
        let permit = self.permit(directory).await?;
        let mut connection = self.open(directory).await?;
        let bound = Self::authenticate(directory, &mut connection).await;
        self.noted(directory, bound)?;
        Ok(Lease {
            connection,
            _permit: permit,
        })
    }

    /// An idle connection, or a new one; whether it is an idle one.
    async fn lease(&self, directory: &Directory) -> Result<(Lease, bool), DirectoryError> {
        let idle = self.with_pool(directory, |pool| {
            let now = Instant::now();
            pool.idle.retain(|(revision, since, _)| {
                *revision == directory.revision && now - *since < IDLE_FOR
            });
            pool.idle.pop()
        });
        match idle {
            Some((_, _, connection)) => {
                let permit = self.permit(directory).await?;
                Ok((
                    Lease {
                        connection,
                        _permit: permit,
                    },
                    true,
                ))
            }
            None => Ok((self.fresh(directory).await?, false)),
        }
    }

    /// The first page of `search`. An idle connection the server has closed
    /// meanwhile is replaced, once.
    async fn start(
        &self,
        directory: &Directory,
        search: &Search,
        size: Option<usize>,
    ) -> Result<(Lease, Paging, Vec<Entry>), DirectoryError> {
        let (mut lease, reused) = self.lease(directory).await?;
        let mut paging = Paging::new(size);
        match lease.connection.page(search, &mut paging).await {
            Ok(entries) => Ok((lease, paging, entries)),
            Err(DirectoryError::Connect) if reused => {
                drop(lease);
                let mut lease = self.fresh(directory).await?;
                let mut paging = Paging::new(size);
                let entries = lease.connection.page(search, &mut paging).await?;
                Ok((lease, paging, entries))
            }
            Err(e) => Err(e),
        }
    }
}

/// The error of a change that was sent: only an answer says it was not made.
fn unconfirmed(error: DirectoryError) -> DirectoryError {
    match error {
        error @ DirectoryError::Result { .. } => error,
        _ => DirectoryError::Unconfirmed,
    }
}

fn with_pool<T>(pools: &Pools, key: (Uuid, String), use_it: impl FnOnce(&mut Pool) -> T) -> T {
    let mut pools = pools.lock().expect("directory pools");
    let result = use_it(pools.entry(key).or_default());
    // Directories nobody uses, some of them deleted.
    if pools.len() > 1000 {
        let now = Instant::now();
        pools.retain(|_, pool| {
            pool.idle.retain(|(_, since, _)| now - *since < IDLE_FOR);
            !pool.idle.is_empty() || pool.permits.available_permits() < MAX_CONNECTIONS
        });
    }
    result
}

/// Put a connection whose last answer was read whole back, or close it.
async fn give_back(pools: &Pools, directory: &Place, lease: Lease) {
    let left = with_pool(pools, directory.key.clone(), |pool| {
        if directory.pooled && pool.idle.len() < MAX_IDLE {
            pool.idle
                .push((directory.revision, Instant::now(), lease.connection));
            None
        } else {
            Some(lease.connection)
        }
    });
    if let Some(connection) = left {
        connection.close().await;
    }
}

/// Where a connection goes back to.
struct Place {
    key: (Uuid, String),
    revision: Uuid,
    pooled: bool,
}

impl From<&Directory> for Place {
    fn from(directory: &Directory) -> Self {
        Place {
            key: (directory.org_id, directory.id.clone()),
            revision: directory.revision,
            pooled: directory.connection.pooled,
        }
    }
}

struct RunningSearch {
    pools: Pools,
    place: Place,
    search: Search,
    paging: Paging,
    first: Option<Vec<Entry>>,
    lease: Option<Lease>,
}

#[async_trait]
impl Pages for RunningSearch {
    async fn next(&mut self) -> Result<Option<Vec<Entry>>, DirectoryError> {
        let entries = match self.first.take() {
            Some(entries) => entries,
            None if self.paging.is_over => {
                self.lease = None;
                return Err(DirectoryError::TooMany);
            }
            None => {
                let Some(lease) = self.lease.as_mut() else {
                    return Ok(None);
                };
                self.paging.bytes = 0;
                match lease.connection.page(&self.search, &mut self.paging).await {
                    Ok(entries) => entries,
                    Err(e) => {
                        // Not known what it would answer next.
                        self.lease = None;
                        return Err(e);
                    }
                }
            }
        };
        if self.paging.done {
            if let Some(lease) = self.lease.take() {
                give_back(&self.pools, &self.place, lease).await;
            }
        }
        Ok(Some(entries))
    }
}

#[async_trait]
impl DirectoryClient for LdapClient {
    async fn pages(
        &self,
        directory: &Directory,
        search: &Search,
    ) -> Result<Box<dyn Pages>, DirectoryError> {
        let client = self.clone();
        let directory = directory.clone();
        let search = search.clone();
        spawn_ldap(async move {
            let (lease, paging, first) = client
                .start(&directory, &search, directory.page_size)
                .await?;
            Ok(Box::new(RunningSearch {
                pools: client.pools.clone(),
                place: (&directory).into(),
                search,
                paging,
                first: Some(first),
                lease: Some(lease),
            }) as Box<dyn Pages>)
        })
        .await
    }

    async fn search(
        &self,
        directory: &Directory,
        search: &Search,
    ) -> Result<Vec<Entry>, DirectoryError> {
        let client = self.clone();
        let directory = directory.clone();
        let search = search.clone();
        spawn_ldap(async move {
            // Few entries need no pages.
            let size = directory.page_size.filter(|size| search.limit > *size);
            let (mut lease, mut paging, mut entries) =
                client.start(&directory, &search, size).await?;
            while !paging.done && !paging.is_over {
                entries.extend(lease.connection.page(&search, &mut paging).await?);
            }
            if paging.is_over {
                return Err(DirectoryError::TooMany);
            }
            give_back(&client.pools, &(&directory).into(), lease).await;
            Ok(entries)
        })
        .await
    }

    async fn bind(
        &self,
        directory: &Directory,
        dn: &str,
        password: &str,
    ) -> Result<Bind, DirectoryError> {
        // Without a password, or without a name, a bind is anonymous and
        // succeeds (RFC 4513 §5.1).
        if password.is_empty() || Dn::parse(dn).map_or(true, |dn| dn.is_empty()) {
            return Ok(Bind::Refused);
        }
        let client = self.clone();
        let directory = directory.clone();
        let dn = dn.to_string();
        let password = password.to_string();
        spawn_ldap(async move {
            let _permit = client.permit(&directory).await?;
            let mut connection = client.open(&directory).await?;
            let answer = connection.bind(&dn, &password).await;
            let (code, message) = client.noted(&directory, answer)?;
            connection.close().await;
            match code {
                ResultCode::Success => Ok(Bind::Accepted),
                ResultCode::InvalidCredentials => Ok(bind_refusal(&message)),
                ResultCode::NoSuchObject | ResultCode::InappropriateAuthentication => {
                    Ok(Bind::Refused)
                }
                // Locked or disabled, in most servers' words.
                ResultCode::ConstraintViolation | ResultCode::UnwillingToPerform => {
                    Ok(Bind::Closed)
                }
                code => Err(DirectoryError::Result {
                    code: code as u32,
                    message: message
                        .chars()
                        .filter(|c| !c.is_control())
                        .take(200)
                        .collect(),
                }),
            }
        })
        .await
    }

    async fn modify(
        &self,
        directory: &Directory,
        dn: &str,
        changes: &[Change],
    ) -> Result<(), DirectoryError> {
        let client = self.clone();
        let directory = directory.clone();
        let dn = dn.to_string();
        let changes = changes.to_vec();
        spawn_ldap(async move {
            // On a new connection: a change is not sent twice.
            let mut lease = client.fresh(&directory).await?;
            let result = lease.connection.modify(&dn, &changes).await;
            lease.connection.close().await;
            result.map_err(unconfirmed)
        })
        .await
    }

    async fn set_password(
        &self,
        directory: &Directory,
        dn: &str,
        password: &str,
    ) -> Result<(), DirectoryError> {
        let client = self.clone();
        let directory = directory.clone();
        let dn = dn.to_string();
        let password = password.to_string();
        spawn_ldap(async move {
            let mut lease = client.fresh(&directory).await?;
            let result = lease.connection.set_password(&dn, &password).await;
            lease.connection.close().await;
            result.map_err(unconfirmed)
        })
        .await
    }

    async fn test(&self, directory: &Directory, authenticate: bool) -> Result<(), DirectoryError> {
        let client = self.clone();
        let directory = directory.clone();
        spawn_ldap(async move {
            let mut connection = Connection::open(&client.outbound, &directory.connection).await?;
            let result = if authenticate {
                Self::authenticate(&directory, &mut connection).await
            } else {
                Ok(())
            };
            connection.close().await;
            result
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use hekatekey_identity::ldap::component::{Component, LDAP, STORAGE_PROVIDER};
    use hekatekey_identity::ssrf::PrivateHosts;
    use zeroize::Zeroizing;

    use super::*;
    use crate::outbound::OutboundConfig;
    use crate::testing::ldap::{Fault, Security, TestLdap, BIND_DN, BIND_PASSWORD, PEOPLE};

    fn client(server: &TestLdap) -> LdapClient {
        LdapClient::new(outbound(&server.ca_der, &["localhost"], false))
    }

    fn outbound(ca: &[u8], private_hosts: &[&str], plaintext: bool) -> Arc<Outbound> {
        let outbound = Outbound::new(OutboundConfig {
            trusted_cas: vec![ca.to_vec().into()],
            private_hosts: PrivateHosts::parse(private_hosts).unwrap(),
            allow_plaintext_ldap: plaintext,
            ..OutboundConfig::default()
        });
        Arc::new(outbound.unwrap())
    }

    fn directory(url: &str, settings: &[(&str, &str)]) -> Directory {
        let mut component = Component {
            id: "directory".into(),
            provider_id: LDAP.into(),
            provider_type: STORAGE_PROVIDER.into(),
            ..Component::default()
        };
        for (key, value) in [
            ("connectionUrl", url),
            ("bindDn", BIND_DN),
            ("editMode", "WRITABLE"),
            ("usersDn", PEOPLE),
        ]
        .iter()
        .chain(settings)
        {
            component.set(key, *value);
        }
        let password = Zeroizing::new(BIND_PASSWORD.to_string());
        Directory::new(
            Uuid::nil(),
            Uuid::new_v4(),
            &component,
            &[],
            Some(&password),
        )
        .unwrap()
    }

    fn ana() -> String {
        format!("uid=ana,{PEOPLE}")
    }

    #[tokio::test]
    async fn a_directory_is_reached_over_verified_tls_only() {
        for (security, settings) in [
            (Security::Tls, vec![]),
            (Security::StartTls, vec![("startTls", "true")]),
        ] {
            let server = TestLdap::start(security).await;
            let directory = directory(&server.url(), &settings);
            client(&server).test(&directory, true).await.unwrap();

            let elsewhere = TestLdap::start(security).await;
            let other_ca = LdapClient::new(outbound(&elsewhere.ca_der, &["localhost"], false));
            assert!(matches!(
                other_ca.test(&directory, true).await,
                Err(DirectoryError::Tls(_))
            ));
            let other_name = TestLdap::start_for(security, "ldap.example.org").await;
            assert!(matches!(
                client(&other_name)
                    .test(&self::directory(&other_name.url(), &settings), true)
                    .await,
                Err(DirectoryError::Tls(_))
            ));
            // The credential was never sent where the certificate is not.
            assert!(other_name.take_binds().is_empty());
            assert_eq!(server.take_binds().len(), 1);
        }
    }

    #[tokio::test]
    async fn a_connection_never_falls_back_to_plain_text() {
        let server = TestLdap::start(Security::StartTls).await;
        let starts_tls = directory(&server.url(), &[("startTls", "true")]);
        server.fault(Some(Fault::NoStartTls));
        assert!(matches!(
            client(&server).test(&starts_tls, true).await,
            Err(DirectoryError::Result { .. })
        ));
        // An answer slipped in before the encryption is not one after it.
        server.fault(Some(Fault::Injects));
        assert_eq!(
            client(&server).test(&starts_tls, true).await,
            Err(DirectoryError::Protocol)
        );
        assert!(server.take_binds().is_empty());

        let server = TestLdap::start(Security::Plain).await;
        let plain = directory(&server.url(), &[]);
        assert_eq!(
            client(&server).test(&plain, true).await,
            Err(DirectoryError::Plaintext)
        );
        assert_eq!(server.connections(), 0);
        let allowed = LdapClient::new(outbound(&server.ca_der, &["localhost"], true));
        allowed.test(&plain, true).await.unwrap();
    }

    #[tokio::test]
    async fn a_private_address_needs_the_operators_permission() {
        let server = TestLdap::start(Security::Tls).await;
        let client = LdapClient::new(outbound(&server.ca_der, &[], false));
        for url in [
            server.url(),
            format!("ldaps://127.0.0.1:{}", server.port),
            format!("ldaps://2130706433:{}", server.port),
            format!("ldaps://[::ffff:127.0.0.1]:{}", server.port),
        ] {
            assert_eq!(
                client.test(&directory(&url, &[]), false).await,
                Err(DirectoryError::ForbiddenAddress),
                "{url}"
            );
        }
        assert_eq!(server.connections(), 0);
    }

    #[tokio::test]
    async fn an_anonymous_bind_is_never_taken_for_a_sign_in() {
        let server = TestLdap::start(Security::Tls).await;
        server.add_person("ana", "right-password");
        let (client, directory) = (client(&server), directory(&server.url(), &[]));
        let bind = |dn: String, password: &'static str| {
            let (client, directory) = (&client, &directory);
            async move { client.bind(directory, &dn, password).await.unwrap() }
        };
        assert_eq!(bind(ana(), "").await, Bind::Refused);
        assert_eq!(bind(String::new(), "x").await, Bind::Refused);
        assert_eq!(server.connections(), 0, "refused without asking");

        assert_eq!(bind(ana(), "wrong").await, Bind::Refused);
        assert_eq!(bind(ana(), "right-password").await, Bind::Accepted);
        assert_eq!(
            bind(format!("uid=nobody,{PEOPLE}"), "x").await,
            Bind::Refused
        );
    }

    #[tokio::test]
    async fn active_directory_tells_disabled_from_wrong() {
        let server = TestLdap::start(Security::Tls).await.as_active_directory();
        server.add_person("ana", "right-password");
        let (client, directory) = (client(&server), directory(&server.url(), &[]));
        for (attribute, value, expected) in [
            ("pwdLastSet", "0", Bind::MustChange),
            ("userAccountControl", "514", Bind::Closed),
        ] {
            server.set(&ana(), attribute, &[value]);
            assert_eq!(
                client
                    .bind(&directory, &ana(), "right-password")
                    .await
                    .unwrap(),
                expected
            );
            assert_eq!(
                client.bind(&directory, &ana(), "wrong").await.unwrap(),
                Bind::Refused
            );
        }
    }

    #[tokio::test]
    async fn searches_are_paged_and_bounded() {
        let server = TestLdap::start(Security::Tls).await;
        for at in 0..25 {
            server.add_person(&format!("user{at}"), "x");
        }
        let client = client(&server);
        let directory = directory(&server.url(), &[("batchSizeForSync", "10")]);
        let mut pages = client
            .pages(&directory, &directory.everyone(None))
            .await
            .unwrap();
        let mut sizes = Vec::new();
        while let Some(page) = pages.next().await.unwrap() {
            sizes.push(page.len());
        }
        assert_eq!(sizes, [10, 10, 5]);
        assert_eq!(server.connections(), 1, "a cookie stays on its connection");

        let mut search = directory.everyone(None);
        search.limit = 24;
        assert_eq!(
            client.search(&directory, &search).await,
            Err(DirectoryError::TooMany)
        );
        search.limit = 25;
        assert_eq!(client.search(&directory, &search).await.unwrap().len(), 25);
        // Without pages, the server's own limit is an error too.
        let unpaged = self::directory(&server.url(), &[("pagination", "false")]);
        search.limit = 24;
        assert_eq!(
            client.search(&unpaged, &search).await,
            Err(DirectoryError::TooMany)
        );
        let mut pages = client
            .pages(&unpaged, &unpaged.everyone(None))
            .await
            .unwrap();
        assert_eq!(pages.next().await.unwrap().unwrap().len(), 25);
        assert!(pages.next().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_search_ends_at_its_limit_or_at_the_same_page() {
        let server = TestLdap::start(Security::Tls).await;
        let client = client(&server);
        let settings = [("batchSizeForSync", "10"), ("maxUsers", "35")];
        let directory = directory(&server.url(), &settings);
        for (fault, pages_read, expected) in [
            (Fault::EndlessPages, 4, DirectoryError::TooMany),
            (Fault::SamePage, 1, DirectoryError::Protocol),
        ] {
            server.fault(Some(fault));
            let everyone = directory.everyone(None);
            let mut pages = client.pages(&directory, &everyone).await.unwrap();
            let (mut read, mut entries) = (0, 0);
            let error = loop {
                match pages.next().await {
                    Ok(page) => {
                        read += 1;
                        entries += page.expect("no end").len();
                    }
                    Err(error) => break error,
                }
            };
            assert_eq!((read, error), (pages_read, expected));
            assert!(entries <= 35);
        }
        // A lookup asks for no more than it needs either.
        server.fault(Some(Fault::EndlessPages));
        let mut search = directory.everyone(None);
        search.limit = 1;
        server.take_searches();
        assert_eq!(
            client.search(&directory, &search).await,
            Err(DirectoryError::TooMany)
        );
        assert_eq!(server.take_searches().len(), 1);
    }

    #[tokio::test]
    async fn a_lookup_reads_few_bytes() {
        let server = TestLdap::start(Security::Tls).await;
        let client = client(&server);
        let directory = directory(&server.url(), &[]);
        let id = server.add_person("ana", "x");
        let large = "x".repeat(3 * 1024 * 1024);
        server.set(&ana(), "cn", &[&large]);
        let mut search = directory.identified(&[&id]);
        search.attributes.push("cn".into());
        search.limit = 1;
        assert_eq!(
            client.search(&directory, &search).await,
            Err(DirectoryError::TooLarge)
        );
    }

    #[tokio::test]
    async fn a_change_without_an_answer_may_have_been_made() {
        let server = TestLdap::start(Security::Tls).await;
        server.add_person("ana", "old-password");
        let (client, directory) = (client(&server), directory(&server.url(), &[]));
        server.fault(Some(Fault::LosesAnswers));
        let new = "new-password";
        let changed = client.set_password(&directory, &ana(), new).await;
        assert_eq!(changed, Err(DirectoryError::Unconfirmed));
        assert_eq!(server.values(&ana(), "userPassword"), [new]);
        // Never sent.
        server.fault(Some(Fault::Down));
        let changed = client.set_password(&directory, &ana(), "x").await;
        assert!(!matches!(
            changed,
            Ok(()) | Err(DirectoryError::Unconfirmed)
        ));
    }

    #[tokio::test]
    async fn a_misbehaving_directory_is_an_error() {
        let server = TestLdap::start(Security::Tls).await;
        let settings = [("readTimeout", "200"), ("connectionTimeout", "2000")];
        for (fault, expected) in [
            (Fault::Refers, None),
            (Fault::Unavailable, None),
            (Fault::Endless, Some(DirectoryError::TooLarge)),
            (Fault::Garbage, Some(DirectoryError::Protocol)),
            (Fault::Silent, Some(DirectoryError::Timeout)),
        ] {
            server.fault(None);
            let directory = directory(&server.url(), &settings);
            let client = client(&server);
            client.test(&directory, true).await.unwrap();
            server.fault(Some(fault));
            let error = client
                .search(&directory, &directory.identified(&["x"]))
                .await
                .unwrap_err();
            match expected {
                Some(expected) => assert_eq!(error, expected),
                None => assert!(matches!(error, DirectoryError::Result { .. })),
            }
        }
    }

    #[tokio::test]
    async fn a_directory_that_is_down_is_not_waited_for_each_time() {
        let server = TestLdap::start(Security::Tls).await;
        let (client, directory) = (client(&server), directory(&server.url(), &[]));
        server.fault(Some(Fault::Down));
        let search = directory.identified(&["x"]);
        assert!(client.search(&directory, &search).await.is_err());
        let tried = server.connections();
        assert!(client.search(&directory, &search).await.is_err());
        assert!(client.bind(&directory, &ana(), "x").await.is_err());
        assert_eq!(server.connections(), tried);
        // An administrator's test always asks, and so does a new setting.
        server.fault(None);
        client.test(&directory, true).await.unwrap();
        let edited = self::directory(&server.url(), &[]);
        client.search(&edited, &search).await.unwrap();
    }

    #[tokio::test]
    async fn pooled_connections_belong_to_one_directory() {
        let server = TestLdap::start(Security::Tls).await;
        let client = client(&server);
        let pooled = directory(&server.url(), &[("connectionPooling", "true")]);
        let search = pooled.identified(&["x"]);
        for _ in 0..3 {
            client.search(&pooled, &search).await.unwrap();
        }
        assert_eq!(server.connections(), 1);
        // Users' passwords are never tried on them.
        client.bind(&pooled, &ana(), "x").await.unwrap();
        assert_eq!(server.connections(), 2);
        // The same id elsewhere, or edited.
        let mut elsewhere = pooled.clone();
        elsewhere.org_id = Uuid::new_v4();
        client.search(&elsewhere, &search).await.unwrap();
        let mut edited = pooled.clone();
        edited.revision = Uuid::new_v4();
        client.search(&edited, &search).await.unwrap();
        assert_eq!(server.connections(), 4);

        // One the server closed meanwhile is replaced.
        server.fault(Some(Fault::Down));
        assert!(client.search(&edited, &search).await.is_err());
        server.fault(None);
        assert!(client.test(&edited, true).await.is_ok());
    }

    #[tokio::test]
    async fn passwords_are_written_both_ways() {
        let server = TestLdap::start(Security::Tls).await;
        server.add_person("ana", "old-password");
        let (client, directory) = (client(&server), directory(&server.url(), &[]));
        client
            .set_password(&directory, &ana(), "new-password")
            .await
            .unwrap();
        assert_eq!(server.values(&ana(), "userPassword"), ["new-password"]);
        client
            .modify(
                &directory,
                &ana(),
                &[Change::Replace(
                    "userPassword".into(),
                    vec![b"newer-password".to_vec()],
                )],
            )
            .await
            .unwrap();
        assert_eq!(server.values(&ana(), "userPassword"), ["newer-password"]);
        assert!(matches!(
            client
                .modify(
                    &directory,
                    "uid=nobody",
                    &[Change::Delete("cn".into(), Vec::new())]
                )
                .await,
            Err(DirectoryError::Result { code: 32, .. })
        ));
    }
}
