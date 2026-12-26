//! A directory's settings, checked (`LDAPConfig.java`,
//! `LDAPStorageProviderFactory.java`).

use std::fmt::Display;
use std::net::IpAddr;
use std::time::Duration;

use uuid::Uuid;
use zeroize::Zeroizing;

use super::client::Scope;
use super::component::Component;
use super::dn::Dn;
use super::filter::{is_attribute, Filter};
use super::mapper::Mapper;
use super::store::RemovalGuard;

/// Entries asked for per page; also the most Active Directory gives.
pub const MAX_PAGE: usize = 1000;
/// The longest a directory may keep a sign-in waiting, per answer.
const MAX_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);
/// Keycloak waits for ever; a sign-in here does not.
const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SERVERS: usize = 8;
/// Members one directory may have, unless `maxUsers` says otherwise, and the
/// most it can say.
const DEFAULT_MAX_USERS: usize = 100_000;
const HIGHEST_MAX_USERS: usize = 1_000_000;
/// See [`RemovalGuard`]: `removalGuardMinimum` and `removalGuardPercent`.
const DEFAULT_REMOVAL_GUARD: RemovalGuard = RemovalGuard {
    minimum: 10,
    percent: 25,
};

/// Whether the directory's emails are the accounts': see
/// [`Directory::trust_email`].
pub const TRUST_EMAIL: &str = "trustEmail";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditMode {
    /// Nothing is written: passwords change in the directory.
    ReadOnly,
    /// Passwords are written to the directory.
    Writable,
    /// A password set here stays here and replaces the directory's; names
    /// and emails are the directory's again at the next synchronization.
    Unsynced,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Vendor {
    ActiveDirectory,
    /// 389 Directory Server and Red Hat Directory Server.
    RedHat,
    Tivoli,
    EDirectory,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls {
    /// `ldaps://`.
    Implicit,
    /// `ldap://`, then StartTLS before anything else.
    StartTls,
    /// `ldap://`, only where the operator allows it.
    None,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// A name, or an address without brackets.
    pub host: String,
    pub port: u16,
    pub tls: Tls,
}

/// How to reach the servers and who to be there. What a change of makes the
/// bind credential be asked for again.
#[derive(Clone)]
pub struct Connection {
    /// Tried in order.
    pub servers: Vec<Server>,
    /// `None`: anonymous.
    pub bind: Option<BindAccount>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub pooled: bool,
}

#[derive(Clone)]
pub struct BindAccount {
    pub dn: String,
    pub password: Zeroizing<String>,
}

impl std::fmt::Debug for Connection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connection")
            .field("servers", &self.servers)
            .field("bind_dn", &self.bind.as_ref().map(|bind| &bind.dn))
            .finish_non_exhaustive()
    }
}

/// How often a directory is synchronized without being asked.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncPeriods {
    pub full: Option<Duration>,
    pub changed: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct Directory {
    pub org_id: Uuid,
    /// Unique in its organization only.
    pub id: String,
    pub name: String,
    /// Another with every edit: connections opened before are not used
    /// again.
    pub revision: Uuid,
    pub enabled: bool,
    /// Lower first.
    pub priority: i64,
    pub connection: Connection,
    pub vendor: Vendor,
    pub edit_mode: EditMode,
    pub users_dn: String,
    pub scope: Scope,
    pub username_attribute: String,
    pub rdn_attribute: String,
    pub uuid_attribute: String,
    pub object_classes: Vec<String>,
    pub custom_filter: Option<Filter>,
    /// `None`: the server is not asked for pages.
    pub page_size: Option<usize>,
    /// Passwords are set with the password modify operation (RFC 3062).
    pub password_modify: bool,
    pub validate_password_policy: bool,
    /// The email of an entry becomes the account's, verified, in the whole
    /// deployment. Only a platform operator turns this on.
    pub trust_email: bool,
    /// The most members it may have, and entries a run reads.
    pub max_users: usize,
    pub removal_guard: RemovalGuard,
    pub sync: SyncPeriods,
    pub mappers: Vec<Mapper>,
}

/// Messages are Keycloak's (`admin-messages_en.properties`) where it has one.
type Checked<T> = Result<T, String>;

fn number(component: &Component, key: &str, name: &str) -> Checked<Option<i64>> {
    component
        .get(key)
        .map(|value| {
            value
                .parse()
                .map_err(|_| format!("{name} must be a number"))
        })
        .transpose()
}

/// The number `key` says, if it is from `low` to `high`.
fn within<T: Copy + Display + PartialOrd + TryFrom<i64>>(
    component: &Component,
    key: &str,
    low: T,
    high: T,
    default: T,
) -> Checked<T> {
    match number(component, key, key)? {
        None => Ok(default),
        Some(value) => T::try_from(value)
            .ok()
            .filter(|value| (low..=high).contains(value))
            .ok_or_else(|| format!("{key} must be a number from {low} to {high}")),
    }
}

fn attribute(component: &Component, key: &str, default: &str) -> Checked<String> {
    let name = component.get(key).unwrap_or(default);
    if is_attribute(name) {
        Ok(name.to_string())
    } else {
        Err(format!("{key} is not an attribute name"))
    }
}

fn timeout(component: &Component, key: &str, name: &str, default: Duration) -> Checked<Duration> {
    Ok(match number(component, key, name)? {
        Some(millis) if millis > 0 => Duration::from_millis(millis.unsigned_abs()).min(MAX_TIMEOUT),
        _ => default,
    })
}

fn period(component: &Component, key: &str) -> Checked<Option<Duration>> {
    // Keycloak's -1 is "never"; less than a minute would never end.
    Ok(number(component, key, key)?
        .filter(|seconds| *seconds > 0)
        .map(|seconds| Duration::from_secs(seconds.unsigned_abs().max(60))))
}

/// The servers of a `connectionUrl`: one or more URLs separated by spaces.
pub fn servers(url: &str, start_tls: bool) -> Checked<Vec<Server>> {
    const INVALID: &str = "Connection URL contains an invalid LDAP URL.";
    if url.contains(',') {
        return Err("Connection URL must not contain commas. Use spaces to separate multiple LDAP URLs (e.g. \"ldap://host1:389 ldap://host2:389\").".into());
    }
    let servers = url
        .split_whitespace()
        .map(|url| {
            let (scheme, rest) = url.split_once("://").ok_or(INVALID)?;
            let tls = match (scheme.to_ascii_lowercase().as_str(), start_tls) {
                ("ldaps", _) => Tls::Implicit,
                ("ldap", true) => Tls::StartTls,
                ("ldap", false) => Tls::None,
                _ => return Err("Connection URL contains a URL with an unsupported scheme. Each URL must use the ldap:// or ldaps:// scheme.".to_string()),
            };
            let authority = rest.strip_suffix('/').unwrap_or(rest);
            // The port is what follows the last colon outside the brackets
            // of an IPv6 address.
            let (host, port) = match authority.rsplit_once(':') {
                Some((host, port)) if !port.contains(']') => {
                    let digits = !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit());
                    let port = port.parse().ok().filter(|port| digits && *port != 0);
                    (host, port.ok_or(INVALID)?)
                }
                _ => (authority, if tls == Tls::Implicit { 636 } else { 389 }),
            };
            let host = match url::Host::parse(host).map_err(|_| INVALID)? {
                url::Host::Domain(name) => name,
                url::Host::Ipv4(ip) => IpAddr::from(ip).to_string(),
                url::Host::Ipv6(ip) => IpAddr::from(ip).to_string(),
            };
            Ok(Server { host, port, tls })
        })
        .collect::<Checked<Vec<_>>>()?;
    match servers.len() {
        1..=MAX_SERVERS => Ok(servers),
        _ => Err(INVALID.into()),
    }
}

/// Whether two connection settings lead to the same servers as the same
/// account; if not, a stored credential must not be sent to the new one.
pub fn same_destination(old: &Component, new: &Component) -> bool {
    let urls = |component: &Component| -> Vec<String> {
        let mut urls: Vec<String> = component
            .get("connectionUrl")
            .unwrap_or_default()
            .split_whitespace()
            .map(str::to_ascii_lowercase)
            .collect();
        urls.sort();
        urls
    };
    let account = |component: &Component| component.get("bindDn").map(str::to_ascii_lowercase);
    urls(old) == urls(new)
        && account(old) == account(new)
        // Without StartTLS the credential would travel in the clear.
        && (old.flag("startTls") == new.flag("startTls") || new.flag("startTls"))
}

fn connection(component: &Component, password: Option<&Zeroizing<String>>) -> Checked<Connection> {
    let start_tls = component.flag("startTls");
    let url = component
        .get("connectionUrl")
        .ok_or("Connection URL is required")?;
    let connect_timeout = timeout(
        component,
        "connectionTimeout",
        "Connection Timeout",
        DEFAULT_TIMEOUT,
    )?;
    let read_timeout = timeout(
        component,
        "readTimeout",
        "Read Timeout",
        DEFAULT_READ_TIMEOUT,
    )?;
    let servers = servers(url, start_tls)?;
    let pooled = component.flag("connectionPooling");
    if start_tls && pooled {
        return Err("Can not enable both StartTLS and connection pooling.".into());
    }
    let bind = match component.get("authType").unwrap_or("simple") {
        "none" => None,
        "simple" => {
            let dn = component.get("bindDn").ok_or("Bind DN is required")?;
            let password = password
                .filter(|password| !password.is_empty())
                .ok_or("Bind credential is required")?;
            Some(BindAccount {
                dn: dn.to_string(),
                password: password.clone(),
            })
        }
        other => return Err(format!("authType {other:?} is not supported")),
    };
    Ok(Connection {
        servers,
        bind,
        connect_timeout,
        read_timeout,
        pooled,
    })
}

/// Settings this server has no behaviour for. Accepting them would promise
/// something that does not happen.
fn refuse_unsupported(component: &Component) -> Checked<()> {
    for (key, what) in [
        ("allowKerberosAuthentication", "Kerberos authentication"),
        (
            "useKerberosForPasswordAuthentication",
            "Kerberos authentication",
        ),
        ("syncRegistrations", "Creating users in the directory"),
        (
            "enableLdapPasswordPolicy",
            "The LDAP password policy control",
        ),
    ] {
        if component.flag(key) {
            return Err(format!("{what} is not supported: set {key} to false"));
        }
    }
    if component.get("importEnabled").is_some() && !component.flag("importEnabled") {
        return Err(if component.get("editMode") == Some("UNSYNCED") {
            "Can not disable Importing users when LDAP provider mode is UNSYNCED".into()
        } else {
            "A directory without imported users is not supported: set importEnabled to true".into()
        });
    }
    if component
        .get("referral")
        .is_some_and(|referral| referral != "ignore")
    {
        return Err("LDAP referrals are never followed: set referral to ignore".into());
    }
    Ok(())
}

impl Directory {
    /// The directory `component` describes, with those of `mappers` that are
    /// its own. The error is for its administrator.
    pub fn new(
        org_id: Uuid,
        revision: Uuid,
        component: &Component,
        mappers: &[Component],
        password: Option<&Zeroizing<String>>,
    ) -> Checked<Self> {
        refuse_unsupported(component)?;
        let edit_mode = match component.get("editMode") {
            None => return Err("Edit Mode is mandatory".into()),
            Some("READ_ONLY") => EditMode::ReadOnly,
            Some("WRITABLE") => EditMode::Writable,
            Some("UNSYNCED") => EditMode::Unsynced,
            Some(other) => return Err(format!("Edit Mode {other:?} is not known")),
        };
        let validate_password_policy = component.flag("validatePasswordPolicy");
        if validate_password_policy && edit_mode != EditMode::Writable {
            return Err(
                "Validate Password Policy is applicable only with WRITABLE edit mode".into(),
            );
        }
        let vendor = match component.get("vendor") {
            Some("ad") => Vendor::ActiveDirectory,
            Some("rhds") => Vendor::RedHat,
            Some("tivoli") => Vendor::Tivoli,
            Some("edirectory") => Vendor::EDirectory,
            _ => Vendor::Other,
        };
        let users_dn = component.get("usersDn").ok_or("Users DN is required")?;
        if Dn::parse(users_dn).map_or(true, |dn| dn.is_empty()) {
            return Err("Users DN is not a distinguished name".into());
        }
        let custom_filter = component
            .get("customUserSearchFilter")
            .map(|raw| {
                Filter::parse(raw).map_err(|_| {
                    if raw.starts_with('(') && raw.ends_with(')') {
                        "Custom configured LDAP filter is not valid".to_string()
                    } else {
                        "Custom configured LDAP filter does not start with \"(\" or does not end with \")\".".to_string()
                    }
                })
            })
            .transpose()?;
        let username_attribute = attribute(component, "usernameLDAPAttribute", "uid")?;
        let mut object_classes = component.list("userObjectClasses");
        if object_classes.is_empty() {
            object_classes = vec!["inetOrgPerson".into(), "organizationalPerson".into()];
        }
        let page_size = number(component, "batchSizeForSync", "Batch size")?
            .and_then(|size| usize::try_from(size).ok())
            .filter(|size| *size > 0)
            .unwrap_or(MAX_PAGE)
            .min(MAX_PAGE);
        let mappers = mappers
            .iter()
            .filter(|mapper| mapper.parent_id.as_deref() == Some(&component.id))
            .map(|mapper| Mapper::new(mapper, vendor, edit_mode, &username_attribute))
            .collect::<Checked<Vec<_>>>()?;
        Ok(Directory {
            org_id,
            id: component.id.clone(),
            name: component.name.clone(),
            revision,
            enabled: component.get("enabled").is_none() || component.flag("enabled"),
            priority: number(component, "priority", "Priority")?.unwrap_or(0),
            connection: connection(component, password)?,
            vendor,
            edit_mode,
            users_dn: users_dn.to_string(),
            scope: match component.get("searchScope") {
                Some("1") => Scope::OneLevel,
                _ => Scope::Subtree,
            },
            rdn_attribute: attribute(component, "rdnLDAPAttribute", &username_attribute)?,
            username_attribute,
            uuid_attribute: attribute(component, "uuidLDAPAttribute", vendor.uuid_attribute())?,
            object_classes,
            custom_filter,
            page_size: (component.get("pagination").is_none() || component.flag("pagination"))
                .then_some(page_size),
            password_modify: component.flag("usePasswordModifyExtendedOp"),
            validate_password_policy,
            trust_email: component.flag(TRUST_EMAIL),
            max_users: within(
                component,
                "maxUsers",
                1,
                HIGHEST_MAX_USERS,
                DEFAULT_MAX_USERS,
            )?,
            removal_guard: RemovalGuard {
                minimum: within(
                    component,
                    "removalGuardMinimum",
                    1,
                    u32::MAX,
                    DEFAULT_REMOVAL_GUARD.minimum,
                )?,
                percent: within(
                    component,
                    "removalGuardPercent",
                    0,
                    100,
                    DEFAULT_REMOVAL_GUARD.percent,
                )?,
            },
            sync: SyncPeriods {
                full: period(component, "fullSyncPeriod")?,
                changed: period(component, "changedSyncPeriod")?,
            },
            mappers,
        })
    }
}

impl Vendor {
    /// `LDAPConstants.getUuidAttributeName`.
    pub fn uuid_attribute(self) -> &'static str {
        match self {
            Vendor::ActiveDirectory => "objectGUID",
            Vendor::RedHat => "nsuniqueid",
            Vendor::Tivoli => "uniqueidentifier",
            Vendor::EDirectory => "guid",
            Vendor::Other => "entryUUID",
        }
    }
}

/// The mappers Keycloak gives a new directory
/// (`LDAPStorageProviderFactory.onCreate`), without the Kerberos one. Ids
/// are the caller's.
pub fn default_mappers(directory: &Component) -> Vec<Component> {
    let mode = directory.get("editMode").unwrap_or_default();
    let writable = mode == "WRITABLE";
    let read_only = if writable { "false" } else { "true" };
    let always_read = if mode == "UNSYNCED" { "false" } else { "true" };
    let active_directory = directory.get("vendor") == Some("ad");
    let username = directory.get("usernameLDAPAttribute").unwrap_or("uid");
    let rdn = directory.get("rdnLDAPAttribute").unwrap_or(username);
    let mapper = |name: &str, provider_id: &str, config: &[(&str, &str)]| {
        let mut mapper = Component {
            name: name.to_string(),
            provider_id: provider_id.to_string(),
            provider_type: super::component::STORAGE_MAPPER.to_string(),
            parent_id: Some(directory.id.clone()),
            ..Component::default()
        };
        for (key, value) in config {
            mapper.set(key, *value);
        }
        mapper
    };
    let attribute = |name: &str, model: &str, ldap: &str, options: [&str; 3]| {
        mapper(
            name,
            "user-attribute-ldap-mapper",
            &[
                ("user.model.attribute", model),
                ("ldap.attribute", ldap),
                ("read.only", options[0]),
                ("always.read.value.from.ldap", options[1]),
                ("is.mandatory.in.ldap", options[2]),
            ],
        )
    };
    let mut mappers = vec![attribute(
        "username",
        "username",
        username,
        [read_only, "false", "true"],
    )];
    let given_name = [read_only, always_read, "true"];
    match (
        rdn.eq_ignore_ascii_case("cn"),
        username.eq_ignore_ascii_case("cn"),
    ) {
        (false, _) => mappers.push(attribute("first name", "firstName", "cn", given_name)),
        (true, true) => mappers.push(attribute(
            "first name",
            "firstName",
            "givenName",
            given_name,
        )),
        (true, false) if writable => {
            mappers.push(attribute(
                "first name",
                "firstName",
                "givenName",
                given_name,
            ));
            mappers.push(attribute(
                "username-cn",
                "username",
                "cn",
                [read_only, "false", "true"],
            ));
        }
        (true, false) => mappers.push(mapper(
            "full name",
            "full-name-ldap-mapper",
            &[
                ("ldap.full.name.attribute", "cn"),
                ("read.only", read_only),
                ("write.only", "false"),
            ],
        )),
    }
    mappers.push(attribute("last name", "lastName", "sn", given_name));
    mappers.push(attribute(
        "email",
        "email",
        "mail",
        [read_only, "false", "false"],
    ));
    let (created, modified) = if active_directory {
        ("whenCreated", "whenChanged")
    } else {
        ("createTimestamp", "modifyTimestamp")
    };
    let read = ["true", always_read, "false"];
    mappers.push(attribute("creation date", "createTimestamp", created, read));
    mappers.push(attribute("modify date", "modifyTimestamp", modified, read));
    if active_directory {
        mappers.push(mapper(
            "MSAD account controls",
            "msad-user-account-control-mapper",
            &[("always.read.enabled.value.from.ldap", always_read)],
        ));
    }
    mappers
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn component(settings: &[(&str, &str)]) -> Component {
        let mut component = Component {
            id: "directory".into(),
            name: "ldap".into(),
            provider_id: super::super::component::LDAP.into(),
            provider_type: super::super::component::STORAGE_PROVIDER.into(),
            ..Component::default()
        };
        for (key, value) in [
            ("connectionUrl", "ldaps://ldap.example.org"),
            ("bindDn", "cn=reader,dc=example,dc=org"),
            ("editMode", "READ_ONLY"),
            ("usersDn", "ou=people,dc=example,dc=org"),
        ] {
            component.set(key, value);
        }
        for (key, value) in settings {
            component.set(key, *value);
        }
        component
    }

    pub(crate) fn directory(
        settings: &[(&str, &str)],
        mappers: &[Component],
    ) -> Checked<Directory> {
        let password = Zeroizing::new("secret".to_string());
        Directory::new(
            Uuid::nil(),
            Uuid::nil(),
            &component(settings),
            mappers,
            Some(&password),
        )
    }

    #[test]
    fn urls_name_servers() {
        let server = |host: &str, port, tls| Server {
            host: host.into(),
            port,
            tls,
        };
        assert_eq!(
            servers("ldaps://a.example ldap://b.example:1389/", false).unwrap(),
            [
                server("a.example", 636, Tls::Implicit),
                server("b.example", 1389, Tls::None)
            ]
        );
        assert_eq!(
            servers("LDAP://[2001:db8::1]:389 ldap://10.0.0.7", true).unwrap(),
            [
                server("2001:db8::1", 389, Tls::StartTls),
                server("10.0.0.7", 389, Tls::StartTls)
            ]
        );
        // Another spelling of an address is that address.
        assert_eq!(
            servers("ldaps://0x7f.1", false).unwrap()[0].host,
            "127.0.0.1"
        );
        for bad in [
            "",
            "ldap.example.org",
            "http://a",
            "ldap://a,ldap://b",
            "ldap://",
            "ldap://a:0",
            "ldap://a:+1",
            "ldap://a:99999",
            "ldap://user@a",
            "ldap://a/dc=x??sub",
            "ldap://a?x",
        ] {
            assert!(servers(bad, false).is_err(), "{bad}");
        }
    }

    #[test]
    fn unusable_settings_are_refused() {
        for (settings, message) in [
            (vec![("editMode", "")], "Edit Mode is mandatory"),
            (
                vec![("startTls", "true"), ("connectionPooling", "true")],
                "Can not enable both StartTLS and connection pooling.",
            ),
            (
                vec![("validatePasswordPolicy", "true")],
                "Validate Password Policy is applicable only with WRITABLE edit mode",
            ),
            (
                vec![("connectionTimeout", "x")],
                "Connection Timeout must be a number",
            ),
            (vec![("bindDn", "")], "Bind DN is required"),
            (
                vec![("usersDn", "people")],
                "Users DN is not a distinguished name",
            ),
            (
                vec![("uuidLDAPAttribute", "a)(b")],
                "uuidLDAPAttribute is not an attribute name",
            ),
            (
                vec![("customUserSearchFilter", "(a=1)(b=2)")],
                "Custom configured LDAP filter is not valid",
            ),
            (
                vec![("referral", "follow")],
                "LDAP referrals are never followed: set referral to ignore",
            ),
        ] {
            assert_eq!(directory(&settings, &[]).unwrap_err(), message);
        }
        for key in ["allowKerberosAuthentication", "syncRegistrations"] {
            assert!(directory(&[(key, "true")], &[]).is_err(), "{key}");
        }
        // A bind without a password would be anonymous.
        let empty = Zeroizing::new(String::new());
        assert!(
            Directory::new(Uuid::nil(), Uuid::nil(), &component(&[]), &[], Some(&empty)).is_err()
        );
        assert!(!format!("{:?}", directory(&[], &[]).unwrap()).contains("secret"));
    }

    #[test]
    fn a_credential_is_for_one_destination() {
        let old = component(&[]);
        let same = |settings: &[(&str, &str)]| same_destination(&old, &component(settings));
        assert!(same(&[("connectionUrl", "LDAPS://ldap.example.org ")]));
        assert!(same(&[("bindDn", "CN=reader,dc=example,dc=org")]));
        assert!(!same(&[("connectionUrl", "ldaps://evil.example")]));
        assert!(!same(&[(
            "connectionUrl",
            "ldaps://ldap.example.org ldaps://evil.example"
        )]));
        assert!(!same(&[("bindDn", "cn=other")]));
        let encrypted = component(&[("startTls", "true")]);
        assert!(same_destination(&old, &encrypted));
        assert!(!same_destination(&encrypted, &old));
    }

    #[test]
    fn a_new_directory_gets_keycloaks_mappers() {
        let names = |settings: &[(&str, &str)]| -> Vec<String> {
            let component = component(settings);
            let mappers = default_mappers(&component);
            directory(settings, &mappers).unwrap();
            mappers.into_iter().map(|mapper| mapper.name).collect()
        };
        let common = ["last name", "email", "creation date", "modify date"];
        let expect =
            |first: &[&'static str], last: &[&'static str]| [first, &common, last].concat();
        assert_eq!(names(&[]), expect(&["username", "first name"], &[]));
        let ad = [
            ("vendor", "ad"),
            ("rdnLDAPAttribute", "cn"),
            ("usernameLDAPAttribute", "sAMAccountName"),
        ];
        assert_eq!(
            names(&ad),
            expect(&["username", "full name"], &["MSAD account controls"])
        );
        assert_eq!(
            names(&[ad[0], ad[1], ad[2], ("editMode", "WRITABLE")]),
            expect(
                &["username", "first name", "username-cn"],
                &["MSAD account controls"]
            )
        );
    }

    #[test]
    fn limits_have_defaults_and_bounds() {
        let plain = directory(&[], &[]).unwrap();
        assert!(!plain.trust_email);
        assert_eq!(plain.max_users, 100_000);
        assert_eq!(
            (plain.removal_guard.minimum, plain.removal_guard.percent),
            (10, 25)
        );
        let set = directory(
            &[
                ("maxUsers", "5"),
                ("removalGuardMinimum", "2"),
                ("removalGuardPercent", "100"),
                (TRUST_EMAIL, "true"),
            ],
            &[],
        )
        .unwrap();
        assert!(set.trust_email);
        assert_eq!(set.max_users, 5);
        assert_eq!(
            (set.removal_guard.minimum, set.removal_guard.percent),
            (2, 100)
        );
        for (key, value) in [
            ("maxUsers", "0"),
            ("maxUsers", "1000001"),
            ("maxUsers", "many"),
            ("removalGuardMinimum", "0"),
            ("removalGuardPercent", "101"),
        ] {
            assert!(directory(&[(key, value)], &[]).is_err(), "{key} {value}");
        }
    }
}
