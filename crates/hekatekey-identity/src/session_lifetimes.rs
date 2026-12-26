//! How long an organization's sessions, and the refresh tokens in them,
//! last: Keycloak's `ssoSession*`, `clientSession*` and `offlineSession*`
//! lifetimes, with what each client may set for itself. Zero I/O.
//!
//! The rules are those of Keycloak's `SessionExpirationUtils`: a client's
//! own lifetime wins over the organization's for client sessions, which wins
//! over the session's; and nothing of an online session outlives it.

use chrono::Duration;
use serde::{Deserialize, Serialize};

use crate::refresh::RefreshPolicy;
use crate::session::SessionLimits;

/// The absolute lifetime of offline access without a maximum.
pub const NO_OFFLINE_MAXIMUM: Duration = Duration::days(3650);

/// Lifetimes one client has of its own, in seconds. What is absent follows
/// the organization.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct ClientLifetimes {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_token_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_session_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_session_max_seconds: Option<i64>,
}

/// The longest session or refresh lifetime that can be set: ten years.
pub const MAX_LIFETIME_SECONDS: i64 = 315_360_000;

impl ClientLifetimes {
    /// The lifetimes of the client's sessions, by their setting's name.
    pub fn sessions(&self) -> [(&'static str, Option<i64>); 4] {
        [
            ("sessionIdleSeconds", self.session_idle_seconds),
            ("sessionMaxSeconds", self.session_max_seconds),
            (
                "offlineSessionIdleSeconds",
                self.offline_session_idle_seconds,
            ),
            ("offlineSessionMaxSeconds", self.offline_session_max_seconds),
        ]
    }

    /// Every problem, with an access token lasting at most `longest`.
    pub fn problems(&self, longest: Duration) -> Vec<String> {
        let longest = longest.num_seconds();
        let mut problems = Vec::new();
        if let Some(seconds) = self.access_token_seconds {
            if !(60..=longest).contains(&seconds) {
                problems.push(format!(
                    "accessTokenSeconds: from 60 to {longest}, the deployment's own access \
                     token lifetime"
                ));
            }
        }
        for (name, value) in self.sessions() {
            if value.is_some_and(|v| !(1..=MAX_LIFETIME_SECONDS).contains(&v)) {
                problems.push(format!("{name}: from 1 to {MAX_LIFETIME_SECONDS}"));
            }
        }
        problems
    }

    /// The access token lifetime of this client under an organization's.
    /// One stored when the deployment allowed longer is capped at `longest`.
    pub fn access_token(&self, organization: Duration, longest: Duration) -> Duration {
        self.access_token_seconds
            .map_or(organization, Duration::seconds)
            .min(longest)
    }
}

/// The lifetimes in force for one organization.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionLifetimes {
    /// A session, from sign-in.
    pub max: Duration,
    /// A session without use; `None`: no idle limit.
    pub idle: Option<Duration>,
    /// Whether people may ask to be remembered. `None`: they are not asked,
    /// and every session outlives the browser window.
    pub remember_me: Option<bool>,
    /// Those of a remembered session, when longer.
    pub remember_me_max: Option<Duration>,
    pub remember_me_idle: Option<Duration>,
    /// A refresh token in a session; `None`: as long as the session.
    pub client_idle: Option<Duration>,
    pub client_max: Option<Duration>,
    /// Offline access; `offline_max` `None`: no maximum.
    pub offline_idle: Duration,
    pub offline_max: Option<Duration>,
    /// One client's offline access, within the above.
    pub client_offline_idle: Option<Duration>,
    pub client_offline_max: Option<Duration>,
}

impl SessionLifetimes {
    /// Sessions of `max`, refresh tokens under `refresh`.
    pub fn new(max: Duration, idle: Option<Duration>, refresh: RefreshPolicy) -> Self {
        SessionLifetimes {
            max,
            idle,
            remember_me: None,
            remember_me_max: None,
            remember_me_idle: None,
            client_idle: Some(refresh.idle_timeout),
            client_max: Some(refresh.absolute_lifetime),
            offline_idle: refresh.idle_timeout,
            offline_max: Some(refresh.absolute_lifetime),
            client_offline_idle: None,
            client_offline_max: None,
        }
    }

    /// Whether a sign-in that asked for `asked` is remembered.
    pub fn remembers(&self, asked: bool) -> bool {
        asked && self.remember_me == Some(true)
    }

    /// The limits of a new session.
    pub fn session(&self, remember_me: bool) -> SessionLimits {
        let longer = |own: Duration, remembered: Option<Duration>| match remembered {
            Some(remembered) if remember_me => own.max(remembered),
            _ => own,
        };
        SessionLimits {
            max: longer(self.max, self.remember_me_max),
            idle: self.idle.map(|idle| longer(idle, self.remember_me_idle)),
            remember_me,
        }
    }

    /// How long the session's cookies stay in the browser; `None`: until
    /// its window closes.
    pub fn cookie(&self, remember_me: bool) -> Option<Duration> {
        (self.remember_me.is_none() || remember_me).then(|| self.session(remember_me).max)
    }

    /// The refresh tokens of `client` in a session. The caller ends an
    /// online family with its session, whatever this says.
    pub fn refresh(
        &self,
        offline: bool,
        remember_me: bool,
        client: &ClientLifetimes,
    ) -> RefreshPolicy {
        let seconds = |own: Option<i64>| own.map(Duration::seconds);
        if offline {
            let idle = seconds(client.offline_session_idle_seconds)
                .or(self.client_offline_idle)
                .unwrap_or(self.offline_idle)
                .min(self.offline_idle);
            let own = seconds(client.offline_session_max_seconds);
            let max = match (own, self.offline_max) {
                (Some(own), Some(max)) => own.min(max),
                (Some(own), None) => own,
                (None, Some(max)) => self.client_offline_max.map_or(max, |own| own.min(max)),
                (None, None) => NO_OFFLINE_MAXIMUM,
            };
            return RefreshPolicy {
                idle_timeout: idle,
                absolute_lifetime: max,
            };
        }
        let session = self.session(remember_me);
        RefreshPolicy {
            idle_timeout: seconds(client.session_idle_seconds)
                .or(self.client_idle)
                .or(session.idle)
                .unwrap_or(session.max),
            absolute_lifetime: seconds(client.session_max_seconds)
                .or(self.client_max)
                .unwrap_or(session.max),
        }
    }
}

/// An organization's lifetimes over the deployment's, in seconds: the
/// `sessions` of its settings. What is absent follows the deployment.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LifetimeOverrides {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remember_me_max_seconds: Option<i64>,
    /// `0`: as long as the session's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_idle_seconds: Option<i64>,
    /// `0`: as long as the session's.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_idle_seconds: Option<i64>,
    /// `false`: offline access has no maximum.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_max_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offline_max_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_offline_idle_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_offline_max_seconds: Option<i64>,
}

impl LifetimeOverrides {
    /// Every problem, as (setting, message).
    pub fn problems(&self) -> Vec<(&'static str, String)> {
        let or_session = [
            ("clientIdleSeconds", self.client_idle_seconds),
            ("clientMaxSeconds", self.client_max_seconds),
        ];
        let own = [
            ("idleSeconds", self.idle_seconds),
            ("maxSeconds", self.max_seconds),
            ("rememberMeIdleSeconds", self.remember_me_idle_seconds),
            ("rememberMeMaxSeconds", self.remember_me_max_seconds),
            ("offlineIdleSeconds", self.offline_idle_seconds),
            ("offlineMaxSeconds", self.offline_max_seconds),
            ("clientOfflineIdleSeconds", self.client_offline_idle_seconds),
            ("clientOfflineMaxSeconds", self.client_offline_max_seconds),
        ];
        let outside = |fields: &[(&'static str, Option<i64>)], least: i64| {
            fields
                .iter()
                .filter(|(_, value)| {
                    value.is_some_and(|v| !(least..=MAX_LIFETIME_SECONDS).contains(&v))
                })
                .map(|(name, _)| (*name, format!("from {least} to {MAX_LIFETIME_SECONDS}")))
                .collect::<Vec<_>>()
        };
        let mut problems = outside(&or_session, 0);
        problems.extend(outside(&own, 1));
        problems
    }

    /// `deployment` with these over it.
    pub fn apply(&self, deployment: &SessionLifetimes) -> SessionLifetimes {
        let seconds = |own: Option<i64>| own.map(Duration::seconds);
        // An organization with a session lifetime of its own no longer has
        // the deployment's for the refresh tokens in it.
        let client = |own: Option<i64>, session: Option<i64>, inherited| match own {
            Some(0) => None,
            Some(own) => Some(Duration::seconds(own)),
            None if session.is_some() => None,
            None => inherited,
        };
        SessionLifetimes {
            max: seconds(self.max_seconds).unwrap_or(deployment.max),
            idle: seconds(self.idle_seconds).or(deployment.idle),
            remember_me: self.remember_me.or(deployment.remember_me),
            remember_me_max: seconds(self.remember_me_max_seconds),
            remember_me_idle: seconds(self.remember_me_idle_seconds),
            client_idle: client(
                self.client_idle_seconds,
                self.idle_seconds,
                deployment.client_idle,
            ),
            client_max: client(
                self.client_max_seconds,
                self.max_seconds,
                deployment.client_max,
            ),
            offline_idle: seconds(self.offline_idle_seconds).unwrap_or(deployment.offline_idle),
            offline_max: match self.offline_max_enabled {
                Some(false) => None,
                _ => seconds(self.offline_max_seconds).or(deployment.offline_max),
            },
            client_offline_idle: seconds(self.client_offline_idle_seconds),
            client_offline_max: seconds(self.client_offline_max_seconds),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::minutes(1);

    fn lifetimes() -> SessionLifetimes {
        SessionLifetimes::new(
            MINUTE * 600,
            Some(MINUTE * 30),
            RefreshPolicy {
                idle_timeout: MINUTE * 60,
                absolute_lifetime: MINUTE * 900,
            },
        )
    }

    #[test]
    fn remembering_only_lengthens_and_only_when_offered() {
        let mut own = lifetimes();
        own.remember_me_max = Some(MINUTE * 6000);
        own.remember_me_idle = Some(MINUTE);
        assert!(!own.remembers(true));
        assert_eq!(own.cookie(false), Some(MINUTE * 600));
        own.remember_me = Some(true);
        assert!(own.remembers(true) && !own.remembers(false));
        assert_eq!(own.session(true).max, MINUTE * 6000);
        assert_eq!(own.session(true).idle, Some(MINUTE * 30));
        assert_eq!(own.session(false).max, MINUTE * 600);
        assert_eq!(own.cookie(true), Some(MINUTE * 6000));
        assert_eq!(own.cookie(false), None);
        own.remember_me = Some(false);
        assert_eq!(own.cookie(false), None);
    }

    #[test]
    fn an_online_client_session_is_the_clients_the_organizations_or_the_sessions() {
        let mut own = lifetimes();
        let all = ClientLifetimes::default();
        assert_eq!(own.refresh(false, false, &all).idle_timeout, MINUTE * 60);
        own.client_idle = None;
        own.client_max = None;
        let policy = own.refresh(false, false, &all);
        assert_eq!(policy.idle_timeout, MINUTE * 30);
        assert_eq!(policy.absolute_lifetime, MINUTE * 600);
        let one = ClientLifetimes {
            session_idle_seconds: Some(120),
            session_max_seconds: Some(240),
            ..all
        };
        let policy = own.refresh(false, false, &one);
        assert_eq!(policy.idle_timeout, MINUTE * 2);
        assert_eq!(policy.absolute_lifetime, MINUTE * 4);
    }

    #[test]
    fn offline_access_keeps_within_the_organizations_and_may_have_no_maximum() {
        let mut own = lifetimes();
        let all = ClientLifetimes::default();
        let one = ClientLifetimes {
            offline_session_idle_seconds: Some(1_000_000),
            offline_session_max_seconds: Some(120),
            ..all.clone()
        };
        assert_eq!(own.refresh(true, false, &one).idle_timeout, MINUTE * 60);
        assert_eq!(own.refresh(true, false, &one).absolute_lifetime, MINUTE * 2);
        own.client_offline_max = Some(MINUTE * 5);
        assert_eq!(own.refresh(true, false, &all).absolute_lifetime, MINUTE * 5);
        own.offline_max = None;
        let unlimited = own.refresh(true, false, &all).absolute_lifetime;
        assert_eq!(unlimited, NO_OFFLINE_MAXIMUM);
        assert_eq!(own.refresh(true, false, &one).absolute_lifetime, MINUTE * 2);
    }

    #[test]
    fn an_organizations_session_lifetime_is_also_its_refresh_tokens() {
        let deployment = lifetimes();
        let all = ClientLifetimes::default();
        let none = LifetimeOverrides::default();
        assert_eq!(none.apply(&deployment), deployment);
        let mut own = LifetimeOverrides {
            idle_seconds: Some(7200),
            max_seconds: Some(9000),
            ..none
        };
        let policy = own.apply(&deployment).refresh(false, false, &all);
        assert_eq!(policy.idle_timeout, Duration::seconds(7200));
        assert_eq!(policy.absolute_lifetime, Duration::seconds(9000));
        own.client_idle_seconds = Some(60);
        own.client_max_seconds = Some(0);
        let policy = own.apply(&deployment).refresh(false, false, &all);
        assert_eq!(policy.idle_timeout, MINUTE);
        assert_eq!(policy.absolute_lifetime, Duration::seconds(9000));
        assert!(own.problems().is_empty());
        own.max_seconds = Some(0);
        own.client_max_seconds = Some(-1);
        let fields: Vec<&str> = own.problems().into_iter().map(|(f, _)| f).collect();
        assert_eq!(fields, ["clientMaxSeconds", "maxSeconds"]);
    }

    #[test]
    fn a_clients_access_token_never_outlives_the_deployments() {
        let own = |seconds| ClientLifetimes {
            access_token_seconds: Some(seconds),
            ..ClientLifetimes::default()
        };
        let longest = MINUTE * 10;
        assert_eq!(own(300).access_token(MINUTE, longest), MINUTE * 5);
        assert_eq!(own(3600).access_token(MINUTE, longest), longest);
        let none = ClientLifetimes::default();
        assert_eq!(none.access_token(MINUTE, longest), MINUTE);
        assert!(own(600).problems(longest).is_empty());
        assert_eq!(own(601).problems(longest).len(), 1);
        assert_eq!(own(-1).problems(longest).len(), 1);
    }
}
