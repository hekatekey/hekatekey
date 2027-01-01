//! An organization's own password rules, in Keycloak's policy syntax:
//! `length(12) and digits(2) and notUsername`. Zero I/O.
//!
//! They come on top of the deployment's
//! [`PasswordPolicy`](crate::password_policy::PasswordPolicy), never
//! instead of it. The previous passwords and their hashes are the caller's
//! to compare ([`PasswordRules::remembers`]).

use chrono::{DateTime, Duration, Utc};
use regex::{Regex, RegexBuilder};

/// The most previous passwords one account keeps: comparing with each is an
/// Argon2 verification.
pub const MAX_REMEMBERED: usize = 24;
/// The longest an age rule can be, in days.
const MAX_DAYS: i64 = 3650;
/// A compiled pattern larger than this is refused.
const PATTERN_SIZE_LIMIT: usize = 1 << 20;

/// Parsed rules.
#[derive(Clone, Debug, Default)]
pub struct PasswordRules {
    length: Option<usize>,
    max_length: Option<usize>,
    digits: Option<usize>,
    lower_case: Option<usize>,
    upper_case: Option<usize>,
    special_chars: Option<usize>,
    not_username: bool,
    not_contains_username: bool,
    not_email: bool,
    pattern: Option<Regex>,
    history: Option<usize>,
    age_days: Option<i64>,
    expires_after_days: Option<i64>,
    common_passwords: bool,
    max_auth_age: Option<i64>,
    recovery_codes_warning_threshold: Option<u32>,
    without_effect: Vec<String>,
    unreadable: bool,
}

/// Whose password it is.
#[derive(Clone, Copy, Debug, Default)]
pub struct PasswordOwner<'a> {
    pub user_name: Option<&'a str>,
    pub email: Option<&'a str>,
}

/// Why a password was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RuleViolation {
    #[error("the password must have at least {0} characters")]
    TooShort(usize),
    #[error("the password must have at most {0} characters")]
    TooLong(usize),
    #[error("the password must contain at least {0} digits")]
    Digits(usize),
    #[error("the password must contain at least {0} lower case letters")]
    LowerCase(usize),
    #[error("the password must contain at least {0} upper case letters")]
    UpperCase(usize),
    #[error("the password must contain at least {0} special characters")]
    SpecialChars(usize),
    #[error("the password must not be the user name")]
    UserName,
    #[error("the password must not contain the user name")]
    ContainsUserName,
    #[error("the password must not be the email address")]
    Email,
    #[error("the password does not have the required form")]
    Pattern,
    #[error("the password is too common; choose another one")]
    Common,
    #[error("the password must not be the current one or one of the last {0}")]
    History(usize),
    #[error("the password must not be one used in the last {0} days")]
    Age(i64),
    #[error(
        "no password can be set: the organization's password policy cannot be read, and an \
         operator has to correct it"
    )]
    Unreadable,
}

impl RuleViolation {
    /// Keycloak's standard password policy message key (`PolicyError.getMessage()`).
    pub fn keycloak_message_key(&self) -> &'static str {
        match self {
            Self::TooShort(_) => "invalidPasswordMinLengthMessage",
            Self::TooLong(_) => "invalidPasswordMaxLengthMessage",
            Self::Digits(_) => "invalidPasswordMinDigitsMessage",
            Self::LowerCase(_) => "invalidPasswordMinLowerCaseMessage",
            Self::UpperCase(_) => "invalidPasswordMinUpperCaseMessage",
            Self::SpecialChars(_) => "invalidPasswordMinSpecialCharsMessage",
            Self::UserName => "invalidPasswordNotUsernameMessage",
            Self::ContainsUserName => "invalidPasswordNotContainsUsernameMessage",
            Self::Email => "invalidPasswordNotEmailMessage",
            Self::Pattern => "invalidPasswordRegexPatternMessage",
            Self::Common => "invalidPasswordBlacklistedMessage",
            Self::History(_) => "invalidPasswordHistoryMessage",
            Self::Age(_) => "invalidPasswordMinAgeMessage",
            Self::Unreadable => "invalidPasswordGenericMessage",
        }
    }

    /// Positional parameters corresponding to Keycloak's `PolicyError.getParameters()`.
    pub fn keycloak_params(&self) -> Vec<String> {
        match self {
            Self::TooShort(n)
            | Self::TooLong(n)
            | Self::Digits(n)
            | Self::LowerCase(n)
            | Self::UpperCase(n)
            | Self::SpecialChars(n)
            | Self::History(n) => vec![n.to_string()],
            Self::Age(days) => vec![days.to_string()],
            Self::UserName
            | Self::ContainsUserName
            | Self::Email
            | Self::Pattern
            | Self::Common
            | Self::Unreadable => Vec::new(),
        }
    }
}

fn number(name: &str, config: Option<&str>, default: i64, max: i64) -> Result<i64, String> {
    let value = match config.map(str::trim) {
        None | Some("") => default,
        Some(raw) => raw
            .parse()
            .map_err(|_| format!("Invalid config for {name}: Not a valid number"))?,
    };
    if !(0..=max).contains(&value) {
        return Err(format!("Invalid config for {name}: from 0 to {max}"));
    }
    Ok(value)
}

impl PasswordRules {
    /// Read `raw` (`rule(config) and rule and ...`), as Keycloak does; of a
    /// rule named twice the last one counts. The error is Keycloak's.
    ///
    /// Strictly validates `hashAlgorithm`, `hashIterations`, and
    /// `recoveryCodesWarningThreshold` on writes.
    pub fn parse(raw: &str) -> Result<Self, String> {
        Self::parse_with_mode(raw, true)
    }

    /// Read an already-persisted `raw` policy from storage.
    ///
    /// Preserves upgrade safety for policies saved by older versions that
    /// accepted legacy `hashAlgorithm`, `hashIterations`, or
    /// `recoveryCodesWarningThreshold` arguments as inert rules (new hashes
    /// always use Argon2id). All other rules remain strictly validated so a
    /// genuinely unreadable policy still fails closed.
    pub fn parse_stored(raw: &str) -> Result<Self, String> {
        Self::parse_with_mode(raw, false)
    }

    fn parse_with_mode(raw: &str, strict_inert: bool) -> Result<Self, String> {
        let mut rules = PasswordRules::default();
        if raw.trim().is_empty() {
            return Ok(rules);
        }
        for rule in raw.split(" and ") {
            let rule = rule.trim();
            let (name, config) = match rule.split_once('(') {
                None => (rule, None),
                Some((name, rest)) => {
                    let config = rest
                        .strip_suffix(')')
                        .ok_or_else(|| format!("Invalid config for {}: missing )", name.trim()))?;
                    (name.trim(), Some(config))
                }
            };
            rules.add(name, config, strict_inert)?;
        }
        Ok(rules)
    }

    /// The rules of a policy that is there and cannot be read: they refuse
    /// every new password.
    pub fn unreadable() -> Self {
        PasswordRules {
            unreadable: true,
            ..PasswordRules::default()
        }
    }

    /// The rule of a password from `min` to `max` characters long.
    pub fn between(min: usize, max: usize) -> Self {
        PasswordRules {
            length: Some(min),
            max_length: Some(max),
            ..PasswordRules::default()
        }
    }

    /// Whether no password is as long as both these rules and `other` ask
    /// for. What a pattern asks for is not looked into.
    pub fn contradicts(&self, other: &PasswordRules) -> bool {
        let longest = [self.max_length, other.max_length].into_iter().flatten();
        let Some(longest) = longest.min() else {
            return false;
        };
        let most = |number: fn(&PasswordRules) -> Option<usize>| number(self).max(number(other));
        let kinds: usize = [
            most(|rules| rules.digits),
            most(|rules| rules.lower_case),
            most(|rules| rules.upper_case),
            most(|rules| rules.special_chars),
        ]
        .into_iter()
        .flatten()
        .sum();
        most(|rules| rules.length).unwrap_or(0).max(kinds) > longest
    }

    fn add(&mut self, name: &str, config: Option<&str>, strict_inert: bool) -> Result<(), String> {
        let count = |default: i64| {
            number(name, config, default, 1024).map(|n| Some(usize::try_from(n).unwrap_or(0)))
        };
        let days = |default: i64| number(name, config, default, MAX_DAYS).map(Some);
        match name {
            "length" => self.length = count(8)?,
            "maxLength" => self.max_length = count(64)?,
            "digits" => self.digits = count(1)?,
            "lowerCase" => self.lower_case = count(1)?,
            "upperCase" => self.upper_case = count(1)?,
            "specialChars" => self.special_chars = count(1)?,
            "notUsername" => self.not_username = true,
            "notContainsUsername" => self.not_contains_username = true,
            "notEmail" => self.not_email = true,
            "regexPattern" => self.pattern = Some(pattern(config)?),
            "passwordHistory" => {
                let most = MAX_REMEMBERED as i64;
                let history = number(name, config, 3, most)?;
                self.history = Some(usize::try_from(history).unwrap_or(0));
            }
            "passwordAge" => self.age_days = days(30)?,
            "forceExpiredPasswordChange" => {
                let d = days(365)?;
                if d == Some(0) {
                    return Err(format!("Invalid config for {name}: from 1 to 3650"));
                }
                self.expires_after_days = d;
            }
            "maxAuthAge" => self.max_auth_age = Some(number(name, config, 300, 31_536_000)?),
            "passwordBlacklist" => {
                // The built-in list; Keycloak's is a file on its server.
                self.common_passwords = true;
                self.without_effect(name, config.unwrap_or_default());
            }
            "hashAlgorithm" => {
                let alg = config.map(str::trim).unwrap_or_default();
                let lower = alg.to_ascii_lowercase();
                match lower.as_str() {
                    "" | "argon2" => {
                        // Argon2id is always in force natively.
                    }
                    "pbkdf2-sha256" | "pbkdf2-sha512" => {
                        // Accepted for Keycloak compatibility; new hashes always use Argon2id
                        // and imported PBKDF2 hashes are upgraded on first sign-in.
                        self.without_effect(name, &lower);
                    }
                    _ if !strict_inert => {
                        // Persisted by an earlier release; keep inert without dropping
                        // the rest of the realm's password policy.
                        self.without_effect(name, &lower);
                    }
                    _ => {
                        return Err(format!(
                            "Invalid config for {name}: unsupported or weak algorithm"
                        ));
                    }
                }
            }
            "hashIterations" => match number(name, config, 210_000, 5_000_000) {
                Ok(iterations) if iterations > 0 => {
                    // New hashes always enforce deployment Argon2id cost parameters.
                    self.without_effect(name, config.unwrap_or_default());
                }
                _ if !strict_inert => {
                    self.without_effect(name, config.unwrap_or_default());
                }
                Ok(_) => {
                    return Err(format!("Invalid config for {name}: from 1 to 5000000"));
                }
                Err(e) => return Err(e),
            },
            "recoveryCodesWarningThreshold" => match number(name, config, 4, 100) {
                Ok(threshold) => {
                    self.recovery_codes_warning_threshold =
                        Some(u32::try_from(threshold).unwrap_or(4));
                }
                Err(_) if !strict_inert => {
                    self.without_effect(name, config.unwrap_or_default());
                }
                Err(e) => return Err(e),
            },
            _ => return Err("Password policy not found".to_string()),
        }
        Ok(())
    }

    fn without_effect(&mut self, name: &str, config: &str) {
        // What the server does anyway.
        if name == "hashAlgorithm" && matches!(config.trim(), "" | "argon2") {
            return;
        }
        if !self.without_effect.iter().any(|existing| existing == name) {
            self.without_effect.push(name.to_string());
        }
    }

    /// The rules accepted and not acted on: passwords are always hashed with
    /// Argon2id, at the deployment's cost.
    pub fn inert(&self) -> &[String] {
        &self.without_effect
    }

    /// Check everything but the previous passwords.
    pub fn check(&self, password: &str, owner: PasswordOwner<'_>) -> Result<(), RuleViolation> {
        match self.check_all(password, owner).into_iter().next() {
            Some(violation) => Err(violation),
            None => Ok(()),
        }
    }

    /// Return every rule violated by `password` (excluding password history /
    /// age checks that require stored hashes).
    pub fn check_all(&self, password: &str, owner: PasswordOwner<'_>) -> Vec<RuleViolation> {
        if self.unreadable {
            return vec![RuleViolation::Unreadable];
        }
        let mut violations = Vec::new();
        let characters = password.chars().count();
        let having = |is: fn(char) -> bool| password.chars().filter(|c| is(*c)).count();
        let least = |min: Option<usize>, has: usize| min.filter(|min| has < *min);
        if let Some(min) = least(self.length, characters) {
            violations.push(RuleViolation::TooShort(min));
        }
        if let Some(max) = self.max_length.filter(|max| characters > *max) {
            violations.push(RuleViolation::TooLong(max));
        }
        if let Some(min) = least(self.digits, having(|c| c.is_numeric())) {
            violations.push(RuleViolation::Digits(min));
        }
        if let Some(min) = least(self.lower_case, having(char::is_lowercase)) {
            violations.push(RuleViolation::LowerCase(min));
        }
        if let Some(min) = least(self.upper_case, having(char::is_uppercase)) {
            violations.push(RuleViolation::UpperCase(min));
        }
        if let Some(min) = least(self.special_chars, having(|c| !c.is_alphanumeric())) {
            violations.push(RuleViolation::SpecialChars(min));
        }
        let folded = password.to_lowercase();
        if let Some(name) = owner
            .user_name
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase)
        {
            if self.not_username && folded == name {
                violations.push(RuleViolation::UserName);
            }
            if self.not_contains_username && folded.contains(&name) {
                violations.push(RuleViolation::ContainsUserName);
            }
        }
        if self.not_email && owner.email.is_some_and(|e| e.to_lowercase() == folded) {
            violations.push(RuleViolation::Email);
        }
        if self.pattern.as_ref().is_some_and(|p| !p.is_match(password)) {
            violations.push(RuleViolation::Pattern);
        }
        if self.common_passwords && crate::password_policy::is_common_breached_password(password) {
            violations.push(RuleViolation::Common);
        }
        violations
    }

    /// Why a password that was replaced at `replaced`-th place (1 the most
    /// recent, 0 the current one) and set at `set_at` may not come back, if
    /// it may not.
    pub fn remembers(
        &self,
        place: usize,
        set_at: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> Option<RuleViolation> {
        // The current one counts among the last N.
        if let Some(last) = self.history.filter(|last| place == 0 || place < *last) {
            return Some(RuleViolation::History(last));
        }
        let days = self.age_days?;
        (place == 0 || now - set_at < Duration::days(days)).then_some(RuleViolation::Age(days))
    }

    /// Whether the current or any previous password matters.
    pub fn looks_back(&self) -> bool {
        self.history.is_some() || self.age_days.is_some()
    }

    /// How many previous passwords to keep, besides the current one.
    pub fn keeps(&self) -> usize {
        match self.age_days {
            Some(days) if days > 0 => MAX_REMEMBERED,
            _ => self.history.unwrap_or(0).saturating_sub(1),
        }
    }

    /// Whether a password set at `set_at` must be changed at the next
    /// sign-in.
    pub fn expired(&self, set_at: DateTime<Utc>, now: DateTime<Utc>) -> bool {
        self.expires_after_days
            .is_some_and(|days| now - set_at >= Duration::days(days))
    }

    /// Whether passwords expire.
    pub fn expires(&self) -> bool {
        self.expires_after_days.is_some()
    }

    /// How old, in seconds, a sign-in may be to change the password.
    pub fn max_auth_age(&self) -> Option<i64> {
        self.max_auth_age
    }

    /// Remaining recovery code threshold at or below which a low-codes warning
    /// is emitted (`recoveryCodesWarningThreshold`).
    pub fn recovery_codes_warning_threshold(&self) -> Option<u32> {
        self.recovery_codes_warning_threshold
    }
}

/// The whole password must match, as `Matcher.matches`.
fn pattern(config: Option<&str>) -> Result<Regex, String> {
    let invalid = |why: &str| format!("Invalid config for regexPattern: {why}");
    let raw = config.ok_or_else(|| invalid("Config required"))?;
    if raw.trim().is_empty() {
        return Err(invalid("White space not accepted"));
    }
    // Matched in linear time: no look-around and no back-references.
    RegexBuilder::new(&format!(r"\A(?:{raw})\z"))
        .size_limit(PATTERN_SIZE_LIMIT)
        .build()
        .map_err(|_| {
            invalid(
                "Not a valid regular expression (look-around and back-references are not \
                 supported: use digits, lowerCase, upperCase and specialChars)",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    const ANA: PasswordOwner<'static> = PasswordOwner {
        user_name: Some("ana.silva"),
        email: Some("ana@example.com"),
    };

    fn check(rules: &str, password: &str) -> Result<(), RuleViolation> {
        PasswordRules::parse(rules).unwrap().check(password, ANA)
    }

    #[test]
    fn each_rule_refuses_what_it_names() {
        for (rules, bad, why, good) in [
            (
                "length(12)",
                "elevenchars",
                RuleViolation::TooShort(12),
                "twelve chars",
            ),
            ("length", "seven77", RuleViolation::TooShort(8), "eight888"),
            (
                "maxLength(10)",
                "eleven char",
                RuleViolation::TooLong(10),
                "ten  chars",
            ),
            (
                "digits(2)",
                "only1digit",
                RuleViolation::Digits(2),
                "with12",
            ),
            ("lowerCase(2)", "ABCd", RuleViolation::LowerCase(2), "ABcd"),
            ("upperCase", "abcd", RuleViolation::UpperCase(1), "abcD"),
            (
                "specialChars(1)",
                "abc1",
                RuleViolation::SpecialChars(1),
                "abc 1",
            ),
            (
                "notUsername",
                "Ana.Silva",
                RuleViolation::UserName,
                "ana.silva1",
            ),
            (
                "notContainsUsername(undefined)",
                "xANA.silvax",
                RuleViolation::ContainsUserName,
                "ana silva",
            ),
            (
                "notEmail",
                "ANA@example.com",
                RuleViolation::Email,
                "bia@example.com",
            ),
            (
                "regexPattern([a-z]+[0-9]{2})",
                "abc123x",
                RuleViolation::Pattern,
                "abc12",
            ),
            ("regexPattern(a|b)", "ab", RuleViolation::Pattern, "b"),
            (
                r"regexPattern(\p{Lu}.*)",
                "ab",
                RuleViolation::Pattern,
                "Ab",
            ),
            (
                "passwordBlacklist(top.txt)",
                "Password1",
                RuleViolation::Common,
                "xk29-plinth",
            ),
        ] {
            assert_eq!(check(rules, bad), Err(why), "{rules}: {bad}");
            assert_eq!(check(rules, good), Ok(()), "{rules}: {good}");
        }
    }

    #[test]
    fn rules_add_up_and_spaces_do_not_matter() {
        let rules = " length( 10 )  and digits(1) and upperCase(1) ";
        assert!(PasswordRules::parse(rules).is_ok());
        assert_eq!(
            check("length(4) and digits(1)", "abcd"),
            Err(RuleViolation::Digits(1))
        );
        assert_eq!(check("length(4) and digits(1)", "abc1"), Ok(()));
        assert_eq!(check("", "x"), Ok(()));
    }

    #[test]
    fn what_keycloak_refuses_is_refused() {
        for (rules, says) in [
            ("lenght(8)", "Password policy not found"),
            (
                "length(many)",
                "Invalid config for length: Not a valid number",
            ),
            ("digits(-1)", "Invalid config for digits"),
            ("regexPattern", "Config required"),
            ("regexPattern( )", "White space"),
            ("regexPattern([a-z)", "Not a valid regular expression"),
            ("regexPattern((?=.*[A-Z]).+)", "look-around"),
            ("passwordHistory(25)", "from 0 to 24"),
            ("length(8", "missing )"),
        ] {
            let error = PasswordRules::parse(rules).unwrap_err();
            assert!(error.contains(says), "{rules}: {error}");
        }
    }

    #[test]
    fn a_pattern_can_have_parentheses() {
        assert_eq!(check("regexPattern((ab)+c)", "ababc"), Ok(()));
    }

    #[test]
    fn the_last_passwords_do_not_come_back() {
        let now = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();
        let old = now - Duration::days(400);
        let rules = PasswordRules::parse("passwordHistory(3)").unwrap();
        // The current one and the two before it.
        for place in 0..3 {
            assert_eq!(
                rules.remembers(place, old, now),
                Some(RuleViolation::History(3))
            );
        }
        assert_eq!(rules.remembers(3, now, now), None);
        let none = PasswordRules::parse("passwordHistory(0)").unwrap();
        assert!(none.remembers(0, old, now).is_some());
        assert_eq!(none.remembers(1, now, now), None);
        assert_eq!((rules.keeps(), none.keeps()), (2, 0));
        assert!(!PasswordRules::parse("length(8)").unwrap().looks_back());
    }

    #[test]
    fn a_recent_password_does_not_come_back() {
        let now = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();
        let rules = PasswordRules::parse("passwordAge(30)").unwrap();
        let days_ago = |days| now - Duration::days(days);
        assert_eq!(
            rules.remembers(5, days_ago(29), now),
            Some(RuleViolation::Age(30))
        );
        assert_eq!(rules.remembers(1, days_ago(30), now), None);
        assert!(rules.remembers(0, days_ago(90), now).is_some());
        assert_eq!(rules.keeps(), MAX_REMEMBERED);
    }

    #[test]
    fn passwords_expire() {
        let now = Utc.with_ymd_and_hms(2026, 3, 21, 10, 0, 0).unwrap();
        let rules = PasswordRules::parse("forceExpiredPasswordChange(90)").unwrap();
        assert!(rules.expires());
        assert!(!rules.expired(now - Duration::days(89), now));
        assert!(rules.expired(now - Duration::days(90), now));
        assert!(!PasswordRules::default().expired(now - Duration::days(9000), now));
    }

    #[test]
    fn rules_that_no_password_meets_together_are_told() {
        let rules = |raw: &str| PasswordRules::parse(raw).unwrap();
        for (one, other, contradict) in [
            ("length(20)", "maxLength(16)", true),
            ("maxLength(16)", "length(16)", false),
            ("length(20)", "length(30)", false),
            ("maxLength(5) and digits(3)", "upperCase(3)", true),
            (
                "maxLength(6) and digits(3)",
                "upperCase(3) and digits(2)",
                false,
            ),
            ("maxLength(4) and length(5)", "", true),
        ] {
            assert_eq!(
                rules(one).contradicts(&rules(other)),
                contradict,
                "{one}, {other}"
            );
            assert_eq!(
                rules(other).contradicts(&rules(one)),
                contradict,
                "{other}, {one}"
            );
        }
        assert!(rules("length(129)").contradicts(&PasswordRules::between(8, 128)));
    }

    #[test]
    fn a_policy_that_cannot_be_read_allows_no_new_password() {
        let rules = PasswordRules::unreadable();
        let refused = rules.check("a perfectly good one", ANA);
        assert_eq!(refused, Err(RuleViolation::Unreadable));
        assert!(!rules.looks_back() && !rules.expires());
    }

    #[test]
    fn a_rule_without_effect_is_named() {
        let inert = |raw: &str| PasswordRules::parse(raw).unwrap().inert().to_vec();
        assert_eq!(
            inert("hashIterations(27500) and hashAlgorithm(pbkdf2-sha512) and length(8)"),
            ["hashIterations", "hashAlgorithm"]
        );
        assert_eq!(inert("hashAlgorithm(argon2)"), Vec::<String>::new());
        assert_eq!(inert("passwordBlacklist(top.txt)"), ["passwordBlacklist"]);
        assert_eq!(
            inert("recoveryCodesWarningThreshold(3)"),
            Vec::<String>::new()
        );
        assert_eq!(
            PasswordRules::parse("recoveryCodesWarningThreshold(3)")
                .unwrap()
                .recovery_codes_warning_threshold(),
            Some(3)
        );
        assert_eq!(
            PasswordRules::parse("recoveryCodesWarningThreshold")
                .unwrap()
                .recovery_codes_warning_threshold(),
            Some(4)
        );
    }

    #[test]
    fn weak_hash_algorithms_and_bad_iterations_are_refused() {
        for bad in [
            "hashAlgorithm(md5)",
            "hashAlgorithm(sha1)",
            "hashAlgorithm(pbkdf2)",
            "hashAlgorithm(plaintext)",
            "hashAlgorithm(unknown)",
            "hashIterations(0)",
            "hashIterations(-5)",
            "hashIterations(many)",
            "hashIterations(9999999)",
            "recoveryCodesWarningThreshold(-1)",
            "recoveryCodesWarningThreshold(101)",
        ] {
            assert!(
                PasswordRules::parse(bad).is_err(),
                "expected refusal for {bad}"
            );
        }
    }

    #[test]
    fn parse_stored_preserves_legacy_policies_without_disabling_other_rules() {
        let legacy = "length(12) and hashAlgorithm(pbkdf2) and hashIterations(0) and \
                      recoveryCodesWarningThreshold(999) and forceExpiredPasswordChange(1) \
                      and maxAuthAge(60)";
        // Strict parse refuses on write.
        assert!(PasswordRules::parse(legacy).is_err());
        // Stored parse keeps all active rules enforced after upgrading from earlier releases.
        let rules = PasswordRules::parse_stored(legacy).expect("legacy persisted policy loads");
        assert_eq!(rules.check("short", ANA), Err(RuleViolation::TooShort(12)));
        assert_eq!(rules.check("twelve-chars-ok", ANA), Ok(()));
        assert!(rules.expires());
        assert_eq!(rules.max_auth_age(), Some(60));
        assert_eq!(rules.recovery_codes_warning_threshold(), None);
        assert!(rules.inert().contains(&"hashAlgorithm".to_string()));
        assert!(rules.inert().contains(&"hashIterations".to_string()));
        assert!(rules
            .inert()
            .contains(&"recoveryCodesWarningThreshold".to_string()));
        // Truly unknown / corrupted rules still fail closed on read.
        assert!(PasswordRules::parse_stored("length(12) and unknownRule(1)").is_err());
    }

    #[test]
    fn rule_violations_map_to_keycloak_message_keys_and_params() {
        assert_eq!(
            RuleViolation::TooShort(12).keycloak_message_key(),
            "invalidPasswordMinLengthMessage"
        );
        assert_eq!(RuleViolation::TooShort(12).keycloak_params(), vec!["12"]);
        assert_eq!(
            RuleViolation::TooLong(64).keycloak_message_key(),
            "invalidPasswordMaxLengthMessage"
        );
        assert_eq!(RuleViolation::TooLong(64).keycloak_params(), vec!["64"]);
        assert_eq!(
            RuleViolation::Digits(2).keycloak_message_key(),
            "invalidPasswordMinDigitsMessage"
        );
        assert_eq!(
            RuleViolation::LowerCase(1).keycloak_message_key(),
            "invalidPasswordMinLowerCaseMessage"
        );
        assert_eq!(
            RuleViolation::UpperCase(1).keycloak_message_key(),
            "invalidPasswordMinUpperCaseMessage"
        );
        assert_eq!(
            RuleViolation::SpecialChars(1).keycloak_message_key(),
            "invalidPasswordMinSpecialCharsMessage"
        );
        assert_eq!(
            RuleViolation::UserName.keycloak_message_key(),
            "invalidPasswordNotUsernameMessage"
        );
        assert_eq!(
            RuleViolation::ContainsUserName.keycloak_message_key(),
            "invalidPasswordNotContainsUsernameMessage"
        );
        assert_eq!(
            RuleViolation::Email.keycloak_message_key(),
            "invalidPasswordNotEmailMessage"
        );
        assert_eq!(
            RuleViolation::Pattern.keycloak_message_key(),
            "invalidPasswordRegexPatternMessage"
        );
        assert_eq!(
            RuleViolation::Common.keycloak_message_key(),
            "invalidPasswordBlacklistedMessage"
        );
        assert_eq!(
            RuleViolation::History(3).keycloak_message_key(),
            "invalidPasswordHistoryMessage"
        );
        assert_eq!(RuleViolation::History(3).keycloak_params(), vec!["3"]);
        assert_eq!(
            RuleViolation::Age(30).keycloak_message_key(),
            "invalidPasswordMinAgeMessage"
        );
        assert_eq!(RuleViolation::Age(30).keycloak_params(), vec!["30"]);
        assert_eq!(
            RuleViolation::Unreadable.keycloak_message_key(),
            "invalidPasswordGenericMessage"
        );
    }
}
