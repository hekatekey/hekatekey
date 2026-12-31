//! Localized, non-sensitive formatting of password policy violations for
//! hosted HTML pages (`UPDATE_PASSWORD`, self-registration, password reset,
//! and Account Console password change).

use super::i18n::Locale;
use crate::auth::new_password::PasswordViolation;

const FLASH_PREFIX: &str = "password_policy:";

/// Encode `violations` into a compact, locale-independent flash token that
/// holds only rule identifiers and integer thresholds (never passwords or PII).
pub(crate) fn encode_flash(violations: &[PasswordViolation]) -> String {
    let mut out = String::from(FLASH_PREFIX);
    for (idx, v) in violations.iter().enumerate() {
        if idx > 0 {
            out.push(';');
        }
        match *v {
            PasswordViolation::TooShort(n) => out.push_str(&format!("min={n}")),
            PasswordViolation::TooLong(n) => out.push_str(&format!("max={n}")),
            PasswordViolation::Digits(n) => out.push_str(&format!("digits={n}")),
            PasswordViolation::LowerCase(n) => out.push_str(&format!("lower={n}")),
            PasswordViolation::UpperCase(n) => out.push_str(&format!("upper={n}")),
            PasswordViolation::SpecialChars(n) => out.push_str(&format!("special={n}")),
            PasswordViolation::UserName => out.push_str("not_username"),
            PasswordViolation::ContainsUserName => out.push_str("not_contains_username"),
            PasswordViolation::Email => out.push_str("not_email"),
            PasswordViolation::Pattern => out.push_str("pattern"),
            PasswordViolation::Common => out.push_str("common"),
            PasswordViolation::BreachedInHibp => out.push_str("hibp"),
            PasswordViolation::History(n) => out.push_str(&format!("history={n}")),
            PasswordViolation::Age(days) => out.push_str(&format!("age={days}")),
            PasswordViolation::Unreadable => out.push_str("unreadable"),
        }
    }
    out
}

/// Decode a flash string produced by [`encode_flash`] into a localized message,
/// or return `None` if `raw` is not an encoded password policy flash.
pub(crate) fn decode_flash(locale: Locale, raw: &str) -> Option<String> {
    let body = raw.strip_prefix(FLASH_PREFIX)?;
    let mut violations = Vec::new();
    for item in body.split(';').filter(|s| !s.is_empty()) {
        let parsed = match item.split_once('=') {
            Some(("min", n)) => n.parse().ok().map(PasswordViolation::TooShort),
            Some(("max", n)) => n.parse().ok().map(PasswordViolation::TooLong),
            Some(("digits", n)) => n.parse().ok().map(PasswordViolation::Digits),
            Some(("lower", n)) => n.parse().ok().map(PasswordViolation::LowerCase),
            Some(("upper", n)) => n.parse().ok().map(PasswordViolation::UpperCase),
            Some(("special", n)) => n.parse().ok().map(PasswordViolation::SpecialChars),
            Some(("history", n)) => n.parse().ok().map(PasswordViolation::History),
            Some(("age", n)) => n.parse().ok().map(PasswordViolation::Age),
            None => match item {
                "not_username" => Some(PasswordViolation::UserName),
                "not_contains_username" => Some(PasswordViolation::ContainsUserName),
                "not_email" => Some(PasswordViolation::Email),
                "pattern" => Some(PasswordViolation::Pattern),
                "common" => Some(PasswordViolation::Common),
                "hibp" => Some(PasswordViolation::BreachedInHibp),
                "unreadable" => Some(PasswordViolation::Unreadable),
                _ => None,
            },
            _ => None,
        };
        if let Some(v) = parsed {
            violations.push(v);
        }
    }
    if violations.is_empty() {
        return None;
    }
    Some(format_violations(locale, &violations))
}

/// Render a localized human-readable explanation listing every violated rule.
pub(crate) fn format_violations(locale: Locale, violations: &[PasswordViolation]) -> String {
    if violations.is_empty() {
        return match locale {
            Locale::En => "That password does not meet the organization's policy.".to_string(),
            Locale::PtBr => "Essa senha não atende à política da organização.".to_string(),
        };
    }
    let parts: Vec<String> = violations.iter().map(|v| describe(locale, *v)).collect();
    match locale {
        Locale::En => format!("Password does not meet requirements: {}.", parts.join("; ")),
        Locale::PtBr => format!("A senha não atende aos requisitos: {}.", parts.join("; ")),
    }
}

fn describe(locale: Locale, violation: PasswordViolation) -> String {
    match (locale, violation) {
        (Locale::En, PasswordViolation::TooShort(n)) => {
            if n == 1 {
                "at least 1 character".to_string()
            } else {
                format!("at least {n} characters")
            }
        }
        (Locale::PtBr, PasswordViolation::TooShort(n)) => {
            if n == 1 {
                "pelo menos 1 caractere".to_string()
            } else {
                format!("pelo menos {n} caracteres")
            }
        }
        (Locale::En, PasswordViolation::TooLong(n)) => format!("at most {n} characters"),
        (Locale::PtBr, PasswordViolation::TooLong(n)) => format!("no máximo {n} caracteres"),
        (Locale::En, PasswordViolation::Digits(n)) => {
            if n == 1 {
                "at least 1 digit".to_string()
            } else {
                format!("at least {n} digits")
            }
        }
        (Locale::PtBr, PasswordViolation::Digits(n)) => {
            if n == 1 {
                "pelo menos 1 dígito".to_string()
            } else {
                format!("pelo menos {n} dígitos")
            }
        }
        (Locale::En, PasswordViolation::LowerCase(n)) => {
            if n == 1 {
                "at least 1 lowercase letter".to_string()
            } else {
                format!("at least {n} lowercase letters")
            }
        }
        (Locale::PtBr, PasswordViolation::LowerCase(n)) => {
            if n == 1 {
                "pelo menos 1 letra minúscula".to_string()
            } else {
                format!("pelo menos {n} letras minúsculas")
            }
        }
        (Locale::En, PasswordViolation::UpperCase(n)) => {
            if n == 1 {
                "at least 1 uppercase letter".to_string()
            } else {
                format!("at least {n} uppercase letters")
            }
        }
        (Locale::PtBr, PasswordViolation::UpperCase(n)) => {
            if n == 1 {
                "pelo menos 1 letra maiúscula".to_string()
            } else {
                format!("pelo menos {n} letras maiúsculas")
            }
        }
        (Locale::En, PasswordViolation::SpecialChars(n)) => {
            if n == 1 {
                "at least 1 special character".to_string()
            } else {
                format!("at least {n} special characters")
            }
        }
        (Locale::PtBr, PasswordViolation::SpecialChars(n)) => {
            if n == 1 {
                "pelo menos 1 caractere especial".to_string()
            } else {
                format!("pelo menos {n} caracteres especiais")
            }
        }
        (Locale::En, PasswordViolation::UserName) => "must not equal the username".to_string(),
        (Locale::PtBr, PasswordViolation::UserName) => {
            "não pode ser igual ao nome de usuário".to_string()
        }
        (Locale::En, PasswordViolation::ContainsUserName) => {
            "must not contain the username".to_string()
        }
        (Locale::PtBr, PasswordViolation::ContainsUserName) => {
            "não pode conter o nome de usuário".to_string()
        }
        (Locale::En, PasswordViolation::Email) => "must not equal the email address".to_string(),
        (Locale::PtBr, PasswordViolation::Email) => {
            "não pode ser igual ao endereço de e-mail".to_string()
        }
        (Locale::En, PasswordViolation::Pattern) => "must match the required format".to_string(),
        (Locale::PtBr, PasswordViolation::Pattern) => "deve seguir o formato exigido".to_string(),
        (Locale::En, PasswordViolation::Common) => {
            "must not be a commonly breached password".to_string()
        }
        (Locale::PtBr, PasswordViolation::Common) => {
            "não pode ser uma senha comum ou vazada".to_string()
        }
        (Locale::En, PasswordViolation::BreachedInHibp) => {
            "must not appear in known data breaches".to_string()
        }
        (Locale::PtBr, PasswordViolation::BreachedInHibp) => {
            "não pode constar em vazamentos de dados conhecidos".to_string()
        }
        (Locale::En, PasswordViolation::History(n)) => {
            format!("must not reuse the current or last {n} passwords")
        }
        (Locale::PtBr, PasswordViolation::History(n)) => {
            format!("não pode reutilizar a senha atual ou as últimas {n} senhas")
        }
        (Locale::En, PasswordViolation::Age(days)) => {
            format!("must not reuse a password used in the last {days} days")
        }
        (Locale::PtBr, PasswordViolation::Age(days)) => {
            format!("não pode reutilizar uma senha usada nos últimos {days} dias")
        }
        (Locale::En, PasswordViolation::Unreadable) => {
            "the organization's password policy could not be read".to_string()
        }
        (Locale::PtBr, PasswordViolation::Unreadable) => {
            "a política de senha da organização não pôde ser lida".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flash_round_trips_and_formats_in_english_and_portuguese() {
        let violations = vec![
            PasswordViolation::TooShort(12),
            PasswordViolation::UpperCase(1),
            PasswordViolation::Digits(2),
            PasswordViolation::SpecialChars(1),
            PasswordViolation::UserName,
        ];
        let token = encode_flash(&violations);
        assert!(token.starts_with(FLASH_PREFIX));

        let en = decode_flash(Locale::En, &token).unwrap();
        assert!(en.contains("at least 12 characters"), "{en}");
        assert!(en.contains("at least 1 uppercase letter"), "{en}");
        assert!(en.contains("at least 2 digits"), "{en}");
        assert!(en.contains("at least 1 special character"), "{en}");
        assert!(en.contains("must not equal the username"), "{en}");

        let pt = decode_flash(Locale::PtBr, &token).unwrap();
        assert!(pt.contains("pelo menos 12 caracteres"), "{pt}");
        assert!(pt.contains("pelo menos 1 letra maiúscula"), "{pt}");
        assert!(pt.contains("pelo menos 2 dígitos"), "{pt}");
        assert!(pt.contains("pelo menos 1 caractere especial"), "{pt}");
        assert!(pt.contains("não pode ser igual ao nome de usuário"), "{pt}");
    }

    #[test]
    fn non_policy_flash_keys_return_none() {
        assert_eq!(decode_flash(Locale::En, "action.error.password_weak"), None);
        assert_eq!(decode_flash(Locale::En, "password_policy:"), None);
        assert_eq!(decode_flash(Locale::En, "password_policy:unknown=1"), None);
    }
}
