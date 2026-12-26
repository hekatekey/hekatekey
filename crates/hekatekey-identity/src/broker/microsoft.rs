//! Microsoft's tenants: which directory an ID token is from, and which are
//! allowed.
//!
//! `common`, `organizations` and `consumers` take users of many directories,
//! and each token's `iss` names its own by the `tid` claim. So the issuer is
//! checked against the token's `tid`, and `tid` against the kind of account
//! allowed.

use serde_json::{Map, Value};
use uuid::Uuid;

use super::BrokerError;

/// The directory of every personal account.
pub const PERSONAL_TENANT: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";

/// The tenants an issuer URL takes when it is not one directory's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ManyTenants {
    Any,
    WorkOrSchool,
}

/// The parts of an issuer around its tenant: `https://host/{tenant}/v2.0`.
fn split(issuer: &str) -> Option<(&str, &str, &str)> {
    let path = issuer.strip_prefix("https://")?.find('/')? + "https://".len();
    let (host, rest) = issuer.split_at(path + 1);
    let end = rest.find('/').unwrap_or(rest.len());
    Some((host, &rest[..end], &rest[end..]))
}

fn many(issuer: &str) -> Option<ManyTenants> {
    match split(issuer)?.1 {
        "common" => Some(ManyTenants::Any),
        "organizations" => Some(ManyTenants::WorkOrSchool),
        _ => None,
    }
}

/// The `iss` a token with these claims must have under `issuer`.
pub(super) fn expected_issuer(
    issuer: &str,
    claims: &Map<String, Value>,
) -> Result<String, BrokerError> {
    let refused = |reason: &str| BrokerError::InvalidClaims(reason.to_string());
    let Some((host, tenant, rest)) = split(issuer) else {
        return Ok(issuer.to_string());
    };
    if tenant == "consumers" {
        return Ok(format!("{host}{PERSONAL_TENANT}{rest}"));
    }
    let Some(tenants) = many(issuer) else {
        return Ok(issuer.to_string());
    };
    let tid = claims.get("tid").and_then(Value::as_str);
    let tid = tid
        .filter(|tid| is_directory_id(tid))
        .ok_or_else(|| refused("the token does not say which directory it is from (tid)"))?;
    if tenants == ManyTenants::WorkOrSchool && tid == PERSONAL_TENANT {
        return Err(refused("personal accounts are not allowed"));
    }
    Ok(format!("{host}{tid}{rest}"))
}

fn is_directory_id(raw: &str) -> bool {
    Uuid::try_parse(raw).is_ok_and(|id| id.hyphenated().to_string() == raw)
}

/// Who a token from `iss`, already checked, is about: `{tid}:{oid}`. Unlike
/// `sub`, `oid` is the same for every application registered there.
pub(super) fn subject(iss: &str, claims: &Map<String, Value>) -> Result<String, BrokerError> {
    let refused = |reason: &str| BrokerError::InvalidClaims(reason.to_string());
    let id = |name: &str| {
        let value = claims.get(name).and_then(Value::as_str);
        value.filter(|value| is_directory_id(value))
    };
    let tid = id("tid")
        .filter(|tid| split(iss).is_some_and(|(_, tenant, _)| tenant == *tid))
        .ok_or_else(|| refused("the token does not say which directory it is from (tid)"))?;
    let oid = id("oid")
        .ok_or_else(|| refused("the token does not say who the user is in the directory (oid)"))?;
    Ok(format!("{tid}:{oid}"))
}

/// Whether both issuers are of one Microsoft, whatever their tenants: a
/// [`subject`] of one is the same person at the other.
pub(super) fn same_cloud(one: &str, other: &str) -> bool {
    let [one, other] = [one, other].map(|issuer| issuer.trim_end_matches('/'));
    match (split(one), split(other)) {
        (Some((host, _, rest)), Some((other_host, _, other_rest))) => {
            (host, rest) == (other_host, other_rest)
        }
        _ => one == other,
    }
}

/// What the tenant in an issuer URL is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tenant {
    /// One directory, by its id.
    Directory,
    /// One directory, by a domain: its id is known only by asking.
    Domain,
    /// Accounts of many directories.
    Many,
}

pub fn tenant(issuer: &str) -> Tenant {
    match split(issuer) {
        Some((_, "common" | "organizations" | "consumers", _)) => Tenant::Many,
        Some((_, tenant, _)) if tenant.contains('.') => Tenant::Domain,
        _ => Tenant::Directory,
    }
}

/// Where Microsoft tells the directory of `issuer`'s tenant.
pub fn tenant_metadata_url(issuer: &str) -> String {
    format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    )
}

/// The issuer of the one directory that `issuer`'s domain name stands for, by
/// Microsoft's `document`.
pub fn tenant_issuer(issuer: &str, document: &Value) -> Result<String, BrokerError> {
    let refused = || BrokerError::InvalidDiscovery("it names no directory".into());
    let (host, _, rest) = split(issuer).ok_or_else(refused)?;
    let told = document.get("issuer").and_then(Value::as_str);
    let told = told.ok_or_else(refused)?;
    match split(told) {
        Some((h, tenant, r)) if h == host && r == rest && is_directory_id(tenant) => {
            Ok(told.to_string())
        }
        _ => Err(refused()),
    }
}

/// Whether Microsoft says the account's email is of a domain its directory
/// proved to own (`xms_edov`, an optional claim). Nothing else about `email`
/// is checked by anyone: a directory's administrators write what they want.
pub(super) fn email_verified(claims: &Map<String, Value>) -> bool {
    match claims.get("xms_edov") {
        Some(Value::Bool(yes)) => *yes,
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        Some(Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const CONTOSO: &str = "0f0f0f0f-6c67-4c5b-b112-36a304b66dad";

    fn expected(tenant: &str, tid: Value) -> Result<String, BrokerError> {
        let claims = json!({ "tid": tid });
        expected_issuer(
            &format!("https://login.microsoftonline.com/{tenant}/v2.0"),
            claims.as_object().unwrap(),
        )
    }

    fn of(tenant: &str) -> String {
        format!("https://login.microsoftonline.com/{tenant}/v2.0")
    }

    #[test]
    fn many_tenants_are_told_apart_by_the_token() {
        assert_eq!(expected("common", json!(CONTOSO)), Ok(of(CONTOSO)));
        assert_eq!(
            expected("common", json!(PERSONAL_TENANT)),
            Ok(of(PERSONAL_TENANT))
        );
        assert_eq!(expected("organizations", json!(CONTOSO)), Ok(of(CONTOSO)));
        assert!(expected("organizations", json!(PERSONAL_TENANT)).is_err());
        assert_eq!(
            expected("consumers", json!(CONTOSO)),
            Ok(of(PERSONAL_TENANT))
        );
        // One directory is that directory, whatever the token says.
        assert_eq!(expected(CONTOSO, json!(PERSONAL_TENANT)), Ok(of(CONTOSO)));
        for tid in [
            json!(null),
            json!("x/../y"),
            json!("common"),
            json!(CONTOSO.to_uppercase()),
        ] {
            assert!(expected("common", tid.clone()).is_err(), "{tid}");
        }
    }

    #[test]
    fn a_user_is_known_by_directory_and_object() {
        const ADA: &str = "00000000-0000-0000-66f3-3332eca7ea81";
        let of_token = |tid: Value, oid: Value| {
            let claims = json!({ "tid": tid, "oid": oid, "sub": "pairwise" });
            subject(&of(CONTOSO), claims.as_object().unwrap())
        };
        assert_eq!(
            of_token(json!(CONTOSO), json!(ADA)),
            Ok(format!("{CONTOSO}:{ADA}"))
        );
        for (tid, oid) in [
            (json!(CONTOSO), json!(null)),
            (json!(CONTOSO), json!("ada")),
            (json!(null), json!(ADA)),
            // Not the directory that signed.
            (json!(PERSONAL_TENANT), json!(ADA)),
        ] {
            assert!(of_token(tid.clone(), oid.clone()).is_err(), "{tid} {oid}");
        }
        assert!(same_cloud(&of("common"), &of(CONTOSO)));
        assert!(same_cloud(&of("common"), &format!("{}/", of(CONTOSO))));
        assert!(!same_cloud(
            &of(CONTOSO),
            &format!("https://login.microsoftonline.us/{CONTOSO}/v2.0")
        ));
    }

    #[test]
    fn a_domain_stands_for_the_directory_microsoft_names() {
        let issuer = of("contoso.com");
        assert_eq!(
            tenant_issuer(&issuer, &json!({ "issuer": of(CONTOSO) })),
            Ok(of(CONTOSO))
        );
        for told in [
            json!({}),
            json!({"issuer": of("{tenantid}")}),
            json!({"issuer": format!("https://evil.test/{CONTOSO}/v2.0")}),
        ] {
            assert!(tenant_issuer(&issuer, &told).is_err(), "{told}");
        }
    }

    #[test]
    fn only_xms_edov_verifies_an_email() {
        let said = |v: Value| email_verified(v.as_object().unwrap());
        assert!(said(json!({"xms_edov": true})));
        assert!(said(json!({"xms_edov": "1"})));
        assert!(!said(json!({"xms_edov": false})));
        assert!(!said(json!({"email_verified": true})));
    }
}
