//! Distinguished names: the RFC 4514 string form a `tls_client_auth`
//! client registers (`tls_client_auth_subject_dn`), the ASN.1 form a
//! certificate carries, and the comparison between them.
//!
//! RFC 8705 §2.1.2 names RFC 4514 for the string form; two names are equal
//! when RFC 4517 `distinguishedNameMatch` says so, not when their strings
//! are:
//!
//! - the same number of RDNs, in the same order (the string form lists the
//!   RDNs last to first — `CN=client,O=Example,C=US` is the sequence
//!   `C`, `O`, `CN`);
//! - each RDN the same *set* of attribute-value pairs (`+`-joined pairs in
//!   any order);
//! - each pair the same attribute type — by OID, however it was written
//!   (`CN`, `cn`, `commonName`, `2.5.4.3`) — and a value equal under that
//!   type's matching rule: `caseIgnoreMatch` for the directory-string
//!   attributes a certificate subject uses (`CN`, `O`, `OU`, `C`, `L`, `ST`,
//!   `DC`, `emailAddress`, `serialNumber`, …) after RFC 4518 string
//!   preparation (NFKC, insignificant-space handling: leading, trailing and
//!   repeated spaces do not count), and exact comparison of the prepared
//!   strings for attribute types this module does not know;
//! - a value written as `#` + hex (RFC 4514 §2.4) is the BER encoding of the
//!   value, compared byte for byte with the certificate's encoding.
//!
//! Escapes (`\,`, `\+`, `\"`, `\\`, `\<`, `\>`, `\;`, `\=`, `\#`, `\ ` and
//! `\` + two hex digits, which may spell UTF-8) are understood; spaces
//! around `,`, `+` and `=` are tolerated. A certificate value in a string
//! type this module cannot decode is only matched by the `#` form.

use unicode_normalization::UnicodeNormalization;
use x509_cert::der::{Encode, Tag, Tagged};

/// Attribute types known by name, with whether their equality rule
/// ignores case (RFC 4519, RFC 4514 §3, and the PKCS #9 / CA/B Forum
/// attributes certificates use).
const ATTRIBUTE_TYPES: &[(&[&str], &str, bool)] = &[
    (&["cn", "commonname"], "2.5.4.3", true),
    (&["sn", "surname"], "2.5.4.4", true),
    (&["serialnumber"], "2.5.4.5", true),
    (&["c", "countryname"], "2.5.4.6", true),
    (&["l", "localityname"], "2.5.4.7", true),
    (&["st", "stateorprovincename"], "2.5.4.8", true),
    (&["street", "streetaddress"], "2.5.4.9", true),
    (&["o", "organizationname"], "2.5.4.10", true),
    (&["ou", "organizationalunitname"], "2.5.4.11", true),
    (&["title"], "2.5.4.12", true),
    (&["businesscategory"], "2.5.4.15", true),
    (&["postalcode"], "2.5.4.17", true),
    (&["name"], "2.5.4.41", true),
    (&["gn", "givenname"], "2.5.4.42", true),
    (&["initials"], "2.5.4.43", true),
    (&["generationqualifier"], "2.5.4.44", true),
    (&["dnqualifier"], "2.5.4.46", false),
    (&["pseudonym"], "2.5.4.65", true),
    (&["organizationidentifier"], "2.5.4.97", true),
    (
        &["dc", "domaincomponent"],
        "0.9.2342.19200300.100.1.25",
        true,
    ),
    (&["uid", "userid"], "0.9.2342.19200300.100.1.1", true),
    (
        &["emailaddress", "email", "e"],
        "1.2.840.113549.1.9.1",
        true,
    ),
    (
        &["jurisdictionc", "jurisdictioncountryname"],
        "1.3.6.1.4.1.311.60.2.1.3",
        true,
    ),
    (
        &["jurisdictionst", "jurisdictionstateorprovincename"],
        "1.3.6.1.4.1.311.60.2.1.2",
        true,
    ),
    (
        &["jurisdictionl", "jurisdictionlocalityname"],
        "1.3.6.1.4.1.311.60.2.1.1",
        true,
    ),
];

/// The short name RFC 4514 §3 (or common use) gives `oid`, for display.
fn short_name(oid: &str) -> Option<&'static str> {
    ATTRIBUTE_TYPES
        .iter()
        .find(|(_, known, _)| *known == oid)
        .map(|(names, _, _)| match names[0] {
            "cn" => "CN",
            "c" => "C",
            "l" => "L",
            "st" => "ST",
            "street" => "STREET",
            "o" => "O",
            "ou" => "OU",
            "dc" => "DC",
            "uid" => "UID",
            "sn" => "SN",
            "gn" => "GN",
            "emailaddress" => "emailAddress",
            "serialnumber" => "serialNumber",
            other => other,
        })
}

fn ignores_case(oid: &str) -> bool {
    ATTRIBUTE_TYPES
        .iter()
        .find(|(_, known, _)| *known == oid)
        .is_some_and(|(_, _, ignore)| *ignore)
}

/// Why a DN string was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DnError {
    #[error("expected `type=value` at position {0}")]
    MissingEquals(usize),
    #[error("unknown attribute type `{0}` (use a name from RFC 4514 or a numeric OID)")]
    UnknownType(String),
    #[error("bad escape at position {0}")]
    BadEscape(usize),
    #[error("`{0}` must be escaped in a value (position {1})")]
    Unescaped(char, usize),
    #[error("bad hex value at position {0}")]
    BadHex(usize),
    #[error("a value is not valid UTF-8")]
    NotUtf8,
    #[error("an empty relative distinguished name")]
    EmptyRdn,
}

/// One attribute-value pair.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ava {
    /// The attribute type's OID, dotted.
    oid: String,
    /// The value as text, when it is text (a `#` value in a string, or a
    /// certificate value in a string type this module cannot decode, has
    /// none).
    text: Option<String>,
    /// The value's encoding: from a certificate, its DER; from a string,
    /// the bytes of a `#` value (empty otherwise).
    encoded: Vec<u8>,
}

impl Ava {
    fn matches(&self, other: &Ava) -> bool {
        if self.oid != other.oid {
            return false;
        }
        match (&self.text, &other.text) {
            // A `#` value on either side: the encodings.
            (None, _) | (_, None) => {
                !self.encoded.is_empty()
                    && !other.encoded.is_empty()
                    && self.encoded == other.encoded
            }
            (Some(a), Some(b)) => {
                let fold = ignores_case(&self.oid);
                prepare(a, fold) == prepare(b, fold)
            }
        }
    }
}

/// RFC 4518 preparation, as far as matching needs: NFKC, then
/// insignificant spaces removed, then (for case-insensitive rules) case
/// folded.
pub(crate) fn prepare(value: &str, fold: bool) -> String {
    let normalized: String = value.nfkc().collect();
    let spaced = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    if fold {
        spaced.to_lowercase()
    } else {
        spaced
    }
}

/// A distinguished name: its RDNs in ASN.1 order (the first is the most
/// significant, e.g. `C`; the string form lists them the other way round).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct DistinguishedName {
    rdns: Vec<Vec<Ava>>,
}

impl DistinguishedName {
    /// Whether it has no RDN at all.
    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }

    /// The text value of the most-specific (last in ASN.1 order) attribute
    /// matching `oid`.
    pub fn first_attribute(&self, oid: &str) -> Option<&str> {
        for rdn in self.rdns.iter().rev() {
            for ava in rdn {
                if ava.oid == oid {
                    if let Some(text) = &ava.text {
                        return Some(text.as_str());
                    }
                }
            }
        }
        None
    }

    /// Common Name (`CN`, OID `2.5.4.3`), if present.
    pub fn common_name(&self) -> Option<&str> {
        self.first_attribute("2.5.4.3")
    }

    /// Email address (`emailAddress`, OID `1.2.840.113549.1.9.1`), if present.
    pub fn email_address(&self) -> Option<&str> {
        self.first_attribute("1.2.840.113549.1.9.1")
    }

    /// Canonical lowercase RFC 4514 representation (mirroring Java
    /// `X500Principal.CANONICAL` for `x509-cert-auth.canonical-dn-enabled`).
    pub fn canonical_string(&self) -> String {
        self.to_string().to_lowercase()
    }

    /// `distinguishedNameMatch` — see the module doc comment.
    pub fn matches(&self, other: &DistinguishedName) -> bool {
        self.rdns.len() == other.rdns.len()
            && self
                .rdns
                .iter()
                .zip(&other.rdns)
                .all(|(a, b)| rdn_matches(a, b))
    }

    /// A certificate's name.
    pub fn from_name(name: &x509_cert::name::Name) -> Self {
        let rdns = name
            .0
            .iter()
            .map(|rdn| {
                rdn.0
                    .iter()
                    .map(|atv| Ava {
                        oid: atv.oid.to_string(),
                        text: decode_string(atv.value.tag(), atv.value.value()),
                        encoded: atv.value.to_der().unwrap_or_default(),
                    })
                    .collect()
            })
            .collect();
        DistinguishedName { rdns }
    }

    /// Parse the RFC 4514 string form.
    pub fn parse(input: &str) -> Result<Self, DnError> {
        let mut rdns: Vec<Vec<Ava>> = Vec::new();
        let chars: Vec<char> = input.chars().collect();
        let mut at = 0;
        let skip_spaces = |at: &mut usize| {
            while *at < chars.len() && chars[*at] == ' ' {
                *at += 1;
            }
        };
        skip_spaces(&mut at);
        if at == chars.len() {
            return Ok(DistinguishedName::default());
        }
        let mut current: Vec<Ava> = Vec::new();
        loop {
            // attributeType
            skip_spaces(&mut at);
            let start = at;
            while at < chars.len() && chars[at] != '=' && chars[at] != ',' && chars[at] != '+' {
                at += 1;
            }
            if at == chars.len() || chars[at] != '=' {
                return Err(DnError::MissingEquals(start));
            }
            let name: String = chars[start..at]
                .iter()
                .collect::<String>()
                .trim()
                .to_string();
            let oid = attribute_oid(&name)?;
            at += 1; // '='
            skip_spaces(&mut at);
            // attributeValue
            let ava = if at < chars.len() && chars[at] == '#' {
                let hex_start = at;
                at += 1;
                let mut hex = String::new();
                while at < chars.len() && chars[at] != ',' && chars[at] != '+' {
                    hex.push(chars[at]);
                    at += 1;
                }
                let hex = hex.trim_end();
                // Every character one byte: what follows cuts the text in pairs.
                let digits = hex.bytes().all(|b| b.is_ascii_hexdigit());
                if hex.is_empty() || !digits || !hex.len().is_multiple_of(2) {
                    return Err(DnError::BadHex(hex_start));
                }
                let bytes = (0..hex.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                    .collect::<Result<Vec<u8>, _>>()
                    .map_err(|_| DnError::BadHex(hex_start))?;
                Ava {
                    oid,
                    text: None,
                    encoded: bytes,
                }
            } else {
                let mut bytes: Vec<u8> = Vec::new();
                while at < chars.len() && chars[at] != ',' && chars[at] != '+' {
                    let c = chars[at];
                    match c {
                        '\\' => {
                            let next = *chars.get(at + 1).ok_or(DnError::BadEscape(at))?;
                            if next.is_ascii_hexdigit() {
                                let pair: String = chars
                                    .get(at + 1..at + 3)
                                    .ok_or(DnError::BadEscape(at))?
                                    .iter()
                                    .collect();
                                bytes.push(
                                    u8::from_str_radix(&pair, 16)
                                        .map_err(|_| DnError::BadEscape(at))?,
                                );
                                at += 3;
                            } else if "\\\"+,;<>=# ".contains(next) {
                                let mut buf = [0u8; 4];
                                bytes.extend_from_slice(next.encode_utf8(&mut buf).as_bytes());
                                at += 2;
                            } else {
                                return Err(DnError::BadEscape(at));
                            }
                        }
                        '"' | ';' | '<' | '>' => return Err(DnError::Unescaped(c, at)),
                        _ => {
                            let mut buf = [0u8; 4];
                            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                            at += 1;
                        }
                    }
                }
                let text = String::from_utf8(bytes).map_err(|_| DnError::NotUtf8)?;
                Ava {
                    oid,
                    text: Some(text),
                    encoded: Vec::new(),
                }
            };
            current.push(ava);
            if at == chars.len() {
                rdns.push(std::mem::take(&mut current));
                break;
            }
            let separator = chars[at];
            at += 1;
            if separator == ',' {
                rdns.push(std::mem::take(&mut current));
            }
            skip_spaces(&mut at);
            if at == chars.len() {
                return Err(DnError::EmptyRdn);
            }
        }
        rdns.reverse();
        Ok(DistinguishedName { rdns })
    }
}

fn rdn_matches(a: &[Ava], b: &[Ava]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // A set: every pair of `a` pairs off with a distinct pair of `b`.
    let mut used = vec![false; b.len()];
    a.iter().all(|ava| {
        match b
            .iter()
            .enumerate()
            .find(|(index, other)| !used[*index] && ava.matches(other))
        {
            Some((index, _)) => {
                used[index] = true;
                true
            }
            None => false,
        }
    })
}

fn attribute_oid(name: &str) -> Result<String, DnError> {
    let lower = name.to_ascii_lowercase();
    let bare = lower.strip_prefix("oid.").unwrap_or(&lower);
    let numeric = bare.split('.').count() >= 2
        && bare
            .split('.')
            .all(|arc| !arc.is_empty() && arc.bytes().all(|b| b.is_ascii_digit()));
    if numeric {
        return Ok(bare.to_string());
    }
    ATTRIBUTE_TYPES
        .iter()
        .find(|(names, _, _)| names.contains(&bare))
        .map(|(_, oid, _)| oid.to_string())
        .ok_or_else(|| DnError::UnknownType(name.to_string()))
}

/// The text of a directory string value, for the string types
/// certificates use.
fn decode_string(tag: Tag, value: &[u8]) -> Option<String> {
    match tag {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::VisibleString
        | Tag::NumericString => String::from_utf8(value.to_vec()).ok(),
        // T.61 in theory; Latin-1 in practice.
        Tag::TeletexString => Some(value.iter().map(|&b| b as char).collect()),
        Tag::BmpString => {
            if !value.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = value
                .chunks(2)
                .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                .collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

impl std::fmt::Display for DistinguishedName {
    /// The RFC 4514 string form.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let rdns: Vec<String> = self
            .rdns
            .iter()
            .rev()
            .map(|rdn| {
                rdn.iter()
                    .map(|ava| {
                        let name = short_name(&ava.oid)
                            .map(str::to_string)
                            .unwrap_or_else(|| ava.oid.clone());
                        let value = match &ava.text {
                            Some(text) => escape(text),
                            None => format!(
                                "#{}",
                                ava.encoded
                                    .iter()
                                    .map(|b| format!("{b:02x}"))
                                    .collect::<String>()
                            ),
                        };
                        format!("{name}={value}")
                    })
                    .collect::<Vec<_>>()
                    .join("+")
            })
            .collect();
        f.write_str(&rdns.join(","))
    }
}

/// RFC 4514 §2.4 escaping.
fn escape(value: &str) -> String {
    let count = value.chars().count();
    let mut out = String::with_capacity(value.len());
    for (index, c) in value.chars().enumerate() {
        match c {
            '"' | '+' | ',' | ';' | '<' | '>' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            '#' if index == 0 => out.push_str("\\#"),
            ' ' if index == 0 || index + 1 == count => out.push_str("\\ "),
            '\0' => out.push_str("\\00"),
            _ => out.push(c),
        }
    }
    out
}
