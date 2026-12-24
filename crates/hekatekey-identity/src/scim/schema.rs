//! The schemas this service provider implements (RFC 7643 §4, §7, §8.7):
//! the core `User` with the enterprise extension, and `Group`, as static
//! attribute definitions. Every other part of the SCIM module is driven by
//! these definitions — validation, filters (case exactness, types), PATCH
//! (mutability), projection (`returned`) and `/Schemas` itself — so what
//! `/Schemas` advertises is exactly what the server does.

use serde_json::{json, Map, Value};

use super::{ENTERPRISE_USER_SCHEMA, GROUP_SCHEMA, SCHEMA_SCHEMA, USER_SCHEMA};

/// An attribute's data type (RFC 7643 §2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttrType {
    String,
    Boolean,
    Decimal,
    Integer,
    DateTime,
    Binary,
    Reference,
    Complex,
}

impl AttrType {
    pub fn as_str(self) -> &'static str {
        match self {
            AttrType::String => "string",
            AttrType::Boolean => "boolean",
            AttrType::Decimal => "decimal",
            AttrType::Integer => "integer",
            AttrType::DateTime => "dateTime",
            AttrType::Binary => "binary",
            AttrType::Reference => "reference",
            AttrType::Complex => "complex",
        }
    }
}

/// RFC 7643 §7 `mutability`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutability {
    ReadOnly,
    ReadWrite,
    Immutable,
    WriteOnly,
}

impl Mutability {
    pub fn as_str(self) -> &'static str {
        match self {
            Mutability::ReadOnly => "readOnly",
            Mutability::ReadWrite => "readWrite",
            Mutability::Immutable => "immutable",
            Mutability::WriteOnly => "writeOnly",
        }
    }
}

/// RFC 7643 §7 `returned`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Returned {
    Always,
    Never,
    Default,
    Request,
}

impl Returned {
    pub fn as_str(self) -> &'static str {
        match self {
            Returned::Always => "always",
            Returned::Never => "never",
            Returned::Default => "default",
            Returned::Request => "request",
        }
    }
}

/// RFC 7643 §7 `uniqueness`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Uniqueness {
    None,
    Server,
    Global,
}

impl Uniqueness {
    pub fn as_str(self) -> &'static str {
        match self {
            Uniqueness::None => "none",
            Uniqueness::Server => "server",
            Uniqueness::Global => "global",
        }
    }
}

/// One attribute definition (RFC 7643 §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttrDef {
    pub name: &'static str,
    pub ty: AttrType,
    pub multi_valued: bool,
    pub description: &'static str,
    pub required: bool,
    pub case_exact: bool,
    pub mutability: Mutability,
    pub returned: Returned,
    pub uniqueness: Uniqueness,
    pub canonical_values: &'static [&'static str],
    pub reference_types: &'static [&'static str],
    pub sub_attributes: &'static [AttrDef],
}

impl AttrDef {
    /// A single-valued, optional, case-insensitive, read-write string.
    const fn string(name: &'static str, description: &'static str) -> Self {
        AttrDef {
            name,
            ty: AttrType::String,
            multi_valued: false,
            description,
            required: false,
            case_exact: false,
            mutability: Mutability::ReadWrite,
            returned: Returned::Default,
            uniqueness: Uniqueness::None,
            canonical_values: &[],
            reference_types: &[],
            sub_attributes: &[],
        }
    }

    const fn typed(mut self, ty: AttrType) -> Self {
        self.ty = ty;
        self
    }

    const fn multi(mut self) -> Self {
        self.multi_valued = true;
        self
    }

    const fn required(mut self) -> Self {
        self.required = true;
        self
    }

    const fn case_exact(mut self) -> Self {
        self.case_exact = true;
        self
    }

    const fn mutability(mut self, mutability: Mutability) -> Self {
        self.mutability = mutability;
        self
    }

    const fn returned(mut self, returned: Returned) -> Self {
        self.returned = returned;
        self
    }

    const fn unique(mut self, uniqueness: Uniqueness) -> Self {
        self.uniqueness = uniqueness;
        self
    }

    const fn canonical(mut self, values: &'static [&'static str]) -> Self {
        self.canonical_values = values;
        self
    }

    const fn references(mut self, types: &'static [&'static str]) -> Self {
        self.ty = AttrType::Reference;
        self.reference_types = types;
        self
    }

    const fn complex(mut self, sub_attributes: &'static [AttrDef]) -> Self {
        self.ty = AttrType::Complex;
        self.sub_attributes = sub_attributes;
        self
    }

    /// The sub-attribute named `name` (case-insensitively).
    pub fn sub(&self, name: &str) -> Option<&'static AttrDef> {
        self.sub_attributes
            .iter()
            .find(|sub| sub.name.eq_ignore_ascii_case(name))
    }

    pub fn is_complex(&self) -> bool {
        self.ty == AttrType::Complex
    }

    /// The `/Schemas` form of this attribute.
    pub fn to_json(&self) -> Value {
        let mut out = Map::new();
        out.insert("name".into(), json!(self.name));
        out.insert("type".into(), json!(self.ty.as_str()));
        out.insert("multiValued".into(), json!(self.multi_valued));
        out.insert("description".into(), json!(self.description));
        out.insert("required".into(), json!(self.required));
        if !self.is_complex() {
            out.insert("caseExact".into(), json!(self.case_exact));
        }
        if !self.canonical_values.is_empty() {
            out.insert("canonicalValues".into(), json!(self.canonical_values));
        }
        if self.ty == AttrType::Reference {
            out.insert("referenceTypes".into(), json!(self.reference_types));
        }
        out.insert("mutability".into(), json!(self.mutability.as_str()));
        out.insert("returned".into(), json!(self.returned.as_str()));
        out.insert("uniqueness".into(), json!(self.uniqueness.as_str()));
        if self.is_complex() {
            out.insert(
                "subAttributes".into(),
                Value::Array(self.sub_attributes.iter().map(AttrDef::to_json).collect()),
            );
        }
        Value::Object(out)
    }
}

// ── sub-attribute sets ───────────────────────────────────────────────────

const PLURAL_TYPES: &[&str] = &["work", "home", "other"];

/// `value`, `display`, `type`, `primary` of a multi-valued string attribute.
macro_rules! plural_sub {
    ($value_desc:expr, $types:expr) => {
        &[
            AttrDef::string("value", $value_desc),
            AttrDef::string("display", "A human-readable name, primarily used for display purposes.")
                .mutability(Mutability::ReadWrite),
            AttrDef::string("type", "A label indicating the attribute's function.").canonical($types),
            AttrDef::string(
                "primary",
                "A Boolean value indicating the 'primary' or preferred attribute value for this attribute. The primary attribute value 'true' MUST appear no more than once.",
            )
            .typed(AttrType::Boolean),
        ]
    };
}

const NAME_SUB: &[AttrDef] = &[
    AttrDef::string(
        "formatted",
        "The full name, including all middle names, titles, and suffixes as appropriate, formatted for display.",
    ),
    AttrDef::string("familyName", "The family name of the User, or last name."),
    AttrDef::string("givenName", "The given name of the User, or first name."),
    AttrDef::string("middleName", "The middle name(s) of the User."),
    AttrDef::string("honorificPrefix", "The honorific prefix(es) of the User, or title."),
    AttrDef::string("honorificSuffix", "The honorific suffix(es) of the User, or suffix."),
];

const EMAILS_SUB: &[AttrDef] = plural_sub!(
    "Email addresses for the user, canonicalized with a lowercase domain.",
    PLURAL_TYPES
);
const PHONE_SUB: &[AttrDef] = plural_sub!(
    "Phone number of the User.",
    &["work", "home", "mobile", "fax", "pager", "other"]
);
const IMS_SUB: &[AttrDef] = plural_sub!(
    "Instant messaging address for the User.",
    &["aim", "gtalk", "icq", "xmpp", "msn", "skype", "qq", "yahoo"]
);
const ENTITLEMENTS_SUB: &[AttrDef] = plural_sub!("The value of an entitlement.", &[]);

const PHOTOS_SUB: &[AttrDef] = &[
    AttrDef::string("value", "URL of a photo of the User.")
        .references(&["external"])
        .case_exact(),
    AttrDef::string(
        "display",
        "A human-readable name, primarily used for display purposes.",
    ),
    AttrDef::string("type", "A label indicating the attribute's function.")
        .canonical(&["photo", "thumbnail"]),
    AttrDef::string(
        "primary",
        "A Boolean value indicating the 'primary' or preferred photo.",
    )
    .typed(AttrType::Boolean),
];

const ADDRESSES_SUB: &[AttrDef] = &[
    AttrDef::string(
        "formatted",
        "The full mailing address, formatted for display.",
    ),
    AttrDef::string("streetAddress", "The full street address component."),
    AttrDef::string("locality", "The city or locality component."),
    AttrDef::string("region", "The state or region component."),
    AttrDef::string("postalCode", "The zip code or postal code component."),
    AttrDef::string(
        "country",
        "The country name component, in ISO 3166-1 alpha-2 form (e.g. 'US').",
    ),
    AttrDef::string("type", "A label indicating the attribute's function.").canonical(PLURAL_TYPES),
    AttrDef::string(
        "primary",
        "A Boolean value indicating the 'primary' or preferred address.",
    )
    .typed(AttrType::Boolean),
];

const USER_GROUPS_SUB: &[AttrDef] = &[
    AttrDef::string("value", "The identifier of the User's group.")
        .case_exact()
        .mutability(Mutability::ReadOnly),
    AttrDef::string("$ref", "The URI of the corresponding 'Group' resource.")
        .references(&["Group"])
        .case_exact()
        .mutability(Mutability::ReadOnly),
    AttrDef::string(
        "display",
        "A human-readable name, primarily used for display purposes.",
    )
    .mutability(Mutability::ReadOnly),
    AttrDef::string(
        "type",
        "How the group membership was derived: 'direct' (no nested groups here).",
    )
    .canonical(&["direct", "indirect"])
    .mutability(Mutability::ReadOnly),
];

const ROLES_SUB: &[AttrDef] = &[
    AttrDef::string(
        "value",
        "The User's role in this organization: admin, member or viewer (owner is shown but cannot be granted or removed through SCIM).",
    )
    .canonical(&["owner", "admin", "member", "viewer"]),
    AttrDef::string(
        "display",
        "A human-readable name, primarily used for display purposes.",
    ),
    AttrDef::string("type", "A label indicating the role's function."),
    AttrDef::string(
        "primary",
        "A Boolean value indicating the 'primary' role. A User holds exactly one role.",
    )
    .typed(AttrType::Boolean),
];

const X509_SUB: &[AttrDef] = &[
    AttrDef::string("value", "One base64-encoded DER X.509 certificate.")
        .typed(AttrType::Binary)
        .case_exact(),
    AttrDef::string(
        "display",
        "A human-readable name, primarily used for display purposes.",
    ),
    AttrDef::string("type", "A label indicating the attribute's function."),
    AttrDef::string(
        "primary",
        "A Boolean value indicating the 'primary' certificate.",
    )
    .typed(AttrType::Boolean),
];

// ── User ─────────────────────────────────────────────────────────────────

pub const USER_ATTRIBUTES: &[AttrDef] = &[
    AttrDef::string(
        "userName",
        "Unique identifier for the User within this organization, typically used by the user to directly authenticate. Compared case-insensitively after Unicode preparation.",
    )
    .required()
    .unique(Uniqueness::Server),
    AttrDef::string("name", "The components of the user's real name.").complex(NAME_SUB),
    AttrDef::string(
        "displayName",
        "The name of the User, suitable for display to end-users.",
    ),
    AttrDef::string("nickName", "The casual way to address the user in real life."),
    AttrDef::string(
        "profileUrl",
        "A fully qualified URL pointing to a page representing the User's online profile.",
    )
    .references(&["external"]),
    AttrDef::string("title", "The user's title, such as \"Vice President\"."),
    AttrDef::string(
        "userType",
        "Used to identify the relationship between the organization and the user.",
    ),
    AttrDef::string(
        "preferredLanguage",
        "Indicates the User's preferred written or spoken language (RFC 7231 Accept-Language format).",
    ),
    AttrDef::string(
        "locale",
        "Used to indicate the User's default location for localization purposes.",
    ),
    AttrDef::string(
        "timezone",
        "The User's time zone in the 'Olson' time zone database format.",
    ),
    AttrDef::string(
        "active",
        "Whether the User may sign in to and act in this organization. false suspends the membership and ends its sessions and tokens.",
    )
    .typed(AttrType::Boolean),
    AttrDef::string(
        "password",
        "The User's cleartext password, write-only: hashed with Argon2id and never returned. Only settable on accounts this organization provisioned and that belong to no other organization.",
    )
    .case_exact()
    .mutability(Mutability::WriteOnly)
    .returned(Returned::Never),
    AttrDef::string("emails", "Email addresses for the user.")
        .multi()
        .complex(EMAILS_SUB),
    AttrDef::string("phoneNumbers", "Phone numbers for the User.")
        .multi()
        .complex(PHONE_SUB),
    AttrDef::string("ims", "Instant messaging addresses for the User.")
        .multi()
        .complex(IMS_SUB),
    AttrDef::string("photos", "URLs of photos of the User.")
        .multi()
        .complex(PHOTOS_SUB),
    AttrDef::string("addresses", "A physical mailing address for this User.")
        .multi()
        .complex(ADDRESSES_SUB),
    AttrDef::string(
        "groups",
        "A list of groups to which the user belongs. Read-only: change membership through the Group resource.",
    )
    .multi()
    .complex(USER_GROUPS_SUB)
    .mutability(Mutability::ReadOnly),
    AttrDef::string("entitlements", "A list of entitlements for the User.")
        .multi()
        .complex(ENTITLEMENTS_SUB),
    AttrDef::string(
        "roles",
        "The User's role in this organization (exactly one value).",
    )
    .multi()
    .complex(ROLES_SUB),
    AttrDef::string("x509Certificates", "A list of certificates issued to the User.")
        .multi()
        .complex(X509_SUB),
];

const MANAGER_SUB: &[AttrDef] = &[
    AttrDef::string(
        "value",
        "The id of the SCIM resource representing the User's manager.",
    )
    .case_exact(),
    AttrDef::string(
        "$ref",
        "The URI of the SCIM resource representing the User's manager.",
    )
    .references(&["User"])
    .case_exact(),
    AttrDef::string("displayName", "The displayName of the User's manager.")
        .mutability(Mutability::ReadOnly),
];

pub const ENTERPRISE_USER_ATTRIBUTES: &[AttrDef] = &[
    AttrDef::string(
        "employeeNumber",
        "Numeric or alphanumeric identifier assigned to a person, typically based on order of hire or association with an organization.",
    ),
    AttrDef::string("costCenter", "Identifies the name of a cost center."),
    AttrDef::string("organization", "Identifies the name of an organization."),
    AttrDef::string("division", "Identifies the name of a division."),
    AttrDef::string("department", "Identifies the name of a department."),
    AttrDef::string("manager", "The User's manager.").complex(MANAGER_SUB),
];

// ── Group ────────────────────────────────────────────────────────────────

const MEMBERS_SUB: &[AttrDef] = &[
    AttrDef::string("value", "Identifier of the member of this Group.")
        .case_exact()
        .mutability(Mutability::Immutable),
    AttrDef::string(
        "$ref",
        "The URI corresponding to a SCIM resource that is a member of this Group.",
    )
    .references(&["User", "Group"])
    .case_exact()
    .mutability(Mutability::Immutable),
    AttrDef::string(
        "type",
        "A label indicating the type of resource, e.g., 'User' (nested groups are not supported).",
    )
    .canonical(&["User", "Group"])
    .mutability(Mutability::Immutable),
    AttrDef::string("display", "A human-readable name of the member.")
        .mutability(Mutability::ReadOnly),
];

pub const GROUP_ATTRIBUTES: &[AttrDef] = &[
    AttrDef::string(
        "displayName",
        "A human-readable name for the Group, unique within the organization (compared case-insensitively).",
    )
    .required()
    .unique(Uniqueness::Server),
    AttrDef::string("members", "A list of members of the Group.")
        .multi()
        .complex(MEMBERS_SUB),
];

// ── common attributes (RFC 7643 §3.1) ────────────────────────────────────

const META_SUB: &[AttrDef] = &[
    AttrDef::string("resourceType", "The name of the resource type of the resource.")
        .case_exact()
        .mutability(Mutability::ReadOnly),
    AttrDef::string("created", "The DateTime that the resource was added to the service provider.")
        .typed(AttrType::DateTime)
        .mutability(Mutability::ReadOnly),
    AttrDef::string("lastModified", "The most recent DateTime that the details of this resource were updated at the service provider.")
        .typed(AttrType::DateTime)
        .mutability(Mutability::ReadOnly),
    AttrDef::string("location", "The URI of the resource being returned.")
        .references(&["uri"])
        .case_exact()
        .mutability(Mutability::ReadOnly),
    AttrDef::string("version", "The version of the resource being returned (its weak entity tag).")
        .case_exact()
        .mutability(Mutability::ReadOnly),
];

pub const COMMON_ATTRIBUTES: &[AttrDef] = &[
    AttrDef::string("id", "A unique identifier for a SCIM resource as defined by the service provider.")
        .case_exact()
        .mutability(Mutability::ReadOnly)
        .returned(Returned::Always)
        .unique(Uniqueness::Server),
    AttrDef::string("externalId", "An identifier for the resource as defined by the provisioning client, scoped to that client.")
        .case_exact(),
    AttrDef::string("meta", "A complex attribute containing resource metadata.")
        .complex(META_SUB)
        .mutability(Mutability::ReadOnly),
];

// ── schemas and resource types ───────────────────────────────────────────

/// A schema (RFC 7643 §7).
#[derive(Debug, PartialEq, Eq)]
pub struct SchemaDef {
    pub id: &'static str,
    pub name: &'static str,
    pub description: &'static str,
    pub attributes: &'static [AttrDef],
}

impl SchemaDef {
    pub fn attribute(&self, name: &str) -> Option<&'static AttrDef> {
        self.attributes
            .iter()
            .find(|attr| attr.name.eq_ignore_ascii_case(name))
    }

    /// The `/Schemas/{id}` resource, with `meta.location` at `location`.
    pub fn to_json(&self, location: &str) -> Value {
        json!({
            "schemas": [SCHEMA_SCHEMA],
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "attributes": self.attributes.iter().map(AttrDef::to_json).collect::<Vec<_>>(),
            "meta": { "resourceType": "Schema", "location": location },
        })
    }
}

pub static USER: SchemaDef = SchemaDef {
    id: USER_SCHEMA,
    name: "User",
    description: "User Account",
    attributes: USER_ATTRIBUTES,
};

pub static ENTERPRISE_USER: SchemaDef = SchemaDef {
    id: ENTERPRISE_USER_SCHEMA,
    name: "EnterpriseUser",
    description: "Enterprise User",
    attributes: ENTERPRISE_USER_ATTRIBUTES,
};

pub static GROUP: SchemaDef = SchemaDef {
    id: GROUP_SCHEMA,
    name: "Group",
    description: "Group",
    attributes: GROUP_ATTRIBUTES,
};

/// Every schema `/Schemas` lists.
pub static ALL_SCHEMAS: [&SchemaDef; 3] = [&USER, &ENTERPRISE_USER, &GROUP];

/// The schema whose id is `id` (URIs compare case-insensitively).
pub fn schema_by_id(id: &str) -> Option<&'static SchemaDef> {
    ALL_SCHEMAS
        .iter()
        .copied()
        .find(|schema| schema.id.eq_ignore_ascii_case(id))
}

/// The resource types this service provider serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResourceKind {
    User,
    Group,
}

impl ResourceKind {
    pub const ALL: [ResourceKind; 2] = [ResourceKind::User, ResourceKind::Group];

    /// `meta.resourceType` and the ResourceType's `name`/`id`.
    pub fn name(self) -> &'static str {
        match self {
            ResourceKind::User => "User",
            ResourceKind::Group => "Group",
        }
    }

    /// The endpoint, relative to the base URL.
    pub fn endpoint(self) -> &'static str {
        match self {
            ResourceKind::User => "/Users",
            ResourceKind::Group => "/Groups",
        }
    }

    pub fn description(self) -> &'static str {
        match self {
            ResourceKind::User => "A member of this organization",
            ResourceKind::Group => "A group of this organization's members",
        }
    }

    pub fn schema(self) -> &'static SchemaDef {
        match self {
            ResourceKind::User => &USER,
            ResourceKind::Group => &GROUP,
        }
    }

    /// `(extension schema, required)` pairs.
    pub fn extensions(self) -> &'static [(&'static SchemaDef, bool)] {
        static USER_EXTENSIONS: [(&SchemaDef, bool); 1] = [(&ENTERPRISE_USER, false)];
        match self {
            ResourceKind::User => &USER_EXTENSIONS,
            ResourceKind::Group => &[],
        }
    }

    pub fn extension(self, id: &str) -> Option<&'static SchemaDef> {
        self.extensions()
            .iter()
            .map(|(schema, _)| *schema)
            .find(|schema| schema.id.eq_ignore_ascii_case(id))
    }

    /// Whether `id` names this type's core schema or one of its extensions.
    pub fn allows_schema(self, id: &str) -> bool {
        self.schema().id.eq_ignore_ascii_case(id) || self.extension(id).is_some()
    }

    /// The `/ResourceTypes/{name}` resource.
    pub fn to_json(self, location: &str) -> Value {
        json!({
            "schemas": [super::RESOURCE_TYPE_SCHEMA],
            "id": self.name(),
            "name": self.name(),
            "endpoint": self.endpoint(),
            "description": self.description(),
            "schema": self.schema().id,
            "schemaExtensions": self
                .extensions()
                .iter()
                .map(|(schema, required)| json!({ "schema": schema.id, "required": required }))
                .collect::<Vec<_>>(),
            "meta": { "resourceType": "ResourceType", "location": location },
        })
    }

    pub fn from_name(name: &str) -> Option<ResourceKind> {
        ResourceKind::ALL
            .into_iter()
            .find(|kind| kind.name().eq_ignore_ascii_case(name))
    }
}

/// Where an attribute path points within a resource of one type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The extension schema URN whose JSON container holds the attribute,
    /// or `None` for core and common attributes.
    pub container: Option<&'static str>,
    pub attr: &'static AttrDef,
    pub sub: Option<&'static AttrDef>,
}

impl Resolved {
    /// The definition of the addressed value: the sub-attribute when there
    /// is one, else the attribute.
    pub fn leaf(&self) -> &'static AttrDef {
        self.sub.unwrap_or(self.attr)
    }
}

/// Resolve `schema:attr.sub` for `kind`. `schema` is `None` when the path
/// carried no URN prefix; `sub` may be `None`. Unknown names resolve to
/// `None`.
pub fn resolve(
    kind: ResourceKind,
    schema: Option<&str>,
    attr: &str,
    sub: Option<&str>,
) -> Option<Resolved> {
    let (container, def) = match schema {
        Some(urn) if kind.schema().id.eq_ignore_ascii_case(urn) => {
            (None, find_core_or_common(kind, attr)?)
        }
        Some(urn) => {
            let extension = kind.extension(urn)?;
            (Some(extension.id), extension.attribute(attr)?)
        }
        None => (None, find_core_or_common(kind, attr)?),
    };
    let sub = match sub {
        Some(name) => Some(def.sub(name)?),
        None => None,
    };
    Some(Resolved {
        container,
        attr: def,
        sub,
    })
}

fn find_core_or_common(kind: ResourceKind, attr: &str) -> Option<&'static AttrDef> {
    kind.schema().attribute(attr).or_else(|| {
        COMMON_ATTRIBUTES
            .iter()
            .find(|def| def.name.eq_ignore_ascii_case(attr))
    })
}

/// Whether `name` conforms to the ATTRNAME rule of RFC 7643 §2.1:
/// `ALPHA *(nameChar)` with `nameChar = "-" / "_" / DIGIT / ALPHA`.
/// `$ref` is the one reserved sub-attribute name allowed besides.
pub fn is_attr_name(name: &str) -> bool {
    if name == "$ref" {
        return true;
    }
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(defs: &'static [AttrDef], depth: usize, visit: &mut dyn FnMut(&AttrDef, usize)) {
        for def in defs {
            visit(def, depth);
            walk(def.sub_attributes, depth + 1, visit);
        }
    }

    // req: rfc7643-2.1-b, rfc7643-2.3.8-b
    #[test]
    fn every_defined_attribute_name_is_an_attrname_and_nothing_nests_twice() {
        for schema in ALL_SCHEMAS {
            walk(schema.attributes, 0, &mut |def, depth| {
                assert!(is_attr_name(def.name), "{}", def.name);
                if depth > 0 {
                    assert!(!def.is_complex(), "{} is a complex sub-attribute", def.name);
                }
            });
        }
        walk(COMMON_ATTRIBUTES, 0, &mut |def, _| {
            assert!(is_attr_name(def.name))
        });
        assert!(!is_attr_name("1abc"));
        assert!(!is_attr_name("a.b"));
        assert!(!is_attr_name(""));
    }

    // req: rfc7643-3.3-c
    #[test]
    fn the_extension_redefines_no_core_attribute() {
        for attribute in ENTERPRISE_USER.attributes {
            assert!(
                USER.attribute(attribute.name).is_none(),
                "{}",
                attribute.name
            );
            assert!(
                !COMMON_ATTRIBUTES.iter().any(|c| c.name == attribute.name),
                "{}",
                attribute.name
            );
        }
    }

    // req: rfc7643-7-e
    #[test]
    fn every_complex_attribute_defines_its_sub_attributes() {
        for schema in ALL_SCHEMAS {
            walk(schema.attributes, 0, &mut |def, _| {
                if def.is_complex() {
                    assert!(!def.sub_attributes.is_empty(), "{}", def.name);
                    assert!(def.to_json()["subAttributes"].as_array().is_some());
                }
            });
        }
    }

    #[test]
    fn paths_resolve_case_insensitively_with_or_without_the_urn() {
        let r = resolve(ResourceKind::User, None, "USERNAME", None).unwrap();
        assert_eq!(r.attr.name, "userName");
        let r = resolve(
            ResourceKind::User,
            Some(USER_SCHEMA),
            "emails",
            Some("Value"),
        )
        .unwrap();
        assert_eq!(r.leaf().name, "value");
        let r = resolve(
            ResourceKind::User,
            Some(ENTERPRISE_USER_SCHEMA),
            "manager",
            Some("value"),
        )
        .unwrap();
        assert_eq!(r.container, Some(ENTERPRISE_USER_SCHEMA));
        assert!(resolve(
            ResourceKind::Group,
            Some(ENTERPRISE_USER_SCHEMA),
            "manager",
            None
        )
        .is_none());
        assert_eq!(
            resolve(ResourceKind::Group, None, "meta", Some("lastmodified"))
                .unwrap()
                .leaf()
                .ty,
            AttrType::DateTime
        );
        assert!(resolve(ResourceKind::User, None, "nope", None).is_none());
    }

    // req: rfc7643-6-a, rfc7643-6-b, rfc7643-6-c, rfc7643-6-d, rfc7643-6-e
    #[test]
    fn resource_types_name_their_schema_and_extensions() {
        let user = ResourceKind::User.to_json("x");
        assert_eq!(user["name"], "User");
        assert_eq!(user["endpoint"], "/Users");
        assert_eq!(user["schema"], USER_SCHEMA);
        assert!(user["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(
            user["schemaExtensions"][0]["schema"],
            ENTERPRISE_USER_SCHEMA
        );
        assert_eq!(user["schemaExtensions"][0]["required"], false);
        for extension in user["schemaExtensions"].as_array().unwrap() {
            assert!(schema_by_id(extension["schema"].as_str().unwrap()).is_some());
        }
        assert!(schema_by_id(user["schema"].as_str().unwrap()).is_some());
    }
}
