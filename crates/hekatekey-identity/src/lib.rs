//! Hekatekey's identity domain: organizations, users, roles, permissions,
//! groups, sessions, credentials, MFA, service clients, access and refresh
//! tokens and signing keys. Zero I/O: storage lives behind traits (see
//! `hekatekey-postgres` for the reference implementation), and this crate
//! only defines the shape of the data and the business rules that keep it
//! consistent. This is the organization/realm model
//! (organizations, users, roles, groups, clients, sessions,
//! first-party password login) without the identity-broker half (no SAML/
//! OIDC/LDAP federation — see "What this crate is NOT").
//!
//! - [`role`] — the [`role::Role`] hierarchy (`SuperAdmin`/`Owner`/
//!   `Admin`/`Member`/`Viewer`), [`role::normalize_role`], and
//!   [`role::MemberStatus`]. Zero I/O, plain enums and pure functions.
//! - [`rules`] — pure organization business-rule guards (last-active-owner
//!   protection, invite lifecycle, ownership transfer preconditions),
//!   parametrized by plain values a caller reads from storage. Zero I/O.
//! - [`org_store`] — the [`org_store::OrganizationStore`] trait boundary a
//!   host implements over its own storage (`hekatekey-postgres`'s
//!   `PgOrganizationStore` is the reference implementation), plus the
//!   [`org_store::User`]/[`org_store::Organization`]/[`org_store::Membership`]
//!   types it operates on.
//! - [`permission`] — the [`permission::PermissionCatalog`] trait for
//!   resolving a role to its permission set, with a static
//!   [`permission::seed_permissions_for_role`] fallback any host can use
//!   as-is or layer a dynamic override in front of.
//! - [`group`] — the [`group::GroupStore`] trait for hierarchical
//!   sub-groups within an organization (membership and hierarchy only, no
//!   group-scoped role mappings — see that module's doc comment for why).
//! - [`mfa`] — TOTP-based multi-factor authentication (RFC 6238):
//!   [`mfa::MfaStore`] (enroll/confirm/verify/disable, plus single-use
//!   backup codes), built thinly on top of the `totp-rs` crate for the
//!   actual RFC 6238 math. **Read this module's doc comment before
//!   touching it** — the secret is stored retrievable (not hashed, unlike
//!   [`credential`]/[`client`]) and replay prevention within a code's skew
//!   window is load-bearing, not incidental.
//! - [`credential`] — first-party password authentication:
//!   [`credential::CredentialStore`] (password-hash storage, its own table,
//!   never `User`'s), [`credential::hash_password`]/
//!   [`credential::verify_password`] (Argon2id), and
//!   [`credential::Authenticator`]/[`credential::PasswordAuthenticator`]
//!   (email+password -> `User`, constant-time w.r.t. account existence).
//!   **Read this module's doc comment before touching it** — it is the
//!   most security-sensitive code in the crate.
//! - [`session`] — [`session::SessionStore`]: a revocable, server-side
//!   session registry (opaque UUIDv7 token, not a JWT — see that module's
//!   doc comment for the split of responsibility with a host's own
//!   token-minting layer, if it has one).
//! - [`invitation`] — [`invitation::InvitationStore`]: email invitations
//!   to an organization, redeemed with a single-use token stored only as
//!   a hash.
//! - [`password_reset`] — [`password_reset::PasswordResetStore`]:
//!   self-service password reset with a single-use, short-lived token
//!   stored only as a hash (same token construction as [`invitation`]).
//! - [`mailer`] — the [`mailer::Mailer`] trait for outbound email (a host
//!   plugs in its own delivery provider), a development
//!   [`mailer::LogMailer`], and the reset/invitation email templates.
//! - [`client`] — [`client::ClientStore`]: machine-to-machine service
//!   accounts (the client-credentials grant) —
//!   `client_id` + hashed `client_secret`, rotation, revocation.
//! - [`admin`] — session and user administration: who may list/end whose
//!   sessions and suspend/reactivate/remove/disable whom (pure rules), the
//!   non-secret public [`admin::session_ref`] a session listing shows
//!   instead of the bearer session id, and the [`admin::UserAdminStore`]/
//!   [`admin::SessionAdminStore`] storage traits.
//! - [`token`] — short-lived ES256 JWT access tokens (RFC 9068 profile):
//!   [`token::AccessTokenClaims`], [`token::mint_access_token`], and
//!   [`token::verify_access_token`], the offline verifier another service
//!   runs against the published JWKS. The token-minting layer
//!   [`session`]'s doc comment leaves room for — added alongside sessions
//!   and API keys, replacing neither.
//! - [`signing_key`] — the keys those tokens are signed with: the
//!   `Active -> Retiring -> Retired` rotation state machine, the private
//!   half's envelope encryption at rest, [`signing_key::SigningKeyStore`],
//!   and the [`signing_key::TokenSigner`] seam a KMS-backed signer plugs
//!   into.
//! - [`seal`] — the root key every signing key is protected by, kept
//!   sealed at rest, and the [`seal::KeyProvider`] seam that unseals it
//!   (an operator passphrase today; a cloud KMS fits the same trait).
//! - [`refresh`] — opaque, hashed refresh tokens in families, with rotation
//!   on every use and whole-family revocation on reuse
//!   ([`refresh::RefreshTokenStore`]), plus the
//!   [`refresh::AccessTokenDenylist`] behind access-token revocation.
//! - [`lockout`] — per-account lockout after repeated failed sign-in
//!   attempts: pure window arithmetic plus [`lockout::LockoutStore`].
//! - [`rate_limit`] — fixed-window per-source request counting,
//!   [`rate_limit::RateLimitStore`]; its errors mean "deny" (fail closed).
//! - [`mfa_challenge`] — the short-lived, single-use step between a
//!   passed password check and a passed second factor.
//! - [`webauthn`] — WebAuthn Level 2 / Passkeys (FIDO2): registration and
//!   assertion verification over `aws-lc-rs` (ES256, EdDSA, RS256), minimal
//!   CBOR/COSE parsing, sign-count rollback detection, and
//!   [`webauthn::WebAuthnStore`].
//! - [`audit`] — [`audit::AuditStore`]: an append-only security audit
//!   trail any feature emits into with one `record` call.
//! - [`oauth_client`] — OAuth 2.0 / OpenID Connect clients (applications
//!   that send people here to sign in): registration rules, exact
//!   redirect-URI matching with the RFC 8252 loopback exception,
//!   [`oauth_client::OAuthClientStore`] and the
//!   [`oauth_client::ClientResolver`] seam.
//! - [`authorization`] — the authorization-code grant's state: single-use
//!   hashed codes, PKCE (S256), incremental consent grants and the RFC 8707
//!   resource registry.
//! - [`oidc`] — OpenID Connect: ID-token claims, the standard claims of a
//!   [`oidc::UserProfile`], the `claims` request parameter, `amr`/`acr`
//!   values and the [`oidc::SubjectResolver`] seam.
//! - [`agent`] — agents as principals of their own: owned by a human
//!   sponsor, with a purpose, a scope and resource ceiling, an expiry and a
//!   kill switch; [`agent::AgentStore`].
//! - [`delegation`] — the rules of token exchange (RFC 8693): token types,
//!   scope and audience narrowing, `act` chains and `may_act`.
//! - [`scim`] — SCIM 2.0 provisioning (RFC 7643/7644): schemas, filters,
//!   PATCH, projection, bulk, and the storage traits for an
//!   organization's Users and Groups.
//! - [`security_event`] — [`security_event::SecurityEventSink`]: the seam
//!   every feature emits CAEP/RISC security events into (a durable outbox
//!   in the reference implementation), for the Shared Signals transmitter
//!   to deliver.
//! - [`ssf`] — OpenID Shared Signals Framework 1.0 transmitter rules:
//!   Security Event Tokens (RFC 8417), subject identifiers (RFC 9493),
//!   streams, push/poll delivery (RFC 8935/8936), the SET signing keys and
//!   the [`ssf::store::SsfStore`] storage trait.
//!
//! **What this crate is NOT.** Identity FEDERATION — brokering SAML/OIDC/
//! LDAP against an external IdP — is entirely a host concern; this crate
//! plugs in as [`credential::Authenticator`]'s implementer, never as a
//! broker itself. Billing is also out of scope. Earlier versions of this
//! doc comment said authentication as a whole was out of scope — that was
//! true before [`credential`]/[`session`]/[`client`] existed; it no longer
//! is. See each module's doc comment for the specifics of what it does and
//! doesn't cover.
//!
//! **Error handling.** Every fallible trait method returns
//! `hekatekey_core::Error` directly — this crate does not
//! define its own root error type. [`rules::OrgRuleViolation`] is a
//! domain-specific reason type (not a root error) that converts into
//! `Error::Validation` (400-shaped) via `From`;
//! [`credential::AuthError`] is the same shape for a failed login, and
//! converts into `Error::Forbidden` (403-shaped) via `From`.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod admin;
pub mod agent;
pub mod audit;
pub mod authorization;
pub mod authorization_details;
pub mod authorization_services;
pub mod backchannel;
pub mod broker;
pub mod browser_headers;
pub mod brute_force;
pub mod cimd;
pub mod client;
pub mod client_assertion;
pub mod client_scope;
pub mod credential;
pub mod custom_domain;
pub mod delegation;
pub mod device;
pub mod group;
pub mod idp_mapper;
pub mod install;
pub mod invitation;
pub mod jose;
pub mod keycloak_admin_roles;
pub mod keycloak_auth_flows;
pub mod keycloak_client;
pub mod keycloak_contents;
pub mod keycloak_default_roles;
pub mod keycloak_import;
pub mod keycloak_realm;
pub mod keycloak_representation;
pub mod keycloak_second_factors;
pub mod keycloak_storage;
pub mod languages;
pub mod ldap;
pub mod lockout;
pub mod logout;
pub mod mailer;
pub mod mfa;
pub mod mfa_challenge;
pub mod mtls;
pub mod oauth_client;
pub mod oidc;
pub mod org_store;
pub mod otp_channel;
pub mod par;
pub mod parameterized_scope;
pub mod password_policy;
pub mod password_reset;
pub mod password_rules;
pub mod permission;
pub mod pqc;
pub mod protocol_mapper;
pub mod proxy;
pub mod rate_limit;
pub mod recovery_codes;
pub mod refresh;
pub mod request_object;
pub mod required_actions;
pub mod role;
pub mod rules;
pub mod saml;
pub mod scim;
pub mod seal;
mod secret_hash;
pub mod security_event;
pub mod session;
pub mod session_lifetimes;
pub mod session_management;
pub mod signing_key;
pub mod slug;
pub mod smtp_server;
pub mod software_statement;
pub mod ssf;
pub mod ssrf;
pub mod storage;
pub mod subject;
pub mod token;
pub mod totp_seed;
pub mod web_origin;
pub mod webauthn;
