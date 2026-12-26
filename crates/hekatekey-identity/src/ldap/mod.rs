//! LDAP and Active Directory as a source of an organization's members: what
//! a directory's configuration means, how its entries become users, and the
//! ports an implementation fills. No I/O here.
//!
//! - [`component`]: the stored form, as Keycloak's Admin API writes it.
//! - [`config`]: the same, checked and typed ([`config::Directory`]).
//! - [`mapper`]: which attribute becomes what ([`mapper::DirectoryUser`]).
//! - [`filter`], [`dn`]: values never become syntax.
//! - [`client`]: the port to a directory server.
//! - [`store`]: the port to storage: components, whose user is whose, and
//!   the lease under which a directory is synchronized.
//!
//! # What an administrator of a directory can do
//!
//! Whoever answers for the directory can sign in as any of its users. So a
//! user is known by the directory's stable identifier, never by a name or
//! an email; an account that existed before is never handed to it; and what
//! it says never makes anyone an administrator.

pub mod client;
pub mod component;
pub mod config;
pub mod dn;
pub mod filter;
pub mod import;
pub mod mapper;
pub mod store;
