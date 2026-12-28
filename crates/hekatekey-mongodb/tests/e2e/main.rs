//! One binary, so that the tests that make the server fail take turns: it has
//! one fail point for all.

mod authorization_services;
mod broker;
mod contract;
mod directory;
mod foundation;
mod grants;
mod keycloak;
mod keycloak_import;
mod keycloak_import_large;
mod keycloak_sessions;
mod logout;
mod oidc;
mod refresh;
mod required_actions;
mod saml;
mod scim;
mod sessions;
mod setup;
mod ssf;
mod stores;
mod support;
mod webauthn;
