//! One binary, so that the tests that make the server fail take turns: it has
//! one fail point for all.

mod broker;
mod contract;
mod directory;
mod foundation;
mod grants;
mod keycloak;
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
