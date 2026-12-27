//! One binary, so that the tests that make the server fail take turns: it has
//! one fail point for all.

mod broker;
mod contract;
mod foundation;
mod grants;
mod logout;
mod oidc;
mod refresh;
mod saml;
mod sessions;
mod setup;
mod stores;
mod support;
mod webauthn;
