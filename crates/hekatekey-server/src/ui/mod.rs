//! The hosted pages: login, second factor, organization picker, consent,
//! the error page and the `form_post` response page — and how deployments
//! customize them, in layers:
//!
//! 1. [`theme`] — no-code settings (logos, colors, font, layout, footer,
//!    text per locale) in the settings documents, per organization over
//!    global.
//! 2. [`css`] — a custom stylesheet per scope, validated and served from
//!    this origin.
//! 3. [`templates`] — full template overrides per scope, rendered by a
//!    sandboxed runtime template engine and accepted only if they keep the
//!    selector contract and the security rules.
//! 4. The headless interaction API (`oauth::headless`) for first-party
//!    apps that render everything themselves.
//!
//! [`render`] assembles a page (context, layered templates, security
//! headers); [`assets`] stores and serves uploaded images and fonts;
//! [`admin`] is the management API for all of it; [`i18n`] holds every
//! string in English and Brazilian Portuguese.

// Handlers here answer with a finished `Response` as their error value:
// that is the value axum needs, and boxing it would buy nothing.
#![allow(clippy::result_large_err)]

pub mod admin;
pub mod assets;
pub mod css;
pub(crate) mod email_code;
pub(crate) mod email_templates;
pub mod i18n;
pub(crate) mod letters;
pub(crate) mod password_errors;
pub(crate) mod provider_icons;
pub(crate) mod qr;
pub mod render;
pub mod required_action;
pub(crate) mod reset_password;
pub(crate) mod template_language;
pub mod templates;
pub mod theme;
pub(crate) mod update_email;
