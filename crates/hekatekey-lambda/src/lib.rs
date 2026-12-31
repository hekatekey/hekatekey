//! Native AWS Lambda Web Function runtime for Hekatekey.
//!
//! Runs Hekatekey's exact [`axum::Router`] directly on AWS Lambda Function
//! URLs, API Gateway HTTP API (v2), API Gateway REST API (v1), and Application
//! Load Balancer — with zero sidecar, single-table Amazon DynamoDB storage,
//! AWS-verified client IP propagation, multi-value `Set-Cookie` preservation,
//! post-quantum ML-KEM-768 hybrid root-key sealing, and Lambda-specific SSRF
//! hardening.

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

pub mod config;
pub mod handler;
pub mod runtime;

pub use config::{LambdaConfig, RootKeyProviderConfig};
pub use handler::LambdaApp;
pub use runtime::{bootstrap_app, build_outbound};
