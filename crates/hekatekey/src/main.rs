//! The `hekatekey` command: `init`, `serve`, `openapi` and `import-keycloak`.
//!
//! Nothing here reads environment variables. The only inputs outside the
//! database are the configuration file (`hekatekey.toml`: `database_url` and
//! optional `[smtp]`, `[outbound]` and `[telemetry]`), the listen address, TLS certificate flags, the unseal
//! passphrase file, the seed file for `init`, and logging flags. Every
//! identity setting lives in the database.

#![cfg_attr(not(test), deny(clippy::unwrap_used))]

mod backend;
mod cli;
mod config;
mod import_keycloak;
mod init;
mod mcp;
mod openapi;
mod realm_files;
mod serve;

use std::process::ExitCode;

use clap::Parser;

/// mimalloc instead of the system allocator. Every Argon2id call allocates
/// and frees 19 MiB; glibc keeps such blocks in per-thread arenas (up to
/// eight per host CPU, not per CPU the container may use), so under
/// concurrent sign-ins and client-secret checks the resident size grew to
/// the 2 GiB container limit and the process was killed. mimalloc returns
/// them; see docs/performance.md for the measurements.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// libpq's connection variables. The Postgres driver would otherwise fill
/// in whatever the database URL leaves out from these, making the
/// environment a second, invisible source of configuration.
const LIBPQ_VARIABLES: &[&str] = &[
    "PGHOST",
    "PGHOSTADDR",
    "PGPORT",
    "PGUSER",
    "PGPASSWORD",
    "PGPASSFILE",
    "PGDATABASE",
    "PGSSLMODE",
    "PGSSLROOTCERT",
    "PGSSLCERT",
    "PGSSLKEY",
    "PGAPPNAME",
    "PGOPTIONS",
];

fn main() -> ExitCode {
    // Before any thread exists, so removing variables is sound.
    for name in LIBPQ_VARIABLES {
        std::env::remove_var(name);
    }
    // Telemetry is configured exclusively in `hekatekey.toml` (`[telemetry]`),
    // never from `OTEL_*` environment variables.
    let otel_vars: Vec<String> = std::env::vars()
        .map(|(k, _)| k)
        .filter(|k| k.starts_with("OTEL_"))
        .collect();
    for name in otel_vars {
        std::env::remove_var(name);
    }
    // Install the AWS-LC crypto provider process-wide so TLS 1.3 post-quantum
    // hybrid key exchange (X25519MLKEM768) is active on every outbound and
    // inbound TLS connection.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args = cli::Cli::parse();
    // Use an 8 MiB worker stack (virtual memory, paged on demand) so deep
    // Axum + OAuth/Keycloak + storage SDK async frames never overflow worker
    // stacks in debug or production builds.
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_stack_size(8 * 1024 * 1024)
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            eprintln!("hekatekey: starting the async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    runtime.block_on(cli::run(args))
}
