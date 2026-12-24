# Third-party notices

| Material | Where | License |
| --- | --- | --- |
| keycloak-js 26.2.5 | `crates/hekatekey-server/tests/fixtures/keycloak-js` (test fixture, unmodified) | Apache-2.0, text in `LICENSE.txt` there |
| Keycloak default user profile attributes | `crates/hekatekey-server/src/keycloak` (reproduced for compatibility) | Apache-2.0 |
| NIST ACVP test vectors (ML-DSA, ML-KEM) | `crates/hekatekey-identity/tests/vectors` | Public domain (U.S. Government work) |

Rust dependencies keep their own licenses; `cargo deny check licenses`
(see `deny.toml`) enforces the allowed set in CI.
