# NIST ACVP vectors (trimmed)

Source: NIST ACVP-Server, `gen-val/json-files/*/internalProjection.json` at
commit `3adf0837732eab0f801b387692b2db2166687208`
(<https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files>),
downloaded 2026-12-24.

| File | Upstream directory | Kept |
| --- | --- | --- |
| `ml-dsa-keygen.json` | `ML-DSA-keyGen-FIPS204` | ML-DSA-65 and ML-DSA-87, first 3 cases each (`seed`, `pk`) |
| `ml-dsa-siggen.json` | `ML-DSA-sigGen-FIPS204` | ML-DSA-65/87, external interface, pure (no pre-hash), deterministic and hedged groups, first 2 cases each |
| `ml-dsa-sigver.json` | `ML-DSA-sigVer-FIPS204` | ML-DSA-65/87, external interface, pure, first 6 cases each (valid and invalid) |
| `ml-kem-keygen.json` | `ML-KEM-keyGen-FIPS203` | ML-KEM-768, first 3 cases |
| `ml-kem-encapdecap.json` | `ML-KEM-encapDecap-FIPS203` | ML-KEM-768 encapsulation (first 3) and decapsulation (all 10) |

Modification notice (as the NIST licence asks): the files were trimmed on
2026-12-24 to the groups and cases above, and fields not used by the tests
(`deferred`, `hashAlg`, the expanded `sk` in keyGen, and so on) were dropped.
Values are unchanged. Run by `crates/hekatekey-identity/tests/pqc_vectors.rs`.

Licence: the vectors are NIST-developed material, provided by the National
Institute of Standards and Technology as a public service and not subject to
copyright protection within the United States. NIST's notice
(ACVP-Server `README.md`, "License") applies: you may use, copy, distribute
and modify them provided the notice is kept and NIST is acknowledged as the
source; they are provided "AS IS" without warranty of any kind.
