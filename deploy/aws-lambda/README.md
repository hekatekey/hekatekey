# Deploying HekateKey on AWS Lambda Web Functions + DynamoDB

HekateKey runs natively as a single ARM64 Rust binary (`bootstrap`) on **AWS Lambda Function URLs** (`provided.al2023`) backed by a single-table **Amazon DynamoDB** database — with zero sidecar, scale-to-zero compute, NIST FIPS 203 **ML-KEM-768** hybrid root-key sealing, and NIST FIPS 204 **ML-DSA-65 / ML-DSA-87** post-quantum JWT signing.

## Architecture

- **Compute**: Native `hekatekey-lambda` Rust binary wrapping `hekatekey-server`'s Axum router via `lambda_http` (supports Lambda Function URLs, API Gateway HTTP API v2, REST API v1, and ALB).
- **Storage**: Single on-demand Amazon DynamoDB table (`pk`/`sk`, sparse GSIs `work` and `scan`, native `ttl` expiry) with strongly consistent authorization reads and atomic conditional transactions.
- **Security**:
  - AWS-verified `source_ip` from the Lambda `RequestContext` is injected as `ConnectInfo<SocketAddr>`, so spoofed `X-Forwarded-For` headers cannot bypass rate limiting, lockout, or audit trails.
  - Outbound SSRF protection unconditionally blocks AWS IMDS (`169.254.169.254`, `fd00:ec2::254`), ECS metadata (`169.254.170.2`), loopback (`127.0.0.1`, `::1`), and `AWS_LAMBDA_RUNTIME_API`.
  - Root-key secrets are zeroized on drop and never logged.
  - Multiple `Set-Cookie` headers are preserved end-to-end for OIDC and Keycloak browser flows.
  - Least-privilege IAM policy grants access only to the single DynamoDB table and its two GSIs (no `Scan`, no `CreateTable`, no `DeleteTable`).

## Prerequisites

- Rust toolchain (`rustup`)
- [`cargo-lambda`](https://www.cargo-lambda.info/) (`cargo install cargo-lambda`)
- [AWS SAM CLI](https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/install-sam-cli.html) or AWS CLI

## 1. Generate Post-Quantum Root-Key Material

Generate a strong unseal passphrase and a 64-byte FIPS 203 ML-KEM-768 seed (128 hex characters):

```bash
export UNSEAL_PASSPHRASE="$(openssl rand -base64 32)"
export ML_KEM_SEED_HEX="$(openssl rand -hex 64)"
```

Store both values in **AWS Secrets Manager** (recommended) and reference them via CloudFormation dynamic references (`{{resolve:secretsmanager:...}}`).

## 2. Build the ARM64 Lambda Binary

From the repository root:

```bash
cargo lambda build --release --arm64 -p hekatekey-lambda
```

This produces `target/lambda/hekatekey-lambda/bootstrap` (stripped ARM64 ELF executable targeting Amazon Linux 2023 / `provided.al2023`).

> **Note for Zig 0.17+ cross-compilation (macOS / Linux):** Amazon Linux 2023 ships `glibc 2.34`, and Zig 0.17 rejects the legacy `--fix-cortex-a53-843419` linker flag emitted by `rustc` for generic `aarch64-unknown-linux-gnu`. If `zig` reports `unsupported linker arg: --fix-cortex-a53-843419`, run `./deploy/aws-lambda/build-arm64.sh` instead — it wraps `zig cc -target aarch64-linux-gnu.2.34`, `zig ar`, and `zig ranlib` so the output binary is guaranteed to require at most `GLIBC_2.34`.

## 3. Deploy with AWS SAM

Validate the SAM template locally first:

```bash
sam validate -t deploy/aws-lambda/template.yaml --lint
```

> `template.yaml` references `CodeUri: ../../target/lambda/hekatekey-lambda/` relative to `deploy/aws-lambda/`. If you built with a custom `CARGO_TARGET_DIR`, copy `bootstrap` into `target/lambda/hekatekey-lambda/bootstrap` before running `sam deploy`.

### First-boot deploy (auto-init on an empty DynamoDB table)

```bash
PROVIDER="hybrid-ml-kem-768"

sam deploy \
  --template-file deploy/aws-lambda/template.yaml \
  --stack-name hekatekey-prod \
  --capabilities CAPABILITY_IAM \
  --resolve-s3 \
  --parameter-overrides \
    TableName=hekatekey-prod \
    IssuerUrl=https://auth.example.com \
    SigningAlgorithm=ML-DSA-65 \
    RootKeyProvider="${PROVIDER}" \
    RootKeyPassphrase="${UNSEAL_PASSPHRASE}" \
    MlKemSeedHex="${ML_KEM_SEED_HEX}" \
    AutoInit=true \
    BootstrapAdminEmail=admin@example.com \
    BootstrapAdminPassword="${BOOTSTRAP_ADMIN_PASSWORD}"
```

Once the stack is deployed and `/readyz` returns `200 OK`, re-deploy with `AutoInit=false` and empty `BootstrapAdminEmail` / `BootstrapAdminPassword` so bootstrap credentials are no longer present in Lambda environment variables.

### Alternative: Pre-initialize with the `hekatekey` CLI

You can also initialize the DynamoDB table directly from the CLI before deploying Lambda (with `AutoInit=false`):

```bash
hekatekey init \
  --database-url 'dynamodb://hekatekey-prod?region=us-east-1' \
  --create-table \
  --root-key-provider hybrid-ml-kem-768 \
  --unseal-passphrase-file ./passphrase.txt \
  --unseal-ml-kem-seed-file ./ml-kem-seed.hex \
  --seed ./seed.toml
```

## 4. Environment Variables

| Variable | Required | Default | Description |
| --- | --- | --- | --- |
| `HEKATEKEY_DATABASE_URL` | Yes | — | `dynamodb://<table>?region=<region>`, `dynamodb://<region>/<table>`, or `dynamodb://http://127.0.0.1:58000/<table>` |
| `HEKATEKEY_ROOT_KEY_PASSPHRASE` | Yes | — | Unseal passphrase (12–1024 chars) |
| `HEKATEKEY_ROOT_KEY_PROVIDER` | No | `hybrid-ml-kem-768` if seed set, else `passphrase` | `hybrid-ml-kem-768` or `passphrase` |
| `HEKATEKEY_ML_KEM_SEED_HEX` / `HEKATEKEY_ML_KEM_SEED` | If hybrid | — | 64-byte FIPS 203 ML-KEM-768 seed (128 hex chars or base64/base64url) |
| `HEKATEKEY_ISSUER` | If `AUTO_INIT=true` | — | Public HTTPS issuer URL |
| `HEKATEKEY_PUBLIC_URL` | No | `HEKATEKEY_ISSUER` | Base URL for browser links |
| `HEKATEKEY_SIGNING_ALGORITHM` | No | `ML-DSA-65` | `ML-DSA-65`, `ML-DSA-87`, `ES256`, `PS256`, or `RS256` |
| `HEKATEKEY_AUTO_INIT` | No | `false` | Idempotent first-boot initialization on an empty table |
| `HEKATEKEY_CREATE_TABLE` | No | `false` | Create DynamoDB table if missing (for local/dev use) |
| `HEKATEKEY_BOOTSTRAP_ADMIN_EMAIL` | If `AUTO_INIT=true` | — | Initial platform operator email |
| `HEKATEKEY_BOOTSTRAP_ADMIN_PASSWORD` | If `AUTO_INIT=true` | — | Initial platform operator password |
| `HEKATEKEY_BOOTSTRAP_ORG_NAME` | No | `Default` | Initial organization name |
| `HEKATEKEY_TRUSTED_PROXIES` | No | — | Comma-separated CIDRs for upstream reverse proxies (e.g. CloudFront) |
| `HEKATEKEY_ALLOWED_PRIVATE_HOSTS` | No | — | Optional private egress allowlist (IMDS/ECS/loopback/Runtime API remain hard-blocked) |
| `HEKATEKEY_LOG_LEVEL` | No | `info` | `error`, `warn`, `info`, `debug` |

## 5. Verify Endpoints

```bash
FN_URL=$(aws cloudformation describe-stacks \
  --stack-name hekatekey-prod \
  --query 'Stacks[0].Outputs[?OutputKey==`FunctionUrl`].OutputValue' \
  --output text)

curl -fsS "${FN_URL}healthz"
curl -fsS "${FN_URL}readyz"
curl -fsS "${FN_URL}.well-known/openid-configuration" | jq .
curl -fsS "${FN_URL}.well-known/jwks.json" | jq .
```

## 6. Keycloak Compatibility on Lambda

HekateKey exposes its Keycloak-compatible OIDC and Admin REST API directly on the same Lambda Function URL:

- Realm discovery: `GET /realms/{realm}/.well-known/openid-configuration`
- Realm JWKS: `GET /realms/{realm}/protocol/openid-connect/certs`
- Realm token endpoint: `POST /realms/{realm}/protocol/openid-connect/token`
- Keycloak Admin REST API: `/admin/realms/...`

Enable the Keycloak Admin API in deployment settings (`keycloakAdmin.enabled = true`) or via the Admin Console at `/console`.
