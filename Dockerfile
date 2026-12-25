# syntax=docker/dockerfile:1.7
#
# The hekatekey binary in a slim image.
#
#   docker build -t hekatekey/server .
#   docker run --rm -v ./deploy:/etc/hekatekey hekatekey/server \
#     init --database-url postgres://... --seed /etc/hekatekey/seed.toml
#   docker run --rm -p 8080:8080 -v ./deploy:/etc/hekatekey hekatekey/server \
#     serve --database-url postgres://... --bind 0.0.0.0:8080 \
#     --unseal-passphrase-file /etc/hekatekey/passphrase.txt
#
# Every runtime setting lives in the database (`init --seed`); the image reads
# no environment variables. `/healthz` answers while the process runs,
# `/readyz` while PostgreSQL is reachable and the instance is unsealed.

FROM rust:1-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends cmake clang \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/src/target \
    cargo build --release -p hekatekey \
    && cp target/release/hekatekey /hekatekey

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /nonexistent --shell /usr/sbin/nologin hekatekey
COPY --from=builder /hekatekey /usr/local/bin/hekatekey
USER hekatekey
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s \
  CMD ["sh", "-c", "curl -fsS --max-time 1 http://127.0.0.1:8080/readyz >/dev/null 2>&1 || curl -fsSk --max-time 2 https://127.0.0.1:8080/readyz >/dev/null 2>&1"]
ENTRYPOINT ["/usr/local/bin/hekatekey"]
CMD ["serve", "--bind", "0.0.0.0:8080"]
