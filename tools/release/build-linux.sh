#!/usr/bin/env bash
# Build a Linux release binary of `hekatekey` inside pinned AlmaLinux 9
# (glibc 2.34) and verify that the resulting ELF requires no GLIBC symbol
# newer than MAX_GLIBC (default: 2.34).
#
# Usage:
#   ./tools/release/build-linux.sh <target>
#   ./tools/release/build-linux.sh --check-only <binary> [max_glibc]
set -euo pipefail

ALMALINUX_IMAGE="almalinux:9@sha256:02df05719ef287ebd0df0a1eedb9172a00bd70703aed7b25660e426b8e0d6047"
DEFAULT_MAX_GLIBC="2.34"

check_glibc_ceiling() {
  local bin=$1
  local max_glibc=${2:-$DEFAULT_MAX_GLIBC}

  if [ ! -f "${bin}" ]; then
    echo "error: binary not found: ${bin}" >&2
    exit 1
  fi

  local version_info
  version_info=$(readelf --version-info --wide "${bin}")

  local versions
  versions=$(printf '%s\n' "${version_info}" | grep -oE 'GLIBC_[0-9]+\.[0-9]+(\.[0-9]+)?' | sort -uV || true)
  if [ -z "${versions}" ]; then
    echo "error: no GLIBC_* symbol versions found in ${bin}" >&2
    exit 1
  fi

  echo "Required glibc symbol versions for ${bin}:"
  printf '%s\n' "${versions}"

  local highest
  highest=$(printf '%s\n' "${versions}" | tail -n 1 | sed 's/^GLIBC_//')
  if [ "$(printf '%s\n%s\n' "${max_glibc}" "${highest}" | sort -V | tail -n 1)" != "${max_glibc}" ]; then
    echo "error: ${bin} requires GLIBC_${highest}, which exceeds the supported ceiling GLIBC_${max_glibc}" >&2
    exit 1
  fi
}

if [ "${1:-}" = "--check-only" ]; then
  if [ $# -lt 2 ]; then
    echo "usage: $0 --check-only <binary> [max_glibc]" >&2
    exit 64
  fi
  check_glibc_ceiling "$2" "${3:-$DEFAULT_MAX_GLIBC}"
  exit 0
fi

TARGET=${1:-x86_64-unknown-linux-gnu}
MAX_GLIBC=${MAX_GLIBC:-$DEFAULT_MAX_GLIBC}

case "${TARGET}" in
  x86_64-unknown-linux-gnu | aarch64-unknown-linux-gnu) ;;
  *)
    echo "error: unsupported Linux release target: ${TARGET}" >&2
    exit 64
    ;;
esac

REPO_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
mkdir -p "${REPO_ROOT}/target/${TARGET}/release"

docker run --rm \
  -v "${REPO_ROOT}:/src" \
  -w /src \
  -e TARGET="${TARGET}" \
  -e HOST_UID="$(id -u)" \
  -e HOST_GID="$(id -g)" \
  -e CARGO_TERM_COLOR="${CARGO_TERM_COLOR:-always}" \
  -e CARGO_TARGET_DIR=/tmp/target \
  "${ALMALINUX_IMAGE}" \
  bash -euo pipefail -c '
    dnf install -y --setopt=install_weak_deps=False gcc gcc-c++ clang cmake ca-certificates curl-minimal
    curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain none
    export PATH="/root/.cargo/bin:${PATH}"
    rustup toolchain install
    rustup target add "${TARGET}"
    cargo build --locked --release --target "${TARGET}" -p hekatekey --bin hekatekey
    install -m 0755 "/tmp/target/${TARGET}/release/hekatekey" "/src/target/${TARGET}/release/hekatekey"
    chown "${HOST_UID}:${HOST_GID}" "/src/target/${TARGET}/release/hekatekey"
  '

check_glibc_ceiling "${REPO_ROOT}/target/${TARGET}/release/hekatekey" "${MAX_GLIBC}"
