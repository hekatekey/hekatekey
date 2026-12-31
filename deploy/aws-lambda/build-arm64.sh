#!/usr/bin/env bash
# Cross-compile `hekatekey-lambda` for AWS Lambda `provided.al2023` (ARM64,
# glibc 2.34) using Zig as C compiler, archiver, and linker.
#
# Filters `-Wl,--fix-cortex-a53-843419` (unneeded on AWS Graviton and rejected
# by Zig 0.17+) and `--target=*` so Zig pins the ABI to `aarch64-linux-gnu.2.34`.

set -euo pipefail

WRAP_DIR="${CARGO_TARGET_DIR:-target}/zig-wrappers"
mkdir -p "${WRAP_DIR}"

cat <<'EOF' >"${WRAP_DIR}/zigcc-arm64.sh"
#!/usr/bin/env bash
set -euo pipefail
filtered=()
for arg in "$@"; do
  case "$arg" in
    -Wl,--fix-cortex-a53-843419|--fix-cortex-a53-843419|--target=*) continue ;;
    *) filtered+=("$arg") ;;
  esac
done
exec zig cc -target aarch64-linux-gnu.2.34 "${filtered[@]}"
EOF

cat <<'EOF' >"${WRAP_DIR}/zigar.sh"
#!/usr/bin/env bash
exec zig ar "$@"
EOF

cat <<'EOF' >"${WRAP_DIR}/zigranlib.sh"
#!/usr/bin/env bash
exec zig ranlib "$@"
EOF

chmod +x \
  "${WRAP_DIR}/zigcc-arm64.sh" \
  "${WRAP_DIR}/zigar.sh" \
  "${WRAP_DIR}/zigranlib.sh"

export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER="${WRAP_DIR}/zigcc-arm64.sh"
export CC_aarch64_unknown_linux_gnu="${WRAP_DIR}/zigcc-arm64.sh"
export AR_aarch64_unknown_linux_gnu="${WRAP_DIR}/zigar.sh"
export RANLIB_aarch64_unknown_linux_gnu="${WRAP_DIR}/zigranlib.sh"

exec cargo lambda build --release --arm64 --compiler cargo -p hekatekey-lambda "$@"
