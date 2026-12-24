#!/usr/bin/env bash
# Run Keycloak's own client software against a real `hekatekey` binary and,
# side by side, against a real Keycloak, then diff what they saw.
#
#   interop/keycloak/run.sh --database-url postgres://postgres:postgres@127.0.0.1:55432/postgres \
#       [--keycloak-url http://127.0.0.1:18081] [--no-keycloak] [--binary target/debug/hekatekey]
#
# Keycloak must already run (see README.md); --no-keycloak skips it.
# Everything installed (node_modules, the venv) and every report goes to a
# scratch directory under $TMPDIR, printed at the end; nothing is written to
# the repository.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$here/../.." && pwd)"
database_url=""
keycloak_url="http://127.0.0.1:18081"
with_keycloak=1
binary="${CARGO_TARGET_DIR:-$repo/target}/debug/hekatekey"
realm="interop"
while [ $# -gt 0 ]; do
  case "$1" in
    --database-url) database_url="$2"; shift 2 ;;
    --keycloak-url) keycloak_url="$2"; shift 2 ;;
    --no-keycloak) with_keycloak=0; shift ;;
    --binary) binary="$2"; shift 2 ;;
    --realm) realm="$2"; shift 2 ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
done
[ -n "$database_url" ] || { echo "--database-url is required" >&2; exit 2; }

work="$(mktemp -d "${TMPDIR:-/tmp}/hekatekey-kc-interop.XXXXXX")"
echo "scratch directory: $work"

if [ ! -x "$binary" ]; then
  (cd "$repo" && cargo build -p hekatekey)
fi

# Client software: python-keycloak in a throwaway venv, openid-client,
# jose and jwt-decode from npm.
python3 -m venv "$work/venv"
"$work/venv/bin/pip" install -q python-keycloak cryptography
cp "$here/package.json" "$work/"
(cd "$work" && npm install --silent --no-audit --no-fund)
cp "$here/node_client.mjs" "$work/"

cleanup() {
  python3 "$here/teardown.py" "$work/hekatekey.json.state" || true
}
trap cleanup EXIT

python3 "$here/setup_hekatekey.py" --database-url "$database_url" --binary "$binary" \
  --workdir "$work/hekatekey" --realm "$realm" --out "$work/hekatekey.json"
targets=(hekatekey)
if [ "$with_keycloak" = 1 ]; then
  python3 "$here/setup_keycloak.py" --url "$keycloak_url" --realm "$realm" --out "$work/keycloak.json"
  targets+=(keycloak)
fi

status=0
for target in "${targets[@]}"; do
  "$work/venv/bin/python" "$here/python_client.py" --target "$work/$target.json" \
    --report "$work/$target-python.json" || status=1
  node "$work/node_client.mjs" "$work/$target.json" "$work/$target-node.json" || status=1
done

if [ "$with_keycloak" = 1 ]; then
  echo
  echo "== Hekatekey vs Keycloak"
  python3 "$here/diff.py" "$work" | tee "$work/diff.md"
fi
echo
echo "reports: $work"
exit $status
