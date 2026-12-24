#!/usr/bin/env bash
# Run OpenID conformance-suite test plans against a hekatekey reachable as
# https://hekatekey.test inside conformance/docker-compose.yml, then print a
# per-module summary. Exits non-zero if any module failed.
#
#   conformance/run.sh 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]' conformance/configs/oidcc-static.json
#
# Arguments are pairs of <plan-spec> <config-file>, as run-test-plan.py takes them.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cache="$here/.cache"
suite_ref="${SUITE_REF:-4bfcdf8}"   # conformance-suite commit the runner scripts come from

if [ ! -d "$cache/conformance-suite" ]; then
  mkdir -p "$cache"
  git clone -q https://gitlab.com/openid/conformance-suite.git "$cache/conformance-suite"
fi
git -C "$cache/conformance-suite" checkout -q "$suite_ref" 2>/dev/null || true
if [ ! -x "$cache/venv/bin/python" ]; then
  uv venv -q "$cache/venv"
  uv pip install -q -p "$cache/venv/bin/python" -r "$cache/conformance-suite/scripts/requirements.txt"
fi

export CONFORMANCE_SERVER=https://localhost.emobix.co.uk:8443/
export CONFORMANCE_SERVER_MTLS=https://localhost.emobix.co.uk:8444/
export CONFORMANCE_DEV_MODE=1
log="$(mktemp)"
"$cache/venv/bin/python" "$cache/conformance-suite/scripts/run-test-plan.py" "$@" 2>&1 | tee "$log" | grep -E 'Running plan|Created test plan|status changed to FINISHED' || true
plans=$(grep -oE 'Created test plan, new id: [A-Za-z0-9]+' "$log" | awk '{print $NF}')
[ -n "$plans" ] || { echo "no plan was created; see $log"; exit 1; }
python3 "$here/summarize.py" https://localhost:8443 $plans
