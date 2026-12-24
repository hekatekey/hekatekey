#!/usr/bin/env bash
# Run the OpenID Connect OP plans (config, basic, form_post) against the
# hekatekey prepared by oidc-setup.sh, with review-uploader.py answering the
# screenshot requests of the modules that need one.
#
#   docker compose -f conformance/docker-compose.yml up -d
#   HEKATEKEY_BIN=target/debug/hekatekey conformance/oidc-setup.sh
#   conformance/oidc-run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
config="$here/.cache/oidc/oidcc-static.json"
[ -f "$config" ] || { echo "run oidc-setup.sh first"; exit 1; }
python3 "$here/review-uploader.py" "$config" >"$here/.cache/oidc/review-uploader.log" 2>&1 &
uploader=$!
trap 'kill $uploader 2>/dev/null || true' EXIT
"$here/run.sh" \
  'oidcc-config-certification-test-plan' "$config" \
  'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]' "$config" \
  'oidcc-formpost-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]' "$config"
