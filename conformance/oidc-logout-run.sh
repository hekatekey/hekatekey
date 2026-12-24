#!/usr/bin/env bash
# Run the OpenID Connect logout OP plans (RP-initiated, front-channel,
# back-channel, session management) against the hekatekey prepared by oidc-setup.sh, with
# review-uploader.py answering the screenshot requests of the RP-initiated
# modules that end on a page instead of back at the RP.
#
#   docker compose -f conformance/docker-compose.yml up -d
#   HEKATEKEY_BIN=target/debug/hekatekey conformance/oidc-setup.sh
#   conformance/oidc-logout-run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$here/.cache/oidc"
[ -f "$work/oidcc-backchannel.json" ] || { echo "run oidc-setup.sh first"; exit 1; }
python3 "$here/review-uploader.py" "$work/oidcc-static.json" >"$work/review-uploader-logout.log" 2>&1 &
uploader=$!
trap 'kill $uploader 2>/dev/null || true' EXIT
variants='[response_type=code][client_registration=static_client]'
"$here/run.sh" \
  "oidcc-rp-initiated-logout-certification-test-plan$variants" "$work/oidcc-static.json" \
  "oidcc-frontchannel-rp-initiated-logout-certification-test-plan$variants" "$work/oidcc-frontchannel.json" \
  "oidcc-backchannel-rp-initiated-logout-certification-test-plan$variants" "$work/oidcc-backchannel.json" \
  "oidcc-session-management-certification-test-plan$variants" "$work/oidcc-static.json"
