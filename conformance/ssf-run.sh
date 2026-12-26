#!/usr/bin/env bash
# Run both OpenID Shared Signals transmitter plans, push and poll, against
# the hekatekey ssf-setup.sh prepared, with ssf-caep-trigger.py standing in
# for the operator who triggers CAEP events during the CAEP interop test.
# Exits non-zero if any module failed.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
config="$here/.cache/ssf/ssf-transmitter.json"
# SSF_AUTH_MODE=dynamic: the receiver gets its token with the client
# credentials grant, from the token endpoint the server's metadata names.
metadata=static
[ "${SSF_AUTH_MODE:-static}" = dynamic ] && metadata=discovery
common="[client_registration=static_client][server_metadata=$metadata][client_auth_type=client_secret_post][ssf_server_metadata=discovery][ssf_auth_mode=${SSF_AUTH_MODE:-static}]"
status=0

"$here/run.sh" --no-parallel \
  "openid-ssf-transmitter-test-plan[ssf_delivery_mode=push][ssf_profile=default]$common" "$config" \
  "openid-ssf-transmitter-test-plan[ssf_delivery_mode=poll][ssf_profile=default]$common" "$config" \
  || status=1

python3 "$here/ssf-caep-trigger.py" &
trigger=$!
"$here/run.sh" --no-parallel \
  "openid-ssf-transmitter-caep-test-plan[ssf_delivery_mode=push]$common" "$config" \
  "openid-ssf-transmitter-caep-test-plan[ssf_delivery_mode=poll]$common" "$config" \
  || status=1
kill "$trigger" 2>/dev/null
exit $status
