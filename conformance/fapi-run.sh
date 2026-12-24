#!/usr/bin/env bash
# Run the FAPI 2.0 plans (Security Profile and Message Signing, final)
# against the hekatekey prepared by fapi-setup.sh, one plan per variant, with
# review-uploader.py answering the screenshot requests of error pages.
#
#   conformance/fapi-run.sh            # every variant below
#   conformance/fapi-run.sh sp-pkj-dpop ms-pkj-dpop   # some of them
#
# Plans with different configuration aliases run in parallel.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$here/.cache/fapi"
[ -f "$work/pkj.json" ] || { echo "run fapi-setup.sh first"; exit 1; }

sp="fapi2-security-profile-final-test-plan"
ms="fapi2-message-signing-final-test-plan"
plain="[fapi_profile=plain_fapi]"
declare -A plans=(
  # Security Profile: client authentication x sender constraint x OpenID.
  [sp-pkj-dpop]="$sp[openid=openid_connect][client_auth_type=private_key_jwt][sender_constrain=dpop]$plain pkj"
  [sp-pkj-mtls]="$sp[openid=openid_connect][client_auth_type=private_key_jwt][sender_constrain=mtls]$plain pkj"
  [sp-mtls-dpop]="$sp[openid=openid_connect][client_auth_type=mtls][sender_constrain=dpop]$plain mtls-dpop"
  [sp-mtls-mtls]="$sp[openid=openid_connect][client_auth_type=mtls][sender_constrain=mtls]$plain mtls"
  [sp-pkj-dpop-plain]="$sp[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=dpop]$plain pkj-plain"
  [sp-pkj-mtls-plain]="$sp[openid=plain_oauth][client_auth_type=private_key_jwt][sender_constrain=mtls]$plain pkj-plain"
  [sp-mtls-dpop-plain]="$sp[openid=plain_oauth][client_auth_type=mtls][sender_constrain=dpop]$plain mtls-dpop-plain"
  [sp-mtls-mtls-plain]="$sp[openid=plain_oauth][client_auth_type=mtls][sender_constrain=mtls]$plain mtls-plain"
  # Message Signing: signed requests and JARM (fapi2-message-signing).
  [ms-pkj-dpop]="$ms[openid=openid_connect][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm]$plain ms-pkj"
  [ms-mtls-mtls]="$ms[openid=openid_connect][client_auth_type=mtls][sender_constrain=mtls][fapi_request_method=signed_non_repudiation][fapi_response_mode=jarm]$plain ms-mtls"
  # Message Signing, one component at a time.
  [ms-jar-only]="$ms[openid=openid_connect][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_request_method=signed_non_repudiation][fapi_response_mode=plain_response]$plain jar-pkj"
  [ms-jarm-only]="$ms[openid=openid_connect][client_auth_type=private_key_jwt][sender_constrain=dpop][fapi_request_method=unsigned][fapi_response_mode=jarm]$plain pkj"
)
selected=("$@")
if [ ${#selected[@]} -eq 0 ]; then
  selected=(sp-pkj-dpop sp-pkj-mtls sp-mtls-dpop sp-mtls-mtls
            sp-pkj-dpop-plain sp-pkj-mtls-plain sp-mtls-dpop-plain sp-mtls-mtls-plain
            ms-pkj-dpop ms-mtls-mtls ms-jar-only ms-jarm-only)
fi
args=()
for name in "${selected[@]}"; do
  spec="${plans[$name]}"
  args+=("${spec% *}" "$work/${spec##* }.json")
done
"$here/.cache/venv/bin/python" "$here/review-uploader.py" "$work/pkj.json" \
  --hekatekey "http://127.0.0.1:${HEKATEKEY_FAPI_PORT:-8083}" --alias-prefix hekatekey-fapi --delay 45 \
  >"$work/review-uploader.log" 2>&1 &
uploader=$!
trap 'kill $uploader 2>/dev/null || true' EXIT
"$here/run.sh" "${args[@]}"
