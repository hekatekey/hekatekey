#!/usr/bin/env bash
# Prepare a hekatekey for the OpenID Connect OP plans (config, basic,
# form_post) of the OpenID conformance suite:
#
#   - a fresh database, initialized with the issuer https://hekatekey.test
#     (docker-compose's hekatekey-tls fronts 127.0.0.1:$HEKATEKEY_PORT,
#     default 8080), the proxy trusted for X-Forwarded-For, secure cookies,
#     and rate limits raised for a suite that signs in hundreds of times;
#   - the conformance user conformance@hekatekey.test (password
#     Conformance-Passw0rd!, the suite's browser automation types it) with
#     every standard claim filled in;
#   - three static clients (two client_secret_basic, one
#     client_secret_post) registered for the suite's callback, each with the
#     operator-only policy requirePkce=false (OpenID Connect Core has no
#     PKCE and the suite's clients send none), the first with the suite's
#     post_logout_redirect URI for the RP-initiated logout plan;
#   - two more for the logout plans: one with the suite's
#     frontchannel_logout URI, one with a backchannel_logout URI reached
#     through docker-compose's ssf-push-relay (the suite's own certificate
#     names no host), whose CA the logout settings trust;
#   - hekatekey serving in the background (pid in .cache/oidc/hekatekey.pid)
#     and the suite configurations with the generated client ids and secrets
#     at .cache/oidc/oidcc-static.json (config, basic, form_post and
#     RP-initiated logout), oidcc-frontchannel.json and
#     oidcc-backchannel.json.
#
#   docker compose -f conformance/docker-compose.yml up -d
#   HEKATEKEY_BIN=target/debug/hekatekey conformance/oidc-setup.sh
#   conformance/run.sh 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]' conformance/.cache/oidc/oidcc-static.json
#
# Everything here is test data for a local run: the password is public (it
# is in the suite configuration), the database is dropped on every run.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$here/.cache/oidc"
db="${OIDC_DATABASE:-hekatekey_oidc_conformance}"
port="${HEKATEKEY_PORT:-8080}"
bin="${HEKATEKEY_BIN:-hekatekey}"
base="http://127.0.0.1:$port"
email="conformance@hekatekey.test"
password='Conformance-Passw0rd!'
# The suite's alias for these runs (its callback URLs are under it).
alias="${OIDC_ALIAS:-hekatekey}"
suite_base="https://localhost.emobix.co.uk:8443/test/a/$alias"
callback="$suite_base/callback"
compose=(docker compose -f "$here/docker-compose.yml")

mkdir -p "$work"
chmod 700 "$work"
if [ -f "$work/hekatekey.pid" ]; then
  kill "$(cat "$work/hekatekey.pid")" 2>/dev/null || true
  rm -f "$work/hekatekey.pid"
  sleep 1
fi

# Back-channel logout requests reach the suite through the relay.
"${compose[@]}" exec -T ssf-push-relay cat /data/caddy/pki/authorities/local/root.crt >"$work/relay-root.pem"

umask 077
printf '%s' "$password" >"$work/operator-password.txt"
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' >"$work/passphrase.txt"
python3 - "$work" "$email" <<'EOF'
import json, pathlib, sys
work, email = pathlib.Path(sys.argv[1]), sys.argv[2]
seed = {
    "unseal_passphrase_file": "passphrase.txt",
    "operator": {"email": email, "password_file": "operator-password.txt"},
    "organization": {"name": "Conformance"},
    "settings": {
        "issuer": "https://hekatekey.test",
        "secureCookies": True,
        # Caddy (hekatekey-tls) reaches the host from the Docker gateway.
        "trustedProxies": ["127.0.0.1", "::1", "192.168.65.0/24", "172.16.0.0/12"],
        "rateLimit": {"maxRequests": 10000, "windowSeconds": 300},
        "oauthRateLimit": {"maxRequests": 100000, "windowSeconds": 60},
        "lockout": {"maxFailures": 100, "windowSeconds": 60, "lockSeconds": 60},
        "logout": {
            "backchannel": {
                "trustedCertificates": [(work / "relay-root.pem").read_text()],
                "allowedPrivateHosts": ["localhost"],
            },
        },
    },
}
(work / "seed.json").write_text(json.dumps(seed, indent=2))
EOF

dropdb --if-exists "$db"
createdb "$db"
url="${POSTGRES_URL:-postgres://localhost}/$db"
"$bin" init --database-url "$url" --seed "$work/seed.json"
"$bin" serve --database-url "$url" --bind "127.0.0.1:$port" \
  --unseal-passphrase-file "$work/passphrase.txt" >"$work/hekatekey.log" 2>&1 &
echo $! >"$work/hekatekey.pid"
for _ in $(seq 1 50); do
  curl -sf "$base/healthz" >/dev/null && break
  sleep 0.2
done

jar="$work/operator.cookies"
rm -f "$jar"
curl -sf -c "$jar" -H 'content-type: application/json' "$base/auth/login" \
  -d "$(python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$email" "$password")" \
  >"$work/operator-me.json"
user_id=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("user", d).get("userId") or d["userId"])' "$work/operator-me.json")
org_id=$(python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("organization") or {}).get("organizationId") or d["orgId"])' "$work/operator-me.json")

# Every standard claim, so the claims tests have something to return.
curl -sf -b "$jar" -X PUT -H 'content-type: application/json' "$base/admin/users/$user_id/profile" -d '{
  "name": "Conformance Tester", "givenName": "Conformance", "familyName": "Tester",
  "middleName": "Q", "nickname": "conf", "preferredUsername": "conformance",
  "profile": "https://hekatekey.test/people/conformance", "picture": "https://hekatekey.test/people/conformance.png",
  "website": "https://hekatekey.test", "gender": "other", "birthdate": "1990-01-01",
  "zoneinfo": "America/Sao_Paulo", "locale": "en-US",
  "phoneNumber": "+15555550100", "phoneNumberVerified": true,
  "address": {"formatted": "1 Main St, Springfield, 12345, US", "street_address": "1 Main St",
              "locality": "Springfield", "region": "ST", "postal_code": "12345", "country": "US"}
}' >/dev/null

# Hekatekey signs ID tokens with ML-DSA-65 by default; the OpenID
# conformance suite cannot verify ML-DSA, so every suite client registers
# RS256 (the per-client override any classical-only relying party uses).
client() {
  local name="$1" method="$2" extra="${3:-}"
  curl -sf -b "$jar" -H 'content-type: application/json' "$base/admin/organizations/$org_id/clients" -d "{
    \"client_name\": \"$name\",
    \"redirect_uris\": [\"$callback\", \"$callback?dummy1=lorem&dummy2=ipsum\"],
    \"grant_types\": [\"authorization_code\", \"refresh_token\"],
    \"response_types\": [\"code\"],
    \"token_endpoint_auth_method\": \"$method\",
    \"id_token_signed_response_alg\": \"RS256\",
    $extra
    \"scope\": \"openid profile email address phone offline_access\"
  }"
}
logout="\"post_logout_redirect_uris\": [\"$suite_base/post_logout_redirect\"],"
client "Conformance client 1" client_secret_basic "$logout" >"$work/client1.json"
client "Conformance client 2" client_secret_basic >"$work/client2.json"
client "Conformance client (post)" client_secret_post >"$work/client-post.json"
client "Conformance front-channel logout" client_secret_basic "$logout
    \"frontchannel_logout_uri\": \"$suite_base/frontchannel_logout\",
    \"frontchannel_logout_session_required\": true," >"$work/client-frontchannel.json"
client "Conformance back-channel logout" client_secret_basic "$logout
    \"backchannel_logout_uri\": \"https://localhost:9443/test/a/$alias/backchannel_logout\",
    \"backchannel_logout_session_required\": true," >"$work/client-backchannel.json"
for file in client1 client2 client-post client-frontchannel client-backchannel; do
  id=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["clientId"])' "$work/$file.json")
  curl -sf -b "$jar" -X PUT -H 'content-type: application/json' \
    "$base/admin/oauth-clients/$id/policy" -d '{"requirePkce": false}' >/dev/null
done

python3 - "$here" "$work" "$alias" <<'EOF'
import json, pathlib, sys
here, work = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
template = json.loads((here / "configs" / "oidcc-static.json").read_text())
template["alias"] = sys.argv[3]
# The logout plans use `client`; each gets the client with its logout URIs.
for name, first in [("oidcc-static", "client1"), ("oidcc-frontchannel", "client-frontchannel"),
                    ("oidcc-backchannel", "client-backchannel")]:
    config = json.loads(json.dumps(template))
    for key, file in [("client", first), ("client2", "client2"), ("client_secret_post", "client-post")]:
        created = json.loads((work / f"{file}.json").read_text())
        config[key]["client_id"] = created["clientId"]
        config[key]["client_secret"] = created["clientSecret"]
    (work / f"{name}.json").write_text(json.dumps(config, indent=2))
EOF
echo "hekatekey (pid $(cat "$work/hekatekey.pid")) serves https://hekatekey.test; configs: $work/oidcc-{static,frontchannel,backchannel}.json"
