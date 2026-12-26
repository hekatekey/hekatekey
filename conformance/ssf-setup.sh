#!/usr/bin/env bash
# Prepare a hekatekey for the OpenID Shared Signals transmitter plans:
#
#   - a fresh database, initialized with the transmitter on and the issuer
#     https://hekatekey-ssf.test (docker-compose's hekatekey-ssf-tls fronts
#     127.0.0.1:$HEKATEKEY_SSF_PORT, default 8081);
#   - push receivers reached through docker-compose's ssf-push-relay, whose
#     CA is added to ssf.push.trustedCertificates (the suite's own nginx
#     certificate names no host, so no verifying client accepts it);
#   - hekatekey serving in the background (pid in .cache/ssf/hekatekey.pid);
#   - a receiver API key (ssf.manage, ssf.read), a member account for
#     triggering CAEP events, and the suite configuration with them filled
#     in, at .cache/ssf/ssf-transmitter.json.
#
#   docker compose -f conformance/docker-compose.yml up -d
#   HEKATEKEY_BIN=target/debug/hekatekey conformance/ssf-setup.sh
#   conformance/ssf-run.sh
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$here/.cache/ssf"
db="${SSF_DATABASE:-hekatekey_ssf_conformance}"
port="${HEKATEKEY_SSF_PORT:-8081}"
bin="${HEKATEKEY_BIN:-hekatekey}"
base="http://127.0.0.1:$port"
compose=(docker compose -f "$here/docker-compose.yml")

mkdir -p "$work"
chmod 700 "$work"
if [ -f "$work/hekatekey.pid" ]; then
  kill "$(cat "$work/hekatekey.pid")" 2>/dev/null || true
  rm -f "$work/hekatekey.pid"
  sleep 1
fi

"${compose[@]}" exec -T ssf-push-relay cat /data/caddy/pki/authorities/local/root.crt >"$work/relay-root.pem"

umask 077
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' >"$work/operator-password.txt"
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' >"$work/passphrase.txt"
python3 - "$work" <<'EOF'
import json, pathlib, sys
work = pathlib.Path(sys.argv[1])
seed = {
    "unseal_passphrase_file": "passphrase.txt",
    "operator": {"email": "operator@hekatekey-ssf.test", "password_file": "operator-password.txt"},
    "organization": {"name": "SSF conformance"},
    "settings": {
        "issuer": "https://hekatekey-ssf.test",
        "scopeCatalog": ["ssf.manage", "ssf.read"],
        # The CAEP trigger signs a member in for every verified stream: more
        # sign-ins from one address than the default limit allows.
        "rateLimit": {"maxRequests": 10000, "windowSeconds": 300},
        "ssf": {
            "enabled": True,
            "push": {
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
  -d "$(python3 -c 'import json,sys; print(json.dumps({"email": "operator@hekatekey-ssf.test", "password": open(sys.argv[1]).read().strip()}))' "$work/operator-password.txt")" \
  >"$work/operator-me.json"
curl -sf -b "$jar" -H 'content-type: application/json' "$base/organizations/current/api-keys" \
  -d '{"name": "conformance receiver", "scopes": ["ssf.manage", "ssf.read"]}' >"$work/api-key.json"

# The account whose sessions and password the CAEP trigger changes.
invitation=$(curl -sf -b "$jar" -H 'content-type: application/json' \
  "$base/organizations/current/invitations" -d '{"email": "member@hekatekey-ssf.test", "role": "member"}')
token=$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["token"])' "$invitation")
python3 -c 'import secrets; print(secrets.token_urlsafe(24))' >"$work/member-password.txt"
curl -sf -H 'content-type: application/json' "$base/invitations/$token/accept" \
  -d "$(python3 -c 'import json,sys; print(json.dumps({"password": open(sys.argv[1]).read().strip()}))' "$work/member-password.txt")" \
  >/dev/null

python3 - "$here" "$work" <<'EOF'
import json, pathlib, sys
here, work = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
key = json.loads((work / "api-key.json").read_text())
secret = key["key"].split("_", 3)[3]
config = json.loads((here / "configs" / "ssf-transmitter.json").read_text())
config["ssf"]["transmitter"]["access_token"] = key["key"]
config["client"]["client_id"] = key["apiKey"]["keyId"]
config["client"]["client_secret"] = secret
(work / "ssf-transmitter.json").write_text(json.dumps(config, indent=2))
EOF
echo "hekatekey (pid $(cat "$work/hekatekey.pid")) serves https://hekatekey-ssf.test; config: $work/ssf-transmitter.json"
