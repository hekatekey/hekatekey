#!/usr/bin/env bash
# Prepare a hekatekey for the FAPI-CIBA OP plan of the OpenID conformance
# suite (fapi-ciba-id1-test-plan, private_key_jwt, poll mode, plain FAPI):
#
#   - a fresh database (CIBA_DATABASE, default hekatekey_ciba_conformance)
#     initialized with the issuer https://hekatekey-ciba.test — the
#     hekatekey-ciba-tls front in docker-compose.yml, which asks for client
#     certificates and forwards them in X-Client-Cert to 127.0.0.1:$port
#     (default 8082) — with CIBA and mutual TLS on, and the proxy trusted;
#   - the conformance user conformance@hekatekey.test (the hint the suite
#     sends as login_hint);
#   - two clients as FAPI-CIBA wants them: private_key_jwt (ES256) with
#     keys generated here, signed authentication requests (ES256),
#     certificate-bound access tokens, ES256 ID tokens, the CIBA and
#     refresh-token grants, poll mode (CIBA_MODE=ping: ping mode, notified
#     at the suite's endpoint through ssf-push-relay, https://localhost:9443,
#     whose CA and host the notification settings allow) — and a TLS client
#     certificate each;
#   - hekatekey serving in the background, and ciba-approver.py (port
#     $CIBA_APPROVER_PORT, default 8093) answering the suite's
#     automated_ciba_approval_url as the conformance user;
#   - the suite configuration at .cache/ciba/fapi-ciba.json.
#
#   docker compose -f conformance/docker-compose.yml up -d
#   HEKATEKEY_BIN=target/debug/hekatekey conformance/ciba-setup.sh
#   conformance/run.sh 'fapi-ciba-id1-test-plan[client_auth_type=private_key_jwt][fapi_ciba_profile=plain_fapi][ciba_mode=poll][client_registration=static_client]' conformance/.cache/ciba/fapi-ciba.json
#
# Everything here is test data for a local run; keys and certificates are
# generated on every run and the database is dropped.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$here/.cache/ciba"
db="${CIBA_DATABASE:-hekatekey_ciba_conformance}"
port="${HEKATEKEY_CIBA_PORT:-8082}"
approver_port="${CIBA_APPROVER_PORT:-8093}"
mode="${CIBA_MODE:-poll}"
compose=(docker compose -f "$here/docker-compose.yml")
bin="${HEKATEKEY_BIN:-hekatekey}"
python="${PYTHON:-python3}"   # needs the `cryptography` package
base="http://127.0.0.1:$port"
email="conformance@hekatekey.test"
password='Conformance-Passw0rd!'

mkdir -p "$work"
chmod 700 "$work"
for pidfile in hekatekey.pid approver.pid; do
  if [ -f "$work/$pidfile" ]; then
    kill "$(cat "$work/$pidfile")" 2>/dev/null || true
    rm -f "$work/$pidfile"
  fi
done
sleep 1

umask 077
printf '%s' "$password" >"$work/operator-password.txt"
: >"$work/relay-root.pem"
if [ "$mode" = ping ]; then
  "${compose[@]}" exec -T ssf-push-relay cat /data/caddy/pki/authorities/local/root.crt >"$work/relay-root.pem"
fi
"$python" -c 'import secrets; print(secrets.token_urlsafe(24))' >"$work/passphrase.txt"
"$python" - "$work" "$email" "$mode" <<'EOF'
import json, pathlib, sys
work, email, mode = pathlib.Path(sys.argv[1]), sys.argv[2], sys.argv[3]
seed = {
    "unseal_passphrase_file": "passphrase.txt",
    "operator": {"email": email, "password_file": "operator-password.txt"},
    "organization": {"name": "Conformance"},
    "settings": {
        "issuer": "https://hekatekey-ciba.test",
        "secureCookies": True,
        "trustedProxies": ["127.0.0.1", "::1", "192.168.65.0/24", "172.16.0.0/12"],
        "rateLimit": {"maxRequests": 10000, "windowSeconds": 300},
        "oauthRateLimit": {"maxRequests": 100000, "windowSeconds": 60},
        "lockout": {"maxFailures": 100, "windowSeconds": 60, "lockSeconds": 60},
        "mtls": {"enabled": True, "clientCertificateHeader": "X-Client-Cert",
                 "clientCertificateHeaderFormat": "pem"},
        "ciba": {"enabled": True, "notifyByEmail": False},
    },
}
if mode == "ping":
    seed["settings"]["ciba"]["notification"] = {
        "allowedPrivateHosts": ["localhost"],
        "trustedCertificates": [(work / "relay-root.pem").read_text()],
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
  -d "$("$python" -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$email" "$password")" \
  >"$work/operator-me.json"
org_id=$("$python" -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("organization") or {}).get("organizationId") or d["orgId"])' "$work/operator-me.json")

# Keys and certificates for two clients.
"$python" - "$work" <<'EOF'
import base64, datetime, json, pathlib, sys
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
work = pathlib.Path(sys.argv[1])
b64 = lambda n: base64.urlsafe_b64encode(n.to_bytes(32, "big")).rstrip(b"=").decode()
for name in ["client1", "client2"]:
    key = ec.generate_private_key(ec.SECP256R1())
    numbers = key.private_numbers()
    public = {"kty": "EC", "crv": "P-256", "x": b64(numbers.public_numbers.x),
              "y": b64(numbers.public_numbers.y), "kid": f"{name}-es256", "alg": "ES256", "use": "sig"}
    private = dict(public, d=b64(numbers.private_value))
    (work / f"{name}.jwks.json").write_text(json.dumps({"keys": [private]}))
    (work / f"{name}.public.json").write_text(json.dumps({"keys": [public]}))
    tls_key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"hekatekey conformance {name}")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=30))
            .sign(tls_key, hashes.SHA256()))
    (work / f"{name}.cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (work / f"{name}.key.pem").write_bytes(tls_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
EOF

notification=""
if [ "$mode" = ping ]; then
  notification='"backchannel_client_notification_endpoint": "https://localhost:9443/test/a/hekatekey-ciba/ciba-notification-endpoint",'
fi
client() {
  local name="$1" file="$2"
  curl -sf -b "$jar" -H 'content-type: application/json' "$base/admin/organizations/$org_id/clients" -d "{
    \"client_name\": \"$name\",
    \"grant_types\": [\"urn:openid:params:grant-type:ciba\", \"refresh_token\"],
    \"response_types\": [],
    \"token_endpoint_auth_method\": \"private_key_jwt\",
    \"token_endpoint_auth_signing_alg\": \"ES256\",
    \"jwks\": $(cat "$work/$file.public.json"),
    \"backchannel_token_delivery_mode\": \"$mode\",$notification
    \"backchannel_authentication_request_signing_alg\": \"ES256\",
    \"tls_client_certificate_bound_access_tokens\": true,
    \"id_token_signed_response_alg\": \"ES256\",
    \"scope\": \"openid profile email\"
  }"
}
client "FAPI-CIBA client 1" client1 >"$work/client1.json"
client "FAPI-CIBA client 2" client2 >"$work/client2.json"

"$python" "$here/ciba-approver.py" "$base" "$email" "$work/operator-password.txt" "$approver_port" \
  >"$work/approver.log" 2>&1 &
echo $! >"$work/approver.pid"

"$python" - "$here" "$work" <<'EOF'
import json, pathlib, sys
here, work = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
config = json.loads((here / "configs" / "fapi-ciba.json").read_text())
for key, mtls, file in [("client", "mtls", "client1"), ("client2", "mtls2", "client2")]:
    created = json.loads((work / f"{file}.json").read_text())
    config[key]["client_id"] = created["clientId"]
    config[key]["jwks"] = json.loads((work / f"{file}.jwks.json").read_text())
    config[mtls] = {
        "cert": (work / f"{file}.cert.pem").read_text(),
        "key": (work / f"{file}.key.pem").read_text(),
    }
(work / "fapi-ciba.json").write_text(json.dumps(config, indent=2))
EOF
echo "hekatekey (pid $(cat "$work/hekatekey.pid")) serves https://hekatekey-ciba.test; approver pid $(cat "$work/approver.pid"); config: $work/fapi-ciba.json"
