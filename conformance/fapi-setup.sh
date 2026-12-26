#!/usr/bin/env bash
# Prepare a hekatekey for the FAPI 2.0 plans (Security Profile and Message
# Signing, final) of the OpenID conformance suite:
#
#   - a fresh database, initialized with the issuer https://hekatekey-fapi.test
#     (docker-compose's hekatekey-fapi-tls fronts 127.0.0.1:$HEKATEKEY_FAPI_PORT,
#     default 8083, requesting TLS client certificates and forwarding them in
#     X-Client-Cert), the proxy trusted for that header and X-Forwarded-For,
#     mutual TLS on, the whole deployment under fapiProfile fapi2-security,
#     DPoP proofs limited to PS256/ES256/EdDSA, and rate limits raised;
#   - the conformance user conformance@hekatekey.test (password
#     Conformance-Passw0rd!) with every standard claim filled in;
#   - pairs of clients (the plans use two), each registered for the suite's
#     callback of its configuration's alias (and the same with
#     ?dummy1=lorem&dummy2=ipsum), with its own keys and TLS certificate
#     (fapi-keys.py):
#       pkj      private_key_jwt                     fapi2-security
#       mtls     self_signed_tls_client_auth          fapi2-security
#       mtls-dpop self_signed_tls_client_auth with dpop_bound_access_tokens
#                (the DPoP sender-constraint variant: a request over mutual
#                TLS without a proof must fail)
#       ms-pkj   private_key_jwt, policy             fapi2-message-signing
#       ms-mtls  self_signed_tls_client_auth, policy fapi2-message-signing
#       jar-pkj  private_key_jwt, require_signed_request_object (signed
#                requests without JARM)
#   - the hekatekey-resource protected_api example serving
#     https://hekatekey-fapi.test/api/accounts (host port
#     $HEKATEKEY_FAPI_API_PORT, default 8084) — the protected resource of the
#     plans without OpenID Connect — when PROTECTED_API_BIN names it;
#   - hekatekey serving in the background (pid in .cache/fapi/hekatekey.pid)
#     and one suite configuration per client pair and scope set at
#     .cache/fapi/<set>[-plain].json (configs/fapi2.json filled in).
#
#   docker compose -f conformance/docker-compose.yml up -d
#   cargo build -p hekatekey && cargo build -p hekatekey-resource --example protected_api
#   HEKATEKEY_BIN=target/debug/hekatekey PROTECTED_API_BIN=target/debug/examples/protected_api \
#     conformance/fapi-setup.sh
#   conformance/fapi-run.sh
#
# Everything here is test data for a local run: keys, certificates and the
# password are generated or public, and the database is dropped every run.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cache="$here/.cache"
work="$cache/fapi"
db="${FAPI_DATABASE:-hekatekey_fapi_conformance}"
port="${HEKATEKEY_FAPI_PORT:-8083}"
api_port="${HEKATEKEY_FAPI_API_PORT:-8084}"
bin="${HEKATEKEY_BIN:-hekatekey}"
base="http://127.0.0.1:$port"
email="conformance@hekatekey.test"
password='Conformance-Passw0rd!'
sets="pkj mtls mtls-dpop ms-pkj ms-mtls jar-pkj"

mkdir -p "$work"
chmod 700 "$work"
for pid in hekatekey api; do
  if [ -f "$work/$pid.pid" ]; then
    kill "$(cat "$work/$pid.pid")" 2>/dev/null || true
    rm -f "$work/$pid.pid"
    sleep 1
  fi
done
if [ ! -x "$cache/venv/bin/python" ]; then
  uv venv -q "$cache/venv"
fi
uv pip install -q -p "$cache/venv/bin/python" cryptography
python="$cache/venv/bin/python"

names=""
for set in $sets; do names="$names $set-1 $set-2"; done
# shellcheck disable=SC2086
"$python" "$here/fapi-keys.py" "$work/keys" $names

umask 077
printf '%s' "$password" >"$work/operator-password.txt"
"$python" -c 'import secrets; print(secrets.token_urlsafe(24))' >"$work/passphrase.txt"
"$python" - "$work" "$email" <<'EOF'
import json, pathlib, sys
work, email = pathlib.Path(sys.argv[1]), sys.argv[2]
seed = {
    "unseal_passphrase_file": "passphrase.txt",
    "operator": {"email": email, "password_file": "operator-password.txt"},
    "organization": {"name": "Conformance"},
    "settings": {
        "issuer": "https://hekatekey-fapi.test",
        "secureCookies": True,
        # Caddy (hekatekey-fapi-tls) reaches the host from the Docker gateway.
        "trustedProxies": ["127.0.0.1", "::1", "192.168.65.0/24", "172.16.0.0/12"],
        "rateLimit": {"maxRequests": 10000, "windowSeconds": 300},
        "oauthRateLimit": {"maxRequests": 100000, "windowSeconds": 60},
        "lockout": {"maxFailures": 100, "windowSeconds": 60, "lockSeconds": 60},
        "fapiProfile": "fapi2-security",
        "mtls": {"enabled": True, "clientCertificateHeader": "X-Client-Cert"},
        "dpop": {"signingAlgValues": ["PS256", "ES256", "EdDSA"]},
        "scopeCatalog": ["accounts"],
        "roleScopes": {"owner": ["accounts"], "admin": ["accounts"], "member": ["accounts"]},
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
  -d "$("$python" -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' "$email" "$password")" \
  >"$work/operator-me.json"
user_id=$("$python" -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d.get("user", d).get("userId") or d["userId"])' "$work/operator-me.json")
org_id=$("$python" -c 'import json,sys; d=json.load(open(sys.argv[1])); print((d.get("organization") or {}).get("organizationId") or d["orgId"])' "$work/operator-me.json")

curl -sf -b "$jar" -X PUT -H 'content-type: application/json' "$base/admin/users/$user_id/profile" -d '{
  "name": "Conformance Tester", "givenName": "Conformance", "familyName": "Tester",
  "middleName": "Q", "nickname": "conf", "preferredUsername": "conformance",
  "profile": "https://hekatekey-fapi.test/people/conformance", "picture": "https://hekatekey-fapi.test/people/conformance.png",
  "website": "https://hekatekey-fapi.test", "gender": "other", "birthdate": "1990-01-01",
  "zoneinfo": "America/Sao_Paulo", "locale": "en-US",
  "phoneNumber": "+15555550100", "phoneNumberVerified": true,
  "address": {"formatted": "1 Main St, Springfield, 12345, US", "street_address": "1 Main St",
              "locality": "Springfield", "region": "ST", "postal_code": "12345", "country": "US"}
}' >/dev/null

# Register every client and write the suite configurations.
"$python" - "$here" "$work" "$base" "$org_id" "$jar" "$sets" <<'EOF'
import http.cookiejar, json, pathlib, sys, urllib.request
here, work, base, org_id, jar_path, sets = sys.argv[1:7]
here, work = pathlib.Path(here), pathlib.Path(work)
jar = http.cookiejar.MozillaCookieJar(jar_path)
jar.load(ignore_discard=True, ignore_expires=True)
# The session cookie is Secure (secureCookies); this talks to the plain
# http listener on the host, so send it by hand.
cookie = "; ".join(f"{c.name}={c.value}" for c in jar)

def call(method, path, body):
    request = urllib.request.Request(base + path, data=json.dumps(body).encode(), method=method)
    request.add_header("content-type", "application/json")
    request.add_header("cookie", cookie)
    with urllib.request.urlopen(request) as response:
        return json.load(response)

template = json.loads((here / "configs" / "fapi2.json").read_text())
for set_name in sets.split():
    alias = f"hekatekey-fapi-{set_name}"
    callback = f"https://localhost.emobix.co.uk:8443/test/a/{alias}/callback"
    mtls = "mtls" in set_name
    clients = []
    for index in (1, 2):
        keys = json.loads((work / "keys" / f"{set_name}-{index}.json").read_text())
        metadata = {
            "client_name": f"FAPI {set_name} {index}",
            "redirect_uris": [callback, f"{callback}?dummy1=lorem&dummy2=ipsum"],
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "self_signed_tls_client_auth" if mtls else "private_key_jwt",
            "jwks": keys["public_jwks"],
            "scope": "openid profile email address phone offline_access accounts",
        }
        if set_name.startswith("jar-"):
            metadata["require_signed_request_object"] = True
        if set_name.endswith("-dpop"):
            metadata["dpop_bound_access_tokens"] = True
        created = call("POST", f"/admin/organizations/{org_id}/clients", metadata)
        client_id = created["clientId"]
        if set_name.startswith("ms-"):
            call("PUT", f"/admin/oauth-clients/{client_id}/policy",
                 {"fapiProfile": "fapi2-message-signing"})
        clients.append((client_id, keys))
    for flavor, scope in (("", "openid profile email"), ("-plain", "accounts")):
        config = json.loads(json.dumps(template))
        config["alias"] = alias
        config["description"] = f"hekatekey OP, FAPI 2.0, {set_name}{flavor}"
        for key, (client_id, keys) in zip(("client", "client2"), clients):
            config[key]["client_id"] = client_id
            config[key]["scope"] = scope
            config[key]["jwks"] = {"keys": [keys["private_jwk"]]}
        for key, (_, keys) in zip(("mtls", "mtls2"), clients):
            config[key] = keys["mtls"]
        if flavor:
            # No openid scope: the resource is the plain protected API.
            config["resource"]["resourceUrl"] = "https://hekatekey-fapi.test/api/accounts"
        # First visit to the login page: look, do not sign in (the module
        # checks the request_uri still works on the second visit).
        first_visit_only = {
            "match": "https://hekatekey-fapi.test/oauth/authorize*",
            "match-limit": 1,
            "tasks": [
                {
                    "task": "First visit: no login",
                    "match": "https://hekatekey-fapi.test/login*",
                    "commands": [["wait", "id", "login-submit", 10]],
                }
            ],
        }
        config["override"] = {
            "fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds": {
                "browser": [first_visit_only] + config["browser"]
            },
            "fapi2-security-profile-final-user-rejects-authentication": {
                "browser": [
                    {
                        "match": "https://hekatekey-fapi.test/oauth/authorize*",
                        "tasks": [
                            config["browser"][0]["tasks"][0],
                            {
                                "task": "Reject",
                                "match": "https://hekatekey-fapi.test/consent*",
                                "commands": [["click", "id", "consent-deny"]],
                            },
                            config["browser"][0]["tasks"][3],
                        ],
                    }
                ]
            }
        }
        (work / f"{set_name}{flavor}.json").write_text(json.dumps(config, indent=2))
print("clients registered; configs in", work)
EOF
if [ -n "${PROTECTED_API_BIN:-}" ]; then
  # It introspects (revocation at once, as the plans check after a replayed
  # code) with an API key of the organization.
  curl -sf -b "$jar" -H 'content-type: application/json' "$base/organizations/current/api-keys" \
    -d '{"name": "protected API", "scopes": ["accounts"]}' >"$work/api-key.json"
  api_key_id=$("$python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["apiKey"]["keyId"])' "$work/api-key.json")
  api_key_secret=$("$python" -c 'import json,sys; print(json.load(open(sys.argv[1]))["key"].split("_", 3)[3])' "$work/api-key.json")
  "$PROTECTED_API_BIN" --issuer https://hekatekey-fapi.test --resource https://hekatekey-fapi.test \
    --public-base-url https://hekatekey-fapi.test \
    --introspect "$api_key_id" "$api_key_secret" "$base/oauth/introspect" \
    --client-cert-header X-Client-Cert --trusted-proxy 127.0.0.1 --trusted-proxy ::1 \
    --trusted-proxy 192.168.65.0/24 --trusted-proxy 172.16.0.0/12 \
    --scope accounts --bind "127.0.0.1:$api_port" >"$work/api.log" 2>&1 &
  echo $! >"$work/api.pid"
fi
echo "hekatekey (pid $(cat "$work/hekatekey.pid")) serves https://hekatekey-fapi.test; configs: $work/*.json"
