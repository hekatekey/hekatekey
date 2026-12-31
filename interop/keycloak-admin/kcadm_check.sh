#!/usr/bin/env bash
# Drive HekateKey's Keycloak-compatible Admin REST API using the official
# Keycloak `kcadm.sh` CLI (Keycloak 26.8.4, either locally via $KCADM_BIN or
# inside the official `quay.io/keycloak/keycloak` Docker image).
#
# Usage:
#   interop/keycloak-admin/kcadm_check.sh <base-url> <username> <password> <realm> [report.json]
#
# Environment overrides:
#   KCADM_BIN      Path to a local kcadm.sh binary (skips Docker when set).
#   KEYCLOAK_IMAGE Docker image providing /opt/keycloak/bin/kcadm.sh
#                  (default: quay.io/keycloak/keycloak:26.8.4).

set -euo pipefail

if [ "$#" -lt 4 ]; then
  echo "Usage: $0 <base-url> <username> <password> <realm> [report.json]" >&2
  exit 2
fi

BASE_URL="${1%/}"
ADMIN_USER="$2"
ADMIN_PASS="$3"
REALM="$4"
REPORT_PATH="${5:-}"

KEYCLOAK_IMAGE="${KEYCLOAK_IMAGE:-quay.io/keycloak/keycloak:26.8.4}"
WORK_DIR="$(mktemp -d)"
RESULTS_FILE="${WORK_DIR}/results.ndjson"
: >"${RESULTS_FILE}"

cleanup() {
  rm -rf "${WORK_DIR}"
}
trap cleanup EXIT

USE_DOCKER=1
if [ -n "${KCADM_BIN:-}" ]; then
  USE_DOCKER=0
fi

# When running kcadm.sh inside Docker on macOS/Linux, rewrite loopback URLs
# to host.docker.internal so the container can reach a host-bound HekateKey.
SERVER_URL="${BASE_URL}"
if [ "${USE_DOCKER}" -eq 1 ]; then
  SERVER_URL="$(printf '%s' "${BASE_URL}" | sed -E 's#^(https?://)(127\.0\.0\.1|localhost)(:|/|$)#\1host.docker.internal\3#')"
fi

PASS_COUNT=0
FAIL_COUNT=0

record_result() {
  local name="$1"
  local ok="$2"
  local detail="${3:-}"
  python3 - "$name" "$ok" "$detail" >>"${RESULTS_FILE}" <<'PY'
import json, sys
name, ok, detail = sys.argv[1], sys.argv[2] == "1", sys.argv[3]
obj = {"name": name, "ok": ok}
if detail:
    obj["detail"] = detail
print(json.dumps(obj))
PY
  if [ "${ok}" -eq 1 ]; then
    PASS_COUNT=$((PASS_COUNT + 1))
    printf '  [PASS] %s\n' "${name}"
  else
    FAIL_COUNT=$((FAIL_COUNT + 1))
    printf '  [FAIL] %s  (%s)\n' "${name}" "${detail}"
  fi
}

# Run kcadm.sh without a --config argument (for --help).
run_kcadm_raw() {
  if [ "${USE_DOCKER}" -eq 0 ]; then
    "${KCADM_BIN}" "$@"
  else
    docker run --rm \
      --entrypoint /opt/keycloak/bin/kcadm.sh \
      "${KEYCLOAK_IMAGE}" \
      "$@"
  fi
}

# Run kcadm.sh with an isolated config file in WORK_DIR (shared with Docker).
run_kcadm() {
  local cfg_name="$1"
  shift
  if [ "${USE_DOCKER}" -eq 0 ]; then
    "${KCADM_BIN}" "$@" --config "${WORK_DIR}/${cfg_name}"
  else
    docker run --rm \
      --add-host=host.docker.internal:host-gateway \
      -v "${WORK_DIR}:/work" \
      --entrypoint /opt/keycloak/bin/kcadm.sh \
      "${KEYCLOAK_IMAGE}" \
      "$@" --config "/work/${cfg_name}"
  fi
}

step_cmd() {
  local name="$1"
  shift
  local out
  if out="$("$@" 2>&1)"; then
    LAST_OUT="${out}"
    record_result "${name}" 1 ""
    return 0
  else
    LAST_OUT="${out}"
    record_result "${name}" 0 "$(printf '%s' "${out}" | tr '\n' ' ' | cut -c1-280)"
    return 1
  fi
}

step_assert() {
  local name="$1"
  local cond="$2"
  local detail="${3:-assertion failed}"
  if [ "${cond}" = "1" ]; then
    record_result "${name}" 1 ""
  else
    record_result "${name}" 0 "${detail}"
  fi
}

LAST_OUT=""
CFG_ADMIN="kcadm-admin.config"
CFG_SA="kcadm-sa.config"

# 1. CLI help works.
step_cmd "kcadm --help" run_kcadm_raw --help || true

# 2. Authenticate to master realm via password grant (admin-cli).
step_cmd "config credentials (password grant, master/admin-cli)" \
  run_kcadm "${CFG_ADMIN}" config credentials \
    --server "${SERVER_URL}" \
    --realm master \
    --user "${ADMIN_USER}" \
    --password "${ADMIN_PASS}" || true

# 3. List realms and confirm master is present.
if step_cmd "get realms" run_kcadm "${CFG_ADMIN}" get realms --fields realm; then
  has_master="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("1" if any(r.get("realm")=="master" for r in d) else "0")' "${LAST_OUT}" 2>/dev/null || echo 0)"
  step_assert "get realms lists master" "${has_master}" "master missing from realms list"
fi

# 4. Create scratch realm.
step_cmd "create realms (${REALM})" \
  run_kcadm "${CFG_ADMIN}" create realms -s "realm=${REALM}" -s enabled=true || true

# 5. Read back realm and update displayName.
step_cmd "get realms/${REALM}" \
  run_kcadm "${CFG_ADMIN}" get "realms/${REALM}" || true

step_cmd "update realms/${REALM} displayName" \
  run_kcadm "${CFG_ADMIN}" update "realms/${REALM}" -s "displayName=kcadm Interop Realm" || true

if step_cmd "get realms/${REALM} after update" run_kcadm "${CFG_ADMIN}" get "realms/${REALM}"; then
  ok_dn="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("1" if d.get("displayName")=="kcadm Interop Realm" else "0")' "${LAST_OUT}" 2>/dev/null || echo 0)"
  step_assert "realm displayName persisted" "${ok_dn}" "unexpected displayName"
fi

# 6. Create confidential client with service account for client_credentials login.
SA_CLIENT_ID="kcadm-svc"
SA_CLIENT_SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
SA_CLIENT_UUID=""
if step_cmd "create clients (${SA_CLIENT_ID}, serviceAccountsEnabled=true)" \
  run_kcadm "${CFG_ADMIN}" create clients -r "${REALM}" \
    -s "clientId=${SA_CLIENT_ID}" \
    -s enabled=true \
    -s publicClient=false \
    -s serviceAccountsEnabled=true \
    -s directAccessGrantsEnabled=true \
    -s standardFlowEnabled=false \
    -s "secret=${SA_CLIENT_SECRET}" \
    -i; then
  SA_CLIENT_UUID="$(printf '%s' "${LAST_OUT}" | tail -n 1 | tr -d '\r\n')"
fi

if step_cmd "get clients -q clientId=${SA_CLIENT_ID}" \
  run_kcadm "${CFG_ADMIN}" get clients -r "${REALM}" -q "clientId=${SA_CLIENT_ID}"; then
  found_cid="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d[0].get("id","") if d else "")' "${LAST_OUT}" 2>/dev/null || echo "")"
  if [ -z "${SA_CLIENT_UUID}" ]; then
    SA_CLIENT_UUID="${found_cid}"
  fi
  step_assert "get clients returns created clientId" "$([ -n "${found_cid}" ] && echo 1 || echo 0)" "client not found"
fi

# 7. Create realm roles and list with get-roles.
step_cmd "create roles (kcadm-editor)" \
  run_kcadm "${CFG_ADMIN}" create roles -r "${REALM}" -s name=kcadm-editor -s "description=Can edit" || true

step_cmd "create roles (kcadm-reader)" \
  run_kcadm "${CFG_ADMIN}" create roles -r "${REALM}" -s name=kcadm-reader -s "description=Can read" || true

if step_cmd "get-roles (realm)" run_kcadm "${CFG_ADMIN}" get-roles -r "${REALM}"; then
  has_roles="$(python3 -c 'import json,sys; names={r.get("name") for r in json.loads(sys.argv[1])}; print("1" if {"kcadm-editor","kcadm-reader"}.issubset(names) else "0")' "${LAST_OUT}" 2>/dev/null || echo 0)"
  step_assert "get-roles lists created realm roles" "${has_roles}" "created roles missing"
fi

# 8. Create user, query, update, and set-password.
USER_ID=""
if step_cmd "create users (alice)" \
  run_kcadm "${CFG_ADMIN}" create users -r "${REALM}" \
    -s username=alice \
    -s email=alice@kcadm.example.test \
    -s enabled=true \
    -s emailVerified=true \
    -i; then
  USER_ID="$(printf '%s' "${LAST_OUT}" | tail -n 1 | tr -d '\r\n')"
fi

if step_cmd "get users -q username=alice" \
  run_kcadm "${CFG_ADMIN}" get users -r "${REALM}" -q username=alice; then
  found_uid="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print(d[0].get("id","") if d else "")' "${LAST_OUT}" 2>/dev/null || echo "")"
  if [ -z "${USER_ID}" ]; then
    USER_ID="${found_uid}"
  fi
  step_assert "get users returns alice" "$([ -n "${found_uid}" ] && echo 1 || echo 0)" "alice not found"
fi

step_cmd "update users/${USER_ID} (firstName, lastName)" \
  run_kcadm "${CFG_ADMIN}" update "users/${USER_ID}" -r "${REALM}" \
    -s firstName=Alice -s lastName=Lovelace || true

if step_cmd "get users/${USER_ID} after update" \
  run_kcadm "${CFG_ADMIN}" get "users/${USER_ID}" -r "${REALM}"; then
  ok_user="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("1" if d.get("firstName")=="Alice" and d.get("lastName")=="Lovelace" else "0")' "${LAST_OUT}" 2>/dev/null || echo 0)"
  step_assert "user firstName/lastName persisted" "${ok_user}" "unexpected user fields"
fi

ALICE_NEW_PASS="$(python3 -c 'import secrets; print("Alice-" + secrets.token_hex(8) + "!")')"
step_cmd "set-password (--username alice)" \
  run_kcadm "${CFG_ADMIN}" set-password -r "${REALM}" \
    --username alice --new-password "${ALICE_NEW_PASS}" || true

# Verify the password set by kcadm actually authenticates alice (and wrong password fails).
pw_verify="$(python3 - "${BASE_URL}" "${REALM}" "${SA_CLIENT_ID}" "${SA_CLIENT_SECRET}" "${ALICE_NEW_PASS}" <<'PY'
import json, sys, urllib.error, urllib.parse, urllib.request
base, realm, cid, csec, good_pw = sys.argv[1:6]
url = f"{base}/realms/{realm}/protocol/openid-connect/token"

def try_login(pw):
    body = urllib.parse.urlencode({
        "grant_type": "password",
        "client_id": cid,
        "client_secret": csec,
        "username": "alice",
        "password": pw,
    }).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()

bad_st, _ = try_login("wrong-password-12345")
good_st, good_body = try_login(good_pw)
ok_bad = bad_st in (400, 401)
ok_good = good_st == 200 and isinstance(good_body, dict) and bool(good_body.get("access_token"))
print(f"{1 if ok_bad else 0} {1 if ok_good else 0} bad={bad_st} good={good_st}")
PY
)"
read -r pw_bad_ok pw_good_ok pw_diag <<<"${pw_verify}"
step_assert "wrong password rejected after set-password" "${pw_bad_ok}" "unexpected status (${pw_diag})"
step_assert "new password authenticates alice via token endpoint" "${pw_good_ok}" "unexpected status (${pw_diag})"

# 9. Role assignment lifecycle: add-roles -> get-roles -> remove-roles -> get-roles.
step_cmd "add-roles (--uusername alice --rolename kcadm-editor)" \
  run_kcadm "${CFG_ADMIN}" add-roles -r "${REALM}" \
    --uusername alice --rolename kcadm-editor || true

if step_cmd "get-roles (--uusername alice after add)" \
  run_kcadm "${CFG_ADMIN}" get-roles -r "${REALM}" --uusername alice; then
  has_ed="$(python3 -c 'import json,sys; names={r.get("name") for r in json.loads(sys.argv[1])}; print("1" if "kcadm-editor" in names else "0")' "${LAST_OUT}" 2>/dev/null || echo 0)"
  step_assert "alice holds kcadm-editor after add-roles" "${has_ed}" "kcadm-editor not assigned"
fi

step_cmd "remove-roles (--uusername alice --rolename kcadm-editor)" \
  run_kcadm "${CFG_ADMIN}" remove-roles -r "${REALM}" \
    --uusername alice --rolename kcadm-editor || true

if step_cmd "get-roles (--uusername alice after remove)" \
  run_kcadm "${CFG_ADMIN}" get-roles -r "${REALM}" --uusername alice; then
  no_ed="$(python3 -c 'import json,sys; names={r.get("name") for r in json.loads(sys.argv[1])}; print("1" if "kcadm-editor" not in names else "0")' "${LAST_OUT}" 2>/dev/null || echo 0)"
  step_assert "alice no longer holds kcadm-editor after remove-roles" "${no_ed}" "kcadm-editor still assigned"
fi

# 10. Negative check: service-account BEFORE realm-admin grant must be denied (403).
step_cmd "config credentials (client_credentials on non-master realm ${REALM} before grant)" \
  run_kcadm "${CFG_SA}" config credentials \
    --server "${SERVER_URL}" \
    --realm "${REALM}" \
    --client "${SA_CLIENT_ID}" \
    --secret "${SA_CLIENT_SECRET}" || true

sa_pre_out=""
if sa_pre_out="$(run_kcadm "${CFG_SA}" get users -r "${REALM}" 2>&1)"; then
  step_assert "service-account denied (403) before realm-admin grant" "0" "expected 403 before role grant, got 200"
else
  has_403="$(printf '%s' "${sa_pre_out}" | grep -Eqi '403|forbidden' && echo 1 || echo 0)"
  step_assert "service-account denied (403) before realm-admin grant" "${has_403}" "failed without 403/Forbidden: ${sa_pre_out}"
fi

# Grant realm-management/realm-admin to service-account-kcadm-svc, refresh credentials,
# and verify kcadm now succeeds on the non-master realm.
step_cmd "add-roles (grant realm-management realm-admin to service-account-${SA_CLIENT_ID})" \
  run_kcadm "${CFG_ADMIN}" add-roles -r "${REALM}" \
    --uusername "service-account-${SA_CLIENT_ID}" \
    --cclientid realm-management \
    --rolename realm-admin || true

step_cmd "config credentials (client_credentials on non-master realm ${REALM} after grant)" \
  run_kcadm "${CFG_SA}" config credentials \
    --server "${SERVER_URL}" \
    --realm "${REALM}" \
    --client "${SA_CLIENT_ID}" \
    --secret "${SA_CLIENT_SECRET}" || true

if step_cmd "get users using service-account client_credentials config" \
  run_kcadm "${CFG_SA}" get users -r "${REALM}" -q username=alice; then
  sa_found="$(python3 -c 'import json,sys; d=json.loads(sys.argv[1]); print("1" if any(u.get("username")=="alice" for u in d) else "0")' "${LAST_OUT}" 2>/dev/null || echo 0)"
  step_assert "service-account kcadm reads realm users" "${sa_found}" "service-account could not read alice"
fi

# 11. Delete user, roles, client, and realm (clean teardown).
step_cmd "delete users/${USER_ID}" \
  run_kcadm "${CFG_ADMIN}" delete "users/${USER_ID}" -r "${REALM}" || true

step_cmd "delete roles/kcadm-editor" \
  run_kcadm "${CFG_ADMIN}" delete roles/kcadm-editor -r "${REALM}" || true

step_cmd "delete roles/kcadm-reader" \
  run_kcadm "${CFG_ADMIN}" delete roles/kcadm-reader -r "${REALM}" || true

step_cmd "delete clients/${SA_CLIENT_UUID}" \
  run_kcadm "${CFG_ADMIN}" delete "clients/${SA_CLIENT_UUID}" -r "${REALM}" || true

step_cmd "delete realms/${REALM}" \
  run_kcadm "${CFG_ADMIN}" delete "realms/${REALM}" || true

TOTAL=$((PASS_COUNT + FAIL_COUNT))
printf '  %d/%d passed\n' "${PASS_COUNT}" "${TOTAL}"

if [ -n "${REPORT_PATH}" ]; then
  python3 - "${RESULTS_FILE}" "${REPORT_PATH}" "${BASE_URL}" "${REALM}" "${KEYCLOAK_IMAGE}" <<'PY'
import json, sys
src, dst, base_url, realm, image = sys.argv[1:6]
results = [json.loads(line) for line in open(src) if line.strip()]
passed = sum(1 for r in results if r["ok"])
report = {
    "tool": "kcadm.sh",
    "image": image,
    "baseUrl": base_url,
    "realm": realm,
    "passed": passed,
    "total": len(results),
    "results": results,
}
with open(dst, "w") as f:
    json.dump(report, f, indent=2)
PY
fi

[ "${FAIL_COUNT}" -eq 0 ]
