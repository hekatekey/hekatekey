"""Drive a Keycloak-compatible Admin REST API with python-keycloak's
KeycloakAdmin: admin-cli sign-in to the master realm, then a realm with a
client, roles, groups and users, read back and cleaned up.

Usage: python python_keycloak_check.py <base-url> <username> <password> <realm> <out.json>
Prints one line per step; exit status 0 only if every step passed. The
output file holds the full representations read back (for diffing against
another server).
"""

from __future__ import annotations

import json
import sys
import warnings

warnings.filterwarnings("ignore")

from keycloak import KeycloakAdmin  # noqa: E402
from keycloak.exceptions import KeycloakError  # noqa: E402

base_url, username, password, realm, out = sys.argv[1:6]
results: list[dict] = []
representations: dict = {}


def step(name, fn):
    try:
        value = fn()
        results.append({"name": name, "ok": True})
        print(f"  [PASS] {name}", flush=True)
        return value
    except Exception as e:  # noqa: BLE001
        detail = f"{getattr(e, 'response_code', '')} {e}".strip()
        results.append({"name": name, "ok": False, "detail": detail})
        print(f"  [FAIL] {name}  ({detail[:300]})", flush=True)
        return None


def must(cond, message="check failed"):
    if not cond:
        raise AssertionError(message)


def expect_status(code, fn):
    try:
        fn()
    except KeycloakError as e:
        must(e.response_code == code, f"expected {code}, got {e.response_code}")
        return
    raise AssertionError(f"expected {code}, got success")


admin = step(
    "KeycloakAdmin password grant (admin-cli, master)",
    lambda: KeycloakAdmin(server_url=base_url, username=username, password=password, realm_name="master", user_realm_name="master"),
)
if admin is None:
    json.dump({"tool": "python-keycloak", "results": results}, open(out, "w"), indent=2)
    sys.exit(1)

step("create_realm", lambda: admin.create_realm({"realm": realm, "enabled": True, "displayName": "Python Realm"}, skip_exists=False))
step("create_realm duplicate is 409", lambda: expect_status(409, lambda: admin.create_realm({"realm": realm}, skip_exists=False)))
representations["realm"] = step("get_realm", lambda: admin.get_realm(realm))
step("get_realms lists it", lambda: must(any(r["realm"] == realm for r in admin.get_realms())))
step("update_realm", lambda: admin.update_realm(realm, {"displayName": "Python Realm 2"}))
step("get_realm after update", lambda: must(admin.get_realm(realm)["displayName"] == "Python Realm 2"))

admin.change_current_realm(realm)

client_uuid = step(
    "create_client",
    lambda: admin.create_client(
        {
            "clientId": f"{realm}-svc",
            "name": "Python Service",
            "publicClient": False,
            "serviceAccountsEnabled": True,
            "standardFlowEnabled": True,
            "directAccessGrantsEnabled": False,
            "redirectUris": ["https://svc.example.test/cb"],
            "webOrigins": ["+"],
        }
    ),
)
step("get_client_id", lambda: must(admin.get_client_id(f"{realm}-svc") == client_uuid))
representations["client"] = step("get_client", lambda: admin.get_client(client_uuid))
step("get_clients", lambda: must(any(c["clientId"] == f"{realm}-svc" for c in admin.get_clients())))
step("update_client", lambda: admin.update_client(client_uuid, {"name": "Python Service 2"}))
step("get_client after update", lambda: must(admin.get_client(client_uuid)["name"] == "Python Service 2"))
secret = step("get_client_secrets", lambda: admin.get_client_secrets(client_uuid))
step("generate_client_secrets", lambda: must(admin.generate_client_secrets(client_uuid)["value"] != (secret or {}).get("value")))
step("get_client_service_account_user", lambda: must(admin.get_client_service_account_user(client_uuid)["username"] == f"service-account-{realm}-svc"))

step("create_realm_role", lambda: admin.create_realm_role({"name": "auditor", "description": "Audits"}))
step("create_realm_role duplicate is 409", lambda: expect_status(409, lambda: admin.create_realm_role({"name": "auditor"})))
representations["realm_role"] = step("get_realm_role", lambda: admin.get_realm_role("auditor"))
step("get_realm_roles lists it", lambda: must("auditor" in {r["name"] for r in admin.get_realm_roles()}))
step("update_realm_role", lambda: admin.update_realm_role("auditor", {"name": "auditor", "description": "Audits all"}))
step("create_client_role", lambda: admin.create_client_role(client_uuid, {"name": "svc-reader"}))
representations["client_role"] = step("get_client_role", lambda: admin.get_client_role(client_uuid, "svc-reader"))

group_id = step("create_group", lambda: admin.create_group({"name": "ops"}))
child_id = step("create_group (child)", lambda: admin.create_group({"name": "oncall"}, parent=group_id))
representations["group"] = step("get_group", lambda: admin.get_group(group_id))
step("get_group_by_path", lambda: must(admin.get_group_by_path("/ops/oncall")["id"] == child_id))
step("get_group_children", lambda: must([g["name"] for g in admin.get_group_children(group_id)] == ["oncall"]))
step("update_group", lambda: admin.update_group(child_id, {"name": "on-call"}))
step("assign_group_realm_roles", lambda: admin.assign_group_realm_roles(group_id, [admin.get_realm_role("auditor")]))
step("get_group_realm_roles", lambda: must(any(r["name"] == "auditor" for r in admin.get_group_realm_roles(group_id))))

user_id = step(
    "create_user",
    lambda: admin.create_user(
        {
            "username": "carol",
            "email": "carol@example.test",
            "firstName": "Carol",
            "lastName": "Danvers",
            "enabled": True,
            "emailVerified": False,
            "credentials": [{"type": "password", "value": "carol horse battery staple 3", "temporary": False}],
        },
        exist_ok=False,
    ),
)
step("create_user duplicate is 409", lambda: expect_status(409, lambda: admin.create_user({"username": "carol", "email": "carol@example.test"}, exist_ok=False)))
representations["user"] = step("get_user", lambda: admin.get_user(user_id))
step("get_user_id", lambda: must(admin.get_user_id("carol") == user_id))
step("get_users query", lambda: must(len(admin.get_users({"email": "carol@example.test"})) == 1))
step("users_count", lambda: must(admin.users_count() >= 1))
step("update_user", lambda: admin.update_user(user_id, {"lastName": "Danvers-2"}))
step("get_user after update", lambda: must(admin.get_user(user_id)["lastName"] == "Danvers-2"))
step("set_user_password", lambda: admin.set_user_password(user_id, "carol horse battery staple 4", temporary=False))
step("group_user_add", lambda: admin.group_user_add(user_id, child_id))
step("get_user_groups", lambda: must([g["path"] for g in admin.get_user_groups(user_id)] == ["/ops/on-call"]))
step("get_group_members", lambda: must([u["username"] for u in admin.get_group_members(child_id)] == ["carol"]))
step("assign_realm_roles", lambda: admin.assign_realm_roles(user_id, [admin.get_realm_role("auditor")]))
step("get_realm_roles_of_user", lambda: must(any(r["name"] == "auditor" for r in admin.get_realm_roles_of_user(user_id))))
step("get_composite_realm_roles_of_user", lambda: must(any(r["name"] == "auditor" for r in admin.get_composite_realm_roles_of_user(user_id))))
step("assign_client_role", lambda: admin.assign_client_role(user_id, client_uuid, [admin.get_client_role(client_uuid, "svc-reader")]))
step("get_client_roles_of_user", lambda: must(any(r["name"] == "svc-reader" for r in admin.get_client_roles_of_user(user_id, client_uuid))))
step("get_realm_role_members", lambda: must(any(u["username"] == "carol" for u in admin.get_realm_role_members("auditor"))))
step("delete_realm_roles_of_user", lambda: admin.delete_realm_roles_of_user(user_id, [admin.get_realm_role("auditor")]))
step("delete_client_roles_of_user", lambda: admin.delete_client_roles_of_user(user_id, client_uuid, [admin.get_client_role(client_uuid, "svc-reader")]))
# realm representation, client scopes, attack detection, credentials,
# keys, events, user profile
step("update_realm keeps unmapped fields", lambda: admin.update_realm(realm, {"loginTheme": "py-interop", "smtpServer": {"host": "smtp.example.test", "from": "no-reply@example.test"}}))
step("get_realm reads them back", lambda: must(admin.get_realm(realm).get("loginTheme") == "py-interop" and admin.get_realm(realm)["smtpServer"]["host"] == "smtp.example.test"))
step("set_events", lambda: admin.set_events({"eventsEnabled": True, "adminEventsEnabled": True}))
step("get_client_scopes has the built-ins", lambda: must({"profile", "email", "roles"} <= {s["name"] for s in admin.get_client_scopes()}))
scope_id = step("create_client_scope", lambda: admin.create_client_scope({"name": "py-reports", "protocol": "openid-connect", "description": "Reports"}))
step("get_client_scope_by_name", lambda: must(admin.get_client_scope_by_name("py-reports")["id"] == scope_id))
step("update_client_scope", lambda: admin.update_client_scope(scope_id, {"name": "py-reports", "protocol": "openid-connect", "description": "All reports"}))
step("get_client_scope after update", lambda: must(admin.get_client_scope(scope_id)["description"] == "All reports"))
step("get_default_default_client_scopes", lambda: must(any(s["name"] == "profile" for s in admin.get_default_default_client_scopes())))
step("add_default_optional_client_scope", lambda: admin.add_default_optional_client_scope(scope_id))
step("get_default_optional_client_scopes", lambda: must(any(s["name"] == "py-reports" for s in admin.get_default_optional_client_scopes())))
step("delete_default_optional_client_scope", lambda: admin.delete_default_optional_client_scope(scope_id))
step("get_client_default_client_scopes", lambda: must(any(s["name"] == "profile" for s in admin.get_client_default_client_scopes(client_uuid))))
step("add_client_optional_client_scope", lambda: admin.add_client_optional_client_scope(client_uuid, scope_id, {"realm": realm, "client": client_uuid, "clientScopeId": scope_id}))
step("get_client_optional_client_scopes", lambda: must(any(s["name"] == "py-reports" for s in admin.get_client_optional_client_scopes(client_uuid))))
step("delete_client_scope in use is 400", lambda: expect_status(400, lambda: admin.delete_client_scope(scope_id)))
step("delete_client_optional_client_scope", lambda: admin.delete_client_optional_client_scope(client_uuid, scope_id))
step("delete_client_scope", lambda: admin.delete_client_scope(scope_id))
step("get_bruteforce_detection_status", lambda: must(admin.get_bruteforce_detection_status(user_id)["numFailures"] == 0))
step("clear_bruteforce_attempts_for_user", lambda: admin.clear_bruteforce_attempts_for_user(user_id))
step("clear_all_bruteforce_attempts", lambda: admin.clear_all_bruteforce_attempts())
step("get_credentials", lambda: must(any(c["type"] == "password" for c in admin.get_credentials(user_id))))
step("get_keys", lambda: must(len(admin.get_keys()["active"]) > 0))
step("get_events", lambda: must(isinstance(admin.get_events({"max": 10}), list)))
step("get_admin_events has the user's creation", lambda: must(any(e["resourcePath"] == f"users/{user_id}" for e in admin.get_admin_events({"operationTypes": "CREATE"}))))
step("get_realm_users_profile", lambda: must(any(a["name"] == "username" for a in admin.get_realm_users_profile()["attributes"])))
step("update_realm_users_profile", lambda: admin.update_realm_users_profile({**admin.get_realm_users_profile(), "attributes": admin.get_realm_users_profile()["attributes"] + [{"name": "team", "displayName": "Team"}]}))
step("get_sessions", lambda: must(isinstance(admin.get_sessions(user_id), list)))
step("user_logout", lambda: admin.user_logout(user_id))
step("group_user_remove", lambda: admin.group_user_remove(user_id, child_id))
step("delete_user", lambda: admin.delete_user(user_id))
step("get_user after delete is 404", lambda: expect_status(404, lambda: admin.get_user(user_id)))
step("delete_client_role", lambda: admin.delete_client_role(client_uuid, "svc-reader"))
step("delete_realm_role", lambda: admin.delete_realm_role("auditor"))
step("delete_group", lambda: admin.delete_group(group_id))
step("delete_client", lambda: admin.delete_client(client_uuid))
admin.change_current_realm("master")
step("delete_realm", lambda: admin.delete_realm(realm))

json.dump({"tool": "python-keycloak", "results": results, "representations": representations}, open(out, "w"), indent=2, default=str)
failed = sum(1 for r in results if not r["ok"])
print(f"  {len(results) - failed}/{len(results)} passed")
sys.exit(1 if failed else 0)
