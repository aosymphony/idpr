#!/usr/bin/env python3
"""The test realm of the Keycloak integration test (keycloak-it.sh): realm `ao`
as the node installation makes it (op/ao fleet/nodes/install/keycloak-node.sh:
the client ao-fleet, the realm roles AO maps, the group ao-users, the groups
mapper with full paths) plus what idnt's manifest adds (the audience, acr and
amr mappers, acr.loa.map with AO's URNs). For the TEST ONLY the client allows
the password grant, so the test can get a token without a browser.

Reads KC_URL, KC_ADMIN_PASSWORD_FILE, IT_CLIENT_SECRET, IT_USER_PASSWORD from
the environment; prints nothing secret."""
import json, os, urllib.parse, urllib.request

base = os.environ["KC_URL"]
admin_pw = open(os.environ["KC_ADMIN_PASSWORD_FILE"]).read().strip()

def token():
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": admin_pw}).encode()
    with urllib.request.urlopen(base + "/realms/master/protocol/openid-connect/token", body) as r:
        return json.load(r)["access_token"]

T = token()

def call(method, path, data=None, ok=(200, 201, 204)):
    req = urllib.request.Request(base + "/admin/realms" + path, method=method, data=None if data is None else json.dumps(data).encode())
    req.add_header("Authorization", "Bearer " + T)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        if e.code in ok:
            return None
        raise SystemExit(f"{method} {path}: {e.code} {e.read()[:300]!r}")

if not any(r["realm"] == "ao" for r in call("GET", "")):
    loa = {"urn:ao:acr:aal1": 1, "urn:ao:acr:aal2": 2, "urn:ao:acr:aal3": 3}
    call("POST", "", {"realm": "ao", "enabled": True, "attributes": {"acr.loa.map": json.dumps(loa)}})
for r in ("ao-admin", "ao-operator", "ao-approver", "ao-viewer"):
    call("POST", "/ao/roles", {"name": r}, ok=(409,))
call("POST", "/ao/groups", {"name": "ao-users"}, ok=(409,))
cl = {
    "clientId": "ao-fleet", "enabled": True, "protocol": "openid-connect", "publicClient": False,
    "secret": os.environ["IT_CLIENT_SECRET"], "standardFlowEnabled": True, "directAccessGrantsEnabled": True,
    "redirectUris": ["http://127.0.0.1:8975/callback"], "attributes": {"pkce.code.challenge.method": "S256"},
    "protocolMappers": [
        {"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
         "config": {"full.path": "true", "id.token.claim": "true", "access.token.claim": "true", "claim.name": "groups"}},
        {"name": "audience", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
         "config": {"included.client.audience": "ao-fleet", "access.token.claim": "true", "id.token.claim": "false"}},
        {"name": "amr", "protocol": "openid-connect", "protocolMapper": "oidc-amr-mapper",
         "config": {"id.token.claim": "true", "access.token.claim": "true"}},
    ],
}
if not call("GET", "/ao/clients?clientId=ao-fleet"):
    call("POST", "/ao/clients", cl)
if not call("GET", "/ao/users?username=anna&exact=true"):
    call("POST", "/ao/users", {"username": "anna", "enabled": True, "email": "anna@example.org", "emailVerified": True, "firstName": "Anna", "lastName": "B",
                               "credentials": [{"type": "password", "value": os.environ["IT_USER_PASSWORD"], "temporary": False}], "groups": ["/ao-users"]})
uid = call("GET", "/ao/users?username=anna&exact=true")[0]["id"]
role = call("GET", "/ao/roles/ao-viewer")
call("POST", f"/ao/users/{uid}/role-mappings/realm", [role])
print("realm ao: client ao-fleet, roles, group ao-users, user anna (ao-viewer)")
