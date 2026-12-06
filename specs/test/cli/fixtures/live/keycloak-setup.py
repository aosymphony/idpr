#!/usr/bin/env python3
"""The live Keycloak's realm `ao` for idpr's scenarios (keycloak-up.sh): the users
anna (ao-users, ao-viewer) and bob (ao-users, ao-platform-admin), the groups;
the management client `ao-idpr-manage` (a service account with the
client scope kc-admin-api and the realm-management roles it needs to read and change AO's clients, roles,
groups and the realm's attribute — what idpr's manifest names); the SAML
client of AO's service provider (signed documents and assertions); the
realm's SAML signing certificate written to DIR/saml-idp.pem. AO's OIDC
clients (ao-fleet, ao-cli) are NOT made here: the scenarios apply the
manifest. Reads KC_URL, KC_DIR; prints nothing secret."""
import json, os, urllib.parse, urllib.request

base = os.environ["KC_URL"]; d = os.environ["KC_DIR"]
pw = lambda n: open(f"{d}/{n}.pw").read().strip()

def token():
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": pw("admin")}).encode()
    with urllib.request.urlopen(base + "/realms/master/protocol/openid-connect/token", body) as r:
        return json.load(r)["access_token"]

T = token()

def call(method, path, data=None, ok=(200, 201, 204)):
    req = urllib.request.Request(base + "/admin/realms" + path, method=method, data=None if data is None else json.dumps(data).encode())
    req.add_header("Authorization", "Bearer " + T); req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read(); return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        if e.code in ok: return None
        raise SystemExit(f"{method} {path}: {e.code} {e.read()[:300]!r}")

call("POST", "", {"realm": "ao", "enabled": True, "sslRequired": "none"}, ok=(409,))
for g in ("ao-users", "ao-platform-admin"):
    call("POST", "/ao/groups", {"name": g}, ok=(409,))
for r in ("ao-viewer",):
    call("POST", "/ao/roles", {"name": r}, ok=(409,))
for user, groups, first in (("anna", ["/ao-users"], "Anna"), ("bob", ["/ao-users", "/ao-platform-admin"], "Bob")):
    if not call("GET", f"/ao/users?username={user}&exact=true"):
        call("POST", "/ao/users", {"username": user, "enabled": True, "email": f"{user}@example.org", "emailVerified": True, "firstName": first, "lastName": "Example",
                                   "credentials": [{"type": "password", "value": pw(user), "temporary": False}], "groups": groups})
uid = call("GET", "/ao/users?username=anna&exact=true")[0]["id"]
call("POST", f"/ao/users/{uid}/role-mappings/realm", [call("GET", "/ao/roles/ao-viewer")])

# the management client: a service account limited to the realm-management roles idpr needs
if not call("GET", "/ao/clients?clientId=ao-idpr-manage"):
    call("POST", "/ao/clients", {"clientId": "ao-idpr-manage", "enabled": True, "publicClient": False, "secret": pw("manage"), "serviceAccountsEnabled": True,
                                 "standardFlowEnabled": False, "directAccessGrantsEnabled": False})
mid = call("GET", "/ao/clients?clientId=ao-idpr-manage")[0]["id"]
sa = call("GET", f"/ao/clients/{mid}/service-account-user")["id"]
rm = call("GET", "/ao/clients?clientId=realm-management")[0]["id"]
want = ["view-clients", "manage-clients", "view-realm", "manage-realm", "query-groups", "view-users", "manage-users"]
roles = [r for r in call("GET", f"/ao/clients/{rm}/roles") if r["name"] in want]
call("POST", f"/ao/users/{sa}/role-mappings/clients/{rm}", roles)
# Keycloak 26.8's Admin REST API takes only tokens whose audience is the admin API (the
# client scope kc-admin-api, a default scope of admin-cli): the management client gets it
kc_admin = [x["id"] for x in call("GET", "/ao/client-scopes") if x["name"] == "kc-admin-api"]
if kc_admin:
    call("PUT", f"/ao/clients/{mid}/default-client-scopes/{kc_admin[0]}")

# AO's SAML service provider (Keycloak as the SAML identity provider)
sp = "http://127.0.0.1:8975/saml"
if not call("GET", "/ao/clients?clientId=" + urllib.parse.quote(sp, safe="")):
    call("POST", "/ao/clients", {"clientId": sp, "protocol": "saml", "enabled": True, "redirectUris": ["http://127.0.0.1:8975/saml/acs"],
        "attributes": {"saml.signature.algorithm": "RSA_SHA256", "saml.server.signature": "true", "saml.assertion.signature": "true", "saml.client.signature": "false",
                       "saml_force_name_id_format": "true", "saml_name_id_format": "username", "saml.authnstatement": "true",
                       "saml_assertion_consumer_url_post": "http://127.0.0.1:8975/saml/acs"},
        "protocolMappers": [
            {"name": "groups", "protocol": "saml", "protocolMapper": "saml-group-membership-mapper", "config": {"attribute.name": "groups", "full.path": "false", "single": "true", "attribute.nameformat": "Basic"}},
            {"name": "email", "protocol": "saml", "protocolMapper": "saml-user-property-mapper", "config": {"user.attribute": "email", "attribute.name": "email", "attribute.nameformat": "Basic"}},
            {"name": "roles", "protocol": "saml", "protocolMapper": "saml-role-list-mapper", "config": {"attribute.name": "roles", "single": "true", "attribute.nameformat": "Basic"}},
        ]})
with urllib.request.urlopen(base + "/realms/ao/protocol/saml/descriptor") as r:
    md = r.read().decode()
open(f"{d}/saml-idp-metadata.xml", "w").write(md)
print("realm ao: users anna bob, groups, ao-idpr-manage, SAML client " + sp)
