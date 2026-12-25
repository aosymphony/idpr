#!/usr/bin/env python3
"""The live Keycloak's own Admin REST API, as the scenarios' independent
check of what idpr changed (never idpr's code): keycloak-admin.py DIR VERB …
  client CLIENT_ID FIELD       print a client's field (attributes.X for an attribute)
  set-redirects CLIENT_ID URI  change a client's redirect addresses behind idpr's back
  realm-attr NAME              print a realm attribute
  token                        print a master-realm admin token (for a Terraform run)
  tf-client                    make the master-realm client tf-admin (a service account with
                               the admin role) for the Terraform provider; its secret to DIR/tf.pw
  realm NAME                   create an empty realm
  jwt-client CLIENT_ID CERT AUDIENCE…
                               make a confidential client that proves itself with a signed assertion
                               (RFC 7523 private_key_jwt; its public half: the certificate file CERT),
                               with the device grant, the standard token exchange (RFC 8693) and an
                               audience mapper for each AUDIENCE
  resource-client CLIENT_ID    make a client that only receives tokens (a service named as audience)
  saml-keys SP_ENTITY_ID CERT  the SAML client encrypts its assertions to CERT (Keycloak's own choice of ciphers)
                               and takes only AuthnRequests signed with CERT's key
Reads DIR/env and DIR/admin.pw; prints no secret but the asked token."""
import json, os, sys, urllib.parse, urllib.request

d, verb, *args = sys.argv[1:]
env = dict(l.strip().split("=", 1) for l in open(f"{d}/env") if "=" in l)
base = env["KC_URL"]

def token():
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": open(f"{d}/admin.pw").read().strip()}).encode()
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

def client(realm, cid):
    c = call("GET", f"/{realm}/clients?clientId=" + urllib.parse.quote(cid, safe=""))
    if not c: raise SystemExit(f"no client {cid}")
    return call("GET", f"/{realm}/clients/{c[0]['id']}")

realm = os.environ.get("KC_REALM", "ao")
if verb == "client":
    c = client(realm, args[0]); v = c
    for part in args[1].split(".", 1) if args[1].startswith("attributes.") else [args[1]]:
        v = v.get(part) if isinstance(v, dict) else None
    print(json.dumps(v) if not isinstance(v, str) else v)
elif verb == "set-redirects":
    c = client(realm, args[0]); c["redirectUris"] = [args[1]]
    call("PUT", f"/{realm}/clients/{c['id']}", c)
elif verb == "realm-attr":
    print((call("GET", f"/{realm}").get("attributes") or {}).get(args[0], ""))
elif verb == "token":
    print(T)
elif verb == "tf-client":
    pw = open(f"{d}/manage.pw").read().strip() + "tf"
    if not call("GET", "/master/clients?clientId=tf-admin"):
        call("POST", "/master/clients", {"clientId": "tf-admin", "publicClient": False, "secret": pw, "serviceAccountsEnabled": True, "standardFlowEnabled": False})
    cid = call("GET", "/master/clients?clientId=tf-admin")[0]["id"]
    sa = call("GET", f"/master/clients/{cid}/service-account-user")["id"]
    call("POST", f"/master/users/{sa}/role-mappings/realm", [call("GET", "/master/roles/admin")])
    kc_admin = [x["id"] for x in call("GET", "/master/client-scopes") if x["name"] == "kc-admin-api"]
    if kc_admin:
        call("PUT", f"/master/clients/{cid}/default-client-scopes/{kc_admin[0]}")
    open(f"{d}/tf.pw", "w").write(pw + "\n"); os.chmod(f"{d}/tf.pw", 0o600)
elif verb == "realm":
    call("POST", "", {"realm": args[0], "enabled": True, "sslRequired": "none"}, ok=(409,))
elif verb == "jwt-client":
    cid, cert, *auds = args
    body = "".join(l.strip() for l in open(cert) if "-----" not in l)
    mappers = [{"name": f"aud-{a}", "protocol": "openid-connect", "protocolMapper": "oidc-audience-mapper",
                "config": {"included.client.audience": a, "access.token.claim": "true", "id.token.claim": "false"}} for a in auds]
    mappers.append({"name": "groups", "protocol": "openid-connect", "protocolMapper": "oidc-group-membership-mapper",
                    "config": {"claim.name": "groups", "full.path": "true", "access.token.claim": "true", "id.token.claim": "true", "userinfo.token.claim": "true"}})
    if not call("GET", f"/{realm}/clients?clientId=" + urllib.parse.quote(cid, safe="")):
        call("POST", f"/{realm}/clients", {"clientId": cid, "enabled": True, "publicClient": False, "clientAuthenticatorType": "client-jwt",
            "standardFlowEnabled": False, "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False,
            "attributes": {"jwt.credential.certificate": body, "oauth2.device.authorization.grant.enabled": "true", "standard.token.exchange.enabled": "true"},
            "protocolMappers": mappers})
elif verb == "resource-client":
    if not call("GET", f"/{realm}/clients?clientId=" + urllib.parse.quote(args[0], safe="")):
        call("POST", f"/{realm}/clients", {"clientId": args[0], "enabled": True, "publicClient": False, "standardFlowEnabled": False,
                                           "directAccessGrantsEnabled": False, "serviceAccountsEnabled": False})
elif verb == "saml-keys":
    c = client(realm, args[0]); body = "".join(l.strip() for l in open(args[1]) if "-----" not in l)
    c["attributes"].update({"saml.encrypt": "true", "saml.encryption.certificate": body, 
                            "saml.client.signature": "true", "saml.signing.certificate": body})
    call("PUT", f"/{realm}/clients/{c['id']}", c)
else:
    raise SystemExit(f"unknown verb {verb}")
