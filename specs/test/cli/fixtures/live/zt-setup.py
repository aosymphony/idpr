#!/usr/bin/env python3
"""The live ZITADEL's people for idpr's scenarios (zt-up.sh): the human user
anna (a password, the e-mail verified, no password change asked) in the
first organisation; the machine user's org id written to DIR/org (the
manifest's apply creates AO's project, apps and roles — not this). The
machine user ao-idpr-manage gets the org's ORG_OWNER grant (enough to make
the project); prints nothing secret. Reads ZT_URL, ZT_DIR."""
import json, os, urllib.request

base = os.environ["ZT_URL"]; d = os.environ["ZT_DIR"]
pat = open(f"{d}/manage.pat").read().strip()
pw = open(f"{d}/anna.pw").read().strip() + "Aa1!"

def call(method, path, data=None, ok=(200, 201)):
    req = urllib.request.Request(base + path, method=method, data=None if data is None else json.dumps(data).encode())
    req.add_header("Authorization", "Bearer " + pat); req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read(); return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        body = e.read()[:400]
        if e.code in (409,) or b"already exists" in body.lower(): return {}
        raise SystemExit(f"{method} {path}: {e.code} {body!r}")

org = call("GET", "/management/v1/orgs/me")["org"]["id"]
open(f"{d}/org", "w").write(org + "\n")
found = call("POST", "/management/v1/users/_search", {"queries": [{"userNameQuery": {"userName": "anna", "method": "TEXT_QUERY_METHOD_EQUALS"}}]})
if not found.get("result"):
    call("POST", "/management/v1/users/human/_import", {"userName": "anna", "profile": {"firstName": "Anna", "lastName": "Example", "displayName": "Anna Example"},
        "email": {"email": "anna@example.org", "isEmailVerified": True}, "password": pw, "passwordChangeRequired": False})
uid = call("POST", "/management/v1/users/_search", {"queries": [{"userNameQuery": {"userName": "anna", "method": "TEXT_QUERY_METHOD_EQUALS"}}]})["result"][0]["id"]
open(f"{d}/anna.id", "w").write(uid + "\n")
open(f"{d}/anna.login", "w").write(pw + "\n"); os.chmod(f"{d}/anna.login", 0o600)
print("zitadel: org " + org + ", user anna")
