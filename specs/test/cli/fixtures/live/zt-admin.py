#!/usr/bin/env python3
"""The live ZITADEL's own Management API, as the scenarios' independent check
and the person's side (never idpr's code): zt-admin.py DIR VERB …
  ids DIFF_JSON            print `PROJECT CLI_CLIENT_ID GUI_CLIENT_ID` from `aoex idpr diff manifest --output json`
  grant PROJECT ROLE       give anna a role of the project (a user grant)
  app PROJECT NAME FIELD   print an app's OIDC field (redirectUris, grantTypes, …)
  set-redirects PROJECT NAME URI   change an app's redirects behind idpr's back
Reads DIR/env, DIR/manage.pat, DIR/anna.id; prints no secret."""
import json, re, sys, urllib.request

d, verb, *args = sys.argv[1:]
env = dict(l.strip().split("=", 1) for l in open(f"{d}/env") if "=" in l)
base = env["ZT_URL"]; pat = open(f"{d}/manage.pat").read().strip()

def call(method, path, data=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(data or {}).encode())
    req.add_header("Authorization", "Bearer " + pat); req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read(); return json.loads(t) if t else {}
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {path}: {e.code} {e.read()[:300]!r}")

def app(project, name):
    for a in call("POST", f"/management/v1/projects/{project}/apps/_search", {}).get("result", []):
        if a["name"] == name: return a
    raise SystemExit(f"no app {name}")

if verb == "ids":
    info = json.load(open(args[0]))["info"]
    pid = next(re.search(r"is (\d+)$", i).group(1) for i in info if i.startswith("project "))
    cid = lambda n: next(i.rsplit(" ", 1)[1] for i in info if i.startswith(f"app {n}: client id"))
    print(pid, cid("ao-cli"), cid("ao-fleet"))
elif verb == "grant":
    uid = open(f"{d}/anna.id").read().strip()
    call("POST", f"/management/v1/users/{uid}/grants", {"projectId": args[0], "roleKeys": [args[1]]})
elif verb == "app":
    print(json.dumps(app(args[0], args[1])["oidcConfig"].get(args[2])))
elif verb == "set-redirects":
    a = app(args[0], args[1]); o = a["oidcConfig"]
    body = {k: o.get(k) for k in ("responseTypes", "grantTypes", "appType", "authMethodType", "accessTokenType", "accessTokenRoleAssertion", "idTokenRoleAssertion", "idTokenUserinfoAssertion", "devMode")}
    body["redirectUris"] = [args[2]]
    call("PUT", f"/management/v1/projects/{args[0]}/apps/{a['id']}/oidc_config", body)
else:
    raise SystemExit(f"unknown verb {verb}")
