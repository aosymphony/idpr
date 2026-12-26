#!/usr/bin/env python3
"""idra's own API, as the scenarios' independent check of what idpr changed
(never idpr's code): idra-admin.py DIR VERB …
  flows CLIENT_ID             print a client's enabled flows, one per line
  drop-flow CLIENT_ID FLOW    take a flow away from a client behind idpr's back
Reads DIR/env (IDRA_URL) and DIR/api.key; prints no secret."""
import json, sys, urllib.request

d, verb, *args = sys.argv[1:]
env = dict(l.strip().split("=", 1) for l in open(f"{d}/env") if "=" in l)
base = env["IDRA_URL"].rstrip("/")
key = open(f"{d}/api.key").read().strip()


def call(method, path, data=None):
    req = urllib.request.Request(base + path, method=method, data=None if data is None else json.dumps(data).encode())
    req.add_header("Authorization", "API-Key " + key)
    req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req) as r:
            t = r.read()
            return json.loads(t) if t else None
    except urllib.error.HTTPError as e:
        raise SystemExit(f"{method} {path}: {e.code} {e.read()[:300]!r}")


c = call("GET", "/clients/" + args[0])
if verb == "flows":
    print("\n".join(c["flows_enabled"]))
elif verb == "drop-flow":
    c["flows_enabled"] = [f for f in c["flows_enabled"] if f != args[1]]
    c.pop("id", None)
    call("PUT", "/clients/" + args[0], c)
else:
    raise SystemExit(f"unknown verb {verb}")
