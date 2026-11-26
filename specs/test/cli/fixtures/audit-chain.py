#!/usr/bin/env python3
"""audit-chain.py FILE ACTION… — idnt's management audit holds its chain (each
line names the SHA-256 of the line before), names the given actions, and
carries no secret-looking word. Exit 1 with the line that breaks it."""
import hashlib, json, sys

lines = open(sys.argv[1]).read().splitlines()
prev = ""
for i, l in enumerate(lines, 1):
    v = json.loads(l)
    if v.get("prev") != prev:
        sys.exit(f"the chain breaks at line {i}")
    prev = hashlib.sha256(l.encode()).hexdigest()
acts = {json.loads(l)["action"] for l in lines}
missing = [a for a in sys.argv[2:] if a not in acts]
if missing:
    sys.exit(f"no record of {missing} (have {sorted(acts)})")
if any(w in l.lower() for l in lines for w in ("password", "client_secret\":\"", "bearer ")):
    sys.exit("a secret-looking word in the audit")
print(f"{len(lines)} records, chained")
