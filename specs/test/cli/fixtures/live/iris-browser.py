#!/usr/bin/env python3
"""A person at iris's (Rauthy's) login, without a browser — for idnt's live
scenarios. Rauthy's login page is a script that calls its JSON API; this does
the same calls:

  iris-browser.py code URL --email E --password-file F [--deliver]
      URL: the authorization address `aoex idnt login code` printed. A session
      (POST /oidc/session: cookie + CSRF token), a proof of work (POST /pow,
      solved here: SHA-256 with the asked leading zero bits), the login
      (POST /oidc/authorize with the address's client, redirect, state, nonce
      and PKCE challenge) — its 202 names the redirect with the code, which
      --deliver opens (the command line's loopback listener).
  iris-browser.py device URL --email E --password-file F [--deny]
      URL: the verification address with its code (`user_code`, Rauthy: `code`; `login device` printed
      it). The person logs in to iris itself (client `rauthy`), then accepts
      (or declines) the code (POST /oidc/device/verify).
Never prints a password or a token."""
import argparse, base64, hashlib, json, secrets, sys, urllib.parse
import requests


def solve(challenge):
    diff = int(challenge[2:4])
    n = 0
    while True:
        h = hashlib.sha256((challenge + str(n)).encode()).digest()
        bits = int.from_bytes(h, "big")
        if bits >> (256 - diff) == 0:
            return challenge + str(n)
        n += 1


def session(s, base):
    r = s.post(f"{base}/oidc/session", timeout=60)
    r.raise_for_status()
    cookie = r.headers["set-cookie"].split(";")[0]
    return {"cookie": cookie, "x-csrf-token": r.json()["csrf_token"]}


def pow_(s, base):
    r = s.post(f"{base}/pow", timeout=60)
    r.raise_for_status()
    return solve(r.text.strip())


def login(s, base, h, email, pw, q):
    body = {"email": email, "password": pw, "pow": pow_(s, base), "client_id": q["client_id"], "redirect_uri": q["redirect_uri"],
            "scopes": q.get("scope", "openid").split(), "state": q.get("state"), "nonce": q.get("nonce"),
            "code_challenge": q.get("code_challenge"), "code_challenge_method": q.get("code_challenge_method")}
    r = s.post(f"{base}/oidc/authorize?" + urllib.parse.urlencode(q), headers=h, json=body, allow_redirects=False, timeout=60)
    if r.status_code != 202:
        sys.exit(f"iris refused the login: {r.status_code} {r.text[:200]}")
    return r.headers.get("location", "")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("verb", choices=["code", "device"])
    p.add_argument("url")
    p.add_argument("--email", required=True)
    p.add_argument("--password-file", required=True)
    p.add_argument("--deliver", action="store_true")
    p.add_argument("--deny", action="store_true")
    a = p.parse_args()
    pw = open(a.password_file).read().strip()
    u = urllib.parse.urlparse(a.url)
    q = dict(urllib.parse.parse_qsl(u.query))
    base = f"{u.scheme}://{u.netloc}" + u.path.split("/oidc/")[0].split("/device")[0]
    s = requests.Session()
    h = session(s, base)
    if a.verb == "code":
        loc = login(s, base, h, a.email, pw, q)
        print(loc.split("?")[0] + "?…")
        if a.deliver:
            requests.get(loc, timeout=60)
        return 0
    # device: iris's own login (client rauthy) authenticates the session, then the code is accepted
    v = secrets.token_urlsafe(48)
    ch = base64.urlsafe_b64encode(hashlib.sha256(v.encode()).digest()).rstrip(b"=").decode()
    login(s, base, h, a.email, pw, {"client_id": "rauthy", "redirect_uri": f"{base}/oidc/callback", "response_type": "code",
                                     "code_challenge": ch, "code_challenge_method": "S256", "nonce": secrets.token_urlsafe(12), "state": secrets.token_urlsafe(12)})
    code = q.get("user_code") or q.get("code", "")
    r = s.post(f"{base}/oidc/device/verify", headers=h, json={"user_code": code, "pow": pow_(s, base), "device_accepted": "decline" if a.deny else "accept"}, timeout=60)
    if r.status_code not in (200, 202):
        sys.exit(f"iris refused the device code: {r.status_code} {r.text[:200]}")
    print(f"device code {'declined' if a.deny else 'accepted'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
