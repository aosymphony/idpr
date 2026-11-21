#!/usr/bin/env python3
"""A browser login without a browser, for the Keycloak integration test:
the authorization code flow with PKCE through Keycloak's login form
(username + password), the code exchanged at the token endpoint. Prints the
access token on standard output (for the test to read; never logged).

Reads KC_URL, IT_CLIENT_SECRET, IT_USER_PASSWORD; the realm `ao`, the client
ao-fleet, the user anna, the redirect http://127.0.0.1:8975/callback."""
import base64, hashlib, html, os, re, secrets, sys, urllib.parse, urllib.request, json

base = os.environ["KC_URL"] + "/realms/ao/protocol/openid-connect"
redirect = "http://127.0.0.1:8975/callback"
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if newurl.startswith(redirect):
            raise StopIteration(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)

# Keycloak marks its cookies Secure; on the loopback's plain http they are sent back by hand
op = urllib.request.build_opener(NoRedirect)
cookies = {}
q = urllib.parse.urlencode({"response_type": "code", "client_id": "ao-fleet", "redirect_uri": redirect, "scope": "openid",
                            "state": secrets.token_urlsafe(16), "nonce": secrets.token_urlsafe(16),
                            "code_challenge": challenge, "code_challenge_method": "S256"})
r = op.open(base + "/auth?" + q)
for h in r.headers.get_all("Set-Cookie") or []:
    k, _, v = h.split(";")[0].partition("=")
    cookies[k.strip()] = v
page = r.read().decode()
action = html.unescape(re.search(r'<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"', page).group(1))
try:
    req = urllib.request.Request(action, urllib.parse.urlencode({"username": "anna", "password": os.environ["IT_USER_PASSWORD"], "credentialId": ""}).encode())
    req.add_header("Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
    op.open(req)
    sys.exit("the login form did not redirect to the client")
except urllib.error.HTTPError as e:
    t = e.read().decode(errors="replace")
    m = re.search(r'(?s)(alert-error|input-error|kc-feedback-text|pf-m-danger)[^>]*>(.{0,200})', t)
    open(os.environ.get("IT_DEBUG_FILE", "/dev/null"), "w").write(t)
    sys.exit(f"the login form answered {e.code}: {m.group(2) if m else t[:200]}")
except StopIteration as s:
    code = urllib.parse.parse_qs(urllib.parse.urlparse(str(s.args[0])).query)["code"][0]
body = urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": redirect, "code_verifier": verifier,
                               "client_id": "ao-fleet", "client_secret": os.environ["IT_CLIENT_SECRET"]}).encode()
print(json.load(urllib.request.urlopen(base + "/token", body))["access_token"])
