#!/usr/bin/env python3
"""A person at a browser, without a browser — for idpr's live scenarios.

  browser.py follow URL --user U --password-file F [--stop-at PREFIX] [--deliver]
            [--saml-out FILE] [--debug FILE]

Opens URL and walks the provider's HTML pages as a person would: a login
form gets the name and the password, a device-code page its code (already in
the address), a consent page its "allow", an MFA prompt its "skip"; it
follows every redirect until one points at PREFIX (the client's redirect
address) — printed, and with --deliver opened too (the command line's
loopback listener takes the code there) — or until a page posts a
SAMLResponse (written to --saml-out with its RelayState beside it).
Works for Keycloak's and ZITADEL's server-rendered login pages. Cookies
are kept for the walk (Secure ones too: the providers run on the loopback's
plain http). Never prints a password or a token; exits 1 with the page's
error text when a form is refused."""
import argparse, html, re, sys, urllib.parse
import requests

FORM_RE = re.compile(r"(?is)<form\b([^>]*)>(.*?)</form>")
ATTR_RE = re.compile(r'(?is)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*("([^"]*)"|\'([^\']*)\'|([^\s>]+))')


def attrs(s):
    out = {}
    for m in ATTR_RE.finditer(s):
        out[m.group(1).lower()] = html.unescape(m.group(3) if m.group(3) is not None else (m.group(4) if m.group(4) is not None else m.group(5)))
    return out


def forms(page):
    out = []
    for m in FORM_RE.finditer(page):
        fa = attrs(m.group(1))
        inputs, buttons = [], []
        for t in re.finditer(r"(?is)<(input|button|select|textarea)\b([^>]*)>", m.group(2)):
            a = attrs(t.group(2))
            a["_tag"] = t.group(1).lower()
            if a["_tag"] == "button" or a.get("type", "").lower() == "submit":
                buttons.append(a)
            else:
                inputs.append(a)
        out.append((fa, inputs, buttons))
    return out


class Jar:
    """The cookies by hand: Keycloak marks them Secure (the loopback is plain
    http) and ZITADEL scopes them to `Domain=localhost`, which Python's cookie
    policy refuses — a browser keeps both."""

    def __init__(self):
        self.c = {}

    def take(self, r):
        for h in r.raw.headers.getlist("Set-Cookie") if hasattr(r.raw.headers, "getlist") else []:
            k, _, v = h.split(";")[0].partition("=")
            k = k.strip()
            if "max-age=0" in h.lower() or "expires=thu, 01 jan 1970" in h.lower():
                self.c.pop(k, None)
            else:
                self.c[k] = v

    def header(self):
        return "; ".join(f"{k}={v}" for k, v in self.c.items())


def error_text(page):
    m = re.search(r'(?is)(alert-error|input-error|kc-feedback-text|pf-m-danger|lgn-error|error-msg)[^>]*>(.{0,300})', page)
    return re.sub(r"<[^>]+>", " ", m.group(2)).strip()[:200] if m else ""


def main():
    p = argparse.ArgumentParser()
    p.add_argument("verb", choices=["follow"])
    p.add_argument("url")
    p.add_argument("--user", required=True)
    p.add_argument("--password-file", required=True)
    p.add_argument("--stop-at", default="")
    p.add_argument("--deliver", action="store_true")
    p.add_argument("--saml-out", default="")
    p.add_argument("--deny", action="store_true", help="refuse at a consent page")
    p.add_argument("--debug", default="")
    a = p.parse_args()
    password = open(a.password_file).read().strip()
    s = requests.Session()
    jar = Jar()
    url, method, data = a.url, "GET", None
    start_q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(a.url).query))
    seen_login = 0
    for step in range(40):
        r = s.request(method, url, data=data, allow_redirects=False, timeout=20, headers={"Cookie": jar.header()} if jar.c else {})
        jar.take(r)
        if r.status_code in (301, 302, 303, 307, 308):
            nxt = urllib.parse.urljoin(url, r.headers["Location"])
            if a.stop_at and nxt.startswith(a.stop_at):
                print(nxt)
                if a.deliver:
                    d = requests.get(nxt, timeout=30)
                    sys.stderr.write(f"delivered: {d.status_code}\n")
                return 0
            url, method, data = nxt, "GET", None
            continue
        page = r.text
        if a.debug:
            open(a.debug, "a").write(f"\n===== {step} {method} {url} -> {r.status_code}\n{page}")
        fs = forms(page)
        # a SAML response posted back to the service provider
        for fa, inputs, _ in fs:
            names = {i.get("name"): i.get("value", "") for i in inputs}
            if "SAMLResponse" in names:
                if not a.saml_out:
                    sys.exit("a SAMLResponse arrived but --saml-out is not given")
                open(a.saml_out, "w").write(names["SAMLResponse"])
                open(a.saml_out + ".relay", "w").write(names.get("RelayState", ""))
                open(a.saml_out + ".acs", "w").write(fa.get("action", ""))
                print(f"SAMLResponse for {fa.get('action', '')}")
                if a.deliver:
                    d = requests.post(fa.get("action", ""), data={"SAMLResponse": names["SAMLResponse"], "RelayState": names.get("RelayState", "")}, timeout=30)
                    sys.stderr.write(f"delivered: {d.status_code}\n")
                return 0
        if not fs:
            low = page.lower()
            if any(w in low for w in ("success", "device login successful", "you may close", "approved", "return to the device", "close this window")):
                print("done: " + re.sub(r"<[^>]+>", " ", page)[:200].split("\n")[0].strip())
                return 0
            sys.exit(f"step {step}: {url} answered {r.status_code} with no form: {error_text(page) or page[:200]}")
        # pick the form: a password form first, then a code form, then any
        def score(f):
            ins = [i.get("type", "text").lower() for i in f[1]]
            if "password" in ins:
                return 0
            return 1
        fa, inputs, buttons = sorted(fs, key=score)[0]
        values = {}
        for i in inputs:
            n = i.get("name")
            if not n:
                continue
            t = i.get("type", "text").lower()
            if t in ("checkbox", "radio") and "checked" not in i:
                continue
            values[n] = i.get("value", "")
        has_pw = any(i.get("type", "").lower() == "password" for i in inputs)
        for n in list(values) + [i.get("name") for i in inputs if i.get("name")]:
            ln = (n or "").lower()
            if ln in ("username", "loginname", "login", "email", "user") and not values.get(n):
                values[n] = a.user
            if ln in ("password",) or (has_pw and ln.endswith("password")):
                values[n] = password
            if ln in ("user_code", "usercode", "code") and not values.get(n) and start_q.get("user_code"):
                values[n] = start_q["user_code"]
        if has_pw:
            seen_login += 1
            if seen_login > 2:
                sys.exit(f"the login form came back: {error_text(page) or 'refused'}")
        # the button: allow / accept / yes / next / skip; deny on --deny
        want = ["deny", "no", "cancel"] if a.deny else ["accept", "allow", "yes", "grant", "approve", "login", "submit", "next", "skip", "continue"]
        chosen = None
        for w in want:
            for b in buttons:
                label = " ".join([b.get("name", ""), b.get("value", ""), b.get("id", ""), b.get("formaction", "")]).lower()
                if w in label:
                    chosen = b
                    break
            if chosen:
                break
        if chosen is None and buttons:
            chosen = buttons[0]
        if chosen is not None and chosen.get("name"):
            values[chosen["name"]] = chosen.get("value", "")
        action = urllib.parse.urljoin(url, (chosen or {}).get("formaction") or fa.get("action") or url)
        method = (fa.get("method") or "GET").upper()
        if method == "GET":
            url = action + ("&" if "?" in action else "?") + urllib.parse.urlencode(values)
            data = None
        else:
            url, data = action, values
    sys.exit("too many steps")


if __name__ == "__main__":
    sys.exit(main())
