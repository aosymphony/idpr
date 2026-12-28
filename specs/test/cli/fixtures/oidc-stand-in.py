#!/usr/bin/env python3
"""A stand-in OpenID Connect provider for idpr's examples and CLI scenarios — never a real one.

The examples' stand-in (specs/example/fixtures) plus the logins: `serve`
also answers the authorization address (the person approves at once: the
browser is sent back with a code), the token endpoint (the code with its
PKCE verifier, used once; the device code — pending at the first poll,
approved at the second; refused when the device login asked the scope
`deny`; a refresh token, used once and rotated), the revocation address
(RFC 7009; DIR/revoked.log names each hint), the introspection address
(RFC 7662; DIR/opaque.json maps an opaque token to its answer, any other
is inactive) and the device authorization
address. A token request with a DPoP proof (RFC 9449) gets tokens bound to
the proof's key (`cnf.jkt`, `token_type` DPoP). DIR/access-ttl, when the scenario writes it, is the access
tokens' lifetime in seconds. The tokens carry the claims
of DIR/person.json (the scenario writes it), the ID token the client as its
audience and the login's nonce, the access token `aud` from person.json.

Three verbs, standard library + the openssl command only:

  oidc-stand-in.py keygen DIR [--kid K]
      a throwaway RSA test key (DIR/key.pem, mode 0600) and its public
      half as a JWKS (DIR/jwks.json). Made fresh by every run: no key is
      ever committed.

  oidc-stand-in.py serve DIR --path /realms/ao [--port N] [--ttl SECONDS]
      serves <path>/.well-known/openid-configuration and the JWKS
      (<path>/keys) on 127.0.0.1; writes DIR/url (the issuer) and DIR/pid
      (to stop it: kill "$(cat DIR/pid)"). Every issuer of an example runs
      its own process; it ends by itself after --ttl seconds (default 600),
      so a run that fails before its stop step leaves nothing behind.

  oidc-stand-in.py mint DIR --claims JSON [--alg RS256|none|HS256] [--typ T]
                   [--kid K] [--exp-in SECONDS] [--iat-in SECONDS] [--out F]
      a test token signed with DIR/key.pem. iat/exp are filled in from the
      clock unless the claims carry them; --exp-in -600 makes an expired
      one. --alg none and --alg HS256 (keyed with the PUBLIC key, the
      classic confusion attack) make the tokens a validator must refuse.
"""
import argparse
import base64
import http.server
import json
import os
import pathlib
import subprocess
import sys
import time
import hmac
import hashlib


def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def keygen(d: pathlib.Path, kid: str):
    d.mkdir(parents=True, exist_ok=True)
    key = d / "key.pem"
    old = os.umask(0o077)
    try:
        subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
                        "-out", str(key)], check=True, capture_output=True)
    finally:
        os.umask(old)
    mod = subprocess.run(["openssl", "rsa", "-in", str(key), "-noout", "-modulus"],
                         check=True, capture_output=True, text=True).stdout.strip().split("=", 1)[1]
    subprocess.run(["openssl", "rsa", "-in", str(key), "-pubout", "-out", str(d / "pub.pem")],
                   check=True, capture_output=True)
    jwk = {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": kid, "e": "AQAB", "n": b64u(bytes.fromhex(mod))}
    (d / "jwks.json").write_text(json.dumps({"keys": [jwk]}, indent=2) + "\n")
    (d / "kid").write_text(kid + "\n")
    print(f"test key {kid}: {key} (jwks: {d / 'jwks.json'})")


def sign(d: pathlib.Path, claims: dict, kid: str) -> str:
    head = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing = (b64u(json.dumps(head, separators=(",", ":")).encode()) + "." +
               b64u(json.dumps(claims, separators=(",", ":")).encode())).encode()
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(d / "key.pem")], input=signing, check=True, capture_output=True).stdout
    return signing.decode() + "." + b64u(sig)


def serve(d: pathlib.Path, path: str, port: int, ttl: int):
    path = "/" + path.strip("/")
    import threading, urllib.parse
    threading.Timer(ttl, lambda: os._exit(0)).start()
    jwks = (d / "jwks.json").read_bytes()
    kid = (d / "kid").read_text().strip()
    codes, devices, refreshes = {}, {}, {}

    def dpop_jkt(proof):
        # RFC 9449 / RFC 7638: the thumbprint of the proof's header key (the stand-in binds, it does not verify)
        if not proof:
            return None
        head = json.loads(base64.urlsafe_b64decode(proof.split(".")[0] + "=="))
        k = head.get("jwk", {})
        members = {"EC": ["crv", "kty", "x", "y"], "RSA": ["e", "kty", "n"], "OKP": ["crv", "kty", "x"]}[k["kty"]]
        canon = json.dumps({m: k[m] for m in members}, separators=(",", ":"), sort_keys=True)
        return b64u(hashlib.sha256(canon.encode()).digest())

    def tokens(issuer, client, nonce, jkt=None):
        person = json.loads((d / "person.json").read_text()) if (d / "person.json").exists() else {"sub": "u-1", "preferred_username": "anna"}
        now = int(time.time())
        base = dict(person, iss=issuer, iat=now, exp=now + 300, auth_time=now)
        aud = base.pop("aud", client)
        atc = dict(base, aud=aud, azp=client)
        if jkt:
            atc["cnf"] = {"jkt": jkt}
        at = sign(d, atc, kid)
        idc = dict(base, aud=client, azp=client)
        if nonce:
            idc["nonce"] = nonce
        rt = "rt-" + os.urandom(12).hex()
        refreshes[rt] = (client, nonce)
        ttl = int((d / "access-ttl").read_text()) if (d / "access-ttl").exists() else 300
        return {"access_token": at, "id_token": sign(d, idc, kid), "refresh_token": rt, "token_type": "DPoP" if jkt else "Bearer", "expires_in": ttl}

    class H(http.server.BaseHTTPRequestHandler):
        def end_headers(self):
            # HTTP/1.0 without it: the caller may use the connection again before it sees the close
            self.send_header("Connection", "close")
            super().end_headers()

        def log_message(self, *a):
            pass

        def do_GET(self):
            issuer = f"http://127.0.0.1:{self.server.server_port}{path}"
            if self.path == f"{path}/.well-known/openid-configuration":
                body = json.dumps({
                    "issuer": issuer,
                    "jwks_uri": f"{issuer}/keys",
                    "authorization_endpoint": f"{issuer}/authorize",
                    "token_endpoint": f"{issuer}/token",
                    "device_authorization_endpoint": f"{issuer}/device/auth",
                    "end_session_endpoint": f"{issuer}/logout",
                    "revocation_endpoint": f"{issuer}/revoke",
                    "introspection_endpoint": f"{issuer}/introspect",
                    "response_types_supported": ["code"],
                    "subject_types_supported": ["public"],
                    "id_token_signing_alg_values_supported": ["RS256"],
                }).encode()
                self._send(200, body, "application/json")
            elif self.path == f"{path}/keys":
                self._send(200, jwks, "application/json", {"Cache-Control": "max-age=300"})
            elif self.path.startswith(f"{path}/authorize?"):
                q = dict(urllib.parse.parse_qsl(self.path.split("?", 1)[1]))
                code = "c-" + os.urandom(8).hex()
                codes[code] = (q.get("code_challenge", ""), q.get("nonce"), q.get("client_id", ""), q.get("redirect_uri", ""))
                (d / "last-authorize.json").write_text(json.dumps({k: v for k, v in q.items() if k not in ("code_challenge",)}))
                self.send_response(302)
                self.send_header("Location", f"{q['redirect_uri']}?code={code}&state={urllib.parse.quote(q.get('state', ''))}")
                self.send_header("Content-Length", "0")
                self.end_headers()
            else:
                self._send(404, b"{}", "application/json")

        def do_POST(self):
            import hashlib as _h
            issuer = f"http://127.0.0.1:{self.server.server_port}{path}"
            n = int(self.headers.get("Content-Length", "0"))
            f = dict(urllib.parse.parse_qsl(self.rfile.read(n).decode()))
            client = f.get("client_id", "ao-fleet")
            if self.path == f"{path}/device/auth":
                dc = ("deny-" if "deny" in f.get("scope", "") else "dc-") + os.urandom(8).hex()
                devices[dc] = 0
                body = {"device_code": dc, "user_code": "WDJB-MJHT", "verification_uri": f"{issuer}/device", "verification_uri_complete": f"{issuer}/device?user_code=WDJB-MJHT", "expires_in": 60, "interval": 1}
                return self._send(200, json.dumps(body).encode(), "application/json")
            if self.path == f"{path}/introspect":
                # RFC 7662: DIR/opaque.json maps an opaque token to its answer; any other is inactive;
                # only an authenticated client is answered
                if "Authorization" not in self.headers and "client_secret" not in f:
                    return self._send(401, json.dumps({"error": "invalid_client"}).encode(), "application/json")
                table = json.loads((d / "opaque.json").read_text()) if (d / "opaque.json").exists() else {}
                return self._send(200, json.dumps(table.get(f.get("token", ""), {"active": False})).encode(), "application/json")
            if self.path == f"{path}/revoke":
                # RFC 7009: the token dead from now; 200 for any token; DIR/revoked.log names the hint
                refreshes.pop(f.get("token", ""), None)
                with open(d / "revoked.log", "a") as fh:
                    fh.write(f.get("token_type_hint", "") + "\n")
                return self._send(200, b"", "application/json")
            if self.path != f"{path}/token":
                return self._send(404, b"{}", "application/json")
            err = lambda e: self._send(400, json.dumps({"error": e, "error_description": f"stand-in: {e}"}).encode(), "application/json")
            g = f.get("grant_type")
            if g == "authorization_code":
                c = codes.pop(f.get("code", ""), None)
                if not c:
                    return err("invalid_grant")
                challenge = b64u(_h.sha256(f.get("code_verifier", "").encode()).digest())
                if challenge != c[0] or f.get("redirect_uri") != c[3]:
                    return err("invalid_grant")
                return self._send(200, json.dumps(tokens(issuer, c[2] or client, c[1], dpop_jkt(self.headers.get("DPoP")))).encode(), "application/json")
            if g == "urn:ietf:params:oauth:grant-type:device_code":
                dc = f.get("device_code", "")
                if dc not in devices:
                    return err("invalid_grant")
                if dc.startswith("deny-"):
                    return err("access_denied")
                devices[dc] += 1
                if devices[dc] < 2:
                    return err("authorization_pending")
                del devices[dc]
                return self._send(200, json.dumps(tokens(issuer, client, None, dpop_jkt(self.headers.get("DPoP")))).encode(), "application/json")
            if g == "refresh_token":
                # a live refresh token, used once: the answer rotates it
                c = refreshes.pop(f.get("refresh_token", ""), None)
                if not c:
                    return err("invalid_grant")
                with open(d / "refreshed.log", "a") as fh:
                    fh.write("refresh\n")
                return self._send(200, json.dumps(tokens(issuer, c[0], None, dpop_jkt(self.headers.get("DPoP")))).encode(), "application/json")
            if g == "urn:ietf:params:oauth:grant-type:token-exchange":
                # RFC 8693: the subject's claims for the audience asked (a stand-in: the subject token is read, not
                # verified); an actor token becomes the `act` claim; DIR/exchanged.log names what was asked
                st, aud = f.get("subject_token", ""), f.get("audience")
                if st.count(".") != 2 or not aud or f.get("subject_token_type") != "urn:ietf:params:oauth:token-type:access_token":
                    return err("invalid_request")
                if aud == "forbidden":
                    return err("invalid_target")
                pad = lambda x: x + "=" * (-len(x) % 4)
                claims = json.loads(base64.urlsafe_b64decode(pad(st.split(".")[1])))
                now = int(time.time())
                new = dict(claims, aud=aud, azp=client, iat=now, exp=now + 120)
                if f.get("actor_token"):
                    act = json.loads(base64.urlsafe_b64decode(pad(f["actor_token"].split(".")[1])))
                    new["act"] = {"sub": act.get("sub", "")}
                with open(d / "exchanged.log", "a") as fh:
                    fh.write(f"{aud} {'delegation' if f.get('actor_token') else 'impersonation'}\n")
                return self._send(200, json.dumps({"access_token": sign(d, new, kid), "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": 120}).encode(), "application/json")
            return err("unsupported_grant_type")

        def _send(self, code, body, ctype, extra=None):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), H)
    (d / "url").write_text(f"http://127.0.0.1:{srv.server_port}{path}\n")
    (d / "pid").write_text(f"{os.getpid()}\n")
    srv.serve_forever()


def mint(d: pathlib.Path, claims: dict, alg: str, kid: str, exp_in: int, iat_in: int, out, typ="JWT"):
    now = int(time.time())
    claims.setdefault("iat", now + iat_in)
    claims.setdefault("exp", now + exp_in)
    head = {"alg": alg, "typ": typ}
    if alg != "none":
        head["kid"] = kid or (d / "kid").read_text().strip()
    signing = (b64u(json.dumps(head, separators=(",", ":")).encode()) + "." +
               b64u(json.dumps(claims, separators=(",", ":")).encode())).encode()
    if alg == "none":
        sig = b""
    elif alg == "HS256":
        sig = hmac.new((d / "pub.pem").read_bytes(), signing, hashlib.sha256).digest()
    elif alg == "RS256":
        sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", str(d / "key.pem")],
                             input=signing, check=True, capture_output=True).stdout
    else:
        sys.exit(f"--alg {alg}: RS256, none or HS256")
    tok = signing.decode() + "." + b64u(sig) + "\n"
    if out:
        old = os.umask(0o077)
        try:
            pathlib.Path(out).write_text(tok)
        finally:
            os.umask(old)
    else:
        sys.stdout.write(tok)


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="verb", required=True)
    k = sub.add_parser("keygen"); k.add_argument("dir"); k.add_argument("--kid", default="example-key-1")
    s = sub.add_parser("serve"); s.add_argument("dir"); s.add_argument("--path", default="/realms/ao")
    s.add_argument("--port", type=int, default=0); s.add_argument("--ttl", type=int, default=600)
    m = sub.add_parser("mint"); m.add_argument("dir"); m.add_argument("--claims", required=True)
    m.add_argument("--alg", default="RS256"); m.add_argument("--kid", default="")
    m.add_argument("--exp-in", type=int, default=300); m.add_argument("--iat-in", type=int, default=0)
    m.add_argument("--out", default=""); m.add_argument("--typ", default="JWT")
    a = p.parse_args()
    d = pathlib.Path(a.dir)
    if a.verb == "keygen":
        keygen(d, a.kid)
    elif a.verb == "serve":
        serve(d, a.path, a.port, a.ttl)
    else:
        mint(d, json.loads(a.claims), a.alg, a.kid, a.exp_in, a.iat_in, a.out or None, a.typ)


if __name__ == "__main__":
    main()
