#!/usr/bin/env python3
"""A stand-in SAML identity provider for idnt's CLI scenarios — never a real one.

  saml-idp-stand-in.py keygen DIR
      a throw-away signing key and its self-signed certificate (DIR/key.pem 0600,
      DIR/cert.pem), made fresh by every run.
  saml-idp-stand-in.py respond DIR --issuer I --sp SP --acs URL --user U
                       [--groups a,b] [--class C] [--request-url URL | --request-id ID]
                       [--out FILE] [--tamper]
      a SAML 2.0 Response to the request (its ID read from the SAMLRequest of
      --request-url, or given), with one Assertion signed by DIR's key
      (RSA-SHA256, exclusive C14N, enveloped — as Keycloak signs) by xmlsec1;
      base64 to --out (the HTTP-POST form's value). --tamper changes the NameID
      after signing. Exit 77 (SKIP) without xmlsec1 or openssl.
"""
import argparse, base64, datetime, os, pathlib, shutil, subprocess, sys, tempfile, urllib.parse, uuid, zlib


def keygen(d):
    d.mkdir(parents=True, exist_ok=True)
    old = os.umask(0o077)
    try:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=idnt-saml-stand-in",
                        "-keyout", str(d / "key.pem"), "-out", str(d / "cert.pem")], check=True, capture_output=True)
    finally:
        os.umask(old)


def request_id(url):
    q = dict(urllib.parse.parse_qsl(urllib.parse.urlparse(url).query))
    xml = zlib.decompress(base64.b64decode(q["SAMLRequest"]), -15).decode()
    return xml.split(' ID="', 1)[1].split('"', 1)[0]


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def respond(d, a):
    rid = request_id(a.request_url) if a.request_url else a.request_id
    now = datetime.datetime.now(datetime.timezone.utc)
    t = lambda m: (now + datetime.timedelta(minutes=m)).strftime("%Y-%m-%dT%H:%M:%SZ")
    aid, rsid = "_a" + uuid.uuid4().hex, "_r" + uuid.uuid4().hex
    irt = f' InResponseTo="{esc(rid)}"' if rid else ""
    groups = "".join(f"<saml:AttributeValue>{esc(g)}</saml:AttributeValue>" for g in a.groups.split(",") if g)
    xml = f'''<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{rsid}" Version="2.0" IssueInstant="{t(0)}" Destination="{esc(a.acs)}"{irt}><saml:Issuer>{esc(a.issuer)}</saml:Issuer><samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status><saml:Assertion ID="{aid}" Version="2.0" IssueInstant="{t(0)}"><saml:Issuer>{esc(a.issuer)}</saml:Issuer><ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/><ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/><ds:Reference URI="#{aid}"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms><ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature><saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">{esc(a.user)}</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"><saml:SubjectConfirmationData{irt} NotOnOrAfter="{t(5)}" Recipient="{esc(a.acs)}"/></saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{t(-1)}" NotOnOrAfter="{t(5)}"><saml:AudienceRestriction><saml:Audience>{esc(a.sp)}</saml:Audience></saml:AudienceRestriction></saml:Conditions><saml:AuthnStatement AuthnInstant="{t(0)}" SessionIndex="s-{uuid.uuid4().hex[:8]}"><saml:AuthnContext><saml:AuthnContextClassRef>{esc(a.cls)}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement><saml:Attribute Name="groups">{groups}</saml:Attribute><saml:Attribute Name="email"><saml:AttributeValue>{esc(a.user)}@example.org</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion></samlp:Response>'''
    with tempfile.TemporaryDirectory() as tmp:
        src, out = pathlib.Path(tmp) / "t.xml", pathlib.Path(tmp) / "s.xml"
        src.write_text(xml)
        r = subprocess.run(["xmlsec1", "--sign", "--privkey-pem", f"{d / 'key.pem'},{d / 'cert.pem'}", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
                            "--output", str(out), str(src)], capture_output=True, text=True)
        if r.returncode != 0:
            sys.exit(f"xmlsec1 --sign: {r.stderr.strip()[:300]}")
        signed = out.read_text()
    if a.tamper:
        signed = signed.replace(f">{esc(a.user)}</saml:NameID>", ">eve</saml:NameID>")
    b64 = base64.b64encode(signed.encode()).decode()
    if a.out:
        pathlib.Path(a.out).write_text(b64)
    else:
        print(b64)


def main():
    if not shutil.which("xmlsec1") or not shutil.which("openssl"):
        print("SKIP: xmlsec1 or openssl missing")
        sys.exit(77)
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="verb", required=True)
    k = sub.add_parser("keygen"); k.add_argument("dir")
    r = sub.add_parser("respond"); r.add_argument("dir")
    for f in ("--issuer", "--sp", "--acs", "--user"):
        r.add_argument(f, required=True)
    r.add_argument("--groups", default=""); r.add_argument("--class", dest="cls", default="urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport")
    r.add_argument("--request-url", default=""); r.add_argument("--request-id", default="")
    r.add_argument("--out", default=""); r.add_argument("--tamper", action="store_true")
    a = p.parse_args()
    d = pathlib.Path(a.dir)
    keygen(d) if a.verb == "keygen" else respond(d, a)


if __name__ == "__main__":
    main()
