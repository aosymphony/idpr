//! Encrypted assertions and signed AuthnRequests. Keycloak's signed
//! assertion (the captured response, tests/fixtures) is encrypted for AO's
//! key by xmlsec1 — another XML Encryption implementation — as a provider
//! does (RSA-OAEP key transport, AES-GCM or AES-CBC content), then
//! idpr-saml decrypts and verifies it. The attacks: RSA PKCS#1 v1.5 key
//! transport, CBC unless allowed, another key, a cipher text changed, an
//! assertion beside the encrypted one, a key others may read. Runs where
//! openssl and xmlsec1 are installed (the fleet's nodes and the gate).

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use base64::Engine;
use idpr_core::IdprError;
use idpr_saml::{read_idp_metadata, SpConfig};
use time::OffsetDateTime;

const REQ: &str = "_req1abc";

fn fx(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn tools() -> bool {
    let ok = |c: &str| Command::new(c).arg("--version").output().is_ok_and(|o| o.status.success()) || Command::new(c).arg("version").output().is_ok_and(|o| o.status.success());
    let have = ok("openssl") && ok("xmlsec1");
    if !have {
        eprintln!("openssl or xmlsec1 missing: skipped");
    }
    have
}

fn run(dir: &Path, args: &[&str]) {
    let o = Command::new(args[0]).current_dir(dir).args(&args[1..]).output().unwrap();
    assert!(o.status.success(), "{}: {}", args.join(" "), String::from_utf8_lossy(&o.stderr));
}

/// AO's key and certificate (RSA 2048), the key 0600.
fn sp_key(dir: &Path, name: &str) -> (PathBuf, PathBuf) {
    run(dir, &["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", &format!("{name}.key"), "-out", &format!("{name}.crt"), "-days", "2", "-subj", "/CN=ao-saml-sp"]);
    let k = dir.join(format!("{name}.key"));
    std::fs::set_permissions(&k, std::fs::Permissions::from_mode(0o600)).unwrap();
    (k, dir.join(format!("{name}.crt")))
}

/// The response with its assertion encrypted for `cert` (xmlsec1), wrapped as an EncryptedAssertion.
fn encrypted(dir: &Path, cert: &Path, content: &str, transport: &str) -> String {
    std::fs::write(dir.join("response.xml"), std::fs::read_to_string(fx("keycloak-26.8.2-response.xml")).unwrap()).unwrap();
    std::fs::write(
        dir.join("tmpl.xml"),
        format!(
            r#"<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#" Type="http://www.w3.org/2001/04/xmlenc#Element"><EncryptionMethod Algorithm="{content}"/><KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><EncryptedKey xmlns="http://www.w3.org/2001/04/xmlenc#"><EncryptionMethod Algorithm="{transport}"/><CipherData><CipherValue/></CipherData></EncryptedKey></KeyInfo><CipherData><CipherValue/></CipherData></EncryptedData>"#
        ),
    )
    .unwrap();
    let session = if content.contains("128") { "aes-128" } else { "aes-256" };
    run(dir, &["xmlsec1", "encrypt", "--pubkey-cert-pem", cert.to_str().unwrap(), "--session-key", session, "--xml-data", "response.xml", "--node-name", "urn:oasis:names:tc:SAML:2.0:assertion:Assertion", "--output", "out.xml", "tmpl.xml"]);
    let out = std::fs::read_to_string(dir.join("out.xml")).unwrap();
    let start = out.find("<EncryptedData").unwrap();
    let end = out.find("</EncryptedData>").unwrap() + "</EncryptedData>".len();
    let out = format!("{}<saml:EncryptedAssertion>{}</saml:EncryptedAssertion>{}", &out[..start], &out[start..end], &out[end..]);
    out.trim_start_matches(|c: char| c != '<').strip_prefix("<?xml").map(|r| r[r.find("?>").unwrap() + 2..].to_string()).unwrap_or(out)
}

fn cfg(key: Option<&Path>) -> SpConfig {
    let (entity, sso, _) = read_idp_metadata(&std::fs::read_to_string(fx("keycloak-26.8.2-idp-metadata.xml")).unwrap()).unwrap();
    SpConfig {
        sp_entity_id: "http://127.0.0.1:8975/saml".into(),
        acs_url: "http://127.0.0.1:8975/saml/acs".into(),
        idp_entity_id: entity,
        idp_sso_url: sso,
        idp_cert_files: vec![fx("keycloak-26.8.2-idp.pem").into()],
        name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into(),
        idp_cert_pems: Vec::new(),
        sp_key_file: key.map(Path::to_path_buf),
        sp_cert_file: None,
        sign_requests: false,
        allow_cbc_encryption: false,
    }
}

fn then() -> OffsetDateTime {
    OffsetDateTime::parse("2026-11-26T22:59:50Z", &time::format_description::well_known::Rfc3339).unwrap()
}

const GCM: &str = "http://www.w3.org/2009/xmlenc11#aes128-gcm";
const CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes256-cbc";
const OAEP: &str = "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p";
const PKCS1: &str = "http://www.w3.org/2001/04/xmlenc#rsa-1_5";

#[test]
fn an_encrypted_assertion_is_decrypted_and_verified() {
    if !tools() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let (key, cert) = sp_key(d.path(), "sp");
    let x = encrypted(d.path(), &cert, GCM, OAEP);
    assert!(x.contains("EncryptedAssertion") && !x.contains("<saml:Assertion"), "the assertion is encrypted");
    let id = cfg(Some(&key)).consume_xml(&x, Some(REQ), false, then()).unwrap();
    assert_eq!(id.name_id, "bob");
    assert_eq!(id.signed, "assertion (encrypted)");
    // base64 through consume, as the browser posts it
    cfg(Some(&key)).consume(&base64::engine::general_purpose::STANDARD.encode(&x), Some(REQ), false, then()).unwrap();
    // the protocol rules still hold after the decryption
    assert!(cfg(Some(&key)).consume_xml(&x, Some("_another"), false, then()).is_err());
    // without AO's key; with another key
    assert!(matches!(cfg(None).consume_xml(&x, Some(REQ), false, then()), Err(IdprError::Config(m)) if m.contains("sp_key_file")));
    let (other, _) = sp_key(d.path(), "other");
    assert!(matches!(cfg(Some(&other)).consume_xml(&x, Some(REQ), false, then()), Err(IdprError::Malformed(m)) if m.contains("does not decrypt")));
    // a cipher text changed: the same words
    let i = x.rfind("<CipherValue>").unwrap() + "<CipherValue>".len() + 20;
    let mut t = x.clone();
    t.replace_range(i..i + 4, if &x[i..i + 4] == "AAAA" { "BBBB" } else { "AAAA" });
    assert!(matches!(cfg(Some(&key)).consume_xml(&t, Some(REQ), false, then()), Err(IdprError::Malformed(m)) if m.contains("does not decrypt")));
    // a plain assertion beside the encrypted one
    let a = std::fs::read_to_string(fx("keycloak-26.8.2-response.xml")).unwrap();
    let (s, e) = (a.find("<saml:Assertion").unwrap(), a.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len());
    let beside = x.replace("</samlp:Response>", &format!("{}</samlp:Response>", &a[s..e]));
    assert!(cfg(Some(&key)).consume_xml(&beside, Some(REQ), false, then()).is_err());
    // a key others may read
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(cfg(Some(&key)).consume_xml(&x, Some(REQ), false, then()), Err(IdprError::Config(m)) if m.contains("readable by others")));
}

#[test]
fn the_ciphers_are_restricted() {
    if !tools() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let (key, cert) = sp_key(d.path(), "sp");
    // RSA PKCS#1 v1.5 key transport: refused before any decryption
    let x = encrypted(d.path(), &cert, GCM, PKCS1);
    assert!(matches!(cfg(Some(&key)).consume_xml(&x, Some(REQ), false, then()), Err(IdprError::AlgorithmRefused(a)) if a.contains("rsa-1_5")));
    // AES-CBC: only when allowed
    let x = encrypted(d.path(), &cert, CBC, OAEP);
    assert!(matches!(cfg(Some(&key)).consume_xml(&x, Some(REQ), false, then()), Err(IdprError::AlgorithmRefused(a)) if a.contains("allow_cbc_encryption")));
    let mut c = cfg(Some(&key));
    c.allow_cbc_encryption = true;
    assert_eq!(c.consume_xml(&x, Some(REQ), false, then()).unwrap().name_id, "bob");
}

#[test]
fn a_signed_authn_request() {
    if !tools() {
        return;
    }
    let d = tempfile::tempdir().unwrap();
    let (key, cert) = sp_key(d.path(), "sp");
    let mut c = cfg(Some(&key));
    c.sign_requests = true;
    c.sp_cert_file = Some(cert.clone());
    let start = c.authn_request(&idpr_saml::Requested::default(), Some("rs-1")).unwrap();
    let q = start.url.split_once('?').unwrap().1;
    let (signed, sig) = q.rsplit_once("&Signature=").unwrap();
    assert!(signed.starts_with("SAMLRequest=") && signed.contains("&RelayState=rs-1&SigAlg=http%3A%2F%2Fwww.w3.org%2F2001%2F04%2Fxmldsig-more%23rsa-sha256"), "{signed}");
    // openssl verifies the signature over the octets with AO's public key
    let unescape = |s: &str| {
        let mut o = Vec::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' {
                o.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
                i += 3;
            } else {
                o.push(b[i]);
                i += 1;
            }
        }
        o
    };
    std::fs::write(d.path().join("octets"), signed).unwrap();
    std::fs::write(d.path().join("sig"), base64::engine::general_purpose::STANDARD.decode(unescape(sig)).unwrap()).unwrap();
    run(d.path(), &["openssl", "x509", "-in", "sp.crt", "-pubkey", "-noout", "-out", "sp.pub"]);
    run(d.path(), &["openssl", "dgst", "-sha256", "-verify", "sp.pub", "-signature", "sig", "octets"]);
    // the metadata says so and names the certificate for signing and encryption
    let m = c.metadata();
    assert!(m.contains(r#"AuthnRequestsSigned="true""#) && m.contains(r#"use="signing""#) && m.contains(r#"use="encryption""#));
    // sign_requests without a key
    let mut n = cfg(None);
    n.sign_requests = true;
    assert!(n.authn_request(&idpr_saml::Requested::default(), None).is_err());
}
