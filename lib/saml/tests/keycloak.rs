//! idpr-saml against REAL identity provider output: a response Keycloak
//! 26.8.2 (realm `ao`, AO's SAML client, signed documents and assertions,
//! RSA-SHA256, exclusive C14N) sent to an SP-initiated request `_req1abc`
//! — captured from the live container (specs/test/cli/fixtures/live) with
//! the realm's metadata. xmlsec1 verifies the same file (the cross-check
//! below runs when xmlsec1 is installed). Then the attacks: a changed
//! NameID, a changed attribute, a wrapped assertion, another key, a key the
//! message brings along, and every protocol rule.

use idpr_core::IdprError;
use idpr_saml::{read_idp_metadata, SpConfig};
use time::OffsetDateTime;

const REQ: &str = "_req1abc";

fn fx(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn response() -> String {
    std::fs::read_to_string(fx("keycloak-26.8.2-response.xml")).unwrap()
}

fn cfg() -> SpConfig {
    let (entity, sso, _) = read_idp_metadata(&std::fs::read_to_string(fx("keycloak-26.8.2-idp-metadata.xml")).unwrap()).unwrap();
    SpConfig {
        sp_entity_id: "http://127.0.0.1:8975/saml".into(),
        acs_url: "http://127.0.0.1:8975/saml/acs".into(),
        idp_entity_id: entity,
        idp_sso_url: sso,
        idp_cert_files: vec![fx("keycloak-26.8.2-idp.pem").into()],
        name_id_format: "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into(),
        idp_cert_pems: Vec::new(),
        sp_key_file: None,
        sp_cert_file: None,
        sign_requests: false,
        allow_cbc_encryption: false,
    }
}

/// a moment inside the response's window
fn then() -> OffsetDateTime {
    OffsetDateTime::parse("2026-11-26T22:59:50Z", &time::format_description::well_known::Rfc3339).unwrap()
}

#[test]
fn the_metadata_names_the_provider() {
    let (entity, sso, certs) = read_idp_metadata(&std::fs::read_to_string(fx("keycloak-26.8.2-idp-metadata.xml")).unwrap()).unwrap();
    assert!(entity.ends_with("/realms/ao"));
    assert!(sso.ends_with("/realms/ao/protocol/saml"));
    assert_eq!(certs.len(), 1);
    assert_eq!(certs[0].replace(['\n', '\r'], ""), std::fs::read_to_string(fx("keycloak-26.8.2-idp.pem")).unwrap().replace(['\n', '\r'], ""));
}

#[test]
fn keycloaks_signed_response_is_the_identity() {
    let id = cfg().consume_xml(&response(), Some(REQ), false, then()).unwrap();
    assert_eq!(id.name_id, "bob");
    assert_eq!(id.attributes["groups"], vec!["ao-platform-admin", "ao-users"]);
    assert_eq!(id.attributes["email"], vec!["bob@example.org"]);
    assert_eq!(id.class.as_deref(), Some("urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified"));
    assert_eq!(id.signed, "assertion");
    assert!(id.session_index.is_some() && id.auth_instant.is_some());
    // the raw identity: the SAML profile assesses the class (unspecified → aal1)
    let raw = id.raw();
    assert_eq!(raw.subject, "bob");
    let a = idpr_core::traits::AssuranceMapper::assess(&idpr_core::TableAssuranceMapper, &raw, &idpr_core::profile::saml().assurance);
    assert_eq!(a.level, idpr_core::AssuranceLevel::Aal1);
    let m = idpr_core::ClaimMapper::map(&idpr_core::ClaimPathMapper, &raw, &idpr_core::profile::saml().mapping).unwrap();
    assert_eq!(m.username, "bob");
    assert_eq!(m.groups, vec!["ao-platform-admin", "ao-users"]);
    // the base64 form the HTTP-POST binding carries
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(response());
    assert_eq!(cfg().consume(&b64, Some(REQ), false, then()).unwrap().name_id, "bob");
}

#[test]
fn xmlsec1_agrees() {
    let Ok(out) = std::process::Command::new("xmlsec1")
        .args(["--verify", "--id-attr:ID", "urn:oasis:names:tc:SAML:2.0:protocol:Response", "--pubkey-cert-pem"])
        .arg(fx("keycloak-26.8.2-idp.pem"))
        .arg(fx("keycloak-26.8.2-response.xml"))
        .output()
    else {
        eprintln!("xmlsec1 not installed — the cross-check is skipped");
        return;
    };
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
}

#[test]
fn a_changed_name_id_breaks_the_signature() {
    let x = response().replacen(">bob</saml:NameID>", ">eve</saml:NameID>", 1);
    assert_ne!(x, response());
    assert!(matches!(cfg().consume_xml(&x, Some(REQ), false, then()), Err(IdprError::BadSignature)));
}

#[test]
fn a_changed_attribute_breaks_the_signature() {
    let x = response().replacen(">ao-users</saml:AttributeValue>", ">ao-admins</saml:AttributeValue>", 1);
    assert_ne!(x, response());
    assert!(matches!(cfg().consume_xml(&x, Some(REQ), false, then()), Err(IdprError::BadSignature)));
}

#[test]
fn a_wrapped_assertion_is_refused() {
    // XSW: the signed assertion kept (inside Extensions), an unsigned one of eve beside it
    let r = response();
    let a0 = r.find("<saml:Assertion ").unwrap();
    let a1 = r.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let signed = &r[a0..a1];
    let s0 = signed.find("<dsig:Signature").unwrap();
    let s1 = signed.find("</dsig:Signature>").unwrap() + "</dsig:Signature>".len();
    let evil = format!("{}{}", &signed[..s0], &signed[s1..]).replace(">bob</saml:NameID>", ">eve</saml:NameID>").replacen("ID=\"ID_", "ID=\"EVIL_", 1);
    let wrapped = format!("{}<samlp:Extensions>{signed}</samlp:Extensions>{evil}{}", &r[..a0], &r[a1..]);
    let e = cfg().consume_xml(&wrapped, Some(REQ), false, then()).unwrap_err();
    assert!(!matches!(e, IdprError::Claim(_)), "{e}");
    // the evil assertion alone, the response's signature now broken
    let swapped = format!("{}{evil}{}", &r[..a0], &r[a1..]);
    assert!(matches!(cfg().consume_xml(&swapped, Some(REQ), false, then()), Err(IdprError::BadSignature)));
}

#[test]
fn another_providers_key_is_refused() {
    // a certificate that is not the provider's: the message's own (KeyInfo) is never used
    let d = tempfile::tempdir().unwrap();
    let key = d.path().join("k.pem");
    let crt = d.path().join("c.pem");
    let ok = std::process::Command::new("openssl")
        .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=other"])
        .arg("-keyout")
        .arg(&key)
        .arg("-out")
        .arg(&crt)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !ok {
        eprintln!("openssl not available — skipped");
        return;
    }
    let mut c = cfg();
    c.idp_cert_files = vec![crt];
    assert!(matches!(c.consume_xml(&response(), Some(REQ), false, then()), Err(IdprError::BadSignature)));
}

#[test]
fn the_protocol_rules() {
    let c = cfg();
    // another request
    assert!(matches!(c.consume_xml(&response(), Some("_other"), false, then()), Err(IdprError::Claim(m)) if m.contains("InResponseTo")));
    // a response to a request this SP does not know
    assert!(matches!(c.consume_xml(&response(), None, true, then()), Err(IdprError::Claim(m)) if m.contains("InResponseTo")));
    // a day later: expired
    assert!(matches!(c.consume_xml(&response(), Some(REQ), false, then() + time::Duration::days(1)), Err(IdprError::Time(_))));
    // an hour before: not yet valid
    assert!(matches!(c.consume_xml(&response(), Some(REQ), false, then() - time::Duration::hours(1)), Err(IdprError::Time(_))));
    // another service provider: the audience
    let mut other = c.clone();
    other.sp_entity_id = "http://127.0.0.1:8975/other".into();
    assert!(matches!(other.consume_xml(&response(), Some(REQ), false, then()), Err(IdprError::WrongAudience { .. })));
    // another consumer address: the destination
    let mut acs = c.clone();
    acs.acs_url = "http://127.0.0.1:8975/other/acs".into();
    assert!(matches!(acs.consume_xml(&response(), Some(REQ), false, then()), Err(IdprError::Claim(m)) if m.contains("Destination")));
    // another issuer
    let mut iss = c.clone();
    iss.idp_entity_id = "http://idp.example/realms/ao".into();
    assert!(matches!(iss.consume_xml(&response(), Some(REQ), false, then()), Err(IdprError::WrongIssuer { .. })));
}

#[test]
fn a_failed_status_and_an_encrypted_assertion() {
    let x = response().replace("urn:oasis:names:tc:SAML:2.0:status:Success", "urn:oasis:names:tc:SAML:2.0:status:Requester");
    assert!(matches!(cfg().consume_xml(&x, Some(REQ), false, then()), Err(IdprError::Provider(m)) if m.contains("Requester")));
    let e = "<samlp:Response xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\"><saml:EncryptedAssertion/></samlp:Response>";
    assert!(matches!(cfg().consume_xml(e, Some(REQ), false, then()), Err(IdprError::Config(m)) if m.contains("sp_key_file")), "an encrypted assertion without AO's key");
}

#[test]
fn an_unsigned_response_is_refused() {
    let r = response();
    // strip every signature
    let mut x = r.clone();
    while let (Some(a), Some(b)) = (x.find("<dsig:Signature"), x.find("</dsig:Signature>")) {
        x = format!("{}{}", &x[..a], &x[b + "</dsig:Signature>".len()..]);
    }
    assert!(!x.contains("dsig:Signature"));
    assert!(matches!(cfg().consume_xml(&x, Some(REQ), false, then()), Err(IdprError::BadSignature)));
}
