//! # idpr-saml — AO as a SAML 2.0 service provider
//!
//! For an estate whose identity provider speaks SAML only (ADFS, an older
//! Keycloak setup, Shibboleth): SP-initiated web single sign-on, the
//! request by the HTTP-Redirect binding, the response by HTTP-POST.
//!
//! - [`SpConfig::authn_request`]: an AuthnRequest (an id kept for the
//!   response), DEFLATE + base64 + the query; a step-up asks
//!   `RequestedAuthnContext` (comparison `minimum`) with the classes of the
//!   level, and `ForceAuthn` for a fresh login.
//! - [`SpConfig::consume`]: a SAMLResponse → the verified identity. The XML
//!   signature is checked by bergshamra (a maintained pure-Rust XML-DSig
//!   library, hardened for SAML: only the provider's configured keys — never
//!   a key the message brings along; references only to the signature's
//!   ancestors or siblings; every reference digest computed here); the
//!   ASSERTION idpr reads must be covered by a valid signature — its own,
//!   or the Response's that contains it — checked by node identity in the
//!   very document idpr then reads (no second parse an attacker could
//!   steer: signature wrapping). Then the protocol rules: success status,
//!   the issuer exact, the destination and recipient this SP's address,
//!   `InResponseTo` this SP's request, the audience this SP, the time
//!   window (±60 s), a bearer confirmation, exactly one assertion, no DTD.
//! - SHA-1 signatures are refused (bergshamra built without its legacy
//!   algorithms).
//! - An ENCRYPTED ASSERTION (`EncryptedAssertion`, XML Encryption) is
//!   decrypted with the service provider's key (`sp_key_file`, 0600): the
//!   key transported by RSA-OAEP only (never RSA PKCS#1 v1.5), the content
//!   by AES-GCM (AES-CBC only when `allow_cbc_encryption`), no cipher
//!   reference; every decryption failure answers the same words (no
//!   oracle). The decrypted assertion must carry its own valid signature
//!   (the Response's signature covered the ciphertext, not it); then the
//!   same rules as above.
//! - A SIGNED AUTHNREQUEST (`sign_requests`): the HTTP-Redirect binding's
//!   query signature (`SigAlg`, `Signature`; RSA-SHA256 or ECDSA-SHA256)
//!   with `sp_key_file`; the metadata then says `AuthnRequestsSigned` and
//!   names `sp_cert_file` for signing and encryption.
//! - [`SpConfig::metadata`]: the SP metadata the provider imports.
//!
//! The identity becomes idpr's [`RawIdentity`]: the NameID as subject and
//! claim `name_id`, the attributes as claims (by their Name, and by
//! FriendlyName), the `AuthnContextClassRef` as `acr` (the SAML profile's
//! table assesses it), the AuthnInstant as `auth_time`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::Path;

use base64::Engine;
use bergshamra::keys::loader::{load_x509_cert_der, load_x509_cert_pem};
use bergshamra::{DsigContext, EncContext, KeysManager, VerifyResult};
use idpr_core::{AssuranceLevel, IdprError, RawIdentity, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use time::OffsetDateTime;
use uppsala::{Document, NodeId};

pub const NS_PROTOCOL: &str = "urn:oasis:names:tc:SAML:2.0:protocol";
pub const NS_ASSERTION: &str = "urn:oasis:names:tc:SAML:2.0:assertion";
const NS_METADATA: &str = "urn:oasis:names:tc:SAML:2.0:metadata";
const NS_DSIG: &str = "http://www.w3.org/2000/09/xmldsig#";
const NS_XENC: &str = "http://www.w3.org/2001/04/xmlenc#";
/// The content ciphers accepted: AES-GCM (authenticated).
const ENC_GCM: [&str; 3] = ["http://www.w3.org/2009/xmlenc11#aes128-gcm", "http://www.w3.org/2009/xmlenc11#aes192-gcm", "http://www.w3.org/2009/xmlenc11#aes256-gcm"];
/// AES-CBC: only with `allow_cbc_encryption` (unauthenticated: the decrypted assertion's signature is all that protects it).
const ENC_CBC: [&str; 3] = ["http://www.w3.org/2001/04/xmlenc#aes128-cbc", "http://www.w3.org/2001/04/xmlenc#aes192-cbc", "http://www.w3.org/2001/04/xmlenc#aes256-cbc"];
/// The key transports accepted: RSA-OAEP (never RSA PKCS#1 v1.5).
const KEY_TRANSPORT: [&str; 2] = ["http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p", "http://www.w3.org/2009/xmlenc11#rsa-oaep"];
const SIG_RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const SIG_ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
/// The words of every decryption failure (no oracle).
const UNDECRYPTABLE: &str = "the encrypted assertion does not decrypt with the service provider's key";
const STATUS_SUCCESS: &str = "urn:oasis:names:tc:SAML:2.0:status:Success";
const BEARER: &str = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
/// The largest response accepted (a login's response is a few KB).
pub const MAX_RESPONSE: usize = 512 * 1024;
/// The clock skew of the time checks.
pub const SKEW_SECS: i64 = 60;

/// THE SERVICE PROVIDER'S CONFIGURATION (idpr's `saml:` section).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpConfig {
    /// AO's entity id
    pub sp_entity_id: String,
    /// AO's assertion consumer address (HTTP-POST)
    pub acs_url: String,
    /// the provider's entity id (the Issuer, exact)
    pub idp_entity_id: String,
    /// the provider's single sign-on address (HTTP-Redirect)
    pub idp_sso_url: String,
    /// the provider's signing certificates (PEM files; several during a rollover)
    pub idp_cert_files: Vec<std::path::PathBuf>,
    /// the NameID format asked for
    #[serde(default = "default_name_id_format")]
    pub name_id_format: String,
    /// the provider's signing certificates given as PEM (from its metadata)
    #[serde(skip)]
    pub idp_cert_pems: Vec<String>,
    /// AO's private key (PEM, 0600): decrypts an encrypted assertion, signs the AuthnRequest
    #[serde(default)]
    pub sp_key_file: Option<std::path::PathBuf>,
    /// AO's certificate of that key (PEM): named in the metadata for signing and encryption
    #[serde(default)]
    pub sp_cert_file: Option<std::path::PathBuf>,
    /// sign the AuthnRequest (HTTP-Redirect query signature)
    #[serde(default)]
    pub sign_requests: bool,
    /// accept AES-CBC content encryption (some providers' default; AES-GCM always)
    #[serde(default)]
    pub allow_cbc_encryption: bool,
}

/// The NameID format asked for by default.
pub fn default_name_id_format() -> String {
    "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".into()
}

/// A started login: where to send the browser, and the request's id the
/// response must answer.
#[derive(Debug, Clone, Serialize)]
pub struct AuthnStart {
    pub url: String,
    pub request_id: String,
    #[serde(skip)]
    pub xml: String,
}

/// What a login must reach.
#[derive(Debug, Clone, Default)]
pub struct Requested {
    /// the classes of the level (comparison `minimum`)
    pub classes: Vec<String>,
    /// a fresh login even when the provider has a session
    pub force_authn: bool,
}

/// The classes a level asks for: those of the table at that level (the
/// provider picks any at least as strong: comparison `minimum`).
pub fn classes_for(table: &BTreeMap<String, AssuranceLevel>, level: AssuranceLevel) -> Vec<String> {
    table.iter().filter(|(c, l)| **l == level && c.starts_with("urn:oasis:")).map(|(c, _)| c.clone()).collect()
}

/// The query with its `SigAlg` (the signed octets).
fn query_with(q: &str, alg: &str) -> String {
    format!("{q}&SigAlg={}", form_encode(alg))
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

fn now_utc() -> OffsetDateTime {
    OffsetDateTime::now_utc()
}

fn instant(t: OffsetDateTime) -> String {
    t.replace_nanosecond(0).unwrap_or(t).format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

fn parse_instant(s: &str) -> Result<OffsetDateTime> {
    OffsetDateTime::parse(s.trim(), &time::format_description::well_known::Rfc3339).map_err(|e| IdprError::Claim(format!("the time {s:?}: {e}")))
}

fn random_id() -> Result<String> {
    let mut b = [0u8; 20];
    getrandom::getrandom(&mut b).map_err(|e| IdprError::Provider(format!("no randomness: {e}")))?;
    // an xsd:ID starts with a letter or an underscore
    Ok(format!("_{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
}

/// THE PARSER every response goes through: no DTD (no entity expansion, no
/// external entities).
fn parse_xml(xml: &str) -> Result<Document<'_>> {
    uppsala::Parser::new().with_forbid_dtd(true).parse(xml).map_err(|e| IdprError::Malformed(format!("the SAML response is no XML idpr reads: {e}")))
}

fn child(doc: &Document<'_>, parent: NodeId, ns: &str, name: &str) -> Option<NodeId> {
    doc.children(parent).into_iter().find(|c| doc.element(*c).is_some_and(|e| e.name.matches(Some(ns), name)))
}

fn children(doc: &Document<'_>, parent: NodeId, ns: &str, name: &str) -> Vec<NodeId> {
    doc.children(parent).into_iter().filter(|c| doc.element(*c).is_some_and(|e| e.name.matches(Some(ns), name))).collect()
}

fn text(doc: &Document<'_>, n: Option<NodeId>) -> Option<String> {
    n.map(|n| doc.text_content_deep(n).trim().to_string()).filter(|s| !s.is_empty())
}

fn attr(doc: &Document<'_>, n: NodeId, name: &str) -> Option<String> {
    doc.get_attribute(n, name).map(str::to_string)
}

/// Is `n` the node `ancestor` or below it?
fn within(doc: &Document<'_>, mut n: NodeId, ancestor: NodeId) -> bool {
    loop {
        if n == ancestor {
            return true;
        }
        match doc.parent(n) {
            Some(p) => n = p,
            None => return false,
        }
    }
}

/// Every element of a name in the document (to count assertions anywhere).
fn all_elements(doc: &Document<'_>, ns: &str, name: &str) -> Vec<NodeId> {
    doc.get_elements_by_tag_name_ns(ns, name)
}

impl SpConfig {
    /// Check the configuration (addresses, entity ids, at least one certificate).
    pub fn validate(&self) -> Result<()> {
        for (what, v) in [("sp_entity_id", &self.sp_entity_id), ("acs_url", &self.acs_url), ("idp_entity_id", &self.idp_entity_id), ("idp_sso_url", &self.idp_sso_url)] {
            if v.trim().is_empty() {
                return Err(IdprError::Config(format!("saml: {what} is empty")));
            }
        }
        for (what, u) in [("acs_url", &self.acs_url), ("idp_sso_url", &self.idp_sso_url)] {
            let loopback = u.starts_with("http://127.0.0.1") || u.starts_with("http://localhost") || u.starts_with("http://[::1]");
            if !u.starts_with("https://") && !loopback {
                return Err(IdprError::Config(format!("saml: {what} {u}: https only (plain http only to the loopback)")));
            }
        }
        if self.idp_cert_files.is_empty() && self.idp_cert_pems.is_empty() {
            return Err(IdprError::Config("saml: idp_cert_files names no certificate — the provider's signing certificate is needed".into()));
        }
        if self.sign_requests && self.sp_key_file.is_none() {
            return Err(IdprError::Config("saml: sign_requests needs sp_key_file (AO's private key)".into()));
        }
        Ok(())
    }

    /// AO's private key (PEM), refused when others may read it.
    fn sp_key_pem(&self) -> Result<String> {
        use fndn_prim::read::{read_text, Opts, ReadError, Source};
        let f = self.sp_key_file.as_ref().ok_or_else(|| IdprError::Config("saml: sp_key_file is not configured (AO's private key)".into()))?;
        // the secret-file rule (P2 Opts::secret: O_NOFOLLOW, this account's file, 0600 or tighter)
        match read_text(&Source::path(f), &Opts::secret().with_required(true)) {
            Ok(Some(t)) => Ok(t),
            Ok(None) => Err(IdprError::Config(format!("saml: {}: not found", f.display()))),
            Err(ReadError::Unsafe { why, .. }) => Err(IdprError::Config(format!("saml: {}: readable by others or not this account's file ({why}) — refused; chmod 600", f.display()))),
            Err(e) => Err(IdprError::Config(format!("saml: {e}"))),
        }
    }

    /// The HTTP-Redirect binding's signature over the query (SAML bindings §3.4.4.1).
    fn sign_query(&self, query: &str) -> Result<(String, String)> {
        let pem = self.sp_key_pem()?;
        let block = |label: &str| -> Option<Vec<u8>> {
            let b = pem.split(&format!("-----BEGIN {label}-----")).nth(1)?.split(&format!("-----END {label}-----")).next()?;
            base64::engine::general_purpose::STANDARD.decode(b.chars().filter(|c| !c.is_whitespace()).collect::<String>()).ok()
        };
        let rng = ring::rand::SystemRandom::new();
        let bad = |e: String| IdprError::Config(format!("saml: sp_key_file: {e}"));
        let (alg, sig) = if let Some(der) = block("PRIVATE KEY") {
            if let Ok(k) = ring::signature::RsaKeyPair::from_pkcs8(&der) {
                let mut sig = vec![0u8; k.public().modulus_len()];
                k.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, query_with(query, SIG_RSA_SHA256).as_bytes(), &mut sig).map_err(|e| bad(e.to_string()))?;
                (SIG_RSA_SHA256, sig)
            } else {
                let k = ring::signature::EcdsaKeyPair::from_pkcs8(&ring::signature::ECDSA_P256_SHA256_ASN1_SIGNING, &der, &rng).map_err(|e| bad(format!("neither an RSA nor a P-256 key ({e})")))?;
                (SIG_ECDSA_SHA256, k.sign(&rng, query_with(query, SIG_ECDSA_SHA256).as_bytes()).map_err(|e| bad(e.to_string()))?.as_ref().to_vec())
            }
        } else if let Some(der) = block("RSA PRIVATE KEY") {
            let k = ring::signature::RsaKeyPair::from_der(&der).map_err(|e| bad(e.to_string()))?;
            let mut sig = vec![0u8; k.public().modulus_len()];
            k.sign(&ring::signature::RSA_PKCS1_SHA256, &rng, query_with(query, SIG_RSA_SHA256).as_bytes(), &mut sig).map_err(|e| bad(e.to_string()))?;
            (SIG_RSA_SHA256, sig)
        } else {
            return Err(bad("no PEM private key (PKCS#8 `PRIVATE KEY` or `RSA PRIVATE KEY`)".into()));
        };
        Ok((alg.to_string(), base64::engine::general_purpose::STANDARD.encode(sig)))
    }

    /// DECRYPT THE ASSERTION: the document with its one `EncryptedAssertion`
    /// replaced by the assertion it holds.
    fn decrypt_assertion(&self, xml: &str) -> Result<String> {
        let doc = parse_xml(xml)?;
        let root = doc.document_element().ok_or_else(|| IdprError::Malformed("an empty document".into()))?;
        let enc = all_elements(&doc, NS_ASSERTION, "EncryptedAssertion");
        let [ea] = enc.as_slice() else {
            return Err(IdprError::Malformed(format!("{} encrypted assertions — exactly one is accepted", enc.len())));
        };
        if doc.parent(*ea) != Some(root) {
            return Err(IdprError::Malformed("the encrypted assertion is not a child of the response".into()));
        }
        if !all_elements(&doc, NS_ASSERTION, "Assertion").is_empty() {
            return Err(IdprError::Malformed("an assertion beside the encrypted one — refused".into()));
        }
        let data = all_elements(&doc, NS_XENC, "EncryptedData");
        let [ed] = data.as_slice() else {
            return Err(IdprError::Malformed(format!("{} EncryptedData elements — exactly one is accepted", data.len())));
        };
        if doc.parent(*ed) != Some(*ea) {
            return Err(IdprError::Malformed("the EncryptedData is not the encrypted assertion's".into()));
        }
        if !all_elements(&doc, NS_XENC, "CipherReference").is_empty() {
            return Err(IdprError::Malformed("a CipherReference — the cipher text must be in the message".into()));
        }
        // the algorithms: the content's, and every key transport's
        for m in all_elements(&doc, NS_XENC, "EncryptionMethod") {
            let alg = attr(&doc, m, "Algorithm").unwrap_or_default();
            let of_data = doc.parent(m) == Some(*ed);
            let ok = if of_data { ENC_GCM.contains(&alg.as_str()) || (self.allow_cbc_encryption && ENC_CBC.contains(&alg.as_str())) } else { KEY_TRANSPORT.contains(&alg.as_str()) };
            if !ok {
                let why = if of_data && ENC_CBC.contains(&alg.as_str()) { " (AES-CBC: allow_cbc_encryption)" } else { "" };
                return Err(IdprError::AlgorithmRefused(format!("{alg}{why}")));
            }
        }
        let key = bergshamra::keys::loader::load_pem_auto(self.sp_key_pem()?.as_bytes(), None).map_err(|e| IdprError::Config(format!("saml: sp_key_file: {e}")))?;
        let mut km = KeysManager::new();
        km.add_key(key);
        let ctx = EncContext::new(km).with_disable_cipher_reference(true);
        let out = bergshamra::decrypt(&ctx, xml).map_err(|_| IdprError::Malformed(UNDECRYPTABLE.into()))?;
        // the decrypted document: the EncryptedAssertion now holds the assertion — put the assertion in its place
        let d2 = parse_xml(&out).map_err(|_| IdprError::Malformed(UNDECRYPTABLE.into()))?;
        let ea2 = all_elements(&d2, NS_ASSERTION, "EncryptedAssertion");
        let [ea2] = ea2.as_slice() else { return Err(IdprError::Malformed(UNDECRYPTABLE.into())) };
        let inner: Vec<NodeId> = d2.children(*ea2).into_iter().filter(|c| d2.element(*c).is_some()).collect();
        let Some(a) = inner.iter().copied().find(|c| d2.element(*c).is_some_and(|e| e.name.matches(Some(NS_ASSERTION), "Assertion"))) else {
            return Err(IdprError::Malformed(UNDECRYPTABLE.into()));
        };
        if inner.iter().any(|c| *c != a && !d2.element(*c).is_some_and(|e| e.name.matches(Some(NS_XENC), "EncryptedKey"))) {
            return Err(IdprError::Malformed("the encrypted assertion held more than the assertion".into()));
        }
        let (Some(r_ea), Some(r_a)) = (d2.node_range(*ea2), d2.node_range(a)) else { return Err(IdprError::Malformed(UNDECRYPTABLE.into())) };
        Ok(format!("{}{}{}", &out[..r_ea.start], &out[r_a.start..r_a.end], &out[r_ea.end..]))
    }

    /// The provider's signing keys (the configured certificates only).
    pub fn keys(&self) -> Result<KeysManager> {
        let mut km = KeysManager::new();
        for f in &self.idp_cert_files {
            let pem = std::fs::read(f).map_err(|e| IdprError::Config(format!("saml: {}: {e}", f.display())))?;
            let k = load_x509_cert_pem(&pem).or_else(|_| load_x509_cert_der(&pem)).map_err(|e| IdprError::Config(format!("saml: {}: not a certificate: {e}", f.display())))?;
            km.add_key(k);
        }
        for pem in &self.idp_cert_pems {
            km.add_key(load_x509_cert_pem(pem.as_bytes()).map_err(|e| IdprError::Config(format!("saml: the metadata's certificate: {e}")))?);
        }
        Ok(km)
    }

    /// START A LOGIN (SP-initiated, HTTP-Redirect binding).
    pub fn authn_request(&self, req: &Requested, relay_state: Option<&str>) -> Result<AuthnStart> {
        self.validate()?;
        let id = random_id()?;
        let mut xml = format!(
            r#"<samlp:AuthnRequest xmlns:samlp="{NS_PROTOCOL}" xmlns:saml="{NS_ASSERTION}" ID="{id}" Version="2.0" IssueInstant="{now}" Destination="{dest}" AssertionConsumerServiceURL="{acs}" ProtocolBinding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"{force}><saml:Issuer>{sp}</saml:Issuer><samlp:NameIDPolicy Format="{fmt}" AllowCreate="true"/>"#,
            now = instant(now_utc()),
            dest = esc(&self.idp_sso_url),
            acs = esc(&self.acs_url),
            force = if req.force_authn { r#" ForceAuthn="true""# } else { "" },
            sp = esc(&self.sp_entity_id),
            fmt = esc(&self.name_id_format),
        );
        if !req.classes.is_empty() {
            xml.push_str(r#"<samlp:RequestedAuthnContext Comparison="minimum">"#);
            for c in &req.classes {
                xml.push_str(&format!("<saml:AuthnContextClassRef>{}</saml:AuthnContextClassRef>", esc(c)));
            }
            xml.push_str("</samlp:RequestedAuthnContext>");
        }
        xml.push_str("</samlp:AuthnRequest>");
        let mut z = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        z.write_all(xml.as_bytes()).map_err(|e| IdprError::Provider(e.to_string()))?;
        let deflated = z.finish().map_err(|e| IdprError::Provider(e.to_string()))?;
        let mut u = reqwest_free_url(&self.idp_sso_url)?;
        u.push(if self.idp_sso_url.contains('?') { '&' } else { '?' });
        let mut q = format!("SAMLRequest={}", form_encode(&base64::engine::general_purpose::STANDARD.encode(deflated)));
        if let Some(r) = relay_state {
            q.push_str("&RelayState=");
            q.push_str(&form_encode(r));
        }
        if self.sign_requests {
            let (alg, sig) = self.sign_query(&q)?;
            q = format!("{}&Signature={}", query_with(&q, &alg), form_encode(&sig));
        }
        u.push_str(&q);
        Ok(AuthnStart { url: u, request_id: id, xml })
    }

    /// CONSUME A RESPONSE (the HTTP-POST form's `SAMLResponse`, base64) →
    /// the verified identity. `request_id`: the request this SP sent (none:
    /// an IdP-initiated response, refused unless `allow_unsolicited`).
    pub fn consume(&self, saml_response_b64: &str, request_id: Option<&str>, allow_unsolicited: bool, now: OffsetDateTime) -> Result<SamlIdentity> {
        self.validate()?;
        let compact: String = saml_response_b64.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() > MAX_RESPONSE * 4 / 3 + 4 {
            return Err(IdprError::Malformed("the SAML response is too large".into()));
        }
        let bytes = base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()).map_err(|_| IdprError::Malformed("the SAML response is not base64".into()))?;
        let xml = String::from_utf8(bytes).map_err(|_| IdprError::Malformed("the SAML response is not UTF-8".into()))?;
        self.consume_xml(&xml, request_id, allow_unsolicited, now)
    }

    /// CONSUME A RESPONSE given as XML.
    pub fn consume_xml(&self, xml: &str, request_id: Option<&str>, allow_unsolicited: bool, now: OffsetDateTime) -> Result<SamlIdentity> {
        if xml.len() > MAX_RESPONSE {
            return Err(IdprError::Malformed("the SAML response is too large".into()));
        }
        if xml.contains("<!DOCTYPE") || xml.contains("<!ENTITY") {
            return Err(IdprError::Malformed("the SAML response carries a DTD — refused".into()));
        }
        let doc = parse_xml(xml)?;
        let root = doc.document_element().ok_or_else(|| IdprError::Malformed("an empty document".into()))?;
        if !doc.element(root).is_some_and(|e| e.name.matches(Some(NS_PROTOCOL), "Response")) {
            return Err(IdprError::Malformed("the document is no samlp:Response".into()));
        }
        if !all_elements(&doc, NS_ASSERTION, "EncryptedAssertion").is_empty() {
            if self.sp_key_file.is_none() {
                return Err(IdprError::Config("saml: an encrypted assertion needs AO's key (sp_key_file) — or configure the provider to sign, not encrypt, the assertion".into()));
            }
            let plain = self.decrypt_assertion(xml)?;
            let id = self.consume_xml(&plain, request_id, allow_unsolicited, now)?;
            // the Response's signature covered the cipher text: the assertion must be signed itself
            if id.signed != "assertion" {
                return Err(IdprError::BadSignature);
            }
            return Ok(SamlIdentity { signed: "assertion (encrypted)".into(), ..id });
        }
        // the status
        let status = child(&doc, root, NS_PROTOCOL, "Status").and_then(|s| child(&doc, s, NS_PROTOCOL, "StatusCode")).and_then(|c| attr(&doc, c, "Value"));
        if status.as_deref() != Some(STATUS_SUCCESS) {
            return Err(IdprError::Provider(format!("the provider answered {}", status.unwrap_or_else(|| "no status".into()))));
        }
        // exactly one assertion, a child of the Response
        let assertions = all_elements(&doc, NS_ASSERTION, "Assertion");
        let [assertion] = assertions.as_slice() else {
            return Err(IdprError::Malformed(format!("{} assertions — exactly one is accepted", assertions.len())));
        };
        let assertion = *assertion;
        if doc.parent(assertion) != Some(root) {
            return Err(IdprError::Malformed("the assertion is not a child of the response".into()));
        }
        // THE SIGNATURE: the assertion idpr reads must be covered by a valid signature
        // the SAML ID attribute is among bergshamra's defaults (ID, Id, id)
        let ctx = DsigContext::new(self.keys()?);
        let results = bergshamra::dsig::verify::verify_all_document(&ctx, &doc).map_err(|e| match e {
            bergshamra::Error::MissingElement(_) => IdprError::BadSignature,
            e => IdprError::Malformed(format!("the signature: {e}")),
        })?;
        let mut covered_by = None;
        let mut reasons = Vec::new();
        for r in &results {
            match r {
                VerifyResult::Valid { references, signature_node, .. } if r.all_reference_digests_verified() => {
                    // the signature must sit in the element it signs (enveloped), and that element be the assertion or the response holding it
                    let signs = references.iter().filter_map(|x| x.resolved_node).find(|n| *n == assertion || *n == root);
                    if let Some(n) = signs {
                        if doc.parent(*signature_node) == Some(n) && within(&doc, assertion, n) {
                            covered_by = Some(if n == assertion { "assertion" } else { "response" });
                            if n == assertion {
                                break;
                            }
                        }
                    }
                }
                VerifyResult::Invalid { reason } => reasons.push(reason.clone()),
                _ => {}
            }
        }
        let Some(signed) = covered_by else {
            let _ = reasons;
            return Err(IdprError::BadSignature);
        };
        // the response's own words
        let resp_issuer = text(&doc, child(&doc, root, NS_ASSERTION, "Issuer"));
        if let Some(i) = &resp_issuer {
            if i != &self.idp_entity_id {
                return Err(IdprError::WrongIssuer { got: i.clone(), want: self.idp_entity_id.clone() });
            }
        }
        if let Some(d) = attr(&doc, root, "Destination") {
            if d != self.acs_url {
                return Err(IdprError::Claim(format!("Destination: the response is for {d}, not this service provider")));
            }
        }
        let in_response_to = attr(&doc, root, "InResponseTo");
        match (request_id, in_response_to.as_deref()) {
            (Some(want), Some(got)) if want == got => {}
            (Some(_), Some(_)) => return Err(IdprError::Claim("InResponseTo: the response answers another request".into())),
            (Some(_), None) => return Err(IdprError::Claim("InResponseTo: the response answers no request of this service provider".into())),
            (None, Some(_)) => return Err(IdprError::Claim("InResponseTo: a response to a request this service provider does not know".into())),
            (None, None) if !allow_unsolicited => return Err(IdprError::Claim("an unsolicited (IdP-initiated) response is not accepted".into())),
            (None, None) => {}
        }
        // the assertion
        let a_issuer = text(&doc, child(&doc, assertion, NS_ASSERTION, "Issuer")).ok_or_else(|| IdprError::Claim("the assertion has no Issuer".into()))?;
        if a_issuer != self.idp_entity_id {
            return Err(IdprError::WrongIssuer { got: a_issuer, want: self.idp_entity_id.clone() });
        }
        let assertion_id = attr(&doc, assertion, "ID").unwrap_or_default();
        let skew = time::Duration::seconds(SKEW_SECS);
        if let Some(c) = child(&doc, assertion, NS_ASSERTION, "Conditions") {
            if let Some(nb) = attr(&doc, c, "NotBefore") {
                if now + skew < parse_instant(&nb)? {
                    return Err(IdprError::Time("the assertion is not yet valid (NotBefore)".into()));
                }
            }
            if let Some(na) = attr(&doc, c, "NotOnOrAfter") {
                if now - skew >= parse_instant(&na)? {
                    return Err(IdprError::Time("the assertion has expired (NotOnOrAfter)".into()));
                }
            }
            let restrictions = children(&doc, c, NS_ASSERTION, "AudienceRestriction");
            for r in &restrictions {
                let auds: Vec<String> = children(&doc, *r, NS_ASSERTION, "Audience").into_iter().filter_map(|a| text(&doc, Some(a))).collect();
                if !auds.iter().any(|a| a == &self.sp_entity_id) {
                    return Err(IdprError::WrongAudience { want: self.sp_entity_id.clone() });
                }
            }
            if restrictions.is_empty() {
                return Err(IdprError::WrongAudience { want: self.sp_entity_id.clone() });
            }
        } else {
            return Err(IdprError::Claim("the assertion has no Conditions (no audience, no time window)".into()));
        }
        // the subject and its bearer confirmation
        let subject = child(&doc, assertion, NS_ASSERTION, "Subject").ok_or_else(|| IdprError::Claim("the assertion has no Subject".into()))?;
        let name_id_node = child(&doc, subject, NS_ASSERTION, "NameID");
        let name_id = text(&doc, name_id_node).ok_or_else(|| IdprError::Claim("NameID: missing".into()))?;
        let name_id_format = name_id_node.and_then(|n| attr(&doc, n, "Format"));
        let mut confirmed = false;
        for sc in children(&doc, subject, NS_ASSERTION, "SubjectConfirmation") {
            if attr(&doc, sc, "Method").as_deref() != Some(BEARER) {
                continue;
            }
            let Some(d) = child(&doc, sc, NS_ASSERTION, "SubjectConfirmationData") else { continue };
            if attr(&doc, d, "Recipient").as_deref() != Some(self.acs_url.as_str()) {
                continue;
            }
            match attr(&doc, d, "NotOnOrAfter") {
                Some(na) if now - skew < parse_instant(&na)? => {}
                _ => continue,
            }
            if let Some(irt) = attr(&doc, d, "InResponseTo") {
                if request_id.is_some_and(|r| r != irt) {
                    continue;
                }
            }
            confirmed = true;
            break;
        }
        if !confirmed {
            return Err(IdprError::Claim("no bearer SubjectConfirmation for this service provider's address within its time".into()));
        }
        // the authentication
        let authn = child(&doc, assertion, NS_ASSERTION, "AuthnStatement").ok_or_else(|| IdprError::Claim("the assertion has no AuthnStatement".into()))?;
        let auth_instant = attr(&doc, authn, "AuthnInstant").map(|s| parse_instant(&s)).transpose()?;
        let session_index = attr(&doc, authn, "SessionIndex");
        if let Some(sna) = attr(&doc, authn, "SessionNotOnOrAfter") {
            if now - skew >= parse_instant(&sna)? {
                return Err(IdprError::Time("the provider's session has ended (SessionNotOnOrAfter)".into()));
            }
        }
        let class = child(&doc, authn, NS_ASSERTION, "AuthnContext").and_then(|c| text(&doc, child(&doc, c, NS_ASSERTION, "AuthnContextClassRef")));
        // the attributes
        let mut attributes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for st in children(&doc, assertion, NS_ASSERTION, "AttributeStatement") {
            for a in children(&doc, st, NS_ASSERTION, "Attribute") {
                let values: Vec<String> = children(&doc, a, NS_ASSERTION, "AttributeValue").into_iter().filter_map(|v| text(&doc, Some(v))).collect();
                for key in [attr(&doc, a, "Name"), attr(&doc, a, "FriendlyName")].into_iter().flatten() {
                    attributes.entry(key).or_default().extend(values.iter().cloned());
                }
            }
        }
        Ok(SamlIdentity { issuer: self.idp_entity_id.clone(), name_id, name_id_format, session_index, auth_instant, class, attributes, assertion_id, signed: signed.to_string() })
    }

    /// THE SP METADATA the provider imports.
    pub fn metadata(&self) -> String {
        // AO's certificate, for signing and encryption, when configured
        let keys = self
            .sp_cert_file
            .as_ref()
            .and_then(|f| std::fs::read_to_string(f).ok())
            .and_then(|p| p.split("-----BEGIN CERTIFICATE-----").nth(1).and_then(|b| b.split("-----END CERTIFICATE-----").next()).map(|b| b.chars().filter(|c| !c.is_whitespace()).collect::<String>()))
            .map(|c| {
                ["signing", "encryption"]
                    .iter()
                    .map(|u| format!("\n    <md:KeyDescriptor use=\"{u}\"><ds:KeyInfo xmlns:ds=\"{NS_DSIG}\"><ds:X509Data><ds:X509Certificate>{c}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>"))
                    .collect::<String>()
            })
            .unwrap_or_default();
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="{NS_METADATA}" entityID="{sp}">
  <md:SPSSODescriptor AuthnRequestsSigned="{signed}" WantAssertionsSigned="true" protocolSupportEnumeration="{NS_PROTOCOL}">{keys}
    <md:NameIDFormat>{fmt}</md:NameIDFormat>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="{acs}" index="0" isDefault="true"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
"#,
            sp = esc(&self.sp_entity_id),
            fmt = esc(&self.name_id_format),
            acs = esc(&self.acs_url),
            signed = self.sign_requests,
        )
    }
}

/// The provider's entity id, its SSO address and its signing certificates
/// (PEM) from its metadata — what `idpr-saml` needs to be configured.
pub fn read_idp_metadata(xml: &str) -> Result<(String, String, Vec<String>)> {
    let doc = parse_xml(xml)?;
    let root = doc.document_element().ok_or_else(|| IdprError::Malformed("empty metadata".into()))?;
    let entity = attr(&doc, root, "entityID").ok_or_else(|| IdprError::Malformed("the metadata names no entityID".into()))?;
    let idp = all_elements(&doc, NS_METADATA, "IDPSSODescriptor").into_iter().next().ok_or_else(|| IdprError::Malformed("no IDPSSODescriptor".into()))?;
    let sso = children(&doc, idp, NS_METADATA, "SingleSignOnService")
        .into_iter()
        .find(|s| attr(&doc, *s, "Binding").as_deref() == Some("urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"))
        .and_then(|s| attr(&doc, s, "Location"))
        .ok_or_else(|| IdprError::Malformed("no HTTP-Redirect SingleSignOnService".into()))?;
    let mut certs = Vec::new();
    for kd in children(&doc, idp, NS_METADATA, "KeyDescriptor") {
        if attr(&doc, kd, "use").is_some_and(|u| u != "signing") {
            continue;
        }
        for c in doc.get_elements_by_tag_name_ns(NS_DSIG, "X509Certificate").into_iter().filter(|c| within(&doc, *c, kd)) {
            if let Some(b) = text(&doc, Some(c)) {
                let b: String = b.chars().filter(|c| !c.is_whitespace()).collect();
                let lines: Vec<String> = b.as_bytes().chunks(64).map(|l| String::from_utf8_lossy(l).into_owned()).collect();
                certs.push(format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", lines.join("\n")));
            }
        }
    }
    if certs.is_empty() {
        return Err(IdprError::Malformed("the metadata names no signing certificate".into()));
    }
    Ok((entity, sso, certs))
}

fn reqwest_free_url(u: &str) -> Result<String> {
    if u.contains('#') {
        return Err(IdprError::Config(format!("saml: {u}: an address with a fragment")));
    }
    Ok(u.to_string())
}

fn form_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => o.push(b as char),
            _ => o.push_str(&format!("%{b:02X}")),
        }
    }
    o
}

/// WHAT A VERIFIED ASSERTION SAYS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SamlIdentity {
    pub issuer: String,
    pub name_id: String,
    pub name_id_format: Option<String>,
    pub session_index: Option<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub auth_instant: Option<OffsetDateTime>,
    /// the AuthnContextClassRef
    pub class: Option<String>,
    pub attributes: BTreeMap<String, Vec<String>>,
    /// for the replay check
    pub assertion_id: String,
    /// what the valid signature covered: `assertion` or `response`
    pub signed: String,
}

impl SamlIdentity {
    /// idpr's raw identity: subject = NameID, the attributes as claims
    /// (one value: a string, several: a list), `acr`, `auth_time`, `sid`.
    pub fn raw(&self) -> RawIdentity {
        let mut c = Map::new();
        for (k, v) in &self.attributes {
            c.insert(k.clone(), if v.len() == 1 { json!(v[0]) } else { json!(v) });
        }
        c.insert("name_id".into(), json!(self.name_id));
        if let Some(cl) = &self.class {
            c.insert("acr".into(), json!(cl));
        }
        if let Some(t) = self.auth_instant {
            c.insert("auth_time".into(), json!(t.unix_timestamp()));
        }
        if let Some(s) = &self.session_index {
            c.insert("sid".into(), json!(s));
        }
        RawIdentity { issuer: self.issuer.clone(), subject: self.name_id.clone(), claims: Value::Object(c) }
    }
}

/// A REPLAY GUARD: an assertion id is consumed once, kept until its time
/// window has passed (a file of `id expiry` lines, 0600). One at a time over
/// all processes; a list that cannot be read or written refuses the
/// assertion, for nobody could say then that it is new.
pub fn consume_once(file: &Path, assertion_id: &str, keep_secs: i64) -> Result<()> {
    if assertion_id.is_empty() {
        return Err(IdprError::Claim("the assertion has no ID".into()));
    }
    let err = |e: std::io::Error| IdprError::Config(format!("{}: {e} — the assertion is refused, for its use before cannot be excluded", file.display()));
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d).map_err(err)?;
    }
    let _one = fndn_prim::durable::StoreLock::exclusive(file).map_err(err)?;
    let now = now_utc().unix_timestamp();
    let text = match std::fs::read_to_string(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        r => r.map_err(err)?,
    };
    // a line without a readable end stays: only one that is past goes
    let mut keep: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).filter(|l| l.split_once(' ').and_then(|(_, t)| t.trim().parse::<i64>().ok()).is_none_or(|t| t > now)).collect();
    if keep.iter().any(|l| l.split(' ').next() == Some(assertion_id)) {
        return Err(IdprError::Claim("the assertion was used before (a replay)".into()));
    }
    let own = format!("{assertion_id} {}", now + keep_secs);
    keep.push(&own);
    // the lock is held: the name beside it is this writer's alone
    let tmp = file.with_extension("tmp");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = std::fs::remove_file(&tmp);
        let mut f = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&tmp).map_err(err)?;
        f.write_all(format!("{}\n", keep.join("\n")).as_bytes()).and_then(|()| f.sync_all()).map_err(err)?;
    }
    std::fs::rename(&tmp, file).map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> SpConfig {
        SpConfig {
            sp_entity_id: "https://ao.example/saml".into(),
            acs_url: "https://ao.example/saml/acs".into(),
            idp_entity_id: "https://idp.example/realms/ao".into(),
            idp_sso_url: "https://idp.example/realms/ao/protocol/saml".into(),
            idp_cert_files: vec!["/nonexistent.pem".into()],
            name_id_format: default_name_id_format(),
            idp_cert_pems: Vec::new(),
            sp_key_file: None,
            sp_cert_file: None,
            sign_requests: false,
            allow_cbc_encryption: false,
        }
    }

    #[test]
    fn the_request_inflates_back_to_its_xml() {
        let r = cfg().authn_request(&Requested { classes: vec!["urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard".into()], force_authn: true }, Some("st&1")).unwrap();
        assert!(r.url.starts_with("https://idp.example/realms/ao/protocol/saml?SAMLRequest="));
        assert!(r.url.ends_with("&RelayState=st%261"));
        let q = r.url.split("SAMLRequest=").nth(1).unwrap().split('&').next().unwrap();
        let dec: String = {
            let mut o = Vec::new();
            let b = q.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%' {
                    o.push(u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap(), 16).unwrap());
                    i += 3;
                } else {
                    o.push(b[i]);
                    i += 1;
                }
            }
            String::from_utf8(o).unwrap()
        };
        let raw = base64::engine::general_purpose::STANDARD.decode(dec).unwrap();
        let mut x = String::new();
        std::io::Read::read_to_string(&mut flate2::read::DeflateDecoder::new(&raw[..]), &mut x).unwrap();
        assert_eq!(x, r.xml);
        assert!(x.contains(&format!("ID=\"{}\"", r.request_id)) && x.contains("ForceAuthn=\"true\"") && x.contains("Comparison=\"minimum\"") && x.contains(":Smartcard</saml:AuthnContextClassRef>"));
    }

    #[test]
    fn plain_http_only_to_the_loopback() {
        let mut c = cfg();
        c.acs_url = "http://ao.example/acs".into();
        assert!(c.validate().is_err());
        c.acs_url = "http://127.0.0.1:8975/saml/acs".into();
        assert!(c.validate().is_ok());
        c.idp_cert_files.clear();
        assert!(c.validate().is_err());
    }

    #[test]
    fn a_dtd_is_refused_before_anything() {
        let e = cfg().consume_xml("<!DOCTYPE x [<!ENTITY a \"b\">]><x/>", None, false, now_utc()).unwrap_err();
        assert!(e.to_string().contains("DTD"), "{e}");
    }

    #[test]
    fn the_classes_of_a_level() {
        let t = idpr_core::profile::saml().assurance.acr;
        let c = classes_for(&t, AssuranceLevel::Aal3);
        assert!(c.iter().all(|x| x.starts_with("urn:oasis:")) && c.iter().any(|x| x.ends_with(":Smartcard")));
    }

    #[test]
    fn the_replay_guard() {
        let d = std::env::temp_dir().join(format!("idpr-saml-{}", std::process::id()));
        let f = d.join("seen");
        consume_once(&f, "_a1", 600).unwrap();
        assert!(consume_once(&f, "_a1", 600).is_err());
        consume_once(&f, "_a2", 600).unwrap();
        // many at once: one of them uses it
        let won = std::thread::scope(|s| {
            let all: Vec<_> = (0..16).map(|_| s.spawn(|| consume_once(&f, "_race", 600).is_ok())).collect();
            all.into_iter().map(|h| h.join().unwrap()).filter(|w| *w).count()
        });
        assert_eq!(won, 1);
        assert!(consume_once(&f, "_a1", 600).is_err(), "the others stay on the list");
        // a list that cannot be read is no empty list
        std::fs::remove_file(&f).unwrap();
        std::fs::create_dir(&f).unwrap();
        assert!(consume_once(&f, "_new", 600).unwrap_err().to_string().contains("refused"));
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn metadata_names_the_acs() {
        let m = cfg().metadata();
        assert!(m.contains(r#"entityID="https://ao.example/saml""#) && m.contains(r#"Location="https://ao.example/saml/acs""#) && m.contains("WantAssertionsSigned=\"true\""));
    }
}
