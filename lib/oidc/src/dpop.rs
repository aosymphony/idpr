//! DPoP (RFC 9449): proof of possession for access and refresh tokens.
//!
//! The service's side ([`DpopVerifier::verify`]):
//! - the proof is a JWT with `typ` `dpop+jwt`, an asymmetric algorithm on
//!   the allowlist (never `none`, never HMAC), and the PUBLIC key it was
//!   signed with in its header (`jwk`; a private part refuses it);
//! - the signature verifies with that key; `jti` present (at most 256
//!   characters); `htm` the request's method; `htu` the request's address
//!   without query and fragment (scheme and host compared without case,
//!   the default port dropped); `iat` within 5 minutes back and 60 s ahead;
//! - `ath` the SHA-256 of the access token (base64url), when a token is
//!   presented with it; `nonce` the server's, when it asked one;
//! - a proof is used once: its `jti` with its key's thumbprint is held for
//!   the window ([`ReplayGuard`]);
//! - the result is the key's thumbprint (RFC 7638, SHA-256): the token's
//!   `cnf.jkt` must be it ([`check_binding`]).
//!
//! The client's side ([`DpopKey`]): an ephemeral P-256 key (ES256), its
//! proofs for the token endpoint and for the resource; the key is kept
//! with the login (0600) — the provider binds the tokens to it.

use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine;
use idpr_core::{IdprError, Result};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use ring::rand::SystemRandom;
use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
use serde_json::{json, Map, Value};
use sha2::Digest;

/// The header `typ` of a proof.
pub const DPOP_TYP: &str = "dpop+jwt";

/// The algorithms a proof may be signed with by default.
pub const DPOP_ALGORITHMS: &[Algorithm] = &[Algorithm::ES256, Algorithm::PS256, Algorithm::EdDSA, Algorithm::RS256];

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn refused(m: impl Into<String>) -> IdprError {
    IdprError::DpopProof(m.into())
}

/// `ath`: the access token's SHA-256, base64url (RFC 9449 §4.2).
pub fn ath(access_token: &str) -> String {
    b64(&sha2::Sha256::digest(access_token.as_bytes()))
}

/// THE THUMBPRINT of a public key (RFC 7638, SHA-256, base64url): the
/// required members in lexicographic order, no whitespace.
pub fn jwk_thumbprint(jwk: &Value) -> Result<String> {
    let kty = jwk.get("kty").and_then(Value::as_str).ok_or_else(|| refused("the key names no kty"))?;
    let members: &[&str] = match kty {
        "EC" => &["crv", "kty", "x", "y"],
        "RSA" => &["e", "kty", "n"],
        "OKP" => &["crv", "kty", "x"],
        o => return Err(refused(format!("the key type {o} is not EC, RSA or OKP"))),
    };
    let mut parts = Vec::new();
    for m in members {
        let v = jwk.get(*m).and_then(Value::as_str).ok_or_else(|| refused(format!("the key lacks {m}")))?;
        parts.push(format!("{}:{}", serde_json::to_string(m).unwrap_or_default(), serde_json::to_string(v).unwrap_or_default()));
    }
    Ok(b64(&sha2::Sha256::digest(format!("{{{}}}", parts.join(",")).as_bytes())))
}

/// `htu` as compared: scheme and host lower case, the default port dropped,
/// no query, no fragment (RFC 9449 §4.3, RFC 3986 §6.2.3).
pub fn htu_normalize(url: &str) -> Result<String> {
    let u = reqwest::Url::parse(url).map_err(|e| refused(format!("htu {url}: {e}")))?;
    let host = u.host_str().ok_or_else(|| refused(format!("htu {url}: no host")))?.to_ascii_lowercase();
    let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
    Ok(format!("{}://{host}{port}{}", u.scheme().to_ascii_lowercase(), u.path()))
}

/// The proofs seen: `jti` + key thumbprint, for the window.
pub struct ReplayGuard {
    seen: Mutex<HashMap<String, i64>>,
    /// how long a proof is remembered (≥ the accepted age of `iat`)
    pub window_secs: i64,
    pub max_entries: usize,
}

impl Default for ReplayGuard {
    fn default() -> Self {
        ReplayGuard { seen: Mutex::new(HashMap::new()), window_secs: 400, max_entries: 100_000 }
    }
}

impl ReplayGuard {
    /// `true` the first time a key is seen within the window.
    pub fn first_use(&self, key: &str, now: i64) -> bool {
        let Ok(mut s) = self.seen.lock() else { return false };
        if s.len() >= self.max_entries {
            s.retain(|_, t| *t + self.window_secs > now);
            if s.len() >= self.max_entries {
                // full of live proofs: refuse rather than forget (a flood ends at the window)
                return false;
            }
        }
        match s.get(key) {
            Some(t) if *t + self.window_secs > now => false,
            _ => {
                s.insert(key.to_string(), now);
                true
            }
        }
    }
}

/// The request a proof must prove.
#[derive(Debug, Clone, Default)]
pub struct ProofRequest<'a> {
    /// the HTTP method (`GET`, `POST` …)
    pub method: &'a str,
    /// the request's address as the client called it (the service's public address)
    pub url: &'a str,
    /// the access token presented with the proof (its `ath` is checked)
    pub access_token: Option<&'a str>,
    /// the nonce the server asked for (none: no nonce required)
    pub nonce: Option<&'a str>,
}

/// THE SERVICE'S CHECK of DPoP proofs.
pub struct DpopVerifier {
    pub algorithms: Vec<Algorithm>,
    /// how old `iat` may be (seconds)
    pub max_age_secs: i64,
    /// how far ahead `iat` may be (seconds)
    pub ahead_secs: i64,
    pub replay: ReplayGuard,
}

impl Default for DpopVerifier {
    fn default() -> Self {
        DpopVerifier { algorithms: DPOP_ALGORITHMS.to_vec(), max_age_secs: 300, ahead_secs: 60, replay: ReplayGuard::default() }
    }
}

impl DpopVerifier {
    /// The algorithms as the `WWW-Authenticate: DPoP algs="…"` names them.
    pub fn algs(&self) -> String {
        self.algorithms.iter().map(|a| format!("{a:?}")).collect::<Vec<_>>().join(" ")
    }

    /// CHECK A PROOF for a request → the thumbprint of its key.
    pub fn verify(&self, proof: &str, req: &ProofRequest<'_>) -> Result<String> {
        let (alg, _, head) = crate::rules::header(proof).map_err(|e| refused(format!("the proof: {e}")))?;
        if head.get("typ").and_then(Value::as_str).map(str::to_ascii_lowercase).as_deref() != Some(DPOP_TYP) {
            return Err(refused("the proof's typ is not dpop+jwt"));
        }
        let Some(algorithm) = self.algorithms.iter().find(|a| format!("{a:?}") == alg).copied() else {
            return Err(refused(format!("the proof is signed with {alg} — not on the allowlist")));
        };
        let jwk_v = head.get("jwk").ok_or_else(|| refused("the proof's header carries no jwk"))?;
        if ["d", "p", "q", "dp", "dq", "qi", "k", "oth"].iter().any(|k| jwk_v.get(*k).is_some()) {
            return Err(refused("the proof's jwk carries a private key"));
        }
        let jkt = jwk_thumbprint(jwk_v)?;
        let jwk: Jwk = serde_json::from_value(jwk_v.clone()).map_err(|e| refused(format!("the proof's jwk: {e}")))?;
        let key = DecodingKey::from_jwk(&jwk).map_err(|e| refused(format!("the proof's jwk: {e}")))?;
        let mut v = Validation::new(algorithm);
        v.validate_exp = false;
        v.validate_nbf = false;
        v.validate_aud = false;
        v.set_required_spec_claims::<&str>(&[]);
        let c = jsonwebtoken::decode::<Value>(proof, &key, &v).map_err(|e| refused(format!("the proof does not verify: {e}")))?.claims;
        let s = |k: &str| c.get(k).and_then(Value::as_str);
        let jti = s("jti").filter(|j| !j.is_empty() && j.len() <= 256).ok_or_else(|| refused("the proof's jti is missing or too long"))?;
        if s("htm") != Some(req.method) {
            return Err(refused(format!("htm: the proof is for {}, the request is {}", s("htm").unwrap_or("-"), req.method)));
        }
        let htu = s("htu").ok_or_else(|| refused("the proof names no htu"))?;
        if htu_normalize(htu)? != htu_normalize(req.url)? {
            return Err(refused(format!("htu: the proof is for {htu}, not this address")));
        }
        let iat = c.get("iat").and_then(Value::as_i64).ok_or_else(|| refused("the proof names no iat"))?;
        let now = now_secs();
        if iat < now - self.max_age_secs || iat > now + self.ahead_secs {
            return Err(refused(format!("iat: the proof was made {} s from now — outside the window", iat - now)));
        }
        if let Some(at) = req.access_token {
            if s("ath") != Some(ath(at).as_str()) {
                return Err(refused("ath: the proof is not for this access token"));
            }
        }
        if let Some(n) = req.nonce {
            if s("nonce") != Some(n) {
                return Err(refused("nonce: the proof does not carry the server's nonce (use_dpop_nonce)"));
            }
        }
        if !self.replay.first_use(&format!("{jkt}:{jti}"), now) {
            return Err(refused("the proof was used before (replay)"));
        }
        Ok(jkt)
    }
}

/// The token's binding: `cnf.jkt` (RFC 9449 §6), if any.
pub fn bound_jkt(claims: &Value) -> Option<&str> {
    claims.get("cnf").and_then(|c| c.get("jkt")).and_then(Value::as_str)
}

/// THE BINDING: the token's `cnf.jkt` is the proof's key.
pub fn check_binding(claims: &Value, jkt: &str) -> Result<()> {
    match bound_jkt(claims) {
        Some(j) if j == jkt => Ok(()),
        Some(_) => Err(refused("cnf.jkt: the token is bound to another key than the proof's")),
        None => Err(refused("the token is not DPoP-bound (no cnf.jkt) but was presented with the DPoP scheme")),
    }
}

/// THE CLIENT'S KEY: an ephemeral P-256 key and its proofs.
pub struct DpopKey {
    pkcs8: Vec<u8>,
    jwk: Value,
    jkt: String,
}

impl std::fmt::Debug for DpopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopKey").field("jkt", &self.jkt).finish()
    }
}

impl DpopKey {
    /// A new key.
    pub fn generate() -> Result<Self> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).map_err(|_| IdprError::Provider("no DPoP key could be made".into()))?;
        Self::from_pkcs8(doc.as_ref())
    }

    /// A kept key (PKCS#8 DER).
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der, &rng).map_err(|_| IdprError::Config("the kept DPoP key is no P-256 PKCS#8 key".into()))?;
        let pk = kp.public_key().as_ref();
        if pk.len() != 65 || pk[0] != 4 {
            return Err(IdprError::Config("the DPoP key's public half is not an uncompressed P-256 point".into()));
        }
        let jwk = json!({"kty": "EC", "crv": "P-256", "x": b64(&pk[1..33]), "y": b64(&pk[33..65])});
        let jkt = jwk_thumbprint(&jwk)?;
        Ok(DpopKey { pkcs8: der.to_vec(), jwk, jkt })
    }

    /// A kept key, base64url.
    pub fn from_kept(s: &str) -> Result<Self> {
        let der = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim()).map_err(|_| IdprError::Config("the kept DPoP key is not base64url".into()))?;
        Self::from_pkcs8(&der)
    }

    /// The key to keep (base64url PKCS#8) — a secret: kept 0600, never shown.
    pub fn to_kept(&self) -> String {
        b64(&self.pkcs8)
    }

    /// The thumbprint the provider binds the tokens to (`cnf.jkt`, `dpop_jkt`).
    pub fn jkt(&self) -> &str {
        &self.jkt
    }

    /// A PROOF for a request: `htm`, `htu` (no query, no fragment), `iat`,
    /// a fresh `jti`, `ath` for an access token, the server's `nonce`.
    pub fn proof(&self, method: &str, url: &str, access_token: Option<&str>, nonce: Option<&str>) -> Result<String> {
        let mut h = Header::new(Algorithm::ES256);
        h.typ = Some(DPOP_TYP.into());
        h.jwk = Some(serde_json::from_value(self.jwk.clone()).map_err(|e| IdprError::Config(format!("the DPoP key's jwk: {e}")))?);
        let mut c = Map::new();
        c.insert("jti".into(), Value::from(crate::login::random_token(18)?));
        c.insert("htm".into(), Value::from(method));
        c.insert("htu".into(), Value::from(htu_normalize(url)?));
        c.insert("iat".into(), Value::from(now_secs()));
        if let Some(t) = access_token {
            c.insert("ath".into(), Value::from(ath(t)));
        }
        if let Some(n) = nonce {
            c.insert("nonce".into(), Value::from(n));
        }
        jsonwebtoken::encode(&h, &Value::Object(c), &EncodingKey::from_ec_der(&self.pkcs8)).map_err(|e| IdprError::Provider(format!("the DPoP proof: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rfc7638_example_thumbprint() {
        // RFC 7638 §3.1
        let k = json!({"kty": "RSA", "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"});
        assert_eq!(jwk_thumbprint(&k).unwrap(), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    }

    #[test]
    fn htu_is_compared_without_query_case_or_default_port() {
        assert_eq!(htu_normalize("HTTPS://Api.Example:443/a/b?x=1#f").unwrap(), "https://api.example/a/b");
        assert_eq!(htu_normalize("http://127.0.0.1:8080/t").unwrap(), "http://127.0.0.1:8080/t");
        assert_ne!(htu_normalize("https://a.example/x").unwrap(), htu_normalize("https://a.example/y").unwrap());
    }

    #[test]
    fn a_proof_proves_its_request_once() {
        let k = DpopKey::generate().unwrap();
        let v = DpopVerifier::default();
        let p = k.proof("GET", "https://api.example/r?q=1", Some("tok"), None).unwrap();
        let req = ProofRequest { method: "GET", url: "https://api.example/r", access_token: Some("tok"), nonce: None };
        assert_eq!(v.verify(&p, &req).unwrap(), k.jkt());
        assert!(v.verify(&p, &req).unwrap_err().to_string().contains("replay"));
        let p = k.proof("GET", "https://api.example/r", Some("tok"), None).unwrap();
        assert!(v.verify(&p, &ProofRequest { method: "POST", ..req.clone() }).is_err(), "htm");
        assert!(v.verify(&p, &ProofRequest { url: "https://api.example/other", ..req.clone() }).is_err(), "htu");
        assert!(v.verify(&p, &ProofRequest { access_token: Some("other"), ..req.clone() }).is_err(), "ath");
        assert!(v.verify(&p, &ProofRequest { nonce: Some("n-1"), ..req.clone() }).is_err(), "nonce");
        // a kept key proves the same thumbprint
        let k2 = DpopKey::from_kept(&k.to_kept()).unwrap();
        assert_eq!(k2.jkt(), k.jkt());
        assert!(!format!("{k:?}").contains(&k.to_kept()));
    }

    #[test]
    fn the_binding_is_the_proofs_key() {
        let c = json!({"cnf": {"jkt": "abc"}});
        assert!(check_binding(&c, "abc").is_ok());
        assert!(check_binding(&c, "xyz").is_err());
        assert!(check_binding(&json!({}), "abc").is_err());
    }

    #[test]
    fn the_replay_guard_forgets_after_the_window_and_refuses_when_full() {
        let g = ReplayGuard { window_secs: 10, max_entries: 2, ..Default::default() };
        assert!(g.first_use("a", 100));
        assert!(!g.first_use("a", 105));
        assert!(g.first_use("a", 111));
        assert!(g.first_use("b", 111));
        assert!(!g.first_use("c", 112), "full of live proofs");
        assert!(g.first_use("c", 125), "the old ones expired");
    }
}
