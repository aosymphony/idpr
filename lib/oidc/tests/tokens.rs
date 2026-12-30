//! The token rules, positive and negative (design §4.2, test plan
//! "negative / security"): alg=none, HMAC keyed with the public key,
//! wrong issuer and audience, expired, the skew, an unknown-kid storm,
//! key rotation, a key the token brings along.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use idpr_core::{IdprError, Result};
use idpr_oidc::{JwksCache, JwksSource, KeySet, TokenValidator, ValidatorConfig};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

const ISS: &str = "https://kc.test/realms/ao";
const AUD: &str = "ao-fleet";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn jwk(kid: &str) -> Jwk {
    serde_json::from_str(&fixture(&format!("{kid}.jwk.json"))).unwrap()
}

fn enc(kid: &str) -> EncodingKey {
    let pem = fixture(&format!("{kid}.pem"));
    match kid {
        k if k.starts_with("rsa") => EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap(),
        k if k.starts_with("ec") => EncodingKey::from_ec_pem(pem.as_bytes()).unwrap(),
        _ => EncodingKey::from_ed_pem(pem.as_bytes()).unwrap(),
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn claims() -> Value {
    json!({"iss": ISS, "aud": AUD, "sub": "u-1", "preferred_username": "anna", "exp": now() + 300, "iat": now(), "auth_time": now()})
}

fn sign(alg: Algorithm, kid: &str, c: &Value) -> String {
    let mut h = Header::new(alg);
    h.kid = Some(kid.to_string());
    jsonwebtoken::encode(&h, c, &enc(kid)).unwrap()
}

fn b64(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A source that counts its fetches and can be switched or broken.
#[derive(Clone)]
struct Fake {
    keys: Arc<Mutex<Vec<Jwk>>>,
    count: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
}

impl Fake {
    fn new(kids: &[&str]) -> Self {
        Fake { keys: Arc::new(Mutex::new(kids.iter().map(|k| jwk(k)).collect())), count: Arc::default(), down: Arc::default() }
    }
}

#[async_trait]
impl JwksSource for Fake {
    async fn fetch(&self) -> Result<KeySet> {
        self.count.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(IdprError::Provider("down".into()));
        }
        Ok(KeySet { keys: JwkSet { keys: self.keys.lock().unwrap().clone() }, max_age: None })
    }
}

fn validator(src: &Fake) -> TokenValidator {
    TokenValidator::new(ValidatorConfig::new(ISS, &[AUD]).unwrap(), Arc::new(JwksCache::with_defaults(Box::new(src.clone()))))
}

fn all() -> (Fake, TokenValidator) {
    let f = Fake::new(&["rsa1", "ec1", "ed1"]);
    let v = validator(&f);
    (f, v)
}

#[tokio::test]
async fn the_allowed_algorithms_verify() {
    let (_, v) = all();
    for (alg, kid) in [(Algorithm::RS256, "rsa1"), (Algorithm::ES256, "ec1"), (Algorithm::EdDSA, "ed1")] {
        let raw = v.validate(&sign(alg, kid, &claims())).await.unwrap_or_else(|e| panic!("{alg:?}: {e}"));
        assert_eq!(raw.subject, "u-1");
        assert_eq!(raw.issuer, ISS);
    }
}

#[tokio::test]
async fn ps256_with_an_rsa_key_without_alg() {
    // a published RSA key without `alg` serves RS256 and PS256 alike
    let mut k = jwk("rsa1");
    k.common.key_algorithm = None;
    let f = Fake { keys: Arc::new(Mutex::new(vec![k])), count: Arc::default(), down: Arc::default() };
    assert!(validator(&f).validate(&sign(Algorithm::PS256, "rsa1", &claims())).await.is_ok());
}

#[tokio::test]
async fn alg_none_is_refused() {
    let (f, v) = all();
    let t = format!("{}.{}.", b64(br#"{"alg":"none","kid":"rsa1"}"#), b64(claims().to_string().as_bytes()));
    assert_eq!(v.validate(&t).await.unwrap_err(), IdprError::AlgorithmRefused("none".into()));
    let t = format!("{}.{}.", b64(br#"{"alg":"None"}"#), b64(claims().to_string().as_bytes()));
    assert!(matches!(v.validate(&t).await, Err(IdprError::AlgorithmRefused(_))));
    // refused before any key is fetched
    assert_eq!(f.count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn hmac_keyed_with_the_public_key_is_refused() {
    let (_, v) = all();
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some("rsa1".into());
    let t = jsonwebtoken::encode(&h, &claims(), &EncodingKey::from_secret(fixture("rsa1.pub.pem").as_bytes())).unwrap();
    assert_eq!(v.validate(&t).await.unwrap_err(), IdprError::AlgorithmRefused("HS256".into()));
    // the JWK's own modulus as the secret: the same
    let n = jwk("rsa1");
    let t = jsonwebtoken::encode(&h, &claims(), &EncodingKey::from_secret(serde_json::to_string(&n).unwrap().as_bytes())).unwrap();
    assert!(matches!(v.validate(&t).await, Err(IdprError::AlgorithmRefused(_))));
}

#[tokio::test]
async fn an_algorithm_off_the_list_is_refused() {
    let (_, v) = all();
    let t = sign(Algorithm::RS384, "rsa1", &claims());
    assert_eq!(v.validate(&t).await.unwrap_err(), IdprError::AlgorithmRefused("RS384".into()));
}

#[tokio::test]
async fn an_algorithm_that_does_not_fit_the_key_is_refused() {
    let (_, v) = all();
    // signed with the EC key but naming the RSA key's id
    let mut h = Header::new(Algorithm::ES256);
    h.kid = Some("rsa1".into());
    let t = jsonwebtoken::encode(&h, &claims(), &enc("ec1")).unwrap();
    assert!(matches!(v.validate(&t).await, Err(IdprError::AlgorithmRefused(_))));
}

#[tokio::test]
async fn the_issuer_must_match_exactly() {
    let (_, v) = all();
    for iss in ["https://evil.test/realms/ao", "https://kc.test/realms/ao/", "https://KC.test/realms/ao", "https://kc.test/realms/master"] {
        let mut c = claims();
        c["iss"] = json!(iss);
        assert!(matches!(v.validate(&sign(Algorithm::RS256, "rsa1", &c)).await, Err(IdprError::WrongIssuer { .. })), "{iss}");
    }
}

#[tokio::test]
async fn the_audience_must_be_ours() {
    let (_, v) = all();
    let mut c = claims();
    c["aud"] = json!("account");
    assert!(matches!(v.validate(&sign(Algorithm::RS256, "rsa1", &c)).await, Err(IdprError::WrongAudience { .. })));
    c["aud"] = json!(["account", AUD]);
    assert!(v.validate(&sign(Algorithm::RS256, "rsa1", &c)).await.is_ok());
    c.as_object_mut().unwrap().remove("aud");
    assert!(v.validate(&sign(Algorithm::RS256, "rsa1", &c)).await.is_err());
}

#[tokio::test]
async fn the_time_window_with_sixty_seconds_skew() {
    let (_, v) = all();
    let t = |f: &dyn Fn(&mut Value)| {
        let mut c = claims();
        f(&mut c);
        sign(Algorithm::RS256, "rsa1", &c)
    };
    // expired 2 minutes ago: refused; 30 s ago: inside the skew
    assert_eq!(v.validate(&t(&|c| c["exp"] = json!(now() - 120))).await.unwrap_err(), IdprError::Time("expired".into()));
    assert!(v.validate(&t(&|c| c["exp"] = json!(now() - 30))).await.is_ok());
    // not before: 2 minutes ahead refused, 30 s inside the skew
    assert!(matches!(v.validate(&t(&|c| c["nbf"] = json!(now() + 120))).await, Err(IdprError::Time(_))));
    assert!(v.validate(&t(&|c| c["nbf"] = json!(now() + 30))).await.is_ok());
    // issued in the future
    assert!(matches!(v.validate(&t(&|c| c["iat"] = json!(now() + 120))).await, Err(IdprError::Time(_))));
    // no exp at all
    assert!(matches!(v.validate(&t(&|c| { c.as_object_mut().unwrap().remove("exp"); })).await, Err(IdprError::Claim(_))));
    // an empty subject
    assert!(matches!(v.validate(&t(&|c| c["sub"] = json!(""))).await, Err(IdprError::Claim(_))));
}

#[tokio::test]
async fn a_tampered_payload_does_not_verify() {
    let (_, v) = all();
    let t = sign(Algorithm::RS256, "rsa1", &claims());
    let mut parts: Vec<String> = t.split('.').map(str::to_string).collect();
    let mut c = claims();
    c["preferred_username"] = json!("admin");
    parts[1] = b64(c.to_string().as_bytes());
    assert_eq!(v.validate(&parts.join(".")).await.unwrap_err(), IdprError::BadSignature);
}

#[tokio::test]
async fn a_key_the_token_brings_along_is_never_used() {
    let (_, v) = all();
    // signed with rsa2 (not published), the header carrying rsa2's public key as `jwk` and naming rsa1
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    h.jwk = Some(jwk("rsa2"));
    h.jku = Some("https://evil.test/certs".into());
    let t = jsonwebtoken::encode(&h, &claims(), &enc("rsa2")).unwrap();
    assert_eq!(v.validate(&t).await.unwrap_err(), IdprError::BadSignature);
}

#[tokio::test]
async fn critical_extensions_are_refused() {
    let (_, v) = all();
    let good = sign(Algorithm::RS256, "rsa1", &claims());
    let body = good.split('.').nth(1).unwrap();
    let t = format!("{}.{body}.AAAA", b64(br#"{"alg":"RS256","kid":"rsa1","crit":["exp"]}"#));
    assert!(matches!(v.validate(&t).await, Err(IdprError::Malformed(_))));
}

#[tokio::test(start_paused = true)]
async fn an_unknown_kid_storm_costs_one_fetch() {
    let (f, v) = all();
    // the first token fetches the keys
    v.validate(&sign(Algorithm::RS256, "rsa1", &claims())).await.unwrap();
    assert_eq!(f.count.load(Ordering::SeqCst), 1);
    // a storm of made-up key ids right after: no fetch at all (the keys are as fresh as can be)
    let mut h = Header::new(Algorithm::RS256);
    for i in 0..200 {
        h.kid = Some(format!("storm-{i}"));
        let t = jsonwebtoken::encode(&h, &claims(), &enc("rsa1")).unwrap();
        assert!(matches!(v.validate(&t).await, Err(IdprError::UnknownKey(_))));
    }
    assert_eq!(f.count.load(Ordering::SeqCst), 1);
    // after the minimum refresh interval: one unknown id refreshes once, the rest of the storm does not
    tokio::time::advance(Duration::from_secs(31)).await;
    for i in 0..200 {
        h.kid = Some(format!("storm2-{i}"));
        let t = jsonwebtoken::encode(&h, &claims(), &enc("rsa1")).unwrap();
        assert!(v.validate(&t).await.is_err());
    }
    assert_eq!(f.count.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn a_concurrent_storm_costs_one_fetch() {
    let f = Fake::new(&["rsa1"]);
    let v = Arc::new(validator(&f));
    let mut tasks = Vec::new();
    for i in 0..64 {
        let v = v.clone();
        tasks.push(tokio::spawn(async move {
            let mut h = Header::new(Algorithm::RS256);
            h.kid = Some(format!("c-{i}"));
            v.validate(&jsonwebtoken::encode(&h, &claims(), &enc("rsa1")).unwrap()).await
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap().is_err());
    }
    assert_eq!(f.count.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn a_rotated_key_is_found_after_one_refresh() {
    let f = Fake::new(&["rsa1"]);
    let v = validator(&f);
    v.validate(&sign(Algorithm::RS256, "rsa1", &claims())).await.unwrap();
    // the provider rotates: rsa2 is published
    f.keys.lock().unwrap().push(jwk("rsa2"));
    let t2 = sign(Algorithm::RS256, "rsa2", &claims());
    // within the minimum interval: refused, no fetch
    assert!(matches!(v.validate(&t2).await, Err(IdprError::UnknownKey(_))));
    assert_eq!(f.count.load(Ordering::SeqCst), 1);
    tokio::time::advance(Duration::from_secs(30)).await;
    assert!(v.validate(&t2).await.is_ok());
    assert_eq!(f.count.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn stale_keys_serve_while_the_provider_is_down() {
    let f = Fake::new(&["rsa1"]);
    let v = validator(&f);
    v.validate(&sign(Algorithm::RS256, "rsa1", &claims())).await.unwrap();
    f.down.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(600)).await;
    assert!(v.validate(&sign(Algorithm::RS256, "rsa1", &claims())).await.is_ok());
    assert_eq!(f.count.load(Ordering::SeqCst), 2);
}

/// … but not without an end: a day after the last answer they are gone, and
/// a provider that is away is not asked by every token.
#[tokio::test(start_paused = true)]
async fn stale_keys_end_and_a_provider_that_is_away_is_not_asked_by_every_token() {
    let f = Fake::new(&["rsa1"]);
    let v = validator(&f);
    v.validate(&sign(Algorithm::RS256, "rsa1", &claims())).await.unwrap();
    f.down.store(true, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(86_401)).await;
    let before = f.count.load(Ordering::SeqCst);
    for _ in 0..20 {
        assert!(matches!(v.validate(&sign(Algorithm::RS256, "rsa1", &claims())).await, Err(IdprError::Provider(_))));
    }
    assert_eq!(f.count.load(Ordering::SeqCst), before + 1);
    f.down.store(false, Ordering::SeqCst);
    tokio::time::advance(Duration::from_secs(5)).await;
    assert!(v.validate(&sign(Algorithm::RS256, "rsa1", &claims())).await.is_ok());
}

#[tokio::test]
async fn no_keys_at_all_is_a_provider_error() {
    let f = Fake::new(&["rsa1"]);
    f.down.store(true, Ordering::SeqCst);
    assert!(matches!(validator(&f).validate(&sign(Algorithm::RS256, "rsa1", &claims())).await, Err(IdprError::Provider(_))));
}

#[tokio::test]
async fn garbage_is_malformed() {
    let (_, v) = all();
    for t in ["", "abc", "a.b", "a.b.c.d", "....", "e30.e30.e30"] {
        assert!(v.validate(t).await.is_err(), "{t}");
    }
}
