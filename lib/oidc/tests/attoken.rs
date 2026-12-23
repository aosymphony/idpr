//! The access token's kind and opaque access tokens: an ID token, a logout
//! token or a DPoP proof never passes for an access token (RFC 9068 §4,
//! RFC 8725 §3.11), RFC 9068 strict on request, an access token never
//! passes for an ID token; an opaque token checked at a stand-in's
//! introspection endpoint (RFC 7662) — active, the issuer, the audience,
//! the expiry, the cache (by the token's hash, never past its expiry).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idpr_core::{IdprError, MemoryLinkStore, PrincipalResolver, Result};
use idpr_oidc::{discover, http_client, verify_id_token, AccessProfile, Introspector, JwksCache, JwksSource, KeySet, OidcAuthenticator, OidcClient, TokenAuth, TokenValidator, ValidatorConfig};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

const ISS: &str = "https://kc.test/realms/ao";
const AUD: &str = "ao-fleet";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

struct Keys;

#[async_trait]
impl JwksSource for Keys {
    async fn fetch(&self) -> Result<KeySet> {
        let k: Jwk = serde_json::from_str(&fixture("rsa1.jwk.json")).unwrap();
        Ok(KeySet { keys: JwkSet { keys: vec![k] }, max_age: None })
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn sign(typ: Option<&str>, extra: Value) -> String {
    let mut c = json!({"iss": ISS, "aud": AUD, "sub": "u-1", "preferred_username": "anna", "exp": now() + 300, "iat": now()});
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    h.typ = typ.map(str::to_string);
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

fn validator(profile: AccessProfile, aud: &str) -> TokenValidator {
    let mut vc = ValidatorConfig::new(ISS, &[aud]).unwrap();
    vc.access_profile = profile;
    TokenValidator::new(vc, Arc::new(JwksCache::with_defaults(Box::new(Keys))))
}

#[tokio::test]
async fn no_other_kind_passes_for_an_access_token() {
    let v = validator(AccessProfile::Lenient, AUD);
    // Keycloak's, ZITADEL's, Entra's plain JWTs and RFC 9068 tokens pass
    v.validate_access(&sign(Some("JWT"), json!({"typ": "Bearer"}))).await.unwrap();
    v.validate_access(&sign(None, json!({}))).await.unwrap();
    v.validate_access(&sign(Some("at+jwt"), json!({"client_id": "ao-fleet"}))).await.unwrap();
    // an ID token, by Keycloak's typ claim or by its nonce / at_hash
    for extra in [json!({"typ": "ID"}), json!({"nonce": "n-1"}), json!({"at_hash": "x"})] {
        let e = v.validate_access(&sign(Some("JWT"), extra.clone())).await.unwrap_err();
        assert!(matches!(e, IdprError::Claim(ref m) if m.contains("ID token")), "{extra}: {e}");
    }
    // a logout token, a DPoP proof
    for t in ["logout+jwt", "dpop+jwt"] {
        assert!(v.validate_access(&sign(Some(t), json!({}))).await.is_err(), "{t}");
    }
    // the plain check (an ID token's validator) still reads them
    v.validate(&sign(Some("JWT"), json!({"nonce": "n-1"}))).await.unwrap();
}

#[tokio::test]
async fn rfc9068_strict_takes_only_at_jwt() {
    let v = validator(AccessProfile::Rfc9068, AUD);
    v.validate_access(&sign(Some("at+jwt"), json!({}))).await.unwrap();
    v.validate_access(&sign(Some("application/at+jwt"), json!({}))).await.unwrap();
    let e = v.validate_access(&sign(Some("JWT"), json!({}))).await.unwrap_err().to_string();
    assert!(e.contains("RFC 9068"), "{e}");
}

#[tokio::test]
async fn an_access_token_is_no_id_token() {
    let v = validator(AccessProfile::Lenient, "ao-cli");
    let id = |typ: Option<&str>, extra: Value| {
        let mut e = json!({"aud": "ao-cli", "nonce": "n-1"});
        for (k, x) in extra.as_object().unwrap() {
            e[k] = x.clone();
        }
        sign(typ, e)
    };
    verify_id_token(&v, &id(Some("JWT"), json!({"typ": "ID"})), "ao-cli", Some("n-1")).await.unwrap();
    assert!(verify_id_token(&v, &id(Some("at+jwt"), json!({})), "ao-cli", Some("n-1")).await.is_err());
    assert!(verify_id_token(&v, &id(Some("JWT"), json!({"typ": "Bearer"})), "ao-cli", Some("n-1")).await.is_err());
}

// ── introspection (RFC 7662) ───────────────────────────────────────────

#[derive(Default)]
struct Op {
    /// token → answer
    answers: BTreeMap<String, Value>,
    asked: u32,
    authed: Vec<bool>,
}

type S = Arc<Mutex<Op>>;

async fn introspect(State(s): State<S>, h: HeaderMap, Form(f): Form<BTreeMap<String, String>>) -> Response {
    let mut o = s.lock().unwrap();
    o.asked += 1;
    o.authed.push(h.contains_key("authorization"));
    assert_eq!(f.get("token_type_hint").map(String::as_str), Some("access_token"));
    let a = o.answers.get(f.get("token").map(String::as_str).unwrap_or("")).cloned().unwrap_or(json!({"active": false}));
    Json(a).into_response()
}

async fn stand_in(with_endpoint: bool) -> (S, String, OidcClient) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}/op", l.local_addr().unwrap());
    let s: S = Arc::default();
    let mut d = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys"), "token_endpoint": format!("{iss}/token")});
    if with_endpoint {
        d["introspection_endpoint"] = json!(format!("{iss}/introspect"));
    }
    let app = Router::new()
        .route("/op/.well-known/openid-configuration", get(move || async move { Json(d) }))
        .route("/op/introspect", post(introspect))
        .route("/op/broken", post(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
        .with_state(s.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let disc = discover(&http, &iss).await.unwrap();
    (s, iss.clone(), OidcClient::new(http, disc, "ao-fleet", Some("s3cret".into()), TokenAuth::Basic).unwrap())
}

#[tokio::test]
async fn an_opaque_token_is_introspected_and_cached() {
    let (s, iss, c) = stand_in(true).await;
    {
        let mut o = s.lock().unwrap();
        o.answers.insert("op-anna".into(), json!({"active": true, "iss": iss, "aud": ["ao-fleet"], "sub": "u-1", "username": "anna", "exp": now() + 300, "scope": "openid"}));
        o.answers.insert("op-other-aud".into(), json!({"active": true, "aud": "billing", "sub": "u-1", "exp": now() + 300}));
        o.answers.insert("op-other-iss".into(), json!({"active": true, "iss": "https://evil", "aud": "ao-fleet", "sub": "u-1"}));
        o.answers.insert("op-no-aud".into(), json!({"active": true, "sub": "u-1", "client_id": "ao-fleet"}));
        o.answers.insert("op-expired".into(), json!({"active": true, "aud": "ao-fleet", "sub": "u-1", "exp": now() - 600}));
        o.answers.insert("op-no-sub".into(), json!({"active": true, "aud": "ao-fleet"}));
    }
    let i = Introspector::new(c, &iss, &[AUD]).unwrap();
    let raw = i.introspect("op-anna").await.unwrap();
    assert_eq!((raw.issuer.as_str(), raw.subject.as_str()), (iss.as_str(), "u-1"));
    // the second check is the cache's
    i.introspect("op-anna").await.unwrap();
    assert_eq!(s.lock().unwrap().asked, 1);
    assert_eq!(i.asked(), 1);
    assert!(s.lock().unwrap().authed.iter().all(|a| *a), "the service's own client authenticates");
    // the refusals
    let e = i.introspect("op-unknown").await.unwrap_err().to_string();
    assert!(e.contains("inactive"), "{e}");
    assert!(matches!(i.introspect("op-other-aud").await, Err(IdprError::WrongAudience { .. })));
    assert!(matches!(i.introspect("op-other-iss").await, Err(IdprError::WrongIssuer { .. })));
    assert!(matches!(i.introspect("op-no-aud").await, Err(IdprError::WrongAudience { .. })));
    assert!(matches!(i.introspect("op-expired").await, Err(IdprError::Time(_))));
    assert!(matches!(i.introspect("op-no-sub").await, Err(IdprError::Claim(_))));
    // an inactive answer is never cached: it is asked again
    let before = s.lock().unwrap().asked;
    let _ = i.introspect("op-unknown").await;
    assert_eq!(s.lock().unwrap().asked, before + 1);
}

#[tokio::test]
async fn without_aud_when_the_estate_allows_it_and_never_past_the_expiry() {
    let (s, iss, c) = stand_in(true).await;
    s.lock().unwrap().answers.insert("op-no-aud".into(), json!({"active": true, "sub": "u-1", "exp": now() + 1}));
    let mut i = Introspector::new(c, &iss, &[AUD]).unwrap();
    i.require_audience = false;
    i.ttl = Duration::from_secs(600);
    i.introspect("op-no-aud").await.unwrap();
    tokio::time::sleep(Duration::from_millis(1200)).await;
    // the cache held it for its life only (1 s), not the ttl
    let _ = i.introspect("op-no-aud").await;
    assert_eq!(s.lock().unwrap().asked, 2);
}

#[tokio::test]
async fn the_resolver_takes_opaque_tokens_only_with_introspection() {
    let (s, iss, c) = stand_in(true).await;
    s.lock().unwrap().answers.insert("op-anna".into(), json!({"active": true, "aud": "ao-fleet", "sub": "u-1", "preferred_username": "anna", "exp": now() + 300}));
    let v = Arc::new(validator(AccessProfile::Lenient, AUD));
    let mut a = OidcAuthenticator::from_profile(v, &idpr_core::profile::keycloak(), AUD, Arc::new(MemoryLinkStore::default()), None);
    // without introspection an opaque token is "not mine": a chain tries the next resolver
    assert!(matches!(a.resolve("op-anna").await, Err(IdprError::NoCredential)));
    let mut i = Introspector::new(c, &iss, &[AUD]).unwrap();
    i.issuer = iss.clone();
    a.introspection = Some(Arc::new(i));
    let p = a.resolve("op-anna").await.unwrap();
    assert_eq!(p.username, "anna");
    assert_eq!(p.subject.issuer, iss);
}

#[tokio::test]
async fn no_endpoint_no_public_client() {
    let (_s, iss, c) = stand_in(false).await;
    assert!(Introspector::new(c, &iss, &[AUD]).is_err(), "no introspection endpoint");
    let (_s, iss, c) = stand_in(true).await;
    let public = OidcClient::new(c.http.clone(), c.disc.clone(), "ao-cli", None, TokenAuth::Basic).unwrap();
    assert!(Introspector::new(public, &iss, &[AUD]).is_err(), "a public client");
}
