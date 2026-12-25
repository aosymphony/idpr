//! DPoP (RFC 9449) at an AO service: a token bound to a key (`cnf.jkt`)
//! passes only with `Authorization: DPoP` and a proof of that key for this
//! request (method, address, the token's hash, once); as a bearer token it
//! is refused; a token that is not bound is refused with the DPoP scheme;
//! the refusals answer `WWW-Authenticate: DPoP error="invalid_dpop_proof"`.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use idpr_axum::{Idpr, Principal};
use idpr_core::{ActionPolicy, MemoryLinkStore, Result};
use idpr_oidc::{DpopKey, JwksCache, JwksSource, KeySet, OidcAuthenticator, TokenValidator, ValidatorConfig};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use tower::ServiceExt;

const ISS: &str = "https://kc.test/realms/ao";
const BASE: &str = "https://api.ao.test";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/../oidc/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

struct Keys;

#[async_trait]
impl JwksSource for Keys {
    async fn fetch(&self) -> Result<KeySet> {
        Ok(KeySet { keys: JwkSet { keys: vec![serde_json::from_str(&fixture("rsa1.jwk.json")).unwrap()] }, max_age: None })
    }
}

fn app() -> Router {
    let v = Arc::new(TokenValidator::new(ValidatorConfig::new(ISS, &["ao-fleet"]).unwrap(), Arc::new(JwksCache::with_defaults(Box::new(Keys)))));
    let oidc = OidcAuthenticator::from_profile(v, &idpr_core::profile::keycloak(), "ao-fleet", Arc::new(MemoryLinkStore::default()), None);
    Router::new().route("/whoami", get(|p: Principal| async move { Json(json!({"id": p.id})) })).with_state(Idpr::new(Arc::new(oidc), ActionPolicy::default()).with_public_url(BASE))
}

fn token(jkt: Option<&str>) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut c = json!({"iss": ISS, "aud": "ao-fleet", "sub": "u-1", "exp": now + 300, "iat": now, "preferred_username": "anna"});
    if let Some(j) = jkt {
        c["cnf"] = json!({"jkt": j});
    }
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

async fn call(app: &Router, auth: String, proofs: &[String]) -> (StatusCode, String, Value) {
    let mut r = Request::builder().method("GET").uri("/whoami?x=1").header(header::HOST, "api.ao.test").header(header::AUTHORIZATION, auth);
    for p in proofs {
        r = r.header("DPoP", p);
    }
    let resp = app.clone().oneshot(r.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let www = resp.headers().get(header::WWW_AUTHENTICATE).map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
    let body = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    (status, www, serde_json::from_slice(&body).unwrap_or(Value::Null))
}

#[tokio::test]
async fn a_bound_token_with_its_proof_is_the_principal() {
    let app = app();
    let k = DpopKey::generate().unwrap();
    let t = token(Some(k.jkt()));
    let p = k.proof("GET", &format!("{BASE}/whoami"), Some(&t), None).unwrap();
    let (s, _, body) = call(&app, format!("DPoP {t}"), std::slice::from_ref(&p)).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body["id"], "anna");
    // the same proof again: a replay
    let (s, www, _) = call(&app, format!("DPoP {t}"), &[p]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(www.starts_with("DPoP ") && www.contains("invalid_dpop_proof") && www.contains("replay"), "{www}");
}

#[tokio::test]
async fn the_bindings_are_enforced() {
    let app = app();
    let k = DpopKey::generate().unwrap();
    let other = DpopKey::generate().unwrap();
    let t = token(Some(k.jkt()));
    let url = format!("{BASE}/whoami");
    // a bound token as a bearer token
    let (s, www, _) = call(&app, format!("Bearer {t}"), &[]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(www.contains("presented as a bearer token"), "{www}");
    // no proof; two proofs; another key's proof; a proof for another token, method or address
    assert_eq!(call(&app, format!("DPoP {t}"), &[]).await.0, StatusCode::UNAUTHORIZED);
    let two = [k.proof("GET", &url, Some(&t), None).unwrap(), k.proof("GET", &url, Some(&t), None).unwrap()];
    assert!(call(&app, format!("DPoP {t}"), &two).await.1.contains("more than one"));
    assert!(call(&app, format!("DPoP {t}"), &[other.proof("GET", &url, Some(&t), None).unwrap()]).await.1.contains("another key"));
    assert!(call(&app, format!("DPoP {t}"), &[k.proof("GET", &url, Some("another-token"), None).unwrap()]).await.1.contains("ath"));
    assert!(call(&app, format!("DPoP {t}"), &[k.proof("POST", &url, Some(&t), None).unwrap()]).await.1.contains("htm"));
    assert!(call(&app, format!("DPoP {t}"), &[k.proof("GET", "https://evil.test/whoami", Some(&t), None).unwrap()]).await.1.contains("htu"));
    // a token that is not bound, with the DPoP scheme
    let plain = token(None);
    let (s, www, _) = call(&app, format!("DPoP {plain}"), &[k.proof("GET", &url, Some(&plain), None).unwrap()]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(www.contains("not DPoP-bound"), "{www}");
    // the plain token as a bearer token still passes
    assert_eq!(call(&app, format!("Bearer {plain}"), &[]).await.0, StatusCode::OK);
}
