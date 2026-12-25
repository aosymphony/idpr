//! Certificate-bound access tokens (RFC 8705) at an AO service: a token
//! with `cnf.x5t#S256` passes only when the request's TLS client
//! certificate is the one it is bound to — from the service's own TLS
//! layer (`ClientCertificate` in the extensions) or from a proxy's header.

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use idpr_axum::{ClientCertificate, Idpr, Principal};
use idpr_core::{x5t_s256, ActionPolicy, MemoryLinkStore, Result};
use idpr_oidc::{JwksCache, JwksSource, KeySet, OidcAuthenticator, TokenValidator, ValidatorConfig};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;
use tower::ServiceExt;

const ISS: &str = "https://kc.test/realms/ao";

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

fn app(header_name: Option<&str>) -> Router {
    let v = Arc::new(TokenValidator::new(ValidatorConfig::new(ISS, &["ao-fleet"]).unwrap(), Arc::new(JwksCache::with_defaults(Box::new(Keys)))));
    let oidc = OidcAuthenticator::from_profile(v, &idpr_core::profile::keycloak(), "ao-fleet", Arc::new(MemoryLinkStore::default()), None);
    let mut st = Idpr::new(Arc::new(oidc), ActionPolicy::default());
    if let Some(h) = header_name {
        st = st.with_client_cert_header(h);
    }
    Router::new().route("/whoami", get(|p: Principal| async move { Json(json!({"id": p.id})) })).with_state(st)
}

/// A stand-in certificate's DER (a SEQUENCE; its thumbprint is what matters).
fn cert(n: u8) -> Vec<u8> {
    vec![0x30, 0x03, 0x02, 0x01, n]
}

fn token(x5t: &str) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let c = json!({"iss": ISS, "aud": "ao-fleet", "sub": "u-1", "exp": now + 300, "iat": now, "preferred_username": "anna", "cnf": {"x5t#S256": x5t}});
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

async fn call(app: Router, t: &str, ext: Option<Vec<u8>>, hdr: Option<(&str, String)>) -> (StatusCode, String) {
    let mut r = Request::builder().uri("/whoami").header(header::AUTHORIZATION, format!("Bearer {t}"));
    if let Some((k, v)) = hdr {
        r = r.header(k, v);
    }
    let mut req = r.body(Body::empty()).unwrap();
    if let Some(d) = ext {
        req.extensions_mut().insert(ClientCertificate(d));
    }
    let resp = app.oneshot(req).await.unwrap();
    let s = resp.status();
    let b = axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap();
    (s, String::from_utf8_lossy(&b).into_owned())
}

#[tokio::test]
async fn the_bound_certificate_from_the_tls_layer() {
    let t = token(&x5t_s256(&cert(1)));
    assert_eq!(call(app(None), &t, Some(cert(1)), None).await.0, StatusCode::OK);
    let (s, b) = call(app(None), &t, Some(cert(2)), None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(b.contains("another client certificate"), "{b}");
    let (s, b) = call(app(None), &t, None, None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(b.contains("without the client certificate"), "{b}");
}

#[tokio::test]
async fn the_bound_certificate_from_a_proxys_header() {
    let t = token(&x5t_s256(&cert(1)));
    let b64 = base64::engine::general_purpose::STANDARD.encode(cert(1));
    let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
    let escaped: String = pem.bytes().map(|c| if c.is_ascii_alphanumeric() { (c as char).to_string() } else { format!("%{c:02X}") }).collect();
    assert_eq!(call(app(Some("X-Client-Cert")), &t, None, Some(("x-client-cert", escaped))).await.0, StatusCode::OK);
    assert_eq!(call(app(Some("X-Client-Cert")), &t, None, Some(("x-client-cert", b64.clone()))).await.0, StatusCode::OK);
    // a service that does not trust the header ignores it
    assert_eq!(call(app(None), &t, None, Some(("x-client-cert", b64))).await.0, StatusCode::UNAUTHORIZED);
    // a header that is no certificate
    assert_eq!(call(app(Some("X-Client-Cert")), &t, None, Some(("x-client-cert", "garbage!".into()))).await.0, StatusCode::UNAUTHORIZED);
}
