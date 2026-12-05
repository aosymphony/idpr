//! One AO service authenticating through idpr: a router whose handlers
//! take `Principal` and `RequireAssurance<…>`, called with real signed
//! tokens (the provider's keys from idpr-oidc's test fixtures).

use std::sync::Arc;

use async_trait::async_trait;
use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use axum::routing::{delete, get};
use axum::{Json, Router};
use idpr_axum::{action, Idpr, Principal, RequireAssurance};
use idpr_core::{ActionPolicy, AoPrincipal, ChainResolver, IdprError, MemoryLinkStore, PrincipalResolver, Result};
use idpr_oidc::{JwksCache, JwksSource, KeySet, OidcAuthenticator, TokenValidator, ValidatorConfig};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use tower::ServiceExt;

action!(DeleteBackup = "prot.backup.delete");
action!(ReadProject = "proj.read");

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

/// A resolver that never takes anything (an AO-session resolver in a chain, here empty).
struct NotMine;

#[async_trait]
impl PrincipalResolver for NotMine {
    async fn resolve(&self, _: &str) -> Result<AoPrincipal> {
        Err(IdprError::NoCredential)
    }
}

fn app() -> Router {
    let v = Arc::new(TokenValidator::new(ValidatorConfig::new(ISS, &["ao-fleet"]).unwrap(), Arc::new(JwksCache::with_defaults(Box::new(Keys)))));
    let oidc = OidcAuthenticator::from_profile(v, &idpr_core::profile::keycloak(), "ao-fleet", Arc::new(MemoryLinkStore::default()), Some("kc".into()));
    let chain = ChainResolver(vec![Arc::new(NotMine), Arc::new(oidc)]);
    Router::new()
        .route("/whoami", get(|p: Principal| async move { Json(json!({"id": p.id, "level": p.assurance.level})) }))
        .route("/project", get(|_: RequireAssurance<ReadProject>| async { "read" }))
        .route("/backup", delete(|p: RequireAssurance<DeleteBackup>| async move { format!("deleted by {}", p.id) }))
        .with_state(Idpr::new(Arc::new(chain), ActionPolicy::default()))
}

fn token(extra: Value) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut c = json!({"iss": ISS, "aud": "ao-fleet", "sub": "u-1", "exp": now + 300, "iat": now, "auth_time": now - 60, "preferred_username": "anna"});
    for (k, v) in extra.as_object().unwrap() {
        c[k] = v.clone();
    }
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

async fn call(method: &str, uri: &str, bearer: Option<&str>) -> (StatusCode, String, String) {
    let mut r = Request::builder().method(method).uri(uri);
    if let Some(b) = bearer {
        r = r.header(header::AUTHORIZATION, format!("Bearer {b}"));
    }
    let resp = app().oneshot(r.body(Body::empty()).unwrap()).await.unwrap();
    let status = resp.status();
    let www = resp.headers().get(header::WWW_AUTHENTICATE).map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
    let body = String::from_utf8(axum::body::to_bytes(resp.into_body(), 1 << 16).await.unwrap().to_vec()).unwrap();
    (status, www, body)
}

#[tokio::test]
async fn no_token_is_401_with_a_bearer_challenge() {
    let (s, www, _) = call("GET", "/whoami", None).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(www, "Bearer realm=\"ao\"");
}

#[tokio::test]
async fn a_valid_token_is_the_principal() {
    let (s, _, body) = call("GET", "/whoami", Some(&token(json!({})))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap(), json!({"id": "anna", "level": "aal1"}));
}

#[tokio::test]
async fn a_forged_token_is_401_invalid_token() {
    let t = token(json!({"iss": "https://evil.test/realms/ao"}));
    let (s, www, _) = call("GET", "/whoami", Some(&t)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(www.contains("error=\"invalid_token\""), "{www}");
}

#[tokio::test]
async fn aal1_may_read_the_project() {
    let (s, _, _) = call("GET", "/project", Some(&token(json!({})))).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn a_weak_session_gets_the_step_up_answer() {
    let (s, www, body) = call("DELETE", "/backup", Some(&token(json!({"acr": "urn:ao:acr:aal2", "amr": ["pwd", "otp"]})))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert!(www.starts_with("Bearer error=\"insufficient_user_authentication\""), "{www}");
    assert!(www.contains("acr_values=\"urn:ao:acr:aal3\"") && www.contains("max_age=900"), "{www}");
    let b: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(b["short_by"], "level");
    assert_eq!(b["have"], "aal2");
}

#[tokio::test]
async fn a_hardware_key_login_may_delete_a_backup() {
    let (s, _, body) = call("DELETE", "/backup", Some(&token(json!({"acr": "urn:ao:acr:aal3", "amr": ["hwk"]})))).await;
    assert_eq!(s, StatusCode::OK, "{body}");
    assert_eq!(body, "deleted by anna");
}

#[tokio::test]
async fn an_old_authentication_steps_up() {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let (s, _, body) = call("DELETE", "/backup", Some(&token(json!({"acr": "urn:ao:acr:aal3", "amr": ["hwk"], "auth_time": now - 3600})))).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["short_by"], "age");
}

#[tokio::test]
async fn an_unknown_auth_time_fails_a_max_age() {
    let t = {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let c = json!({"iss": ISS, "aud": "ao-fleet", "sub": "u-1", "exp": now + 300, "iat": now, "preferred_username": "anna", "acr": "urn:ao:acr:aal3", "amr": ["hwk"]});
        let mut h = Header::new(Algorithm::RS256);
        h.kid = Some("rsa1".into());
        jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
    };
    let (s, _, body) = call("DELETE", "/backup", Some(&t)).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["short_by"], "unknown-auth-time");
}

#[tokio::test]
async fn another_scheme_is_no_credential() {
    let resp = app().oneshot(Request::builder().uri("/whoami").header(header::AUTHORIZATION, "Basic YTpi").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
}
