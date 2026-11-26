//! Entra ID against a stand-in of Microsoft's endpoints on the loopback
//! (the shapes from Microsoft's public documentation, tests/fixtures/README):
//! the v2 discovery and keys, an ID token of the documented shape → the
//! principal (groups by object id named by the estate's map, app roles,
//! acrs + amr → the level); the group overage resolved through Graph with
//! the app's client-credentials token; Graph refusing (403) fails the
//! login; a token of another tenant is refused.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idnt_core::{profile, AssuranceLevel, MemoryLinkStore};
use idnt_entra::{Graph, GraphConfig};
use idnt_oidc::{discover, http_client, HttpJwks, JwksCache, OidcAuthenticator, TokenValidator, ValidatorConfig};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

const TENANT: &str = "b9411234-09af-49c2-b0c3-653adc1f376e";
const APP: &str = "6cb04018-a3f5-46a7-b995-940c78f5aef3";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn oidc_fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/../oidc/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[derive(Clone)]
struct St {
    forbid: bool,
    graph_calls: Arc<AtomicUsize>,
    token_calls: Arc<AtomicUsize>,
}

async fn graph_token(State(s): State<St>, axum::extract::Form(f): axum::extract::Form<std::collections::BTreeMap<String, String>>) -> Response {
    s.token_calls.fetch_add(1, Ordering::SeqCst);
    if f.get("grant_type").map(String::as_str) != Some("client_credentials") || f.get("client_secret").map(String::as_str) != Some("app-secret") {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}))).into_response();
    }
    assert!(f["scope"].ends_with("/.default"));
    Json(json!({"token_type": "Bearer", "expires_in": 3599, "access_token": "graph-app-token"})).into_response()
}

fn authorized(h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok()) == Some("Bearer graph-app-token")
}

async fn member_groups(State(s): State<St>, h: HeaderMap) -> Response {
    s.graph_calls.fetch_add(1, Ordering::SeqCst);
    if s.forbid || !authorized(&h) {
        return (StatusCode::FORBIDDEN, Json(serde_json::from_str::<Value>(&fixture("graph-403.json")).unwrap())).into_response();
    }
    Json(serde_json::from_str::<Value>(&fixture("graph-get-member-groups.json")).unwrap()).into_response()
}

async fn by_ids(State(s): State<St>, h: HeaderMap) -> Response {
    s.graph_calls.fetch_add(1, Ordering::SeqCst);
    if !authorized(&h) {
        return StatusCode::FORBIDDEN.into_response();
    }
    Json(serde_json::from_str::<Value>(&fixture("graph-get-by-ids.json")).unwrap()).into_response()
}

/// The stand-in: login.microsoftonline.com and graph.microsoft.com on one loopback port.
async fn stand_in(forbid: bool) -> (String, St) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let iss = idnt_entra::issuer(&base, TENANT);
    let jwk: Value = serde_json::from_str(&oidc_fixture("rsa1.jwk.json")).unwrap();
    let disc = json!({"issuer": iss, "jwks_uri": format!("{base}/{TENANT}/discovery/v2.0/keys"), "authorization_endpoint": format!("{base}/{TENANT}/oauth2/v2.0/authorize"),
        "token_endpoint": format!("{base}/{TENANT}/oauth2/v2.0/token"), "device_authorization_endpoint": format!("{base}/{TENANT}/oauth2/v2.0/devicecode")});
    let st = St { forbid, graph_calls: Arc::default(), token_calls: Arc::default() };
    let app = Router::new()
        .route(&format!("/{TENANT}/v2.0/.well-known/openid-configuration"), get(move || async move { Json(disc) }))
        .route(&format!("/{TENANT}/discovery/v2.0/keys"), get(move || async move { Json(json!({"keys": [jwk]})) }))
        .route(&format!("/{TENANT}/oauth2/v2.0/token"), post(graph_token))
        .route("/v1.0/users/:oid/getMemberGroups", post(member_groups))
        .route("/v1.0/directoryObjects/getByIds", post(by_ids))
        .with_state(st.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, st)
}

fn mint(claims_file: &str, iss: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut c: Value = serde_json::from_str(&fixture(claims_file)).unwrap();
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    c["iss"] = json!(iss);
    c["iat"] = json!(now);
    c["nbf"] = json!(now);
    c["exp"] = json!(now + 300);
    edit(&mut c);
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(oidc_fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

async fn authenticator(base: &str, resolve_names: bool, secret: &str) -> (OidcAuthenticator, Arc<Graph>) {
    let iss = idnt_entra::issuer(base, TENANT);
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let d = discover(&http, &iss).await.unwrap();
    let cache = Arc::new(JwksCache::with_defaults(Box::new(HttpJwks { client: http.clone(), uri: d.jwks_uri })));
    let v = Arc::new(TokenValidator::new(ValidatorConfig::new(&iss, &[APP]).unwrap(), cache));
    let mut prof = profile::entra();
    prof.assurance.acr.insert("c1".into(), AssuranceLevel::Aal3);
    prof.assurance.acr.insert("c2".into(), AssuranceLevel::Aal2);
    prof.mapping.group_names.insert("fee2c45b-915a-4a64-b130-f4eb9e75525e".into(), "ao-users".into());
    let graph = Arc::new(Graph::new(
        http,
        GraphConfig { graph_url: base.to_string(), authority: base.to_string(), tenant: TENANT.into(), client_id: APP.into(), client_secret: secret.into(), security_enabled_only: true, resolve_names },
    ));
    let mut a = OidcAuthenticator::from_profile(v, &prof, APP, Arc::new(MemoryLinkStore::default()), Some("entra".into()));
    a.groups = Some(graph.clone());
    (a, graph)
}

#[tokio::test]
async fn a_documented_v2_token_is_the_principal() {
    let (base, st) = stand_in(false).await;
    let (a, _) = authenticator(&base, false, "app-secret").await;
    let t = mint("id-token-v2.json", &idnt_entra::issuer(&base, TENANT), |_| {});
    let p = a.principal(&t).await.unwrap();
    assert_eq!(p.username, "abeli@microsoft.com");
    // the estate's map names one id; the other stays an id
    assert_eq!(p.groups, vec!["4fe90ae7-065a-478b-9400-e0a0e1cbd540", "ao-users"]);
    assert_eq!(p.idp_roles, vec!["ao-operator"]);
    // mfa with the context c2 → aal2
    assert_eq!(p.assurance.level, AssuranceLevel::Aal2, "{}", p.assurance.raw.reasoning);
    // the token carried its groups: Graph was not asked
    assert_eq!(st.graph_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn the_overage_goes_to_graph_and_names_the_groups() {
    let (base, st) = stand_in(false).await;
    let (a, _) = authenticator(&base, true, "app-secret").await;
    let t = mint("id-token-v2-overage.json", &idnt_entra::issuer(&base, TENANT), |_| {});
    let p = a.principal(&t).await.unwrap();
    assert_eq!(p.groups, vec!["ao-platform-admin", "ao-users", "finance"]);
    // fido with the phishing-resistant context c1 → aal3
    assert_eq!(p.assurance.level, AssuranceLevel::Aal3, "{}", p.assurance.raw.reasoning);
    assert_eq!(st.graph_calls.load(Ordering::SeqCst), 2);
    // the app's Graph token is kept: a second login asks the token endpoint no more
    a.principal(&t).await.unwrap();
    assert_eq!(st.token_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn graph_refusing_fails_the_login() {
    let (base, _) = stand_in(true).await;
    let (a, _) = authenticator(&base, false, "app-secret").await;
    let t = mint("id-token-v2-overage.json", &idnt_entra::issuer(&base, TENANT), |_| {});
    let e = a.principal(&t).await.unwrap_err().to_string();
    assert!(e.contains("Microsoft Graph refused") && e.contains("GroupMember.Read.All"), "{e}");
}

#[tokio::test]
async fn a_wrong_app_secret_is_named() {
    let (base, _) = stand_in(false).await;
    let (a, _) = authenticator(&base, false, "wrong").await;
    let t = mint("id-token-v2-overage.json", &idnt_entra::issuer(&base, TENANT), |_| {});
    let e = a.principal(&t).await.unwrap_err().to_string();
    assert!(e.contains("invalid_client"), "{e}");
    assert!(!e.contains("wrong"), "the secret is never in a message: {e}");
}

#[tokio::test]
async fn another_tenants_token_is_refused() {
    let (base, _) = stand_in(false).await;
    let (a, _) = authenticator(&base, false, "app-secret").await;
    let t = mint("id-token-v2.json", &idnt_entra::issuer(&base, TENANT), |c| c["tid"] = json!("72f988bf-86f1-41af-91ab-2d7cd011db47"));
    let e = a.principal(&t).await.unwrap_err().to_string();
    assert!(e.contains("tid"), "{e}");
}
