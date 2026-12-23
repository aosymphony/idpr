//! private_key_jwt (RFC 7523), the pushed authorization request (RFC
//! 9126), the authorization response's issuer (RFC 9207) and the FAPI 2.0
//! profile's rules, against a stand-in on the loopback that checks the
//! client's assertions with the public half of its key.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idpr_core::IdprError;
use idpr_oidc::{callback_query, discover, http_client, ClientAssertionKey, DpopKey, Fapi2, OidcClient, TokenAuth};
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{json, Value};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[derive(Default)]
struct Op {
    iss: String,
    /// request_uri → the pushed parameters
    pushed: BTreeMap<String, BTreeMap<String, String>>,
    /// the assertions' jti seen (used once)
    jtis: Vec<String>,
    /// the issuer the authorization response names (none: no iss)
    answer_iss: Option<String>,
    authorize_query: BTreeMap<String, String>,
}

type S = Arc<Mutex<Op>>;

/// The client's assertion, checked with the registered public key.
fn client_ok(o: &mut Op, f: &BTreeMap<String, String>) -> bool {
    if f.get("client_assertion_type").map(String::as_str) != Some("urn:ietf:params:oauth:client-assertion-type:jwt-bearer") || f.contains_key("client_secret") {
        return false;
    }
    let jwk: Jwk = serde_json::from_str(&fixture("ec1.jwk.json")).unwrap();
    let mut v = Validation::new(Algorithm::ES256);
    v.set_audience(&[o.iss.as_str()]);
    v.set_issuer(&["ao-cli"]);
    let Ok(d) = jsonwebtoken::decode::<Value>(f.get("client_assertion").map(String::as_str).unwrap_or(""), &DecodingKey::from_jwk(&jwk).unwrap(), &v) else { return false };
    let jti = d.claims["jti"].as_str().unwrap_or("").to_string();
    if d.claims["sub"] != "ao-cli" || jti.is_empty() || o.jtis.contains(&jti) {
        return false;
    }
    o.jtis.push(jti);
    true
}

async fn par(State(s): State<S>, Form(f): Form<BTreeMap<String, String>>) -> Response {
    let mut o = s.lock().unwrap();
    if !client_ok(&mut o, &f) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response();
    }
    let uri = format!("urn:ietf:params:oauth:request_uri:{}", o.pushed.len() + 1);
    o.pushed.insert(uri.clone(), f);
    (StatusCode::CREATED, Json(json!({"request_uri": uri, "expires_in": 60}))).into_response()
}

async fn authorize(State(s): State<S>, Query(q): Query<BTreeMap<String, String>>) -> Response {
    let mut o = s.lock().unwrap();
    o.authorize_query = q.clone();
    let Some(p) = o.pushed.remove(q.get("request_uri").map(String::as_str).unwrap_or("")) else {
        return (StatusCode::BAD_REQUEST, "no pushed request").into_response();
    };
    let iss = o.answer_iss.clone().map(|i| format!("&iss={}", urlencode(&i))).unwrap_or_default();
    Redirect::to(&format!("{}?code=c-1&state={}{iss}", p["redirect_uri"], p["state"])).into_response()
}

fn urlencode(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

async fn token(State(s): State<S>, Form(f): Form<BTreeMap<String, String>>) -> Response {
    let mut o = s.lock().unwrap();
    if !client_ok(&mut o, &f) {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"}))).into_response();
    }
    Json(json!({"access_token": "at-1", "token_type": "Bearer", "expires_in": 60})).into_response()
}

async fn stand_in(iss_supported: bool, with_par: bool) -> (S, OidcClient) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}/op", l.local_addr().unwrap());
    let s: S = Arc::new(Mutex::new(Op { iss: iss.clone(), answer_iss: Some(iss.clone()), ..Default::default() }));
    let mut d = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys"), "authorization_endpoint": format!("{iss}/auth"), "token_endpoint": format!("{iss}/token"), "authorization_response_iss_parameter_supported": iss_supported});
    if with_par {
        d["pushed_authorization_request_endpoint"] = json!(format!("{iss}/par"));
    }
    let app = Router::new()
        .route("/op/.well-known/openid-configuration", get(move || async move { Json(d) }))
        .route("/op/par", post(par))
        .route("/op/auth", get(authorize))
        .route("/op/token", post(token))
        .with_state(s.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let disc = discover(&http, &iss).await.unwrap();
    let key = ClientAssertionKey::from_pem(&fixture("ec1.pem"), Some("ec1".into()), None).unwrap();
    (s, OidcClient::new(http, disc, "ao-cli", None, TokenAuth::Basic).unwrap().with_assertion_key(Arc::new(key)))
}

async fn browse(url: &str) -> BTreeMap<String, String> {
    let r = http_client(None, Duration::from_secs(5)).unwrap().get(url).send().await.unwrap();
    callback_query(r.headers()["location"].to_str().unwrap()).unwrap()
}

#[tokio::test]
async fn a_pushed_login_with_private_key_jwt() {
    let (s, c) = stand_in(true, true).await;
    let c = c.with_dpop(Arc::new(DpopKey::generate().unwrap()));
    let start = c.code_start_par("http://127.0.0.1:8975/callback", &[], &[("acr_values".into(), "urn:ao:acr:aal2".into())]).await.unwrap();
    // the browser carries only the client and the request's reference
    let u = reqwest::Url::parse(&start.url).unwrap();
    let keys: Vec<String> = u.query_pairs().map(|(k, _)| k.into_owned()).collect();
    assert_eq!(keys, vec!["client_id", "request_uri"]);
    assert!(!start.url.contains("code_challenge") && !start.url.contains(&start.pending["state"]));
    let q = browse(&start.url).await;
    {
        let o = s.lock().unwrap();
        // the pushed request held the PKCE challenge, the step-up words and the DPoP key's thumbprint
        assert_eq!(o.jtis.len(), 1);
        assert!(o.authorize_query.get("request_uri").is_some());
    }
    let t = c.code_finish(&q, &start.pending).await;
    // the stand-in issues a bearer token: a DPoP client refuses it (the code login's binding is the provider's)
    assert!(t.unwrap_err().to_string().contains("does not bind tokens"));
    assert_eq!(s.lock().unwrap().jtis.len(), 2, "a fresh assertion per request");
}

#[tokio::test]
async fn the_response_must_name_its_issuer() {
    let (s, c) = stand_in(true, true).await;
    let start = c.code_start_par("http://127.0.0.1:8975/callback", &[], &[]).await.unwrap();
    let q = browse(&start.url).await;
    assert_eq!(c.code_finish(&q, &start.pending).await.unwrap().access_token, "at-1");
    // another issuer in the response: a mix-up
    s.lock().unwrap().answer_iss = Some("https://evil.test".into());
    let start = c.code_start_par("http://127.0.0.1:8975/callback", &[], &[]).await.unwrap();
    let q = browse(&start.url).await;
    assert!(matches!(c.code_finish(&q, &start.pending).await, Err(IdprError::WrongIssuer { .. })));
    // none, while the provider says it sends it
    s.lock().unwrap().answer_iss = None;
    let start = c.code_start_par("http://127.0.0.1:8975/callback", &[], &[]).await.unwrap();
    let q = browse(&start.url).await;
    assert!(c.code_finish(&q, &start.pending).await.unwrap_err().to_string().contains("RFC 9207"));
}

#[tokio::test]
async fn a_wrong_key_is_refused_by_the_provider() {
    let (_s, c) = stand_in(false, true).await;
    let other = ClientAssertionKey::from_pem(&fixture("rsa1.pem"), None, None).unwrap();
    let c = c.with_assertion_key(Arc::new(other));
    let e = c.code_start_par("http://127.0.0.1:8975/callback", &[], &[]).await.unwrap_err().to_string();
    assert!(e.contains("invalid_client"), "{e}");
}

#[tokio::test]
async fn fapi2_names_what_is_missing() {
    let (_s, c) = stand_in(true, true).await;
    let e = Fapi2::check_client(&c, false).unwrap_err().to_string();
    assert!(e.contains("DPoP") && !e.contains("private_key_jwt"), "{e}");
    let c2 = c.clone().with_dpop(Arc::new(DpopKey::generate().unwrap()));
    Fapi2::check_client(&c2, false).unwrap();
    // a shared secret is no FAPI 2.0 client authentication
    let secret = OidcClient::new(c.http.clone(), c.disc.clone(), "ao-cli", Some("s".into()), TokenAuth::Basic).unwrap().with_dpop(Arc::new(DpopKey::generate().unwrap()));
    assert!(Fapi2::check_client(&secret, false).unwrap_err().to_string().contains("private_key_jwt"));
    // no PAR endpoint at the provider
    let (_s, c3) = stand_in(true, false).await;
    let c3 = c3.with_dpop(Arc::new(DpopKey::generate().unwrap()));
    assert!(Fapi2::check_client(&c3, false).unwrap_err().to_string().contains("RFC 9126"));
    // RS256 is no FAPI 2.0 algorithm
    let rs = c2.clone().with_assertion_key(Arc::new(ClientAssertionKey::from_pem(&fixture("rsa1.pem"), None, Some("RS256")).unwrap()));
    assert!(Fapi2::check_client(&rs, false).unwrap_err().to_string().contains("PS256"));
}
