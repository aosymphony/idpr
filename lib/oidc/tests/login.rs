//! The logins against a stand-in provider on the loopback: the code login
//! with PKCE (S256) — the challenge checked at the token endpoint, the
//! state and the nonce checked by idnt, a code used once — and the device
//! grant (pending, slow_down, approved; refused; expired). The step-up
//! parameters ride on the start.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idnt_core::profile;
use idnt_core::traits::{IdpDriver, LoginCallback, LoginRequirements};
use idnt_core::{AssuranceLevel, IdntError, MappingProfile};
use idnt_oidc::{callback_query, discover, http_client, pkce_challenge, verify_id_token, HttpJwks, JwksCache, OidcClient, OidcDriver, TokenAuth, TokenValidator, ValidatorConfig};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[derive(Default)]
struct Provider {
    iss: String,
    /// code → (challenge, nonce, client)
    codes: BTreeMap<String, (String, String, String)>,
    /// device code → polls so far
    devices: BTreeMap<String, u32>,
    /// the last authorization request's query
    last_authorize: BTreeMap<String, String>,
    /// the token requests' client authentication (basic or none)
    auth_seen: Vec<String>,
}

type S = Arc<Mutex<Provider>>;

fn token(iss: &str, aud: &str, nonce: Option<&str>) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut c = json!({"iss": iss, "aud": aud, "azp": aud, "sub": "u-1", "exp": now + 300, "iat": now, "auth_time": now - 5, "preferred_username": "anna", "groups": ["/ao-users"], "acr": "urn:ao:acr:aal2", "amr": ["pwd", "otp"]});
    if let Some(n) = nonce {
        c["nonce"] = json!(n);
    }
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

fn err(code: &str) -> Response {
    (StatusCode::BAD_REQUEST, Json(json!({"error": code, "error_description": format!("stand-in: {code}")}))).into_response()
}

async fn authorize(State(s): State<S>, Query(q): Query<BTreeMap<String, String>>) -> Response {
    let mut p = s.lock().unwrap();
    p.last_authorize = q.clone();
    assert_eq!(q.get("code_challenge_method").map(String::as_str), Some("S256"));
    let code = format!("code-{}", p.codes.len() + 1);
    p.codes.insert(code.clone(), (q["code_challenge"].clone(), q["nonce"].clone(), q["client_id"].clone()));
    Redirect::to(&format!("{}?code={code}&state={}", q["redirect_uri"], q["state"])).into_response()
}

async fn device(State(s): State<S>, Form(f): Form<BTreeMap<String, String>>) -> Response {
    let mut p = s.lock().unwrap();
    assert_eq!(f.get("code_challenge_method").map(String::as_str), Some("S256"));
    let dc = if f.get("scope").is_some_and(|x| x.contains("deny")) { "dev-deny".to_string() } else if f.get("scope").is_some_and(|x| x.contains("short")) { "dev-short".to_string() } else { format!("dev-{}", p.devices.len() + 1) };
    p.devices.insert(dc.clone(), 0);
    Json(json!({"device_code": dc, "user_code": "WDJB-MJHT", "verification_uri": "/device", "verification_uri_complete": format!("{}/device?user_code=WDJB-MJHT", p.iss), "expires_in": if dc == "dev-short" { 2 } else { 600 }, "interval": 1})).into_response()
}

async fn tokens(State(s): State<S>, headers: axum::http::HeaderMap, Form(f): Form<BTreeMap<String, String>>) -> Response {
    let mut p = s.lock().unwrap();
    p.auth_seen.push(if headers.contains_key("authorization") { "basic".into() } else { "none".into() });
    let iss = p.iss.clone();
    match f.get("grant_type").map(String::as_str) {
        Some("authorization_code") => {
            // a code is used once
            let Some((challenge, nonce, client)) = p.codes.remove(&f["code"]) else { return err("invalid_grant") };
            if pkce_challenge(f.get("code_verifier").map(String::as_str).unwrap_or("")) != challenge {
                return err("invalid_grant");
            }
            Json(json!({"access_token": token(&iss, "ao-fleet", None), "id_token": token(&iss, &client, Some(&nonce)), "token_type": "Bearer", "expires_in": 300})).into_response()
        }
        Some("urn:ietf:params:oauth:grant-type:device_code") => {
            let dc = f["device_code"].clone();
            // the device grant carries PKCE (Keycloak asks it)
            assert!(f.get("code_verifier").is_some_and(|v| v.len() >= 43), "no code_verifier on the device poll");
            let Some(n) = p.devices.get_mut(&dc) else { return err("invalid_grant") };
            *n += 1;
            match (dc.as_str(), *n) {
                ("dev-deny", _) => err("access_denied"),
                ("dev-short", _) => err("authorization_pending"),
                (_, 1) => err("authorization_pending"),
                (_, 2) => err("slow_down"),
                _ => Json(json!({"access_token": token(&iss, "ao-fleet", None), "id_token": token(&iss, "ao-cli", None), "token_type": "Bearer", "expires_in": 300})).into_response(),
            }
        }
        _ => err("unsupported_grant_type"),
    }
}

async fn provider() -> (String, S) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let iss = format!("{base}/realms/ao");
    let s: S = Arc::new(Mutex::new(Provider { iss: iss.clone(), ..Default::default() }));
    let jwk: Value = serde_json::from_str(&fixture("rsa1.jwk.json")).unwrap();
    let disc = json!({
        "issuer": iss, "jwks_uri": format!("{iss}/certs"), "authorization_endpoint": format!("{iss}/auth"),
        "token_endpoint": format!("{iss}/token"), "device_authorization_endpoint": format!("{iss}/device/auth"),
    });
    let app = Router::new()
        .route("/realms/ao/.well-known/openid-configuration", get(move || async move { Json(disc) }))
        .route("/realms/ao/certs", get(move || async move { Json(json!({"keys": [jwk]})) }))
        .route("/realms/ao/auth", get(authorize))
        .route("/realms/ao/device/auth", post(device))
        .route("/realms/ao/token", post(tokens))
        .with_state(s.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (iss, s)
}

async fn setup(client_id: &str, secret: Option<&str>) -> (String, S, OidcClient, Arc<TokenValidator>) {
    let (iss, s) = provider().await;
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let d = discover(&http, &iss).await.unwrap();
    let cache = Arc::new(JwksCache::with_defaults(Box::new(HttpJwks { client: http.clone(), uri: d.jwks_uri.clone() })));
    let idv = Arc::new(TokenValidator::new(ValidatorConfig::new(&iss, &[client_id]).unwrap(), cache));
    let c = OidcClient::new(http, d, client_id, secret.map(str::to_string), TokenAuth::Basic).unwrap();
    (iss, s, c, idv)
}

/// What a browser does with the authorization address: follow it to the
/// redirect (the stand-in approves at once) and hand back the callback.
async fn browse(url: &str) -> BTreeMap<String, String> {
    let r = http_client(None, Duration::from_secs(5)).unwrap().get(url).send().await.unwrap();
    callback_query(r.headers()["location"].to_str().unwrap()).unwrap()
}

#[tokio::test]
async fn the_code_login_with_pkce_state_and_nonce() {
    let (iss, s, c, idv) = setup("ao-fleet", Some("s3cret")).await;
    let start = c.code_start("http://127.0.0.1:8975/callback", &["profile".into()], &[("acr_values".into(), "urn:ao:acr:aal2".into())]).unwrap();
    let q = browse(&start.url).await;
    {
        let p = s.lock().unwrap();
        assert_eq!(p.last_authorize["scope"], "openid profile");
        assert_eq!(p.last_authorize["acr_values"], "urn:ao:acr:aal2");
        // the verifier never travels in the browser
        assert!(!start.url.contains(&start.pending["verifier"]));
    }
    // a callback of another login is refused before any exchange
    let mut forged = q.clone();
    forged.insert("state".into(), "not-mine".into());
    assert!(matches!(c.code_finish(&forged, &start.pending).await, Err(IdntError::Claim(_))));
    let t = c.code_finish(&q, &start.pending).await.unwrap();
    assert_eq!(s.lock().unwrap().auth_seen.last().map(String::as_str), Some("basic"));
    let raw = verify_id_token(&idv, t.id_token.as_deref().unwrap(), "ao-fleet", Some(&start.pending["nonce"])).await.unwrap();
    assert_eq!(raw.issuer, iss);
    // the nonce of another login is refused
    assert!(matches!(verify_id_token(&idv, t.id_token.as_deref().unwrap(), "ao-fleet", Some("other")).await, Err(IdntError::Claim(_))));
    // the code is used once
    let e = c.code_finish(&q, &start.pending).await.unwrap_err().to_string();
    assert!(e.contains("invalid_grant"), "{e}");
}

#[tokio::test]
async fn a_wrong_verifier_is_refused_by_the_provider() {
    let (_iss, _s, c, _idv) = setup("ao-fleet", None).await;
    let start = c.code_start("http://127.0.0.1:8975/callback", &[], &[]).unwrap();
    let q = browse(&start.url).await;
    let mut pending = start.pending.clone();
    pending.insert("verifier".into(), "another-verifier-another-verifier-another-1234".into());
    assert!(c.code_finish(&q, &pending).await.unwrap_err().to_string().contains("invalid_grant"));
}

#[tokio::test]
async fn the_provider_says_no() {
    let (_iss, _s, c, _idv) = setup("ao-fleet", None).await;
    let q = BTreeMap::from([("error".to_string(), "access_denied".to_string()), ("state".to_string(), "x".to_string())]);
    let e = c.code_finish(&q, &BTreeMap::from([("state".to_string(), "x".to_string())])).await.unwrap_err().to_string();
    assert!(e.contains("access_denied"), "{e}");
}

#[tokio::test]
async fn the_device_login_waits_slows_down_and_gets_tokens() {
    let (_iss, s, c, idv) = setup("ao-cli", None).await;
    let da = c.device_start(&["profile".into()], &[]).await.unwrap();
    assert_eq!(da.user_code, "WDJB-MJHT");
    // a relative verification address becomes the issuer's
    assert!(da.verification_uri.starts_with("http://127.0.0.1:") && da.verification_uri.ends_with("/device"));
    let waits = Arc::new(Mutex::new(Vec::new()));
    let w = waits.clone();
    let t = c
        .device_poll(&da, move |d| {
            w.lock().unwrap().push(d.as_secs());
            async {}
        })
        .await
        .unwrap();
    // pending, slow_down (+5 s), approved
    assert_eq!(*waits.lock().unwrap(), vec![1, 1, 6]);
    assert_eq!(s.lock().unwrap().auth_seen.last().map(String::as_str), Some("none"));
    verify_id_token(&idv, t.id_token.as_deref().unwrap(), "ao-cli", None).await.unwrap();
}

#[tokio::test]
async fn a_refused_and_an_expired_device_login() {
    let (_iss, _s, c, _idv) = setup("ao-cli", None).await;
    let da = c.device_start(&["deny".into()], &[]).await.unwrap();
    let e = c.device_poll(&da, |_| async {}).await.unwrap_err().to_string();
    assert!(e.contains("refused"), "{e}");
    let da = c.device_start(&["short".into()], &[]).await.unwrap();
    let e = c.device_poll(&da, |_| async {}).await.unwrap_err();
    assert!(matches!(e, IdntError::Time(_)), "{e}");
}

#[tokio::test]
async fn the_driver_starts_a_step_up_login_in_the_providers_words() {
    let (iss, s, c, idv) = setup("ao-fleet", None).await;
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let d = discover(&http, &iss).await.unwrap();
    let cache = Arc::new(JwksCache::with_defaults(Box::new(HttpJwks { client: http, uri: d.jwks_uri })));
    let v = Arc::new(TokenValidator::new(ValidatorConfig::new(&iss, &["ao-fleet"]).unwrap(), cache));
    for (prof, want) in [(profile::keycloak(), ("acr_values", "urn:ao:acr:aal3")), (profile::zitadel(), ("prompt", "login"))] {
        let drv = OidcDriver { profile: prof, validator: v.clone(), mapping: MappingProfile::default(), client: Some(Arc::new(c.clone())), redirect_uri: "http://127.0.0.1:8975/callback".into(), scopes: vec![], id_validator: Some(idv.clone()) };
        let r = drv.login_request(LoginRequirements { min: Some(AssuranceLevel::Aal3), max_age: Some(Duration::from_secs(300)), prompt_login: false }).unwrap();
        let q = browse(&r.url).await;
        {
            let p = s.lock().unwrap();
            assert_eq!(p.last_authorize.get(want.0).map(String::as_str), Some(want.1));
            assert_eq!(p.last_authorize.get("max_age").map(String::as_str), Some("300"));
        }
        let raw = drv.complete_login(LoginCallback { query: q, pending: r.pending }).await.unwrap();
        assert_eq!(raw.subject, "u-1");
    }
}
