//! The kept login renewed and revoked against a stand-in on the loopback:
//! the refresh grant (RFC 6749 §6) with a rotating refresh token, a used
//! or revoked refresh token refused (`invalid_grant`), the revocation
//! (RFC 7009) with the client's authentication and the token type hint,
//! and a provider without a revocation endpoint (nothing sent).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idpr_oidc::{discover, http_client, OidcClient, TokenAuth};
use serde_json::json;

#[derive(Default)]
struct Op {
    live: BTreeSet<String>,
    n: u32,
    /// (hint, token, authenticated)
    revoked: Vec<(String, String, bool)>,
}

type S = Arc<Mutex<Op>>;

async fn token(State(s): State<S>, Form(f): Form<BTreeMap<String, String>>) -> Response {
    let mut o = s.lock().unwrap();
    if f.get("grant_type").map(String::as_str) != Some("refresh_token") {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "unsupported_grant_type"}))).into_response();
    }
    if !o.live.remove(f.get("refresh_token").map(String::as_str).unwrap_or("")) {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_grant", "error_description": "the refresh token is not active"}))).into_response();
    }
    o.n += 1;
    let rt = format!("rt-{}", o.n);
    o.live.insert(rt.clone());
    Json(json!({"access_token": format!("at-{}", o.n), "refresh_token": rt, "token_type": "Bearer", "expires_in": 300, "scope": f.get("scope")})).into_response()
}

async fn revoke(State(s): State<S>, h: HeaderMap, Form(f): Form<BTreeMap<String, String>>) -> Response {
    let mut o = s.lock().unwrap();
    let t = f.get("token").cloned().unwrap_or_default();
    o.live.remove(&t);
    o.revoked.push((f.get("token_type_hint").cloned().unwrap_or_default(), t, h.contains_key("authorization")));
    StatusCode::OK.into_response()
}

async fn stand_in(with_revocation: bool) -> (S, OidcClient) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}/op", l.local_addr().unwrap());
    let s: S = Arc::new(Mutex::new(Op { live: BTreeSet::from(["rt-0".to_string()]), ..Default::default() }));
    let mut d = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys"), "token_endpoint": format!("{iss}/token")});
    if with_revocation {
        d["revocation_endpoint"] = json!(format!("{iss}/revoke"));
    }
    let app = Router::new()
        .route("/op/.well-known/openid-configuration", get(move || async move { Json(d) }))
        .route("/op/token", post(token))
        .route("/op/revoke", post(revoke))
        .with_state(s.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let disc = discover(&http, &iss).await.unwrap();
    (s, OidcClient::new(http, disc, "ao-cli", Some("s3cret".into()), TokenAuth::Basic).unwrap())
}

#[tokio::test]
async fn a_refresh_rotates_and_the_old_refresh_token_is_dead() {
    let (_s, c) = stand_in(true).await;
    let t = c.refresh("rt-0", &[]).await.unwrap();
    assert_eq!(t.access_token, "at-1");
    assert_eq!(t.refresh_token.as_deref(), Some("rt-1"));
    let e = c.refresh("rt-0", &[]).await.unwrap_err().to_string();
    assert!(e.contains("invalid_grant") && e.contains("the refresh"), "{e}");
    assert!(c.refresh("  ", &[]).await.is_err(), "no refresh token, no request");
    // a narrower scope rides on the refresh (openid first)
    let t = c.refresh("rt-1", &["profile".into()]).await.unwrap();
    assert_eq!(t.scope.as_deref(), Some("openid profile"));
}

#[tokio::test]
async fn logout_revokes_with_the_clients_authentication() {
    let (s, c) = stand_in(true).await;
    assert!(c.revoke("rt-0", "refresh_token").await.unwrap());
    assert!(c.revoke("at-x", "access_token").await.unwrap(), "200 for any token (RFC 7009 §2.2)");
    let r = s.lock().unwrap().revoked.clone();
    assert_eq!(r, vec![("refresh_token".into(), "rt-0".into(), true), ("access_token".into(), "at-x".into(), true)]);
    // the revoked refresh token renews nothing
    assert!(c.refresh("rt-0", &[]).await.is_err());
}

#[tokio::test]
async fn no_revocation_endpoint_sends_nothing() {
    let (s, c) = stand_in(false).await;
    assert!(!c.revoke("rt-0", "refresh_token").await.unwrap());
    assert!(s.lock().unwrap().revoked.is_empty());
}
