//! OAuth 2.0 Token Exchange (RFC 8693): the request's form (grant, subject
//! and actor tokens with their kinds, audience, resource, scope, the kind
//! asked), the client's authentication, the answer's issued_token_type.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use idpr_oidc::{discover, http_client, Exchange, OidcClient, TokenAuth, GRANT_TOKEN_EXCHANGE, TOKEN_TYPE_ACCESS, TOKEN_TYPE_JWT};
use serde_json::json;

type Seen = Arc<Mutex<Vec<Vec<(String, String)>>>>;

async fn op(answer_type: bool) -> (OidcClient, Seen) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}/op", l.local_addr().unwrap());
    let d = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys"), "token_endpoint": format!("{iss}/token"), "grant_types_supported": [GRANT_TOKEN_EXCHANGE]});
    let seen: Seen = Arc::default();
    let app = Router::new()
        .route("/op/.well-known/openid-configuration", get(move || async move { Json(d) }))
        .route(
            "/op/token",
            post(move |State(s): State<Seen>, h: HeaderMap, Form(f): Form<Vec<(String, String)>>| async move {
                if !h.contains_key("authorization") {
                    return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client"})));
                }
                let m: BTreeMap<_, _> = f.iter().cloned().collect();
                s.lock().unwrap().push(f);
                if m.get("audience").map(String::as_str) == Some("forbidden") {
                    return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_target", "error_description": "not for that audience"})));
                }
                let mut a = json!({"access_token": "exchanged-at", "token_type": "Bearer", "expires_in": 120, "scope": "orders:read"});
                if answer_type {
                    a["issued_token_type"] = json!(TOKEN_TYPE_ACCESS);
                }
                (StatusCode::OK, Json(a))
            }),
        )
        .with_state(seen.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let disc = discover(&http, &iss).await.unwrap();
    (OidcClient::new(http, disc, "ao-gateway", Some("s3cret".into()), TokenAuth::Basic).unwrap(), seen)
}

fn x() -> Exchange {
    Exchange { subject_token: "subject-at".into(), subject_token_type: "access_token".into(), audience: vec!["orders".into()], resource: vec!["https://orders.example/api".into()], scopes: vec!["orders:read".into()], ..Default::default() }
}

#[tokio::test]
async fn a_token_is_exchanged_for_another_audience() {
    let (c, seen) = op(true).await;
    let t = c.exchange(&x()).await.unwrap();
    assert_eq!(t.access_token, "exchanged-at");
    assert_eq!(t.issued_token_type.as_deref(), Some(TOKEN_TYPE_ACCESS));
    let f: BTreeMap<_, _> = seen.lock().unwrap()[0].iter().cloned().collect();
    assert_eq!(f["grant_type"], GRANT_TOKEN_EXCHANGE);
    assert_eq!(f["subject_token"], "subject-at");
    assert_eq!(f["subject_token_type"], TOKEN_TYPE_ACCESS);
    assert_eq!((f["audience"].as_str(), f["resource"].as_str(), f["scope"].as_str()), ("orders", "https://orders.example/api", "orders:read"));
    assert!(!f.contains_key("actor_token") && !f.contains_key("client_secret"), "impersonation; the secret in the basic header");
    // delegation: the actor's token with its kind
    let mut d = x();
    d.actor_token = Some("actor-jwt".into());
    d.actor_token_type = Some("jwt".into());
    d.requested_token_type = Some("jwt".into());
    c.exchange(&d).await.unwrap();
    let f: BTreeMap<_, _> = seen.lock().unwrap()[1].iter().cloned().collect();
    assert_eq!((f["actor_token"].as_str(), f["actor_token_type"].as_str(), f["requested_token_type"].as_str()), ("actor-jwt", TOKEN_TYPE_JWT, TOKEN_TYPE_JWT));
    // the provider's refusal
    let mut no = x();
    no.audience = vec!["forbidden".into()];
    let e = c.exchange(&no).await.unwrap_err().to_string();
    assert!(e.contains("the token exchange") && e.contains("invalid_target"), "{e}");
}

#[tokio::test]
async fn the_request_and_the_answer_are_checked() {
    let (c, seen) = op(false).await;
    assert!(c.exchange(&x()).await.unwrap_err().to_string().contains("issued_token_type"), "§2.2.1: the answer names the kind");
    let n = seen.lock().unwrap().len();
    for bad in [
        Exchange { subject_token: " ".into(), ..x() },
        Exchange { subject_token_type: "cookie".into(), ..x() },
        Exchange { actor_token: Some("a".into()), ..x() },
        Exchange { resource: vec!["orders".into()], ..x() },
        Exchange { resource: vec!["https://o.example/#frag".into()], ..x() },
    ] {
        assert!(c.exchange(&bad).await.is_err(), "{bad:?}");
    }
    assert_eq!(seen.lock().unwrap().len(), n, "nothing sent for a request that does not hold");
}
