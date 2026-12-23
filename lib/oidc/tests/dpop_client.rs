//! The command line's DPoP (RFC 9449) against a stand-in token endpoint
//! that checks the proofs with idpr's own verifier: the first request is
//! answered `use_dpop_nonce` with a `DPoP-Nonce`, the client proves again
//! with the nonce; the tokens come back bound to the client's key
//! (`token_type` DPoP); a provider that answers a bearer token to a DPoP
//! request is refused.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use idpr_oidc::{discover, http_client, DpopKey, DpopVerifier, OidcClient, ProofRequest, TokenAuth};
use serde_json::json;

#[derive(Default)]
struct Op {
    url: String,
    bearer_only: bool,
    nonce_asked: u32,
    /// the thumbprints proven
    proven: Vec<String>,
}

type S = Arc<Mutex<Op>>;

async fn token(State(s): State<S>, h: HeaderMap, Form(_f): Form<BTreeMap<String, String>>) -> Response {
    let mut o = s.lock().unwrap();
    let Some(proof) = h.get("dpop").and_then(|v| v.to_str().ok()) else {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "invalid_dpop_proof"}))).into_response();
    };
    let v = DpopVerifier::default();
    let url = o.url.clone();
    // the first proof has no nonce: ask for one
    let with_nonce = v.verify(proof, &ProofRequest { method: "POST", url: &url, access_token: None, nonce: Some("n-42") });
    let jkt = match with_nonce {
        Ok(j) => j,
        Err(_) => {
            o.nonce_asked += 1;
            let mut r = (StatusCode::BAD_REQUEST, Json(json!({"error": "use_dpop_nonce", "error_description": "a nonce"}))).into_response();
            r.headers_mut().insert("DPoP-Nonce", "n-42".parse().unwrap());
            return r;
        }
    };
    o.proven.push(jkt.clone());
    let tt = if o.bearer_only { "Bearer" } else { "DPoP" };
    Json(json!({"access_token": format!("at-bound-to-{jkt}"), "refresh_token": "rt-1", "token_type": tt, "expires_in": 300})).into_response()
}

async fn stand_in(bearer_only: bool) -> (S, OidcClient) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}/op", l.local_addr().unwrap());
    let s: S = Arc::new(Mutex::new(Op { url: format!("{iss}/token"), bearer_only, ..Default::default() }));
    let d = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys"), "token_endpoint": format!("{iss}/token")});
    let app = Router::new().route("/op/.well-known/openid-configuration", get(move || async move { Json(d) })).route("/op/token", post(token)).with_state(s.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let disc = discover(&http, &iss).await.unwrap();
    (s, OidcClient::new(http, disc, "ao-cli", None, TokenAuth::Basic).unwrap())
}

#[tokio::test]
async fn the_token_request_proves_the_key_with_the_providers_nonce() {
    let (s, c) = stand_in(false).await;
    let k = Arc::new(DpopKey::generate().unwrap());
    let c = c.with_dpop(k.clone());
    let t = c.refresh("rt-0", &[]).await.unwrap();
    assert_eq!(t.token_type.as_deref(), Some("DPoP"));
    assert_eq!(t.access_token, format!("at-bound-to-{}", k.jkt()));
    let o = s.lock().unwrap();
    assert_eq!(o.nonce_asked, 1, "one use_dpop_nonce, then the proof with the nonce");
    assert_eq!(o.proven, vec![k.jkt().to_string()]);
}

#[tokio::test]
async fn a_bearer_answer_to_a_dpop_request_is_refused() {
    let (_s, c) = stand_in(true).await;
    let c = c.with_dpop(Arc::new(DpopKey::generate().unwrap()));
    let e = c.refresh("rt-0", &[]).await.unwrap_err().to_string();
    assert!(e.contains("does not bind tokens"), "{e}");
}

#[tokio::test]
async fn without_dpop_no_proof_is_sent() {
    let (_s, c) = stand_in(false).await;
    let e = c.refresh("rt-0", &[]).await.unwrap_err().to_string();
    assert!(e.contains("invalid_dpop_proof"), "{e}");
}
