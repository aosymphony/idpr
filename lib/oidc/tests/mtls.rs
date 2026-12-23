//! Mutual TLS at the provider (RFC 8705): the HTTP client presents its
//! certificate to a server that asks for one (OpenSSL `s_server -Verify`)
//! and is refused without it; a client with a certificate calls the
//! provider's `mtls_endpoint_aliases` and authenticates by it
//! (`tls_client_auth`: no secret in the request).

use std::collections::BTreeMap;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::{Form, State};
use axum::http::HeaderMap;
use axum::routing::{get, post};
use axum::{Json, Router};
use fndn_tls::testkit::{CertKind, TestPki};
use idpr_oidc::{discover, http_client, http_client_with_identity, OidcClient, TokenAuth};
use serde_json::json;

#[tokio::test]
async fn the_client_certificate_is_presented() {
    if Command::new("openssl").arg("version").output().is_err() {
        eprintln!("no openssl: skipped");
        return;
    }
    let pki = TestPki::new(CertKind::EcdsaP256).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&pki.key_pem, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut srv = Command::new("openssl")
        .args(["s_server", "-accept", "127.0.0.1:0", "-www", "-Verify", "1", "-verify_return_error"])
        .arg("-cert").arg(&pki.cert_pem).arg("-key").arg(&pki.key_pem).arg("-CAfile").arg(&pki.ca_pem)
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    // the port s_server bound (its output drained to the end, so it never writes into a closed pipe)
    let out = srv.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::BufRead;
        for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
            if let Some(a) = l.trim().strip_prefix("ACCEPT ") {
                let _ = tx.send(a.rsplit(':').next().unwrap_or("0").parse::<u16>().unwrap_or(0));
            }
        }
    });
    let port = rx.recv_timeout(Duration::from_secs(10)).unwrap();
    let url = format!("https://localhost:{port}/");
    let with = http_client_with_identity(Some(&pki.ca_pem), &pki.cert_pem, &pki.key_pem, Duration::from_secs(10)).unwrap();
    let page = with.get(&url).send().await.unwrap().text().await.unwrap();
    assert!(page.contains("Cipher") || page.contains("CIPHER") || !page.is_empty(), "{page}");
    let without = http_client(Some(&pki.ca_pem), Duration::from_secs(10)).unwrap();
    assert!(without.get(&url).send().await.is_err(), "no certificate: the handshake fails");
    let _ = srv.kill();
    let _ = srv.wait();
    // a key others may read is refused
    std::fs::set_permissions(&pki.key_pem, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(http_client_with_identity(Some(&pki.ca_pem), &pki.cert_pem, &pki.key_pem, Duration::from_secs(10)).is_err());
}

type S = Arc<Mutex<Vec<(String, bool, bool)>>>;

#[tokio::test]
async fn a_certificate_client_calls_the_aliases_without_a_secret() {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let iss = format!("http://{}/op", l.local_addr().unwrap());
    let seen: S = Arc::default();
    let d = json!({"issuer": iss, "jwks_uri": format!("{iss}/keys"), "token_endpoint": format!("{iss}/token"), "mtls_endpoint_aliases": {"token_endpoint": format!("{iss}/mtls/token")}});
    async fn tok(State(s): State<S>, h: HeaderMap, Form(f): Form<BTreeMap<String, String>>) -> Json<serde_json::Value> {
        s.lock().unwrap().push(("seen".into(), h.contains_key("authorization"), f.contains_key("client_secret")));
        Json(json!({"access_token": "at", "token_type": "Bearer", "expires_in": 60, "client": f.get("client_id")}))
    }
    let app = Router::new()
        .route("/op/.well-known/openid-configuration", get(move || async move { Json(d) }))
        .route("/op/mtls/token", post(tok))
        .route("/op/token", post(|| async { (axum::http::StatusCode::BAD_REQUEST, Json(json!({"error": "not_the_alias"}))) }))
        .with_state(seen.clone());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    let http = http_client(None, Duration::from_secs(5)).unwrap();
    let disc = discover(&http, &iss).await.unwrap();
    let plain = OidcClient::new(http.clone(), disc.clone(), "ao-cli", None, TokenAuth::Basic).unwrap();
    assert!(plain.refresh("rt", &[]).await.unwrap_err().to_string().contains("not_the_alias"));
    let c = OidcClient::new(http.clone(), disc, "ao-cli", None, TokenAuth::Basic).unwrap().with_mtls(http, true);
    assert_eq!(c.token_auth, TokenAuth::TlsClientAuth);
    assert!(c.confidential());
    c.refresh("rt", &[]).await.unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![("seen".to_string(), false, false)], "the alias; no basic header, no secret");
}
