//! Unit tests of every command: typed as on the command line (the clap
//! tree) and run in-process in a sandbox — AO_HOME, AO_DATA, the identity
//! file and the account store in a temp directory; the identity provider a
//! stand-in on the loopback serving the discovery document and the keys
//! (the oidc crate's test key), the tokens signed with that key. The
//! process environment is shared: every test holds LOCK.

use super::*;
use std::sync::{Mutex, MutexGuard, OnceLock};

use jsonwebtoken::{Algorithm, EncodingKey, Header};

static LOCK: Mutex<()> = Mutex::new(());

/// The process environment's lock (the manage module's tests take it too).
pub fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/../lib/oidc/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// The provider stand-in, started once on its own thread: its issuer.
fn issuer() -> &'static str {
    static ISS: OnceLock<String> = OnceLock::new();
    ISS.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async move {
                use axum::routing::get;
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let iss = format!("http://{}/realms/ao", l.local_addr().unwrap());
                let jwk: Value = serde_json::from_str(&fixture("rsa1.jwk.json")).unwrap();
                let disc = json!({"issuer": iss, "jwks_uri": format!("{iss}/protocol/openid-connect/certs"),
                    "authorization_endpoint": format!("{iss}/protocol/openid-connect/auth"), "token_endpoint": format!("{iss}/protocol/openid-connect/token"),
                    "device_authorization_endpoint": format!("{iss}/protocol/openid-connect/auth/device"),
                    "revocation_endpoint": format!("{iss}/protocol/openid-connect/revoke")});
                let nonces: std::sync::Arc<Mutex<std::collections::BTreeMap<String, String>>> = Default::default();
                let n2 = nonces.clone();
                let iss2 = iss.clone();
                let iss3 = iss.clone();
                let app = axum::Router::new()
                    .route("/realms/ao/.well-known/openid-configuration", get(move || async move { axum::Json(disc) }))
                    .route("/realms/ao/protocol/openid-connect/certs", get(move || async move { axum::Json(json!({"keys": [jwk]})) }))
                    // the person approves at once: the browser goes back with a code
                    .route("/realms/ao/protocol/openid-connect/auth", get(move |q: axum::extract::Query<std::collections::BTreeMap<String, String>>| {
                        let n = nonces.clone();
                        async move {
                            let code = format!("c-{}", q.0["state"]);
                            n.lock().unwrap().insert(code.clone(), q.0.get("nonce").cloned().unwrap_or_default());
                            axum::response::Redirect::to(&format!("{}?code={code}&state={}", q.0["redirect_uri"], q.0["state"]))
                        }
                    }))
                    .route("/realms/ao/protocol/openid-connect/auth/device", axum::routing::post(|| async { axum::Json(json!({"device_code": "dc-1", "user_code": "ABCD-EFGH", "verification_uri": "/device", "expires_in": 60, "interval": 1})) }))
                    .route("/realms/ao/protocol/openid-connect/token", axum::routing::post(move |f: axum::extract::Form<std::collections::BTreeMap<String, String>>| {
                        let n = n2.clone();
                        let iss = iss2.clone();
                        async move {
                            let client = f.0.get("client_id").cloned().unwrap_or_else(|| "ao-fleet".into());
                            // RFC 8693: a token for the audience asked, naming its kind
                            if f.0["grant_type"] == "urn:ietf:params:oauth:grant-type:token-exchange" {
                                let Some(aud) = f.0.get("audience").filter(|_| f.0.get("subject_token").is_some_and(|t| t.starts_with("eyJ"))) else {
                                    return (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_request"})));
                                };
                                return (axum::http::StatusCode::OK, axum::Json(json!({"access_token": signed(&iss, aud, None), "issued_token_type": "urn:ietf:params:oauth:token-type:access_token", "token_type": "Bearer", "expires_in": 120})));
                            }
                            let nonce = f.0.get("code").and_then(|c| n.lock().unwrap().remove(c));
                            if f.0["grant_type"] == "authorization_code" && nonce.is_none() {
                                return (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"})));
                            }
                            // the refresh: a known, unrevoked refresh token, rotated (RFC 6749 §6, RFC 9700 §4.14)
                            if f.0["grant_type"] == "refresh_token" {
                                let rt = f.0.get("refresh_token").cloned().unwrap_or_default();
                                let ok = { let mut l = refreshes().lock().unwrap(); let live = l.live.remove(&rt); l.used.push(rt.clone()); live };
                                if !ok {
                                    return (axum::http::StatusCode::BAD_REQUEST, axum::Json(json!({"error": "invalid_grant"})));
                                }
                            }
                            let rt = format!("rt-{}", idpr_oidc::random_token(12).unwrap());
                            refreshes().lock().unwrap().live.insert(rt.clone());
                            (axum::http::StatusCode::OK, axum::Json(json!({"access_token": signed(&iss, "ao-fleet", None), "id_token": signed(&iss, &client, nonce.as_deref()), "refresh_token": rt, "token_type": "Bearer", "expires_in": 300})))
                        }
                    }));
                let app = app.route("/realms/ao/protocol/openid-connect/revoke", axum::routing::post(|f: axum::extract::Form<std::collections::BTreeMap<String, String>>| async move {
                    // RFC 7009: a revoked refresh token is dead; 200 for any token
                    let mut l = refreshes().lock().unwrap();
                    let t = f.0.get("token").cloned().unwrap_or_default();
                    l.live.remove(&t);
                    l.revoked.push(format!("{}:{}", f.0.get("token_type_hint").cloned().unwrap_or_default(), if t.starts_with("rt-") { "rt" } else { "at" }));
                    axum::http::StatusCode::OK
                }));
                let _ = iss3;
                tx.send(iss).unwrap();
                axum::serve(l, app).await.unwrap();
            });
        });
        rx.recv().unwrap()
    })
}

/// The stand-in's refresh tokens: live, used, and what was revoked (hint:kind).
#[derive(Default)]
struct Refreshes {
    live: std::collections::BTreeSet<String>,
    used: Vec<String>,
    revoked: Vec<String>,
}

fn refreshes() -> &'static Mutex<Refreshes> {
    static R: OnceLock<Mutex<Refreshes>> = OnceLock::new();
    R.get_or_init(Default::default)
}

/// A token of the stand-in for anna (aal2) for an audience, with a nonce.
fn signed(iss: &str, aud: &str, nonce: Option<&str>) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut c = json!({"iss": iss, "aud": [aud], "azp": aud, "sub": "f81d4fae", "exp": now + 300, "iat": now, "auth_time": now - 2, "preferred_username": "anna", "groups": ["/ao-users"], "acr": "urn:ao:acr:aal2", "amr": ["pwd", "otp"]});
    if let Some(n) = nonce {
        c["nonce"] = json!(n);
    }
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

/// A token of the stand-in for anna, at `acr` (aal1–3), authenticated `ago` seconds ago.
fn token(acr: &str, ago: i64) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let c = json!({
        "iss": issuer(), "aud": ["ao-fleet"], "azp": "ao-fleet", "sub": "f81d4fae", "exp": now + 300, "iat": now, "auth_time": now - ago, "sid": "s-1",
        "preferred_username": "anna", "groups": ["/ao-users"], "acr": format!("urn:ao:acr:{acr}"), "amr": ["hwk", "user"]
    });
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

/// The sandbox: a fresh estate whose identity file names the stand-in.
fn sandbox() -> (MutexGuard<'static, ()>, tempfile::TempDir) {
    let g = LOCK.lock().unwrap_or_else(|p| p.into_inner());
    let d = tempfile::tempdir().unwrap();
    let home = d.path().join("home");
    std::fs::create_dir_all(home.join("config/idpr")).unwrap();
    std::fs::create_dir_all(d.path().join("data/ao")).unwrap();
    let ident = home.join("config/identity.yaml");
    std::fs::write(&ident, format!("providers:\n  - name: sso\n    kind: oidc\n    issuer: {}\n    client_id: ao-fleet\n", issuer())).unwrap();
    std::fs::write(home.join("config/idpr/idpr.yaml"), "provider: sso\nprofile: keycloak\n").unwrap();
    std::env::set_var("AO_HOME", &home);
    std::env::set_var("AO_DATA", d.path().join("data"));
    std::env::set_var("AO_IDENTITY_FILE", &ident);
    std::env::set_var("AO_USERS_FILE", d.path().join("data/ao/users.toml"));
    for v in ["AO_SESSION", "AO_IDPR_CONFIG", "AO_SESSION_FILE"] {
        std::env::remove_var(v);
    }
    std::env::set_var("AO_IDPR_TOKEN_DIR", d.path().join("tokens"));
    std::env::set_var("HOME", d.path().join("person"));
    std::env::set_var("AO_SESSION_FILE", d.path().join("no-session"));
    (g, d)
}

fn idpr(args: &[&str]) -> Result<(), Fail> {
    let cli = Cli::try_parse_from(std::iter::once("aoex-idpr").chain(args.iter().copied())).unwrap_or_else(|e| panic!("{args:?}: {e}"));
    run(cli)
}

fn code(r: Result<(), Fail>) -> u8 {
    match r {
        Ok(()) => 0,
        Err(Fail(c, _)) => c,
    }
}

// tests: check token
#[test]
fn check_token_validates_against_the_providers_published_keys() {
    let (_g, d) = sandbox();
    std::env::set_var("IDPR_UNIT_T", format!("Bearer {}", token("aal2", 10)));
    assert_eq!(code(idpr(&["check", "token", "--token-env", "IDPR_UNIT_T", "--output", "json"])), 0, "issuer and audience from the identity file");
    assert_eq!(code(idpr(&["check", "token", "--token-env", "IDPR_UNIT_T", "--issuer", issuer(), "--audience", "ao-fleet"])), 0);
    assert_eq!(code(idpr(&["check", "token", "--token-env", "IDPR_UNIT_T", "--issuer", issuer(), "--audience", "another-client"])), 1, "another audience");
    // a token signed by another key, a token file, and none at all
    let f = d.path().join("t.jwt");
    let mut forged = token("aal2", 10);
    forged.truncate(forged.len() - 4);
    forged.push_str("AAAA");
    std::fs::write(&f, &forged).unwrap();
    assert_eq!(code(idpr(&["check", "token", "--token-file", f.to_str().unwrap()])), 1, "a bad signature");
    assert_eq!(code(idpr(&["check", "token"])), 1, "no token");
    std::env::remove_var("IDPR_UNIT_T");
}

// tests: show principal, show assurance
#[test]
fn a_providers_token_becomes_the_principal_with_its_assurance_and_link() {
    let (_g, _d) = sandbox();
    std::env::set_var("IDPR_UNIT_T", token("aal3", 10));
    assert_eq!(code(idpr(&["show", "principal", "--token-env", "IDPR_UNIT_T", "--output", "json"])), 0);
    assert_eq!(code(idpr(&["show", "assurance", "--token-env", "IDPR_UNIT_T"])), 0);
    let src = TokenSource { token_file: None, token_env: Some("IDPR_UNIT_T".into()), provider: None, cached: false };
    let (p, link) = runtime().unwrap_or_else(|Fail(_, m)| panic!("{m}")).block_on(principal(&src)).unwrap_or_else(|Fail(_, m)| panic!("{m}"));
    assert_eq!(p.id.0, "anna");
    assert_eq!(p.assurance.level.as_str(), "aal3");
    assert_eq!(link, "first login", "no account holds anna's subject yet — idpr reads the links, op/usrm's login writes them");
    assert_eq!(code(idpr(&["show", "principal", "--token-env", "IDPR_UNIT_T", "--provider", "nope"])), 1, "an unknown provider");
    std::env::remove_var("IDPR_UNIT_T");
    assert_eq!(code(idpr(&["show", "principal"])), 1, "no token and no AO session");
}

// tests: check assurance, list requirements
#[test]
fn check_assurance_allows_or_asks_for_a_step_up_by_the_requirements() {
    let (_g, d) = sandbox();
    assert_eq!(code(idpr(&["list", "requirements", "--output", "json"])), 0);
    std::env::set_var("IDPR_UNIT_T", token("aal2", 10));
    assert_eq!(code(idpr(&["check", "assurance", "--action", "proj.read", "--token-env", "IDPR_UNIT_T"])), 0, "aal1 needed, aal2 held");
    assert_eq!(code(idpr(&["check", "assurance", "--action", "prot.backup.delete", "--token-env", "IDPR_UNIT_T"])), 1, "aal3 needed: a step-up");
    std::env::set_var("IDPR_UNIT_T", token("aal3", 3600));
    assert_eq!(code(idpr(&["check", "assurance", "--action", "prot.keys.rotate", "--token-env", "IDPR_UNIT_T", "--output", "json"])), 1, "aal3 an hour ago: too old for 5 minutes");
    std::env::set_var("IDPR_UNIT_T", token("aal3", 30));
    assert_eq!(code(idpr(&["check", "assurance", "--action", "prot.keys.rotate", "--token-env", "IDPR_UNIT_T"])), 0);
    // the estate raises a requirement: the file decides
    std::fs::write(d.path().join("home/config/idpr/idpr.yaml"), "provider: sso\nprofile: keycloak\nactions:\n  actions:\n    proj.read: { min: aal3 }\n  default: { min: aal2 }\n").unwrap();
    assert_eq!(code(idpr(&["list", "requirements"])), 0);
    std::env::set_var("IDPR_UNIT_T", token("aal2", 10));
    assert_eq!(code(idpr(&["check", "assurance", "--action", "proj.read", "--token-env", "IDPR_UNIT_T"])), 1, "raised to aal3");
    std::env::remove_var("IDPR_UNIT_T");
}

// tests: show profile, list profiles, show config
#[test]
fn profiles_and_the_configuration_in_force_show() {
    let (_g, _d) = sandbox();
    assert_eq!(code(idpr(&["list", "profiles", "--output", "json"])), 0);
    assert_eq!(code(idpr(&["show", "profile", "--profile", "keycloak"])), 0);
    assert_eq!(code(idpr(&["show", "profile", "--profile", "no-such-profile"])), 1);
    assert!(profile::by_name("keycloak").unwrap().built);
    assert_eq!(code(idpr(&["show", "config", "--output", "json"])), 0);
    std::fs::write(config_path(), "jwks: [broken\n").unwrap();
    assert_eq!(code(idpr(&["show", "config"])), 1, "a broken configuration is refused");
}

// tests: render manifest
#[test]
fn render_manifest_writes_aos_footprint_in_every_form() {
    let (_g, d) = sandbox();
    let out = d.path().join("manifest.yaml");
    assert_eq!(code(idpr(&["render", "manifest", "--redirect", "https://ao.example.org/*", "--out", out.to_str().unwrap()])), 0);
    let text = std::fs::read_to_string(&out).unwrap();
    // the estate's provider is an oidc provider with the keycloak profile: a keycloak manifest
    assert!(text.starts_with("# AO's footprint in keycloak realm ao — manifest "), "{text}");
    assert!(text.contains("https://ao.example.org/*"));
    // the same inputs render the same manifest (its hash in the head)
    let out2 = d.path().join("again.yaml");
    idpr(&["render", "manifest", "--redirect", "https://ao.example.org/*", "--out", out2.to_str().unwrap()]).ok();
    assert_eq!(std::fs::read_to_string(&out2).unwrap(), text);
    let tf = d.path().join("ao.tf");
    assert_eq!(code(idpr(&["render", "manifest", "--format", "terraform", "--cli-client", "ao-cli", "--out", tf.to_str().unwrap()])), 0);
    assert!(std::fs::read_to_string(&tf).unwrap().contains("resource \"keycloak_openid_client\" \"client_ao_cli\""));
    assert_eq!(code(idpr(&["render", "manifest", "--profile", "zitadel", "--format", "terraform"])), 0);
    for p in ["entra", "idra", "generic-oidc", "saml"] {
        assert_eq!(code(idpr(&["render", "manifest", "--profile", p])), 0, "{p}");
    }
    assert_eq!(code(idpr(&["render", "manifest", "--profile", "entra", "--format", "terraform"])), 0, "Entra ID is rendered as Terraform");
    assert_eq!(code(idpr(&["render", "manifest", "--profile", "idra", "--format", "terraform"])), 2, "idra: YAML only");
    assert_eq!(code(idpr(&["render", "manifest", "--profile", "keycloak", "--format", "metadata"])), 1, "metadata is the SAML SP's");
    assert_eq!(code(idpr(&["render", "manifest", "--profile", "okta"])), 1);
}

// tests: diff manifest, apply manifest
#[test]
fn diff_and_apply_need_a_management_account_and_apply_is_a_dry_run_by_default() {
    let (_g, _d) = sandbox();
    // no `manage:` in idpr's configuration: refused with the reason
    assert_eq!(code(idpr(&["diff", "manifest"])), 1);
    assert_eq!(code(idpr(&["apply", "manifest"])), 1);
    assert_eq!(code(idpr(&["apply", "manifest", "--dry-run", "maybe"])), 1, "true or false");
    // the drift and the apply against a provider: tests/manage.rs (a Keycloak and a ZITADEL stand-in), the live scenarios
}

// tests: login code, login device, logout
#[test]
fn the_logins_keep_the_token_for_the_reads_and_logout_drops_it() {
    let (_g, d) = sandbox();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    std::fs::write(d.path().join("home/config/idpr/idpr.yaml"), format!("provider: sso\nprofile: keycloak\ncli: {{ client_id: ao-cli, redirect_uri: 'http://127.0.0.1:{port}/callback' }}\n")).unwrap();
    // the device grant: the stand-in approves at the first poll
    assert_eq!(code(idpr(&["login", "device", "--timeout", "30", "--output", "json"])), 0);
    let kept = d.path().join("tokens/sso.json");
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(!std::fs::read_to_string(&kept).unwrap().is_empty());
    assert_eq!(code(idpr(&["show", "principal", "--cached", "true"])), 0, "the kept token is the caller");
    assert_eq!(code(idpr(&["check", "assurance", "--action", "proj.read", "--cached", "true"])), 0);
    assert_eq!(code(idpr(&["logout"])), 0);
    assert!(!kept.exists());
    assert_eq!(code(idpr(&["show", "principal", "--cached", "true"])), 1, "logged out");
    // the code login: idpr listens on the loopback; a browser follows the address it wrote
    let url_file = d.path().join("url");
    let uf = url_file.clone();
    let browser = std::thread::spawn(move || {
        for _ in 0..200 {
            if let Ok(u) = std::fs::read_to_string(&uf) {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                return rt.block_on(async move {
                    let c = idpr_oidc::http_client(None, std::time::Duration::from_secs(5)).unwrap();
                    let r = c.get(u.trim()).send().await.unwrap();
                    let back = r.headers()["location"].to_str().unwrap().to_string();
                    c.get(back).send().await.unwrap().status().as_u16()
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        0
    });
    assert_eq!(code(idpr(&["login", "code", "--timeout", "30", "--url-file", url_file.to_str().unwrap()])), 0);
    assert_eq!(browser.join().unwrap(), 200, "the loopback listener answered the browser");
    assert!(kept.exists());
    // a step-up the provider does not meet is refused (the stand-in proves aal2)
    let url_file2 = d.path().join("url2");
    let uf2 = url_file2.clone();
    let browser = std::thread::spawn(move || {
        for _ in 0..200 {
            if let Ok(u) = std::fs::read_to_string(&uf2) {
                let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
                return rt.block_on(async move {
                    let c = idpr_oidc::http_client(None, std::time::Duration::from_secs(5)).unwrap();
                    let r = c.get(u.trim()).send().await.unwrap();
                    assert!(u.contains("acr_values=urn%3Aao%3Aacr%3Aaal3"), "{u}");
                    let back = r.headers()["location"].to_str().unwrap().to_string();
                    c.get(back).send().await.unwrap().status().as_u16()
                });
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        0
    });
    assert_eq!(code(idpr(&["login", "code", "--min", "aal3", "--timeout", "30", "--url-file", url_file2.to_str().unwrap()])), 1);
    browser.join().unwrap();
}

// tests: login saml, check assertion
#[test]
fn saml_needs_its_configuration_and_refuses_what_it_cannot_verify() {
    let (_g, d) = sandbox();
    let resp = d.path().join("resp.b64");
    std::fs::write(&resp, "PHNhbWxwOlJlc3BvbnNlLz4=").unwrap();
    // no `saml:` section: refused
    assert_eq!(code(idpr(&["check", "assertion", "--response-file", resp.to_str().unwrap()])), 1);
    assert_eq!(code(idpr(&["login", "saml", "--timeout", "10"])), 1);
    // a configured provider (Keycloak 26.8.2's captured metadata): an old response is refused by its time window
    let fx = format!("{}/../lib/saml/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    std::fs::write(
        d.path().join("home/config/idpr/idpr.yaml"),
        format!("saml:\n  sp_entity_id: http://127.0.0.1:8975/saml\n  acs_url: http://127.0.0.1:8975/saml/acs\n  idp_metadata_file: {fx}/keycloak-26.8.2-idp-metadata.xml\n"),
    )
    .unwrap();
    let xml = d.path().join("resp.xml");
    std::fs::copy(format!("{fx}/keycloak-26.8.2-response.xml"), &xml).unwrap();
    assert_eq!(code(idpr(&["check", "assertion", "--response-file", xml.to_str().unwrap(), "--request-id", "_req1abc"])), 1, "expired");
    assert_eq!(code(idpr(&["render", "manifest", "--profile", "saml", "--format", "metadata"])), 0);
    // the happy path against a live Keycloak: the scenario live-keycloak-saml; the verification's own tests: lib/saml/tests
}

// tests: info, docs
#[test]
fn info_and_docs_describe_the_family() {
    let (_g, _d) = sandbox();
    assert_eq!(code(idpr(&["info", "--output", "json"])), 0);
    assert_eq!(code(idpr(&["docs"])), 0);
    assert_eq!(code(idpr(&["docs", "--name", "commands"])), 0);
    assert_eq!(code(idpr(&["docs", "--name", "no-such-document"])), 1);
}

// tests: logout, show principal
#[test]
fn an_ended_kept_token_is_renewed_and_logout_revokes_it() {
    let (_g, d) = sandbox();
    std::fs::write(d.path().join("home/config/idpr/idpr.yaml"), "provider: sso\nprofile: keycloak\ncli: { client_id: ao-cli }\n").unwrap();
    assert_eq!(code(idpr(&["login", "device", "--timeout", "30"])), 0);
    let kept = d.path().join("tokens/sso.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&kept).unwrap()).unwrap();
    let rt1 = v["refresh_token"].as_str().unwrap().to_string();
    assert_eq!(v["client"], "ao-cli");
    // the access token has ended: the read renews it with the refresh token, which rotates
    let mut ended = v.clone();
    ended["expires_at"] = json!(time::OffsetDateTime::now_utc().unix_timestamp() - 5);
    std::fs::write(&kept, ended.to_string()).unwrap();
    assert_eq!(code(idpr(&["show", "principal", "--cached", "true"])), 0, "renewed");
    let v2: Value = serde_json::from_str(&std::fs::read_to_string(&kept).unwrap()).unwrap();
    let rt2 = v2["refresh_token"].as_str().unwrap().to_string();
    assert_ne!(rt1, rt2, "the refresh token rotated");
    assert!(v2["expires_at"].as_i64().unwrap() > time::OffsetDateTime::now_utc().unix_timestamp());
    assert_eq!(v2["obtained_at"], v["obtained_at"], "the login's time stays");
    assert!(v2["renewed_at"].is_i64());
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&kept).unwrap().permissions().mode() & 0o777, 0o600);
    // the old refresh token is dead: an ended token holding it cannot be renewed
    let mut stale = v2.clone();
    stale["expires_at"] = json!(0);
    stale["refresh_token"] = json!(rt1);
    std::fs::write(&kept, stale.to_string()).unwrap();
    assert_eq!(code(idpr(&["show", "principal", "--cached", "true"])), 1, "a used refresh token is refused");
    // no refresh token kept: log in again
    let mut none = v2.clone();
    none["expires_at"] = json!(0);
    none["refresh_token"] = Value::Null;
    std::fs::write(&kept, none.to_string()).unwrap();
    match idpr(&["show", "principal", "--cached", "true"]) {
        Err(Fail(1, m)) => assert!(m.contains("no refresh token"), "{m}"),
        _ => panic!("an ended token without a refresh token must be refused"),
    }
    // logout revokes the refresh token, then the access token (RFC 7009), and drops the file
    std::fs::write(&kept, v2.to_string()).unwrap();
    let before = refreshes().lock().unwrap().revoked.len();
    assert_eq!(code(idpr(&["logout"])), 0);
    assert!(!kept.exists());
    let rv = refreshes().lock().unwrap().revoked[before..].to_vec();
    assert_eq!(rv, vec!["refresh_token:rt".to_string(), "access_token:at".to_string()]);
    assert!(!refreshes().lock().unwrap().live.contains(&rt2), "the refresh token is dead at the provider");
    // --revoke false only drops the file
    assert_eq!(code(idpr(&["login", "device", "--timeout", "30"])), 0);
    let before = refreshes().lock().unwrap().revoked.len();
    assert_eq!(code(idpr(&["logout", "--revoke", "false"])), 0);
    assert_eq!(refreshes().lock().unwrap().revoked.len(), before);
    assert!(!kept.exists());
}


/// A back-channel logout token of the stand-in for the client `aud`.
fn logout_token(sub: Option<&str>, sid: Option<&str>, nonce: bool) -> String {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let mut c = json!({"iss": issuer(), "aud": "ao-fleet", "iat": now, "exp": now + 120, "jti": idpr_oidc::random_token(12).unwrap(),
        "events": {"http://schemas.openid.net/event/backchannel-logout": {}}});
    if let Some(s) = sub {
        c["sub"] = json!(s);
    }
    if let Some(s) = sid {
        c["sid"] = json!(s);
    }
    if nonce {
        c["nonce"] = json!("n");
    }
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    h.typ = Some("logout+jwt".into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

// tests: revoke session, list revocations
#[test]
fn a_revoked_session_is_refused_on_the_token_path() {
    let (_g, d) = sandbox();
    std::env::set_var("IDPR_UNIT_T", token("aal2", 10));
    assert_eq!(code(idpr(&["list", "revocations"])), 0, "none yet");
    // a dry run records nothing
    assert_eq!(code(idpr(&["revoke", "session", "--sid", "s-1", "--dry-run", "true"])), 0);
    assert_eq!(code(idpr(&["show", "principal", "--token-env", "IDPR_UNIT_T"])), 0);
    // the session revoked: its tokens are refused by show principal and check token
    assert_eq!(code(idpr(&["revoke", "session", "--sid", "s-1", "--reason", "incident 7", "--output", "json"])), 0);
    match idpr(&["show", "principal", "--token-env", "IDPR_UNIT_T"]) {
        Err(Fail(1, m)) => assert!(m.contains("session ended at the provider") && m.contains("incident 7"), "{m}"),
        _ => panic!("a revoked session's token must be refused"),
    }
    assert_eq!(code(idpr(&["check", "token", "--token-env", "IDPR_UNIT_T"])), 1);
    assert_eq!(code(idpr(&["list", "revocations", "--output", "json"])), 0);
    let list = std::fs::read_to_string(d.path().join("data/idpr/revoked.jsonl")).unwrap();
    assert!(list.contains("\"sid\":\"s-1\"") && list.contains("incident 7"));
    // nothing named, or named twice
    assert_eq!(code(idpr(&["revoke", "session"])), 1);
    std::env::remove_var("IDPR_UNIT_T");
}

// tests: revoke session
#[test]
fn a_back_channel_logout_token_revokes_its_subject() {
    let (_g, d) = sandbox();
    let f = d.path().join("logout.jwt");
    // not a logout token: a nonce, neither sub nor sid, an access token
    for bad in [logout_token(Some("f81d4fae"), None, true), logout_token(None, None, false), token("aal2", 10)] {
        std::fs::write(&f, &bad).unwrap();
        assert_eq!(code(idpr(&["revoke", "session", "--logout-token-file", f.to_str().unwrap()])), 1);
    }
    assert!(!d.path().join("data/idpr/revoked.jsonl").exists(), "nothing recorded for a refused token");
    // the subject's token, issued BEFORE the logout: one issued a second after it is a new login's and stays good
    std::env::set_var("IDPR_UNIT_T", token("aal2", 10));
    // the provider's form body as it posts it
    std::fs::write(&f, format!("logout_token={}", logout_token(Some("f81d4fae"), None, false))).unwrap();
    assert_eq!(code(idpr(&["revoke", "session", "--logout-token-file", f.to_str().unwrap()])), 0);
    assert_eq!(code(idpr(&["show", "principal", "--token-env", "IDPR_UNIT_T"])), 1, "the subject's token issued before the logout");
    assert_eq!(code(idpr(&["revoke", "session", "--logout-token-file", f.to_str().unwrap(), "--sub", "x"])), 1, "named twice");
    std::env::remove_var("IDPR_UNIT_T");
}

// tests: request token
#[test]
fn a_token_is_exchanged_and_written_to_its_file_only() {
    let (_g, d) = sandbox();
    std::env::set_var("IDPR_UNIT_T", token("aal2", 10));
    let out = d.path().join("orders.jwt");
    let o = out.to_str().unwrap();
    // a dry run sends nothing and writes nothing
    assert_eq!(code(idpr(&["request", "token", "--token-env", "IDPR_UNIT_T", "--audience", "orders", "--out", o, "--dry-run", "true"])), 0);
    assert!(!out.exists());
    assert_eq!(code(idpr(&["request", "token", "--token-env", "IDPR_UNIT_T", "--audience", "orders", "--out", o, "--output", "json"])), 0);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
    // the issued token is the provider's for the audience asked
    let t = std::fs::read_to_string(&out).unwrap();
    std::env::set_var("IDPR_UNIT_T2", t.trim());
    assert_eq!(code(idpr(&["check", "token", "--token-env", "IDPR_UNIT_T2", "--issuer", issuer(), "--audience", "orders"])), 0);
    // refusals: no --out, nothing asked, a bad kind
    assert_eq!(code(idpr(&["request", "token", "--token-env", "IDPR_UNIT_T", "--audience", "orders"])), 1);
    assert_eq!(code(idpr(&["request", "token", "--token-env", "IDPR_UNIT_T", "--out", o])), 1);
    assert_eq!(code(idpr(&["request", "token", "--token-env", "IDPR_UNIT_T", "--audience", "orders", "--subject-token-type", "cookie", "--out", o])), 1);
    std::env::remove_var("IDPR_UNIT_T");
    std::env::remove_var("IDPR_UNIT_T2");
}
