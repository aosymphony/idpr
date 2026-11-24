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
                let disc = json!({"issuer": iss, "jwks_uri": format!("{iss}/protocol/openid-connect/certs")});
                let app = axum::Router::new()
                    .route("/realms/ao/.well-known/openid-configuration", get(move || async move { axum::Json(disc) }))
                    .route("/realms/ao/protocol/openid-connect/certs", get(move || async move { axum::Json(json!({"keys": [jwk]})) }));
                tx.send(iss).unwrap();
                axum::serve(l, app).await.unwrap();
            });
        });
        rx.recv().unwrap()
    })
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
    std::fs::create_dir_all(home.join("config/idnt")).unwrap();
    std::fs::create_dir_all(d.path().join("data/ao")).unwrap();
    let ident = home.join("config/identity.yaml");
    std::fs::write(&ident, format!("providers:\n  - name: sso\n    kind: oidc\n    issuer: {}\n    client_id: ao-fleet\n", issuer())).unwrap();
    std::fs::write(home.join("config/idnt/idnt.yaml"), "provider: sso\nprofile: keycloak\n").unwrap();
    std::env::set_var("AO_HOME", &home);
    std::env::set_var("AO_DATA", d.path().join("data"));
    std::env::set_var("AO_IDENTITY_FILE", &ident);
    std::env::set_var("AO_USERS_FILE", d.path().join("data/ao/users.toml"));
    for v in ["AO_SESSION", "AO_IDNT_CONFIG", "AO_SESSION_FILE"] {
        std::env::remove_var(v);
    }
    std::env::set_var("AO_SESSION_FILE", d.path().join("no-session"));
    (g, d)
}

fn idnt(args: &[&str]) -> Result<(), Fail> {
    let cli = Cli::try_parse_from(std::iter::once("aoex-idnt").chain(args.iter().copied())).unwrap_or_else(|e| panic!("{args:?}: {e}"));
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
    std::env::set_var("IDNT_UNIT_T", format!("Bearer {}", token("aal2", 10)));
    assert_eq!(code(idnt(&["check", "token", "--token-env", "IDNT_UNIT_T", "--json"])), 0, "issuer and audience from the identity file");
    assert_eq!(code(idnt(&["check", "token", "--token-env", "IDNT_UNIT_T", "--issuer", issuer(), "--audience", "ao-fleet"])), 0);
    assert_eq!(code(idnt(&["check", "token", "--token-env", "IDNT_UNIT_T", "--issuer", issuer(), "--audience", "another-client"])), 1, "another audience");
    // a token signed by another key, a token file, and none at all
    let f = d.path().join("t.jwt");
    let mut forged = token("aal2", 10);
    forged.truncate(forged.len() - 4);
    forged.push_str("AAAA");
    std::fs::write(&f, &forged).unwrap();
    assert_eq!(code(idnt(&["check", "token", "--token-file", f.to_str().unwrap()])), 1, "a bad signature");
    assert_eq!(code(idnt(&["check", "token"])), 1, "no token");
    std::env::remove_var("IDNT_UNIT_T");
}

// tests: show principal, show assurance
#[test]
fn a_providers_token_becomes_the_principal_with_its_assurance_and_link() {
    let (_g, _d) = sandbox();
    std::env::set_var("IDNT_UNIT_T", token("aal3", 10));
    assert_eq!(code(idnt(&["show", "principal", "--token-env", "IDNT_UNIT_T", "--json"])), 0);
    assert_eq!(code(idnt(&["show", "assurance", "--token-env", "IDNT_UNIT_T"])), 0);
    let src = TokenSource { token_file: None, token_env: Some("IDNT_UNIT_T".into()), provider: None };
    let (p, link) = runtime().unwrap_or_else(|Fail(_, m)| panic!("{m}")).block_on(principal(&src)).unwrap_or_else(|Fail(_, m)| panic!("{m}"));
    assert_eq!(p.id.0, "anna");
    assert_eq!(p.assurance.level.as_str(), "aal3");
    assert_eq!(link, "first login", "no account holds anna's subject yet — idnt reads the links, op/user's login writes them");
    assert_eq!(code(idnt(&["show", "principal", "--token-env", "IDNT_UNIT_T", "--provider", "nope"])), 1, "an unknown provider");
    std::env::remove_var("IDNT_UNIT_T");
    assert_eq!(code(idnt(&["show", "principal"])), 1, "no token and no AO session");
}

// tests: check assurance, list requirements
#[test]
fn check_assurance_allows_or_asks_for_a_step_up_by_the_requirements() {
    let (_g, d) = sandbox();
    assert_eq!(code(idnt(&["list", "requirements", "--json"])), 0);
    std::env::set_var("IDNT_UNIT_T", token("aal2", 10));
    assert_eq!(code(idnt(&["check", "assurance", "--action", "proj.read", "--token-env", "IDNT_UNIT_T"])), 0, "aal1 needed, aal2 held");
    assert_eq!(code(idnt(&["check", "assurance", "--action", "prot.backup.delete", "--token-env", "IDNT_UNIT_T"])), 1, "aal3 needed: a step-up");
    std::env::set_var("IDNT_UNIT_T", token("aal3", 3600));
    assert_eq!(code(idnt(&["check", "assurance", "--action", "prot.keys.rotate", "--token-env", "IDNT_UNIT_T", "--json"])), 1, "aal3 an hour ago: too old for 5 minutes");
    std::env::set_var("IDNT_UNIT_T", token("aal3", 30));
    assert_eq!(code(idnt(&["check", "assurance", "--action", "prot.keys.rotate", "--token-env", "IDNT_UNIT_T"])), 0);
    // the estate raises a requirement: the file decides
    std::fs::write(d.path().join("home/config/idnt/idnt.yaml"), "provider: sso\nprofile: keycloak\nactions:\n  actions:\n    proj.read: { min: aal3 }\n  default: { min: aal2 }\n").unwrap();
    assert_eq!(code(idnt(&["list", "requirements"])), 0);
    std::env::set_var("IDNT_UNIT_T", token("aal2", 10));
    assert_eq!(code(idnt(&["check", "assurance", "--action", "proj.read", "--token-env", "IDNT_UNIT_T"])), 1, "raised to aal3");
    std::env::remove_var("IDNT_UNIT_T");
}

// tests: show profile, list profiles, show config
#[test]
fn profiles_and_the_configuration_in_force_show() {
    let (_g, _d) = sandbox();
    assert_eq!(code(idnt(&["list", "profiles", "--json"])), 0);
    assert_eq!(code(idnt(&["show", "profile", "keycloak"])), 0);
    assert_eq!(code(idnt(&["show", "profile", "no-such-profile"])), 1);
    assert!(profile::by_name("keycloak").unwrap().built);
    assert_eq!(code(idnt(&["show", "config", "--json"])), 0);
    std::fs::write(config_path(), "jwks: [broken\n").unwrap();
    assert_eq!(code(idnt(&["show", "config"])), 1, "a broken configuration is refused");
}

// tests: render manifest, diff manifest
#[test]
fn render_manifest_writes_aos_footprint_and_diff_is_not_built() {
    let (_g, d) = sandbox();
    let out = d.path().join("manifest.yaml");
    assert_eq!(code(idnt(&["render", "manifest", "--redirect", "https://ao.example.org/*", "--out", out.to_str().unwrap()])), 0);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.starts_with("# AO's footprint in keycloak realm ao — manifest "), "{text}");
    assert!(text.contains("https://ao.example.org/*"));
    // the same inputs render the same manifest (its hash in the head)
    let out2 = d.path().join("again.yaml");
    idnt(&["render", "manifest", "--redirect", "https://ao.example.org/*", "--out", out2.to_str().unwrap()]).ok();
    assert_eq!(std::fs::read_to_string(&out2).unwrap(), text);
    assert_eq!(code(idnt(&["render", "manifest", "--format", "terraform"])), 2);
    assert_eq!(code(idnt(&["diff", "manifest"])), 2);
}

// tests: info, docs
#[test]
fn info_and_docs_describe_the_family() {
    let (_g, _d) = sandbox();
    assert_eq!(code(idnt(&["info", "--json"])), 0);
    assert_eq!(code(idnt(&["docs"])), 0);
    assert_eq!(code(idnt(&["docs", "--name", "commands"])), 0);
    assert_eq!(code(idnt(&["docs", "--name", "no-such-document"])), 1);
}
