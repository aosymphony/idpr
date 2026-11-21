//! Discovery and the keys over HTTP: a provider stand-in on the loopback
//! serves the discovery document and the keys with a cache header; the
//! token → principal path end to end (validate, map, assess, link).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::http::header;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use idnt_core::{AssuranceLevel, LinkOutcome, LinkStore, MemoryLinkStore, TenantId};
use idnt_oidc::{discover, http_client, HttpJwks, JwksCache, OidcAuthenticator, TokenValidator, ValidatorConfig};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

async fn provider() -> (String, Arc<AtomicUsize>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let iss = format!("{base}/realms/ao");
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    let jwk: Value = serde_json::from_str(&fixture("rsa1.jwk.json")).unwrap();
    let disc = json!({"issuer": iss, "jwks_uri": format!("{iss}/protocol/openid-connect/certs"), "acr_values_supported": ["0", "1"]});
    let app = Router::new().route("/realms/ao/.well-known/openid-configuration", get(move || async move { Json(disc) })).route(
        "/realms/ao/protocol/openid-connect/certs",
        get(move || {
            let jwk = jwk.clone();
            h.fetch_add(1, Ordering::SeqCst);
            async move { ([(header::CACHE_CONTROL, "max-age=600")], Json(json!({"keys": [jwk]}))).into_response() }
        }),
    );
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (iss, hits)
}

#[tokio::test]
async fn discovery_keys_and_a_principal() {
    let (iss, hits) = provider().await;
    let client = http_client(None, std::time::Duration::from_secs(5)).unwrap();
    let d = discover(&client, &iss).await.unwrap();
    assert_eq!(d.issuer, iss);
    // the issuer with a trailing slash is another issuer
    assert!(discover(&client, &format!("{iss}/")).await.is_err());
    let cache = Arc::new(JwksCache::with_defaults(Box::new(HttpJwks { client, uri: d.jwks_uri })));
    let v = Arc::new(TokenValidator::new(ValidatorConfig::new(&iss, &["ao-fleet"]).unwrap(), cache.clone()));
    let links = Arc::new(MemoryLinkStore::default());
    let auth = OidcAuthenticator::from_profile(v, &idnt_core::profile::keycloak(), "ao-fleet", links.clone(), Some("kc".into()));
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let c = json!({
        "iss": iss, "aud": ["ao-fleet", "account"], "sub": "f81d4fae", "exp": now + 300, "iat": now, "auth_time": now - 10, "sid": "s-1",
        "preferred_username": "anna", "email": "anna@example.org", "groups": ["/ao-users"],
        "realm_access": {"roles": ["ao-viewer"]}, "resource_access": {"ao-fleet": {"roles": ["x"]}},
        "acr": "urn:ao:acr:aal2", "amr": ["pwd", "otp"]
    });
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    let t = jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap();
    let p = auth.principal(&t).await.unwrap();
    assert_eq!(p.id.0, "anna");
    assert_eq!(p.groups, vec!["ao-users"]);
    assert_eq!(p.idp_roles, vec!["ao-viewer", "x"]);
    assert_eq!(p.assurance.level, AssuranceLevel::Aal2);
    assert_eq!(p.session.id, "s-1");
    assert_eq!(p.session.provider.as_deref(), Some("kc"));
    // the link was made at this first login and holds
    assert!(matches!(links.resolve(&TenantId::default(), &p.subject, "anna").await.unwrap(), LinkOutcome::Linked(_)));
    // the keys were fetched once and are cached (max-age=600)
    auth.principal(&t).await.unwrap();
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(cache.fetches(), 1);
}
