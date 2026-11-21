//! AGAINST A REAL KEYCLOAK (ignored by default; scripts/test/keycloak-it.sh
//! starts Keycloak in a container on the loopback, makes the test realm,
//! logs in through the browser form and runs this with `--ignored`):
//! discovery, the realm's keys, a real access token → the principal, and
//! the refusals (another audience, a tampered token, a made-up key id).
//!
//! IDNT_IT_KC_ISSUER   the realm's issuer (http://127.0.0.1:18080/realms/ao)
//! IDNT_IT_TOKEN_FILE  a file holding the access token of a browser login of `anna`

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use idnt_core::{AssuranceLevel, IdntError, MemoryLinkStore};
use idnt_oidc::{discover, http_client, HttpJwks, JwksCache, OidcAuthenticator, TokenValidator, ValidatorConfig};

fn env(k: &str) -> String {
    std::env::var(k).unwrap_or_else(|_| panic!("{k} is not set — run scripts/test/keycloak-it.sh"))
}

async fn validator(issuer: &str, aud: &str) -> (Arc<TokenValidator>, Arc<JwksCache>) {
    let client = http_client(None, Duration::from_secs(10)).unwrap();
    let d = discover(&client, issuer).await.unwrap();
    assert!(d.acr_values_supported.iter().any(|a| a == "urn:ao:acr:aal1"), "the realm names AO's acr values: {:?}", d.acr_values_supported);
    let cache = Arc::new(JwksCache::with_defaults(Box::new(HttpJwks { client, uri: d.jwks_uri })));
    (Arc::new(TokenValidator::new(ValidatorConfig::new(issuer, &[aud]).unwrap(), cache.clone())), cache)
}

#[tokio::test]
#[ignore = "needs a Keycloak container (scripts/test/keycloak-it.sh)"]
async fn a_keycloak_token_is_the_principal() {
    let issuer = env("IDNT_IT_KC_ISSUER");
    let token = std::fs::read_to_string(env("IDNT_IT_TOKEN_FILE")).unwrap().trim().to_string();
    let (v, cache) = validator(&issuer, "ao-fleet").await;
    let auth = OidcAuthenticator::from_profile(v.clone(), &idnt_core::profile::keycloak(), "ao-fleet", Arc::new(MemoryLinkStore::default()), Some("kc".into()));
    let p = auth.principal(&token).await.unwrap();
    assert_eq!(p.username, "anna");
    assert_eq!(p.groups, vec!["ao-users"]);
    assert!(p.idp_roles.contains(&"ao-viewer".to_string()), "{:?}", p.idp_roles);
    assert_eq!(p.email.as_deref(), Some("anna@example.org"));
    // the realm's acr.loa.map names level 1 urn:ao:acr:aal1; the AMR mapper reports nothing without reference values
    assert_eq!(p.assurance.raw.acr.as_deref(), Some("urn:ao:acr:aal1"));
    assert_eq!(p.assurance.level, AssuranceLevel::Aal1);
    assert!(p.assurance.auth_time.is_some(), "a browser login carries auth_time");
    // another audience
    let (other, _) = validator(&issuer, "another-service").await;
    assert!(matches!(other.validate(&token).await, Err(IdntError::WrongAudience { .. })));
    // a tampered payload
    let parts: Vec<&str> = token.split('.').collect();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let mut c: serde_json::Value = serde_json::from_slice(&b64.decode(parts[1]).unwrap()).unwrap();
    c["preferred_username"] = "admin".into();
    let forged = format!("{}.{}.{}", parts[0], b64.encode(c.to_string()), parts[2]);
    assert_eq!(v.validate(&forged).await.unwrap_err(), IdntError::BadSignature);
    // a made-up key id: refused without another fetch (the keys were just fetched)
    let mut h: serde_json::Value = serde_json::from_slice(&b64.decode(parts[0]).unwrap()).unwrap();
    h["kid"] = "made-up".into();
    let fetches = cache.fetches();
    let storm = format!("{}.{}.{}", b64.encode(h.to_string()), parts[1], parts[2]);
    assert!(matches!(v.validate(&storm).await, Err(IdntError::UnknownKey(_))));
    assert_eq!(cache.fetches(), fetches);
}
