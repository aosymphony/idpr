//! OpenID Connect Back-Channel Logout on the token path: the provider's
//! logout token verified (the provider's key, the client as audience, the
//! event, sub or sid, no nonce, a jti used once), recorded, and the
//! subject's or session's tokens refused by the authenticator.

use std::sync::Arc;

use async_trait::async_trait;
use idpr_core::{IdprError, MemoryLinkStore, PrincipalResolver, Result, RevocationList};
use idpr_oidc::dpop::ReplayGuard;
use idpr_oidc::{verify_logout_token, JwksCache, JwksSource, KeySet, OidcAuthenticator, TokenValidator, ValidatorConfig};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};

const ISS: &str = "https://kc.test/realms/ao";

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

struct Keys;

#[async_trait]
impl JwksSource for Keys {
    async fn fetch(&self) -> Result<KeySet> {
        Ok(KeySet { keys: JwkSet { keys: vec![serde_json::from_str(&fixture("rsa1.jwk.json")).unwrap()] }, max_age: None })
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn sign(typ: &str, c: Value) -> String {
    let mut h = Header::new(Algorithm::RS256);
    h.kid = Some("rsa1".into());
    h.typ = Some(typ.into());
    jsonwebtoken::encode(&h, &c, &EncodingKey::from_rsa_pem(fixture("rsa1.pem").as_bytes()).unwrap()).unwrap()
}

fn logout(extra: Value) -> String {
    let mut c = json!({"iss": ISS, "aud": "ao-fleet", "iat": now(), "exp": now() + 120, "jti": format!("j-{}", rand()), "events": {"http://schemas.openid.net/event/backchannel-logout": {}}, "sub": "u-1"});
    for (k, v) in extra.as_object().unwrap() {
        if v.is_null() {
            c.as_object_mut().unwrap().remove(k);
        } else {
            c[k] = v.clone();
        }
    }
    sign("logout+jwt", c)
}

fn rand() -> String {
    idpr_oidc::random_token(8).unwrap()
}

fn validator() -> TokenValidator {
    TokenValidator::new(ValidatorConfig::new(ISS, &["ao-fleet"]).unwrap(), Arc::new(JwksCache::with_defaults(Box::new(Keys))))
}

#[tokio::test]
async fn a_logout_token_is_verified_by_the_rules() {
    let v = validator();
    let g = ReplayGuard::default();
    let lt = verify_logout_token(&v, &logout(json!({"sid": "s-1"})), &g).await.unwrap();
    assert_eq!((lt.sub.as_deref(), lt.sid.as_deref()), (Some("u-1"), Some("s-1")));
    // a session alone
    verify_logout_token(&v, &logout(json!({"sub": null, "sid": "s-2"})), &g).await.unwrap();
    // the refusals
    for (bad, why) in [
        (logout(json!({"sub": null})), "sub, sid"),
        (logout(json!({"nonce": "n"})), "nonce"),
        (logout(json!({"events": {"other": {}}})), "events"),
        (logout(json!({"jti": null})), "jti"),
        (logout(json!({"aud": "another"})), "audience"),
        (logout(json!({"iat": null})), "iat"),
        (sign("at+jwt", json!({"iss": ISS, "aud": "ao-fleet", "iat": now(), "exp": now() + 60, "sub": "u-1", "jti": "x", "events": {"http://schemas.openid.net/event/backchannel-logout": {}}})), "typ"),
    ] {
        let e = verify_logout_token(&v, &bad, &g).await.unwrap_err().to_string();
        assert!(e.contains(why), "{why}: {e}");
    }
    // the same token twice
    let t = logout(json!({}));
    verify_logout_token(&v, &t, &g).await.unwrap();
    assert!(verify_logout_token(&v, &t, &g).await.unwrap_err().to_string().contains("replay"));
}

fn access(sub: &str, sid: Option<&str>, iat: i64) -> String {
    // one name per person: the link store binds a name to one subject
    let name = if sub == "u-1" { "anna" } else { "bert" };
    let mut c = json!({"iss": ISS, "aud": "ao-fleet", "sub": sub, "preferred_username": name, "iat": iat, "exp": now() + 300});
    if let Some(s) = sid {
        c["sid"] = json!(s);
    }
    sign("JWT", c)
}

#[tokio::test]
async fn the_authenticator_refuses_what_the_provider_ended() {
    let d = tempfile::tempdir().unwrap();
    let list = Arc::new(RevocationList::open(&d.path().join("revoked.jsonl")));
    let v = Arc::new(validator());
    let mut a = OidcAuthenticator::from_profile(v.clone(), &idpr_core::profile::keycloak(), "ao-fleet", Arc::new(MemoryLinkStore::default()), None);
    a.revocations = Some(list.clone());
    let before = access("u-1", Some("s-1"), now() - 30);
    a.resolve(&before).await.unwrap();
    let lt = verify_logout_token(&v, &logout(json!({"sid": "s-1"})), &ReplayGuard::default()).await.unwrap();
    list.record(lt.revocation(3600)).unwrap();
    let e = a.resolve(&before).await.unwrap_err();
    assert!(matches!(e, IdprError::Claim(ref m) if m.contains("ended at the provider")), "{e}");
    // another session of the person, issued later: passes
    a.resolve(&access("u-1", Some("s-2"), now() + 5)).await.unwrap();
    // another person: passes
    a.resolve(&access("u-2", Some("s-9"), now() - 30)).await.unwrap();
}
