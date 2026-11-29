//! THE TOKEN RULES, without a transport: one implementation for every
//! relying party of the fleet — [`crate::TokenValidator`] (the services,
//! keys from the cached JWKS) and op/user's OpenID Connect and Keycloak
//! providers (their keys fetched by user-lib's own client) check a token
//! with [`check_with_key`] and an ID token's login with [`check_id_token`].
//!
//! - the algorithm on the allowlist, by its exact name (`none` and the HMAC
//!   algorithms never: [`Rules::new`] refuses them);
//! - critical header extensions refused (RFC 7515 §4.1.11);
//! - the key one the provider published ([`find_key`]: by its id, or the
//!   only one when the token names none) — never one the token brings;
//!   a published key's own `alg` must be the token's;
//! - the signature, the issuer exactly, the audience among the token's
//!   (when the rules name one), `exp`/`nbf` with the skew, the required
//!   claims;
//! - `iat` not in the future beyond the skew.

use std::time::Duration;

use base64::Engine;
use idnt_core::{IdntError, Result};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;

/// The algorithms accepted by default.
pub const DEFAULT_ALGORITHMS: &[Algorithm] = &[Algorithm::RS256, Algorithm::PS256, Algorithm::ES256, Algorithm::EdDSA];

/// The clock skew `exp`, `nbf` and `iat` are checked with.
pub const DEFAULT_SKEW: Duration = Duration::from_secs(60);

/// What a token must satisfy.
#[derive(Debug, Clone)]
pub struct Rules {
    /// the issuer, compared exactly
    pub issuer: String,
    /// the token must carry one of these; empty = the caller checks the
    /// audience itself (an access token's `azp`)
    pub audiences: Vec<String>,
    pub algorithms: Vec<Algorithm>,
    pub skew: Duration,
    /// the registered claims that must be there (`exp`, `iss`, `aud`, `sub`,
    /// `iat`); `exp` named is also checked
    pub required: Vec<String>,
}

impl Rules {
    /// The rules for `issuer`; an HMAC algorithm, an empty allowlist or an
    /// empty issuer is refused.
    pub fn new(issuer: &str, audiences: &[&str], algorithms: &[Algorithm], required: &[&str]) -> Result<Rules> {
        if issuer.trim().is_empty() {
            return Err(IdntError::Config("the issuer is empty".into()));
        }
        if let Some(a) = algorithms.iter().find(|a| matches!(a, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512)) {
            return Err(IdntError::Config(format!("{a:?} is an HMAC algorithm — only asymmetric signatures are accepted from a provider")));
        }
        if algorithms.is_empty() {
            return Err(IdntError::Config("the algorithm allowlist is empty".into()));
        }
        Ok(Rules {
            issuer: issuer.to_string(),
            audiences: audiences.iter().filter(|a| !a.trim().is_empty()).map(|a| a.to_string()).collect(),
            algorithms: algorithms.to_vec(),
            skew: DEFAULT_SKEW,
            required: required.iter().map(|r| r.to_string()).collect(),
        })
    }
}

/// The header's `alg`, `kid` and whole JSON, read without trusting anything.
pub fn header(token: &str) -> Result<(String, Option<String>, Value)> {
    let mut parts = token.split('.');
    let (Some(h), Some(_), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return Err(IdntError::Malformed("not three dot-separated parts".into()));
    };
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(h.trim_end_matches('=')).map_err(|_| IdntError::Malformed("the header is not base64url".into()))?;
    let v: Value = serde_json::from_slice(&bytes).map_err(|_| IdntError::Malformed("the header is not JSON".into()))?;
    let alg = v.get("alg").and_then(Value::as_str).ok_or_else(|| IdntError::Malformed("the header names no alg".into()))?.to_string();
    let kid = v.get("kid").and_then(Value::as_str).map(str::to_string);
    Ok((alg, kid, v))
}

/// The published key a token names: by its id, or — the token naming none
/// — the only key the provider publishes.
pub fn find_key<'a>(keys: &'a JwkSet, kid: Option<&str>) -> Option<&'a Jwk> {
    match kid {
        Some(k) => keys.find(k),
        None if keys.keys.len() == 1 => Some(&keys.keys[0]),
        None => None,
    }
}

fn alg_name(a: &Algorithm) -> String {
    format!("{a:?}")
}

fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// CHECK A TOKEN with the published key it names → its verified claims.
pub fn check_with_key(token: &str, jwk: &Jwk, rules: &Rules) -> Result<Value> {
    let (alg, kid, head) = header(token)?;
    // 1. the algorithm: on the allowlist, by its exact name (`none`, `HS256`, `RS256 ` never pass)
    let Some(algorithm) = rules.algorithms.iter().find(|a| alg_name(a) == alg).copied() else {
        return Err(IdntError::AlgorithmRefused(alg));
    };
    // critical extensions are not understood here → refused (RFC 7515 §4.1.11)
    if head.get("crit").is_some() {
        return Err(IdntError::Malformed("the header names critical extensions".into()));
    }
    // 2. the key: the published one; its own algorithm, when it states one, is the token's
    if let Some(ka) = jwk.common.key_algorithm {
        if format!("{ka:?}") != alg {
            return Err(IdntError::AlgorithmRefused(format!("{alg} (the published key is for {ka:?})")));
        }
    }
    let key = DecodingKey::from_jwk(jwk).map_err(|e| IdntError::Provider(format!("the published key {}: {e}", kid.as_deref().unwrap_or(""))))?;
    // 3. signature, issuer, audience, exp, nbf, the required claims
    let mut v = Validation::new(algorithm);
    v.leeway = rules.skew.as_secs();
    v.validate_exp = rules.required.iter().any(|r| r == "exp");
    v.validate_nbf = true;
    v.set_issuer(&[rules.issuer.as_str()]);
    if rules.audiences.is_empty() {
        v.validate_aud = false;
    } else {
        v.set_audience(&rules.audiences);
    }
    let required: Vec<&str> = rules.required.iter().map(String::as_str).collect();
    v.set_required_spec_claims(&required);
    let data = jsonwebtoken::decode::<Value>(token, &key, &v).map_err(|e| match e.kind() {
        ErrorKind::InvalidSignature => IdntError::BadSignature,
        ErrorKind::ExpiredSignature => IdntError::Time("expired".into()),
        ErrorKind::ImmatureSignature => IdntError::Time("not yet valid (nbf)".into()),
        ErrorKind::InvalidIssuer => IdntError::WrongIssuer { got: "(another)".into(), want: rules.issuer.clone() },
        ErrorKind::InvalidAudience => IdntError::WrongAudience { want: rules.audiences.join(" | ") },
        ErrorKind::InvalidAlgorithm => IdntError::AlgorithmRefused(format!("{alg} (does not fit the published key)")),
        ErrorKind::MissingRequiredClaim(c) => IdntError::Claim(format!("{c}: missing")),
        _ => IdntError::Malformed(e.to_string()),
    })?;
    let c = data.claims;
    // the issuer's exact words (jsonwebtoken compares exactly; named here for the message)
    if c.get("iss").is_some() || rules.required.iter().any(|r| r == "iss") {
        let iss = c.get("iss").and_then(Value::as_str).unwrap_or_default().to_string();
        if iss != rules.issuer {
            return Err(IdntError::WrongIssuer { got: iss, want: rules.issuer.clone() });
        }
    }
    // 4. iat not in the future (beyond the skew)
    if let Some(iat) = c.get("iat").and_then(Value::as_i64) {
        if iat > now_secs() + rules.skew.as_secs() as i64 {
            return Err(IdntError::Time(format!("issued in the future (iat {} s ahead)", iat - now_secs())));
        }
    }
    Ok(c)
}

/// AN ID TOKEN'S LOGIN: the nonce this login sent (when given), and — a
/// token for several audiences — its `azp` this client (OpenID Connect
/// Core 3.1.3.7: a token for several audiences names its authorized party;
/// one without `azp` is refused too).
pub fn check_id_token(claims: &Value, client_id: &str, nonce: Option<&str>) -> Result<()> {
    if let Some(n) = nonce {
        if claims.get("nonce").and_then(Value::as_str) != Some(n) {
            return Err(IdntError::Claim("nonce: the ID token's nonce is not this login's (a replayed token?)".into()));
        }
    }
    if let Some(Value::Array(a)) = claims.get("aud") {
        if a.len() > 1 && claims.get("azp").and_then(Value::as_str) != Some(client_id) {
            return Err(IdntError::Claim("azp: the ID token has several audiences and its azp is not this client".into()));
        }
    }
    Ok(())
}

/// PKCE (RFC 7636): the S256 challenge of a verifier.
pub fn pkce_challenge(verifier: &str) -> String {
    use sha2::Digest;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(verifier.as_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_never_enters_the_rules() {
        assert!(Rules::new("https://i", &["a"], &[Algorithm::RS256, Algorithm::HS256], &["exp"]).is_err());
        assert!(Rules::new("https://i", &["a"], &[], &["exp"]).is_err());
        assert!(Rules::new("", &["a"], &[Algorithm::RS256], &["exp"]).is_err());
        assert!(Rules::new("https://i", &[], &[Algorithm::RS256], &["exp"]).unwrap().audiences.is_empty());
    }

    #[test]
    fn headers_are_read_without_trust() {
        assert!(matches!(header("a.b"), Err(IdntError::Malformed(_))));
        assert!(matches!(header("a.b.c.d"), Err(IdntError::Malformed(_))));
        assert!(matches!(header("!!.b.c"), Err(IdntError::Malformed(_))));
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        assert_eq!(header(&format!("{h}.e30.")).unwrap().0, "none");
    }

    #[test]
    fn an_id_tokens_login() {
        let c = serde_json::json!({"nonce": "n1", "aud": ["ao", "other"], "azp": "ao"});
        assert!(check_id_token(&c, "ao", Some("n1")).is_ok());
        assert!(check_id_token(&c, "ao", Some("n2")).is_err());
        assert!(check_id_token(&c, "other", None).is_err());
        let no_azp = serde_json::json!({"aud": ["ao", "other"]});
        assert!(check_id_token(&no_azp, "ao", None).is_err(), "several audiences, no azp");
        assert!(check_id_token(&serde_json::json!({"aud": "ao"}), "ao", None).is_ok());
    }

    #[test]
    fn a_key_is_found_by_its_id_or_alone() {
        let one: JwkSet = serde_json::from_value(serde_json::json!({"keys": [{"kty": "EC", "crv": "P-256", "kid": "a", "x": "MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4", "y": "4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM"}]})).unwrap();
        assert!(find_key(&one, Some("a")).is_some());
        assert!(find_key(&one, None).is_some());
        assert!(find_key(&one, Some("b")).is_none());
        let mut two = one.clone();
        let mut k = two.keys[0].clone();
        k.common.key_id = Some("b".into());
        two.keys.push(k);
        assert!(find_key(&two, None).is_none(), "several keys and none named");
    }
}
