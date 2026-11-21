//! THE TOKEN RULES.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use idnt_core::{IdntError, RawIdentity, Result};
use jsonwebtoken::errors::ErrorKind;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value;

use crate::jwks::JwksCache;

/// The algorithms accepted by default.
pub const DEFAULT_ALGORITHMS: &[Algorithm] = &[Algorithm::RS256, Algorithm::PS256, Algorithm::ES256, Algorithm::EdDSA];

/// The clock skew `exp`, `nbf` and `iat` are checked with.
pub const DEFAULT_SKEW: Duration = Duration::from_secs(60);

/// What a token must satisfy.
#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    /// the issuer, compared exactly
    pub issuer: String,
    /// the token must carry one of these audiences
    pub audiences: Vec<String>,
    pub algorithms: Vec<Algorithm>,
    pub skew: Duration,
}

impl ValidatorConfig {
    /// The rules with the default allowlist and skew. An empty audience
    /// list is refused: every service names its audience.
    pub fn new(issuer: &str, audiences: &[&str]) -> Result<Self> {
        Self::with_algorithms(issuer, audiences, DEFAULT_ALGORITHMS)
    }

    /// The rules with another allowlist — asymmetric algorithms only: an
    /// HMAC algorithm is refused (a shared secret is no provider's proof,
    /// and an HMAC check keyed with a public key is the classic forgery).
    pub fn with_algorithms(issuer: &str, audiences: &[&str], algorithms: &[Algorithm]) -> Result<Self> {
        if issuer.trim().is_empty() {
            return Err(IdntError::Config("the issuer is empty".into()));
        }
        if audiences.iter().all(|a| a.trim().is_empty()) {
            return Err(IdntError::Config("no audience: a service names the audience its tokens must carry".into()));
        }
        if let Some(a) = algorithms.iter().find(|a| matches!(a, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512)) {
            return Err(IdntError::Config(format!("{a:?} is an HMAC algorithm — only asymmetric signatures are accepted from a provider")));
        }
        if algorithms.is_empty() {
            return Err(IdntError::Config("the algorithm allowlist is empty".into()));
        }
        Ok(ValidatorConfig { issuer: issuer.to_string(), audiences: audiences.iter().map(|a| a.to_string()).collect(), algorithms: algorithms.to_vec(), skew: DEFAULT_SKEW })
    }
}

/// The validator: the rules and the provider's keys.
pub struct TokenValidator {
    pub config: ValidatorConfig,
    pub keys: Arc<JwksCache>,
}

fn now_secs() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

/// The header's `alg` and `kid`, read without trusting anything.
fn header(token: &str) -> Result<(String, Option<String>, Value)> {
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

fn alg_name(a: &Algorithm) -> String {
    format!("{a:?}")
}

impl TokenValidator {
    pub fn new(config: ValidatorConfig, keys: Arc<JwksCache>) -> Self {
        TokenValidator { config, keys }
    }

    /// CHECK A TOKEN → the provider's verified claims.
    pub async fn validate(&self, token: &str) -> Result<RawIdentity> {
        let (alg, kid, head) = header(token)?;
        // 1. the algorithm: on the allowlist, by its exact name (`none`, `HS256`, `RS256 ` never pass)
        let Some(algorithm) = self.config.algorithms.iter().find(|a| alg_name(a) == alg).copied() else {
            return Err(IdntError::AlgorithmRefused(alg));
        };
        // critical extensions are not understood here → refused (RFC 7515 §4.1.11)
        if head.get("crit").is_some() {
            return Err(IdntError::Malformed("the header names critical extensions".into()));
        }
        // 2. the key: one the provider published (a `jwk`/`jku`/`x5u` in the header is never used)
        let jwk = self.keys.key(kid.as_deref()).await?;
        if let Some(ka) = jwk.common.key_algorithm {
            if format!("{ka:?}") != alg {
                return Err(IdntError::AlgorithmRefused(format!("{alg} (the published key is for {ka:?})")));
            }
        }
        let key = DecodingKey::from_jwk(&jwk).map_err(|e| IdntError::Provider(format!("the published key {}: {e}", kid.as_deref().unwrap_or(""))))?;
        // 3. signature, issuer, audience, exp, nbf
        let mut v = Validation::new(algorithm);
        v.leeway = self.config.skew.as_secs();
        v.validate_exp = true;
        v.validate_nbf = true;
        v.set_issuer(&[self.config.issuer.as_str()]);
        v.set_audience(&self.config.audiences);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        let data = jsonwebtoken::decode::<Value>(token, &key, &v).map_err(|e| match e.kind() {
            ErrorKind::InvalidSignature => IdntError::BadSignature,
            ErrorKind::ExpiredSignature => IdntError::Time("expired".into()),
            ErrorKind::ImmatureSignature => IdntError::Time("not yet valid (nbf)".into()),
            ErrorKind::InvalidIssuer => IdntError::WrongIssuer { got: "(another)".into(), want: self.config.issuer.clone() },
            ErrorKind::InvalidAudience => IdntError::WrongAudience { want: self.config.audiences.join(" | ") },
            ErrorKind::InvalidAlgorithm => IdntError::AlgorithmRefused(format!("{alg} (does not fit the published key)")),
            ErrorKind::MissingRequiredClaim(c) => IdntError::Claim(format!("{c}: missing")),
            _ => IdntError::Malformed(e.to_string()),
        })?;
        let c = data.claims;
        // the issuer's exact words (jsonwebtoken compares exactly; named here for the message)
        let iss = c.get("iss").and_then(Value::as_str).unwrap_or_default().to_string();
        if iss != self.config.issuer {
            return Err(IdntError::WrongIssuer { got: iss, want: self.config.issuer.clone() });
        }
        // 4. iat not in the future (beyond the skew)
        if let Some(iat) = c.get("iat").and_then(Value::as_i64) {
            if iat > now_secs() + self.config.skew.as_secs() as i64 {
                return Err(IdntError::Time("issued in the future (iat)".into()));
            }
        }
        let sub = c.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| IdntError::Claim("sub: empty".into()))?.to_string();
        Ok(RawIdentity { issuer: iss, subject: sub, claims: c })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_never_enters_the_allowlist() {
        assert!(ValidatorConfig::with_algorithms("https://i", &["a"], &[Algorithm::RS256, Algorithm::HS256]).is_err());
        assert!(ValidatorConfig::new("https://i", &[]).is_err());
        assert!(ValidatorConfig::new("", &["a"]).is_err());
        assert!(ValidatorConfig::new("https://i", &["a"]).is_ok());
    }

    #[test]
    fn headers_are_read_without_trust() {
        assert!(matches!(header("a.b"), Err(IdntError::Malformed(_))));
        assert!(matches!(header("a.b.c.d"), Err(IdntError::Malformed(_))));
        assert!(matches!(header("!!.b.c"), Err(IdntError::Malformed(_))));
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        assert_eq!(header(&format!("{h}.e30.")).unwrap().0, "none");
    }
}
