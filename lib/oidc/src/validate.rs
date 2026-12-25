//! THE TOKEN RULES.

use std::sync::Arc;
use std::time::Duration;

use idpr_core::{IdprError, RawIdentity, Result};
use jsonwebtoken::Algorithm;
use serde_json::Value;

use crate::jwks::JwksCache;
use crate::rules::{check_access_token, check_with_key, header, AccessProfile, Rules};
pub use crate::rules::{DEFAULT_ALGORITHMS, DEFAULT_SKEW};



/// What a token must satisfy.
#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    /// the issuer, compared exactly
    pub issuer: String,
    /// the token must carry one of these audiences
    pub audiences: Vec<String>,
    pub algorithms: Vec<Algorithm>,
    pub skew: Duration,
    /// how strictly an access token's kind is checked (RFC 9068)
    pub access_profile: AccessProfile,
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
            return Err(IdprError::Config("the issuer is empty".into()));
        }
        if audiences.iter().all(|a| a.trim().is_empty()) {
            return Err(IdprError::Config("no audience: a service names the audience its tokens must carry".into()));
        }
        if let Some(a) = algorithms.iter().find(|a| matches!(a, Algorithm::HS256 | Algorithm::HS384 | Algorithm::HS512)) {
            return Err(IdprError::Config(format!("{a:?} is an HMAC algorithm — only asymmetric signatures are accepted from a provider")));
        }
        if algorithms.is_empty() {
            return Err(IdprError::Config("the algorithm allowlist is empty".into()));
        }
        Ok(ValidatorConfig { issuer: issuer.to_string(), audiences: audiences.iter().map(|a| a.to_string()).collect(), algorithms: algorithms.to_vec(), skew: DEFAULT_SKEW, access_profile: AccessProfile::default() })
    }
}

/// The validator: the rules and the provider's keys.
pub struct TokenValidator {
    pub config: ValidatorConfig,
    pub keys: Arc<JwksCache>,
}

impl TokenValidator {
    pub fn new(config: ValidatorConfig, keys: Arc<JwksCache>) -> Self {
        TokenValidator { config, keys }
    }

    /// The rules of this validator (crate::rules): its issuer, its
    /// audiences, its allowlist, its skew; `exp`, `iss`, `aud`, `sub` required.
    pub fn rules(&self) -> Rules {
        Rules {
            issuer: self.config.issuer.clone(),
            audiences: self.config.audiences.clone(),
            algorithms: self.config.algorithms.clone(),
            skew: self.config.skew,
            required: ["exp", "iss", "aud", "sub"].iter().map(|r| r.to_string()).collect(),
        }
    }

    /// CHECK A TOKEN → the provider's verified claims: the key it names from
    /// the cached JWKS, then the fleet's token rules (crate::rules).
    pub async fn validate(&self, token: &str) -> Result<RawIdentity> {
        let (alg, kid, _) = header(token)?;
        // the algorithm before any fetch: a token of a refused algorithm costs nothing
        if !self.config.algorithms.iter().any(|a| format!("{a:?}") == alg) {
            return Err(IdprError::AlgorithmRefused(alg));
        }
        // the key: one the provider published (a `jwk`/`jku`/`x5u` in the header is never used)
        let jwk = self.keys.key(kid.as_deref()).await?;
        let c = check_with_key(token, &jwk, &self.rules())?;
        let iss = c.get("iss").and_then(Value::as_str).unwrap_or_default().to_string();
        let sub = c.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| IdprError::Claim("sub: empty".into()))?.to_string();
        Ok(RawIdentity { issuer: iss, subject: sub, claims: c })
    }

    /// CHECK AN ACCESS TOKEN: [`Self::validate`], then its kind — no ID
    /// token, no logout token or proof passes for one; under
    /// [`AccessProfile::Rfc9068`] only `typ` `at+jwt` (RFC 9068 §4).
    pub async fn validate_access(&self, token: &str) -> Result<RawIdentity> {
        let raw = self.validate(token).await?;
        let (_, _, head) = header(token)?;
        check_access_token(&head, &raw.claims, self.config.access_profile)?;
        Ok(raw)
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
}
