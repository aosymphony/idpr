//! OPENID CONNECT BACK-CHANNEL LOGOUT 1.0: the provider's `logout_token`,
//! verified (§2.6) — then its subject's or session's tokens are refused on
//! the token path ([`idpr_core::RevocationList`]).
//!
//! - the token rules with the client as the audience (the provider's
//!   published key, the algorithm allowlist, the issuer exact, `iat`, `exp`
//!   with the skew); `sub` may be absent (a session id alone);
//! - `typ`, when named, `logout+jwt` (or `JWT`);
//! - `events` holds `http://schemas.openid.net/event/backchannel-logout`
//!   as a JSON object;
//! - `sub` or `sid` present; no `nonce`; a `jti`, used once.

use idpr_core::{IdprError, Result, Revocation};
use serde_json::Value;

use crate::dpop::ReplayGuard;
use crate::rules::{check_with_key, header, Rules};
use crate::validate::TokenValidator;

/// The event a logout token carries.
pub const BACKCHANNEL_LOGOUT_EVENT: &str = "http://schemas.openid.net/event/backchannel-logout";

/// A verified logout token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogoutToken {
    pub iss: String,
    pub sub: Option<String>,
    pub sid: Option<String>,
    pub jti: String,
    pub iat: i64,
}

impl LogoutToken {
    /// The revocation it asks for, kept `keep_secs` (the longest life of the provider's tokens).
    pub fn revocation(&self, keep_secs: i64) -> Revocation {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        Revocation { iss: self.iss.clone(), sub: self.sub.clone(), sid: self.sid.clone(), at: self.iat.max(now), until: now + keep_secs, reason: format!("back-channel logout {}", self.jti) }
    }
}

/// VERIFY A LOGOUT TOKEN with the validator of the client's audience.
pub async fn verify_logout_token(validator: &TokenValidator, token: &str, replay: &ReplayGuard) -> Result<LogoutToken> {
    let (alg, kid, head) = header(token)?;
    if !validator.config.algorithms.iter().any(|a| format!("{a:?}") == alg) {
        return Err(IdprError::AlgorithmRefused(alg));
    }
    match head.get("typ").and_then(Value::as_str).map(str::to_ascii_lowercase).as_deref() {
        None | Some("logout+jwt") | Some("application/logout+jwt") | Some("jwt") => {}
        Some(o) => return Err(IdprError::Claim(format!("typ: a {o} token is no logout token"))),
    }
    let jwk = validator.keys.key(kid.as_deref()).await?;
    let mut rules: Rules = validator.rules();
    // a logout token may name the session alone (no sub required); iat is required (§2.4, below)
    rules.required = ["exp", "iss", "aud"].iter().map(|r| r.to_string()).collect();
    let c = check_with_key(token, &jwk, &rules)?;
    // jsonwebtoken checks the presence of exp, nbf, aud, iss, sub only: iat here
    if c.get("iat").and_then(Value::as_i64).is_none() {
        return Err(IdprError::Claim("iat: a logout token names when it was issued".into()));
    }
    if !c.get("events").and_then(|e| e.get(BACKCHANNEL_LOGOUT_EVENT)).is_some_and(Value::is_object) {
        return Err(IdprError::Claim(format!("events: no {BACKCHANNEL_LOGOUT_EVENT} member — not a logout token")));
    }
    if c.get("nonce").is_some() {
        return Err(IdprError::Claim("nonce: a logout token carries none (an ID token?)".into()));
    }
    let s = |k: &str| c.get(k).and_then(Value::as_str).filter(|v| !v.is_empty()).map(str::to_string);
    let (sub, sid) = (s("sub"), s("sid"));
    if sub.is_none() && sid.is_none() {
        return Err(IdprError::Claim("sub, sid: a logout token names a subject or a session".into()));
    }
    let jti = s("jti").ok_or_else(|| IdprError::Claim("jti: a logout token names its id".into()))?;
    let iss = s("iss").unwrap_or_default();
    let iat = c.get("iat").and_then(Value::as_i64).unwrap_or_default();
    if !replay.first_use(&format!("{iss} {jti}"), time::OffsetDateTime::now_utc().unix_timestamp()) {
        return Err(IdprError::Claim("jti: the logout token was used before (a replay)".into()));
    }
    Ok(LogoutToken { iss, sub, sid, jti, iat })
}
