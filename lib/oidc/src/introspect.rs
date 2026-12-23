//! OPAQUE ACCESS TOKENS (RFC 7662): a token that is no JWT is checked at
//! the provider's introspection endpoint with the service's own
//! (confidential) client.
//!
//! - `active` must be `true`; an inactive token is refused (never cached);
//! - the issuer, when the answer names one, is the configured one exactly;
//! - the audience: the answer's `aud` must carry one of the service's
//!   audiences — an answer without `aud` is refused unless the estate
//!   allows it (`require_audience: false`; a provider that names only
//!   `client_id`);
//! - `exp` not past (±60 s), `nbf` reached; `sub` not empty;
//! - an active answer is cached by the token's SHA-256 (never the token
//!   itself) for at most `ttl` and never beyond the token's `exp`; the
//!   cache holds at most `max_entries` answers (the ended ones go first).

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use idpr_core::{IdprError, RawIdentity, Result};
use serde_json::Value;
use sha2::Digest;

use crate::login::OidcClient;
use crate::rules::DEFAULT_SKEW;

/// The introspection of one provider for one service.
pub struct Introspector {
    pub client: OidcClient,
    /// the issuer, compared exactly when the answer names one
    pub issuer: String,
    /// the service's audiences — the answer's `aud` must carry one
    pub audiences: Vec<String>,
    /// an answer without `aud` refused (default)
    pub require_audience: bool,
    /// how long an active answer is believed
    pub ttl: Duration,
    pub max_entries: usize,
    cache: Mutex<HashMap<[u8; 32], (RawIdentity, Instant)>>,
    asked: std::sync::atomic::AtomicU64,
}

impl Introspector {
    /// For a service's audiences; `ttl` 60 s and 10 000 answers unless set.
    pub fn new(client: OidcClient, issuer: &str, audiences: &[&str]) -> Result<Self> {
        if client.disc.introspection_endpoint.is_none() {
            return Err(IdprError::Config(format!("{}: the discovery document names no introspection_endpoint", client.disc.issuer)));
        }
        if client.client_secret.is_none() {
            return Err(IdprError::Config("introspection needs a confidential client (the provider answers no public client)".into()));
        }
        Ok(Introspector {
            client,
            issuer: issuer.to_string(),
            audiences: audiences.iter().filter(|a| !a.trim().is_empty()).map(|a| a.to_string()).collect(),
            require_audience: true,
            ttl: Duration::from_secs(60),
            max_entries: 10_000,
            cache: Mutex::new(HashMap::new()),
            asked: Default::default(),
        })
    }

    /// How often the provider was asked (the cache's misses).
    pub fn asked(&self) -> u64 {
        self.asked.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn now() -> i64 {
        time::OffsetDateTime::now_utc().unix_timestamp()
    }

    /// AN OPAQUE TOKEN → its verified claims.
    pub async fn introspect(&self, token: &str) -> Result<RawIdentity> {
        let key: [u8; 32] = sha2::Sha256::digest(token.as_bytes()).into();
        if let Some((raw, until)) = self.cache.lock().map_err(|_| IdprError::Provider("the introspection cache is poisoned".into()))?.get(&key) {
            if Instant::now() < *until {
                return Ok(raw.clone());
            }
        }
        self.asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let v = self.client.introspect(token).await?;
        let raw = self.check(v)?;
        let left = raw.claims.get("exp").and_then(Value::as_i64).map(|e| Duration::from_secs((e - Self::now()).max(0) as u64)).unwrap_or(self.ttl);
        let until = Instant::now() + self.ttl.min(left);
        let mut c = self.cache.lock().map_err(|_| IdprError::Provider("the introspection cache is poisoned".into()))?;
        if c.len() >= self.max_entries {
            let now = Instant::now();
            c.retain(|_, (_, u)| *u > now);
            if c.len() >= self.max_entries {
                c.clear();
            }
        }
        c.insert(key, (raw.clone(), until));
        Ok(raw)
    }

    /// The answer's rules (RFC 7662 §2.2).
    pub fn check(&self, v: Value) -> Result<RawIdentity> {
        if v.get("active").and_then(Value::as_bool) != Some(true) {
            return Err(IdprError::Claim("active: the provider reports the token inactive (revoked, ended or unknown)".into()));
        }
        let iss = match v.get("iss").and_then(Value::as_str) {
            Some(i) if i != self.issuer => return Err(IdprError::WrongIssuer { got: i.to_string(), want: self.issuer.clone() }),
            Some(i) => i.to_string(),
            None => self.issuer.clone(),
        };
        let auds: Vec<&str> = match v.get("aud") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        if auds.is_empty() {
            if self.require_audience {
                return Err(IdprError::WrongAudience { want: format!("{} (the introspection names no aud)", self.audiences.join(" | ")) });
            }
        } else if !auds.iter().any(|a| self.audiences.iter().any(|w| w == a)) {
            return Err(IdprError::WrongAudience { want: self.audiences.join(" | ") });
        }
        let skew = DEFAULT_SKEW.as_secs() as i64;
        if let Some(e) = v.get("exp").and_then(Value::as_i64) {
            if e + skew < Self::now() {
                return Err(IdprError::Time("expired (introspection)".into()));
            }
        }
        if let Some(n) = v.get("nbf").and_then(Value::as_i64) {
            if n > Self::now() + skew {
                return Err(IdprError::Time("not yet valid (nbf, introspection)".into()));
            }
        }
        let sub = v.get("sub").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| IdprError::Claim("sub: the introspection names no subject".into()))?.to_string();
        let mut claims = v;
        if let Value::Object(m) = &mut claims {
            m.insert("iss".into(), Value::from(iss.clone()));
        }
        Ok(RawIdentity { issuer: iss, subject: sub, claims })
    }
}
