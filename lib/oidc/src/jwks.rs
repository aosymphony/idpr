//! THE PROVIDER'S KEYS, cached.
//!
//! - Fresh for the provider's `Cache-Control: max-age` (else
//!   `default_ttl`), never longer than `max_ttl`.
//! - An unknown key id refreshes once — and only when the last fetch is
//!   `min_refresh` or longer ago; otherwise the token is refused without a
//!   fetch (a storm of made-up key ids costs nothing).
//! - Expired keys are fetched again; when the fetch fails, the stale keys
//!   still serve (the provider being down does not end every session).
//! - One fetch at a time: the cache is behind a lock, so concurrent tokens
//!   wait for the fetch in flight instead of starting their own.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use idnt_core::{IdntError, Result};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use tokio::sync::Mutex;
use tokio::time::Instant;

/// Fetched keys and how long the provider says they hold.
#[derive(Debug, Clone)]
pub struct KeySet {
    pub keys: JwkSet,
    pub max_age: Option<Duration>,
}

/// Where the keys come from.
#[async_trait]
pub trait JwksSource: Send + Sync {
    async fn fetch(&self) -> Result<KeySet>;
}

/// The keys at the provider's `jwks_uri`.
pub struct HttpJwks {
    pub client: reqwest::Client,
    pub uri: String,
}

/// `max-age=N` of a Cache-Control value (`no-store`/`no-cache`: 0).
pub(crate) fn max_age(cc: &str) -> Option<Duration> {
    let mut out = None;
    for part in cc.split(',').map(str::trim) {
        let lower = part.to_ascii_lowercase();
        if lower == "no-store" || lower == "no-cache" {
            return Some(Duration::ZERO);
        }
        if let Some(v) = lower.strip_prefix("max-age=") {
            out = v.trim_matches('"').parse().ok().map(Duration::from_secs);
        }
    }
    out
}

#[async_trait]
impl JwksSource for HttpJwks {
    async fn fetch(&self) -> Result<KeySet> {
        crate::discovery::check_url(&self.uri)?;
        let r = self.client.get(&self.uri).send().await.map_err(|e| IdntError::Provider(format!("{}: {e}", self.uri)))?;
        if !r.status().is_success() {
            return Err(IdntError::Provider(format!("{} answered {}", self.uri, r.status())));
        }
        let max_age = r.headers().get(reqwest::header::CACHE_CONTROL).and_then(|v| v.to_str().ok()).and_then(max_age);
        let keys: JwkSet = r.json().await.map_err(|e| IdntError::Provider(format!("{}: the published keys: {e}", self.uri)))?;
        Ok(KeySet { keys, max_age })
    }
}

struct State {
    keys: Option<JwkSet>,
    fresh_until: Option<Instant>,
    last_fetch: Option<Instant>,
}

/// The cache.
pub struct JwksCache {
    source: Box<dyn JwksSource>,
    state: Mutex<State>,
    min_refresh: Duration,
    default_ttl: Duration,
    max_ttl: Duration,
    fetches: AtomicUsize,
}

impl JwksCache {
    pub fn new(source: Box<dyn JwksSource>, min_refresh: Duration, default_ttl: Duration, max_ttl: Duration) -> Self {
        JwksCache { source, state: Mutex::new(State { keys: None, fresh_until: None, last_fetch: None }), min_refresh, default_ttl, max_ttl, fetches: AtomicUsize::new(0) }
    }

    /// The cache with the defaults (30 s between refreshes, 5 min without a
    /// cache header, 24 h at most).
    pub fn with_defaults(source: Box<dyn JwksSource>) -> Self {
        Self::new(source, Duration::from_secs(30), Duration::from_secs(300), Duration::from_secs(86_400))
    }

    /// How often the keys were fetched (for the tests and `check token`).
    pub fn fetches(&self) -> usize {
        self.fetches.load(Ordering::Relaxed)
    }

    async fn fetch_into(&self, st: &mut State, now: Instant) -> Result<()> {
        st.last_fetch = Some(now);
        self.fetches.fetch_add(1, Ordering::Relaxed);
        let ks = self.source.fetch().await?;
        let ttl = ks.max_age.unwrap_or(self.default_ttl).min(self.max_ttl);
        st.fresh_until = Some(now + ttl);
        st.keys = Some(ks.keys);
        Ok(())
    }

    fn find(keys: &JwkSet, kid: Option<&str>) -> Option<Jwk> {
        match kid {
            Some(k) => keys.find(k).cloned(),
            // no key id: only when the provider publishes exactly one key
            None if keys.keys.len() == 1 => Some(keys.keys[0].clone()),
            None => None,
        }
    }

    /// The published key a token names.
    pub async fn key(&self, kid: Option<&str>) -> Result<Jwk> {
        let now = Instant::now();
        let mut st = self.state.lock().await;
        let stale = st.fresh_until.is_none_or(|t| now >= t);
        let may_fetch = st.last_fetch.is_none_or(|t| now.duration_since(t) >= self.min_refresh);
        if st.keys.is_none() || (stale && may_fetch) {
            if let Err(e) = self.fetch_into(&mut st, now).await {
                if st.keys.is_none() {
                    return Err(e);
                }
                // the stale keys keep serving while the provider is away
            }
        }
        let unknown = || IdntError::UnknownKey(kid.unwrap_or("(none named)").to_string());
        if let Some(k) = st.keys.as_ref().and_then(|ks| Self::find(ks, kid)) {
            return Ok(k);
        }
        // an unknown key id: one refresh, rate-limited
        let may_fetch = st.last_fetch.is_none_or(|t| now.duration_since(t) >= self.min_refresh);
        if !may_fetch {
            return Err(unknown());
        }
        self.fetch_into(&mut st, now).await?;
        st.keys.as_ref().and_then(|ks| Self::find(ks, kid)).ok_or_else(unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_control() {
        assert_eq!(max_age("public, max-age=600"), Some(Duration::from_secs(600)));
        assert_eq!(max_age("no-cache"), Some(Duration::ZERO));
        assert_eq!(max_age("private"), None);
    }
}
