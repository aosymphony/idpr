//! # idpr-entra — the Microsoft Entra ID driver
//!
//! Entra ID is an OpenID Connect provider on its v2 endpoints
//! (`https://login.microsoftonline.com/<tenant>/v2.0`, issuer exact, one
//! tenant — `common` and `organizations` have no single issuer); its
//! tokens go through idpr-oidc's rules like any provider's. What Entra
//! does differently lives here:
//!
//! - **groups are object ids** — named by the estate's
//!   `mapping.group_names`, or (`resolve_names`) by Microsoft Graph's
//!   `directoryObjects/getByIds`;
//! - **the group overage**: a token of a person in more groups than it can
//!   carry (200 in a JWT) names none and points elsewhere instead
//!   (`_claim_names: {groups: src1}` with `_claim_sources`, or
//!   `hasgroups: true`); idpr then asks Microsoft Graph
//!   (`users/<oid>/getMemberGroups`, security groups) with the app's own
//!   client-credentials token (an app permission such as
//!   `GroupMember.Read.All`). Graph refusing (403) fails the login — a
//!   principal is never built from fewer groups than the person has;
//! - strength comes from `acrs` (the authentication contexts the login
//!   satisfied, bound to authentication strengths by the tenant's
//!   Conditional Access) and amr — idpr-core's Entra profile;
//! - the step-up is a claims request for the context (idpr-core).
//!
//! The Graph token is kept in memory until shortly before it ends; it is
//! never printed.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use idpr_core::{IdprError, RawIdentity, Result};
use idpr_oidc::GroupSource;
use serde_json::{json, Value};
use tokio::sync::Mutex;

/// Microsoft Graph's address.
pub const GRAPH: &str = "https://graph.microsoft.com";
/// The Entra ID login authority.
pub const AUTHORITY: &str = "https://login.microsoftonline.com";
/// getByIds takes at most this many ids per call.
const BY_IDS_MAX: usize = 1000;

/// The v2 issuer of a tenant.
pub fn issuer(authority: &str, tenant: &str) -> String {
    format!("{}/{tenant}/v2.0", authority.trim_end_matches('/'))
}

/// Does the token carry only the pointer to its groups (the overage)?
pub fn overage(claims: &Value) -> bool {
    claims.get("_claim_names").and_then(|n| n.get("groups")).is_some() || claims.get("hasgroups").and_then(Value::as_bool) == Some(true)
}

/// Where Graph is, and the app that reads it.
#[derive(Clone)]
pub struct GraphConfig {
    /// `https://graph.microsoft.com` (a sovereign cloud's elsewhere)
    pub graph_url: String,
    /// `https://login.microsoftonline.com`
    pub authority: String,
    /// the directory (tenant) id
    pub tenant: String,
    pub client_id: String,
    pub client_secret: String,
    /// security groups only (Entra's `groupMembershipClaims: SecurityGroup`)
    pub security_enabled_only: bool,
    /// name the ids through Graph (beside the estate's map)
    pub resolve_names: bool,
}

impl std::fmt::Debug for GraphConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GraphConfig").field("graph_url", &self.graph_url).field("authority", &self.authority).field("tenant", &self.tenant).field("client_id", &self.client_id).finish()
    }
}

/// THE GRAPH CLIENT: an app's token (client credentials), the groups of a
/// person, the names of groups.
pub struct Graph {
    pub http: reqwest::Client,
    pub cfg: GraphConfig,
    token: Mutex<Option<(String, Instant)>>,
}

impl Graph {
    pub fn new(http: reqwest::Client, cfg: GraphConfig) -> Self {
        Graph { http, cfg, token: Mutex::new(None) }
    }

    /// The app's Graph token (cached until a minute before it ends).
    pub async fn token(&self) -> Result<String> {
        let mut t = self.token.lock().await;
        if let Some((tok, until)) = t.as_ref() {
            if Instant::now() < *until {
                return Ok(tok.clone());
            }
        }
        let url = format!("{}/{}/oauth2/v2.0/token", self.cfg.authority.trim_end_matches('/'), self.cfg.tenant);
        let scope = format!("{}/.default", self.cfg.graph_url.trim_end_matches('/'));
        let r = self
            .http
            .post(&url)
            .form(&[("grant_type", "client_credentials"), ("client_id", self.cfg.client_id.as_str()), ("client_secret", self.cfg.client_secret.as_str()), ("scope", scope.as_str())])
            .send()
            .await
            .map_err(|e| IdprError::Provider(format!("{url}: {e}")))?;
        let status = r.status();
        let v: Value = r.json().await.map_err(|e| IdprError::Provider(format!("{url}: {e}")))?;
        if !status.is_success() {
            return Err(IdprError::Provider(format!("the Graph token: {} {}", v.get("error").and_then(Value::as_str).unwrap_or("?"), v.get("error_description").and_then(Value::as_str).unwrap_or("").lines().next().unwrap_or(""))));
        }
        let tok = v.get("access_token").and_then(Value::as_str).filter(|s| !s.is_empty()).ok_or_else(|| IdprError::Provider("the Graph token answer has no access_token".into()))?.to_string();
        let life = v.get("expires_in").and_then(Value::as_u64).unwrap_or(3600);
        *t = Some((tok.clone(), Instant::now() + Duration::from_secs(life.saturating_sub(60))));
        Ok(tok)
    }

    async fn post(&self, path: &str, body: Value) -> Result<Value> {
        let tok = self.token().await?;
        let url = format!("{}{path}", self.cfg.graph_url.trim_end_matches('/'));
        let r = self.http.post(&url).bearer_auth(tok).json(&body).send().await.map_err(|e| IdprError::Provider(format!("{url}: {e}")))?;
        let status = r.status();
        let v: Value = r.json().await.unwrap_or(Value::Null);
        if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::UNAUTHORIZED {
            let code = v.pointer("/error/code").and_then(Value::as_str).unwrap_or("Authorization_RequestDenied");
            return Err(IdprError::Provider(format!("Microsoft Graph refused {path} ({status} {code}) — the app needs an application permission to read group memberships (GroupMember.Read.All)")));
        }
        if !status.is_success() {
            return Err(IdprError::Provider(format!("Microsoft Graph {path} answered {status} {}", v.pointer("/error/code").and_then(Value::as_str).unwrap_or(""))));
        }
        Ok(v)
    }

    /// The group ids of a person (`users/<oid>/getMemberGroups`).
    pub async fn member_groups(&self, oid: &str) -> Result<Vec<String>> {
        if oid.is_empty() || !oid.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
            return Err(IdprError::Claim(format!("oid: {oid:?} is not an object id")));
        }
        let v = self.post(&format!("/v1.0/users/{oid}/getMemberGroups"), json!({"securityEnabledOnly": self.cfg.security_enabled_only})).await?;
        Ok(v.get("value").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default())
    }

    /// The names of groups by id (`directoryObjects/getByIds`); an id Graph
    /// does not know stays unnamed.
    pub async fn group_names(&self, ids: &[String]) -> Result<BTreeMap<String, String>> {
        let mut out = BTreeMap::new();
        for chunk in ids.chunks(BY_IDS_MAX) {
            let v = self.post("/v1.0/directoryObjects/getByIds", json!({"ids": chunk, "types": ["group"]})).await?;
            for o in v.get("value").and_then(Value::as_array).into_iter().flatten() {
                if let (Some(id), Some(n)) = (o.get("id").and_then(Value::as_str), o.get("displayName").and_then(Value::as_str)) {
                    out.insert(id.to_string(), n.to_string());
                }
            }
        }
        Ok(out)
    }
}

/// THE GROUPS OF AN ENTRA TOKEN: the token's own when it carries them
/// (named through Graph when asked), Graph's on an overage; the tenant of
/// the token must be the configured one.
#[async_trait]
impl GroupSource for Graph {
    async fn groups(&self, raw: &RawIdentity) -> Result<Option<Vec<String>>> {
        if let Some(tid) = raw.claims.get("tid").and_then(Value::as_str) {
            if tid != self.cfg.tenant {
                return Err(IdprError::Claim(format!("tid: the token is of tenant {tid}, not the configured one")));
            }
        }
        let ids: Vec<String> = if overage(&raw.claims) {
            let oid = raw.claims.get("oid").and_then(Value::as_str).ok_or_else(|| IdprError::Claim("oid: missing — the group overage cannot be resolved".into()))?;
            self.member_groups(oid).await?
        } else if self.cfg.resolve_names {
            raw.claims.get("groups").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
        } else {
            return Ok(None);
        };
        if !self.cfg.resolve_names {
            return Ok(Some(ids));
        }
        let names = self.group_names(&ids).await?;
        Ok(Some(ids.into_iter().map(|i| names.get(&i).cloned().unwrap_or(i)).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_overage_pointer() {
        assert!(overage(&json!({"_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": {"endpoint": "https://graph.windows.net/x/users/y/getMemberObjects"}}})));
        assert!(overage(&json!({"hasgroups": true})));
        assert!(!overage(&json!({"groups": ["a"]})));
        assert!(!overage(&json!({"hasgroups": false})));
    }

    #[test]
    fn the_v2_issuer() {
        assert_eq!(issuer("https://login.microsoftonline.com/", "9188040d-6c67-4c5b-b112-36a304b66dad"), "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0");
    }

    #[test]
    fn the_config_shows_no_secret() {
        let c = GraphConfig { graph_url: GRAPH.into(), authority: AUTHORITY.into(), tenant: "t".into(), client_id: "c".into(), client_secret: "SECRET".into(), security_enabled_only: true, resolve_names: false };
        assert!(!format!("{c:?}").contains("SECRET"));
    }
}
