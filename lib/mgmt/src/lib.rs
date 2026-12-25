//! # idpr-mgmt — AO's footprint in the identity provider
//!
//! The manifest (idpr-core) says what AO needs in the provider. This crate:
//!
//! - **reads** the provider into the same model — only what the manifest
//!   names (AO's clients by id or name, AO's roles, AO's groups, the realm
//!   settings AO needs): [`keycloak::Keycloak`] over the Admin REST API,
//!   [`zitadel::Zitadel`] over the Management API, [`idra::Idra`] over
//!   idra's API with an API key;
//! - reports the **drift** ([`idpr_core::manifest::drift`]) — `diff
//!   manifest`, assisted mode, a read-only account is enough;
//! - **applies** what drifted — creates what is missing, changes what
//!   differs, never deletes and never touches anything outside AO's
//!   footprint (users, credentials, other clients, the provider's
//!   authentication policies) — `apply manifest`, managed mode;
//! - renders the manifest as **Terraform** ([`terraform`]) for a team that
//!   manages its provider that way;
//! - writes every diff and apply to the **audit** ([`audit`]): a
//!   hash-chained JSON line with the manifest's hash, the caller, what
//!   drifted and what changed — never a secret.
//!
//! The management credentials (a Keycloak service-account client limited
//! to realm-management's client, realm and group roles; a ZITADEL machine
//! user's token with the project-owner role; an idra API key limited to the
//! access groups Clients, Roles and Groups) are referenced by idpr's
//! configuration, read when used, never printed.

pub mod audit;
pub mod idra;
pub mod keycloak;
pub mod terraform;
pub mod zitadel;

use async_trait::async_trait;
use idpr_core::manifest::{drift, ApplyReport, Drift, Manifest};
use idpr_core::{IdprError, Result};
use serde_json::Value;

/// The provider's state as read: the manifest's model, and what the
/// provider says beside it (ZITADEL's generated client ids).
#[derive(Debug, Clone)]
pub struct Observed {
    pub manifest: Manifest,
    pub info: Vec<String>,
}

/// A provider's management client.
#[async_trait]
pub trait Manager: Send + Sync {
    /// Read the parts of the provider the manifest names.
    async fn read(&self, want: &Manifest) -> Result<Observed>;
    /// Make the provider hold what the manifest names (`plan`: the drift of
    /// a read just before). Returns what was changed, in words.
    async fn apply(&self, want: &Manifest, plan: &Drift) -> Result<Vec<String>>;
}

/// THE DIFF: read, compare.
pub async fn diff(m: &dyn Manager, want: &Manifest) -> Result<(Drift, Observed)> {
    let have = m.read(want).await?;
    Ok((drift(want, &have.manifest), have))
}

/// THE APPLY: read, compare, change what drifted, read again — the report
/// names the manifest's hash, what changed, and the drift left (none when
/// the provider took everything).
pub async fn apply(m: &dyn Manager, want: &Manifest) -> Result<(ApplyReport, Drift)> {
    let (plan, _) = diff(m, want).await?;
    let applied = if plan.is_empty() { Vec::new() } else { m.apply(want, &plan).await? };
    let (left, _) = diff(m, want).await?;
    Ok((ApplyReport { manifest_hash: want.hash()?, applied }, left))
}

/// The objects a drift touches: `clients.X…` → `client X`, `roles.Y…` →
/// `role Y`, `groups.Z` → `group Z`, `realm.K` → `realm`.
pub fn touched(plan: &Drift) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for i in &plan.items {
        let mut parts = i.path.splitn(3, '.');
        let (kind, name) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let key = match kind {
            "realm" => ("realm".to_string(), String::new()),
            k => (k.trim_end_matches('s').to_string(), name.to_string()),
        };
        if !out.contains(&key) {
            out.push(key);
        }
    }
    out
}

/// An HTTP answer's JSON, or the provider's error in words (never a body
/// that could hold a secret: only its `error`/`errorMessage`/`message`).
pub(crate) async fn json_of(r: reqwest::Response, what: &str) -> Result<Value> {
    let status = r.status();
    let text = r.text().await.unwrap_or_default();
    let v: Value = if text.trim().is_empty() { Value::Null } else { serde_json::from_str(&text).unwrap_or(Value::Null) };
    if !status.is_success() {
        let msg = ["errorMessage", "error_description", "message", "error"].iter().find_map(|k| v.get(*k).and_then(Value::as_str)).unwrap_or("");
        let hint = match status.as_u16() {
            401 => " — the management credentials were not accepted (Keycloak 26.8: the management client needs the client scope kc-admin-api, the admin API's audience; idra: the API key as `<name>$<secret>`)",
            403 => " — the management account may not do this (its rights are limited to AO's footprint; it needs the right named in the manual)",
            _ => "",
        };
        return Err(IdprError::Provider(format!("{what}: {status}{}{msg}{hint}", if msg.is_empty() { "" } else { " " })));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use idpr_core::manifest::DriftItem;

    #[test]
    fn the_objects_a_drift_touches() {
        let d = Drift {
            items: ["clients.ao-fleet.redirect_uris", "clients.ao-fleet.mappers.amr", "roles.ao-viewer", "groups.ao-users", "realm.acr.loa.map", "clients.ao-cli"]
                .iter()
                .map(|p| DriftItem { path: p.to_string(), want: "x".into(), have: None })
                .collect(),
        };
        let t = touched(&d);
        assert_eq!(t, vec![("client".into(), "ao-fleet".into()), ("role".into(), "ao-viewer".into()), ("group".into(), "ao-users".into()), ("realm".into(), String::new()), ("client".into(), "ao-cli".into())]);
    }
}
