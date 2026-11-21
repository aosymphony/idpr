//! THE IDENTITY LINK: (tenant, issuer, sub) → the AO account.
//!
//! The durable link lives in op/user's account store (`users.toml`, its
//! `external` table: account name → provider + subject), written by
//! op/user at a login or a directory sync. idnt reads it through this
//! trait (lib/user implements it over user-lib); a test uses
//! [`MemoryLinkStore`].

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;

use crate::error::{IdntError, Result};
use crate::model::{AoUserId, ExternalSubject, TenantId};

/// What a lookup found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkOutcome {
    /// the subject is bound to this account
    Linked(AoUserId),
    /// no link yet: the account the first login binds (just in time — the
    /// binding itself is the account plane's, at its login)
    FirstLogin(AoUserId),
}

impl LinkOutcome {
    pub fn id(&self) -> &AoUserId {
        match self {
            LinkOutcome::Linked(i) | LinkOutcome::FirstLogin(i) => i,
        }
    }
}

/// The link table.
#[async_trait]
pub trait LinkStore: Send + Sync {
    /// The account the subject is bound to; `username` is the name the
    /// provider gives (the account a first login binds). A subject bound to
    /// another account, or a name taken by a local account, is refused.
    async fn resolve(&self, tenant: &TenantId, subject: &ExternalSubject, username: &str) -> Result<LinkOutcome>;
}

/// An in-memory link table that links at the first login (tests, and a
/// service without an account store).
#[derive(Default)]
pub struct MemoryLinkStore {
    links: Mutex<BTreeMap<(String, String, String), AoUserId>>,
    /// local account names: a provider's subject never takes one over
    local: Vec<String>,
}

impl MemoryLinkStore {
    pub fn with_local(local: &[&str]) -> Self {
        MemoryLinkStore { links: Mutex::default(), local: local.iter().map(|s| s.to_string()).collect() }
    }

    pub fn len(&self) -> usize {
        self.links.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[async_trait]
impl LinkStore for MemoryLinkStore {
    async fn resolve(&self, tenant: &TenantId, subject: &ExternalSubject, username: &str) -> Result<LinkOutcome> {
        let key = (tenant.0.clone(), subject.issuer.clone(), subject.sub.clone());
        let mut links = self.links.lock().unwrap();
        if let Some(id) = links.get(&key) {
            return Ok(LinkOutcome::Linked(id.clone()));
        }
        if self.local.iter().any(|l| l == username) {
            return Err(IdntError::Link(format!("a local account '{username}' exists — a provider's subject cannot act as it")));
        }
        if links.iter().any(|(k, v)| v.0 == username && k.0 == tenant.0) {
            return Err(IdntError::Link(format!("'{username}' is bound to another subject")));
        }
        let id = AoUserId(username.to_string());
        links.insert(key, id.clone());
        Ok(LinkOutcome::FirstLogin(id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subj(sub: &str) -> ExternalSubject {
        ExternalSubject { issuer: "https://kc/realms/ao".into(), sub: sub.into() }
    }

    #[tokio::test]
    async fn first_login_links_then_the_link_holds() {
        let s = MemoryLinkStore::default();
        let t = TenantId::default();
        assert_eq!(s.resolve(&t, &subj("1"), "anna").await.unwrap(), LinkOutcome::FirstLogin(AoUserId("anna".into())));
        // the provider renames the person: the link keeps the account
        assert_eq!(s.resolve(&t, &subj("1"), "anna.b").await.unwrap(), LinkOutcome::Linked(AoUserId("anna".into())));
        // another subject with the same name is refused
        assert!(matches!(s.resolve(&t, &subj("2"), "anna").await, Err(IdntError::Link(_))));
    }

    #[tokio::test]
    async fn a_local_name_is_never_taken_over() {
        let s = MemoryLinkStore::with_local(&["aobreakglass"]);
        assert!(s.resolve(&TenantId::default(), &subj("9"), "aobreakglass").await.is_err());
        assert!(s.is_empty());
    }
}
