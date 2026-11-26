//! THE MANIFEST: AO's footprint in an identity provider — its clients with
//! their redirect addresses and flows, its roles, the claim mappers the
//! mapping needs, the step-up levels. Rendered for the provider's team
//! (mode `manifest`: nothing is changed in the provider); compared with the
//! provider (`assisted`) and applied (`managed`) by a driver's
//! [`crate::IdpManager`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{IdntError, Result};
use crate::model::AssuranceLevel;
use crate::traits::IdpKind;

/// What AO needs from the provider (the input of a manifest).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AoAppSpec {
    /// the realm (Keycloak), tenant (Entra ID) or project (ZITADEL)
    pub realm: String,
    pub clients: Vec<AppClient>,
    /// AO's roles in the provider: name → description
    pub roles: BTreeMap<String, String>,
    /// the groups claim the mapping reads
    pub groups_claim: String,
    /// the provider's group of the people AO admits (empty: none)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approval_group: String,
    /// the provider's group of the platform's administrators — AO maps it to
    /// its role `ao-platform-admin`, given by this group alone (empty: none)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub platform_admin_group: String,
    /// the audience every AO client's access token carries (the services
    /// accept it); empty: the first GUI client's id
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub audience: String,
}

impl AoAppSpec {
    /// The audience AO's services accept.
    pub fn audience(&self) -> String {
        if !self.audience.is_empty() {
            return self.audience.clone();
        }
        self.clients.iter().find(|c| c.kind == ClientKind::Gui).or(self.clients.first()).map(|c| c.client_id.clone()).unwrap_or_default()
    }
}

/// One AO client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppClient {
    pub client_id: String,
    pub kind: ClientKind,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_url: Option<String>,
}

/// What a client serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClientKind {
    /// the GUIs through the backend-for-frontend (code + PKCE, confidential)
    Gui,
    /// the command line (device authorization grant, public)
    Cli,
    /// automation (client credentials, no person)
    Service,
}

/// The rendered manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Manifest {
    pub idp: IdpKind,
    pub realm: String,
    /// realm-level settings (Keycloak `acr.loa.map`)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub realm_attributes: BTreeMap<String, String>,
    pub clients: Vec<ClientSpec>,
    pub roles: Vec<RoleSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
    pub step_up: Vec<StepUpLevel>,
    /// what the provider's team must know beside the settings
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientSpec {
    pub client_id: String,
    pub kind: ClientKind,
    pub public: bool,
    pub pkce: bool,
    pub standard_flow: bool,
    pub device_flow: bool,
    pub direct_grants: bool,
    pub service_account: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirect_uris: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_url: Option<String>,
    /// the provider's client scopes the client must have as defaults
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub default_scopes: Vec<String>,
    pub mappers: Vec<MapperSpec>,
    /// the provider's own settings of the client (ZITADEL's app type and
    /// token assertions, Entra's platform, Rauthy's flows)
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub settings: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapperSpec {
    pub name: String,
    /// the provider's mapper type (`oidc-group-membership-mapper`)
    pub mapper: String,
    pub config: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleSpec {
    pub name: String,
    pub description: String,
}

/// One step-up level: the acr value the provider reports and what proves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StepUpLevel {
    pub level: AssuranceLevel,
    pub acr: String,
    /// Keycloak's level of authentication
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loa: Option<u8>,
    /// the methods the provider's flow asks for at this level
    pub methods: Vec<String>,
}

impl Manifest {
    pub fn to_yaml(&self) -> Result<String> {
        serde_yaml::to_string(self).map_err(|e| IdntError::Config(e.to_string()))
    }

    /// The SHA-256 of the YAML rendering (the audit names a manifest by it).
    pub fn hash(&self) -> Result<String> {
        let y = self.to_yaml()?;
        Ok(Sha256::digest(y.as_bytes()).iter().map(|b| format!("{b:02x}")).collect())
    }
}

/// What differs between the manifest and the provider.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drift {
    pub items: Vec<DriftItem>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftItem {
    /// `clients.ao-fleet.redirect_uris`
    pub path: String,
    pub want: String,
    /// `None`: missing in the provider
    pub have: Option<String>,
}

impl Drift {
    /// No drift.
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
}

/// What an apply changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub manifest_hash: String,
    pub applied: Vec<String>,
}

/// THE DRIFT between the manifest (`want`) and the provider's state read
/// into the same model (`have`: only what AO declares is read). Lists are
/// compared as sets; anything the provider holds beyond AO's footprint is
/// not AO's and never reported. Paths name the part
/// (`clients.ao-fleet.redirect_uris`, `roles.ao-admin`, `groups.ao-users`,
/// `realm.acr.loa.map`, `clients.ao-fleet.mappers.groups.config.full.path`).
pub fn drift(want: &Manifest, have: &Manifest) -> Drift {
    let mut items = Vec::new();
    let mut d = |path: String, w: String, h: Option<String>| {
        if h.as_deref() != Some(w.as_str()) {
            items.push(DriftItem { path, want: w, have: h });
        }
    };
    for (k, v) in &want.realm_attributes {
        d(format!("realm.{k}"), v.clone(), have.realm_attributes.get(k).cloned());
    }
    for r in &want.roles {
        match have.roles.iter().find(|x| x.name == r.name) {
            None => d(format!("roles.{}", r.name), "present".into(), None),
            Some(h) if !r.description.is_empty() => d(format!("roles.{}.description", r.name), r.description.clone(), Some(h.description.clone())),
            Some(_) => {}
        }
    }
    for g in &want.groups {
        if !have.groups.contains(g) {
            d(format!("groups.{g}"), "present".into(), None);
        }
    }
    for c in &want.clients {
        let p = format!("clients.{}", c.client_id);
        let Some(h) = have.clients.iter().find(|x| x.client_id == c.client_id) else {
            d(p, "present".into(), None);
            continue;
        };
        let flags = [("public", c.public, h.public), ("pkce", c.pkce, h.pkce), ("standard_flow", c.standard_flow, h.standard_flow), ("device_flow", c.device_flow, h.device_flow), ("direct_grants", c.direct_grants, h.direct_grants), ("service_account", c.service_account, h.service_account)];
        for (n, w, x) in flags {
            d(format!("{p}.{n}"), w.to_string(), Some(x.to_string()));
        }
        let set = |v: &[String]| {
            let mut v = v.to_vec();
            v.sort();
            v.dedup();
            v.join(" ")
        };
        d(format!("{p}.redirect_uris"), set(&c.redirect_uris), Some(set(&h.redirect_uris)));
        if let Some(b) = &c.backchannel_logout_url {
            d(format!("{p}.backchannel_logout_url"), b.clone(), h.backchannel_logout_url.clone());
        }
        // the default scopes the manifest names must be there (more are the provider's)
        let missing: Vec<&String> = c.default_scopes.iter().filter(|s| !h.default_scopes.contains(s)).collect();
        if !missing.is_empty() {
            d(format!("{p}.default_scopes"), set(&c.default_scopes), Some(set(&h.default_scopes)));
        }
        for m in &c.mappers {
            let mp = format!("{p}.mappers.{}", m.name);
            match h.mappers.iter().find(|x| x.name == m.name) {
                None => d(mp, m.mapper.clone(), None),
                Some(x) => {
                    d(format!("{mp}.type"), m.mapper.clone(), Some(x.mapper.clone()));
                    for (k, v) in &m.config {
                        d(format!("{mp}.config.{k}"), v.clone(), x.config.get(k).cloned());
                    }
                }
            }
        }
        for (k, v) in &c.settings {
            d(format!("{p}.settings.{k}"), v.clone(), h.settings.get(k).cloned());
        }
    }
    Drift { items }
}
