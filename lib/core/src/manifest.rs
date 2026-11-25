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

/// What an apply changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApplyReport {
    pub manifest_hash: String,
    pub applied: Vec<String>,
}
