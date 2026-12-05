//! CLAIM NORMALISATION: a mapping profile names where a provider puts the
//! name, the address, the groups and the roles; every driver ships a
//! default profile ([`crate::profile`]), an estate may override it.

use std::collections::BTreeMap;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{IdprError, Result};
use crate::model::{claim_path, MappedIdentity, RawIdentity};
use crate::traits::ClaimMapper;

/// Where the claims are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MappingProfile {
    /// the groups claim (a list, or one string of names)
    pub groups_path: Option<String>,
    /// the roles claims (each a list); `<client>` stands for the client id
    pub roles_paths: Vec<String>,
    /// only groups matching this reach AO (a regular expression)
    pub group_filter: Option<String>,
    /// cut from the front of each group name (`/` of Keycloak's full paths)
    pub strip_prefix: Option<String>,
    pub username_path: String,
    pub email_path: Option<String>,
    pub display_name_path: Option<String>,
    /// a group id → its name (Entra ID delivers object ids); applied before
    /// the prefix and the filter, an id not named stays as it is
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub group_names: BTreeMap<String, String>,
}

impl Default for MappingProfile {
    fn default() -> Self {
        MappingProfile {
            groups_path: Some("groups".into()),
            roles_paths: Vec::new(),
            group_filter: None,
            strip_prefix: None,
            username_path: "preferred_username".into(),
            email_path: Some("email".into()),
            display_name_path: Some("name".into()),
            group_names: BTreeMap::new(),
        }
    }
}

impl MappingProfile {
    /// The profile with `<client>` replaced by the client id.
    pub fn for_client(&self, client_id: &str) -> MappingProfile {
        let mut p = self.clone();
        p.roles_paths = p.roles_paths.iter().map(|r| r.replace("<client>", client_id)).collect();
        p
    }

    /// Check the profile (the filter compiles, a username path is given).
    pub fn validate(&self) -> Result<()> {
        if self.username_path.trim().is_empty() {
            return Err(IdprError::Config("mapping: username_path is empty".into()));
        }
        if let Some(f) = &self.group_filter {
            Regex::new(f).map_err(|e| IdprError::Config(format!("mapping: group_filter {f:?}: {e}")))?;
        }
        Ok(())
    }
}

/// The mapper that reads the profile's paths — enough for every OIDC
/// provider whose claims are plain JSON (Keycloak, idra, ZITADEL's role
/// object keys, a generic provider).
#[derive(Debug, Default, Clone)]
pub struct ClaimPathMapper;

fn names(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        Some(Value::String(s)) => s.split([',', ' ']).filter(|g| !g.is_empty()).map(str::to_string).collect(),
        // ZITADEL: {"<role>": {"<org id>": "<org domain>"}} — the role is the key
        Some(Value::Object(m)) => m.keys().cloned().collect(),
        _ => Vec::new(),
    }
}

fn text(c: &Value, path: Option<&str>) -> Option<String> {
    path.and_then(|p| claim_path(c, p)).and_then(Value::as_str).map(str::to_string).filter(|s| !s.is_empty())
}

impl ClaimMapper for ClaimPathMapper {
    fn map(&self, raw: &RawIdentity, profile: &MappingProfile) -> Result<MappedIdentity> {
        profile.validate()?;
        let c = &raw.claims;
        let username = text(c, Some(&profile.username_path)).ok_or_else(|| IdprError::Claim(format!("{}: missing (the account name)", profile.username_path)))?;
        let filter = profile.group_filter.as_deref().map(Regex::new).transpose().map_err(|e| IdprError::Config(e.to_string()))?;
        let mut groups: Vec<String> = names(profile.groups_path.as_deref().and_then(|p| claim_path(c, p)))
            .into_iter()
            .map(|g| profile.group_names.get(&g).cloned().unwrap_or(g))
            .map(|g| match &profile.strip_prefix {
                Some(p) => g.strip_prefix(p.as_str()).map(str::to_string).unwrap_or(g),
                None => g,
            })
            .filter(|g| filter.as_ref().is_none_or(|f| f.is_match(g)))
            .collect();
        groups.sort();
        groups.dedup();
        let mut idp_roles: Vec<String> = profile.roles_paths.iter().flat_map(|p| names(claim_path(c, p))).collect();
        idp_roles.sort();
        idp_roles.dedup();
        Ok(MappedIdentity {
            username,
            email: text(c, profile.email_path.as_deref()),
            display_name: text(c, profile.display_name_path.as_deref()),
            groups,
            idp_roles,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn raw(c: Value) -> RawIdentity {
        RawIdentity { issuer: "i".into(), subject: "s".into(), claims: c }
    }

    #[test]
    fn keycloak_shape_maps() {
        let p = MappingProfile {
            roles_paths: vec!["realm_access.roles".into(), "resource_access.<client>.roles".into()],
            strip_prefix: Some("/".into()),
            group_filter: Some("^ao-".into()),
            ..Default::default()
        }
        .for_client("ao-fleet");
        let r = raw(json!({
            "preferred_username": "anna", "email": "anna@example.org", "name": "Anna B",
            "groups": ["/ao-users", "/staff", "/ao-admins"],
            "realm_access": {"roles": ["ao-admin", "offline_access"]},
            "resource_access": {"ao-fleet": {"roles": ["viewer"]}, "other": {"roles": ["x"]}}
        }));
        let m = ClaimPathMapper.map(&r, &p).unwrap();
        assert_eq!(m.username, "anna");
        assert_eq!(m.groups, vec!["ao-admins", "ao-users"]);
        assert_eq!(m.idp_roles, vec!["ao-admin", "offline_access", "viewer"]);
        assert_eq!(m.display_name.as_deref(), Some("Anna B"));
    }

    #[test]
    fn a_missing_name_is_refused() {
        assert!(matches!(ClaimPathMapper.map(&raw(json!({"sub": "1"})), &MappingProfile::default()), Err(IdprError::Claim(_))));
    }

    #[test]
    fn a_bad_filter_is_a_config_error() {
        let p = MappingProfile { group_filter: Some("(".into()), ..Default::default() };
        assert!(matches!(p.validate(), Err(IdprError::Config(_))));
    }

    #[test]
    fn group_ids_get_their_names() {
        let p = MappingProfile { group_names: BTreeMap::from([("0f3c".to_string(), "ao-admins".to_string())]), group_filter: Some("^ao-".into()), ..Default::default() };
        let r = raw(json!({"preferred_username": "e", "groups": ["0f3c", "9999"]}));
        assert_eq!(ClaimPathMapper.map(&r, &p).unwrap().groups, vec!["ao-admins"]);
    }

    #[test]
    fn zitadel_role_object_keys() {
        let p = MappingProfile { roles_paths: vec!["urn:zitadel:iam:org:project:1:roles".into()], ..Default::default() };
        let r = raw(json!({"preferred_username": "z", "urn:zitadel:iam:org:project:1:roles": {"ao-admin": {"9": "org"}}}));
        assert_eq!(ClaimPathMapper.map(&r, &p).unwrap().idp_roles, vec!["ao-admin"]);
    }
}
