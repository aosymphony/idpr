//! THE ESTATE'S CONFIGURATION of idnt: `$AO_HOME/config/<family>/<family>.yaml`
//! (`AO_IDNT_CONFIG` names another file). It holds only what op/user's
//! identity file does not: which provider's tokens a service accepts, the
//! audience, and the estate's overrides of the profile — the mapping, the
//! assurance table, the per-action requirements (raise only). The provider
//! itself (issuer, client, secrets) stays in op/user's
//! `$AO_HOME/config/identity.yaml`.
//!
//! ```yaml
//! provider: kc              # the identity file's provider (default: its only keycloak one)
//! audience: ao-fleet        # default: the provider's client id
//! jwks: { min_refresh: 30s, default_ttl: 5m }
//! assurance:
//!   acr: { "urn:ao:acr:aal2": aal2, "2": aal2 }
//! actions:
//!   actions: { "prot.backup.delete": { min: aal3, max_age: 10m } }
//!   default: { min: aal2 }
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::assurance::AssurancePolicy;
use crate::error::{IdntError, Result};
use crate::mapping::MappingProfile;
use crate::policy::{parse_duration, ActionPolicy};
use crate::FAMILY;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdntConfig {
    /// the identity file's provider whose tokens are accepted
    pub provider: Option<String>,
    /// the driver profile (default: the provider's kind)
    pub profile: Option<String>,
    /// the audience a token must carry (default: the provider's client id)
    pub audience: Option<String>,
    pub jwks: JwksSettings,
    /// replaces the profile's mapping
    pub mapping: Option<MappingProfile>,
    /// replaces the profile's assurance table
    pub assurance: Option<AssurancePolicy>,
    /// raises the built-in per-action requirements
    pub actions: Option<ActionPolicy>,
}

/// The key cache's timing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct JwksSettings {
    /// the shortest time between two fetches of the keys (an unknown key id
    /// refreshes at most this often)
    pub min_refresh: String,
    /// how long keys hold when the provider sends no cache header
    pub default_ttl: String,
    /// the longest any cache header is believed
    pub max_ttl: String,
}

impl Default for JwksSettings {
    fn default() -> Self {
        JwksSettings { min_refresh: "30s".into(), default_ttl: "5m".into(), max_ttl: "24h".into() }
    }
}

impl JwksSettings {
    pub fn durations(&self) -> Result<(Duration, Duration, Duration)> {
        Ok((parse_duration(&self.min_refresh)?, parse_duration(&self.default_ttl)?, parse_duration(&self.max_ttl)?))
    }
}

/// `$AO_HOME` (default `/appl/ao`, as op/user).
pub fn ao_home() -> PathBuf {
    PathBuf::from(std::env::var("AO_HOME").ok().filter(|h| !h.trim().is_empty()).unwrap_or_else(|| "/appl/ao".into()))
}

/// The configuration file.
pub fn config_path() -> PathBuf {
    let var = format!("AO_{}_CONFIG", FAMILY.to_uppercase());
    match std::env::var(&var).ok().filter(|p| !p.trim().is_empty()) {
        Some(p) => PathBuf::from(p),
        None => ao_home().join("config").join(FAMILY).join(format!("{FAMILY}.yaml")),
    }
}

impl IdntConfig {
    /// The file, or the defaults when it does not exist.
    pub fn load(path: &Path) -> Result<IdntConfig> {
        match std::fs::read_to_string(path) {
            Ok(t) => {
                let c: IdntConfig = serde_yaml::from_str(&t).map_err(|e| IdntError::Config(format!("{}: {e}", path.display())))?;
                c.validate().map_err(|e| IdntError::Config(format!("{}: {e}", path.display())))?;
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(IdntConfig::default()),
            Err(e) => Err(IdntError::Config(format!("{}: {e}", path.display()))),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.jwks.durations()?;
        if let Some(m) = &self.mapping {
            m.validate()?;
        }
        if let Some(a) = &self.actions {
            ActionPolicy::default().raise_only(a)?;
        }
        Ok(())
    }

    /// The per-action requirements in force (built-in, raised by the estate).
    pub fn action_policy(&self) -> Result<ActionPolicy> {
        match &self.actions {
            Some(a) => ActionPolicy::default().raise_only(a),
            None => Ok(ActionPolicy::default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_file_is_the_defaults() {
        let c = IdntConfig::load(Path::new("/nonexistent/idnt.yaml")).unwrap();
        assert_eq!(c, IdntConfig::default());
        assert_eq!(c.jwks.durations().unwrap().0, Duration::from_secs(30));
    }

    #[test]
    fn a_lowering_policy_is_refused_at_load() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.yaml");
        std::fs::write(&p, "actions:\n  actions: {}\n  default: { min: aal1 }\n").unwrap();
        let e = IdntConfig::load(&p).unwrap_err().to_string();
        assert!(e.contains("only raise"), "{e}");
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.yaml");
        std::fs::write(&p, "providr: kc\n").unwrap();
        assert!(IdntConfig::load(&p).is_err());
    }

    #[test]
    fn the_path_names_the_family_once() {
        let p = config_path();
        assert!(p.ends_with(format!("config/{FAMILY}/{FAMILY}.yaml")) || std::env::var(format!("AO_{}_CONFIG", FAMILY.to_uppercase())).is_ok());
    }
}
