//! THE ESTATE'S CONFIGURATION of idpr: `$AO_HOME/config/<family>/<family>.yaml`
//! (`AO_IDPR_CONFIG` names another file). It holds only what op/usrm's
//! identity file does not: which provider's tokens a service accepts, the
//! audience, and the estate's overrides of the profile — the mapping, the
//! assurance table, the per-action requirements (raise only). The provider
//! itself (issuer, client, secrets) stays in op/usrm's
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
//! cli:                      # `aoex idpr login code | device`
//!   client_id: ao-cli       # a public client (default: the provider's client id)
//!   redirect_uri: http://127.0.0.1:8975/callback
//!   scopes: [openid, profile, email]
//!   dpop: true              # tokens bound to the command line's key (RFC 9449)
//!   token_auth: private_key_jwt         # RFC 7523: no shared secret
//!   private_key_file: /appl/ao/config/idpr/ao-cli.key
//!   par: true               # pushed authorization requests (RFC 9126)
//!   tls_client_cert_file: /appl/ao/config/idpr/ao-cli.crt   # RFC 8705: certificate-bound tokens
//!   tls_client_key_file: /appl/ao/config/idpr/ao-cli.key
//!   fapi2: true             # the FAPI 2.0 security profile
//! entra:                    # an Entra ID provider's Microsoft Graph
//!   graph_url: https://graph.microsoft.com
//!   resolve_group_names: false
//! saml:                     # a SAML identity provider (AO is the service provider)
//!   sp_entity_id: https://ao.example/saml
//!   acs_url: https://ao.example/saml/acs
//!   sp_key_file: /appl/ao/config/idpr/saml-sp.key    # decrypts encrypted assertions, signs requests (0600)
//!   sp_cert_file: /appl/ao/config/idpr/saml-sp.crt
//!   idp_metadata_file: /appl/ao/config/idpr/idp-metadata.xml
//! app:                      # AO's footprint: what render | diff | apply manifest name
//!   realm: ao
//!   client: ao-fleet
//!   redirects: [https://ao.example/api/v1/auth/sso/callback]
//!   cli_client: ao-cli
//! tokens:                   # the kinds of token a service accepts
//!   access_profile: lenient # rfc9068: only typ at+jwt
//!   introspection: true     # opaque tokens checked at the provider (RFC 7662)
//!   introspection_ttl: 60s
//! manage:                   # the management account (diff: read only; apply: AO's footprint)
//!   client_id: ao-idpr-manage           # Keycloak: a service-account client of the realm
//!   client_secret_file: /appl/ao/config/idpr/manage.secret
//!   # token_file: …                     # ZITADEL: a machine user's personal access token
//! ```

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::assurance::AssurancePolicy;
use crate::error::{IdprError, Result};
use crate::mapping::MappingProfile;
use crate::policy::{parse_duration, ActionPolicy};
use crate::FAMILY;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IdprConfig {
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
    /// the command line's logins
    pub cli: CliSettings,
    /// an Entra ID provider's Microsoft Graph
    pub entra: EntraSettings,
    /// a SAML identity provider
    pub saml: Option<SamlSettings>,
    /// AO's footprint (render, diff, apply manifest)
    pub app: AppSettings,
    /// the management account
    pub manage: Option<ManageSettings>,
    /// the kinds of token a service accepts
    pub tokens: TokenSettings,
}

/// The kinds of token a service accepts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TokenSettings {
    /// `lenient` (default): an RFC 9068 token or a plain JWT that is no ID
    /// token; `rfc9068`: only the header's `typ` `at+jwt`
    pub access_profile: String,
    /// an opaque access token (no JWT) checked at the provider's
    /// introspection endpoint (RFC 7662) with the provider's login client
    pub introspection: bool,
    /// how long an active introspection answer is believed
    pub introspection_ttl: String,
    /// an introspection answer without `aud` refused
    pub introspection_requires_audience: bool,
}

impl Default for TokenSettings {
    fn default() -> Self {
        TokenSettings { access_profile: "lenient".into(), introspection: false, introspection_ttl: "60s".into(), introspection_requires_audience: true }
    }
}

impl TokenSettings {
    /// Whether only RFC 9068 access tokens pass.
    pub fn rfc9068(&self) -> Result<bool> {
        match self.access_profile.as_str() {
            "lenient" | "" => Ok(false),
            "rfc9068" => Ok(true),
            o => Err(IdprError::Config(format!("tokens.access_profile {o}: lenient or rfc9068"))),
        }
    }
}

/// The command line's logins (`aoex idpr login code | device`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CliSettings {
    /// the client of the command line — public, with the device grant and a
    /// loopback redirect (default: the provider's login client)
    pub client_id: Option<String>,
    /// the loopback address a code login listens on (default: the identity
    /// file's `cli_redirect_uri`, `http://127.0.0.1:8975/callback`)
    pub redirect_uri: Option<String>,
    pub scopes: Vec<String>,
    /// DPoP (RFC 9449): the logins prove an ephemeral key, the provider
    /// binds the tokens to it (kept with them, 0600)
    pub dpop: bool,
    /// how the command line's client authenticates: `client_secret_basic`,
    /// `client_secret_post` (default: the identity file's), `private_key_jwt`
    pub token_auth: Option<String>,
    /// `private_key_jwt`: the client's private key (PEM, 0600 — as the
    /// estate's secret store hands it out)
    pub private_key_file: Option<PathBuf>,
    /// the key id the provider knows its public half by
    pub private_key_id: Option<String>,
    /// PS256 (RSA, default), RS256, ES256 (P-256), EdDSA (Ed25519)
    pub private_key_alg: Option<String>,
    /// the code login by a pushed authorization request (RFC 9126)
    pub par: bool,
    /// a TLS client certificate (PEM chain) the command line presents to
    /// the provider (RFC 8705): the tokens bound to it; with `token_auth:
    /// tls_client_auth` also the client's authentication
    pub tls_client_cert_file: Option<PathBuf>,
    /// its private key (PEM, 0600)
    pub tls_client_key_file: Option<PathBuf>,
    /// the FAPI 2.0 security profile: PAR, private_key_jwt, DPoP, the
    /// response's issuer, PS256/ES256/EdDSA — a login that cannot meet it
    /// is refused; the device grant is not part of it
    pub fapi2: bool,
}

impl Default for CliSettings {
    fn default() -> Self {
        CliSettings { client_id: None, redirect_uri: None, scopes: vec!["openid".into(), "profile".into(), "email".into()], dpop: false, token_auth: None, private_key_file: None, private_key_id: None, private_key_alg: None, par: false, tls_client_cert_file: None, tls_client_key_file: None, fapi2: false }
    }
}

/// Microsoft Graph for an Entra ID provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntraSettings {
    pub graph_url: String,
    /// the login authority (default `https://login.microsoftonline.com`)
    pub authority: String,
    /// resolve a token's group overage through Graph (the app needs GroupMember.Read.All)
    pub group_overage: bool,
    /// name the group ids through Graph
    pub resolve_group_names: bool,
}

impl Default for EntraSettings {
    fn default() -> Self {
        EntraSettings { graph_url: "https://graph.microsoft.com".into(), authority: "https://login.microsoftonline.com".into(), group_overage: true, resolve_group_names: false }
    }
}

/// A SAML identity provider (AO is the service provider).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SamlSettings {
    pub sp_entity_id: String,
    pub acs_url: String,
    /// the provider's metadata (its entity id, SSO address and certificates) …
    pub idp_metadata_file: Option<PathBuf>,
    /// … or each of them
    pub idp_entity_id: Option<String>,
    pub idp_sso_url: Option<String>,
    pub idp_cert_files: Vec<PathBuf>,
    pub name_id_format: Option<String>,
    /// AO's private key (PEM, 0600): decrypts an encrypted assertion, signs the AuthnRequest
    pub sp_key_file: Option<PathBuf>,
    /// AO's certificate of that key: named in the SP metadata
    pub sp_cert_file: Option<PathBuf>,
    /// sign the AuthnRequest (HTTP-Redirect query signature)
    pub sign_requests: bool,
    /// accept AES-CBC content encryption besides AES-GCM
    pub allow_cbc_encryption: bool,
}

/// AO's footprint, the defaults of `render | diff | apply manifest`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AppSettings {
    pub realm: Option<String>,
    pub client: Option<String>,
    pub redirects: Vec<String>,
    pub cli_client: Option<String>,
    /// the command line client's loopback redirects (none: `http://127.0.0.1:8975/callback`)
    pub cli_redirects: Vec<String>,
}

/// The management account: a Keycloak service-account client (its secret
/// referenced) or a ZITADEL machine user's token (referenced).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ManageSettings {
    /// the provider's address (default: Keycloak's server, ZITADEL's or idra's issuer)
    pub url: Option<String>,
    pub client_id: Option<String>,
    pub client_secret_file: Option<PathBuf>,
    pub client_secret_env: Option<String>,
    pub token_file: Option<PathBuf>,
    pub token_env: Option<String>,
    /// ZITADEL: the organisation of AO's project
    pub org_id: Option<String>,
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

/// `$AO_HOME` (default `/appl/ao`, as op/usrm).
pub fn ao_home() -> PathBuf {
    fndn_prim::place::Roots::now().home().to_path_buf()
}

/// The configuration file.
pub fn config_path() -> PathBuf {
    match crate::env_renamed("CONFIG") {
        Some(p) => PathBuf::from(p),
        None => {
            let at = |fam: &str| ao_home().join("config").join(fam).join(format!("{fam}.yaml"));
            crate::path_renamed(at(FAMILY), at(crate::FAMILY_OLD_NAME))
        }
    }
}

impl IdprConfig {
    /// The file, or the defaults when it does not exist.
    pub fn load(path: &Path) -> Result<IdprConfig> {
        match std::fs::read_to_string(path) {
            Ok(t) => {
                let c: IdprConfig = serde_yaml::from_str(&t).map_err(|e| IdprError::Config(format!("{}: {e}", path.display())))?;
                c.validate().map_err(|e| IdprError::Config(format!("{}: {e}", path.display())))?;
                Ok(c)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(IdprConfig::default()),
            Err(e) => Err(IdprError::Config(format!("{}: {e}", path.display()))),
        }
    }

    pub fn validate(&self) -> Result<()> {
        self.jwks.durations()?;
        self.tokens.rfc9068()?;
        match self.cli.token_auth.as_deref() {
            None | Some("client_secret_basic" | "client_secret_post") => {}
            Some("private_key_jwt") if self.cli.private_key_file.is_some() => {}
            Some("private_key_jwt") => return Err(IdprError::Config("cli: token_auth private_key_jwt needs private_key_file".into())),
            Some("tls_client_auth") if self.cli.tls_client_cert_file.is_some() => {}
            Some("tls_client_auth") => return Err(IdprError::Config("cli: token_auth tls_client_auth needs tls_client_cert_file and tls_client_key_file".into())),
            Some(o) => return Err(IdprError::Config(format!("cli: token_auth {o}: client_secret_basic, client_secret_post, private_key_jwt or tls_client_auth"))),
        }
        if self.cli.tls_client_cert_file.is_some() != self.cli.tls_client_key_file.is_some() {
            return Err(IdprError::Config("cli: tls_client_cert_file and tls_client_key_file go together".into()));
        }
        parse_duration(&self.tokens.introspection_ttl)?;
        if let Some(m) = &self.mapping {
            m.validate()?;
        }
        if let Some(a) = &self.actions {
            ActionPolicy::default().raise_only(a)?;
        }
        if let Some(m) = &self.manage {
            if m.client_secret_file.is_some() && m.client_secret_env.is_some() || m.token_file.is_some() && m.token_env.is_some() {
                return Err(IdprError::Config("manage: name a secret once (a file or an environment variable)".into()));
            }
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
        let c = IdprConfig::load(Path::new("/nonexistent/idpr.yaml")).unwrap();
        assert_eq!(c, IdprConfig::default());
        assert_eq!(c.jwks.durations().unwrap().0, Duration::from_secs(30));
    }

    #[test]
    fn a_lowering_policy_is_refused_at_load() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.yaml");
        std::fs::write(&p, "actions:\n  actions: {}\n  default: { min: aal1 }\n").unwrap();
        let e = IdprConfig::load(&p).unwrap_err().to_string();
        assert!(e.contains("only raise"), "{e}");
    }

    #[test]
    fn an_unknown_key_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.yaml");
        std::fs::write(&p, "providr: kc\n").unwrap();
        assert!(IdprConfig::load(&p).is_err());
    }

    #[test]
    fn the_new_sections_parse() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("c.yaml");
        std::fs::write(&p, "cli: { client_id: ao-cli }\nentra: { resolve_group_names: true }\nsaml: { sp_entity_id: s, acs_url: http://127.0.0.1:8975/saml/acs, idp_metadata_file: /m.xml }\napp: { realm: ao, cli_client: ao-cli }\nmanage: { client_id: m, client_secret_env: M }\n").unwrap();
        let c = IdprConfig::load(&p).unwrap();
        assert_eq!(c.cli.client_id.as_deref(), Some("ao-cli"));
        assert_eq!(c.cli.scopes, vec!["openid", "profile", "email"]);
        assert!(c.entra.resolve_group_names && c.entra.group_overage);
        assert_eq!(c.app.cli_client.as_deref(), Some("ao-cli"));
        std::fs::write(&p, "tokens: { access_profile: rfc9068, introspection: true, introspection_ttl: 2m }\n").unwrap();
        let c = IdprConfig::load(&p).unwrap();
        assert!(c.tokens.rfc9068().unwrap() && c.tokens.introspection && c.tokens.introspection_requires_audience);
        std::fs::write(&p, "tokens: { access_profile: strict }\n").unwrap();
        assert!(IdprConfig::load(&p).is_err(), "lenient or rfc9068");
        std::fs::write(&p, "manage: { token_file: /t, token_env: T }\n").unwrap();
        assert!(IdprConfig::load(&p).is_err());
    }

    #[test]
    fn the_path_names_the_family_once() {
        let p = config_path();
        assert!(p.ends_with(format!("config/{FAMILY}/{FAMILY}.yaml")) || std::env::var(format!("AO_{}_CONFIG", FAMILY.to_uppercase())).is_ok());
    }
}

/// `ao_home` before `fndn_prim::place` (its own AO_DATA/AO_HOME rule) against
/// the primitive over the roots matrix (fixtures/place.tsv).
#[cfg(test)]
mod roots_differential_ao_home {
    #[allow(unused_imports)]
    use super::*;

    fn legacy_ao_home(w: &fndn_prim::fixtures::PlaceCase) -> PathBuf {
        PathBuf::from(w.var("AO_HOME").ok_or(()).ok().filter(|h| !h.trim().is_empty()).unwrap_or_else(|| "/appl/ao".into()))
    }

    #[test]
    fn same_as_before() {
        fndn_prim::fixtures::assert_roots_divergences("roots", "op/idpr lib/core config.rs ao_home", |w| format!("{:?}", legacy_ao_home(w)), |w| format!("{:?}", fndn_prim::place::Roots::resolve(&|k| w.var(k), &|p| w.read(p), w.exe.as_deref()).home().to_path_buf()), &[]);
    }
}
