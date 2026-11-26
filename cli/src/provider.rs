//! THE ESTATE'S PROVIDER as the commands need it: op/user's identity file
//! names it (issuer, client, secrets), idnt's configuration picks it and
//! its profile; from them the token validator, the authenticator (with
//! Entra ID's Graph for the group overage), the login client.

use std::sync::Arc;
use std::time::Duration;

use idnt_core::config::{config_path, IdntConfig};
use idnt_core::profile::{self, Profile};
use idnt_core::{IdpKind, LinkStore};
use idnt_entra::{Graph, GraphConfig};
use idnt_oidc::{discover, http_client, Discovery, HttpJwks, JwksCache, OidcAuthenticator, OidcClient, TokenAuth, TokenValidator, ValidatorConfig};
use idnt_user::{estate_provider, users_file, EstateProvider, UserLinkStore};

use crate::Fail;

/// The estate's provider, idnt's configuration and the identity file.
pub struct Estate {
    pub cfg: IdntConfig,
    pub file: user_lib::IdentityFile,
    pub provider: EstateProvider,
    pub profile: Profile,
}

/// The configuration alone (a missing file: the defaults).
pub fn config() -> Result<IdntConfig, Fail> {
    Ok(IdntConfig::load(&config_path())?)
}

/// The identity file.
pub fn identity_file() -> Result<user_lib::IdentityFile, Fail> {
    let path = user_lib::default_identity_path();
    user_lib::IdentityFile::load(&path).map_err(|e| Fail(1, format!("the identity file {}: {e}", path.display())))
}

/// The provider named (`--provider`), else idnt's configured one, else the
/// identity file's only one — with its profile (idnt's `profile:`, else
/// the provider's kind) and the estate's overrides.
pub fn estate(name: Option<&str>) -> Result<Estate, Fail> {
    let cfg = config()?;
    let file = identity_file()?;
    let provider = estate_provider(&file, name.or(cfg.provider.as_deref()))?;
    let mut prof = match cfg.profile.as_deref() {
        Some(p) => profile::by_name(p).ok_or_else(|| Fail(1, format!("idnt's configuration names the profile '{p}' — `aoex idnt list profiles`")))?,
        None => profile::of(provider.kind),
    };
    if let Some(m) = cfg.mapping.clone() {
        prof.mapping = m;
    }
    if let Some(a) = cfg.assurance.clone() {
        prof.assurance = a;
    }
    Ok(Estate { cfg, file, provider, profile: prof })
}

impl Estate {
    /// The audience AO's services check (idnt's `audience:`, else the provider's).
    pub fn audience(&self) -> String {
        self.cfg.audience.clone().unwrap_or_else(|| self.provider.audience.clone())
    }

    /// An HTTP client for the provider (its private CA when it names one).
    pub fn http(&self) -> Result<reqwest::Client, Fail> {
        Ok(http_client(self.provider.ca_file.as_deref(), Duration::from_secs(self.provider.oidc.timeout_secs.max(5)))?)
    }

    /// The discovery document.
    pub async fn discovery(&self) -> Result<Discovery, Fail> {
        Ok(discover(&self.http()?, &self.provider.issuer).await?)
    }

    /// A validator of the provider's tokens for these audiences.
    pub async fn validator(&self, disc: &Discovery, audiences: &[&str]) -> Result<Arc<TokenValidator>, Fail> {
        let (min_refresh, default_ttl, max_ttl) = self.cfg.jwks.durations()?;
        let cache = JwksCache::new(Box::new(HttpJwks { client: self.http()?, uri: disc.jwks_uri.clone() }), min_refresh, default_ttl, max_ttl);
        Ok(Arc::new(TokenValidator::new(ValidatorConfig::new(&self.provider.issuer, audiences)?, Arc::new(cache))))
    }

    /// The link table: op/user's subject links.
    pub fn links(&self) -> Arc<dyn LinkStore> {
        Arc::new(UserLinkStore { users_file: users_file(), identity: self.file.clone() })
    }

    /// THE AUTHENTICATOR of the provider's tokens (validated for the
    /// audience, mapped by the profile, assessed, linked; Entra ID's group
    /// overage through Graph).
    pub fn authenticator(&self, validator: Arc<TokenValidator>) -> Result<OidcAuthenticator, Fail> {
        let mut a = OidcAuthenticator::from_profile(validator, &self.profile, &self.provider.client_id, self.links(), Some(self.provider.name.clone()));
        a.mapping = self.profile.mapping.for_client(&self.provider.client_id);
        if self.profile.kind == IdpKind::Entra && (self.cfg.entra.group_overage || self.cfg.entra.resolve_group_names) {
            let tenant = self.provider.tenant.clone().unwrap_or_default();
            // Graph is asked with the login client's own credentials (an app permission)
            if let (false, Some(secret)) = (tenant.is_empty(), self.provider.client_secret()?) {
                let g = Graph::new(
                    self.http()?,
                    GraphConfig {
                        graph_url: self.cfg.entra.graph_url.clone(),
                        authority: self.cfg.entra.authority.clone(),
                        tenant,
                        client_id: self.provider.client_id.clone(),
                        client_secret: secret,
                        security_enabled_only: true,
                        resolve_names: self.cfg.entra.resolve_group_names,
                    },
                );
                a.groups = Some(Arc::new(g));
            }
        }
        Ok(a)
    }

    /// The command line's login client: idnt's `cli.client_id` (public),
    /// else the provider's login client with its secret.
    pub fn cli_client(&self, disc: Discovery) -> Result<OidcClient, Fail> {
        let id = self.cfg.cli.client_id.clone().unwrap_or_else(|| self.provider.client_id.clone());
        let secret = if id == self.provider.client_id { self.provider.client_secret()? } else { None };
        let auth = match self.provider.oidc.token_auth {
            user_lib::identity::TokenAuth::Post => TokenAuth::Post,
            _ => TokenAuth::Basic,
        };
        Ok(OidcClient::new(self.http()?, disc, &id, secret, auth)?)
    }

    /// The loopback address a code login listens on.
    pub fn cli_redirect(&self) -> String {
        self.cfg.cli.redirect_uri.clone().unwrap_or_else(|| self.provider.oidc.cli_redirect_uri.clone())
    }
}
