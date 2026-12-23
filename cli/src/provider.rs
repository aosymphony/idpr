//! THE ESTATE'S PROVIDER as the commands need it: op/usrm's identity file
//! names it (issuer, client, secrets), idpr's configuration picks it and
//! its profile; from them the token validator, the authenticator (with
//! Entra ID's Graph for the group overage), the login client.

use std::sync::Arc;
use std::time::Duration;

use idpr_core::config::{config_path, IdprConfig};
use idpr_core::profile::{self, Profile};
use idpr_core::{IdpKind, LinkStore};
use idpr_entra::{Graph, GraphConfig};
use idpr_oidc::{discover, http_client, AccessProfile, Discovery, HttpJwks, Introspector, JwksCache, OidcAuthenticator, OidcClient, TokenAuth, TokenValidator, ValidatorConfig};
use idpr_user::{estate_provider, users_file, EstateProvider, UserLinkStore};

use crate::Fail;

/// The estate's provider, idpr's configuration and the identity file.
pub struct Estate {
    pub cfg: IdprConfig,
    pub file: usrl_lib::IdentityFile,
    pub provider: EstateProvider,
    pub profile: Profile,
}

/// The configuration alone (a missing file: the defaults).
pub fn config() -> Result<IdprConfig, Fail> {
    Ok(IdprConfig::load(&config_path())?)
}

/// The identity file.
pub fn identity_file() -> Result<usrl_lib::IdentityFile, Fail> {
    let path = usrl_lib::default_identity_path();
    usrl_lib::IdentityFile::load(&path).map_err(|e| Fail(1, format!("the identity file {}: {e}", path.display())))
}

/// The provider named (`--provider`), else idpr's configured one, else the
/// identity file's only one — with its profile (idpr's `profile:`, else
/// the provider's kind) and the estate's overrides.
pub fn estate(name: Option<&str>) -> Result<Estate, Fail> {
    let cfg = config()?;
    let file = identity_file()?;
    let provider = estate_provider(&file, name.or(cfg.provider.as_deref()))?;
    let mut prof = match cfg.profile.as_deref() {
        Some(p) => profile::by_name(p).ok_or_else(|| Fail(1, format!("idpr's configuration names the profile '{p}' — `aoex idpr list profiles`")))?,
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
    /// The audience AO's services check (idpr's `audience:`, else the provider's).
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
        let mut vc = if self.cfg.cli.fapi2 { ValidatorConfig::with_algorithms(&self.provider.issuer, audiences, idpr_oidc::FAPI2_ALGORITHMS)? } else { ValidatorConfig::new(&self.provider.issuer, audiences)? };
        vc.access_profile = if self.cfg.tokens.rfc9068()? { AccessProfile::Rfc9068 } else { AccessProfile::Lenient };
        Ok(Arc::new(TokenValidator::new(vc, Arc::new(cache))))
    }

    /// The introspection of opaque access tokens (RFC 7662) with the
    /// provider's login client (its secret) — none unless `tokens.introspection`.
    pub fn introspector(&self, disc: &Discovery) -> Result<Option<Arc<Introspector>>, Fail> {
        if !self.cfg.tokens.introspection {
            return Ok(None);
        }
        let client = OidcClient::new(self.http()?, disc.clone(), &self.provider.client_id, self.provider.client_secret()?, self.token_auth())?;
        let audience = self.audience();
        let mut i = Introspector::new(client, &self.provider.issuer, &[audience.as_str()])?;
        i.ttl = idpr_core::policy::parse_duration(&self.cfg.tokens.introspection_ttl)?;
        i.require_audience = self.cfg.tokens.introspection_requires_audience;
        Ok(Some(Arc::new(i)))
    }

    fn token_auth(&self) -> TokenAuth {
        match self.provider.oidc.token_auth {
            usrl_lib::identity::TokenAuth::Post => TokenAuth::Post,
            _ => TokenAuth::Basic,
        }
    }

    /// The link table: op/usrm's subject links.
    pub fn links(&self) -> Arc<dyn LinkStore> {
        Arc::new(UserLinkStore { users_file: users_file(), identity: self.file.clone() })
    }

    /// THE AUTHENTICATOR of the provider's tokens (validated for the
    /// audience, mapped by the profile, assessed, linked; Entra ID's group
    /// overage through Graph).
    pub fn authenticator(&self, validator: Arc<TokenValidator>) -> Result<OidcAuthenticator, Fail> {
        let mut a = OidcAuthenticator::from_profile(validator, &self.profile, &self.provider.client_id, self.links(), Some(self.provider.name.clone()));
        a.mapping = self.profile.mapping.for_client(&self.provider.client_id);
        // the back-channel logouts and the operators' revocations (`aoex idpr revoke session`)
        a.revocations = Some(Arc::new(idpr_core::RevocationList::open(&idpr_core::revocation::default_path())));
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

    /// The command line's login client: idpr's `cli.client_id` (public),
    /// else the provider's login client with its secret.
    pub fn cli_client(&self, disc: Discovery) -> Result<OidcClient, Fail> {
        let id = self.cfg.cli.client_id.clone().unwrap_or_else(|| self.provider.client_id.clone());
        let cli = &self.cfg.cli;
        let key_auth = matches!(cli.token_auth.as_deref(), Some("private_key_jwt" | "tls_client_auth"));
        let secret = if id == self.provider.client_id && !key_auth { self.provider.client_secret()? } else { None };
        let auth = match cli.token_auth.as_deref() {
            Some("client_secret_post") => TokenAuth::Post,
            Some("client_secret_basic") => TokenAuth::Basic,
            _ => self.token_auth(),
        };
        let mut c = OidcClient::new(self.http()?, disc, &id, secret, auth)?;
        if let (Some(cert), Some(key)) = (&cli.tls_client_cert_file, &cli.tls_client_key_file) {
            // RFC 8705: the TLS client certificate — the tokens bound to it; with tls_client_auth the client's authentication
            let http = idpr_oidc::http_client_with_identity(self.provider.ca_file.as_deref(), cert, key, Duration::from_secs(self.provider.oidc.timeout_secs.max(5)))?;
            c = c.with_mtls(http, cli.token_auth.as_deref() == Some("tls_client_auth"));
        }
        if cli.token_auth.as_deref() == Some("private_key_jwt") {
            // RFC 7523: the client's private key (a secret file, 0600 checked)
            let f = cli.private_key_file.as_ref().ok_or_else(|| Fail(1, "cli: private_key_jwt needs private_key_file".into()))?;
            let pem = fndn_prim::secret::secret_text(f).map_err(|e| Fail(1, format!("cli.private_key_file: {e}")))?;
            c = c.with_assertion_key(Arc::new(idpr_oidc::ClientAssertionKey::from_pem(&pem, cli.private_key_id.clone(), cli.private_key_alg.as_deref())?));
        }
        // DPoP: a fresh key per login (RFC 9449); the renewal takes the kept one
        Ok(if self.cfg.cli.dpop { c.with_dpop(Arc::new(idpr_oidc::DpopKey::generate()?)) } else { c })
    }

    /// The loopback address a code login listens on.
    pub fn cli_redirect(&self) -> String {
        self.cfg.cli.redirect_uri.clone().unwrap_or_else(|| self.provider.oidc.cli_redirect_uri.clone())
    }
}
