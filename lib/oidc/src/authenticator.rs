//! A provider's token → the AO principal.

use std::sync::Arc;

use async_trait::async_trait;
use idnt_core::assurance::AssurancePolicy;
use idnt_core::profile::Profile;
use idnt_core::traits::{Audience, Capabilities, LoginCallback, LoginRequirements, Redirect};
use idnt_core::{
    AoPrincipal, AssuranceMapper, ClaimMapper, ClaimPathMapper, ExternalSubject, IdntError, IdpDriver, IdpKind, LinkStore, MappingProfile, PrincipalKind, PrincipalResolver, RawIdentity, Result, SessionRef, SessionSource,
    TableAssuranceMapper, TenantId,
};
use serde_json::Value;

use crate::login::{verify_id_token, OidcClient};
use crate::validate::TokenValidator;

/// THE OIDC DRIVER of a profile: tokens through the validator, the code
/// login through the client (its start with the profile's step-up
/// parameters), the groups by the profile's mapping.
pub struct OidcDriver {
    pub profile: Profile,
    pub validator: Arc<TokenValidator>,
    pub mapping: MappingProfile,
    /// the login client (none: tokens only)
    pub client: Option<Arc<OidcClient>>,
    /// the login's callback address
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    /// the validator of ID tokens (the client as audience)
    pub id_validator: Option<Arc<TokenValidator>>,
}

#[async_trait]
impl IdpDriver for OidcDriver {
    fn kind(&self) -> IdpKind {
        self.profile.kind
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            step_up: self.profile.step_up,
            management: matches!(self.profile.kind, IdpKind::Keycloak | IdpKind::Zitadel),
            group_overage: self.profile.kind == IdpKind::Entra,
            backchannel_logout: matches!(self.profile.kind, IdpKind::Keycloak | IdpKind::Zitadel | IdpKind::Iris),
        }
    }

    async fn validate_token(&self, token: &str, aud: &Audience) -> Result<RawIdentity> {
        let raw = self.validator.validate(token).await?;
        let auds: Vec<&str> = match raw.claims.get("aud") {
            Some(Value::String(s)) => vec![s.as_str()],
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
            _ => vec![],
        };
        if !auds.contains(&aud.0.as_str()) {
            return Err(IdntError::WrongAudience { want: aud.0.clone() });
        }
        Ok(raw)
    }

    async fn complete_login(&self, cb: LoginCallback) -> Result<RawIdentity> {
        let client = self.client.as_ref().ok_or_else(|| IdntError::Config("no login client configured".into()))?;
        let tokens = client.code_finish(&cb.query, &cb.pending).await?;
        let id = tokens.id_token.as_deref().ok_or_else(|| IdntError::Provider("the provider gave no ID token (the scope openid)".into()))?;
        let v = self.id_validator.as_ref().ok_or_else(|| IdntError::Config("no ID token validator configured".into()))?;
        verify_id_token(v, id, &client.client_id, cb.pending.get("nonce").map(String::as_str)).await
    }

    fn login_request(&self, req: LoginRequirements) -> Result<Redirect> {
        let client = self.client.as_ref().ok_or_else(|| IdntError::Config("no login client configured".into()))?;
        let mut extra = Vec::new();
        if let Some(min) = req.min {
            extra = idnt_core::profile::step_up_params(&self.profile, &idnt_core::Requirement { min, max_age: req.max_age });
        } else if let Some(m) = req.max_age {
            extra.push(("max_age".to_string(), m.as_secs().to_string()));
        }
        if req.prompt_login && !extra.iter().any(|(k, _)| k == "prompt") {
            extra.push(("prompt".to_string(), "login".to_string()));
        }
        let s = client.code_start(&self.redirect_uri, &self.scopes, &extra)?;
        Ok(Redirect { url: s.url, pending: s.pending })
    }

    async fn resolve_groups(&self, id: &RawIdentity) -> Result<Vec<String>> {
        Ok(ClaimPathMapper.map(id, &self.mapping)?.groups)
    }
}

/// THE AUTHENTICATOR of one provider: validate, map, assess, link.
pub struct OidcAuthenticator {
    pub validator: Arc<TokenValidator>,
    pub mapping: MappingProfile,
    pub assurance: AssurancePolicy,
    pub links: Arc<dyn LinkStore>,
    pub tenant: TenantId,
    /// the provider's name in op/user's identity file
    pub provider: Option<String>,
    /// the groups the token cannot carry (Entra ID's overage, through
    /// Microsoft Graph); none: the token's own
    pub groups: Option<Arc<dyn GroupSource>>,
}

/// Where the groups come from when the token carries only a pointer to them.
#[async_trait]
pub trait GroupSource: Send + Sync {
    /// The groups of the verified claims — `None` when the token carries
    /// them itself (the mapping reads them).
    async fn groups(&self, raw: &RawIdentity) -> Result<Option<Vec<String>>>;
}

impl OidcAuthenticator {
    /// From a profile (its mapping for this client, its assurance table).
    pub fn from_profile(validator: Arc<TokenValidator>, profile: &Profile, client_id: &str, links: Arc<dyn LinkStore>, provider: Option<String>) -> Self {
        OidcAuthenticator { validator, mapping: profile.mapping.for_client(client_id), assurance: profile.assurance.clone(), links, tenant: TenantId::default(), provider, groups: None }
    }

    /// A token → the principal.
    pub async fn principal(&self, token: &str) -> Result<AoPrincipal> {
        let raw = self.validator.validate(token).await?;
        self.principal_of(&raw).await
    }

    /// Verified claims → the principal.
    pub async fn principal_of(&self, raw: &RawIdentity) -> Result<AoPrincipal> {
        let mut fetched = raw.clone();
        if let Some(src) = &self.groups {
            if let Some(g) = src.groups(raw).await? {
                if let (Some(path), Value::Object(m)) = (self.mapping.groups_path.as_deref(), &mut fetched.claims) {
                    m.insert(path.to_string(), Value::from(g));
                }
            }
        }
        let raw = &fetched;
        let mapped = ClaimPathMapper.map(raw, &self.mapping)?;
        let assurance = TableAssuranceMapper.assess(raw, &self.assurance);
        let subject = ExternalSubject { issuer: raw.issuer.clone(), sub: raw.subject.clone() };
        let link = self.links.resolve(&self.tenant, &subject, &mapped.username).await?;
        // a client-credentials token names no person (Keycloak: the service account's `client_id`/`azp`)
        let kind = if raw.claims.get("client_id").is_some() && raw.claims.get("preferred_username").and_then(Value::as_str).is_some_and(|u| u.starts_with("service-account-")) { PrincipalKind::Service } else { PrincipalKind::Person };
        Ok(AoPrincipal {
            id: link.id().clone(),
            tenant: self.tenant.clone(),
            kind,
            subject,
            username: mapped.username,
            email: mapped.email,
            display_name: mapped.display_name,
            groups: mapped.groups,
            idp_roles: mapped.idp_roles,
            assurance,
            session: SessionRef { source: SessionSource::IdpToken, id: raw.claims.get("sid").and_then(Value::as_str).unwrap_or_default().to_string(), provider: self.provider.clone(), expires: raw.time_claim("exp") },
        })
    }
}

#[async_trait]
impl PrincipalResolver for OidcAuthenticator {
    async fn resolve(&self, bearer: &str) -> Result<AoPrincipal> {
        // not a JWT: not this resolver's
        if bearer.matches('.').count() != 2 {
            return Err(IdntError::NoCredential);
        }
        self.principal(bearer).await
    }
}
