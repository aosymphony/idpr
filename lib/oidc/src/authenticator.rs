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

use crate::validate::TokenValidator;

/// The OIDC driver of a profile: tokens through the validator; the login
/// flows stay op/user's and the fgui daemon's.
pub struct OidcDriver {
    pub kind: IdpKind,
    pub validator: Arc<TokenValidator>,
    pub mapping: MappingProfile,
}

#[async_trait]
impl IdpDriver for OidcDriver {
    fn kind(&self) -> IdpKind {
        self.kind
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities { step_up: idnt_core::traits::StepUpMethod::AcrValues, management: false, group_overage: false, backchannel_logout: true }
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

    async fn complete_login(&self, _cb: LoginCallback) -> Result<RawIdentity> {
        Err(IdntError::NotBuilt("the login callback is op/user's (`aoex user login`, the fgui daemon's SSO routes)".into()))
    }

    fn login_request(&self, _req: LoginRequirements) -> Result<Redirect> {
        Err(IdntError::NotBuilt("a login's start with step-up parameters is phase 1 (op/user's redirect start carries no acr_values yet)".into()))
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
}

impl OidcAuthenticator {
    /// From a profile (its mapping for this client, its assurance table).
    pub fn from_profile(validator: Arc<TokenValidator>, profile: &Profile, client_id: &str, links: Arc<dyn LinkStore>, provider: Option<String>) -> Self {
        OidcAuthenticator { validator, mapping: profile.mapping.for_client(client_id), assurance: profile.assurance.clone(), links, tenant: TenantId::default(), provider }
    }

    /// A token → the principal.
    pub async fn principal(&self, token: &str) -> Result<AoPrincipal> {
        let raw = self.validator.validate(token).await?;
        self.principal_of(&raw).await
    }

    /// Verified claims → the principal.
    pub async fn principal_of(&self, raw: &RawIdentity) -> Result<AoPrincipal> {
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
