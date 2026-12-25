//! THE SEAMS a provider driver fills.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::assurance::AssurancePolicy;
use crate::error::Result;
use crate::manifest::{AoAppSpec, ApplyReport, Drift, Manifest};
use crate::mapping::MappingProfile;
use crate::model::{AoPrincipal, Assurance, AssuranceLevel, MappedIdentity, RawIdentity};

/// The kinds of identity provider idpr knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdpKind {
    /// (`iris`, its name until v1.1.47, is still read for one release)
    #[serde(alias = "iris")]
    Idra,
    Keycloak,
    Zitadel,
    Entra,
    GenericOidc,
    Saml,
}

impl IdpKind {
    pub const ALL: [IdpKind; 6] = [IdpKind::Keycloak, IdpKind::Idra, IdpKind::Entra, IdpKind::Zitadel, IdpKind::GenericOidc, IdpKind::Saml];

    pub fn as_str(self) -> &'static str {
        match self {
            IdpKind::Idra => "idra",
            IdpKind::Keycloak => "keycloak",
            IdpKind::Zitadel => "zitadel",
            IdpKind::Entra => "entra",
            IdpKind::GenericOidc => "generic-oidc",
            IdpKind::Saml => "saml",
        }
    }

    /// A kind by its name. `iris`, the name of idra until v1.1.47, is read
    /// as `idra` for one release (an estate's configuration and its
    /// identity file may still say it).
    pub fn parse(s: &str) -> Option<Self> {
        let s = if s == Self::IDRA_OLD_NAME { "idra" } else { s };
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// The name idra had until v1.1.47.
    pub const IDRA_OLD_NAME: &'static str = "iris";
}

/// How a provider is asked for a stronger login.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StepUpMethod {
    /// `acr_values` (+ `max_age`)
    AcrValues,
    /// a `claims` request for an authentication context (Entra ID)
    ClaimsRequest,
    /// `prompt=login` + `max_age`, then `amr` checked again
    PromptLogin,
    /// a new AuthnRequest with RequestedAuthnContext (SAML)
    RequestedAuthnContext,
}

/// What a driver can do.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub step_up: StepUpMethod,
    /// the management plane (manifest is always possible; drift and apply need this)
    pub management: bool,
    /// groups too many for the token, fetched apart (Entra ID)
    pub group_overage: bool,
    /// OpenID Connect Back-Channel Logout
    pub backchannel_logout: bool,
}

/// The audience a token must carry (the AO service's).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Audience(pub String);

/// A provider's answer at the redirect URI.
#[derive(Debug, Clone, Default)]
pub struct LoginCallback {
    pub query: BTreeMap<String, String>,
    /// what the login's start kept (state, nonce, PKCE verifier)
    pub pending: BTreeMap<String, String>,
}

/// What a new login must reach.
#[derive(Debug, Clone, Default)]
pub struct LoginRequirements {
    pub min: Option<AssuranceLevel>,
    pub max_age: Option<Duration>,
    /// a fresh login even when the provider has a session
    pub prompt_login: bool,
}

/// Where to send the browser, and what to keep for the callback.
#[derive(Debug, Clone)]
pub struct Redirect {
    pub url: String,
    pub pending: BTreeMap<String, String>,
}

/// A provider driver: tokens and logins.
#[async_trait]
pub trait IdpDriver: Send + Sync {
    fn kind(&self) -> IdpKind;
    fn capabilities(&self) -> Capabilities;
    /// A bearer token → the provider's verified claims.
    async fn validate_token(&self, token: &str, aud: &Audience) -> Result<RawIdentity>;
    /// The code exchange (or a SAML response) → the verified claims.
    async fn complete_login(&self, cb: LoginCallback) -> Result<RawIdentity>;
    /// A login's start, with the step-up parameters the requirements need.
    fn login_request(&self, req: LoginRequirements) -> Result<Redirect>;
    /// The groups, where the token cannot carry them all.
    async fn resolve_groups(&self, id: &RawIdentity) -> Result<Vec<String>>;
}

/// Claims → names, groups, roles (one per driver, configured per estate).
pub trait ClaimMapper: Send + Sync {
    fn map(&self, raw: &RawIdentity, profile: &MappingProfile) -> Result<MappedIdentity>;
}

/// The provider's report of strength → an AO assurance.
pub trait AssuranceMapper: Send + Sync {
    fn assess(&self, raw: &RawIdentity, policy: &AssurancePolicy) -> Assurance;
}

/// AO's footprint in the provider (optional per driver).
#[async_trait]
pub trait IdpManager: Send + Sync {
    fn manifest(&self, app: &AoAppSpec) -> Result<Manifest>;
    async fn diff(&self, m: &Manifest) -> Result<Drift>;
    async fn apply(&self, m: &Manifest) -> Result<ApplyReport>;
}

/// How a request presented its credential: the scheme (`Bearer`, `DPoP`),
/// the token, the DPoP proof (RFC 9449), the request it proves, the TLS
/// client certificate's SHA-256 (RFC 8705), when there is one.
#[derive(Debug, Clone, Default)]
pub struct Presented {
    /// `bearer` or `dpop` (compared without case)
    pub scheme: String,
    pub token: String,
    /// the `DPoP` header's proof
    pub dpop_proof: Option<String>,
    /// the request's method
    pub method: String,
    /// the request's address as the client called it
    pub url: String,
    /// the TLS client certificate's SHA-256, base64url (`x5t#S256`)
    pub client_cert_sha256: Option<String>,
}

/// THE THUMBPRINT of a certificate (RFC 8705 §3.1, `x5t#S256`): the
/// SHA-256 of its DER, base64url without padding.
pub fn x5t_s256(der: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(der))
}

impl Presented {
    /// A plain bearer token.
    pub fn bearer(token: &str) -> Self {
        Presented { scheme: "bearer".into(), token: token.to_string(), ..Default::default() }
    }

    pub fn is_bearer(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("bearer")
    }

    pub fn is_dpop(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("dpop")
    }
}

/// A bearer value → the principal (an AO session, a provider's token).
/// [`crate::IdprError::NoCredential`] means "not mine": a chain tries the
/// next resolver.
#[async_trait]
pub trait PrincipalResolver: Send + Sync {
    async fn resolve(&self, bearer: &str) -> Result<AoPrincipal>;

    /// A request's credential with what proves it (DPoP, a client
    /// certificate) → the principal. By default a bearer token goes to
    /// [`Self::resolve`]; any other scheme is "not mine".
    async fn resolve_presented(&self, p: &Presented) -> Result<AoPrincipal> {
        if p.is_bearer() {
            self.resolve(&p.token).await
        } else {
            Err(crate::IdprError::NoCredential)
        }
    }
}

/// The resolvers in order: the first that takes the value answers.
pub struct ChainResolver(pub Vec<std::sync::Arc<dyn PrincipalResolver>>);

#[async_trait]
impl PrincipalResolver for ChainResolver {
    async fn resolve(&self, bearer: &str) -> Result<AoPrincipal> {
        for r in &self.0 {
            match r.resolve(bearer).await {
                Err(crate::IdprError::NoCredential) => continue,
                other => return other,
            }
        }
        Err(crate::IdprError::NoCredential)
    }

    async fn resolve_presented(&self, p: &Presented) -> Result<AoPrincipal> {
        for r in &self.0 {
            match r.resolve_presented(p).await {
                Err(crate::IdprError::NoCredential) => continue,
                other => return other,
            }
        }
        Err(crate::IdprError::NoCredential)
    }
}
