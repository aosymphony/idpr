//! # idpr-axum — the extractors of AO's services
//!
//! ```ignore
//! idpr_axum::action!(DeleteBackup = "prot.backup.delete");
//!
//! async fn delete_backup(who: RequireAssurance<DeleteBackup>) -> impl IntoResponse { … }
//! async fn whoami(who: Principal) -> Json<AoPrincipal> { Json(who.0) }
//!
//! let app = Router::new().route(…).with_state(Idpr::new(resolver, policy));
//! ```
//!
//! - [`Principal`]: the caller, from `Authorization: Bearer` — or
//!   `Authorization: DPoP` with its `DPoP` proof (RFC 9449) — through the
//!   service's [`PrincipalResolver`] (an AO session, a provider's token —
//!   a [`idpr_core::ChainResolver`] tries both). Missing or refused → 401
//!   with `WWW-Authenticate: Bearer` (a refused proof: `DPoP
//!   error="invalid_dpop_proof"`); the provider unreachable → 503. The
//!   address a proof must name is the service's public address
//!   ([`Idpr::with_public_url`]) with the request's path, else the `Host`
//!   header's with https.
//! - [`RequireAssurance<A>`]: the caller, when their assurance meets the
//!   action's requirement ([`ActionPolicy`]); otherwise 401 with the step-up
//!   answer of RFC 9470 (`error="insufficient_user_authentication"`,
//!   `acr_values`, `max_age`) — the GUI or the command line logs in again
//!   with stronger parameters. The decision is never retried here.
//!
//! The principal is wrapped (`Principal(AoPrincipal)`): the extractor
//! trait and the model live in different crates.

use std::marker::PhantomData;
use std::ops::Deref;
use std::sync::Arc;

use async_trait::async_trait;
use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use idpr_core::{ActionPolicy, AoPrincipal, Decision, IdprError, Presented, PrincipalResolver, StepUp};
use serde_json::json;

/// What the extractors need: the resolver and the per-action requirements.
#[derive(Clone)]
pub struct Idpr {
    pub resolver: Arc<dyn PrincipalResolver>,
    pub policy: Arc<ActionPolicy>,
    /// the service's public address (`https://api.example`) — what a DPoP
    /// proof's `htu` names, with the request's path; none: the `Host`
    /// header's, with https
    pub public_url: Option<String>,
    /// the header a TLS-terminating proxy in front of the service names
    /// the client certificate in (URL-escaped PEM, or base64 DER) — only
    /// where the proxy is the service's sole way in and strips the header
    /// from clients; none: only a [`ClientCertificate`] the service's own
    /// TLS layer put in the request's extensions
    pub client_cert_header: Option<String>,
}

/// The TLS client certificate of the request (DER), put in the request's
/// extensions by the service's TLS layer (RFC 8705).
pub use idpr_tower::ClientCertificate;

impl Idpr {
    pub fn new(resolver: Arc<dyn PrincipalResolver>, policy: ActionPolicy) -> Self {
        Idpr { resolver, policy: Arc::new(policy), public_url: None, client_cert_header: None }
    }

    /// The header a TLS-terminating proxy names the client certificate in.
    pub fn with_client_cert_header(mut self, name: &str) -> Self {
        self.client_cert_header = Some(name.to_ascii_lowercase());
        self
    }

    /// The service's public address for the DPoP proofs' `htu`.
    pub fn with_public_url(mut self, url: &str) -> Self {
        self.public_url = Some(url.trim_end_matches('/').to_string());
        self
    }
}

// The DPoP algorithms the `WWW-Authenticate: DPoP` answer names.
use idpr_tower::DPOP_ALGS;

/// An AO action, named once in the code (`idpr_axum::action!`).
pub trait Action: Send + Sync + 'static {
    const NAME: &'static str;
}

/// `action!(DeleteBackup = "prot.backup.delete");` — a marker type for
/// [`RequireAssurance`].
#[macro_export]
macro_rules! action {
    ($(#[$m:meta])* $v:vis $ty:ident = $name:literal) => {
        $(#[$m])*
        $v struct $ty;
        impl $crate::Action for $ty {
            const NAME: &'static str = $name;
        }
    };
}

/// The authenticated caller.
#[derive(Debug, Clone)]
pub struct Principal(pub AoPrincipal);

impl Deref for Principal {
    type Target = AoPrincipal;
    fn deref(&self) -> &AoPrincipal {
        &self.0
    }
}

/// The caller, holding what action `A` needs.
#[derive(Debug, Clone)]
pub struct RequireAssurance<A: Action>(pub AoPrincipal, PhantomData<A>);

impl<A: Action> Deref for RequireAssurance<A> {
    type Target = AoPrincipal;
    fn deref(&self) -> &AoPrincipal {
        &self.0
    }
}

/// Why a request was refused.
#[derive(Debug)]
pub enum Rejection {
    Credential(IdprError),
    StepUp(StepUp),
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        match self {
            Rejection::Credential(IdprError::DpopProof(m)) => {
                let desc = m.replace('"', "'");
                let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_dpop_proof", "message": desc}))).into_response();
                if let Ok(v) = HeaderValue::from_str(&format!("DPoP algs=\"{DPOP_ALGS}\", error=\"invalid_dpop_proof\", error_description=\"{}\"", idpr_core::error::header_text(&desc))) {
                    r.headers_mut().insert(WWW_AUTHENTICATE, v);
                }
                r
            }
            Rejection::Credential(IdprError::NoCredential) => {
                let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized", "message": IdprError::NoCredential.to_string()}))).into_response();
                r.headers_mut().insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer realm=\"ao\""));
                if let Ok(v) = HeaderValue::from_str(&format!("DPoP algs=\"{DPOP_ALGS}\"")) {
                    r.headers_mut().append(WWW_AUTHENTICATE, v);
                }
                r
            }
            Rejection::Credential(e) if e.is_credential() => {
                let desc = e.to_string().replace('"', "'");
                let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_token", "message": desc}))).into_response();
                if let Ok(v) = HeaderValue::from_str(&format!("Bearer realm=\"ao\", error=\"invalid_token\", error_description=\"{}\"", idpr_core::error::header_text(&desc))) {
                    r.headers_mut().insert(WWW_AUTHENTICATE, v);
                }
                r
            }
            Rejection::Credential(e) => (StatusCode::SERVICE_UNAVAILABLE, Json(json!({"error": "identity_unavailable", "message": e.to_string()}))).into_response(),
            Rejection::StepUp(s) => {
                let body = json!({
                    "error": "insufficient_user_authentication",
                    "action": s.action,
                    "acr_values": s.required.min.urn(),
                    "max_age": s.required.max_age.map(|d| d.as_secs()),
                    "have": s.have,
                    "short_by": s.short_by,
                });
                let mut r = (StatusCode::UNAUTHORIZED, Json(body)).into_response();
                if let Ok(v) = HeaderValue::from_str(&s.www_authenticate()) {
                    r.headers_mut().insert(WWW_AUTHENTICATE, v);
                }
                r
            }
        }
    }
}

/// The request's credential (idpr-tower's one reading of it).
fn presented(parts: &Parts, public_url: Option<&str>, cert_header: Option<&str>) -> Result<Presented, Rejection> {
    idpr_tower::presented(parts, public_url, cert_header).map_err(Rejection::Credential)
}

#[async_trait]
impl<S> FromRequestParts<S> for Principal
where
    Idpr: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        if let Some(p) = parts.extensions.get::<Principal>() {
            return Ok(p.clone());
        }
        let idpr = Idpr::from_ref(state);
        let cred = presented(parts, idpr.public_url.as_deref(), idpr.client_cert_header.as_deref())?;
        let p = idpr.resolver.resolve_presented(&cred).await.map_err(Rejection::Credential)?;
        let p = Principal(p);
        parts.extensions.insert(p.clone());
        Ok(p)
    }
}

#[async_trait]
impl<S, A> FromRequestParts<S> for RequireAssurance<A>
where
    Idpr: FromRef<S>,
    S: Send + Sync,
    A: Action,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let p = Principal::from_request_parts(parts, state).await?;
        let idpr = Idpr::from_ref(state);
        match idpr.policy.check(A::NAME, &p.assurance, time::OffsetDateTime::now_utc()) {
            Decision::Allow => Ok(RequireAssurance(p.0, PhantomData)),
            Decision::StepUp(s) => Err(Rejection::StepUp(s)),
        }
    }
}
