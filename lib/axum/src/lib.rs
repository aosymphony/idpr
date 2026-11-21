//! # idnt-axum — the extractors of AO's services
//!
//! ```ignore
//! idnt_axum::action!(DeleteBackup = "prot.backup.delete");
//!
//! async fn delete_backup(who: RequireAssurance<DeleteBackup>) -> impl IntoResponse { … }
//! async fn whoami(who: Principal) -> Json<AoPrincipal> { Json(who.0) }
//!
//! let app = Router::new().route(…).with_state(Idnt::new(resolver, policy));
//! ```
//!
//! - [`Principal`]: the caller, from `Authorization: Bearer` through the
//!   service's [`PrincipalResolver`] (an AO session, a provider's token —
//!   a [`idnt_core::ChainResolver`] tries both). Missing or refused → 401
//!   with `WWW-Authenticate: Bearer`; the provider unreachable → 503.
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
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::request::Parts;
use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use idnt_core::{ActionPolicy, AoPrincipal, Decision, IdntError, PrincipalResolver, StepUp};
use serde_json::json;

/// What the extractors need: the resolver and the per-action requirements.
#[derive(Clone)]
pub struct Idnt {
    pub resolver: Arc<dyn PrincipalResolver>,
    pub policy: Arc<ActionPolicy>,
}

impl Idnt {
    pub fn new(resolver: Arc<dyn PrincipalResolver>, policy: ActionPolicy) -> Self {
        Idnt { resolver, policy: Arc::new(policy) }
    }
}

/// An AO action, named once in the code (`idnt_axum::action!`).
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
    Credential(IdntError),
    StepUp(StepUp),
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        match self {
            Rejection::Credential(IdntError::NoCredential) => {
                let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": "unauthorized", "message": IdntError::NoCredential.to_string()}))).into_response();
                r.headers_mut().insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer realm=\"ao\""));
                r
            }
            Rejection::Credential(e) if e.is_credential() => {
                let desc = e.to_string().replace('"', "'");
                let mut r = (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_token", "message": desc}))).into_response();
                if let Ok(v) = HeaderValue::from_str(&format!("Bearer realm=\"ao\", error=\"invalid_token\", error_description=\"{desc}\"")) {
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

/// The bearer value of the request.
fn bearer(parts: &Parts) -> Result<&str, Rejection> {
    let v = parts.headers.get(AUTHORIZATION).ok_or(Rejection::Credential(IdntError::NoCredential))?;
    let v = v.to_str().map_err(|_| Rejection::Credential(IdntError::Malformed("the Authorization header is not text".into())))?;
    let (scheme, token) = v.split_once(' ').ok_or(Rejection::Credential(IdntError::NoCredential))?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.trim().is_empty() {
        return Err(Rejection::Credential(IdntError::NoCredential));
    }
    Ok(token.trim())
}

#[async_trait]
impl<S> FromRequestParts<S> for Principal
where
    Idnt: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        if let Some(p) = parts.extensions.get::<Principal>() {
            return Ok(p.clone());
        }
        let idnt = Idnt::from_ref(state);
        let token = bearer(parts)?;
        let p = idnt.resolver.resolve(token).await.map_err(Rejection::Credential)?;
        let p = Principal(p);
        parts.extensions.insert(p.clone());
        Ok(p)
    }
}

#[async_trait]
impl<S, A> FromRequestParts<S> for RequireAssurance<A>
where
    Idnt: FromRef<S>,
    S: Send + Sync,
    A: Action,
{
    type Rejection = Rejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let p = Principal::from_request_parts(parts, state).await?;
        let idnt = Idnt::from_ref(state);
        match idnt.policy.check(A::NAME, &p.assurance, time::OffsetDateTime::now_utc()) {
            Decision::Allow => Ok(RequireAssurance(p.0, PhantomData)),
            Decision::StepUp(s) => Err(Rejection::StepUp(s)),
        }
    }
}
