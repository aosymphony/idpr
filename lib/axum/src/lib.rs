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
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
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
#[derive(Debug, Clone)]
pub struct ClientCertificate(pub Vec<u8>);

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

/// The DPoP algorithms the `WWW-Authenticate: DPoP` answer names.
const DPOP_ALGS: &str = "ES256 PS256 EdDSA RS256";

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
                r.headers_mut().append(WWW_AUTHENTICATE, HeaderValue::from_static("DPoP algs=\"ES256 PS256 EdDSA RS256\""));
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

/// The request's credential: `Authorization: Bearer <token>` or
/// `Authorization: DPoP <token>` with exactly one `DPoP` header, and the
/// request a proof must name.
fn presented(parts: &Parts, public_url: Option<&str>, cert_header: Option<&str>) -> Result<Presented, Rejection> {
    let v = parts.headers.get(AUTHORIZATION).ok_or(Rejection::Credential(IdprError::NoCredential))?;
    let v = v.to_str().map_err(|_| Rejection::Credential(IdprError::Malformed("the Authorization header is not text".into())))?;
    let (scheme, token) = v.split_once(' ').ok_or(Rejection::Credential(IdprError::NoCredential))?;
    let token = token.trim();
    if token.is_empty() || !(scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop")) {
        return Err(Rejection::Credential(IdprError::NoCredential));
    }
    let proofs: Vec<_> = parts.headers.get_all("dpop").iter().collect();
    if proofs.len() > 1 {
        return Err(Rejection::Credential(IdprError::DpopProof("more than one DPoP header".into())));
    }
    let dpop_proof = match proofs.first() {
        Some(p) => Some(p.to_str().map_err(|_| Rejection::Credential(IdprError::DpopProof("the DPoP header is not text".into())))?.trim().to_string()),
        None => None,
    };
    let path = parts.uri.path();
    let url = match public_url {
        Some(base) => format!("{base}{path}"),
        None => {
            let host = parts.headers.get(axum::http::header::HOST).and_then(|h| h.to_str().ok()).or(parts.uri.host()).unwrap_or("localhost");
            format!("https://{host}{path}")
        }
    };
    let client_cert_sha256 = match parts.extensions.get::<ClientCertificate>() {
        Some(c) => Some(idpr_core::x5t_s256(&c.0)),
        None => match cert_header.and_then(|h| parts.headers.get(h)) {
            Some(v) => Some(idpr_core::x5t_s256(&cert_der(v.to_str().unwrap_or("")).ok_or_else(|| Rejection::Credential(IdprError::Malformed("the client certificate header is no certificate".into())))?)),
            None => None,
        },
    };
    Ok(Presented { scheme: scheme.to_ascii_lowercase(), token: token.to_string(), dpop_proof, method: parts.method.as_str().to_string(), url, client_cert_sha256 })
}

/// A certificate as a proxy names it: URL-escaped PEM (nginx
/// `$ssl_client_escaped_cert`), PEM, or base64 DER → its DER.
fn cert_der(v: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    let unescaped = percent_decode(v.trim());
    let body: String = if unescaped.contains("-----BEGIN CERTIFICATE-----") {
        unescaped.split("-----BEGIN CERTIFICATE-----").nth(1)?.split("-----END CERTIFICATE-----").next()?.chars().filter(|c| !c.is_whitespace()).collect()
    } else {
        unescaped.chars().filter(|c| !c.is_whitespace()).collect()
    };
    let der = base64::engine::general_purpose::STANDARD.decode(body.as_bytes()).ok()?;
    // a DER certificate is a SEQUENCE
    (der.first() == Some(&0x30)).then_some(der)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && s.is_char_boundary(i + 1) && s.is_char_boundary(i + 3) {
            if let Ok(x) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(x);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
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
