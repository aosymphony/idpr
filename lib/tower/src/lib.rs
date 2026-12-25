//! # idpr-tower — the caller of a service that is not on axum
//!
//! ```ignore
//! let svc = tower::ServiceBuilder::new()
//!     .layer(idpr_tower::IdprLayer::new(resolver).with_public_url("https://api.example"))
//!     .service(my_service);
//! // in the service: req.extensions().get::<idpr_tower::Authenticated>()
//! ```
//!
//! - [`IdprLayer`]: a tower layer over any `http` service (hyper, tonic,
//!   tower-http stacks). The request's credential — `Authorization:
//!   Bearer`, or `Authorization: DPoP` with exactly one `DPoP` proof
//!   (RFC 9449), a client certificate for a certificate-bound token
//!   (RFC 8705) — goes through the service's [`PrincipalResolver`] (the
//!   same as idpr-axum's: an AO session, a provider's token); the caller is
//!   put in the request's extensions as [`Authenticated`].
//! - Missing or refused → 401 with `WWW-Authenticate` (`Bearer realm="ao"`,
//!   `DPoP algs=…`; `error="invalid_token"`; a refused proof
//!   `error="invalid_dpop_proof"`); the provider unreachable → 503; the
//!   inner service is not called. [`IdprLayer::optional`] lets a request
//!   without a credential through without a caller (a refused one never).
//! - The assurance per action stays idpr-axum's `RequireAssurance` or the
//!   service's own check through [`idpr_core::ActionPolicy`] with the
//!   caller found here.
//!
//! [`presented`] is the one reading of a request's credential — idpr-axum's
//! extractors use it too.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::header::{AUTHORIZATION, HOST, WWW_AUTHENTICATE};
use http::request::Parts;
use http::{HeaderValue, Request, Response, StatusCode};
use idpr_core::{AoPrincipal, IdprError, Presented, PrincipalResolver};

/// The DPoP algorithms a `WWW-Authenticate: DPoP` answer names.
pub const DPOP_ALGS: &str = "ES256 PS256 EdDSA RS256";

/// The TLS client certificate of the request (DER), put in the request's
/// extensions by the service's TLS layer (RFC 8705).
#[derive(Debug, Clone)]
pub struct ClientCertificate(pub Vec<u8>);

/// The caller the layer resolved, in the request's extensions.
#[derive(Debug, Clone)]
pub struct Authenticated(pub AoPrincipal);

/// THE REQUEST'S CREDENTIAL: `Authorization: Bearer <token>` or
/// `Authorization: DPoP <token>` with exactly one `DPoP` header, the
/// request a proof must name (the method; `public_url` with the path, else
/// the `Host` header's with https), and the client certificate's thumbprint
/// ([`ClientCertificate`] in the extensions, else `cert_header` a trusted
/// proxy sets). No credential: [`IdprError::NoCredential`].
pub fn presented(parts: &Parts, public_url: Option<&str>, cert_header: Option<&str>) -> Result<Presented, IdprError> {
    let v = parts.headers.get(AUTHORIZATION).ok_or(IdprError::NoCredential)?;
    let v = v.to_str().map_err(|_| IdprError::Malformed("the Authorization header is not text".into()))?;
    let (scheme, token) = v.split_once(' ').ok_or(IdprError::NoCredential)?;
    let token = token.trim();
    if token.is_empty() || !(scheme.eq_ignore_ascii_case("bearer") || scheme.eq_ignore_ascii_case("dpop")) {
        return Err(IdprError::NoCredential);
    }
    let proofs: Vec<_> = parts.headers.get_all("dpop").iter().collect();
    if proofs.len() > 1 {
        return Err(IdprError::DpopProof("more than one DPoP header".into()));
    }
    let dpop_proof = match proofs.first() {
        Some(p) => Some(p.to_str().map_err(|_| IdprError::DpopProof("the DPoP header is not text".into()))?.trim().to_string()),
        None => None,
    };
    let path = parts.uri.path();
    let url = match public_url {
        Some(base) => format!("{base}{path}"),
        None => {
            let host = parts.headers.get(HOST).and_then(|h| h.to_str().ok()).or(parts.uri.host()).unwrap_or("localhost");
            format!("https://{host}{path}")
        }
    };
    let client_cert_sha256 = match parts.extensions.get::<ClientCertificate>() {
        Some(c) => Some(idpr_core::x5t_s256(&c.0)),
        None => match cert_header.and_then(|h| parts.headers.get(h)) {
            Some(v) => Some(idpr_core::x5t_s256(&cert_der(v.to_str().unwrap_or("")).ok_or_else(|| IdprError::Malformed("the client certificate header is no certificate".into()))?)),
            None => None,
        },
    };
    Ok(Presented { scheme: scheme.to_ascii_lowercase(), token: token.to_string(), dpop_proof, method: parts.method.as_str().to_string(), url, client_cert_sha256 })
}

/// A certificate as a proxy names it: URL-escaped PEM (nginx
/// `$ssl_client_escaped_cert`), PEM, or base64 DER → its DER.
pub fn cert_der(v: &str) -> Option<Vec<u8>> {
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

/// The answer to a refused credential: status and `WWW-Authenticate` values.
pub fn challenge(e: &IdprError) -> (StatusCode, Vec<String>) {
    match e {
        IdprError::DpopProof(m) => (StatusCode::UNAUTHORIZED, vec![format!("DPoP algs=\"{DPOP_ALGS}\", error=\"invalid_dpop_proof\", error_description=\"{}\"", idpr_core::error::header_text(m))]),
        IdprError::NoCredential => (StatusCode::UNAUTHORIZED, vec!["Bearer realm=\"ao\"".into(), format!("DPoP algs=\"{DPOP_ALGS}\"")]),
        e if e.is_credential() => (StatusCode::UNAUTHORIZED, vec![format!("Bearer realm=\"ao\", error=\"invalid_token\", error_description=\"{}\"", idpr_core::error::header_text(&e.to_string()))]),
        _ => (StatusCode::SERVICE_UNAVAILABLE, Vec::new()),
    }
}

/// THE LAYER: the caller resolved before the inner service is called.
#[derive(Clone)]
pub struct IdprLayer {
    resolver: Arc<dyn PrincipalResolver>,
    public_url: Option<Arc<str>>,
    cert_header: Option<Arc<str>>,
    optional: bool,
}

impl IdprLayer {
    pub fn new(resolver: Arc<dyn PrincipalResolver>) -> Self {
        IdprLayer { resolver, public_url: None, cert_header: None, optional: false }
    }

    /// The service's public address for the DPoP proofs' `htu`.
    pub fn with_public_url(mut self, url: &str) -> Self {
        self.public_url = Some(url.trim_end_matches('/').into());
        self
    }

    /// The header a TLS-terminating proxy — the service's only way in,
    /// stripping it from clients — names the client certificate in.
    pub fn with_client_cert_header(mut self, name: &str) -> Self {
        self.cert_header = Some(name.to_ascii_lowercase().into());
        self
    }

    /// A request without a credential passes without a caller (a refused credential never).
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }
}

impl<S> tower_layer::Layer<S> for IdprLayer {
    type Service = IdprService<S>;
    fn layer(&self, inner: S) -> IdprService<S> {
        IdprService { inner, layer: self.clone() }
    }
}

/// The service the layer wraps.
#[derive(Clone)]
pub struct IdprService<S> {
    inner: S,
    layer: IdprLayer,
}

impl<S, ReqB, ResB> tower_service::Service<Request<ReqB>> for IdprService<S>
where
    S: tower_service::Service<Request<ReqB>, Response = Response<ResB>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    ReqB: Send + 'static,
    ResB: Default + Send + 'static,
{
    type Response = Response<ResB>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Response<ResB>, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, req: Request<ReqB>) -> Self::Future {
        // the service that was polled ready is the one called (tower's clone rule)
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let l = self.layer.clone();
        Box::pin(async move {
            let (mut parts, body) = req.into_parts();
            let found = match presented(&parts, l.public_url.as_deref(), l.cert_header.as_deref()) {
                Ok(p) => l.resolver.resolve_presented(&p).await.map(Some),
                Err(IdprError::NoCredential) if l.optional => Ok(None),
                Err(e) => Err(e),
            };
            match found {
                Ok(p) => {
                    if let Some(p) = p {
                        parts.extensions.insert(Authenticated(p));
                    } else {
                        parts.extensions.remove::<Authenticated>();
                    }
                    inner.call(Request::from_parts(parts, body)).await
                }
                Err(e) => {
                    let (status, values) = challenge(&e);
                    let mut r = Response::new(ResB::default());
                    *r.status_mut() = status;
                    for v in values {
                        if let Ok(h) = HeaderValue::from_str(&v) {
                            r.headers_mut().append(WWW_AUTHENTICATE, h);
                        }
                    }
                    Ok(r)
                }
            }
        })
    }
}
