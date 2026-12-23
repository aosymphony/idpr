//! THE LOGINS of a person at the provider: the authorization code with
//! PKCE (RFC 7636; a GUI's backend-for-frontend, or the command line with a
//! loopback redirect, RFC 8252) and the device authorization grant (RFC
//! 8628; the command line without a browser on this host).
//!
//! - The code login's start keeps `state`, `nonce` and the PKCE verifier
//!   (S256 only); its finish checks the state first, never exchanges a code
//!   twice, and checks the ID token by the token rules with the client as
//!   the audience and the nonce.
//! - The device login polls at the provider's interval, five seconds slower
//!   on `slow_down`, and ends on `access_denied`, `expired_token` or the
//!   code's lifetime.
//! - A kept login is renewed with its refresh token ([`OidcClient::refresh`],
//!   RFC 6749 §6; a rotated refresh token replaces the old one) and revoked
//!   at logout ([`OidcClient::revoke`], RFC 7009) where the provider names
//!   a revocation endpoint.
//! - The step-up parameters (`acr_values`, `max_age`, `prompt`, `claims`)
//!   ride on both starts.
//! - A token or a secret is never printed or logged; errors carry the
//!   provider's `error` code and description only.

use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine;
use idpr_core::{IdprError, RawIdentity, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::discovery::{check_url, Discovery};
use crate::validate::TokenValidator;

/// How a confidential client presents its secret at the token endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TokenAuth {
    /// `client_secret_basic` (RFC 6749 §2.3.1)
    #[default]
    Basic,
    /// `client_secret_post`
    Post,
    /// `private_key_jwt` (RFC 7523): an assertion signed with the client's
    /// key ([`crate::fapi::ClientAssertionKey`]), no shared secret
    #[serde(rename = "private_key_jwt")]
    PrivateKeyJwt,
    /// `tls_client_auth` (RFC 8705 §2): the TLS client certificate is the
    /// client's authentication (the HTTP client carries it)
    #[serde(rename = "tls_client_auth")]
    TlsClientAuth,
}

/// The authorization request's parameters, and what the callback is checked against.
type Pending = BTreeMap<String, String>;

/// A client of the provider.
#[derive(Clone)]
pub struct OidcClient {
    pub http: reqwest::Client,
    pub disc: Discovery,
    pub client_id: String,
    /// none: a public client (PKCE protects the code)
    pub client_secret: Option<String>,
    pub token_auth: TokenAuth,
    /// DPoP (RFC 9449): the key the token requests prove — the provider
    /// binds the tokens to it (none: bearer tokens)
    pub dpop: Option<std::sync::Arc<crate::DpopKey>>,
    /// `private_key_jwt`: the client's signing key
    pub assertion_key: Option<std::sync::Arc<crate::fapi::ClientAssertionKey>>,
    /// the HTTP client carries a TLS client certificate (RFC 8705): the
    /// provider's `mtls_endpoint_aliases` are called, the tokens bound to it
    pub mtls: bool,
}

impl std::fmt::Debug for OidcClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcClient").field("issuer", &self.disc.issuer).field("client_id", &self.client_id).field("confidential", &self.client_secret.is_some()).finish()
    }
}

/// What the token endpoint answered. `Debug` names no token.
#[derive(Clone, Default, Deserialize)]
pub struct TokenSet {
    pub access_token: String,
    #[serde(default)]
    pub id_token: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub expires_in: Option<u64>,
    #[serde(default)]
    pub token_type: Option<String>,
    #[serde(default)]
    pub scope: Option<String>,
    /// the token exchange's answer: the kind of token issued (RFC 8693 §2.2.1)
    #[serde(default)]
    pub issued_token_type: Option<String>,
}

/// The token kinds of a token exchange (RFC 8693 §3).
pub const TOKEN_TYPE_ACCESS: &str = "urn:ietf:params:oauth:token-type:access_token";
pub const TOKEN_TYPE_REFRESH: &str = "urn:ietf:params:oauth:token-type:refresh_token";
pub const TOKEN_TYPE_ID: &str = "urn:ietf:params:oauth:token-type:id_token";
pub const TOKEN_TYPE_JWT: &str = "urn:ietf:params:oauth:token-type:jwt";
/// The token exchange's grant (RFC 8693 §2.1).
pub const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

/// A token kind by its short name (`access_token`, `refresh_token`,
/// `id_token`, `jwt`) or its URI.
pub fn token_type_uri(s: &str) -> Result<String> {
    Ok(match s {
        "access_token" => TOKEN_TYPE_ACCESS.into(),
        "refresh_token" => TOKEN_TYPE_REFRESH.into(),
        "id_token" => TOKEN_TYPE_ID.into(),
        "jwt" => TOKEN_TYPE_JWT.into(),
        u if u.starts_with("urn:") || u.starts_with("https://") => u.into(),
        o => return Err(IdprError::Config(format!("the token type {o}: access_token, refresh_token, id_token, jwt or a URI"))),
    })
}

/// A TOKEN EXCHANGE (RFC 8693): the token presented (`subject_token`), the
/// party acting for it (`actor_token`: delegation; none: impersonation),
/// and what is asked — the audience and resources the new token is for, its
/// scopes, its kind.
#[derive(Clone, Default)]
pub struct Exchange {
    pub subject_token: String,
    pub subject_token_type: String,
    pub actor_token: Option<String>,
    pub actor_token_type: Option<String>,
    pub audience: Vec<String>,
    pub resource: Vec<String>,
    pub scopes: Vec<String>,
    pub requested_token_type: Option<String>,
}

impl std::fmt::Debug for Exchange {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Exchange").field("subject_token_type", &self.subject_token_type).field("actor", &self.actor_token.is_some()).field("audience", &self.audience).field("resource", &self.resource).field("scopes", &self.scopes).field("requested_token_type", &self.requested_token_type).finish()
    }
}

impl Exchange {
    /// The request's form (RFC 8693 §2.1), checked.
    pub fn form(&self) -> Result<Vec<(String, String)>> {
        if self.subject_token.trim().is_empty() {
            return Err(IdprError::Config("the token exchange: no subject token".into()));
        }
        let mut f = vec![("grant_type".to_string(), GRANT_TOKEN_EXCHANGE.to_string()), ("subject_token".into(), self.subject_token.clone()), ("subject_token_type".into(), token_type_uri(&self.subject_token_type)?)];
        match (&self.actor_token, &self.actor_token_type) {
            (Some(t), Some(k)) if !t.trim().is_empty() => {
                f.push(("actor_token".into(), t.clone()));
                f.push(("actor_token_type".into(), token_type_uri(k)?));
            }
            (None, None) => {}
            _ => return Err(IdprError::Config("the token exchange: an actor token goes with its type (actor_token_type)".into())),
        }
        for r in &self.resource {
            // §2.1: an absolute URI without a fragment
            if !(r.starts_with("https://") || r.starts_with("http://")) || r.contains('#') {
                return Err(IdprError::Config(format!("the token exchange: resource {r}: an absolute URI without a fragment")));
            }
            f.push(("resource".into(), r.clone()));
        }
        for a in &self.audience {
            f.push(("audience".into(), a.clone()));
        }
        if !self.scopes.is_empty() {
            f.push(("scope".into(), scope_line(&self.scopes)));
        }
        if let Some(t) = &self.requested_token_type {
            f.push(("requested_token_type".into(), token_type_uri(t)?));
        }
        Ok(f)
    }
}

impl std::fmt::Debug for TokenSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenSet").field("id_token", &self.id_token.is_some()).field("expires_in", &self.expires_in).field("scope", &self.scope).finish()
    }
}

/// A started code login: where to send the browser, what to keep.
#[derive(Debug, Clone)]
pub struct CodeStart {
    pub url: String,
    /// `state`, `nonce`, `verifier`, `redirect_uri` — kept by the caller
    /// until the callback, never shown
    pub pending: BTreeMap<String, String>,
}

/// The device grant's first answer (RFC 8628 §3.2).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DeviceAuthorization {
    #[serde(skip_serializing)]
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    #[serde(default)]
    pub verification_uri_complete: Option<String>,
    pub expires_in: u64,
    #[serde(default)]
    pub interval: Option<u64>,
    /// the PKCE verifier the start sent the challenge of (Keycloak asks
    /// PKCE of the device grant too); never shown
    #[serde(skip)]
    pub verifier: String,
}

/// `n` random bytes, base64url without padding.
pub fn random_token(n: usize) -> Result<String> {
    let mut b = vec![0u8; n];
    getrandom::getrandom(&mut b).map_err(|e| IdprError::Provider(format!("no randomness: {e}")))?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

pub use crate::rules::pkce_challenge;

fn provider_error(v: &Value, status: reqwest::StatusCode) -> IdprError {
    let code = v.get("error").and_then(Value::as_str).unwrap_or("");
    let desc = v.get("error_description").and_then(Value::as_str).unwrap_or("");
    if code.is_empty() {
        IdprError::Provider(format!("the token endpoint answered {status}"))
    } else {
        IdprError::Provider(format!("{code}{}{desc}", if desc.is_empty() { "" } else { ": " }))
    }
}

impl OidcClient {
    /// A client from the discovery document.
    pub fn new(http: reqwest::Client, disc: Discovery, client_id: &str, client_secret: Option<String>, token_auth: TokenAuth) -> Result<Self> {
        if client_id.trim().is_empty() {
            return Err(IdprError::Config("no client id".into()));
        }
        Ok(OidcClient { http, disc, client_id: client_id.to_string(), client_secret: client_secret.filter(|s| !s.is_empty()), token_auth, dpop: None, assertion_key: None, mtls: false })
    }

    /// The same client authenticating by `private_key_jwt` with this key.
    pub fn with_assertion_key(mut self, key: std::sync::Arc<crate::fapi::ClientAssertionKey>) -> Self {
        self.token_auth = TokenAuth::PrivateKeyJwt;
        self.assertion_key = Some(key);
        self
    }

    /// Whether the client authenticates (a secret, a key, a certificate) — a confidential client.
    pub fn confidential(&self) -> bool {
        self.client_secret.is_some() || (self.token_auth == TokenAuth::PrivateKeyJwt && self.assertion_key.is_some()) || (self.token_auth == TokenAuth::TlsClientAuth && self.mtls)
    }

    /// The same client over an HTTP client carrying a TLS client
    /// certificate (RFC 8705); `auth` true: the certificate is also the
    /// client's authentication (`tls_client_auth`).
    pub fn with_mtls(mut self, http: reqwest::Client, auth: bool) -> Self {
        self.http = http;
        self.mtls = true;
        if auth {
            self.token_auth = TokenAuth::TlsClientAuth;
        }
        self
    }

    /// The same client proving its token requests with a DPoP key.
    pub fn with_dpop(mut self, key: std::sync::Arc<crate::DpopKey>) -> Self {
        self.dpop = Some(key);
        self
    }

    fn endpoint(&self, which: &str, v: &Option<String>) -> Result<String> {
        // RFC 8705 §5: a client with a certificate calls the provider's aliases (not the browser's authorization address)
        let alias = if self.mtls && which != "authorization_endpoint" { self.disc.mtls_endpoint_aliases.get(which).cloned() } else { None };
        let e = alias.or_else(|| v.clone()).ok_or_else(|| IdprError::Provider(format!("the provider's discovery document names no {which}")))?;
        check_url(&e)?;
        Ok(e)
    }

    /// START A CODE LOGIN: the authorization address with `state`, `nonce`,
    /// the S256 challenge and the step-up parameters.
    pub fn code_start(&self, redirect_uri: &str, scopes: &[String], extra: &[(String, String)]) -> Result<CodeStart> {
        let auth = self.endpoint("authorization_endpoint", &self.disc.authorization_endpoint)?;
        let (params, pending) = self.authorization_params(redirect_uri, scopes, extra)?;
        let mut u = reqwest::Url::parse(&auth).map_err(|e| IdprError::Provider(format!("{auth}: {e}")))?;
        {
            let mut q = u.query_pairs_mut();
            for (k, v) in &params {
                q.append_pair(k, v);
            }
        }
        Ok(CodeStart { url: u.to_string(), pending })
    }

    /// The authorization request's parameters (state, nonce, the S256
    /// challenge, the step-up words; with DPoP its key's `dpop_jkt`) and
    /// what the caller keeps.
    fn authorization_params(&self, redirect_uri: &str, scopes: &[String], extra: &[(String, String)]) -> Result<(Vec<(String, String)>, Pending)> {
        let state = random_token(24)?;
        let nonce = random_token(24)?;
        let verifier = random_token(48)?;
        let mut p: Vec<(String, String)> = vec![
            ("response_type".into(), "code".into()),
            ("client_id".into(), self.client_id.clone()),
            ("redirect_uri".into(), redirect_uri.to_string()),
            ("scope".into(), scope_line(scopes)),
            ("state".into(), state.clone()),
            ("nonce".into(), nonce.clone()),
            ("code_challenge".into(), pkce_challenge(&verifier)),
            ("code_challenge_method".into(), "S256".into()),
        ];
        if let Some(k) = &self.dpop {
            // RFC 9449 §10: the code bound to the key that will redeem it
            p.push(("dpop_jkt".into(), k.jkt().to_string()));
        }
        p.extend(extra.iter().cloned());
        let pending = BTreeMap::from([("state".into(), state), ("nonce".into(), nonce), ("verifier".into(), verifier), ("redirect_uri".into(), redirect_uri.to_string())]);
        Ok((p, pending))
    }

    /// START A CODE LOGIN BY A PUSHED REQUEST (RFC 9126): the parameters go
    /// to the provider's pushed authorization request endpoint with the
    /// client's authentication; the browser gets only `client_id` and the
    /// `request_uri` the provider answered.
    pub async fn code_start_par(&self, redirect_uri: &str, scopes: &[String], extra: &[(String, String)]) -> Result<CodeStart> {
        let auth = self.endpoint("authorization_endpoint", &self.disc.authorization_endpoint)?;
        let ep = self.endpoint("pushed_authorization_request_endpoint", &self.disc.pushed_authorization_request_endpoint)?;
        let (mut params, mut pending) = self.authorization_params(redirect_uri, scopes, extra)?;
        // the client authenticates by itself: client_id rides in the form (or the basic header)
        params.retain(|(k, _)| k != "client_id");
        let rb = self.authed(self.http.post(&ep), &mut params);
        let r = rb.form(&params).send().await.map_err(|e| IdprError::Provider(format!("{ep}: {e}")))?;
        let status = r.status();
        let v: Value = r.json().await.map_err(|e| IdprError::Provider(format!("{ep}: the pushed request: {e}")))?;
        if !status.is_success() {
            return Err(match provider_error(&v, status) {
                IdprError::Provider(m) => IdprError::Provider(format!("the pushed authorization request: {m}")),
                e => e,
            });
        }
        let request_uri = v.get("request_uri").and_then(Value::as_str).filter(|u| !u.is_empty()).ok_or_else(|| IdprError::Provider("the pushed authorization request gave no request_uri".into()))?;
        let mut u = reqwest::Url::parse(&auth).map_err(|e| IdprError::Provider(format!("{auth}: {e}")))?;
        u.query_pairs_mut().append_pair("client_id", &self.client_id).append_pair("request_uri", request_uri);
        pending.insert("par".into(), "true".into());
        Ok(CodeStart { url: u.to_string(), pending })
    }

    /// FINISH A CODE LOGIN: the callback's query (`code`, `state`, or
    /// `error`) and what the start kept → the tokens. The state must be the
    /// kept one exactly.
    pub async fn code_finish(&self, query: &BTreeMap<String, String>, pending: &BTreeMap<String, String>) -> Result<TokenSet> {
        if let Some(e) = query.get("error") {
            return Err(IdprError::Provider(format!("the login ended: {e}{}", query.get("error_description").map(|d| format!(": {d}")).unwrap_or_default())));
        }
        let want = pending.get("state").filter(|s| !s.is_empty()).ok_or_else(|| IdprError::Config("no login is pending".into()))?;
        if query.get("state") != Some(want) {
            return Err(IdprError::Claim("state: the callback's state is not this login's".into()));
        }
        // RFC 9207: the response names its issuer — the configured one (a mix-up refused);
        // required when the provider says it sends it, or under FAPI 2.0
        match query.get("iss") {
            Some(i) if *i != self.disc.issuer => return Err(IdprError::WrongIssuer { got: i.clone(), want: self.disc.issuer.clone() }),
            None if self.disc.authorization_response_iss_parameter_supported || pending.get("require_iss").is_some() => {
                return Err(IdprError::Claim("iss: the authorization response names no issuer (RFC 9207)".into()));
            }
            _ => {}
        }
        let code = query.get("code").filter(|c| !c.is_empty()).ok_or_else(|| IdprError::Provider("the callback carries no code".into()))?;
        let mut form = vec![
            ("grant_type".to_string(), "authorization_code".to_string()),
            ("code".to_string(), code.clone()),
            ("redirect_uri".to_string(), pending.get("redirect_uri").cloned().unwrap_or_default()),
            ("code_verifier".to_string(), pending.get("verifier").cloned().unwrap_or_default()),
        ];
        self.token_request(&mut form).await.map_err(|e| match e {
            IdprError::Provider(m) => IdprError::Provider(format!("the code exchange: {m}")),
            e => e,
        })
    }

    /// START A DEVICE LOGIN (RFC 8628 §3.1), with a PKCE challenge (RFC
    /// 7636 applies to the device grant too; a provider that does not ask
    /// for it ignores it).
    pub async fn device_start(&self, scopes: &[String], extra: &[(String, String)]) -> Result<DeviceAuthorization> {
        let ep = self.endpoint("device_authorization_endpoint", &self.disc.device_authorization_endpoint)?;
        let verifier = random_token(48)?;
        let mut form = vec![("scope".to_string(), scope_line(scopes)), ("code_challenge".to_string(), pkce_challenge(&verifier)), ("code_challenge_method".to_string(), "S256".to_string())];
        form.extend(extra.iter().cloned());
        let r = self.authed(self.http.post(&ep), &mut form).form(&form).send().await.map_err(|e| IdprError::Provider(format!("{ep}: {e}")))?;
        let status = r.status();
        let v: Value = r.json().await.map_err(|e| IdprError::Provider(format!("{ep}: {e}")))?;
        if !status.is_success() {
            return Err(provider_error(&v, status));
        }
        let mut da: DeviceAuthorization = serde_json::from_value(v).map_err(|e| IdprError::Provider(format!("{ep}: the device authorization: {e}")))?;
        da.verifier = verifier;
        // ZITADEL and some others send the address of the code entry relative
        if da.verification_uri.starts_with('/') {
            da.verification_uri = format!("{}{}", self.disc.issuer.trim_end_matches('/'), da.verification_uri);
        }
        Ok(da)
    }

    /// POLL THE DEVICE LOGIN until the person approves it, refuses it, or
    /// the code expires (RFC 8628 §3.4–3.5). `wait` sleeps between polls
    /// (the caller's clock; a test's is instant).
    pub async fn device_poll<F, Fut>(&self, da: &DeviceAuthorization, wait: F) -> Result<TokenSet>
    where
        F: Fn(Duration) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        let mut interval = Duration::from_secs(da.interval.unwrap_or(5).max(1));
        let mut left = Duration::from_secs(da.expires_in.max(1));
        loop {
            if left.is_zero() {
                return Err(IdprError::Time("the device code expired before the login was approved — start again".into()));
            }
            wait(interval).await;
            left = left.saturating_sub(interval);
            let mut form = vec![("grant_type".to_string(), "urn:ietf:params:oauth:grant-type:device_code".to_string()), ("device_code".to_string(), da.device_code.clone())];
            if !da.verifier.is_empty() {
                form.push(("code_verifier".to_string(), da.verifier.clone()));
            }
            match self.token_request(&mut form).await {
                Ok(t) => return Ok(t),
                Err(IdprError::Provider(m)) if m.starts_with("authorization_pending") => continue,
                Err(IdprError::Provider(m)) if m.starts_with("slow_down") => interval += Duration::from_secs(5),
                Err(IdprError::Provider(m)) if m.starts_with("access_denied") => return Err(IdprError::Provider("the login was refused at the provider (access_denied)".into())),
                Err(IdprError::Provider(m)) if m.starts_with("expired_token") => return Err(IdprError::Time("the device code expired (expired_token) — start again".into())),
                Err(e) => return Err(e),
            }
        }
    }

    /// RENEW A LOGIN with its refresh token (RFC 6749 §6): new tokens; the
    /// provider may rotate the refresh token (the caller keeps the new one,
    /// else the old). `invalid_grant` = the refresh token has ended or was
    /// revoked: log in again.
    pub async fn refresh(&self, refresh_token: &str, scopes: &[String]) -> Result<TokenSet> {
        if refresh_token.trim().is_empty() {
            return Err(IdprError::Config("no refresh token kept".into()));
        }
        let mut form = vec![("grant_type".to_string(), "refresh_token".to_string()), ("refresh_token".to_string(), refresh_token.to_string())];
        if !scopes.is_empty() {
            form.push(("scope".to_string(), scope_line(scopes)));
        }
        self.token_request(&mut form).await.map_err(|e| match e {
            IdprError::Provider(m) => IdprError::Provider(format!("the refresh: {m}")),
            e => e,
        })
    }

    /// EXCHANGE A TOKEN (RFC 8693) at the token endpoint with the client's
    /// own authentication: the answer must name the kind it issued
    /// (`issued_token_type`); a token that is no access token may say
    /// `token_type` `N_A`.
    pub async fn exchange(&self, x: &Exchange) -> Result<TokenSet> {
        let mut form = x.form()?;
        let t = self.token_request(&mut form).await.map_err(|e| match e {
            IdprError::Provider(m) => IdprError::Provider(format!("the token exchange: {m}")),
            e => e,
        })?;
        if t.issued_token_type.as_deref().is_none_or(str::is_empty) {
            return Err(IdprError::Provider("the token exchange: the answer names no issued_token_type (RFC 8693 §2.2.1)".into()));
        }
        Ok(t)
    }

    /// REVOKE A TOKEN at the provider (RFC 7009) — `hint` `refresh_token` or
    /// `access_token`. `Ok(false)`: the provider names no revocation endpoint
    /// (nothing was sent). The provider answers 200 for a token it does not
    /// know too (RFC 7009 §2.2).
    pub async fn revoke(&self, token: &str, hint: &str) -> Result<bool> {
        if self.disc.revocation_endpoint.is_none() {
            return Ok(false);
        }
        let ep = self.endpoint("revocation_endpoint", &self.disc.revocation_endpoint)?;
        let mut form = vec![("token".to_string(), token.to_string()), ("token_type_hint".to_string(), hint.to_string())];
        let rb = self.authed(self.http.post(&ep), &mut form);
        let r = rb.form(&form).send().await.map_err(|e| IdprError::Provider(format!("{ep}: {e}")))?;
        let status = r.status();
        if status.is_success() {
            return Ok(true);
        }
        let v: Value = r.json().await.unwrap_or(Value::Null);
        Err(match provider_error(&v, status) {
            IdprError::Provider(m) => IdprError::Provider(format!("the revocation: {m}")),
            e => e,
        })
    }

    /// ASK THE PROVIDER ABOUT A TOKEN (RFC 7662): the introspection answer,
    /// with this client's authentication (a confidential client: the
    /// provider answers only those). No endpoint in the discovery document:
    /// refused.
    pub async fn introspect(&self, token: &str) -> Result<Value> {
        let ep = self.endpoint("introspection_endpoint", &self.disc.introspection_endpoint)?;
        let mut form = vec![("token".to_string(), token.to_string()), ("token_type_hint".to_string(), "access_token".to_string())];
        let rb = self.authed(self.http.post(&ep), &mut form).header("Accept", "application/json");
        let r = rb.form(&form).send().await.map_err(|e| IdprError::Provider(format!("{ep}: {e}")))?;
        let status = r.status();
        let v: Value = r.json().await.map_err(|e| IdprError::Provider(format!("{ep}: the introspection: {e}")))?;
        if !status.is_success() {
            return Err(match provider_error(&v, status) {
                IdprError::Provider(m) => IdprError::Provider(format!("the introspection: {m}")),
                e => e,
            });
        }
        Ok(v)
    }

    fn authed(&self, rb: reqwest::RequestBuilder, form: &mut Vec<(String, String)>) -> reqwest::RequestBuilder {
        match (&self.client_secret, self.token_auth) {
            (Some(s), TokenAuth::Basic) => {
                // RFC 6749 §2.3.1: both parts form-urlencoded before the basic encoding
                let enc = |x: &str| url_encode(x);
                rb.basic_auth(enc(&self.client_id), Some(enc(s)))
            }
            (Some(s), TokenAuth::Post) => {
                form.push(("client_id".into(), self.client_id.clone()));
                form.push(("client_secret".into(), s.clone()));
                rb
            }
            (_, TokenAuth::PrivateKeyJwt) if self.assertion_key.is_some() => {
                let k = self.assertion_key.as_ref().expect("checked");
                form.push(("client_id".into(), self.client_id.clone()));
                form.push(("client_assertion_type".into(), crate::fapi::ASSERTION_TYPE.into()));
                // an assertion that cannot be made sends none: the provider refuses the request
                if let Ok(a) = k.assertion(&self.client_id, &self.disc.issuer) {
                    form.push(("client_assertion".into(), a));
                }
                rb
            }
            (None, _) | (Some(_), TokenAuth::PrivateKeyJwt | TokenAuth::TlsClientAuth) => {
                form.push(("client_id".into(), self.client_id.clone()));
                rb
            }
        }
    }

    async fn token_request(&self, form: &mut Vec<(String, String)>) -> Result<TokenSet> {
        let ep = self.endpoint("token_endpoint", &self.disc.token_endpoint)?;
        let rb = self.authed(self.http.post(&ep), form);
        let form = form.clone();
        let mut nonce: Option<String> = None;
        // DPoP: a proof per request; a provider asking its nonce (use_dpop_nonce) is answered once
        for attempt in 0..2 {
            let mut req = rb.try_clone().ok_or_else(|| IdprError::Provider("the token request cannot be repeated".into()))?;
            if let Some(k) = &self.dpop {
                req = req.header("DPoP", k.proof("POST", &ep, None, nonce.as_deref())?);
            }
            let r = req.form(&form).send().await.map_err(|e| IdprError::Provider(format!("{ep}: {e}")))?;
            let status = r.status();
            let server_nonce = r.headers().get("dpop-nonce").and_then(|v| v.to_str().ok()).map(str::to_string);
            let v: Value = r.json().await.map_err(|e| IdprError::Provider(format!("{ep}: {e}")))?;
            if !status.is_success() {
                if attempt == 0 && self.dpop.is_some() && v.get("error").and_then(Value::as_str) == Some("use_dpop_nonce") && server_nonce.is_some() {
                    nonce = server_nonce;
                    continue;
                }
                return Err(provider_error(&v, status));
            }
            let t: TokenSet = serde_json::from_value(v).map_err(|e| IdprError::Provider(format!("{ep}: the tokens: {e}")))?;
            if t.access_token.is_empty() {
                return Err(IdprError::Provider("the token endpoint gave no access token".into()));
            }
            if self.dpop.is_some() && !t.token_type.as_deref().is_some_and(|tt| tt.eq_ignore_ascii_case("dpop") || tt == "N_A") {
                return Err(IdprError::Provider(format!("DPoP was asked, the provider issued a {} token — refused (the provider does not bind tokens to the key)", t.token_type.as_deref().unwrap_or("bearer"))));
            }
            return Ok(t);
        }
        Err(IdprError::Provider("the provider asked its DPoP nonce twice".into()))
    }
}

fn scope_line(scopes: &[String]) -> String {
    let mut s: Vec<&str> = scopes.iter().map(String::as_str).collect();
    if !s.contains(&"openid") {
        s.insert(0, "openid");
    }
    s.join(" ")
}

fn url_encode(s: &str) -> String {
    let mut u = reqwest::Url::parse("x:/").expect("a static address");
    u.query_pairs_mut().append_pair("v", s);
    u.query().unwrap_or_default().trim_start_matches("v=").to_string()
}

/// CHECK AN ID TOKEN: the token rules with the client as the audience
/// (the validator's), then the nonce when the login sent one, and `azp`
/// when the token names several audiences.
pub async fn verify_id_token(validator: &TokenValidator, id_token: &str, client_id: &str, nonce: Option<&str>) -> Result<RawIdentity> {
    let raw = validator.validate(id_token).await?;
    let (_, _, head) = crate::rules::header(id_token)?;
    crate::rules::check_id_token_kind(&head, &raw.claims)?;
    crate::rules::check_id_token(&raw.claims, client_id, nonce)?;
    Ok(raw)
}

/// The callback's query of a redirect address (`http://127.0.0.1:8975/callback?code=…&state=…`).
pub fn callback_query(url: &str) -> Result<BTreeMap<String, String>> {
    let u = reqwest::Url::parse(url).map_err(|e| IdprError::Malformed(format!("the callback address: {e}")))?;
    Ok(u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_rfc7636_appendix_b() {
        assert_eq!(pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    }

    #[test]
    fn random_tokens_differ() {
        let a = random_token(24).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, random_token(24).unwrap());
    }

    #[test]
    fn scopes_always_carry_openid() {
        assert_eq!(scope_line(&["profile".into()]), "openid profile");
        assert_eq!(scope_line(&["openid".into(), "email".into()]), "openid email");
    }

    #[test]
    fn basic_auth_parts_are_form_encoded() {
        assert_eq!(url_encode("a b+c/d"), "a+b%2Bc%2Fd");
    }

    #[test]
    fn the_token_set_never_shows_a_token() {
        let t = TokenSet { access_token: "SECRET".into(), id_token: Some("SECRET2".into()), ..Default::default() };
        assert!(!format!("{t:?}").contains("SECRET"));
    }
}
