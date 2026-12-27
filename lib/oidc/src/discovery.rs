//! The issuer's discovery document.

#[cfg(feature = "http")]
use std::path::Path;
#[cfg(feature = "http")]
use std::time::Duration;

use idpr_core::{IdprError, Result};
use serde_json::Value;

/// The parts of the discovery document idpr uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Discovery {
    pub issuer: String,
    pub jwks_uri: String,
    pub authorization_endpoint: Option<String>,
    pub token_endpoint: Option<String>,
    pub device_authorization_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
    pub userinfo_endpoint: Option<String>,
    /// RFC 7009: where a kept token is revoked at logout
    pub revocation_endpoint: Option<String>,
    /// RFC 7662: where an opaque access token is checked
    pub introspection_endpoint: Option<String>,
    /// RFC 9126: where an authorization request is pushed
    pub pushed_authorization_request_endpoint: Option<String>,
    /// RFC 9126: the provider takes only pushed requests
    pub require_pushed_authorization_requests: bool,
    /// RFC 9207: the authorization response names its issuer
    pub authorization_response_iss_parameter_supported: bool,
    /// RFC 8705 §5: the endpoints a client with a TLS certificate calls
    pub mtls_endpoint_aliases: std::collections::BTreeMap<String, String>,
    pub acr_values_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
    /// the scopes the provider says it knows
    pub scopes_supported: Vec<String>,
}

/// WHERE AN ISSUER'S DISCOVERY DOCUMENT IS — the one name of the well-known
/// path (OpenID Connect Discovery 1.0 §4), without a transport: a relying
/// party with its own HTTP client fetches it and reads it with
/// [`Discovery::from_json`].
pub fn discovery_url(issuer: &str) -> String {
    format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'))
}

impl Discovery {
    /// The document's fields; its issuer must be `issuer` exactly.
    pub fn from_json(issuer: &str, d: &Value) -> Result<Discovery> {
        let s = |k: &str| d.get(k).and_then(Value::as_str).map(str::to_string);
        let got = s("issuer").ok_or_else(|| IdprError::Provider("the discovery document has no issuer".into()))?;
        if got != issuer {
            return Err(IdprError::WrongIssuer { got, want: issuer.to_string() });
        }
        let jwks_uri = s("jwks_uri").ok_or_else(|| IdprError::Provider("the discovery document has no jwks_uri".into()))?;
        let list = |k: &str| d.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default();
        Ok(Discovery {
            issuer: got,
            jwks_uri,
            authorization_endpoint: s("authorization_endpoint"),
            token_endpoint: s("token_endpoint"),
            device_authorization_endpoint: s("device_authorization_endpoint"),
            end_session_endpoint: s("end_session_endpoint"),
            userinfo_endpoint: s("userinfo_endpoint"),
            revocation_endpoint: s("revocation_endpoint"),
            introspection_endpoint: s("introspection_endpoint"),
            pushed_authorization_request_endpoint: s("pushed_authorization_request_endpoint"),
            require_pushed_authorization_requests: d.get("require_pushed_authorization_requests").and_then(Value::as_bool).unwrap_or(false),
            authorization_response_iss_parameter_supported: d.get("authorization_response_iss_parameter_supported").and_then(Value::as_bool).unwrap_or(false),
            mtls_endpoint_aliases: d.get("mtls_endpoint_aliases").and_then(Value::as_object).map(|m| m.iter().filter_map(|(k, v)| v.as_str().map(|v| (k.clone(), v.to_string()))).collect()).unwrap_or_default(),
            acr_values_supported: list("acr_values_supported"),
            grant_types_supported: list("grant_types_supported"),
            scopes_supported: list("scopes_supported"),
        })
    }

    /// [`Discovery::from_json`] for a configuration written by hand: a
    /// trailing `/` more or less than the document's is the same issuer.
    /// Nothing else differs — and `issuer` is the document's own, which is
    /// what the tokens carry and are checked against exactly.
    pub fn from_json_configured(configured: &str, d: &Value) -> Result<Discovery> {
        let own = d.get("issuer").and_then(Value::as_str).filter(|i| i.trim_end_matches('/') == configured.trim_end_matches('/'));
        Self::from_json(own.unwrap_or(configured), d)
    }
}

#[cfg(feature = "http")]
/// An HTTP client: the webpki roots plus a private CA (PEM) when named;
/// https only, except to the loopback (a test, a provider on this host).
/// TLS runs on the AO provider (fndn-tls: aws-lc-rs, hybrid post-quantum key
/// exchange X25519MLKEM768 first, ML-DSA certificates).
pub fn http_client(ca_file: Option<&Path>, timeout: Duration) -> Result<reqwest::Client> {
    use rustls_pki_types::pem::PemObject;
    let mut roots = fndn_tls::webpki_roots();
    if let Some(ca) = ca_file {
        let bad = |e: &dyn std::fmt::Display| IdprError::Config(format!("ca_file {}: {e}", ca.display()));
        let mut n = 0;
        for c in rustls_pki_types::CertificateDer::pem_file_iter(ca).map_err(|e| bad(&e))? {
            roots.add(c.map_err(|e| bad(&e))?).map_err(|e| bad(&e))?;
            n += 1;
        }
        if n == 0 {
            return Err(bad(&"no certificate in it (PEM expected)"));
        }
    }
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("ao-identity")
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(fndn_tls::http_client_config(roots))
        .build()
        .map_err(|e| IdprError::Config(e.to_string()))
}

#[cfg(feature = "http")]
/// AN HTTP CLIENT WITH A TLS CLIENT CERTIFICATE (RFC 8705): mutual TLS
/// client authentication and certificate-bound tokens. The certificate
/// chain and its key are PEM files (the key a secret: 0600).
pub fn http_client_with_identity(ca_file: Option<&Path>, cert_file: &Path, key_file: &Path, timeout: Duration) -> Result<reqwest::Client> {
    use rustls_pki_types::pem::PemObject;
    let mut roots = fndn_tls::webpki_roots();
    if let Some(ca) = ca_file {
        for c in rustls_pki_types::CertificateDer::pem_file_iter(ca).map_err(|e| IdprError::Config(format!("ca_file {}: {e}", ca.display())))? {
            roots.add(c.map_err(|e| IdprError::Config(format!("ca_file {}: {e}", ca.display())))?).map_err(|e| IdprError::Config(format!("ca_file {}: {e}", ca.display())))?;
        }
    }
    let chain: Vec<rustls_pki_types::CertificateDer<'static>> = rustls_pki_types::CertificateDer::pem_file_iter(cert_file)
        .map_err(|e| IdprError::Config(format!("the client certificate {}: {e}", cert_file.display())))?
        .collect::<std::result::Result<_, _>>()
        .map_err(|e| IdprError::Config(format!("the client certificate {}: {e}", cert_file.display())))?;
    if chain.is_empty() {
        return Err(IdprError::Config(format!("the client certificate {}: no certificate in it (PEM expected)", cert_file.display())));
    }
    let key_pem = fndn_prim_secret(key_file)?;
    let key = rustls_pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).map_err(|e| IdprError::Config(format!("the client key {}: {e}", key_file.display())))?;
    let mut cfg = fndn_tls::client_builder_with_roots(roots).with_client_auth_cert(chain, key).map_err(|e| IdprError::Config(format!("the client certificate and key: {e}")))?;
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent("ao-identity")
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(cfg)
        .build()
        .map_err(|e| IdprError::Config(e.to_string()))
}

#[cfg(feature = "http")]
/// A secret file's text: refused when others may read it.
fn fndn_prim_secret(f: &Path) -> Result<String> {
    use fndn_prim::read::{read_text, Opts, ReadError, Source};
    match read_text(&Source::path(f), &Opts::secret().with_required(true)) {
        Ok(Some(t)) => Ok(t),
        Ok(None) => Err(IdprError::Config(format!("{}: not found", f.display()))),
        Err(ReadError::Unsafe { why, .. }) => Err(IdprError::Config(format!("{}: readable by others or not this account's file ({why}) — refused; chmod 600", f.display()))),
        Err(e) => Err(IdprError::Config(e.to_string())),
    }
}

#[cfg(feature = "http")]
/// Refuse plain http off the loopback.
pub(crate) fn check_url(url: &str) -> Result<()> {
    let u = reqwest::Url::parse(url).map_err(|e| IdprError::Config(format!("{url}: {e}")))?;
    let loopback = matches!(u.host_str(), Some("127.0.0.1" | "localhost" | "[::1]" | "::1"));
    if u.scheme() == "https" || (u.scheme() == "http" && loopback) {
        Ok(())
    } else {
        Err(IdprError::Config(format!("{url}: https only (plain http only to the loopback)")))
    }
}

#[cfg(feature = "http")]
/// THE DISCOVERY of an issuer (`<issuer>/.well-known/openid-configuration`).
pub async fn discover(client: &reqwest::Client, issuer: &str) -> Result<Discovery> {
    let url = discovery_url(issuer);
    check_url(&url)?;
    let r = client.get(&url).send().await.map_err(|e| IdprError::Provider(format!("{url}: {e}")))?;
    if !r.status().is_success() {
        return Err(IdprError::Provider(format!("{url} answered {}", r.status())));
    }
    let d: Value = r.json().await.map_err(|e| IdprError::Provider(format!("{url}: {e}")))?;
    let disc = Discovery::from_json(issuer, &d)?;
    check_url(&disc.jwks_uri)?;
    Ok(disc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_issuer_must_match_exactly() {
        let d = json!({"issuer": "https://kc/realms/ao/", "jwks_uri": "https://kc/certs"});
        assert!(matches!(Discovery::from_json("https://kc/realms/ao", &d), Err(IdprError::WrongIssuer { .. })));
        let d = json!({"issuer": "https://kc/realms/ao", "jwks_uri": "https://kc/certs", "acr_values_supported": ["0", "1"]});
        assert_eq!(Discovery::from_json("https://kc/realms/ao", &d).unwrap().acr_values_supported, vec!["0", "1"]);
    }

    #[test]
    fn a_configured_issuer_may_differ_by_its_last_slash_only() {
        let d = json!({"issuer": "https://kc/realms/ao/", "jwks_uri": "https://kc/certs", "scopes_supported": ["openid", "email"]});
        for c in ["https://kc/realms/ao", "https://kc/realms/ao/"] {
            let x = Discovery::from_json_configured(c, &d).unwrap();
            assert_eq!((x.issuer.as_str(), x.scopes_supported.len()), ("https://kc/realms/ao/", 2), "{c}: the document's own");
        }
        for c in ["https://kc/realms/other", "https://kc/realms/ao/x", "http://kc/realms/ao"] {
            assert!(matches!(Discovery::from_json_configured(c, &d), Err(IdprError::WrongIssuer { .. })), "{c}");
        }
        assert!(Discovery::from_json_configured("https://kc", &json!({"jwks_uri": "x"})).is_err(), "no issuer");
    }

    #[test]
    fn the_document_stands_under_the_issuer() {
        assert_eq!(discovery_url("https://kc/realms/ao/"), discovery_url("https://kc/realms/ao"));
        assert_eq!(discovery_url("https://kc/realms/ao"), "https://kc/realms/ao/.well-known/openid-configuration");
    }

    #[test]
    #[cfg(feature = "http")]
    fn https_only_off_the_loopback() {
        assert!(check_url("https://kc.example/x").is_ok());
        assert!(check_url("http://127.0.0.1:8080/x").is_ok());
        assert!(check_url("http://kc.example/x").is_err());
    }
}
