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
    pub acr_values_supported: Vec<String>,
    pub grant_types_supported: Vec<String>,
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
            acr_values_supported: list("acr_values_supported"),
            grant_types_supported: list("grant_types_supported"),
        })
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
    let url = format!("{}/.well-known/openid-configuration", issuer.trim_end_matches('/'));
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
    #[cfg(feature = "http")]
    fn https_only_off_the_loopback() {
        assert!(check_url("https://kc.example/x").is_ok());
        assert!(check_url("http://127.0.0.1:8080/x").is_ok());
        assert!(check_url("http://kc.example/x").is_err());
    }
}
