//! CLIENT AUTHENTICATION BY A KEY AND THE FAPI 2.0 SECURITY PROFILE.
//!
//! - [`ClientAssertionKey`]: `private_key_jwt` (RFC 7523 §2.2, OpenID
//!   Connect Core §9) — the client signs a short assertion (`iss` = `sub` =
//!   the client id, `aud` the provider's issuer identifier as FAPI 2.0
//!   asks, a fresh `jti`, `iat`, `exp` 60 s on) with its private key
//!   (RSA → PS256, P-256 → ES256, Ed25519 → EdDSA); the provider holds only
//!   the public half. The key file is a secret (0600, as the estate's
//!   secret store hands it out); its text is never shown.
//! - [`Fapi2`]: the security profile's rules checked on a client before a
//!   login (FAPI 2.0 Security Profile §5): the authorization code with PKCE
//!   S256 through a pushed authorization request (RFC 9126), client
//!   authentication by `private_key_jwt` or mutual TLS (no shared secret),
//!   sender-constrained tokens (DPoP or mutual TLS), the authorization
//!   response's `iss` (RFC 9207), signatures PS256, ES256 or EdDSA only.

use idpr_core::{IdprError, Result};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::json;

use crate::login::{OidcClient, TokenAuth};

/// The algorithms FAPI 2.0 allows (§5.4: PS256, ES256, EdDSA; RS256 not).
pub const FAPI2_ALGORITHMS: &[Algorithm] = &[Algorithm::PS256, Algorithm::ES256, Algorithm::EdDSA];

/// THE CLIENT'S SIGNING KEY for `private_key_jwt`.
pub struct ClientAssertionKey {
    pub alg: Algorithm,
    /// the key id the provider knows the public half by (`kid`)
    pub kid: Option<String>,
    key: EncodingKey,
}

impl std::fmt::Debug for ClientAssertionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientAssertionKey").field("alg", &self.alg).field("kid", &self.kid).finish()
    }
}

impl ClientAssertionKey {
    /// From a PEM private key: RSA → PS256 (or `alg` RS256), P-256 → ES256,
    /// Ed25519 → EdDSA. An HMAC or `none` algorithm is refused.
    pub fn from_pem(pem: &str, kid: Option<String>, alg: Option<&str>) -> Result<Self> {
        let want = match alg.filter(|a| !a.is_empty()) {
            Some(a) => Some(match a {
                "PS256" => Algorithm::PS256,
                "RS256" => Algorithm::RS256,
                "ES256" => Algorithm::ES256,
                "EdDSA" => Algorithm::EdDSA,
                o => return Err(IdprError::Config(format!("private_key_jwt: the algorithm {o} — PS256, RS256, ES256 or EdDSA"))),
            }),
            None => None,
        };
        let b = pem.as_bytes();
        let (alg, key) = if let Ok(k) = EncodingKey::from_rsa_pem(b) {
            match want {
                Some(a @ (Algorithm::PS256 | Algorithm::RS256)) => (a, k),
                None => (Algorithm::PS256, k),
                Some(a) => return Err(IdprError::Config(format!("private_key_jwt: an RSA key cannot sign {a:?}"))),
            }
        } else if let Ok(k) = EncodingKey::from_ec_pem(b) {
            match want {
                Some(Algorithm::ES256) | None => (Algorithm::ES256, k),
                Some(a) => return Err(IdprError::Config(format!("private_key_jwt: a P-256 key cannot sign {a:?}"))),
            }
        } else if let Ok(k) = EncodingKey::from_ed_pem(b) {
            match want {
                Some(Algorithm::EdDSA) | None => (Algorithm::EdDSA, k),
                Some(a) => return Err(IdprError::Config(format!("private_key_jwt: an Ed25519 key cannot sign {a:?}"))),
            }
        } else {
            return Err(IdprError::Config("private_key_jwt: the key file holds no RSA, P-256 or Ed25519 private key (PEM)".into()));
        };
        Ok(ClientAssertionKey { alg, kid, key })
    }

    /// THE ASSERTION for one request at the provider (`aud` its issuer).
    pub fn assertion(&self, client_id: &str, audience: &str) -> Result<String> {
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut h = Header::new(self.alg);
        h.kid = self.kid.clone();
        let c = json!({"iss": client_id, "sub": client_id, "aud": audience, "jti": crate::login::random_token(18)?, "iat": now, "nbf": now, "exp": now + 60});
        jsonwebtoken::encode(&h, &c, &self.key).map_err(|e| IdprError::Config(format!("private_key_jwt: the assertion: {e}")))
    }
}

/// The client assertion type (RFC 7523 §2.2).
pub const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// THE FAPI 2.0 SECURITY PROFILE's rules on a client.
pub struct Fapi2;

impl Fapi2 {
    /// Whether `client` may log in under the profile; the reasons it may not.
    pub fn check_client(client: &OidcClient, mtls: bool) -> Result<()> {
        let mut why = Vec::new();
        let mtls_auth = client.mtls && client.token_auth == TokenAuth::TlsClientAuth;
        if !(client.token_auth == TokenAuth::PrivateKeyJwt && client.assertion_key.is_some()) && !mtls_auth && !mtls {
            why.push("client authentication by private_key_jwt or mutual TLS (no shared secret)");
        }
        let mtls = mtls || client.mtls;
        if client.dpop.is_none() && !mtls {
            why.push("sender-constrained tokens (DPoP or mutual TLS)");
        }
        if client.disc.pushed_authorization_request_endpoint.is_none() {
            why.push("the provider's pushed authorization request endpoint (RFC 9126)");
        }
        if let Some(k) = &client.assertion_key {
            if !FAPI2_ALGORITHMS.contains(&k.alg) {
                why.push("a client key signing PS256, ES256 or EdDSA");
            }
        }
        if why.is_empty() {
            Ok(())
        } else {
            Err(IdprError::Config(format!("FAPI 2.0: missing {}", why.join("; "))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> String {
        std::fs::read_to_string(format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    #[test]
    fn the_key_kind_names_the_algorithm() {
        assert_eq!(ClientAssertionKey::from_pem(&fixture("rsa1.pem"), None, None).unwrap().alg, Algorithm::PS256);
        assert_eq!(ClientAssertionKey::from_pem(&fixture("rsa1.pem"), None, Some("RS256")).unwrap().alg, Algorithm::RS256);
        assert_eq!(ClientAssertionKey::from_pem(&fixture("ec1.pem"), None, None).unwrap().alg, Algorithm::ES256);
        assert_eq!(ClientAssertionKey::from_pem(&fixture("ed1.pem"), None, None).unwrap().alg, Algorithm::EdDSA);
        assert!(ClientAssertionKey::from_pem(&fixture("ec1.pem"), None, Some("PS256")).is_err());
        assert!(ClientAssertionKey::from_pem(&fixture("rsa1.pem"), None, Some("HS256")).is_err());
        assert!(ClientAssertionKey::from_pem("no key", None, None).is_err());
        let k = ClientAssertionKey::from_pem(&fixture("ec1.pem"), Some("c-1".into()), None).unwrap();
        assert!(!format!("{k:?}").contains("PRIVATE"));
    }

    #[test]
    fn the_assertion_names_the_client_and_the_issuer() {
        let k = ClientAssertionKey::from_pem(&fixture("ec1.pem"), Some("c-1".into()), None).unwrap();
        let a = k.assertion("ao-cli", "https://kc/realms/ao").unwrap();
        let jwk: jsonwebtoken::jwk::Jwk = serde_json::from_str(&fixture("ec1.jwk.json")).unwrap();
        let mut v = jsonwebtoken::Validation::new(Algorithm::ES256);
        v.set_audience(&["https://kc/realms/ao"]);
        v.set_issuer(&["ao-cli"]);
        let c = jsonwebtoken::decode::<serde_json::Value>(&a, &jsonwebtoken::DecodingKey::from_jwk(&jwk).unwrap(), &v).unwrap().claims;
        assert_eq!(c["sub"], "ao-cli");
        assert!(c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap() <= 60);
        assert_ne!(k.assertion("ao-cli", "x").unwrap(), k.assertion("ao-cli", "x").unwrap(), "a fresh jti");
    }
}
