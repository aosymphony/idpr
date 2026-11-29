//! # idnt-oidc — the OpenID Connect relying party of AO's services
//!
//! - [`discover`]: the issuer's discovery document; its `issuer` must be the
//!   configured one exactly.
//! - [`JwksCache`]: the provider's published keys, cached for as long as
//!   its HTTP cache headers say (bounded); a token with an unknown key id
//!   refreshes the keys once — at most once per `min_refresh`, so a storm
//!   of made-up key ids costs one fetch, not one per token.
//! - [`TokenValidator`]: the token rules — the algorithm on the allowlist
//!   (RS256, PS256, ES256, EdDSA; `none` and HMAC never), a key the
//!   provider published (never one the token brings along), the issuer
//!   exact, the audience among the token's, `exp`/`nbf`/`iat` with ±60 s.
//! - [`OidcAuthenticator`]: a token → the AO principal (validated, mapped
//!   by the profile, assessed by the assurance table, linked to the AO
//!   account).
//!
//! - [`OidcClient`]: the logins of a person — the authorization code with
//!   PKCE (S256, state, nonce) and the device authorization grant (RFC
//!   8628), each with the step-up parameters; [`verify_id_token`] checks
//!   the ID token (the client as audience, the nonce).
//!
//! - [`rules`] (no transport, always built): THE TOKEN RULES every relying
//!   party of the fleet applies — [`TokenValidator`] here, and op/user's
//!   OpenID Connect and Keycloak providers (`check_with_key`,
//!   `check_id_token`, `find_key`, `pkce_challenge`).
//!
//! op/user keeps the GUI's login and AO's sessions (and its own HTTP client);
//! this crate checks what they and every service are handed, and logs the
//! command line in. FEATURE `http` (default): discovery over HTTP, the
//! cached keys, the validator, the logins, the authenticator — without it
//! only [`rules`] and [`Discovery::from_json`] (user-lib's dependency: no
//! reqwest, no tokio).

#[cfg(feature = "http")]
mod authenticator;
mod discovery;
#[cfg(feature = "http")]
mod jwks;
#[cfg(feature = "http")]
mod login;
pub mod rules;
#[cfg(feature = "http")]
mod validate;

#[cfg(feature = "http")]
pub use authenticator::{GroupSource, OidcAuthenticator, OidcDriver};
pub use discovery::Discovery;
#[cfg(feature = "http")]
pub use discovery::{discover, http_client};
#[cfg(feature = "http")]
pub use jwks::{HttpJwks, JwksCache, JwksSource, KeySet};
#[cfg(feature = "http")]
pub use login::{callback_query, random_token, verify_id_token, CodeStart, DeviceAuthorization, OidcClient, TokenAuth, TokenSet};
pub use rules::{check_id_token, check_with_key, find_key, pkce_challenge, Rules, DEFAULT_ALGORITHMS, DEFAULT_SKEW};
#[cfg(feature = "http")]
pub use validate::{TokenValidator, ValidatorConfig};
