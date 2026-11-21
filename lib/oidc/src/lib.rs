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
//! The login flows (authorization code + PKCE, back-channel logout) are
//! op/user's and the fgui daemon's; this crate checks what they and every
//! service are handed.

mod authenticator;
mod discovery;
mod jwks;
mod validate;

pub use authenticator::{OidcAuthenticator, OidcDriver};
pub use discovery::{discover, http_client, Discovery};
pub use jwks::{HttpJwks, JwksCache, JwksSource, KeySet};
pub use validate::{TokenValidator, ValidatorConfig, DEFAULT_ALGORITHMS, DEFAULT_SKEW};
