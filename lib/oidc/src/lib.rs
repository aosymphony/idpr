//! # idpr-oidc — the OpenID Connect relying party of AO's services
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
//! - [`Introspector`]: an opaque access token (no JWT) checked at the
//!   provider's introspection endpoint (RFC 7662) with the service's own
//!   client — active, the issuer, the audience, the expiry — the answer
//!   cached by the token's SHA-256 for at most the token's life.
//! - [`dpop`]: DPoP (RFC 9449) — the proofs checked for a request and a
//!   token bound to their key (`cnf.jkt`); the command line's key and
//!   proofs ([`DpopKey`]). A DPoP-bound token presented as a bearer token
//!   is refused ([`OidcAuthenticator`]'s `resolve`).
//! - [`fapi`]: client authentication by `private_key_jwt` (RFC 7523,
//!   [`ClientAssertionKey`]), the pushed authorization request (RFC 9126,
//!   [`OidcClient::code_start_par`]), the authorization response's issuer
//!   (RFC 9207) and the FAPI 2.0 security profile's rules ([`Fapi2`]).
//! - [`backchannel`]: the provider's back-channel logout token verified;
//!   its subject's or session's tokens refused on the token path through
//!   the revocation list (`OidcAuthenticator::revocations`).
//! - The kinds: an access token is no ID token and the other way round
//!   ([`check_access_token`], RFC 9068 `typ` `at+jwt`, strict on request:
//!   [`AccessProfile::Rfc9068`]; [`check_id_token_kind`]).
//!
//! - [`rules`] (no transport, always built): THE TOKEN RULES every relying
//!   party of the fleet applies — [`TokenValidator`] here, and op/usrm's
//!   OpenID Connect and Keycloak providers (`check_with_key`,
//!   `check_id_token`, `find_key`, `pkce_challenge`).
//!
//! op/usrm keeps the GUI's login and AO's sessions (and its own HTTP client);
//! this crate checks what they and every service are handed, and logs the
//! command line in. FEATURE `http` (default): discovery over HTTP, the
//! cached keys, the validator, the logins, the authenticator — without it
//! only [`rules`], [`discovery_url`] and [`Discovery::from_json`] (usrl-lib's dependency: no
//! reqwest, no tokio).

#[cfg(feature = "http")]
mod authenticator;
#[cfg(feature = "http")]
pub mod backchannel;
mod discovery;
#[cfg(feature = "http")]
pub mod dpop;
#[cfg(feature = "http")]
pub mod fapi;
#[cfg(feature = "http")]
mod introspect;
#[cfg(feature = "http")]
mod jwks;
#[cfg(feature = "http")]
mod login;
pub mod rules;
#[cfg(feature = "http")]
mod validate;

#[cfg(feature = "http")]
pub use authenticator::{GroupSource, OidcAuthenticator, OidcDriver};
pub use discovery::{discovery_url, Discovery};
#[cfg(feature = "http")]
pub use backchannel::{verify_logout_token, LogoutToken};
#[cfg(feature = "http")]
pub use discovery::{discover, http_client, http_client_with_identity};
#[cfg(feature = "http")]
pub use dpop::{DpopKey, DpopVerifier, ProofRequest};
#[cfg(feature = "http")]
pub use fapi::{ClientAssertionKey, Fapi2, FAPI2_ALGORITHMS};
#[cfg(feature = "http")]
pub use introspect::Introspector;
#[cfg(feature = "http")]
pub use jwks::{HttpJwks, JwksCache, JwksSource, KeySet};
#[cfg(feature = "http")]
pub use login::{callback_query, random_token, token_type_uri, verify_id_token, CodeStart, DeviceAuthorization, Exchange, OidcClient, TokenAuth, TokenSet, GRANT_TOKEN_EXCHANGE, TOKEN_TYPE_ACCESS, TOKEN_TYPE_ID, TOKEN_TYPE_JWT, TOKEN_TYPE_REFRESH};
pub use rules::{check_access_token, check_id_token, check_id_token_kind, check_with_key, find_key, pkce_challenge, AccessProfile, Rules, DEFAULT_ALGORITHMS, DEFAULT_SKEW};
#[cfg(feature = "http")]
pub use validate::{TokenValidator, ValidatorConfig};
