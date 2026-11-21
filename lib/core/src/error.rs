//! The errors of idnt. A message never carries a token, a secret or a key.

use thiserror::Error;

pub type Result<T, E = IdntError> = std::result::Result<T, E>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdntError {
    /// No credential was presented.
    #[error("no credential: an `Authorization: Bearer` token or an AO session is needed")]
    NoCredential,
    /// The token is not a well-formed JWT.
    #[error("the token is not a signed JWT: {0}")]
    Malformed(String),
    /// The signature algorithm is not on the allowlist (`none`, HMAC, …).
    #[error("the token is signed with {0} — not on the allowlist")]
    AlgorithmRefused(String),
    /// The token's key id is not among the provider's published keys (after
    /// the one refresh the rate limit allows).
    #[error("no published key '{0}' at the provider")]
    UnknownKey(String),
    /// The signature does not verify.
    #[error("the signature does not verify")]
    BadSignature,
    /// The issuer is not the configured one (exact match).
    #[error("the token's issuer {got} is not the configured {want}")]
    WrongIssuer { got: String, want: String },
    /// None of the token's audiences is this service's.
    #[error("the token is not meant for this service (audience {want})")]
    WrongAudience { want: String },
    /// Expired, not yet valid, or issued in the future (beyond the skew).
    #[error("the token's time window does not hold: {0}")]
    Time(String),
    /// A claim the mapping needs is missing or has the wrong shape.
    #[error("claim {0}")]
    Claim(String),
    /// The provider could not be reached or answered something unusable.
    #[error("identity provider: {0}")]
    Provider(String),
    /// The subject is linked to another account, or a local account of that
    /// name exists.
    #[error("identity link: {0}")]
    Link(String),
    /// The configuration is wrong.
    #[error("configuration: {0}")]
    Config(String),
    /// A part that is not built yet (the message names its phase).
    #[error("not built yet: {0}")]
    NotBuilt(String),
}

impl IdntError {
    /// Whether the caller presented a credential that failed (401) rather
    /// than the service failing (5xx).
    pub fn is_credential(&self) -> bool {
        !matches!(self, IdntError::Provider(_) | IdntError::Config(_) | IdntError::NotBuilt(_))
    }
}
