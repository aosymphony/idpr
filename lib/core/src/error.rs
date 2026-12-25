//! The errors of idpr. A message never carries a token, a secret or a key.

use thiserror::Error;

pub type Result<T, E = IdprError> = std::result::Result<T, E>;

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum IdprError {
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
    /// A DPoP proof (RFC 9449) is missing, malformed, for another request,
    /// replayed, or for another key than the token is bound to.
    #[error("DPoP proof refused: {0}")]
    DpopProof(String),
    /// The configuration is wrong.
    #[error("configuration: {0}")]
    Config(String),
    /// A part that is not built yet (the message names its phase).
    #[error("not built yet: {0}")]
    NotBuilt(String),
}

impl IdprError {
    /// Whether the caller presented a credential that failed (401) rather
    /// than the service failing (5xx).
    pub fn is_credential(&self) -> bool {
        !matches!(self, IdprError::Provider(_) | IdprError::Config(_) | IdprError::NotBuilt(_))
    }
}

/// An `error_description` for a `WWW-Authenticate` challenge: RFC 6750 §3
/// allows only visible ASCII without `"` and `\` (a dash for "—", `'` for a
/// quote, `?` for any other character) — a header a client can read as text.
pub fn header_text(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '"' => '\'',
            '\\' => '/',
            '\u{2013}' | '\u{2014}' => '-',
            '\u{2018}' | '\u{2019}' => '\'',
            ' '..='~' => c,
            _ => '?',
        })
        .collect()
}

#[cfg(test)]
mod header_text_tests {
    #[test]
    fn a_challenge_text_is_visible_ascii() {
        let t = super::header_text("the token ended — log in \"again\" \\ é");
        assert_eq!(t, "the token ended - log in 'again' / ?");
        assert!(t.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b'"' && b != b'\\'));
    }
}
