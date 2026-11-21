//! THE AO PRINCIPAL: who called, how strongly they proved it, and the
//! session — the same shape whatever provider proved it.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;
use time::OffsetDateTime;

/// The AO account: the stable name in op/user's account store (an
/// external account is bound there to its provider's subject).
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AoUserId(pub String);

impl fmt::Display for AoUserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The tenant. AO runs one estate per customer, so the tenant is the
/// estate (`estate`) until tenants are separated inside an estate.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TenantId(pub String);

impl Default for TenantId {
    fn default() -> Self {
        TenantId("estate".into())
    }
}

/// The provider's subject: (issuer, sub) as the provider delivered them.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExternalSubject {
    pub issuer: String,
    pub sub: String,
}

/// A person or a machine (rule 6: automation never carries a person's
/// identity).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrincipalKind {
    Person,
    Service,
}

/// Where the principal's session comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SessionSource {
    /// AO's own signed session (op/user, after a login of any kind)
    AoSession,
    /// a provider's access token presented as a bearer credential
    IdpToken,
}

/// The session, for logout and audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRef {
    pub source: SessionSource,
    /// the AO session id, or the provider's `sid`; empty: none known
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// the identity provider's name (op/user's identity file), if any
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// when the session or token ends
    #[serde(default, skip_serializing_if = "Option::is_none", with = "time::serde::rfc3339::option")]
    pub expires: Option<OffsetDateTime>,
}

/// THE AO PRINCIPAL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AoPrincipal {
    /// the AO account
    pub id: AoUserId,
    pub tenant: TenantId,
    pub kind: PrincipalKind,
    /// the provider's subject; for an AO session of a local account the
    /// issuer is `ao` and the subject the account name
    pub subject: ExternalSubject,
    pub username: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// normalised group names, filtered for AO
    pub groups: Vec<String>,
    /// the provider's roles, normalised
    pub idp_roles: Vec<String>,
    pub assurance: Assurance,
    pub session: SessionRef,
}

/// HOW STRONGLY the principal proved who they are.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Assurance {
    pub level: AssuranceLevel,
    pub methods: Vec<AuthMethod>,
    /// when the person last authenticated; `None`: not known — every
    /// maximum authentication age then fails
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub auth_time: Option<OffsetDateTime>,
    /// the provider's own words, kept for the audit
    pub raw: RawAssurance,
}

impl Assurance {
    /// The floor: AAL1, no method known, no time known.
    pub fn floor() -> Self {
        Assurance { level: AssuranceLevel::Aal1, methods: Vec::new(), auth_time: None, raw: RawAssurance::default() }
    }
}

/// The provider's report as it came.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawAssurance {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
    /// SAML AuthnContextClassRef (a SAML provider)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authn_context: Option<String>,
    /// where the level came from, in words (`acr urn:ao:acr:aal2 → aal2; amr pwd otp → aal2`)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reasoning: String,
}

/// The AO assurance levels (NIST SP 800-63B terms).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AssuranceLevel {
    /// single factor
    Aal1,
    /// multi-factor, or a passkey without hardware proof
    Aal2,
    /// phishing-resistant and hardware-bound
    Aal3,
}

impl AssuranceLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            AssuranceLevel::Aal1 => "aal1",
            AssuranceLevel::Aal2 => "aal2",
            AssuranceLevel::Aal3 => "aal3",
        }
    }

    /// The AO URN for `acr` / `acr_values` (`urn:ao:acr:aal2`).
    pub fn urn(self) -> String {
        format!("urn:ao:acr:{}", self.as_str())
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aal1" | "1" | "urn:ao:acr:aal1" => Some(AssuranceLevel::Aal1),
            "aal2" | "2" | "urn:ao:acr:aal2" => Some(AssuranceLevel::Aal2),
            "aal3" | "3" | "urn:ao:acr:aal3" => Some(AssuranceLevel::Aal3),
            _ => None,
        }
    }
}

impl fmt::Display for AssuranceLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// HOW the person authenticated, normalised from `amr` (RFC 8176),
/// AuthnContext or a provider's own claims.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AuthMethod {
    Password,
    Otp,
    Sms,
    Push,
    PasskeySynced,
    PasskeyDeviceBound,
    /// a FIDO2 / WebAuthn hardware key
    HardwareKey,
    SmartCard,
    Kerberos,
    Certificate,
    Unknown(String),
}

impl AuthMethod {
    pub fn as_str(&self) -> &str {
        match self {
            AuthMethod::Password => "password",
            AuthMethod::Otp => "otp",
            AuthMethod::Sms => "sms",
            AuthMethod::Push => "push",
            AuthMethod::PasskeySynced => "passkey-synced",
            AuthMethod::PasskeyDeviceBound => "passkey-device-bound",
            AuthMethod::HardwareKey => "hardware-key",
            AuthMethod::SmartCard => "smart-card",
            AuthMethod::Kerberos => "kerberos",
            AuthMethod::Certificate => "certificate",
            AuthMethod::Unknown(s) => s,
        }
    }

    /// The method an RFC 8176 `amr` value names; `None` for a marker that
    /// is no method of its own (`mfa`).
    pub fn from_amr(v: &str) -> Option<Self> {
        Some(match v {
            "pwd" => AuthMethod::Password,
            "otp" => AuthMethod::Otp,
            "sms" | "tel" => AuthMethod::Sms,
            "hwk" => AuthMethod::HardwareKey,
            // a software-secured key: phishing-resistant, not provably device-bound
            "swk" => AuthMethod::PasskeySynced,
            "sc" => AuthMethod::SmartCard,
            "wia" => AuthMethod::Kerberos,
            "mfa" => return None,
            other => AuthMethod::Unknown(other.to_string()),
        })
    }

    /// Phishing-resistant (bound to the origin or to a key the person holds).
    pub fn phishing_resistant(&self) -> bool {
        matches!(self, AuthMethod::PasskeySynced | AuthMethod::PasskeyDeviceBound | AuthMethod::HardwareKey | AuthMethod::SmartCard | AuthMethod::Certificate)
    }

    /// Phishing-resistant AND provably hardware-bound: the AAL3 methods.
    /// A device-bound platform passkey counts only with verified
    /// attestation, which no token carries — so it does not count here.
    pub fn hardware_bound(&self) -> bool {
        matches!(self, AuthMethod::HardwareKey | AuthMethod::SmartCard)
    }
}

impl fmt::Display for AuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for AuthMethod {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for AuthMethod {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Ok(match s.as_str() {
            "password" => AuthMethod::Password,
            "otp" => AuthMethod::Otp,
            "sms" => AuthMethod::Sms,
            "push" => AuthMethod::Push,
            "passkey-synced" => AuthMethod::PasskeySynced,
            "passkey-device-bound" => AuthMethod::PasskeyDeviceBound,
            "hardware-key" => AuthMethod::HardwareKey,
            "smart-card" => AuthMethod::SmartCard,
            "kerberos" => AuthMethod::Kerberos,
            "certificate" => AuthMethod::Certificate,
            _ => AuthMethod::Unknown(s),
        })
    }
}

/// What a driver delivers: the provider's verified claims, before mapping.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawIdentity {
    pub issuer: String,
    pub subject: String,
    /// the verified claims (never the token itself)
    pub claims: Value,
}

impl RawIdentity {
    /// A claim at a dotted path (`realm_access.roles`).
    pub fn claim(&self, path: &str) -> Option<&Value> {
        claim_path(&self.claims, path)
    }

    /// A time claim (`auth_time`, `iat`, `exp`) as a time.
    pub fn time_claim(&self, name: &str) -> Option<OffsetDateTime> {
        self.claims.get(name).and_then(Value::as_i64).and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
    }
}

/// A value at a dotted path; a key that itself contains dots is reached
/// when the path's rest matches it whole.
pub fn claim_path<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(v);
    }
    if let Some(x) = v.get(path) {
        return Some(x);
    }
    path.match_indices('.').find_map(|(i, _)| v.get(&path[..i]).and_then(|inner| claim_path(inner, &path[i + 1..])))
}

/// What a claim mapper delivers.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappedIdentity {
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,
    pub idp_roles: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn amr_values_normalise() {
        assert_eq!(AuthMethod::from_amr("pwd"), Some(AuthMethod::Password));
        assert_eq!(AuthMethod::from_amr("hwk"), Some(AuthMethod::HardwareKey));
        assert_eq!(AuthMethod::from_amr("mfa"), None);
        assert_eq!(AuthMethod::from_amr("face"), Some(AuthMethod::Unknown("face".into())));
    }

    #[test]
    fn method_serde_round_trip() {
        let m = vec![AuthMethod::PasskeySynced, AuthMethod::Unknown("x-y".into())];
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(s, r#"["passkey-synced","x-y"]"#);
        assert_eq!(serde_json::from_str::<Vec<AuthMethod>>(&s).unwrap(), m);
    }

    #[test]
    fn level_order_and_parse() {
        assert!(AssuranceLevel::Aal3 > AssuranceLevel::Aal2);
        assert_eq!(AssuranceLevel::parse("urn:ao:acr:aal3"), Some(AssuranceLevel::Aal3));
        assert_eq!(AssuranceLevel::parse("AAL2"), Some(AssuranceLevel::Aal2));
        assert_eq!(AssuranceLevel::parse("4"), None);
        assert_eq!(AssuranceLevel::Aal2.urn(), "urn:ao:acr:aal2");
    }

    #[test]
    fn claim_paths() {
        let v = json!({"realm_access": {"roles": ["a"]}, "resource_access": {"ao.fleet": {"roles": ["b"]}}, "x.y": 1});
        assert_eq!(claim_path(&v, "realm_access.roles"), Some(&json!(["a"])));
        assert_eq!(claim_path(&v, "resource_access.ao.fleet.roles"), Some(&json!(["b"])));
        assert_eq!(claim_path(&v, "x.y"), Some(&json!(1)));
        assert_eq!(claim_path(&v, "nope.roles"), None);
    }
}
