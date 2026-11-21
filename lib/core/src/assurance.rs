//! ASSURANCE: the provider's report of authentication strength (`acr`,
//! `amr`) → an AO level.
//!
//! - `acr` goes through the estate's table (a Keycloak LoA, an AO URN, a
//!   provider's context class) — an acr the table does not name counts for
//!   nothing.
//! - `amr` (RFC 8176) names the methods; the methods give a level of their
//!   own: a hardware key or a smart card AAL3; a passkey, a certificate, or
//!   a password with a one-time code AAL2; anything else AAL1 (SMS and
//!   e-mail codes never lift a password).
//! - Both reported: the lower one. Only `acr`: its level, but AAL3 needs
//!   evidence of a phishing-resistant method when the estate demands it
//!   (default) — without `amr` it is capped at AAL2. Neither: AAL1.
//!
//! Unknown or unverifiable → AAL1; never guessed upwards.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::model::{Assurance, AssuranceLevel, AuthMethod, RawAssurance, RawIdentity};
use crate::traits::AssuranceMapper;

/// The estate's assurance table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AssurancePolicy {
    /// acr value → level (Keycloak LoA `"1"`, an AO URN, a SAML class)
    pub acr: BTreeMap<String, AssuranceLevel>,
    /// amr values beyond RFC 8176 → method (a provider's own words)
    pub amr: BTreeMap<String, AuthMethod>,
    /// AAL3 only with a phishing-resistant, hardware-bound method in `amr`
    pub require_phishing_resistant_for_aal3: bool,
    /// the `mfa` marker alone counts as AAL2 (a provider whose `mfa` is
    /// known to exclude SMS and e-mail codes)
    pub mfa_marker_counts: bool,
}

impl Default for AssurancePolicy {
    fn default() -> Self {
        AssurancePolicy { acr: BTreeMap::new(), amr: BTreeMap::new(), require_phishing_resistant_for_aal3: true, mfa_marker_counts: false }
    }
}

impl AssurancePolicy {
    /// The methods the amr values name (the estate's words first).
    pub fn methods(&self, amr: &[String]) -> Vec<AuthMethod> {
        let mut m: Vec<AuthMethod> = amr.iter().filter_map(|v| self.amr.get(v).cloned().or_else(|| AuthMethod::from_amr(v))).collect();
        m.sort();
        m.dedup();
        m
    }
}

/// The level methods prove on their own.
pub fn level_of_methods(methods: &[AuthMethod], mfa_marker: bool) -> AssuranceLevel {
    if methods.iter().any(AuthMethod::hardware_bound) {
        return AssuranceLevel::Aal3;
    }
    if methods.iter().any(|m| matches!(m, AuthMethod::PasskeySynced | AuthMethod::PasskeyDeviceBound | AuthMethod::Certificate)) {
        return AssuranceLevel::Aal2;
    }
    let first = methods.iter().any(|m| matches!(m, AuthMethod::Password | AuthMethod::Kerberos));
    // a push counts only with number matching, which no token reports
    let second = methods.iter().any(|m| matches!(m, AuthMethod::Otp));
    if (first && second) || mfa_marker {
        return AssuranceLevel::Aal2;
    }
    AssuranceLevel::Aal1
}

/// The table mapper (every OIDC driver; a SAML driver fills `acr` from
/// the AuthnContextClassRef).
#[derive(Debug, Default, Clone)]
pub struct TableAssuranceMapper;

impl AssuranceMapper for TableAssuranceMapper {
    fn assess(&self, raw: &RawIdentity, policy: &AssurancePolicy) -> Assurance {
        let acr = raw.claims.get("acr").and_then(Value::as_str).map(str::to_string);
        let amr: Vec<String> = match raw.claims.get("amr") {
            Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            Some(Value::String(s)) => vec![s.clone()],
            _ => Vec::new(),
        };
        let methods = policy.methods(&amr);
        let mfa = policy.mfa_marker_counts && amr.iter().any(|v| v == "mfa");
        let acr_level = acr.as_ref().and_then(|a| policy.acr.get(a).copied());
        let amr_level = (!amr.is_empty()).then(|| level_of_methods(&methods, mfa));
        let mut why = Vec::new();
        if let Some(a) = &acr {
            why.push(match acr_level {
                Some(l) => format!("acr {a} → {l}"),
                None => format!("acr {a} not in the table"),
            });
        }
        if let Some(l) = amr_level {
            why.push(format!("amr {} → {l}", amr.join(" ")));
        }
        let level = match (acr_level, amr_level) {
            (Some(a), Some(m)) => a.min(m),
            (Some(a), None) if a == AssuranceLevel::Aal3 && policy.require_phishing_resistant_for_aal3 => {
                why.push("aal3 needs a phishing-resistant hardware method in amr — capped at aal2".into());
                AssuranceLevel::Aal2
            }
            (Some(a), None) => a,
            (None, Some(m)) => m,
            (None, None) => AssuranceLevel::Aal1,
        };
        if acr_level.is_none() && amr_level.is_none() {
            why.push("nothing the table knows → aal1".into());
        }
        Assurance {
            level,
            methods,
            auth_time: raw.time_claim("auth_time"),
            raw: RawAssurance { acr, amr, authn_context: None, reasoning: why.join("; ") },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn raw(c: Value) -> RawIdentity {
        RawIdentity { issuer: "i".into(), subject: "s".into(), claims: c }
    }

    fn kc() -> AssurancePolicy {
        crate::profile::keycloak().assurance
    }

    #[test]
    fn nothing_reported_is_aal1() {
        let a = TableAssuranceMapper.assess(&raw(json!({})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal1);
        assert_eq!(a.auth_time, None);
    }

    #[test]
    fn an_unknown_acr_is_aal1() {
        let a = TableAssuranceMapper.assess(&raw(json!({"acr": "gold"})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal1);
    }

    #[test]
    fn keycloak_default_acr_1_is_not_guessed_up() {
        let a = TableAssuranceMapper.assess(&raw(json!({"acr": "1"})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal1);
    }

    #[test]
    fn password_and_otp_is_aal2() {
        let a = TableAssuranceMapper.assess(&raw(json!({"amr": ["pwd", "otp"], "auth_time": 1_700_000_000})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal2);
        assert_eq!(a.methods, vec![AuthMethod::Password, AuthMethod::Otp]);
        assert_eq!(a.auth_time.unwrap().unix_timestamp(), 1_700_000_000);
    }

    #[test]
    fn sms_never_lifts_a_password() {
        let a = TableAssuranceMapper.assess(&raw(json!({"amr": ["pwd", "sms"]})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal1);
    }

    #[test]
    fn aal3_acr_without_amr_is_capped() {
        let a = TableAssuranceMapper.assess(&raw(json!({"acr": "urn:ao:acr:aal3"})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal2);
        assert!(a.raw.reasoning.contains("capped"));
    }

    #[test]
    fn aal3_with_a_hardware_key() {
        let a = TableAssuranceMapper.assess(&raw(json!({"acr": "urn:ao:acr:aal3", "amr": ["hwk"]})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal3);
    }

    #[test]
    fn acr_and_amr_disagree_the_lower_wins() {
        let a = TableAssuranceMapper.assess(&raw(json!({"acr": "urn:ao:acr:aal3", "amr": ["pwd"]})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal1);
        let b = TableAssuranceMapper.assess(&raw(json!({"acr": "urn:ao:acr:aal1", "amr": ["hwk"]})), &kc());
        assert_eq!(b.level, AssuranceLevel::Aal1);
    }

    #[test]
    fn a_synced_passkey_is_aal2() {
        let a = TableAssuranceMapper.assess(&raw(json!({"amr": ["swk"]})), &kc());
        assert_eq!(a.level, AssuranceLevel::Aal2);
    }

    #[test]
    fn the_mfa_marker_counts_only_when_the_estate_says() {
        let mut p = kc();
        assert_eq!(TableAssuranceMapper.assess(&raw(json!({"amr": ["mfa"]})), &p).level, AssuranceLevel::Aal1);
        p.mfa_marker_counts = true;
        assert_eq!(TableAssuranceMapper.assess(&raw(json!({"amr": ["mfa"]})), &p).level, AssuranceLevel::Aal2);
    }

    #[test]
    fn the_estates_own_amr_words() {
        let mut p = kc();
        p.amr.insert("fido".into(), AuthMethod::HardwareKey);
        assert_eq!(TableAssuranceMapper.assess(&raw(json!({"amr": ["fido"]})), &p).level, AssuranceLevel::Aal3);
    }
}
