//! THE DRIVER PROFILES: per provider kind, where the claims are, what its
//! acr/amr words mean, how it is asked for more, and how far idpr manages
//! AO's footprint in it. Every kind idpr knows has its profile; an estate
//! overrides the mapping and the assurance table in idpr's configuration.
//!
//! | kind | groups | roles | strength | step-up | footprint |
//! |---|---|---|---|---|---|
//! | keycloak | `groups` (full paths, `/` cut) | `realm_access.roles`, `resource_access.<client>.roles` | acr = level of authentication (`acr.loa.map` names AO's URNs), amr by the AMR mapper | `acr_values` + `max_age` | manifest, Terraform, diff, apply |
//! | zitadel | — (ZITADEL has project roles, no groups) | `urn:zitadel:iam:org:project:roles` (the keys) | amr `pwd`/`password`, `otp`, `user` (a passkey or U2F: user presence), `mfa` | `prompt=login` + `max_age`, amr checked again | manifest, Terraform, diff, apply |
//! | entra | `groups` (object ids → names by the estate's map, overage through Microsoft Graph) | `roles` (app roles) | `acrs` (authentication contexts the login satisfied) through the estate's table, amr `pwd` `mfa` `rsa` `fido` `wia` | a `claims` request for the context | manifest |
//! | idra | `groups` | `roles` | acr `urn:ao:acr:aalN` (idra), amr RFC 8176; Rauthy upstream's `mfa` (a WebAuthn passkey) | `acr_values` + `max_age` | manifest, diff, apply |
//! | generic-oidc | `groups` | — | the AO URNs only, amr RFC 8176 | `prompt=login` + `max_age` | manifest |
//! | saml | attribute `groups` | attribute `roles` | `AuthnContextClassRef` through the table | `RequestedAuthnContext` (minimum) | SP metadata |

use std::collections::BTreeMap;

use serde::Serialize;

use crate::assurance::AssurancePolicy;
use crate::mapping::MappingProfile;
use crate::model::{AssuranceLevel, AuthMethod};
use crate::policy::Requirement;
use crate::traits::{IdpKind, StepUpMethod};

pub use crate::footprint::{ao_estate_app, entra_manifest, idra_manifest, keycloak_manifest, manifest_for, saml_manifest, zitadel_manifest};

/// A driver profile.
#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    pub kind: IdpKind,
    /// built in this release (every listed kind is)
    pub built: bool,
    /// what the profile holds
    pub status: &'static str,
    /// how far idpr manages AO's footprint in the provider
    pub footprint: &'static str,
    pub mapping: MappingProfile,
    pub assurance: AssurancePolicy,
    pub step_up: StepUpMethod,
}

fn urns() -> BTreeMap<String, AssuranceLevel> {
    [AssuranceLevel::Aal1, AssuranceLevel::Aal2, AssuranceLevel::Aal3].into_iter().map(|l| (l.urn(), l)).collect()
}

/// KEYCLOAK: groups from `groups` (the group-membership mapper, full paths:
/// the leading `/` cut), roles from `realm_access.roles` and the client's
/// `resource_access.<client>.roles`; acr = the level of authentication of
/// the flow — the manifest names the levels by AO's URNs
/// (`acr.loa.map`), so a token says `urn:ao:acr:aal2`; Keycloak's own
/// `0` (a session cookie) and `1` (a flow without levels) are AAL1;
/// amr from the AMR mapper (RFC 8176 words).
pub fn keycloak() -> Profile {
    let mut acr = urns();
    acr.insert("0".into(), AssuranceLevel::Aal1);
    acr.insert("1".into(), AssuranceLevel::Aal1);
    Profile {
        kind: IdpKind::Keycloak,
        built: true,
        status: "mapping, assurance table, step-up by acr_values, login (code + PKCE, device), manifest",
        footprint: "manifest (yaml, terraform), diff, apply (Admin REST)",
        mapping: MappingProfile {
            groups_path: Some("groups".into()),
            roles_paths: vec!["realm_access.roles".into(), "resource_access.<client>.roles".into()],
            group_filter: None,
            strip_prefix: Some("/".into()),
            username_path: "preferred_username".into(),
            email_path: Some("email".into()),
            display_name_path: Some("name".into()),
            group_names: BTreeMap::new(),
        },
        assurance: AssurancePolicy { acr, ..Default::default() },
        step_up: StepUpMethod::AcrValues,
    }
}

/// ZITADEL: no groups (project roles instead); roles from the project role
/// claim `urn:zitadel:iam:org:project:roles` (an object keyed by the role)
/// and the project-specific `urn:zitadel:iam:org:project:<id>:roles`; amr
/// `pwd` (and the older `password`), `otp`, `user` (user presence: a
/// passkey or U2F — phishing-resistant, not provably hardware) and `mfa`;
/// ZITADEL does not answer `acr_values`, so the step-up asks
/// `prompt=login` + `max_age` and checks amr again.
pub fn zitadel() -> Profile {
    Profile {
        kind: IdpKind::Zitadel,
        built: true,
        status: "mapping (project role claims), assurance by amr, step-up by prompt=login + max_age, login (code + PKCE, device), manifest",
        footprint: "manifest (yaml, terraform), diff, apply (Management API)",
        mapping: MappingProfile {
            groups_path: None,
            roles_paths: vec!["urn:zitadel:iam:org:project:roles".into(), "urn:zitadel:iam:org:project:<project>:roles".into()],
            username_path: "preferred_username".into(),
            ..Default::default()
        },
        assurance: AssurancePolicy {
            acr: urns(),
            amr: BTreeMap::from([("password".to_string(), AuthMethod::Password), ("user".to_string(), AuthMethod::PasskeySynced)]),
            mfa_marker_counts: false,
            ..Default::default()
        },
        step_up: StepUpMethod::PromptLogin,
    }
}

/// MICROSOFT ENTRA ID (v2 endpoints, `https://login.microsoftonline.com/<tenant>/v2.0`):
/// groups from `groups` as object ids — named by the estate's
/// `mapping.group_names` (or Microsoft Graph), fetched through Graph when
/// the token carries only the overage pointer (`_claim_names.groups`,
/// `hasgroups`); roles from `roles` (app roles); strength from `acrs`, the
/// authentication contexts the login satisfied, through the estate's
/// table (none by default: the tenant binds its contexts to strengths in
/// Conditional Access), and amr (`pwd`, `mfa`, `rsa` — a certificate or
/// Windows Hello, `fido`, `wia`). AAL3 needs a context that confirms it;
/// `mfa` is AAL2 (Entra's MFA never counts SMS as phishing-resistant, and
/// AO's rule caps it at AAL2 anyway).
pub fn entra() -> Profile {
    Profile {
        kind: IdpKind::Entra,
        built: true,
        status: "mapping (object ids → names, group overage through Microsoft Graph), assurance by acrs + amr, step-up by a claims request, login (code + PKCE, device), manifest",
        footprint: "manifest (yaml, terraform)",
        mapping: MappingProfile { groups_path: Some("groups".into()), roles_paths: vec!["roles".into()], username_path: "preferred_username".into(), ..Default::default() },
        assurance: AssurancePolicy {
            acr: urns(),
            amr: BTreeMap::from([
                ("rsa".to_string(), AuthMethod::Certificate),
                ("fido".to_string(), AuthMethod::HardwareKey),
                ("ngcmfa".to_string(), AuthMethod::PasskeyDeviceBound),
            ]),
            mfa_marker_counts: true,
            acr_claims: vec!["acrs".into(), "acr".into()],
            aal3_needs_acr: true,
            ..Default::default()
        },
        step_up: StepUpMethod::ClaimsRequest,
    }
}

/// IDRA (AO's identity provider, a fork of Rauthy): groups from `groups`,
/// roles from `roles`; acr `urn:ao:acr:aalN` as idra reports it, amr by
/// RFC 8176 (`hwk`, `user`, `kerberos` from idra); Rauthy upstream reports
/// `mfa` for an account with a WebAuthn passkey (counted AAL2: a passkey is
/// phishing-resistant, not provably hardware), `otp` without naming the
/// first factor (AAL1 — never guessed up), `pwd` otherwise.
pub fn idra() -> Profile {
    Profile {
        kind: IdpKind::Idra,
        built: true,
        status: "mapping, assurance (idra URNs, Rauthy's amr words), step-up by acr_values, login (code + PKCE, device), manifest",
        footprint: "manifest (yaml), diff, apply (idra API)",
        mapping: MappingProfile { groups_path: Some("groups".into()), roles_paths: vec!["roles".into()], username_path: "preferred_username".into(), ..Default::default() },
        assurance: AssurancePolicy { acr: urns(), amr: BTreeMap::from([("kerberos".to_string(), AuthMethod::Kerberos)]), mfa_marker_counts: true, ..Default::default() },
        step_up: StepUpMethod::AcrValues,
    }
}

/// A GENERIC OpenID Connect provider: the mapping and the assurance table
/// come from the estate's configuration; by default `groups`, AO's URNs as
/// acr and RFC 8176 amr — anything else AAL1.
pub fn generic_oidc() -> Profile {
    Profile {
        kind: IdpKind::GenericOidc,
        built: true,
        status: "mapping and assurance from the estate's configuration (defaults: groups, AO URNs, RFC 8176), step-up by prompt=login + max_age, login (code + PKCE, device)",
        footprint: "manifest (yaml)",
        mapping: MappingProfile::default(),
        assurance: AssurancePolicy { acr: urns(), ..Default::default() },
        step_up: StepUpMethod::PromptLogin,
    }
}

/// The SAML 2.0 authentication context classes and their levels.
pub const SAML_CLASSES: &[(&str, AssuranceLevel)] = &[
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:Password", AssuranceLevel::Aal1),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport", AssuranceLevel::Aal1),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:unspecified", AssuranceLevel::Aal1),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos", AssuranceLevel::Aal1),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:TimeSyncToken", AssuranceLevel::Aal2),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:MobileTwoFactorContract", AssuranceLevel::Aal2),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:TLSClient", AssuranceLevel::Aal2),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:X509", AssuranceLevel::Aal3),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard", AssuranceLevel::Aal3),
    ("urn:oasis:names:tc:SAML:2.0:ac:classes:SmartcardPKI", AssuranceLevel::Aal3),
];

/// A SAML 2.0 identity provider (AO is the service provider): the account
/// from the NameID (or an attribute), groups and roles from attributes;
/// strength from the assertion's `AuthnContextClassRef` through the table —
/// a class names the method itself, so a hardware class (X509, Smartcard)
/// is AAL3 without an amr; `PasswordProtectedTransport` is AAL1. The
/// step-up is a new AuthnRequest with `RequestedAuthnContext` (minimum).
pub fn saml() -> Profile {
    let mut acr = urns();
    acr.extend(SAML_CLASSES.iter().map(|(c, l)| (c.to_string(), *l)));
    Profile {
        kind: IdpKind::Saml,
        built: true,
        status: "service provider: AuthnRequest (redirect binding), signed responses and assertions checked against the provider's certificate, attributes → principal, AuthnContextClassRef → level, step-up by RequestedAuthnContext",
        footprint: "SP metadata (xml), manifest (yaml)",
        mapping: MappingProfile {
            groups_path: Some("groups".into()),
            roles_paths: vec!["roles".into()],
            username_path: "name_id".into(),
            email_path: Some("email".into()),
            display_name_path: Some("name".into()),
            ..Default::default()
        },
        assurance: AssurancePolicy { acr, require_phishing_resistant_for_aal3: false, ..Default::default() },
        step_up: StepUpMethod::RequestedAuthnContext,
    }
}

/// Every profile, Keycloak first.
pub fn all() -> Vec<Profile> {
    vec![keycloak(), idra(), entra(), zitadel(), generic_oidc(), saml()]
}

/// A profile by its kind's name.
/// (`iris`, idra's name until v1.1.47, is read as `idra` for one release.)
pub fn by_name(name: &str) -> Option<Profile> {
    IdpKind::parse(name).map(of)
}

/// The profile of a kind.
pub fn of(kind: IdpKind) -> Profile {
    match kind {
        IdpKind::Keycloak => keycloak(),
        IdpKind::Idra => idra(),
        IdpKind::Entra => entra(),
        IdpKind::Zitadel => zitadel(),
        IdpKind::GenericOidc => generic_oidc(),
        IdpKind::Saml => saml(),
    }
}

/// The parameters a login's start carries to meet a requirement — in the
/// provider's own words (its table's acr for the level).
pub fn step_up_params(p: &Profile, req: &Requirement) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match p.step_up {
        StepUpMethod::AcrValues => out.push(("acr_values".to_string(), p.assurance.acr_for(req.min))),
        StepUpMethod::PromptLogin => out.push(("prompt".to_string(), "login".to_string())),
        // Entra ID: the authentication context the tenant bound to the level
        StepUpMethod::ClaimsRequest => out.push(("claims".to_string(), claims_request(&p.assurance.acr_for(req.min)))),
        // SAML: the AuthnRequest carries it (idpr-saml)
        StepUpMethod::RequestedAuthnContext => {}
    }
    if let Some(d) = req.max_age {
        out.push(("max_age".to_string(), d.as_secs().to_string()));
    }
    out
}

/// An OpenID Connect claims request (§5.5) asking for an authentication
/// context in the ID token and the access token (Entra ID's step-up).
pub fn claims_request(context: &str) -> String {
    let want = serde_json::json!({"acrs": {"essential": true, "value": context}});
    serde_json::json!({"id_token": want, "access_token": want}).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::assurance::TableAssuranceMapper;
    use crate::model::RawIdentity;
    use crate::traits::AssuranceMapper;
    use serde_json::json;
    use std::time::Duration;

    fn assess(p: &Profile, c: serde_json::Value) -> AssuranceLevel {
        TableAssuranceMapper.assess(&RawIdentity { issuer: "i".into(), subject: "s".into(), claims: c }, &p.assurance).level
    }

    #[test]
    fn every_profile_is_built() {
        let all = all();
        assert_eq!(all.len(), IdpKind::ALL.len());
        assert!(all[0].kind == IdpKind::Keycloak);
        assert!(all.iter().all(|p| p.built && !p.status.is_empty()));
        assert!(by_name("keycloak").is_some() && by_name("okta").is_none());
        for k in IdpKind::ALL {
            assert_eq!(of(k).kind, k);
        }
    }

    #[test]
    fn keycloak_step_up() {
        let p = keycloak();
        let r = Requirement { min: AssuranceLevel::Aal3, max_age: Some(Duration::from_secs(300)) };
        assert_eq!(step_up_params(&p, &r), vec![("acr_values".into(), "urn:ao:acr:aal3".into()), ("max_age".into(), "300".into())]);
    }

    #[test]
    fn zitadel_words() {
        let z = zitadel();
        assert_eq!(assess(&z, json!({"amr": ["password"]})), AssuranceLevel::Aal1);
        assert_eq!(assess(&z, json!({"amr": ["pwd", "otp", "mfa"]})), AssuranceLevel::Aal2);
        assert_eq!(assess(&z, json!({"amr": ["user", "mfa"]})), AssuranceLevel::Aal2);
        // the mfa marker alone names no method
        assert_eq!(assess(&z, json!({"amr": ["mfa"]})), AssuranceLevel::Aal1);
        let r = Requirement { min: AssuranceLevel::Aal2, max_age: Some(Duration::from_secs(600)) };
        assert_eq!(step_up_params(&z, &r), vec![("prompt".into(), "login".into()), ("max_age".into(), "600".into())]);
    }

    #[test]
    fn entra_step_up_is_a_claims_request() {
        let mut e = entra();
        e.assurance.acr.insert("c1".into(), AssuranceLevel::Aal3);
        let r = Requirement { min: AssuranceLevel::Aal3, max_age: None };
        let p = step_up_params(&e, &r);
        assert_eq!(p[0].0, "claims");
        let v: serde_json::Value = serde_json::from_str(&p[0].1).unwrap();
        assert_eq!(v["id_token"]["acrs"]["value"], "urn:ao:acr:aal3");
        // a tenant that names its own context: without an AO URN for aal3 the context is asked for
        e.assurance.acr.remove("urn:ao:acr:aal3");
        let v: serde_json::Value = serde_json::from_str(&step_up_params(&e, &r)[0].1).unwrap();
        assert_eq!(v["access_token"]["acrs"]["value"], "c1");
        assert_eq!(assess(&e, json!({"amr": ["pwd", "mfa"]})), AssuranceLevel::Aal2);
        assert_eq!(assess(&e, json!({"amr": ["fido"]})), AssuranceLevel::Aal2);
        assert_eq!(assess(&e, json!({"amr": ["fido"], "acrs": ["c1"]})), AssuranceLevel::Aal3);
    }

    #[test]
    fn the_old_name_of_idra_is_still_read() {
        assert_eq!(by_name("iris").map(|p| p.kind), Some(IdpKind::Idra));
        assert_eq!(by_name("idra").map(|p| p.kind), Some(IdpKind::Idra));
        assert!(by_name("nope").is_none());
    }

    #[test]
    fn idra_and_rauthy_words() {
        let i = idra();
        assert_eq!(assess(&i, json!({"amr": ["pwd"]})), AssuranceLevel::Aal1);
        assert_eq!(assess(&i, json!({"amr": ["mfa"]})), AssuranceLevel::Aal2);
        assert_eq!(assess(&i, json!({"amr": ["otp"]})), AssuranceLevel::Aal1);
        assert_eq!(assess(&i, json!({"acr": "urn:ao:acr:aal3", "amr": ["hwk", "user"]})), AssuranceLevel::Aal3);
        assert_eq!(assess(&i, json!({"amr": ["kerberos", "hwk"]})), AssuranceLevel::Aal3);
    }

    #[test]
    fn saml_classes() {
        let s = saml();
        assert_eq!(assess(&s, json!({"acr": "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"})), AssuranceLevel::Aal1);
        assert_eq!(assess(&s, json!({"acr": "urn:oasis:names:tc:SAML:2.0:ac:classes:Smartcard"})), AssuranceLevel::Aal3);
        assert_eq!(assess(&s, json!({"acr": "urn:example:gold"})), AssuranceLevel::Aal1);
        assert_eq!(step_up_params(&s, &Requirement::min(AssuranceLevel::Aal2)), Vec::<(String, String)>::new());
    }

    #[test]
    fn generic_defaults() {
        let g = generic_oidc();
        assert_eq!(assess(&g, json!({"acr": "silver"})), AssuranceLevel::Aal1);
        assert_eq!(assess(&g, json!({"amr": ["pwd", "otp"]})), AssuranceLevel::Aal2);
    }
}
