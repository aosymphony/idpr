//! THE DRIVER PROFILES: per provider kind, where the claims are, what its
//! acr/amr words mean, how it is asked for more, and the manifest of AO's
//! footprint in it. Keycloak is built (the estate runs it, realm `ao`);
//! the others are listed with the phase that builds them.

use std::collections::BTreeMap;

use serde::Serialize;

use crate::assurance::AssurancePolicy;
use crate::manifest::{AoAppSpec, ClientKind, ClientSpec, Manifest, MapperSpec, RoleSpec, StepUpLevel};
use crate::mapping::MappingProfile;
use crate::model::AssuranceLevel;
use crate::policy::Requirement;
use crate::traits::{IdpKind, StepUpMethod};

/// A driver profile.
#[derive(Debug, Clone, Serialize)]
pub struct Profile {
    pub kind: IdpKind,
    /// built in this release
    pub built: bool,
    /// the phase that builds it (not built) or what it holds (built)
    pub status: &'static str,
    pub mapping: MappingProfile,
    pub assurance: AssurancePolicy,
    pub step_up: StepUpMethod,
}

/// KEYCLOAK: groups from `groups` (the group-membership mapper, full paths:
/// the leading `/` cut), roles from `realm_access.roles` and the client's
/// `resource_access.<client>.roles`; acr = the level of authentication of
/// the flow — the manifest names the levels by AO's URNs
/// (`acr.loa.map`), so a token says `urn:ao:acr:aal2`; Keycloak's own
/// `0` (a session cookie) and `1` (a flow without levels) are AAL1;
/// amr from the AMR mapper (RFC 8176 words).
pub fn keycloak() -> Profile {
    let mut acr = BTreeMap::from([("0".to_string(), AssuranceLevel::Aal1), ("1".to_string(), AssuranceLevel::Aal1)]);
    for l in [AssuranceLevel::Aal1, AssuranceLevel::Aal2, AssuranceLevel::Aal3] {
        acr.insert(l.urn(), l);
    }
    Profile {
        kind: IdpKind::Keycloak,
        built: true,
        status: "mapping, assurance table, step-up parameters, manifest (yaml)",
        mapping: MappingProfile {
            groups_path: Some("groups".into()),
            roles_paths: vec!["realm_access.roles".into(), "resource_access.<client>.roles".into()],
            group_filter: None,
            strip_prefix: Some("/".into()),
            username_path: "preferred_username".into(),
            email_path: Some("email".into()),
            display_name_path: Some("name".into()),
        },
        assurance: AssurancePolicy { acr, ..Default::default() },
        step_up: StepUpMethod::AcrValues,
    }
}

fn not_built(kind: IdpKind, phase: &'static str, step_up: StepUpMethod) -> Profile {
    Profile { kind, built: false, status: phase, mapping: MappingProfile::default(), assurance: AssurancePolicy::default(), step_up }
}

/// Every profile, Keycloak first.
pub fn all() -> Vec<Profile> {
    vec![
        keycloak(),
        not_built(IdpKind::Iris, "phase 1 (against iris, or Rauthy upstream until iris phase 1)", StepUpMethod::AcrValues),
        not_built(IdpKind::Entra, "phase 1 (group overage via Microsoft Graph, authentication contexts)", StepUpMethod::ClaimsRequest),
        not_built(IdpKind::Zitadel, "phase 3", StepUpMethod::PromptLogin),
        not_built(IdpKind::GenericOidc, "phase 3 (mapping fully from the estate's configuration)", StepUpMethod::PromptLogin),
        not_built(IdpKind::Saml, "phase 3 (SAML service provider)", StepUpMethod::RequestedAuthnContext),
    ]
}

/// A profile by its kind's name.
pub fn by_name(name: &str) -> Option<Profile> {
    all().into_iter().find(|p| p.kind.as_str() == name)
}

/// The parameters a login's start carries to meet a requirement.
pub fn step_up_params(p: &Profile, req: &Requirement) -> Vec<(String, String)> {
    let mut out = Vec::new();
    match p.step_up {
        StepUpMethod::AcrValues => out.push(("acr_values".to_string(), req.min.urn())),
        StepUpMethod::PromptLogin => out.push(("prompt".to_string(), "login".to_string())),
        StepUpMethod::ClaimsRequest | StepUpMethod::RequestedAuthnContext => {}
    }
    if let Some(d) = req.max_age {
        out.push(("max_age".to_string(), d.as_secs().to_string()));
    }
    out
}

fn cfg(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

/// THE KEYCLOAK MANIFEST of an app spec.
pub fn keycloak_manifest(app: &AoAppSpec) -> Manifest {
    let loa: BTreeMap<String, u8> = [AssuranceLevel::Aal1, AssuranceLevel::Aal2, AssuranceLevel::Aal3].iter().zip(1u8..).map(|(l, n)| (l.urn(), n)).collect();
    let clients = app
        .clients
        .iter()
        .map(|c| {
            let mut mappers = vec![
                MapperSpec {
                    name: "groups".into(),
                    mapper: "oidc-group-membership-mapper".into(),
                    config: cfg(&[("full.path", "true"), ("id.token.claim", "true"), ("access.token.claim", "true"), ("userinfo.token.claim", "true"), ("claim.name", &app.groups_claim)]),
                },
                MapperSpec { name: "amr".into(), mapper: "oidc-amr-mapper".into(), config: cfg(&[("id.token.claim", "true"), ("access.token.claim", "true")]) },
            ];
            // the access token names this client as its audience (Keycloak's default is `account`)
            mappers.push(MapperSpec {
                name: "audience".into(),
                mapper: "oidc-audience-mapper".into(),
                config: cfg(&[("included.client.audience", &c.client_id), ("access.token.claim", "true"), ("id.token.claim", "false")]),
            });
            let (public, standard, device, service) = match c.kind {
                ClientKind::Gui => (false, true, false, false),
                ClientKind::Cli => (true, false, true, false),
                ClientKind::Service => (false, false, false, true),
            };
            ClientSpec {
                client_id: c.client_id.clone(),
                kind: c.kind,
                public,
                pkce: standard,
                standard_flow: standard,
                device_flow: device,
                direct_grants: false,
                service_account: service,
                redirect_uris: c.redirect_uris.clone(),
                backchannel_logout_url: c.backchannel_logout_url.clone(),
                // acr: the acr claim; basic: sub and auth_time (a browser login's); roles: realm_access, resource_access
                default_scopes: vec!["acr".into(), "basic".into(), "roles".into(), "profile".into(), "email".into()],
                mappers,
            }
        })
        .collect();
    Manifest {
        idp: IdpKind::Keycloak,
        realm: app.realm.clone(),
        realm_attributes: BTreeMap::from([("acr.loa.map".to_string(), serde_json::to_string(&loa).unwrap_or_default())]),
        clients,
        roles: app.roles.iter().map(|(n, d)| RoleSpec { name: n.clone(), description: d.clone() }).collect(),
        groups: [&app.approval_group, &app.platform_admin_group].into_iter().filter(|g| !g.is_empty()).cloned().collect(),
        step_up: vec![
            StepUpLevel { level: AssuranceLevel::Aal1, acr: AssuranceLevel::Aal1.urn(), loa: Some(1), methods: vec!["password".into()] },
            StepUpLevel { level: AssuranceLevel::Aal2, acr: AssuranceLevel::Aal2.urn(), loa: Some(2), methods: vec!["password + otp".into(), "passkey".into()] },
            StepUpLevel { level: AssuranceLevel::Aal3, acr: AssuranceLevel::Aal3.urn(), loa: Some(3), methods: vec!["webauthn passwordless (an approved hardware key)".into(), "x509 client certificate (smart card)".into()] },
        ],
        notes: vec![
            "the browser flow gets one Condition - Level of Authentication per level (max age as required), each with its authenticators".into(),
            "the AMR mapper reports nothing until each authenticator execution names its reference value (pwd, otp, hwk, sc) — without amr an aal3 level is held at aal2".into(),
            "auth_time comes from the default scope basic in a browser login; a token of the password grant has none, and fails every maximum authentication age".into(),
            "mode manifest: nothing is changed in the realm by AO".into(),
        ]
        .into_iter()
        .chain((!app.platform_admin_group.is_empty()).then(|| {
            format!(
                "the group {g} holds the platform's administrators: AO maps it to its role ao-platform-admin and audits every login of a member; the realm's own administrators keep its membership (separate admin accounts), AO's sync client is given no right over it",
                g = app.platform_admin_group
            )
        }))
        .collect(),
    }
}

/// THE AO ESTATE'S APP SPEC (realm `ao`, the login client `ao-fleet`, the
/// realm roles AO maps, the approval group) — the defaults of the node
/// installation; a caller overrides each part.
pub fn ao_estate_app(realm: &str, client_id: &str, redirect_uris: Vec<String>) -> AoAppSpec {
    AoAppSpec {
        realm: realm.to_string(),
        clients: vec![crate::manifest::AppClient { client_id: client_id.to_string(), kind: ClientKind::Gui, redirect_uris, backchannel_logout_url: None }],
        roles: BTreeMap::from([
            ("ao-admin".to_string(), "AO administrator (AO role admin)".to_string()),
            ("ao-operator".to_string(), "AO operator (AO role operator)".to_string()),
            ("ao-approver".to_string(), "AO approver, four eyes (AO role approver)".to_string()),
            ("ao-viewer".to_string(), "AO viewer (AO role viewer)".to_string()),
        ]),
        groups_claim: "groups".into(),
        approval_group: "ao-users".into(),
        platform_admin_group: "ao-platform-admin".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn keycloak_is_built_the_rest_say_their_phase() {
        let all = all();
        assert!(all[0].built && all[0].kind == IdpKind::Keycloak);
        assert!(all[1..].iter().all(|p| !p.built && p.status.starts_with("phase")));
        assert!(by_name("keycloak").is_some() && by_name("okta").is_none());
    }

    #[test]
    fn keycloak_step_up() {
        let p = keycloak();
        let r = Requirement { min: AssuranceLevel::Aal3, max_age: Some(Duration::from_secs(300)) };
        assert_eq!(step_up_params(&p, &r), vec![("acr_values".into(), "urn:ao:acr:aal3".into()), ("max_age".into(), "300".into())]);
    }

    #[test]
    fn the_estate_manifest() {
        let m = keycloak_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://ao.aomation.net/*".into()]));
        let y = m.to_yaml().unwrap();
        assert!(y.contains("realm: ao"));
        assert!(y.contains("oidc-group-membership-mapper"));
        assert!(y.contains("included.client.audience: ao-fleet"));
        assert!(m.realm_attributes["acr.loa.map"].contains("\"urn:ao:acr:aal3\":3"));
        assert_eq!(m.roles.len(), 4);
        // the people AO admits, and the platform's administrators
        assert_eq!(m.groups, vec!["ao-users".to_string(), "ao-platform-admin".to_string()]);
        assert!(y.contains("- ao-platform-admin") && m.notes.iter().any(|n| n.contains("the group ao-platform-admin holds the platform's administrators")));
        assert_eq!(m.hash().unwrap().len(), 64);
        // an app without the group names none
        let mut app = ao_estate_app("ao", "ao-fleet", vec![]);
        app.platform_admin_group.clear();
        let bare = keycloak_manifest(&app);
        assert_eq!(bare.groups, vec!["ao-users".to_string()]);
        assert!(!bare.notes.iter().any(|n| n.contains("platform")));
        // the same spec, the same hash
        assert_eq!(m.hash().unwrap(), keycloak_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://ao.aomation.net/*".into()])).hash().unwrap());
    }
}
