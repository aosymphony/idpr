//! AO'S FOOTPRINT per provider kind: the manifest an app spec renders to —
//! the clients (with their flows and redirect addresses), the roles, the
//! groups, the claim mappers or token settings the mapping needs, the
//! step-up levels — in the provider's own terms. Nothing here talks to a
//! provider: idpr-mgmt reads the provider into the same model (diff) and
//! changes it (apply); the Terraform rendering starts from it too.

use std::collections::BTreeMap;

use crate::manifest::{AoAppSpec, AppClient, ClientKind, ClientSpec, Manifest, MapperSpec, RoleSpec, StepUpLevel};
use crate::model::AssuranceLevel;
use crate::traits::IdpKind;

fn cfg(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn roles(app: &AoAppSpec) -> Vec<RoleSpec> {
    app.roles.iter().map(|(n, d)| RoleSpec { name: n.clone(), description: d.clone() }).collect()
}

fn groups(app: &AoAppSpec) -> Vec<String> {
    [&app.approval_group, &app.platform_admin_group].into_iter().filter(|g| !g.is_empty()).cloned().collect()
}

fn platform_note(app: &AoAppSpec) -> Option<String> {
    (!app.platform_admin_group.is_empty()).then(|| {
        format!(
            "the group {g} holds the platform's administrators: AO maps it to its role ao-platform-admin and audits every login of a member; the realm's own administrators keep its membership (separate admin accounts), AO's sync client is given no right over it",
            g = app.platform_admin_group
        )
    })
}

/// (public, code + PKCE, device, service account) of a client kind.
fn flows(kind: ClientKind) -> (bool, bool, bool, bool) {
    match kind {
        ClientKind::Gui => (false, true, false, false),
        // the command line: the device grant, and code + PKCE to a loopback redirect when it names one
        ClientKind::Cli => (true, false, true, false),
        ClientKind::Service => (false, false, false, true),
    }
}

fn base_client(c: &AppClient) -> ClientSpec {
    let (public, standard, device, service) = flows(c.kind);
    let standard = standard || (c.kind == ClientKind::Cli && !c.redirect_uris.is_empty());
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
        default_scopes: Vec::new(),
        mappers: Vec::new(),
        settings: BTreeMap::new(),
    }
}

/// THE KEYCLOAK MANIFEST of an app spec.
pub fn keycloak_manifest(app: &AoAppSpec) -> Manifest {
    let loa: BTreeMap<String, u8> = [AssuranceLevel::Aal1, AssuranceLevel::Aal2, AssuranceLevel::Aal3].iter().zip(1u8..).map(|(l, n)| (l.urn(), n)).collect();
    let audience = app.audience();
    let clients = app
        .clients
        .iter()
        .map(|c| {
            let mut spec = base_client(c);
            spec.mappers = vec![
                MapperSpec {
                    name: "groups".into(),
                    mapper: "oidc-group-membership-mapper".into(),
                    config: cfg(&[("full.path", "true"), ("id.token.claim", "true"), ("access.token.claim", "true"), ("userinfo.token.claim", "true"), ("claim.name", &app.groups_claim)]),
                },
                MapperSpec { name: "amr".into(), mapper: "oidc-amr-mapper".into(), config: cfg(&[("id.token.claim", "true"), ("access.token.claim", "true")]) },
                // the access token names AO's audience (Keycloak's default is `account`)
                MapperSpec {
                    name: "audience".into(),
                    mapper: "oidc-audience-mapper".into(),
                    config: cfg(&[("included.client.audience", &audience), ("access.token.claim", "true"), ("id.token.claim", "false")]),
                },
            ];
            // acr: the acr claim; basic: sub and auth_time (a browser login's); roles: realm_access, resource_access
            spec.default_scopes = vec!["acr".into(), "basic".into(), "roles".into(), "profile".into(), "email".into()];
            spec
        })
        .collect();
    let mut notes = vec![
        "the browser flow gets one Condition - Level of Authentication per level (max age as required), each with its authenticators".to_string(),
        "the AMR mapper reports nothing until each authenticator execution names its reference value (pwd, otp, hwk, sc) — without amr an aal3 level is held at aal2".into(),
        "auth_time comes from the default scope basic in a browser login; a token of the password grant has none, and fails every maximum authentication age".into(),
        "mode manifest: nothing is changed in the realm by AO; `aoex idpr diff manifest` reports the drift, `aoex idpr apply manifest` changes only what the manifest names".into(),
    ];
    notes.extend(platform_note(app));
    Manifest {
        idp: IdpKind::Keycloak,
        realm: app.realm.clone(),
        realm_attributes: BTreeMap::from([("acr.loa.map".to_string(), serde_json::to_string(&loa).unwrap_or_default())]),
        clients,
        roles: roles(app),
        groups: groups(app),
        step_up: vec![
            StepUpLevel { level: AssuranceLevel::Aal1, acr: AssuranceLevel::Aal1.urn(), loa: Some(1), methods: vec!["password".into()] },
            StepUpLevel { level: AssuranceLevel::Aal2, acr: AssuranceLevel::Aal2.urn(), loa: Some(2), methods: vec!["password + otp".into(), "passkey".into()] },
            StepUpLevel { level: AssuranceLevel::Aal3, acr: AssuranceLevel::Aal3.urn(), loa: Some(3), methods: vec!["webauthn passwordless (an approved hardware key)".into(), "x509 client certificate (smart card)".into()] },
        ],
        notes,
    }
}

/// THE ZITADEL MANIFEST: the project (named by `realm`) with role
/// assertion on, an OIDC app per client (the app's NAME is the manifest's
/// client id — ZITADEL generates the client id itself), JWT access tokens
/// (idpr checks them by the published keys), the project roles. ZITADEL
/// has no groups: people reach AO by project role grants.
pub fn zitadel_manifest(app: &AoAppSpec) -> Manifest {
    let clients = app
        .clients
        .iter()
        .map(|c| {
            let mut spec = base_client(c);
            let (app_type, auth) = match c.kind {
                ClientKind::Gui => ("OIDC_APP_TYPE_WEB", "OIDC_AUTH_METHOD_TYPE_BASIC"),
                ClientKind::Cli => ("OIDC_APP_TYPE_NATIVE", "OIDC_AUTH_METHOD_TYPE_NONE"),
                ClientKind::Service => ("OIDC_APP_TYPE_WEB", "OIDC_AUTH_METHOD_TYPE_BASIC"),
            };
            spec.settings = cfg(&[
                ("app_type", app_type),
                ("auth_method", auth),
                ("access_token_type", "OIDC_TOKEN_TYPE_JWT"),
                ("access_token_role_assertion", "true"),
                ("id_token_role_assertion", "true"),
                ("id_token_userinfo_assertion", "true"),
            ]);
            // a native app's loopback redirect needs the development mode (http)
            if c.kind == ClientKind::Cli && spec.redirect_uris.iter().any(|u| u.starts_with("http://")) {
                spec.settings.insert("dev_mode".into(), "true".into());
            }
            spec
        })
        .collect();
    Manifest {
        idp: IdpKind::Zitadel,
        realm: app.realm.clone(),
        realm_attributes: cfg(&[("project_role_assertion", "true"), ("project_role_check", "false")]),
        clients,
        roles: roles(app),
        groups: Vec::new(),
        step_up: vec![
            StepUpLevel { level: AssuranceLevel::Aal1, acr: AssuranceLevel::Aal1.urn(), loa: None, methods: vec!["password (amr pwd)".into()] },
            StepUpLevel { level: AssuranceLevel::Aal2, acr: AssuranceLevel::Aal2.urn(), loa: None, methods: vec!["password + otp (amr pwd otp mfa)".into(), "passkey (amr user mfa)".into()] },
        ],
        notes: vec![
            "ZITADEL generates each app's client id: the manifest names apps by name; `aoex idpr apply manifest` reports the ids it got".into(),
            "access tokens are JWTs (access_token_type) so AO's services check them by the published keys; their audience holds the project id and the project's client ids".into(),
            "ZITADEL has no groups: people reach AO by a project role grant (ao-admin, ao-operator …), which the role claim carries".into(),
            "ZITADEL answers no acr_values: a step-up asks prompt=login + max_age and checks amr again; no amr word of ZITADEL proves a hardware key, so its logins reach aal2 at most".into(),
            "mode manifest: nothing is changed in the instance by AO".into(),
        ],
    }
}

/// THE ENTRA ID MANIFEST: one app registration per client in the tenant
/// (`realm`), app roles, the groups claim as security groups, v2 access
/// tokens, the optional claim `acrs`, and the authentication contexts the
/// tenant binds to the levels in Conditional Access.
pub fn entra_manifest(app: &AoAppSpec) -> Manifest {
    let clients = app
        .clients
        .iter()
        .map(|c| {
            let mut spec = base_client(c);
            let platform = match c.kind {
                ClientKind::Gui => "web",
                ClientKind::Cli => "public-client (allowPublicClient, device code)",
                ClientKind::Service => "web (client credentials)",
            };
            spec.settings = cfg(&[("platform", platform), ("group_membership_claims", "SecurityGroup"), ("access_token_accepted_version", "2"), ("optional_claims", "acrs groups")]);
            spec
        })
        .collect();
    Manifest {
        idp: IdpKind::Entra,
        realm: app.realm.clone(),
        realm_attributes: BTreeMap::new(),
        clients,
        roles: roles(app),
        groups: groups(app),
        step_up: vec![
            StepUpLevel { level: AssuranceLevel::Aal2, acr: "c2".into(), loa: None, methods: vec!["an authentication context bound to multifactor authentication".into()] },
            StepUpLevel { level: AssuranceLevel::Aal3, acr: "c1".into(), loa: None, methods: vec!["an authentication context bound to the phishing-resistant MFA strength (FIDO2, certificate-based, Windows Hello for Business)".into()] },
        ],
        notes: vec![
            "the tenant creates the authentication contexts (c1, c2) and binds them to authentication strengths in Conditional Access; idpr's assurance table names them (assurance.acr: { c1: aal3, c2: aal2 })".into(),
            "groups arrive as object ids: idpr names them by mapping.group_names, or reads them from Microsoft Graph (an app permission GroupMember.Read.All); a token with more than 200 groups carries only the overage pointer and idpr asks Graph".into(),
            "mode manifest: nothing is changed in the tenant by AO (no apply for Entra ID: AO's app registrations stay the tenant's; the Terraform rendering is for the tenant's team)".into(),
        ],
    }
}

/// THE IDRA MANIFEST (Rauthy's clients, roles and groups): the GUI client
/// confidential with code + PKCE (S256), the command line public with the
/// device grant, the scope `groups` (Rauthy puts `roles` in every token), EdDSA tokens.
pub fn idra_manifest(app: &AoAppSpec) -> Manifest {
    let clients = app
        .clients
        .iter()
        .map(|c| {
            let mut spec = base_client(c);
            let mut flows: Vec<&str> = Vec::new();
            if spec.standard_flow {
                flows.push("authorization_code");
            }
            if spec.device_flow {
                flows.push("urn:ietf:params:oauth:grant-type:device_code");
            }
            if spec.service_account {
                flows.push("client_credentials");
            }
            flows.push("refresh_token");
            spec.default_scopes = vec!["openid".into(), "profile".into(), "email".into(), "groups".into()];
            spec.settings = cfg(&[("flows_enabled", &flows.join(" ")), ("challenges", "S256"), ("access_token_alg", "EdDSA"), ("id_token_alg", "EdDSA")]);
            spec
        })
        .collect();
    Manifest {
        idp: IdpKind::Idra,
        realm: app.realm.clone(),
        realm_attributes: BTreeMap::new(),
        clients,
        roles: roles(app),
        groups: groups(app),
        step_up: vec![
            StepUpLevel { level: AssuranceLevel::Aal1, acr: AssuranceLevel::Aal1.urn(), loa: None, methods: vec!["password".into()] },
            StepUpLevel { level: AssuranceLevel::Aal2, acr: AssuranceLevel::Aal2.urn(), loa: None, methods: vec!["passkey (Rauthy: amr mfa)".into(), "password + otp".into()] },
            StepUpLevel { level: AssuranceLevel::Aal3, acr: AssuranceLevel::Aal3.urn(), loa: None, methods: vec!["an approved hardware key (idra: amr hwk)".into(), "a smart card through FreeIPA (idra: amr kerberos hwk)".into()] },
        ],
        notes: vec![
            "Rauthy upstream reports amr from the account's setup (pwd, otp, mfa) and no acr; idra reports AO's URNs".into(),
            "mode manifest: nothing is changed in idra by AO unless idpr is given an API key of idra (`manage:`), then `diff manifest` and `apply manifest` work over idra's API".into(),
        ],
    }
}

/// THE SAML SERVICE PROVIDER ENTRY for the provider's team: AO's entity id
/// (the client id of the GUI client), its assertion consumer address (the
/// GUI client's first redirect), what it needs (signed assertions, a
/// persistent NameID, the attributes). The SP metadata XML is idpr-saml's.
pub fn saml_manifest(app: &AoAppSpec) -> Manifest {
    let clients = app
        .clients
        .iter()
        .filter(|c| c.kind == ClientKind::Gui)
        .map(|c| ClientSpec {
            client_id: c.client_id.clone(),
            kind: c.kind,
            public: false,
            pkce: false,
            standard_flow: true,
            device_flow: false,
            direct_grants: false,
            service_account: false,
            redirect_uris: c.redirect_uris.clone(),
            backchannel_logout_url: None,
            default_scopes: Vec::new(),
            mappers: Vec::new(),
            settings: cfg(&[
                ("binding", "HTTP-Redirect (request) · HTTP-POST (response)"),
                ("name_id_format", "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"),
                ("signed_assertions", "true"),
                ("attributes", &format!("{} roles email name", app.groups_claim)),
            ]),
        })
        .collect();
    Manifest {
        idp: IdpKind::Saml,
        realm: app.realm.clone(),
        realm_attributes: BTreeMap::new(),
        clients,
        roles: roles(app),
        groups: groups(app),
        step_up: crate::profile::SAML_CLASSES
            .iter()
            .filter(|(c, _)| c.ends_with(":PasswordProtectedTransport") || c.ends_with(":MobileTwoFactorContract") || c.ends_with(":Smartcard"))
            .map(|(c, l)| StepUpLevel { level: *l, acr: c.to_string(), loa: None, methods: vec![c.rsplit(':').next().unwrap_or_default().to_string()] })
            .collect(),
        notes: vec![
            "the assertion is signed by the provider's key (the response may be too); idpr refuses an unsigned assertion and one signed by a key not in its configuration".into(),
            "a step-up is a new AuthnRequest with RequestedAuthnContext (comparison minimum) naming the classes of the level".into(),
            "`aoex idpr render manifest --profile saml --format metadata` writes the SP metadata the provider imports".into(),
        ],
    }
}

/// The manifest of a kind.
pub fn manifest_for(kind: IdpKind, app: &AoAppSpec) -> Manifest {
    match kind {
        IdpKind::Keycloak => keycloak_manifest(app),
        IdpKind::Zitadel => zitadel_manifest(app),
        IdpKind::Entra => entra_manifest(app),
        IdpKind::Idra => idra_manifest(app),
        IdpKind::Saml => saml_manifest(app),
        IdpKind::GenericOidc => {
            let mut m = idra_manifest(app);
            m.idp = IdpKind::GenericOidc;
            m.notes = vec!["a generic provider: register these clients by the provider's own means (RFC 7591 where it offers dynamic registration)".into(), "mode manifest: nothing is changed in the provider by AO".into()];
            m
        }
    }
}

/// THE AO ESTATE'S APP SPEC (realm `ao`, the login client `ao-fleet`, the
/// command line's client when named, the realm roles AO maps, the approval
/// group) — the defaults of the node installation; a caller overrides each
/// part. `cli_client` empty: no command-line client.
pub fn ao_estate_app(realm: &str, client_id: &str, redirect_uris: Vec<String>, cli_client: &str) -> AoAppSpec {
    let mut clients = vec![AppClient { client_id: client_id.to_string(), kind: ClientKind::Gui, redirect_uris, backchannel_logout_url: None }];
    if !cli_client.is_empty() {
        clients.push(AppClient { client_id: cli_client.to_string(), kind: ClientKind::Cli, redirect_uris: vec!["http://127.0.0.1:8975/callback".into()], backchannel_logout_url: None });
    }
    AoAppSpec {
        realm: realm.to_string(),
        clients,
        roles: BTreeMap::from([
            ("ao-admin".to_string(), "AO administrator (AO role admin)".to_string()),
            ("ao-operator".to_string(), "AO operator (AO role operator)".to_string()),
            ("ao-approver".to_string(), "AO approver, four eyes (AO role approver)".to_string()),
            ("ao-viewer".to_string(), "AO viewer (AO role viewer)".to_string()),
        ]),
        groups_claim: "groups".into(),
        approval_group: "ao-users".into(),
        platform_admin_group: "ao-platform-admin".into(),
        audience: client_id.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::drift;

    fn app() -> AoAppSpec {
        ao_estate_app("ao", "ao-fleet", vec!["https://ao.aomation.net/*".into()], "")
    }

    #[test]
    fn the_estate_manifest() {
        let m = keycloak_manifest(&app());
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
        let mut a = app();
        a.platform_admin_group.clear();
        let bare = keycloak_manifest(&a);
        assert_eq!(bare.groups, vec!["ao-users".to_string()]);
        assert!(!bare.notes.iter().any(|n| n.contains("platform")));
        // the same spec, the same hash
        assert_eq!(m.hash().unwrap(), keycloak_manifest(&app()).hash().unwrap());
    }

    #[test]
    fn the_command_line_client_takes_the_device_grant_and_aos_audience() {
        let a = ao_estate_app("ao", "ao-fleet", vec![], "ao-cli");
        let m = keycloak_manifest(&a);
        let cli = m.clients.iter().find(|c| c.client_id == "ao-cli").unwrap();
        assert!(cli.public && cli.device_flow && cli.pkce && !cli.direct_grants);
        let aud = cli.mappers.iter().find(|x| x.name == "audience").unwrap();
        assert_eq!(aud.config["included.client.audience"], "ao-fleet");
        let z = zitadel_manifest(&a);
        let zc = z.clients.iter().find(|c| c.client_id == "ao-cli").unwrap();
        assert_eq!(zc.settings["auth_method"], "OIDC_AUTH_METHOD_TYPE_NONE");
        assert_eq!(zc.settings["dev_mode"], "true");
        assert!(z.groups.is_empty() && z.notes.iter().any(|n| n.contains("no groups")));
        let i = idra_manifest(&a);
        assert!(i.clients[1].settings["flows_enabled"].contains("device_code"));
    }

    #[test]
    fn every_kind_renders() {
        for k in IdpKind::ALL {
            let m = manifest_for(k, &ao_estate_app("ao", "ao-fleet", vec!["https://x/cb".into()], "ao-cli"));
            assert_eq!(m.idp, k);
            assert!(!m.clients.is_empty(), "{k:?}");
            assert!(m.to_yaml().unwrap().contains("ao-fleet"));
        }
    }

    #[test]
    fn drift_of_a_manifest_with_itself_is_none_and_names_each_difference() {
        let want = keycloak_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://x/cb".into()], "ao-cli"));
        assert!(drift(&want, &want).is_empty());
        let mut have = want.clone();
        have.realm_attributes.clear();
        have.roles.retain(|r| r.name != "ao-viewer");
        have.groups.clear();
        have.clients[0].redirect_uris = vec!["https://evil/cb".into()];
        have.clients[0].mappers.retain(|m| m.name != "amr");
        have.clients[0].mappers[0].config.insert("full.path".into(), "false".into());
        have.clients.retain(|c| c.client_id != "ao-cli");
        // more in the provider than AO names: not AO's, never reported
        have.roles.push(RoleSpec { name: "offline_access".into(), description: String::new() });
        let d = drift(&want, &have);
        let paths: Vec<&str> = d.items.iter().map(|i| i.path.as_str()).collect();
        for p in ["realm.acr.loa.map", "roles.ao-viewer", "groups.ao-users", "groups.ao-platform-admin", "clients.ao-fleet.redirect_uris", "clients.ao-fleet.mappers.amr", "clients.ao-fleet.mappers.groups.config.full.path", "clients.ao-cli"] {
            assert!(paths.contains(&p), "{p} not in {paths:?}");
        }
        assert!(!paths.iter().any(|p| p.contains("offline_access")));
    }
}
