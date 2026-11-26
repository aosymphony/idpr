//! THE TERRAFORM RENDERING of a manifest, for a team that manages its
//! identity provider with Terraform or OpenTofu:
//!
//! - Keycloak: provider `keycloak/keycloak` — `keycloak_openid_client`
//!   per client (access type, flows, PKCE, the device grant, redirects),
//!   its default scopes, the protocol mappers (group membership, audience,
//!   amr as a generic mapper), `keycloak_role`, `keycloak_group`; the
//!   realm is a data source (AO's footprint never owns the realm), so the
//!   realm attribute `acr.loa.map` is named in a comment for the realm's
//!   owner (or set by `aoex idnt apply manifest`).
//! - ZITADEL: provider `zitadel/zitadel` — `zitadel_project` (role
//!   assertion), `zitadel_project_role`, `zitadel_application_oidc` per
//!   client.
//!
//! The provider's connection is left to variables (`keycloak_url`, …) the
//! team fills; no secret is ever rendered.

use idnt_core::manifest::Manifest;
use idnt_core::traits::IdpKind;
use idnt_core::{IdntError, Result};

/// A Terraform identifier from a name (`ao-fleet` → `ao_fleet`).
pub fn ident(name: &str) -> String {
    let mut s: String = name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect();
    if s.chars().next().is_none_or(|c| c.is_ascii_digit()) {
        s.insert(0, '_');
    }
    s
}

/// A string literal in HCL (`${` and `%{` escaped: no interpolation).
pub fn lit(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            c => o.push(c),
        }
    }
    format!("\"{}\"", o.replace("${", "$${").replace("%{", "%%{"))
}

fn list(v: &[String]) -> String {
    format!("[{}]", v.iter().map(|x| lit(x)).collect::<Vec<_>>().join(", "))
}

/// Render the manifest (Keycloak or ZITADEL).
pub fn render(m: &Manifest) -> Result<String> {
    match m.idp {
        IdpKind::Keycloak => Ok(keycloak(m)),
        IdpKind::Zitadel => Ok(zitadel(m)),
        k => Err(IdntError::NotBuilt(format!("the Terraform rendering for {} (Keycloak and ZITADEL are rendered; the {} manifest is YAML)", k.as_str(), k.as_str()))),
    }
}

fn head(m: &Manifest, provider: &str, source: &str, version: &str, vars: &[(&str, &str, Option<&str>)]) -> String {
    let mut o = format!(
        "# AO's footprint in {} {} — manifest {}\n# rendered by `aoex idnt render manifest --format terraform`; nothing here is a secret:\n# the provider's connection comes from the variables below.\n\nterraform {{\n  required_providers {{\n    {provider} = {{\n      source  = {}\n      version = {}\n    }}\n  }}\n}}\n\n",
        m.idp.as_str(),
        m.realm,
        m.hash().unwrap_or_default(),
        lit(source),
        lit(version)
    );
    for (n, d, def) in vars {
        o.push_str(&format!("variable {} {{\n  description = {}\n", lit(n), lit(d)));
        if let Some(v) = def {
            o.push_str(&format!("  default     = {v}\n"));
        }
        if n.contains("secret") || n.contains("token") {
            o.push_str("  sensitive   = true\n");
        }
        o.push_str("}\n\n");
    }
    o
}

fn keycloak(m: &Manifest) -> String {
    let mut o = head(
        m,
        "keycloak",
        "keycloak/keycloak",
        ">= 5.0.0",
        &[
            ("keycloak_url", "the Keycloak server (https://sso.example)", None),
            ("keycloak_admin_realm", "the realm of the management client", Some("\"master\"")),
            ("keycloak_client_id", "the management client (a service account limited to the realm's clients, roles and groups)", None),
            ("keycloak_client_secret", "the management client's secret", None),
        ],
    );
    o.push_str("provider \"keycloak\" {\n  url           = var.keycloak_url\n  realm         = var.keycloak_admin_realm\n  client_id     = var.keycloak_client_id\n  client_secret = var.keycloak_client_secret\n}\n\n");
    o.push_str(&format!("data \"keycloak_realm\" \"ao\" {{\n  realm = {}\n}}\n\n", lit(&m.realm)));
    if !m.realm_attributes.is_empty() {
        o.push_str("# the realm's owner sets these realm attributes (AO's footprint does not own the realm;\n# `aoex idnt apply manifest` sets them where idnt manages the realm):\n");
        for (k, v) in &m.realm_attributes {
            o.push_str(&format!("#   {k} = {v}\n"));
        }
        o.push('\n');
    }
    for r in &m.roles {
        o.push_str(&format!("resource \"keycloak_role\" {} {{\n  realm_id    = data.keycloak_realm.ao.id\n  name        = {}\n  description = {}\n}}\n\n", lit(&format!("role_{}", ident(&r.name))), lit(&r.name), lit(&r.description)));
    }
    for g in &m.groups {
        o.push_str(&format!("resource \"keycloak_group\" {} {{\n  realm_id = data.keycloak_realm.ao.id\n  name     = {}\n}}\n\n", lit(&format!("group_{}", ident(g))), lit(g)));
    }
    for c in &m.clients {
        let id = format!("client_{}", ident(&c.client_id));
        let access = if c.public { "PUBLIC" } else { "CONFIDENTIAL" };
        o.push_str(&format!("resource \"keycloak_openid_client\" {} {{\n", lit(&id)));
        o.push_str(&format!("  realm_id                                  = data.keycloak_realm.ao.id\n  client_id                                 = {}\n  enabled                                   = true\n  access_type                               = {}\n", lit(&c.client_id), lit(access)));
        o.push_str(&format!("  standard_flow_enabled                     = {}\n  implicit_flow_enabled                     = false\n  direct_access_grants_enabled              = {}\n  service_accounts_enabled                  = {}\n  oauth2_device_authorization_grant_enabled = {}\n", c.standard_flow, c.direct_grants, c.service_account, c.device_flow));
        if c.pkce {
            o.push_str("  pkce_code_challenge_method                = \"S256\"\n");
        }
        if !c.redirect_uris.is_empty() {
            o.push_str(&format!("  valid_redirect_uris                       = {}\n", list(&c.redirect_uris)));
        }
        if let Some(b) = &c.backchannel_logout_url {
            o.push_str(&format!("  backchannel_logout_url                    = {}\n", lit(b)));
        }
        o.push_str("}\n\n");
        if !c.default_scopes.is_empty() {
            o.push_str(&format!(
                "resource \"keycloak_openid_client_default_scopes\" {} {{\n  realm_id       = data.keycloak_realm.ao.id\n  client_id      = keycloak_openid_client.{id}.id\n  default_scopes = {}\n}}\n\n",
                lit(&format!("{id}_scopes")),
                list(&c.default_scopes)
            ));
        }
        for mp in &c.mappers {
            let rid = lit(&format!("{id}_{}", ident(&mp.name)));
            let get = |k: &str| mp.config.get(k).cloned().unwrap_or_default();
            let yes = |k: &str| mp.config.get(k).map(|v| v == "true").unwrap_or(false);
            match mp.mapper.as_str() {
                "oidc-group-membership-mapper" => o.push_str(&format!(
                    "resource \"keycloak_openid_group_membership_protocol_mapper\" {rid} {{\n  realm_id            = data.keycloak_realm.ao.id\n  client_id           = keycloak_openid_client.{id}.id\n  name                = {}\n  claim_name          = {}\n  full_path           = {}\n  add_to_id_token     = {}\n  add_to_access_token = {}\n  add_to_userinfo     = {}\n}}\n\n",
                    lit(&mp.name),
                    lit(&get("claim.name")),
                    yes("full.path"),
                    yes("id.token.claim"),
                    yes("access.token.claim"),
                    yes("userinfo.token.claim")
                )),
                "oidc-audience-mapper" => o.push_str(&format!(
                    "resource \"keycloak_openid_audience_protocol_mapper\" {rid} {{\n  realm_id                 = data.keycloak_realm.ao.id\n  client_id                = keycloak_openid_client.{id}.id\n  name                     = {}\n  included_client_audience = {}\n  add_to_id_token          = {}\n  add_to_access_token      = {}\n}}\n\n",
                    lit(&mp.name),
                    lit(&get("included.client.audience")),
                    yes("id.token.claim"),
                    yes("access.token.claim")
                )),
                other => {
                    let cfg: Vec<String> = mp.config.iter().map(|(k, v)| format!("    {} = {}", lit(k), lit(v))).collect();
                    o.push_str(&format!(
                        "resource \"keycloak_generic_protocol_mapper\" {rid} {{\n  realm_id        = data.keycloak_realm.ao.id\n  client_id       = keycloak_openid_client.{id}.id\n  name            = {}\n  protocol        = \"openid-connect\"\n  protocol_mapper = {}\n  config = {{\n{}\n  }}\n}}\n\n",
                        lit(&mp.name),
                        lit(other),
                        cfg.join("\n")
                    ));
                }
            }
        }
    }
    o
}

fn zitadel(m: &Manifest) -> String {
    let mut o = head(
        m,
        "zitadel",
        "zitadel/zitadel",
        ">= 2.0.0",
        &[
            ("zitadel_domain", "the instance's domain (ao-xyz.zitadel.cloud, localhost)", None),
            ("zitadel_port", "the instance's port", Some("\"443\"")),
            ("zitadel_insecure", "plain http (a test instance on the loopback only)", Some("false")),
            ("zitadel_jwt_profile_file", "the machine user's key file (project creator or owner rights)", None),
            ("zitadel_org_id", "the organisation of AO's project", None),
        ],
    );
    o.push_str("provider \"zitadel\" {\n  domain           = var.zitadel_domain\n  port             = var.zitadel_port\n  insecure         = var.zitadel_insecure\n  jwt_profile_file = var.zitadel_jwt_profile_file\n}\n\n");
    let flag = |k: &str| m.realm_attributes.get(k).map(|v| v == "true").unwrap_or(false);
    o.push_str(&format!(
        "resource \"zitadel_project\" \"ao\" {{\n  org_id                 = var.zitadel_org_id\n  name                   = {}\n  project_role_assertion = {}\n  project_role_check     = {}\n}}\n\n",
        lit(&m.realm),
        flag("project_role_assertion"),
        flag("project_role_check")
    ));
    for r in &m.roles {
        o.push_str(&format!(
            "resource \"zitadel_project_role\" {} {{\n  org_id       = var.zitadel_org_id\n  project_id   = zitadel_project.ao.id\n  role_key     = {}\n  display_name = {}\n}}\n\n",
            lit(&format!("role_{}", ident(&r.name))),
            lit(&r.name),
            lit(&r.description)
        ));
    }
    for c in &m.clients {
        let cfg = crate::zitadel::app_config(c);
        let strs = |k: &str| cfg[k].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect::<Vec<_>>()).unwrap_or_default();
        let st = |k: &str| cfg[k].as_str().unwrap_or_default().to_string();
        let bo = |k: &str| cfg[k].as_bool().unwrap_or(false);
        o.push_str(&format!("resource \"zitadel_application_oidc\" {} {{\n", lit(&format!("app_{}", ident(&c.client_id)))));
        o.push_str(&format!(
            "  org_id                      = var.zitadel_org_id\n  project_id                  = zitadel_project.ao.id\n  name                        = {}\n  redirect_uris               = {}\n  response_types              = {}\n  grant_types                 = {}\n  app_type                    = {}\n  auth_method_type            = {}\n  access_token_type           = {}\n  access_token_role_assertion = {}\n  id_token_role_assertion     = {}\n  id_token_userinfo_assertion = {}\n  dev_mode                    = {}\n}}\n\n",
            lit(&c.client_id),
            list(&strs("redirectUris")),
            list(&strs("responseTypes")),
            list(&strs("grantTypes")),
            lit(&st("appType")),
            lit(&st("authMethodType")),
            lit(&st("accessTokenType")),
            bo("accessTokenRoleAssertion"),
            bo("idTokenRoleAssertion"),
            bo("idTokenUserinfoAssertion"),
            bo("devMode")
        ));
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;
    use idnt_core::profile::{ao_estate_app, entra_manifest, keycloak_manifest, zitadel_manifest};

    #[test]
    fn keycloak_hcl() {
        let m = keycloak_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://ao.example/cb".into()], "ao-cli"));
        let t = render(&m).unwrap();
        for want in [
            "source  = \"keycloak/keycloak\"",
            "data \"keycloak_realm\" \"ao\"",
            "resource \"keycloak_openid_client\" \"client_ao_fleet\"",
            "access_type                               = \"CONFIDENTIAL\"",
            "resource \"keycloak_openid_client\" \"client_ao_cli\"",
            "oauth2_device_authorization_grant_enabled = true",
            "pkce_code_challenge_method                = \"S256\"",
            "resource \"keycloak_openid_group_membership_protocol_mapper\" \"client_ao_fleet_groups\"",
            "included_client_audience = \"ao-fleet\"",
            "protocol_mapper = \"oidc-amr-mapper\"",
            "resource \"keycloak_role\" \"role_ao_admin\"",
            "resource \"keycloak_group\" \"group_ao_platform_admin\"",
            "#   acr.loa.map = ",
            "sensitive   = true",
        ] {
            assert!(t.contains(want), "{want} not in\n{t}");
        }
        // balanced braces
        assert_eq!(t.matches('{').count(), t.matches('}').count());
    }

    #[test]
    fn zitadel_hcl() {
        let m = zitadel_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://ao.example/cb".into()], "ao-cli"));
        let t = render(&m).unwrap();
        for want in ["source  = \"zitadel/zitadel\"", "resource \"zitadel_project\" \"ao\"", "project_role_assertion = true", "resource \"zitadel_project_role\" \"role_ao_viewer\"", "resource \"zitadel_application_oidc\" \"app_ao_cli\"", "\"OIDC_GRANT_TYPE_DEVICE_CODE\"", "auth_method_type            = \"OIDC_AUTH_METHOD_TYPE_NONE\"", "access_token_type           = \"OIDC_TOKEN_TYPE_JWT\""] {
            assert!(t.contains(want), "{want} not in\n{t}");
        }
        assert_eq!(t.matches('{').count(), t.matches('}').count());
    }

    #[test]
    fn other_kinds_say_so_and_literals_escape() {
        let m = entra_manifest(&ao_estate_app("t", "ao-fleet", vec![], ""));
        assert!(matches!(render(&m), Err(IdntError::NotBuilt(_))));
        assert_eq!(lit("a\"b${x}%{y}"), "\"a\\\"b$${x}%%{y}\"");
        assert_eq!(ident("9-x.y"), "_9_x_y");
    }
}
