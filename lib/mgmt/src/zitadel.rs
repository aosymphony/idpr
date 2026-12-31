//! ZITADEL over its Management API (`/management/v1/…`), with a machine
//! user's personal access token (the project-owner role on AO's project is
//! enough once the project exists; creating it needs the org's project
//! creator right).
//!
//! The manifest's realm is the PROJECT's name; a client is an OIDC APP,
//! found by its name (ZITADEL generates the client id — the read reports
//! it); roles are the project's roles (key → display name). ZITADEL has no
//! groups. Read: the project's role assertion and role check, the roles,
//! each app's OIDC configuration. Apply: the project created or its
//! settings updated, roles created (a display name updated), an app created
//! (its generated id reported; a confidential app's secret, given once,
//! written to a 0600 file the caller names — never printed) or its OIDC
//! configuration updated.

use std::collections::BTreeMap;
use std::path::PathBuf;

use async_trait::async_trait;
use idpr_core::manifest::{ClientSpec, Drift, Manifest, RoleSpec};
use idpr_core::traits::IdpKind;
use idpr_core::{IdprError, Result};
use serde_json::{json, Value};

use crate::{json_of, touched, Manager, Observed};

/// An instance's management client.
pub struct Zitadel {
    pub http: reqwest::Client,
    /// the instance (`https://ao-xyz.zitadel.cloud`, `http://localhost:8080`)
    pub base_url: String,
    pub token: String,
    /// the organisation (`x-zitadel-orgid`; none: the token's own)
    pub org_id: Option<String>,
    /// where a new confidential app's secret is written (0600)
    pub secrets_dir: Option<PathBuf>,
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn strs(v: &Value, k: &str) -> Vec<String> {
    v.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

/// How many rows one page of a search is asked for.
const PAGE: usize = 1000;

const CODE: &str = "OIDC_GRANT_TYPE_AUTHORIZATION_CODE";
const DEVICE: &str = "OIDC_GRANT_TYPE_DEVICE_CODE";
const REFRESH: &str = "OIDC_GRANT_TYPE_REFRESH_TOKEN";

/// The manifest's client as ZITADEL's OIDC app configuration.
pub fn app_config(c: &ClientSpec) -> Value {
    let mut grants = Vec::new();
    if c.standard_flow {
        grants.push(CODE);
    }
    if c.device_flow {
        grants.push(DEVICE);
    }
    grants.push(REFRESH);
    let set = |k: &str, d: &str| c.settings.get(k).cloned().unwrap_or_else(|| d.to_string());
    let flag = |k: &str| c.settings.get(k).map(|v| v == "true").unwrap_or(false);
    json!({
        "name": c.client_id,
        "redirectUris": c.redirect_uris,
        "responseTypes": ["OIDC_RESPONSE_TYPE_CODE"],
        "grantTypes": grants,
        "appType": set("app_type", "OIDC_APP_TYPE_WEB"),
        "authMethodType": set("auth_method", if c.public { "OIDC_AUTH_METHOD_TYPE_NONE" } else { "OIDC_AUTH_METHOD_TYPE_BASIC" }),
        "accessTokenType": set("access_token_type", "OIDC_TOKEN_TYPE_JWT"),
        "accessTokenRoleAssertion": flag("access_token_role_assertion"),
        "idTokenRoleAssertion": flag("id_token_role_assertion"),
        "idTokenUserinfoAssertion": flag("id_token_userinfo_assertion"),
        "devMode": flag("dev_mode"),
        "version": "OIDC_VERSION_1_0",
    })
}

/// ZITADEL's app → the manifest's client (the settings the manifest names).
pub fn client_spec(app: &Value, want: &ClientSpec) -> ClientSpec {
    let o = app.get("oidcConfig").cloned().unwrap_or(Value::Null);
    let grants = strs(&o, "grantTypes");
    // ZITADEL's JSON leaves out an enum's zero value (protobuf): WEB, BASIC, BEARER
    let or = |v: String, zero: &str| if v.is_empty() { zero.to_string() } else { v };
    let auth = or(s(&o, "authMethodType"), "OIDC_AUTH_METHOD_TYPE_BASIC");
    let bool_s = |k: &str| o.get(k).and_then(Value::as_bool).unwrap_or(false).to_string();
    let mut settings = BTreeMap::new();
    let have: BTreeMap<&str, String> = BTreeMap::from([
        ("app_type", or(s(&o, "appType"), "OIDC_APP_TYPE_WEB")),
        ("auth_method", auth.clone()),
        ("access_token_type", or(s(&o, "accessTokenType"), "OIDC_TOKEN_TYPE_BEARER")),
        ("access_token_role_assertion", bool_s("accessTokenRoleAssertion")),
        ("id_token_role_assertion", bool_s("idTokenRoleAssertion")),
        ("id_token_userinfo_assertion", bool_s("idTokenUserinfoAssertion")),
        ("dev_mode", bool_s("devMode")),
    ]);
    for k in want.settings.keys() {
        if let Some(v) = have.get(k.as_str()) {
            settings.insert(k.clone(), v.clone());
        }
    }
    let code = grants.iter().any(|g| g == CODE);
    ClientSpec {
        client_id: s(app, "name"),
        kind: want.kind,
        public: auth == "OIDC_AUTH_METHOD_TYPE_NONE",
        // ZITADEL takes a PKCE challenge on every code login
        pkce: code,
        standard_flow: code,
        device_flow: grants.iter().any(|g| g == DEVICE),
        direct_grants: false,
        service_account: false,
        redirect_uris: strs(&o, "redirectUris"),
        backchannel_logout_url: None,
        default_scopes: Vec::new(),
        mappers: Vec::new(),
        settings,
    }
}

impl Zitadel {
    fn req(&self, method: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let mut r = self.http.request(method, format!("{}/management/v1{path}", self.base_url.trim_end_matches('/'))).bearer_auth(&self.token);
        if let Some(o) = &self.org_id {
            r = r.header("x-zitadel-orgid", o);
        }
        r
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: &Value) -> Result<Value> {
        let r = self.req(method.clone(), path).json(body).send().await.map_err(|e| IdprError::Provider(format!("{path}: {e}")))?;
        json_of(r, &format!("{method} {path}")).await
    }

    /// A SEARCH, WHOLE: page after page. A page given again never ends: an error.
    async fn all(&self, path: &str) -> Result<Vec<Value>> {
        let mut all: Vec<Value> = Vec::new();
        let mut before = Vec::new();
        loop {
            let v = self.call(reqwest::Method::POST, path, &json!({"query": {"offset": all.len().to_string(), "limit": PAGE}})).await?;
            let page = v.get("result").and_then(Value::as_array).cloned().unwrap_or_default();
            if !page.is_empty() && page == before {
                return Err(IdprError::Provider(format!("{path}: the same page came again — the list is not whole")));
            }
            all.extend(page.iter().cloned());
            // an instance may give less than was asked for: how many there are is said beside the page
            let total = v.pointer("/details/totalResult").and_then(|t| t.as_u64().or_else(|| t.as_str()?.parse().ok()));
            if page.is_empty() || total.map_or(page.len() < PAGE, |t| all.len() as u64 >= t) {
                return Ok(all);
            }
            before = page;
        }
    }

    async fn project(&self, name: &str) -> Result<Option<Value>> {
        let v = self.call(reqwest::Method::POST, "/projects/_search", &json!({"queries": [{"nameQuery": {"name": name, "method": "TEXT_QUERY_METHOD_EQUALS"}}]})).await?;
        Ok(v.get("result").and_then(Value::as_array).and_then(|a| a.iter().find(|p| s(p, "name") == name).cloned()))
    }

    async fn apps(&self, project: &str) -> Result<Vec<Value>> {
        self.all(&format!("/projects/{project}/apps/_search")).await
    }

    fn keep_secret(&self, app: &str, secret: &str) -> Result<Option<PathBuf>> {
        let Some(d) = &self.secrets_dir else { return Ok(None) };
        std::fs::create_dir_all(d).map_err(|e| IdprError::Config(format!("{}: {e}", d.display())))?;
        let f = d.join(format!("zitadel-{app}.secret"));
        fndn_prim::durable::atomic_write(&f, format!("{secret}\n").as_bytes(), 0o600).map_err(|e| IdprError::Config(format!("{}: {e}", f.display())))?;
        Ok(Some(f))
    }
}

#[async_trait]
impl Manager for Zitadel {
    async fn read(&self, want: &Manifest) -> Result<Observed> {
        if want.idp != IdpKind::Zitadel {
            return Err(IdprError::Config(format!("a {} manifest given to the ZITADEL driver", want.idp.as_str())));
        }
        let empty = Manifest { idp: IdpKind::Zitadel, realm: want.realm.clone(), realm_attributes: BTreeMap::new(), clients: Vec::new(), roles: Vec::new(), groups: Vec::new(), step_up: want.step_up.clone(), notes: Vec::new() };
        let Some(p) = self.project(&want.realm).await? else {
            return Ok(Observed { manifest: empty, info: vec![format!("no project '{}' in the organisation", want.realm)] });
        };
        let pid = s(&p, "id");
        let mut info = vec![format!("project {} is {pid}", want.realm)];
        let flag = |k: &str| p.get(k).and_then(Value::as_bool).unwrap_or(false).to_string();
        let realm_attributes = want
            .realm_attributes
            .keys()
            .filter_map(|k| match k.as_str() {
                "project_role_assertion" => Some((k.clone(), flag("projectRoleAssertion"))),
                "project_role_check" => Some((k.clone(), flag("projectRoleCheck"))),
                _ => None,
            })
            .collect();
        let roles = self.all(&format!("/projects/{pid}/roles/_search")).await?;
        let roles: Vec<RoleSpec> = roles.iter().map(|r| RoleSpec { name: s(r, "key"), description: s(r, "displayName") }).filter(|r| want.roles.iter().any(|w| w.name == r.name)).collect();
        let apps = self.apps(&pid).await?;
        let mut clients = Vec::new();
        for c in &want.clients {
            if let Some(a) = apps.iter().find(|a| s(a, "name") == c.client_id) {
                info.push(format!("app {}: client id {}", c.client_id, a.pointer("/oidcConfig/clientId").and_then(Value::as_str).unwrap_or("?")));
                clients.push(client_spec(a, c));
            }
        }
        Ok(Observed { manifest: Manifest { realm_attributes, clients, roles, ..empty }, info })
    }

    async fn apply(&self, want: &Manifest, plan: &Drift) -> Result<Vec<String>> {
        let mut done = Vec::new();
        let flag = |k: &str| want.realm_attributes.get(k).map(|v| v == "true").unwrap_or(false);
        let pid = match self.project(&want.realm).await? {
            Some(p) => s(&p, "id"),
            None => {
                let v = self.call(reqwest::Method::POST, "/projects", &json!({"name": want.realm, "projectRoleAssertion": flag("project_role_assertion"), "projectRoleCheck": flag("project_role_check")})).await?;
                done.push(format!("project {}: created", want.realm));
                s(&v, "id")
            }
        };
        let objs = touched(plan);
        if objs.iter().any(|(k, _)| k == "realm") && !done.iter().any(|d| d.ends_with("created")) {
            self.call(reqwest::Method::PUT, &format!("/projects/{pid}"), &json!({"name": want.realm, "projectRoleAssertion": flag("project_role_assertion"), "projectRoleCheck": flag("project_role_check")})).await?;
            done.push(format!("project {}: role assertion and check", want.realm));
        }
        let have_roles = self.all(&format!("/projects/{pid}/roles/_search")).await?;
        let have_roles: Vec<String> = have_roles.iter().map(|r| s(r, "key")).collect();
        let apps = self.apps(&pid).await?;
        for (kind, name) in objs {
            match kind.as_str() {
                "role" => {
                    let Some(r) = want.roles.iter().find(|r| r.name == name) else { continue };
                    if have_roles.contains(&r.name) {
                        self.call(reqwest::Method::PUT, &format!("/projects/{pid}/roles/{}", r.name), &json!({"displayName": r.description})).await?;
                        done.push(format!("role {}: display name", r.name));
                    } else {
                        self.call(reqwest::Method::POST, &format!("/projects/{pid}/roles"), &json!({"roleKey": r.name, "displayName": r.description})).await?;
                        done.push(format!("role {}: created", r.name));
                    }
                }
                "client" => {
                    let Some(c) = want.clients.iter().find(|c| c.client_id == name) else { continue };
                    let cfg = app_config(c);
                    match apps.iter().find(|a| s(a, "name") == c.client_id) {
                        None => {
                            let v = self.call(reqwest::Method::POST, &format!("/projects/{pid}/apps/oidc"), &cfg).await?;
                            let mut line = format!("app {}: created, client id {}", c.client_id, s(&v, "clientId"));
                            if let Some(secret) = v.get("clientSecret").and_then(Value::as_str).filter(|x| !x.is_empty()) {
                                match self.keep_secret(&c.client_id, secret)? {
                                    Some(f) => line.push_str(&format!(", its secret in {}", f.display())),
                                    None => line.push_str(", its secret given once by ZITADEL and not kept (no secrets directory)"),
                                }
                            }
                            done.push(line);
                        }
                        Some(a) => {
                            let mut body = cfg.clone();
                            if let Some(o) = body.as_object_mut() {
                                o.remove("name");
                                o.remove("version");
                            }
                            self.call(reqwest::Method::PUT, &format!("/projects/{pid}/apps/{}/oidc_config", s(a, "id")), &body).await?;
                            done.push(format!("app {}: OIDC configuration", c.client_id));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use idpr_core::profile::{ao_estate_app, zitadel_manifest};

    #[test]
    fn zitadels_left_out_zero_values_are_the_defaults() {
        let m = zitadel_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://ao/cb".into()], ""));
        let gui = &m.clients[0];
        let mut cfg = app_config(gui);
        for k in ["appType", "authMethodType"] {
            cfg.as_object_mut().unwrap().remove(k);
        }
        let back = client_spec(&json!({"name": "ao-fleet", "oidcConfig": cfg}), gui);
        assert_eq!(&back, gui);
    }

    #[test]
    fn an_app_round_trips_through_zitadels_configuration() {
        let m = zitadel_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://ao/cb".into()], "ao-cli"));
        for c in &m.clients {
            let app = json!({"id": "1", "name": c.client_id, "oidcConfig": app_config(c)});
            let back = client_spec(&app, c);
            assert_eq!(&back, c, "{}", c.client_id);
        }
    }

    /// An instance that gives at most 100 rows a page: the 250th app is found,
    /// an instance that gives one page for ever is an error.
    #[tokio::test]
    async fn a_search_is_read_whole() {
        for (honest, want) in [(true, Some(250)), (false, None)] {
            let app = axum::Router::new().fallback(move |body: String| async move {
                let from: usize = serde_json::from_str::<Value>(&body).unwrap()["query"]["offset"].as_str().unwrap().parse().unwrap();
                let from = if honest { from } else { 0 };
                let rows: Vec<Value> = (from..(from + 100).min(250)).map(|i| json!({"id": i.to_string(), "name": format!("app-{i}")})).collect();
                json!({"details": {"totalResult": "250"}, "result": rows}).to_string()
            });
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let base_url = format!("http://{}", l.local_addr().unwrap());
            let served = tokio::spawn(async move { axum::serve(l, app).await });
            let z = Zitadel { http: idpr_oidc::http_client(None, std::time::Duration::from_secs(10)).unwrap(), base_url, token: "t".into(), org_id: None, secrets_dir: None };
            match (z.apps("p1").await, want) {
                (Ok(a), Some(n)) => assert_eq!((a.len(), s(&a[n - 1], "name")), (n, "app-249".to_string())),
                (Err(e), None) => assert!(e.to_string().contains("same page"), "{e}"),
                (r, w) => panic!("{r:?} instead of {w:?}"),
            }
            served.abort();
        }
    }
}
