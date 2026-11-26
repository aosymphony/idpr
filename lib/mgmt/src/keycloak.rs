//! KEYCLOAK over its Admin REST API (`/admin/realms/<realm>/…`), with a
//! token of the management client's service account (client credentials
//! in the realm itself) — or, for a test, any token the caller brings.
//!
//! Read: the realm's attributes the manifest names, AO's realm roles and
//! top-level groups, each AO client by its client id with its flags, its
//! redirect addresses, its attributes (PKCE, the device grant, the
//! back-channel logout address), its default client scopes and its
//! protocol mappers. Apply: the realm's attributes merged, roles and groups
//! created (a role's description updated), a missing client created whole,
//! an existing one updated in the fields the manifest names, mappers
//! created or their configuration merged, missing default scopes added.

use std::collections::BTreeMap;

use async_trait::async_trait;
use idnt_core::manifest::{ClientKind, ClientSpec, Drift, Manifest, MapperSpec, RoleSpec};
use idnt_core::traits::IdpKind;
use idnt_core::{IdntError, Result};
use serde_json::{json, Value};
use std::sync::Mutex;

use crate::{json_of, touched, Manager, Observed};

/// How the management client authenticates.
#[derive(Clone)]
pub enum Credentials {
    /// client credentials of a service-account client in the realm
    Client { client_id: String, secret: String },
    /// a bearer token the caller holds
    Token(String),
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Credentials::Client { client_id, .. } => write!(f, "Client({client_id})"),
            Credentials::Token(_) => f.write_str("Token"),
        }
    }
}

/// A realm's management client.
pub struct Keycloak {
    pub http: reqwest::Client,
    /// `https://sso.example` (without `/realms/…`)
    pub base_url: String,
    pub realm: String,
    pub credentials: Credentials,
    token: Mutex<Option<String>>,
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn b(v: &Value, k: &str) -> bool {
    v.get(k).and_then(Value::as_bool).unwrap_or(false)
}

fn strs(v: &Value, k: &str) -> Vec<String> {
    v.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

/// The manifest's client as Keycloak's client representation.
pub fn client_rep(c: &ClientSpec) -> Value {
    let mut attrs = serde_json::Map::new();
    if c.pkce {
        attrs.insert("pkce.code.challenge.method".into(), json!("S256"));
    }
    attrs.insert("oauth2.device.authorization.grant.enabled".into(), json!(c.device_flow.to_string()));
    if let Some(u) = &c.backchannel_logout_url {
        attrs.insert("backchannel.logout.url".into(), json!(u));
    }
    json!({
        "clientId": c.client_id,
        "enabled": true,
        "protocol": "openid-connect",
        "publicClient": c.public,
        "standardFlowEnabled": c.standard_flow,
        "implicitFlowEnabled": false,
        "directAccessGrantsEnabled": c.direct_grants,
        "serviceAccountsEnabled": c.service_account,
        "redirectUris": c.redirect_uris,
        "attributes": attrs,
        "defaultClientScopes": c.default_scopes,
        "protocolMappers": c.mappers.iter().map(mapper_rep).collect::<Vec<_>>(),
    })
}

fn mapper_rep(m: &MapperSpec) -> Value {
    json!({"name": m.name, "protocol": "openid-connect", "protocolMapper": m.mapper, "config": m.config})
}

/// Keycloak's client representation → the manifest's client.
pub fn client_spec(rep: &Value, kind: ClientKind) -> ClientSpec {
    let attrs = rep.get("attributes").cloned().unwrap_or(Value::Null);
    let attr = |k: &str| attrs.get(k).and_then(Value::as_str).unwrap_or_default().to_string();
    ClientSpec {
        client_id: s(rep, "clientId"),
        kind,
        public: b(rep, "publicClient"),
        pkce: attr("pkce.code.challenge.method") == "S256",
        standard_flow: b(rep, "standardFlowEnabled"),
        device_flow: attr("oauth2.device.authorization.grant.enabled") == "true",
        direct_grants: b(rep, "directAccessGrantsEnabled"),
        service_account: b(rep, "serviceAccountsEnabled"),
        redirect_uris: strs(rep, "redirectUris"),
        backchannel_logout_url: Some(attr("backchannel.logout.url")).filter(|u| !u.is_empty()),
        default_scopes: strs(rep, "defaultClientScopes"),
        mappers: rep
            .get("protocolMappers")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .map(|m| MapperSpec {
                        name: s(m, "name"),
                        mapper: s(m, "protocolMapper"),
                        config: m.get("config").and_then(Value::as_object).map(|c| c.iter().map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()))).collect()).unwrap_or_default(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        settings: BTreeMap::new(),
    }
}

impl Keycloak {
    pub fn new(http: reqwest::Client, base_url: &str, realm: &str, credentials: Credentials) -> Self {
        Keycloak { http, base_url: base_url.trim_end_matches('/').to_string(), realm: realm.to_string(), credentials, token: Mutex::new(None) }
    }

    async fn token(&self) -> Result<String> {
        if let Some(t) = self.token.lock().map_err(|_| IdntError::Provider("a poisoned lock".into()))?.clone() {
            return Ok(t);
        }
        let t = match &self.credentials {
            Credentials::Token(t) => t.clone(),
            Credentials::Client { client_id, secret } => {
                let url = format!("{}/realms/{}/protocol/openid-connect/token", self.base_url, self.realm);
                let r = self.http.post(&url).form(&[("grant_type", "client_credentials"), ("client_id", client_id.as_str()), ("client_secret", secret.as_str())]).send().await.map_err(|e| IdntError::Provider(format!("{url}: {e}")))?;
                let v = json_of(r, "the management token").await?;
                v.get("access_token").and_then(Value::as_str).ok_or_else(|| IdntError::Provider("the management token answer has no access_token".into()))?.to_string()
            }
        };
        *self.token.lock().map_err(|_| IdntError::Provider("a poisoned lock".into()))? = Some(t.clone());
        Ok(t)
    }

    fn url(&self, path: &str) -> String {
        format!("{}/admin/realms/{}{path}", self.base_url, self.realm)
    }

    async fn get(&self, path: &str) -> Result<Value> {
        let r = self.http.get(self.url(path)).bearer_auth(self.token().await?).send().await.map_err(|e| IdntError::Provider(format!("{path}: {e}")))?;
        json_of(r, &format!("GET {path}")).await
    }

    async fn send(&self, method: reqwest::Method, path: &str, body: &Value) -> Result<Value> {
        let r = self.http.request(method.clone(), self.url(path)).bearer_auth(self.token().await?).json(body).send().await.map_err(|e| IdntError::Provider(format!("{path}: {e}")))?;
        json_of(r, &format!("{method} {path}")).await
    }

    async fn client_by_id(&self, client_id: &str) -> Result<Option<Value>> {
        let found = self.get(&format!("/clients?clientId={}", enc(client_id))).await?;
        Ok(found.as_array().and_then(|a| a.iter().find(|c| s(c, "clientId") == client_id).cloned()))
    }
}

fn enc(s: &str) -> String {
    s.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") }).collect()
}

#[async_trait]
impl Manager for Keycloak {
    async fn read(&self, want: &Manifest) -> Result<Observed> {
        if want.idp != IdpKind::Keycloak {
            return Err(IdntError::Config(format!("a {} manifest given to the Keycloak driver", want.idp.as_str())));
        }
        let realm = self.get("").await?;
        let attrs = realm.get("attributes").cloned().unwrap_or(Value::Null);
        let realm_attributes = want.realm_attributes.keys().filter_map(|k| attrs.get(k).and_then(Value::as_str).map(|v| (k.clone(), v.to_string()))).collect();
        let roles = self.get("/roles?briefRepresentation=false&max=10000").await?;
        let roles: Vec<RoleSpec> = roles.as_array().into_iter().flatten().map(|r| RoleSpec { name: s(r, "name"), description: s(r, "description") }).filter(|r| want.roles.iter().any(|w| w.name == r.name)).collect();
        let groups = self.get("/groups?briefRepresentation=true&max=10000").await?;
        let groups: Vec<String> = groups.as_array().into_iter().flatten().map(|g| s(g, "name")).filter(|g| want.groups.contains(g)).collect();
        let mut clients = Vec::new();
        let mut info = Vec::new();
        for c in &want.clients {
            if let Some(rep) = self.client_by_id(&c.client_id).await? {
                // the full representation names the default scopes
                let full = self.get(&format!("/clients/{}", s(&rep, "id"))).await?;
                let mut spec = client_spec(&full, c.kind);
                if spec.default_scopes.is_empty() {
                    let ds = self.get(&format!("/clients/{}/default-client-scopes", s(&rep, "id"))).await?;
                    spec.default_scopes = ds.as_array().into_iter().flatten().map(|x| s(x, "name")).collect();
                }
                info.push(format!("client {} is {} in the realm", c.client_id, s(&rep, "id")));
                clients.push(spec);
            }
        }
        Ok(Observed { manifest: Manifest { idp: IdpKind::Keycloak, realm: self.realm.clone(), realm_attributes, clients, roles, groups, step_up: want.step_up.clone(), notes: Vec::new() }, info })
    }

    async fn apply(&self, want: &Manifest, plan: &Drift) -> Result<Vec<String>> {
        let mut done = Vec::new();
        for (kind, name) in touched(plan) {
            match kind.as_str() {
                "realm" => {
                    let realm = self.get("").await?;
                    let mut attrs = realm.get("attributes").and_then(Value::as_object).cloned().unwrap_or_default();
                    for (k, v) in &want.realm_attributes {
                        attrs.insert(k.clone(), json!(v));
                    }
                    self.send(reqwest::Method::PUT, "", &json!({"realm": self.realm, "attributes": attrs})).await?;
                    done.push(format!("realm {}: attributes {}", self.realm, want.realm_attributes.keys().cloned().collect::<Vec<_>>().join(" ")));
                }
                "role" => {
                    let Some(r) = want.roles.iter().find(|r| r.name == name) else { continue };
                    match self.get(&format!("/roles/{}", enc(&r.name))).await {
                        Ok(_) => {
                            self.send(reqwest::Method::PUT, &format!("/roles/{}", enc(&r.name)), &json!({"name": r.name, "description": r.description})).await?;
                            done.push(format!("role {}: description", r.name));
                        }
                        Err(_) => {
                            self.send(reqwest::Method::POST, "/roles", &json!({"name": r.name, "description": r.description})).await?;
                            done.push(format!("role {}: created", r.name));
                        }
                    }
                }
                "group" => {
                    self.send(reqwest::Method::POST, "/groups", &json!({"name": name})).await?;
                    done.push(format!("group {name}: created"));
                }
                "client" => {
                    let Some(c) = want.clients.iter().find(|c| c.client_id == name) else { continue };
                    match self.client_by_id(&c.client_id).await? {
                        None => {
                            self.send(reqwest::Method::POST, "/clients", &client_rep(c)).await?;
                            done.push(format!("client {}: created ({}{})", c.client_id, if c.public { "public" } else { "confidential — Keycloak made its secret; read it in the realm" }, if c.device_flow { ", device grant" } else { "" }));
                        }
                        Some(rep) => {
                            let id = s(&rep, "id");
                            let mut full = self.get(&format!("/clients/{id}")).await?;
                            let want_rep = client_rep(c);
                            for k in ["publicClient", "standardFlowEnabled", "implicitFlowEnabled", "directAccessGrantsEnabled", "serviceAccountsEnabled", "redirectUris"] {
                                full[k] = want_rep[k].clone();
                            }
                            let mut attrs = full.get("attributes").and_then(Value::as_object).cloned().unwrap_or_default();
                            if let Some(w) = want_rep["attributes"].as_object() {
                                for (k, v) in w {
                                    attrs.insert(k.clone(), v.clone());
                                }
                            }
                            full["attributes"] = Value::Object(attrs);
                            // mappers and scopes have their own endpoints
                            let have_mappers = full.get("protocolMappers").cloned().unwrap_or(Value::Null);
                            if let Some(o) = full.as_object_mut() {
                                o.remove("protocolMappers");
                                o.remove("defaultClientScopes");
                                o.remove("optionalClientScopes");
                            }
                            self.send(reqwest::Method::PUT, &format!("/clients/{id}"), &full).await?;
                            let mut what = vec!["flags, redirects, attributes".to_string()];
                            for m in &c.mappers {
                                match have_mappers.as_array().and_then(|a| a.iter().find(|x| s(x, "name") == m.name)) {
                                    None => {
                                        self.send(reqwest::Method::POST, &format!("/clients/{id}/protocol-mappers/models"), &mapper_rep(m)).await?;
                                        what.push(format!("mapper {} created", m.name));
                                    }
                                    Some(x) => {
                                        let mut cfg = x.get("config").and_then(Value::as_object).cloned().unwrap_or_default();
                                        let before = cfg.clone();
                                        for (k, v) in &m.config {
                                            cfg.insert(k.clone(), json!(v));
                                        }
                                        if cfg != before || s(x, "protocolMapper") != m.mapper {
                                            let mid = s(x, "id");
                                            self.send(reqwest::Method::PUT, &format!("/clients/{id}/protocol-mappers/models/{mid}"), &json!({"id": mid, "name": m.name, "protocol": "openid-connect", "protocolMapper": m.mapper, "config": cfg})).await?;
                                            what.push(format!("mapper {} updated", m.name));
                                        }
                                    }
                                }
                            }
                            let have_scopes = self.get(&format!("/clients/{id}/default-client-scopes")).await?;
                            let have_scopes: Vec<String> = have_scopes.as_array().into_iter().flatten().map(|x| s(x, "name")).collect();
                            let missing: Vec<&String> = c.default_scopes.iter().filter(|x| !have_scopes.contains(x)).collect();
                            if !missing.is_empty() {
                                let all = self.get("/client-scopes").await?;
                                for m in missing {
                                    let Some(sid) = all.as_array().and_then(|a| a.iter().find(|x| s(x, "name") == *m)).map(|x| s(x, "id")) else {
                                        return Err(IdntError::Provider(format!("the realm has no client scope '{m}' the manifest names")));
                                    };
                                    self.send(reqwest::Method::PUT, &format!("/clients/{id}/default-client-scopes/{sid}"), &json!({})).await?;
                                    what.push(format!("default scope {m} added"));
                                }
                            }
                            done.push(format!("client {}: {}", c.client_id, what.join("; ")));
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
    use idnt_core::profile::{ao_estate_app, keycloak_manifest};

    #[test]
    fn a_client_round_trips_through_keycloaks_representation() {
        let m = keycloak_manifest(&ao_estate_app("ao", "ao-fleet", vec!["https://ao/cb".into()], "ao-cli"));
        for c in &m.clients {
            let mut rep = client_rep(c);
            // Keycloak answers config values as strings, and the ids
            rep["id"] = json!("x");
            let back = client_spec(&rep, c.kind);
            assert_eq!(&back, c, "{}", c.client_id);
        }
    }

    #[test]
    fn credentials_show_no_secret() {
        assert!(!format!("{:?}", Credentials::Client { client_id: "m".into(), secret: "SECRET".into() }).contains("SECRET"));
        assert!(!format!("{:?}", Credentials::Token("SECRET".into())).contains("SECRET"));
    }
}
