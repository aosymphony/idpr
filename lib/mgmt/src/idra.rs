//! idra (AO's identity provider, a fork of Rauthy) over its API
//! (`<issuer>/clients`, `/roles`, `/groups`), with an API key
//! (`Authorization: API-Key <name>$<secret>`) limited to the access groups
//! Clients, Roles and Groups (read, create, update) — and Secrets (read)
//! where a new confidential client's secret is to be kept by idpr.
//!
//! The manifest's realm is the instance; a client is found by its id, a
//! role and a group by its name (idra's roles carry no description: the
//! manifest's is not compared). Read: every client the manifest names with
//! its flows, PKCE challenges, redirects, default scopes, token algorithms
//! and back-channel logout address; the roles; the groups. Apply: a role or
//! group created; a client created (a confidential one's secret, read once
//! from idra, written to a 0600 file — never printed) or changed — only the
//! fields the manifest names, everything else of the client (its lifetimes,
//! its other scopes, its claims, its SCIM connection) is sent back as idra
//! holds it. Nothing is deleted.

use std::collections::BTreeMap;
use std::path::PathBuf;

use async_trait::async_trait;
use idpr_core::manifest::{ClientSpec, Drift, Manifest, RoleSpec};
use idpr_core::traits::IdpKind;
use idpr_core::{IdprError, Result};
use serde_json::{json, Value};

use crate::{json_of, touched, Manager, Observed};

/// An instance's management client.
pub struct Idra {
    pub http: reqwest::Client,
    /// the API's base — the issuer (`https://sso.example/auth/v1`)
    pub base_url: String,
    /// the API key as idra hands it out: `<name>$<secret>`
    pub api_key: String,
    /// where a new confidential client's secret is written (0600)
    pub secrets_dir: Option<PathBuf>,
}

const CODE: &str = "authorization_code";
const DEVICE: &str = "urn:ietf:params:oauth:grant-type:device_code";
const SERVICE: &str = "client_credentials";
const REFRESH: &str = "refresh_token";
const PASSWORD: &str = "password";

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or_default().to_string()
}

fn strs(v: &Value, k: &str) -> Vec<String> {
    v.get(k).and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

/// The flows the manifest's client asks for, in the manifest's order.
pub fn flows(c: &ClientSpec) -> Vec<&'static str> {
    let mut f = Vec::new();
    if c.standard_flow {
        f.push(CODE);
    }
    if c.device_flow {
        f.push(DEVICE);
    }
    if c.service_account {
        f.push(SERVICE);
    }
    f.push(REFRESH);
    if c.direct_grants {
        f.push(PASSWORD);
    }
    f
}

/// idra's client → the manifest's client (the settings the manifest names).
pub fn client_spec(have: &Value, want: &ClientSpec) -> ClientSpec {
    let granted = strs(have, "flows_enabled");
    let has = |f: &str| granted.iter().any(|g| g == f);
    let challenges = strs(have, "challenges");
    let mut settings = BTreeMap::new();
    for k in want.settings.keys() {
        let v = match k.as_str() {
            // the flows in the manifest's order, any other flow idra grants after them
            "flows_enabled" => {
                const ORDER: [&str; 4] = [CODE, DEVICE, SERVICE, REFRESH];
                let mut f: Vec<String> = ORDER.iter().filter(|f| has(f)).map(|f| f.to_string()).collect();
                f.extend(granted.iter().filter(|g| !ORDER.contains(&g.as_str())).cloned());
                f.join(" ")
            }
            "challenges" => challenges.join(" "),
            "access_token_alg" => s(have, "access_token_alg"),
            "id_token_alg" => s(have, "id_token_alg"),
            _ => continue,
        };
        settings.insert(k.clone(), v);
    }
    let code = has(CODE);
    ClientSpec {
        client_id: s(have, "id"),
        kind: want.kind,
        public: !have.get("confidential").and_then(Value::as_bool).unwrap_or(false),
        // a code login must carry an S256 challenge when the client names S256 and nothing weaker
        pkce: code && challenges.iter().any(|c| c == "S256") && !challenges.iter().any(|c| c == "plain"),
        standard_flow: code,
        device_flow: has(DEVICE),
        direct_grants: has(PASSWORD),
        service_account: has(SERVICE),
        redirect_uris: strs(have, "redirect_uris"),
        backchannel_logout_url: have.get("backchannel_logout_uri").and_then(Value::as_str).filter(|u| !u.is_empty()).map(str::to_string),
        default_scopes: strs(have, "default_scopes"),
        mappers: Vec::new(),
        settings,
    }
}

/// The body of idra's client update: the client as idra holds it (`have`,
/// its answer to a read), with the fields the manifest names set.
pub fn update_body(have: &Value, want: &ClientSpec) -> Value {
    let mut b = have.as_object().cloned().unwrap_or_default();
    b.remove("id");
    b.insert("confidential".into(), json!(!want.public));
    b.insert("enabled".into(), json!(true));
    b.insert("redirect_uris".into(), json!(want.redirect_uris));
    // AO's client grants exactly the manifest's flows (a flow granted beside them is drift, and goes)
    b.insert("flows_enabled".into(), json!(flows(want)));
    if want.pkce {
        b.insert("challenges".into(), json!(want.settings.get("challenges").map(|c| c.split_whitespace().map(str::to_string).collect::<Vec<_>>()).unwrap_or_else(|| vec!["S256".to_string()])));
    }
    for k in ["access_token_alg", "id_token_alg"] {
        if let Some(v) = want.settings.get(k) {
            b.insert(k.into(), json!(v));
        }
    }
    if let Some(u) = &want.backchannel_logout_url {
        b.insert("backchannel_logout_uri".into(), json!(u));
    }
    // the default scopes the manifest names are added; a scope a client may ask for holds its defaults
    let mut defaults = strs(have, "default_scopes");
    for d in &want.default_scopes {
        if !defaults.contains(d) {
            defaults.push(d.clone());
        }
    }
    let mut scopes = strs(have, "scopes");
    for d in &defaults {
        if !scopes.contains(d) {
            scopes.push(d.clone());
        }
    }
    b.insert("default_scopes".into(), json!(defaults));
    b.insert("scopes".into(), json!(scopes));
    // what idra's update asks for and a client read before these fields existed may lack
    for (k, d) in [("auth_code_lifetime", json!(60)), ("access_token_lifetime", json!(1800)), ("force_mfa", json!(false)), ("claims_at_root", json!(false))] {
        b.entry(k.to_string()).or_insert(d);
    }
    Value::Object(b)
}

impl Idra {
    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url.trim_end_matches('/'))
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let mut r = self.http.request(method.clone(), self.url(path)).header(reqwest::header::AUTHORIZATION, format!("API-Key {}", self.api_key));
        if let Some(b) = body {
            r = r.json(b);
        }
        let r = r.send().await.map_err(|e| IdprError::Provider(format!("{path}: {e}")))?;
        json_of(r, &format!("{method} {path}")).await
    }

    async fn names(&self, path: &str) -> Result<Vec<String>> {
        let v = self.call(reqwest::Method::GET, path, None).await?;
        Ok(v.as_array().into_iter().flatten().map(|x| s(x, "name")).collect())
    }

    async fn clients(&self) -> Result<Vec<Value>> {
        Ok(self.call(reqwest::Method::GET, "/clients", None).await?.as_array().cloned().unwrap_or_default())
    }

    fn keep_secret(&self, client: &str, secret: &str) -> Result<Option<PathBuf>> {
        let Some(d) = &self.secrets_dir else { return Ok(None) };
        std::fs::create_dir_all(d).map_err(|e| IdprError::Config(format!("{}: {e}", d.display())))?;
        let f = d.join(format!("idra-{client}.secret"));
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut h = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&f).map_err(|e| IdprError::Config(format!("{}: {e}", f.display())))?;
        h.write_all(format!("{secret}\n").as_bytes()).map_err(|e| IdprError::Config(e.to_string()))?;
        Ok(Some(f))
    }
}

#[async_trait]
impl Manager for Idra {
    async fn read(&self, want: &Manifest) -> Result<Observed> {
        if want.idp != IdpKind::Idra {
            return Err(IdprError::Config(format!("a {} manifest given to the idra driver", want.idp.as_str())));
        }
        let have_roles = self.names("/roles").await?;
        let have_groups = self.names("/groups").await?;
        let all = self.clients().await?;
        // idra's roles carry no description: the manifest's own stands (nothing to compare)
        let roles: Vec<RoleSpec> = want.roles.iter().filter(|r| have_roles.contains(&r.name)).cloned().collect();
        let groups: Vec<String> = want.groups.iter().filter(|g| have_groups.contains(g)).cloned().collect();
        let clients: Vec<ClientSpec> = want.clients.iter().filter_map(|c| all.iter().find(|h| s(h, "id") == c.client_id).map(|h| client_spec(h, c))).collect();
        let info = vec![format!("idra at {}: {} of {} clients, {} of {} roles, {} of {} groups of the manifest are there", self.base_url, clients.len(), want.clients.len(), roles.len(), want.roles.len(), groups.len(), want.groups.len())];
        Ok(Observed { manifest: Manifest { idp: IdpKind::Idra, realm: want.realm.clone(), realm_attributes: BTreeMap::new(), clients, roles, groups, step_up: want.step_up.clone(), notes: Vec::new() }, info })
    }

    async fn apply(&self, want: &Manifest, plan: &Drift) -> Result<Vec<String>> {
        let mut done = Vec::new();
        let have_roles = self.names("/roles").await?;
        let have_groups = self.names("/groups").await?;
        let all = self.clients().await?;
        for (kind, name) in touched(plan) {
            match kind.as_str() {
                "role" => {
                    if want.roles.iter().any(|r| r.name == name) && !have_roles.contains(&name) {
                        self.call(reqwest::Method::POST, "/roles", Some(&json!({"role": name}))).await?;
                        done.push(format!("role {name}: created"));
                    }
                }
                "group" => {
                    if want.groups.contains(&name) && !have_groups.contains(&name) {
                        self.call(reqwest::Method::POST, "/groups", Some(&json!({"group": name}))).await?;
                        done.push(format!("group {name}: created"));
                    }
                }
                "client" => {
                    let Some(c) = want.clients.iter().find(|c| c.client_id == name) else { continue };
                    let path = format!("/clients/{}", c.client_id);
                    match all.iter().find(|h| s(h, "id") == c.client_id) {
                        None => {
                            let made = self.call(reqwest::Method::POST, "/clients", Some(&json!({"id": c.client_id, "name": format!("AO {}", c.client_id), "confidential": !c.public, "redirect_uris": c.redirect_uris}))).await?;
                            self.call(reqwest::Method::PUT, &path, Some(&update_body(&made, c))).await?;
                            let mut line = format!("client {}: created ({})", c.client_id, if c.public { "public" } else { "confidential" });
                            if !c.public {
                                // the secret idra made: read once (the key's Secrets right), kept 0600, never printed
                                match self.call(reqwest::Method::POST, &format!("{path}/secret"), None).await {
                                    Ok(v) => match v.get("secret").and_then(Value::as_str).filter(|x| !x.is_empty()).map(|x| self.keep_secret(&c.client_id, x)).transpose()?.flatten() {
                                        Some(f) => line.push_str(&format!(", its secret in {}", f.display())),
                                        None => line.push_str(", its secret stays in idra (no secrets directory)"),
                                    },
                                    Err(_) => line.push_str(", its secret stays in idra (the API key may not read secrets)"),
                                }
                            }
                            done.push(line);
                        }
                        Some(h) => {
                            self.call(reqwest::Method::PUT, &path, Some(&update_body(h, c))).await?;
                            done.push(format!("client {}: flows, challenges, redirects, scopes, token algorithms", c.client_id));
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
    use idpr_core::manifest::drift;
    use idpr_core::profile::{ao_estate_app, idra_manifest};
    use std::sync::{Arc, Mutex};

    fn manifest() -> Manifest {
        idra_manifest(&ao_estate_app("idra", "ao-fleet", vec!["https://ao/cb".into()], "ao-cli"))
    }

    /// idra's client as its API answers (ClientResponse), made from a new client's defaults.
    fn fresh(id: &str, confidential: bool, redirects: &[String]) -> Value {
        json!({"id": id, "name": format!("AO {id}"), "enabled": true, "confidential": confidential, "redirect_uris": redirects, "post_logout_redirect_uris": null, "allowed_origins": null,
               "flows_enabled": ["authorization_code"], "access_token_alg": "EdDSA", "id_token_alg": "EdDSA", "auth_code_lifetime": 60, "access_token_lifetime": 1800,
               "scopes": ["openid", "email", "profile", "groups"], "default_scopes": ["openid"], "challenges": ["S256"], "force_mfa": false, "claims_at_root": false})
    }

    #[test]
    fn a_client_round_trips_through_idras_update() {
        let m = manifest();
        for c in &m.clients {
            let body = update_body(&fresh(&c.client_id, !c.public, &c.redirect_uris), c);
            let mut have = body.clone();
            have["id"] = json!(c.client_id);
            let mut back = client_spec(&have, c);
            // more default scopes than the manifest names are idra's; the manifest's must be among them
            assert!(c.default_scopes.iter().all(|s| back.default_scopes.contains(s)), "{}", c.client_id);
            back.default_scopes = c.default_scopes.clone();
            assert_eq!(&back, c, "{}", c.client_id);
        }
    }

    #[test]
    fn the_update_keeps_what_the_manifest_does_not_name() {
        let m = manifest();
        let cli = m.clients.iter().find(|c| c.client_id == "ao-cli").unwrap();
        let mut have = fresh("ao-cli", false, &[]);
        have["access_token_lifetime"] = json!(300);
        have["scopes"] = json!(["openid", "custom"]);
        have["default_scopes"] = json!(["openid", "custom"]);
        have["flows_enabled"] = json!(["authorization_code", "urn:ietf:params:oauth:grant-type:token-exchange"]);
        have["claims"] = json!({"tier": "gold"});
        let b = update_body(&have, cli);
        assert!(b.get("id").is_none(), "the id is the path's");
        assert_eq!(b["access_token_lifetime"], 300);
        assert_eq!(b["claims"], json!({"tier": "gold"}));
        assert_eq!(b["confidential"], false);
        let flows = strs(&b, "flows_enabled");
        assert_eq!(flows, [CODE, DEVICE, REFRESH], "exactly the manifest's flows");
        let (scopes, defaults) = (strs(&b, "scopes"), strs(&b, "default_scopes"));
        assert!(defaults.contains(&"custom".to_string()) && defaults.contains(&"groups".to_string()));
        assert!(defaults.iter().all(|d| scopes.contains(d)), "a default scope is a scope the client may ask for");
    }

    #[test]
    fn a_weaker_client_drifts() {
        let m = manifest();
        let gui = m.clients.iter().find(|c| c.client_id == "ao-fleet").unwrap();
        let mut have = update_body(&fresh("ao-fleet", true, &gui.redirect_uris), gui);
        have["id"] = json!("ao-fleet");
        have["challenges"] = json!(["S256", "plain"]);
        have["access_token_alg"] = json!("RS256");
        have["flows_enabled"] = json!(["authorization_code", "password", "refresh_token"]);
        let back = client_spec(&have, gui);
        assert!(!back.pkce && back.direct_grants);
        let d = drift(&Manifest { clients: vec![gui.clone()], roles: vec![], groups: vec![], ..m.clone() }, &Manifest { clients: vec![back], roles: vec![], groups: vec![], ..m.clone() });
        let paths: Vec<&str> = d.items.iter().map(|i| i.path.as_str()).collect();
        for p in ["clients.ao-fleet.pkce", "clients.ao-fleet.direct_grants", "clients.ao-fleet.settings.access_token_alg", "clients.ao-fleet.settings.challenges", "clients.ao-fleet.settings.flows_enabled"] {
            assert!(paths.contains(&p), "{p} in {paths:?}");
        }
    }

    // ── a stand-in of idra's API (the shapes of op/idra's api_types): read, drift, apply, no drift ──

    #[derive(Default)]
    struct State {
        clients: Vec<Value>,
        roles: Vec<String>,
        groups: Vec<String>,
        calls: Vec<String>,
    }
    type Shared = Arc<Mutex<State>>;

    fn authed(h: &axum::http::HeaderMap) -> bool {
        h.get("authorization").and_then(|v| v.to_str().ok()) == Some("API-Key ao$s3cret")
    }

    async fn stand_in(state: Shared) -> String {
        use axum::extract::{Path, State as St};
        use axum::http::{HeaderMap, StatusCode};
        use axum::routing::{get, post};
        use axum::Json;
        let deny = || (StatusCode::UNAUTHORIZED, Json(json!({"error": "Unauthorized", "message": "Invalid API-Key"})));
        let named = |v: &[String]| Json(Value::Array(v.iter().map(|n| json!({"id": n, "name": n})).collect()));
        let app = axum::Router::new()
            .route(
                "/auth/v1/roles",
                get(move |St(s): St<Shared>, h: HeaderMap| async move { if authed(&h) { Ok(named(&s.lock().unwrap().roles)) } else { Err(deny()) } }).post(|St(s): St<Shared>, h: HeaderMap, Json(b): Json<Value>| async move {
                    if !authed(&h) {
                        return Err((StatusCode::UNAUTHORIZED, Json(json!({"message": "Invalid API-Key"}))));
                    }
                    let n = b["role"].as_str().unwrap_or_default().to_string();
                    let mut s = s.lock().unwrap();
                    s.calls.push(format!("POST role {n}"));
                    s.roles.push(n.clone());
                    Ok(Json(json!({"id": n, "name": n})))
                }),
            )
            .route(
                "/auth/v1/groups",
                get(move |St(s): St<Shared>, h: HeaderMap| async move { if authed(&h) { Ok(named(&s.lock().unwrap().groups)) } else { Err((StatusCode::UNAUTHORIZED, Json(json!({"message": "Invalid API-Key"})))) } }).post(
                    |St(s): St<Shared>, Json(b): Json<Value>| async move {
                        let n = b["group"].as_str().unwrap_or_default().to_string();
                        let mut s = s.lock().unwrap();
                        s.calls.push(format!("POST group {n}"));
                        s.groups.push(n.clone());
                        Json(json!({"id": n, "name": n}))
                    },
                ),
            )
            .route(
                "/auth/v1/clients",
                get(|St(s): St<Shared>| async move { Json(Value::Array(s.lock().unwrap().clients.clone())) }).post(|St(s): St<Shared>, Json(b): Json<Value>| async move {
                    let id = b["id"].as_str().unwrap_or_default().to_string();
                    let redirects: Vec<String> = b["redirect_uris"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect()).unwrap_or_default();
                    let c = fresh(&id, b["confidential"].as_bool().unwrap_or(false), &redirects);
                    let mut s = s.lock().unwrap();
                    s.calls.push(format!("POST client {id}"));
                    s.clients.push(c.clone());
                    Json(c)
                }),
            )
            .route(
                "/auth/v1/clients/:id",
                axum::routing::put(|St(s): St<Shared>, Path(id): Path<String>, Json(mut b): Json<Value>| async move {
                    // idra's update refuses a body without these
                    for k in ["confidential", "redirect_uris", "enabled", "flows_enabled", "access_token_alg", "id_token_alg", "auth_code_lifetime", "access_token_lifetime", "scopes", "default_scopes", "force_mfa"] {
                        if b.get(k).is_none() {
                            return Err((StatusCode::BAD_REQUEST, Json(json!({"message": format!("missing field {k}")}))));
                        }
                    }
                    b["id"] = json!(id);
                    let mut s = s.lock().unwrap();
                    s.calls.push(format!("PUT client {id}"));
                    let Some(c) = s.clients.iter_mut().find(|c| c["id"] == json!(id)) else { return Err((StatusCode::NOT_FOUND, Json(json!({"message": "no such client"})))) };
                    *c = b.clone();
                    Ok(Json(b))
                }),
            )
            .route(
                "/auth/v1/clients/:id/secret",
                post(|St(s): St<Shared>, Path(id): Path<String>| async move {
                    s.lock().unwrap().calls.push(format!("POST secret {id}"));
                    Json(json!({"id": id, "confidential": true, "secret": "made-by-idra"}))
                }),
            )
            .with_state(state);
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        format!("http://{addr}/auth/v1")
    }

    #[tokio::test]
    async fn read_drift_apply_and_no_drift_after_it() {
        let state: Shared = Arc::new(Mutex::new(State { roles: vec!["ao-viewer".into(), "rauthy_admin".into()], clients: vec![fresh("other-app", true, &[])], ..State::default() }));
        let base = stand_in(state.clone()).await;
        let d = tempfile::tempdir().unwrap();
        let idra = Idra { http: idpr_oidc::http_client(None, std::time::Duration::from_secs(10)).unwrap(), base_url: format!("{base}/"), api_key: "ao$s3cret".into(), secrets_dir: Some(d.path().join("secrets")) };
        let want = manifest();
        let (plan, seen) = crate::diff(&idra, &want).await.unwrap();
        assert!(seen.info[0].contains("0 of 2 clients"), "{:?}", seen.info);
        let paths: Vec<&str> = plan.items.iter().map(|i| i.path.as_str()).collect();
        assert!(paths.contains(&"clients.ao-fleet") && paths.contains(&"clients.ao-cli") && paths.contains(&"groups.ao-users"), "{paths:?}");
        assert!(!paths.iter().any(|p| p.starts_with("roles.ao-viewer")), "a role that is there does not drift (idra's roles have no description)");
        assert!(state.lock().unwrap().calls.is_empty(), "a diff changes nothing");

        let (report, left) = crate::apply(&idra, &want).await.unwrap();
        assert!(left.is_empty(), "{:?}", left.items);
        assert!(report.applied.iter().any(|l| l.starts_with("client ao-fleet: created (confidential), its secret in ")), "{:?}", report.applied);
        assert!(report.applied.iter().any(|l| l == "client ao-cli: created (public)"));
        assert!(!report.applied.iter().any(|l| l.contains("made-by-idra")), "the secret is never in the report");
        let f = d.path().join("secrets/idra-ao-fleet.secret");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "made-by-idra\n");
        assert_eq!(std::fs::metadata(&f).unwrap().permissions().mode() & 0o777, 0o600);
        {
            let s = state.lock().unwrap();
            assert!(s.clients.iter().any(|c| c["id"] == "other-app" && c["flows_enabled"] == json!(["authorization_code"])), "a client outside AO's footprint is not touched");
            assert!(s.roles.contains(&"rauthy_admin".to_string()) && !s.calls.iter().any(|c| c.contains("DELETE")));
            assert!(!s.calls.iter().any(|c| c == "POST role ao-viewer"), "what is there is not made again");
        }
        // a second apply changes nothing
        let calls = state.lock().unwrap().calls.len();
        let (again, left) = crate::apply(&idra, &want).await.unwrap();
        assert!(again.applied.is_empty() && left.is_empty());
        assert_eq!(state.lock().unwrap().calls.len(), calls);

        // a change behind idpr's back is seen and put right; idra's own fields stay
        {
            let mut s = state.lock().unwrap();
            let c = s.clients.iter_mut().find(|c| c["id"] == "ao-cli").unwrap();
            c["flows_enabled"] = json!(["authorization_code", "refresh_token"]);
            c["access_token_lifetime"] = json!(300);
        }
        let (plan, _) = crate::diff(&idra, &want).await.unwrap();
        assert!(plan.items.iter().any(|i| i.path == "clients.ao-cli.device_flow"), "{:?}", plan.items);
        let (fixed, left) = crate::apply(&idra, &want).await.unwrap();
        assert!(left.is_empty() && fixed.applied.len() == 1, "{:?}", fixed.applied);
        assert_eq!(state.lock().unwrap().clients.iter().find(|c| c["id"] == "ao-cli").unwrap()["access_token_lifetime"], 300);
    }

    #[tokio::test]
    async fn a_refused_key_and_another_manifest_are_said() {
        let state: Shared = Arc::new(Mutex::new(State::default()));
        let base = stand_in(state).await;
        let idra = Idra { http: idpr_oidc::http_client(None, std::time::Duration::from_secs(10)).unwrap(), base_url: base, api_key: "ao$n0t-the-key".into(), secrets_dir: None };
        let e = crate::diff(&idra, &manifest()).await.unwrap_err().to_string();
        assert!(e.contains("401") && !e.contains("n0t-the-key"), "{e}");
        let kc = idpr_core::profile::keycloak_manifest(&ao_estate_app("ao", "ao-fleet", vec![], ""));
        assert!(idra.read(&kc).await.unwrap_err().to_string().contains("given to the idra driver"));
    }
}
