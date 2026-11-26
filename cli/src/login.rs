//! THE COMMAND LINE'S LOGINS at the estate's provider:
//!
//! - `login code` — the authorization code with PKCE to a loopback redirect
//!   (RFC 8252): idnt listens on the redirect's port, the person opens the
//!   address it prints, the provider sends the browser back with the code;
//! - `login device` — the device authorization grant (RFC 8628): idnt prints
//!   the code and the address, the person approves on any device, idnt
//!   polls;
//! - `login saml` — SP-initiated SAML: idnt listens on the loopback
//!   assertion consumer address, the browser posts the response there;
//! - `check assertion` — a SAML response captured elsewhere;
//! - `logout` — the kept token dropped.
//!
//! A login's step-up (`--min`, `--max-age`) rides on the start in the
//! provider's words; a login that comes back short is refused (never a
//! second loop). The provider's access token is kept for the person in
//! `$HOME/.ao/idnt/<provider>.json` (0600 in a 0700 directory;
//! `AO_IDNT_TOKEN_DIR` names another) — `--cached` hands it to the reads.
//! A token is never printed.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use idnt_core::{AoPrincipal, AssuranceLevel, AssuranceMapper, ClaimMapper, ClaimPathMapper, ExternalSubject, LinkOutcome, PrincipalKind, RawIdentity, Requirement, SessionRef, SessionSource, TenantId};
use idnt_oidc::verify_id_token;
use serde_json::{json, Value};

use crate::provider::{self, Estate};
use crate::Fail;

/// Where the person's provider tokens are kept.
pub fn token_dir() -> PathBuf {
    match std::env::var("AO_IDNT_TOKEN_DIR").ok().filter(|d| !d.is_empty()) {
        Some(d) => PathBuf::from(d),
        None => match std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            Some(h) => PathBuf::from(h).join(".ao").join(idnt_core::FAMILY),
            None => idnt_core::config::ao_home().join("config").join(idnt_core::FAMILY).join("tokens"),
        },
    }
}

/// The file of a provider's kept token.
pub fn token_file(provider: &str) -> PathBuf {
    token_dir().join(format!("{provider}.json"))
}

fn write_private(f: &Path, body: &str) -> Result<(), Fail> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(d) = f.parent() {
        if !d.exists() {
            std::fs::create_dir_all(d).map_err(|e| Fail(1, format!("{}: {e}", d.display())))?;
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
    }
    let tmp = f.with_extension("tmp");
    let mut h = std::fs::OpenOptions::new().create(true).write(true).truncate(true).mode(0o600).open(&tmp).map_err(|e| Fail(1, format!("{}: {e}", tmp.display())))?;
    h.write_all(body.as_bytes()).map_err(|e| Fail(1, e.to_string()))?;
    std::fs::rename(&tmp, f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))
}

/// The kept access token of a provider (`--cached`): refused when absent,
/// readable by others, or ended.
pub fn cached_token(provider: &str) -> Result<String, Fail> {
    let f = token_file(provider);
    use std::os::unix::fs::PermissionsExt;
    let m = std::fs::metadata(&f).map_err(|_| Fail(1, format!("no kept token of '{provider}' — `aoex idnt login code` or `login device` first")))?;
    if m.permissions().mode() & 0o077 != 0 {
        return Err(Fail(1, format!("{} is readable by others — refused (remove it and log in again)", f.display())));
    }
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?;
    if v.get("expires_at").and_then(Value::as_i64).is_some_and(|e| e <= time::OffsetDateTime::now_utc().unix_timestamp()) {
        return Err(Fail(1, format!("the kept token of '{provider}' has ended — log in again")));
    }
    v.get("access_token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string).ok_or_else(|| Fail(1, format!("{}: no access token", f.display())))
}

/// What a login asks for (`--min`, `--max-age`).
pub fn requirement(min: Option<&str>, max_age: Option<&str>) -> Result<Option<Requirement>, Fail> {
    let min = match min.filter(|m| !m.is_empty()) {
        Some(m) => Some(AssuranceLevel::parse(m).ok_or_else(|| Fail(1, format!("--min {m}: aal1, aal2 or aal3")))?),
        None => None,
    };
    let max_age = match max_age.filter(|m| !m.is_empty()) {
        Some(a) => Some(idnt_core::policy::parse_duration(a)?),
        None => None,
    };
    Ok(match (min, max_age) {
        (None, None) => None,
        (m, a) => Some(Requirement { min: m.unwrap_or(AssuranceLevel::Aal1), max_age: a }),
    })
}

/// A login that came back short of what it asked is refused (once).
fn meets(p: &AoPrincipal, req: &Option<Requirement>) -> Result<(), Fail> {
    let Some(r) = req else { return Ok(()) };
    if p.assurance.level < r.min {
        return Err(Fail(1, format!("the login came back short: {} asked, {} proven ({}) — refused, no second attempt", r.min, p.assurance.level, p.assurance.raw.reasoning)));
    }
    if let Some(max) = r.max_age {
        let ok = p.assurance.auth_time.is_some_and(|t| (time::OffsetDateTime::now_utc() - t).unsigned_abs() <= max + Duration::from_secs(60));
        if !ok {
            return Err(Fail(1, format!("the login came back without a fresh authentication (max age {}) — refused", idnt_core::policy::format_duration(max))));
        }
    }
    Ok(())
}

/// The step-up parameters of a login (`prompt=login` too when a fresh
/// login is asked with a maximum age).
fn extra(e: &Estate, req: &Option<Requirement>) -> Vec<(String, String)> {
    match req {
        Some(r) => idnt_core::profile::step_up_params(&e.profile, r),
        None => Vec::new(),
    }
}

/// The principal of a login's tokens: the access token when it is a JWT
/// for AO's audience, else the ID token's verified claims.
async fn principal_of_tokens(e: &Estate, disc: &idnt_oidc::Discovery, client_id: &str, tokens: &idnt_oidc::TokenSet, nonce: Option<&str>) -> Result<(AoPrincipal, &'static str, &'static str), Fail> {
    let idv = e.validator(disc, &[client_id]).await?;
    let id_raw = match &tokens.id_token {
        Some(t) => Some(verify_id_token(&idv, t, client_id, nonce).await?),
        None => None,
    };
    let audience = e.audience();
    let av = e.validator(disc, &[audience.as_str()]).await?;
    let auth = e.authenticator(av.clone())?;
    let (raw, from) = match av.validate(&tokens.access_token).await {
        Ok(raw) => (raw, "access token"),
        Err(err) => match id_raw.clone() {
            Some(r) => {
                eprintln!("note: the access token is not a JWT for the audience {audience} ({err}) — the principal is the ID token's");
                (r, "ID token")
            }
            None => return Err(err.into()),
        },
    };
    let p = match (auth.principal_of(&raw).await, &id_raw, from) {
        (Ok(p), _, _) => p,
        // an access token without the name (Rauthy's carries no preferred_username): the ID token's claims
        (Err(idnt_core::IdntError::Claim(m)), Some(r), "access token") => {
            eprintln!("note: the access token lacks a claim ({m}) — the principal is the ID token's");
            return finish(e, auth.principal_of(r).await?, "ID token").await;
        }
        (Err(err), _, _) => return Err(err.into()),
    };
    finish(e, p, from).await
}

async fn finish(e: &Estate, p: AoPrincipal, from: &'static str) -> Result<(AoPrincipal, &'static str, &'static str), Fail> {
    let link = match e.links().resolve(&p.tenant, &p.subject, &p.username).await? {
        LinkOutcome::Linked(_) => "linked",
        LinkOutcome::FirstLogin(_) => "first login",
    };
    Ok((p, link, from))
}

fn keep(e: &Estate, tokens: &idnt_oidc::TokenSet, flow: &str) -> Result<PathBuf, Fail> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let body = json!({
        "provider": e.provider.name, "issuer": e.provider.issuer, "flow": flow, "obtained_at": now,
        "expires_at": tokens.expires_in.map(|s| now + s as i64), "scope": tokens.scope,
        "access_token": tokens.access_token, "id_token": tokens.id_token,
    });
    let f = token_file(&e.provider.name);
    write_private(&f, &format!("{}\n", serde_json::to_string_pretty(&body).unwrap_or_default()))?;
    Ok(f)
}

fn say_where(url_file: Option<&Path>, what: &str) -> Result<(), Fail> {
    if let Some(f) = url_file.filter(|f| !f.as_os_str().is_empty()) {
        write_private(f, &format!("{what}\n"))?;
    }
    Ok(())
}

/// One HTTP request on the listener: (method, path with query, body).
fn accept_one(l: &TcpListener, deadline: Instant) -> Result<(std::net::TcpStream, String, String, String), Fail> {
    l.set_nonblocking(true).map_err(|e| Fail(1, e.to_string()))?;
    loop {
        match l.accept() {
            Ok((mut s, _)) => {
                s.set_nonblocking(false).ok();
                s.set_read_timeout(Some(Duration::from_secs(10))).ok();
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                // the head, then the body by Content-Length
                loop {
                    let n = s.read(&mut chunk).map_err(|e| Fail(1, format!("the browser's request: {e}")))?;
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = find(&buf, b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                        if len > 1 << 20 {
                            return Err(Fail(1, "the browser's request is too large".into()));
                        }
                        while buf.len() < end + 4 + len {
                            let n = s.read(&mut chunk).map_err(|e| Fail(1, format!("the browser's request: {e}")))?;
                            if n == 0 {
                                break;
                            }
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let mut first = head.lines().next().unwrap_or("").split_whitespace();
                        let (m, p) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
                        let body = String::from_utf8_lossy(&buf[end + 4..]).to_string();
                        return Ok((s, m, p, body));
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() > deadline {
                    return Err(Fail(1, "no answer from the browser in time — start the login again".into()));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(Fail(1, e.to_string())),
        }
    }
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn answer(mut s: std::net::TcpStream, ok: bool, text: &str) {
    let body = format!("<!doctype html><title>AO login</title><p>{}</p>", text.replace('<', "&lt;"));
    let _ = write!(s, "HTTP/1.1 {}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", if ok { "200 OK" } else { "400 Bad Request" }, body.len());
}

fn form(body: &str) -> BTreeMap<String, String> {
    reqwest::Url::parse(&format!("x:/?{body}")).map(|u| u.query_pairs().map(|(k, v)| (k.into_owned(), v.into_owned())).collect()).unwrap_or_default()
}

/// A loopback address's host:port and path.
fn loopback(u: &str, what: &str) -> Result<(String, String), Fail> {
    let url = reqwest::Url::parse(u).map_err(|e| Fail(1, format!("{what} {u}: {e}")))?;
    let host = url.host_str().unwrap_or("");
    if url.scheme() != "http" || !matches!(host, "127.0.0.1" | "localhost" | "[::1]" | "::1") {
        return Err(Fail(1, format!("{what} {u}: the command line listens on the loopback only (http://127.0.0.1:<port>/…)")));
    }
    let port = url.port().ok_or_else(|| Fail(1, format!("{what} {u}: name the port")))?;
    Ok((format!("{}:{port}", if host == "localhost" { "127.0.0.1" } else { host.trim_matches(['[', ']']) }), url.path().to_string()))
}

pub struct LoginOpts<'a> {
    pub provider: Option<&'a str>,
    pub min: Option<&'a str>,
    pub max_age: Option<&'a str>,
    pub timeout: u64,
    pub url_file: Option<&'a Path>,
    pub json: bool,
}

fn show(p: &AoPrincipal, link: &str, extra: Value, json_out: bool) {
    if json_out {
        crate::print_json(&json!({"principal": p, "link": link, "login": extra}));
    } else {
        print!("{}", crate::principal_text(p, link));
        if let Some(o) = extra.as_object() {
            for (k, v) in o {
                println!("{k:<9} {}", v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string()));
            }
        }
    }
}

/// `login code`.
pub fn code(o: &LoginOpts) -> Result<(), Fail> {
    let e = provider::estate(o.provider)?;
    let req = requirement(o.min, o.max_age)?;
    let rt = crate::runtime()?;
    let disc = rt.block_on(e.discovery())?;
    let client = e.cli_client(disc.clone())?;
    let redirect = e.cli_redirect();
    let (bind, path) = loopback(&redirect, "the redirect")?;
    let l = TcpListener::bind(&bind).map_err(|err| Fail(1, format!("{bind}: {err} — another login may be listening")))?;
    let start = client.code_start(&redirect, &e.cfg.cli.scopes, &extra(&e, &req))?;
    say_where(o.url_file, &start.url)?;
    eprintln!("open this address in a browser to log in at {} ({}):\n{}", e.provider.name, e.provider.issuer, start.url);
    let deadline = Instant::now() + Duration::from_secs(o.timeout.max(10));
    let query = loop {
        let (s, _m, p, _b) = accept_one(&l, deadline)?;
        if !p.starts_with(&path) {
            answer(s, false, "not the login's address");
            continue;
        }
        let q: BTreeMap<String, String> = idnt_oidc::callback_query(&format!("http://x{p}")).unwrap_or_default();
        if q.get("state") != start.pending.get("state") {
            answer(s, false, "not this login's answer");
            continue;
        }
        answer(s, !q.contains_key("error"), if q.contains_key("error") { "The login was not completed — see the command line." } else { "AO: the login is complete — you may close this window." });
        break q;
    };
    let tokens = rt.block_on(client.code_finish(&query, &start.pending))?;
    let (p, link, from) = rt.block_on(principal_of_tokens(&e, &disc, &client.client_id, &tokens, start.pending.get("nonce").map(String::as_str)))?;
    meets(&p, &req)?;
    let f = keep(&e, &tokens, "code")?;
    show(&p, link, json!({"flow": "authorization code + PKCE", "from": from, "client": client.client_id, "kept": f}), o.json);
    Ok(())
}

/// `login device`.
pub fn device(o: &LoginOpts) -> Result<(), Fail> {
    let e = provider::estate(o.provider)?;
    let req = requirement(o.min, o.max_age)?;
    let rt = crate::runtime()?;
    let disc = rt.block_on(e.discovery())?;
    let client = e.cli_client(disc.clone())?;
    let da = rt.block_on(client.device_start(&e.cfg.cli.scopes, &extra(&e, &req)))?;
    let complete = da.verification_uri_complete.clone().unwrap_or_else(|| format!("{}?user_code={}", da.verification_uri, da.user_code));
    say_where(o.url_file, &complete)?;
    eprintln!("to log in at {}: open {} and enter the code {}\n(or open {complete})\nwaiting for the approval (the code ends in {} s) …", e.provider.name, da.verification_uri, da.user_code, da.expires_in);
    let mut da2 = da.clone();
    da2.expires_in = da.expires_in.min(o.timeout.max(10));
    let tokens = rt.block_on(client.device_poll(&da2, |d| tokio::time::sleep(d)))?;
    let (p, link, from) = rt.block_on(principal_of_tokens(&e, &disc, &client.client_id, &tokens, None))?;
    meets(&p, &req)?;
    let f = keep(&e, &tokens, "device")?;
    show(&p, link, json!({"flow": "device authorization (RFC 8628)", "from": from, "client": client.client_id, "kept": f}), o.json);
    Ok(())
}

/// `logout` — the kept token dropped.
pub fn logout(provider_name: Option<&str>) -> Result<(), Fail> {
    let name = match provider_name {
        Some(n) => n.to_string(),
        None => provider::estate(None)?.provider.name,
    };
    let f = token_file(&name);
    match std::fs::remove_file(&f) {
        Ok(()) => println!("logged out of {name}: {} removed (the provider's own session ends at its logout)", f.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("no kept token of {name}"),
        Err(e) => return Err(Fail(1, format!("{}: {e}", f.display()))),
    }
    Ok(())
}

// ── SAML ───────────────────────────────────────────────────────────────

/// idnt's `saml:` section as the service provider's configuration.
pub fn saml_config(cfg: &idnt_core::config::IdntConfig) -> Result<idnt_saml::SpConfig, Fail> {
    let s = cfg.saml.as_ref().ok_or_else(|| Fail(1, format!("no SAML provider configured (`saml:` in {})", idnt_core::config::config_path().display())))?;
    let (mut entity, mut sso, mut pems) = (s.idp_entity_id.clone(), s.idp_sso_url.clone(), Vec::new());
    if let Some(m) = &s.idp_metadata_file {
        let x = std::fs::read_to_string(m).map_err(|e| Fail(1, format!("saml: {}: {e}", m.display())))?;
        let (e2, s2, c) = idnt_saml::read_idp_metadata(&x)?;
        entity = entity.or(Some(e2));
        sso = sso.or(Some(s2));
        pems = c;
    }
    let c = idnt_saml::SpConfig {
        sp_entity_id: s.sp_entity_id.clone(),
        acs_url: s.acs_url.clone(),
        idp_entity_id: entity.unwrap_or_default(),
        idp_sso_url: sso.unwrap_or_default(),
        idp_cert_files: s.idp_cert_files.clone(),
        name_id_format: s.name_id_format.clone().unwrap_or_else(idnt_saml::default_name_id_format),
        idp_cert_pems: pems,
    };
    c.validate()?;
    Ok(c)
}

/// A verified SAML identity → the principal (the SAML profile, the
/// estate's overrides). op/user's identity file has no SAML provider: the
/// account is the mapped name; a link is reported when op/user holds one.
fn saml_principal(cfg: &idnt_core::config::IdntConfig, id: &idnt_saml::SamlIdentity) -> Result<AoPrincipal, Fail> {
    let mut prof = idnt_core::profile::saml();
    if cfg.profile.as_deref() == Some("saml") {
        if let Some(m) = cfg.mapping.clone() {
            prof.mapping = m;
        }
        if let Some(a) = cfg.assurance.clone() {
            prof.assurance = a;
        }
    }
    let raw: RawIdentity = id.raw();
    let mapped = ClaimPathMapper.map(&raw, &prof.mapping)?;
    let mut assurance = idnt_core::TableAssuranceMapper.assess(&raw, &prof.assurance);
    assurance.raw.authn_context = id.class.clone();
    Ok(AoPrincipal {
        id: idnt_core::AoUserId(mapped.username.clone()),
        tenant: TenantId::default(),
        kind: PrincipalKind::Person,
        subject: ExternalSubject { issuer: raw.issuer.clone(), sub: raw.subject.clone() },
        username: mapped.username,
        email: mapped.email,
        display_name: mapped.display_name,
        groups: mapped.groups,
        idp_roles: mapped.idp_roles,
        assurance,
        session: SessionRef { source: SessionSource::IdpToken, id: id.session_index.clone().unwrap_or_default(), provider: Some(format!("saml:{}", raw.issuer)), expires: None },
    })
}

fn seen_file() -> PathBuf {
    PathBuf::from(std::env::var("AO_DATA").ok().filter(|d| !d.is_empty()).unwrap_or_else(|| "/dat/ao".into())).join(idnt_core::FAMILY).join("saml-seen")
}

fn consume(cfg: &idnt_core::config::IdntConfig, sp: &idnt_saml::SpConfig, response: &str, request_id: Option<&str>, unsolicited: bool) -> Result<(AoPrincipal, idnt_saml::SamlIdentity), Fail> {
    let now = time::OffsetDateTime::now_utc();
    let r = response.trim();
    let id = if r.starts_with('<') { sp.consume_xml(r, request_id, unsolicited, now)? } else { sp.consume(r, request_id, unsolicited, now)? };
    idnt_saml::consume_once(&seen_file(), &id.assertion_id, 24 * 3600)?;
    let p = saml_principal(cfg, &id)?;
    Ok((p, id))
}

/// `login saml`.
pub fn saml(o: &LoginOpts, force: bool) -> Result<(), Fail> {
    let cfg = provider::config()?;
    let sp = saml_config(&cfg)?;
    let req = requirement(o.min, o.max_age)?;
    let classes = req.as_ref().map(|r| idnt_saml::classes_for(&idnt_core::profile::saml().assurance.acr, r.min)).unwrap_or_default();
    let (bind, path) = loopback(&sp.acs_url, "the assertion consumer address")?;
    let l = TcpListener::bind(&bind).map_err(|err| Fail(1, format!("{bind}: {err}")))?;
    let start = sp.authn_request(&idnt_saml::Requested { classes, force_authn: force || req.as_ref().is_some_and(|r| r.max_age.is_some()) }, None)?;
    say_where(o.url_file, &start.url)?;
    eprintln!("open this address in a browser to log in at {}:\n{}", sp.idp_entity_id, start.url);
    let deadline = Instant::now() + Duration::from_secs(o.timeout.max(10));
    let resp = loop {
        let (s, m, p, body) = accept_one(&l, deadline)?;
        if m != "POST" || !p.starts_with(&path) {
            answer(s, false, "not the assertion consumer's request");
            continue;
        }
        let f = form(&body);
        let Some(r) = f.get("SAMLResponse").cloned() else {
            answer(s, false, "no SAMLResponse");
            continue;
        };
        answer(s, true, "AO: the SAML login reached the command line — you may close this window.");
        break r;
    };
    let (p, id) = consume(&cfg, &sp, &resp, Some(&start.request_id), false)?;
    meets(&p, &req)?;
    show(&p, "saml (the account is the NameID's mapping)", json!({"flow": "SAML web SSO (SP-initiated)", "signed": id.signed, "class": id.class}), o.json);
    Ok(())
}

/// `check assertion`.
pub fn check_assertion(response_file: &Path, request_id: Option<&str>, unsolicited: bool, json_out: bool) -> Result<(), Fail> {
    let cfg = provider::config()?;
    let sp = saml_config(&cfg)?;
    let text = if response_file.as_os_str() == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s).map_err(|e| Fail(1, format!("standard input: {e}")))?;
        s
    } else {
        std::fs::read_to_string(response_file).map_err(|e| Fail(1, format!("{}: {e}", response_file.display())))?
    };
    let (p, id) = consume(&cfg, &sp, &text, request_id.filter(|r| !r.is_empty()), unsolicited)?;
    show(&p, "saml (the account is the NameID's mapping)", json!({"signed": id.signed, "class": id.class, "assertion": id.assertion_id}), json_out);
    Ok(())
}
