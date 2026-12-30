//! THE COMMAND LINE'S LOGINS at the estate's provider:
//!
//! - `login code` — the authorization code with PKCE to a loopback redirect
//!   (RFC 8252): idpr listens on the redirect's port, the person opens the
//!   address it prints, the provider sends the browser back with the code;
//! - `login device` — the device authorization grant (RFC 8628): idpr prints
//!   the code and the address, the person approves on any device, idpr
//!   polls;
//! - `login saml` — SP-initiated SAML: idpr listens on the loopback
//!   assertion consumer address, the browser posts the response there;
//! - `check assertion` — a SAML response captured elsewhere;
//! - `logout` — the kept tokens revoked at the provider (RFC 7009) and dropped.
//!
//! A login's step-up (`--min`, `--max-age`) rides on the start in the
//! provider's words; a login that comes back short is refused (never a
//! second loop). The provider's access token is kept for the person in
//! `$HOME/.ao/idpr/<provider>.json` (0600 in a 0700 directory;
//! `AO_IDPR_TOKEN_DIR` names another) — `--cached true` hands it to the reads;
//! an ended one is renewed there with the kept refresh token.
//! With `cli.dpop: true` the token requests prove an ephemeral key (DPoP,
//! RFC 9449): the provider binds the tokens to it; the key is kept with
//! them (0600) for the renewal. A token or a key is never printed.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use idpr_core::{AoPrincipal, AssuranceLevel, AssuranceMapper, ClaimMapper, ClaimPathMapper, ExternalSubject, LinkOutcome, PrincipalKind, RawIdentity, Requirement, SessionRef, SessionSource, TenantId};
use idpr_oidc::verify_id_token;
use serde_json::{json, Value};

use crate::provider::{self, Estate};
use crate::Fail;

/// Where the person's provider tokens are kept.
pub fn token_dir() -> PathBuf {
    match idpr_core::env_renamed("TOKEN_DIR") {
        Some(d) => PathBuf::from(d),
        None => match std::env::var_os("HOME").filter(|h| !h.is_empty()) {
            Some(h) => {
                let at = |fam: &str| PathBuf::from(&h).join(".ao").join(fam);
                idpr_core::path_renamed(at(idpr_core::FAMILY), at(idpr_core::FAMILY_OLD_NAME))
            }
            None => idpr_core::config::ao_home().join("config").join(idpr_core::FAMILY).join("tokens"),
        },
    }
}

/// The file of a provider's kept token.
pub fn token_file(provider: &str) -> PathBuf {
    token_dir().join(format!("{provider}.json"))
}

pub fn write_private(f: &Path, body: &str) -> Result<(), Fail> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(d) = f.parent() {
        if !d.exists() {
            std::fs::create_dir_all(d).map_err(|e| Fail(1, format!("{}: {e}", d.display())))?;
            let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
        }
    }
    // a name of this process: two writers never share one
    let tmp = f.with_extension(format!("tmp{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut h = std::fs::OpenOptions::new().create_new(true).write(true).mode(0o600).open(&tmp).map_err(|e| Fail(1, format!("{}: {e}", tmp.display())))?;
    h.write_all(body.as_bytes()).and_then(|()| h.sync_all()).map_err(|e| Fail(1, format!("{}: {e}", tmp.display())))?;
    std::fs::rename(&tmp, f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))
}

/// The kept login of a provider: refused when absent or readable by others.
fn read_kept(provider: &str) -> Result<(PathBuf, Value), Fail> {
    let f = token_file(provider);
    if !f.exists() {
        return Err(Fail(1, format!("no kept token of '{provider}' — `aoex idpr login code` or `login device` first")));
    }
    let text = fndn_prim::secret::secret_text(&f).map_err(|e| Fail(1, format!("{e} — refused (remove it and log in again)")))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?;
    Ok((f, v))
}

/// How long before its end a kept access token is renewed.
const RENEW_BEFORE_SECS: i64 = 30;

/// The kept access token when it still holds; none when it is to be renewed.
fn holds(f: &Path, v: &Value) -> Result<Option<String>, Fail> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    if v.get("expires_at").and_then(Value::as_i64).is_some_and(|e| e <= now + RENEW_BEFORE_SECS) {
        return Ok(None);
    }
    v.get("access_token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(|t| Some(t.to_string())).ok_or_else(|| Fail(1, format!("{}: no access token", f.display())))
}

/// ONE RENEWAL AT A TIME: a refresh token works once, and a provider that
/// sees it twice ends the whole login. Who waited reads what the first kept.
fn renewing(f: &Path) -> Result<fndn_prim::durable::StoreLock, Fail> {
    fndn_prim::durable::StoreLock::exclusive(f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))
}

/// The kept access token of a provider (`--cached true`): refused when
/// absent or readable by others; an ended one (or one ending within 30 s)
/// is renewed with its kept refresh token (RFC 6749 §6) — the renewed
/// tokens are kept, a rotated refresh token replaces the old one; without
/// a refresh token, or when the provider refuses the refresh, log in again.
pub async fn cached_token(provider: &str) -> Result<String, Fail> {
    let (f, v) = read_kept(provider)?;
    if let Some(t) = holds(&f, &v)? {
        return Ok(t);
    }
    let _one = renewing(&f)?;
    // another command may have renewed it meanwhile
    let (f, v) = read_kept(provider)?;
    if let Some(t) = holds(&f, &v)? {
        return Ok(t);
    }
    let Some(rt) = v.get("refresh_token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(str::to_string) else {
        return Err(Fail(1, format!("the kept token of '{provider}' has ended and no refresh token is kept — log in again")));
    };
    let e = provider::estate(Some(provider))?;
    let disc = e.discovery().await?;
    let mut client = e.cli_client(disc)?;
    // a DPoP-bound refresh token is renewed with the key it is bound to
    if let Some(k) = v.get("dpop_key").and_then(Value::as_str) {
        client = client.with_dpop(std::sync::Arc::new(idpr_oidc::DpopKey::from_kept(k)?));
    }
    if let Some(kept_client) = v.get("client").and_then(Value::as_str) {
        if kept_client != client.client_id {
            return Err(Fail(1, format!("the kept token of '{provider}' was issued to the client {kept_client}, the command line's client is now {} — log in again", client.client_id)));
        }
    }
    let t = client.refresh(&rt, &[]).await.map_err(|err| Fail(1, format!("the kept token of '{provider}' has ended and its refresh was refused ({err}) — log in again")))?;
    let flow = v.get("flow").and_then(Value::as_str).unwrap_or("refresh").to_string();
    let mut t2 = t.clone();
    if t2.refresh_token.is_none() {
        t2.refresh_token = Some(rt);
    }
    keep_as(&e.provider.name, &e.provider.issuer, &client, &t2, &flow, v.get("obtained_at").and_then(Value::as_i64))?;
    eprintln!("note: the kept token of '{provider}' had ended — renewed with its refresh token{}", if t.refresh_token.is_some() { " (the refresh token rotated)" } else { "" });
    Ok(t.access_token)
}

/// What a login asks for (`--min`, `--max-age`).
pub fn requirement(min: Option<&str>, max_age: Option<&str>) -> Result<Option<Requirement>, Fail> {
    let min = match min.filter(|m| !m.is_empty()) {
        Some(m) => Some(AssuranceLevel::parse(m).ok_or_else(|| Fail(1, format!("--min {m}: aal1, aal2 or aal3")))?),
        None => None,
    };
    let max_age = match max_age.filter(|m| !m.is_empty()) {
        Some(a) => Some(idpr_core::policy::parse_duration(a)?),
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
            return Err(Fail(1, format!("the login came back without a fresh authentication (max age {}) — refused", idpr_core::policy::format_duration(max))));
        }
    }
    Ok(())
}

/// The step-up parameters of a login (`prompt=login` too when a fresh
/// login is asked with a maximum age).
fn extra(e: &Estate, req: &Option<Requirement>) -> Vec<(String, String)> {
    match req {
        Some(r) => idpr_core::profile::step_up_params(&e.profile, r),
        None => Vec::new(),
    }
}

/// The principal of a login's tokens: the access token when it is a JWT
/// for AO's audience, else the ID token's verified claims.
async fn principal_of_tokens(e: &Estate, disc: &idpr_oidc::Discovery, client_id: &str, tokens: &idpr_oidc::TokenSet, nonce: Option<&str>) -> Result<(AoPrincipal, &'static str, &'static str), Fail> {
    let idv = e.validator(disc, &[client_id]).await?;
    let id_raw = match &tokens.id_token {
        Some(t) => Some(verify_id_token(&idv, t, client_id, nonce).await?),
        None => None,
    };
    let audience = e.audience();
    let av = e.validator(disc, &[audience.as_str()]).await?;
    let auth = e.authenticator(av.clone())?;
    let (raw, from) = match av.validate_access(&tokens.access_token).await {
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
        (Err(idpr_core::IdprError::Claim(m)), Some(r), "access token") => {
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

fn keep(e: &Estate, client: &idpr_oidc::OidcClient, tokens: &idpr_oidc::TokenSet, flow: &str) -> Result<PathBuf, Fail> {
    keep_as(&e.provider.name, &e.provider.issuer, client, tokens, flow, None)
}

/// Keep a login's tokens for the person (0600): the access token, the ID
/// token, the refresh token (renewal, revocation at logout), the client.
fn keep_as(provider: &str, issuer: &str, client: &idpr_oidc::OidcClient, tokens: &idpr_oidc::TokenSet, flow: &str, first: Option<i64>) -> Result<PathBuf, Fail> {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let body = json!({
        "provider": provider, "issuer": issuer, "client": client.client_id, "flow": flow, "obtained_at": first.unwrap_or(now), "renewed_at": first.map(|_| now),
        "expires_at": tokens.expires_in.map(|s| now + s as i64), "scope": tokens.scope, "token_type": tokens.token_type,
        "access_token": tokens.access_token, "id_token": tokens.id_token, "refresh_token": tokens.refresh_token,
        // the DPoP key the tokens are bound to (RFC 9449): a secret like the tokens
        "dpop_key": client.dpop.as_ref().map(|k| k.to_kept()), "dpop_jkt": client.dpop.as_ref().map(|k| k.jkt().to_string()),
    });
    let f = token_file(provider);
    write_private(&f, &format!("{}\n", serde_json::to_string_pretty(&body).unwrap_or_default()))?;
    Ok(f)
}

fn say_where(url_file: Option<&Path>, what: &str) -> Result<(), Fail> {
    if let Some(f) = url_file.filter(|f| !f.as_os_str().is_empty()) {
        write_private(f, &format!("{what}\n"))?;
    }
    Ok(())
}

/// A request of the browser: its connection, method, path with query, body.
type Request = (std::net::TcpStream, String, String, String);

/// The largest request read.
const MAX_REQUEST: usize = 1 << 20;

/// THE BROWSER'S REQUESTS, each when it is whole. Every connection is read
/// on its own: a browser opens more than one and sends nothing on some.
fn listen(l: TcpListener) -> Receiver<Result<Request, Fail>> {
    let (tx, rx) = channel();
    std::thread::spawn(move || loop {
        match l.accept() {
            Ok((s, _)) => {
                let tx = tx.clone();
                std::thread::spawn(move || {
                    if let Some(r) = read_request(s) {
                        let _ = tx.send(Ok(r));
                    }
                });
            }
            Err(e) => {
                let _ = tx.send(Err(Fail(1, e.to_string())));
                return;
            }
        }
    });
    rx
}

/// The next request, waited for until `deadline`.
fn next_request(l: &Receiver<Result<Request, Fail>>, deadline: Instant) -> Result<Request, Fail> {
    match l.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(r) => r,
        Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => Err(Fail(1, "no answer from the browser in time — start the login again".into())),
    }
}

/// One HTTP request, whole; none for a connection that ends, stays silent
/// or sends too much before.
fn read_request(mut s: std::net::TcpStream) -> Option<Request> {
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut more = |s: &mut std::net::TcpStream, buf: &mut Vec<u8>| -> Option<()> {
        let n = s.read(&mut chunk).ok().filter(|n| *n > 0)?;
        buf.extend_from_slice(&chunk[..n]);
        (buf.len() <= MAX_REQUEST).then_some(())
    };
    let end = loop {
        if let Some(end) = find(&buf, b"\r\n\r\n") {
            break end;
        }
        more(&mut s, &mut buf)?;
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let len = match head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>())) {
        Some(n) => n.ok().filter(|n| *n <= MAX_REQUEST)?,
        None => 0,
    };
    while buf.len() < end + 4 + len {
        more(&mut s, &mut buf)?;
    }
    let mut first = head.lines().next().unwrap_or("").split_whitespace();
    let (m, p) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
    let body = String::from_utf8_lossy(&buf[end + 4..]).to_string();
    Some((s, m, p, body))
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
    let fapi2 = e.cfg.cli.fapi2;
    if fapi2 {
        idpr_oidc::Fapi2::check_client(&client, false)?;
    }
    // a pushed authorization request (RFC 9126): asked, required by FAPI 2.0, or by the provider
    let par = e.cfg.cli.par || fapi2 || disc.require_pushed_authorization_requests;
    let mut start = if par { rt.block_on(client.code_start_par(&redirect, &e.cfg.cli.scopes, &extra(&e, &req)))? } else { client.code_start(&redirect, &e.cfg.cli.scopes, &extra(&e, &req))? };
    if fapi2 {
        // RFC 9207: the response must name its issuer
        start.pending.insert("require_iss".into(), "true".into());
    }
    say_where(o.url_file, &start.url)?;
    eprintln!("open this address in a browser to log in at {} ({}):\n{}", e.provider.name, e.provider.issuer, start.url);
    let deadline = Instant::now() + Duration::from_secs(o.timeout.max(10));
    let l = listen(l);
    let query = loop {
        let (s, _m, p, _b) = next_request(&l, deadline)?;
        if !p.starts_with(&path) {
            answer(s, false, "not the login's address");
            continue;
        }
        let q: BTreeMap<String, String> = idpr_oidc::callback_query(&format!("http://x{p}")).unwrap_or_default();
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
    let f = keep(&e, &client, &tokens, "code")?;
    show(&p, link, json!({"flow": if fapi2 { "authorization code + PKCE, pushed (FAPI 2.0)" } else if par { "authorization code + PKCE, pushed (RFC 9126)" } else { "authorization code + PKCE" }, "from": from, "client": client.client_id, "kept": f, "renewable": tokens.refresh_token.is_some(), "dpop": client.dpop.as_ref().map(|k| k.jkt().to_string())}), o.json);
    Ok(())
}

/// `login device`.
pub fn device(o: &LoginOpts) -> Result<(), Fail> {
    let e = provider::estate(o.provider)?;
    let req = requirement(o.min, o.max_age)?;
    let rt = crate::runtime()?;
    let disc = rt.block_on(e.discovery())?;
    let client = e.cli_client(disc.clone())?;
    if e.cfg.cli.fapi2 {
        return Err(Fail(1, "the FAPI 2.0 security profile has no device grant — `aoex idpr login code`".into()));
    }
    let da = rt.block_on(client.device_start(&e.cfg.cli.scopes, &extra(&e, &req)))?;
    let complete = da.verification_uri_complete.clone().unwrap_or_else(|| format!("{}?user_code={}", da.verification_uri, da.user_code));
    say_where(o.url_file, &complete)?;
    eprintln!("to log in at {}: open {} and enter the code {}\n(or open {complete})\nwaiting for the approval (the code ends in {} s) …", e.provider.name, da.verification_uri, da.user_code, da.expires_in);
    let mut da2 = da.clone();
    da2.expires_in = da.expires_in.min(o.timeout.max(10));
    let tokens = rt.block_on(client.device_poll(&da2, |d| tokio::time::sleep(d)))?;
    let (p, link, from) = rt.block_on(principal_of_tokens(&e, &disc, &client.client_id, &tokens, None))?;
    meets(&p, &req)?;
    let f = keep(&e, &client, &tokens, "device")?;
    show(&p, link, json!({"flow": "device authorization (RFC 8628)", "from": from, "client": client.client_id, "kept": f, "renewable": tokens.refresh_token.is_some(), "dpop": client.dpop.as_ref().map(|k| k.jkt().to_string())}), o.json);
    Ok(())
}

/// `logout` — the kept tokens revoked at the provider (RFC 7009: the
/// refresh token, then the access token; `--revoke false`, a provider
/// without a revocation endpoint, or one out of reach: not revoked, said),
/// then the kept file dropped.
pub fn logout(provider_name: Option<&str>, revoke: bool) -> Result<(), Fail> {
    let name = match provider_name {
        Some(n) => n.to_string(),
        None => provider::estate(None)?.provider.name,
    };
    let f = token_file(&name);
    if !f.exists() {
        println!("no kept token of {name}");
        return Ok(());
    }
    let _one = renewing(&f)?;
    let revoked = if revoke {
        match read_kept(&name) {
            Ok((_, v)) => match crate::runtime()?.block_on(revoke_kept(&name, &v)) {
                Ok(r) => r,
                Err(Fail(_, m)) => format!("not revoked: {m}"),
            },
            Err(Fail(_, m)) => format!("not revoked: {m}"),
        }
    } else {
        "not revoked (--revoke false)".to_string()
    };
    match std::fs::remove_file(&f) {
        Ok(()) => println!("logged out of {name}: {} removed; {revoked} (the provider's own browser session ends at its logout)", f.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => println!("no kept token of {name}"),
        Err(e) => return Err(Fail(1, format!("{}: {e}", f.display()))),
    }
    Ok(())
}

/// Revoke a kept login's tokens (RFC 7009): what was revoked, in words.
async fn revoke_kept(name: &str, v: &Value) -> Result<String, Fail> {
    let e = provider::estate(Some(name))?;
    let disc = e.discovery().await?;
    if disc.revocation_endpoint.is_none() {
        return Ok("not revoked: the provider names no revocation endpoint (the tokens end at their expiry)".into());
    }
    let client = e.cli_client(disc)?;
    let mut done = Vec::new();
    for (k, hint) in [("refresh_token", "refresh_token"), ("access_token", "access_token")] {
        if let Some(t) = v.get(k).and_then(Value::as_str).filter(|t| !t.is_empty()) {
            if client.revoke(t, hint).await? {
                done.push(hint.replace('_', " "));
            }
        }
    }
    Ok(if done.is_empty() { "nothing to revoke".into() } else { format!("revoked at the provider: {}", done.join(", ")) })
}

// ── SAML ───────────────────────────────────────────────────────────────

/// idpr's `saml:` section as the service provider's configuration.
pub fn saml_config(cfg: &idpr_core::config::IdprConfig) -> Result<idpr_saml::SpConfig, Fail> {
    let s = cfg.saml.as_ref().ok_or_else(|| Fail(1, format!("no SAML provider configured (`saml:` in {})", idpr_core::config::config_path().display())))?;
    let (mut entity, mut sso, mut pems) = (s.idp_entity_id.clone(), s.idp_sso_url.clone(), Vec::new());
    if let Some(m) = &s.idp_metadata_file {
        let x = std::fs::read_to_string(m).map_err(|e| Fail(1, format!("saml: {}: {e}", m.display())))?;
        let (e2, s2, c) = idpr_saml::read_idp_metadata(&x)?;
        entity = entity.or(Some(e2));
        sso = sso.or(Some(s2));
        pems = c;
    }
    let c = idpr_saml::SpConfig {
        sp_entity_id: s.sp_entity_id.clone(),
        acs_url: s.acs_url.clone(),
        idp_entity_id: entity.unwrap_or_default(),
        idp_sso_url: sso.unwrap_or_default(),
        idp_cert_files: s.idp_cert_files.clone(),
        name_id_format: s.name_id_format.clone().unwrap_or_else(idpr_saml::default_name_id_format),
        idp_cert_pems: pems,
        sp_key_file: s.sp_key_file.clone(),
        sp_cert_file: s.sp_cert_file.clone(),
        sign_requests: s.sign_requests,
        allow_cbc_encryption: s.allow_cbc_encryption,
    };
    c.validate()?;
    Ok(c)
}

/// A verified SAML identity → the principal (the SAML profile, the
/// estate's overrides). op/usrm's identity file has no SAML provider: the
/// account is the mapped name; a link is reported when op/usrm holds one.
fn saml_principal(cfg: &idpr_core::config::IdprConfig, id: &idpr_saml::SamlIdentity) -> Result<AoPrincipal, Fail> {
    let mut prof = idpr_core::profile::saml();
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
    let mut assurance = idpr_core::TableAssuranceMapper.assess(&raw, &prof.assurance);
    assurance.raw.authn_context = id.class.clone();
    Ok(AoPrincipal {
        id: idpr_core::AoUserId(mapped.username.clone()),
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
    fndn_prim::place::Roots::now().data().to_path_buf().join(idpr_core::FAMILY).join("saml-seen")
}

fn consume(cfg: &idpr_core::config::IdprConfig, sp: &idpr_saml::SpConfig, response: &str, request_id: Option<&str>, unsolicited: bool) -> Result<(AoPrincipal, idpr_saml::SamlIdentity), Fail> {
    let now = time::OffsetDateTime::now_utc();
    let r = response.trim();
    let id = if r.starts_with('<') { sp.consume_xml(r, request_id, unsolicited, now)? } else { sp.consume(r, request_id, unsolicited, now)? };
    idpr_saml::consume_once(&seen_file(), &id.assertion_id, 24 * 3600)?;
    let p = saml_principal(cfg, &id)?;
    Ok((p, id))
}

/// `login saml`.
pub fn saml(o: &LoginOpts, force: bool) -> Result<(), Fail> {
    let cfg = provider::config()?;
    let sp = saml_config(&cfg)?;
    let req = requirement(o.min, o.max_age)?;
    let classes = req.as_ref().map(|r| idpr_saml::classes_for(&idpr_core::profile::saml().assurance.acr, r.min)).unwrap_or_default();
    let (bind, path) = loopback(&sp.acs_url, "the assertion consumer address")?;
    let l = TcpListener::bind(&bind).map_err(|err| Fail(1, format!("{bind}: {err}")))?;
    let start = sp.authn_request(&idpr_saml::Requested { classes, force_authn: force || req.as_ref().is_some_and(|r| r.max_age.is_some()) }, None)?;
    say_where(o.url_file, &start.url)?;
    eprintln!("open this address in a browser to log in at {}:\n{}", sp.idp_entity_id, start.url);
    let deadline = Instant::now() + Duration::from_secs(o.timeout.max(10));
    let l = listen(l);
    let resp = loop {
        let (s, m, p, body) = next_request(&l, deadline)?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A browser opens a second connection and sends nothing on it: the
    /// login's request on the other one arrives all the same, at once.
    #[test]
    fn a_silent_connection_holds_no_login() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap();
        let l = listen(l);
        let _silent = std::net::TcpStream::connect(at).unwrap();
        let gone = std::net::TcpStream::connect(at).unwrap();
        drop(gone);
        let mut b = std::net::TcpStream::connect(at).unwrap();
        b.write_all(b"POST /acs HTTP/1.1\r\nContent-Length: 4\r\n\r\na").unwrap();
        b.write_all(b"=bc").unwrap();
        let t0 = Instant::now();
        let (s, m, p, body) = next_request(&l, Instant::now() + Duration::from_secs(30)).ok().expect("the request");
        assert_eq!((m.as_str(), p.as_str(), body.as_str()), ("POST", "/acs", "a=bc"));
        assert!(t0.elapsed() < Duration::from_secs(5));
        answer(s, true, "done");
        assert!(next_request(&l, Instant::now() + Duration::from_millis(50)).is_err(), "the time is a limit");
    }

    /// Who waits for a renewal reads what the first one kept.
    #[test]
    fn a_token_renewed_meanwhile_is_not_renewed_again() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("kc.json");
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert_eq!(holds(&f, &json!({"access_token": "old", "expires_at": now + 5})).ok().unwrap(), None);
        let one = renewing(&f).ok().expect("the lock");
        std::thread::scope(|s| {
            let second = s.spawn(|| {
                let _one = renewing(&f).ok().expect("the lock");
                holds(&f, &serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap()).ok().unwrap()
            });
            std::thread::sleep(Duration::from_millis(100));
            write_private(&f, &json!({"access_token": "new", "expires_at": now + 300}).to_string()).ok().unwrap();
            drop(one);
            assert_eq!(second.join().unwrap().as_deref(), Some("new"));
        });
    }
}
