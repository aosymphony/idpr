//! AO'S FOOTPRINT IN THE PROVIDER — `render manifest` (YAML, Terraform,
//! SAML SP metadata), `diff manifest` (the drift, read only) and `apply
//! manifest` (a dry run by default; `--dry-run false` changes the provider
//! — on a production estate only with a second person's approval of
//! exactly this command: four eyes).
//!
//! The app spec (realm, the GUI's client, its redirects, the command line's
//! client) comes from the flags, else idpr's `app:` section, else the
//! provider (Keycloak's realm and client), else `ao` / `ao-fleet`. The
//! management account is idpr's `manage:` section. Every diff and apply is
//! written to the audit (`$AO_DATA/idpr/audit.jsonl`, chained).

use std::path::PathBuf;
use std::sync::OnceLock;

use idpr_core::manifest::{Drift, Manifest};
use idpr_core::profile;
use idpr_core::IdpKind;
use idpr_mgmt::keycloak::{Credentials, Keycloak};
use idpr_mgmt::idra::Idra;
use idpr_mgmt::zitadel::Zitadel;
use idpr_mgmt::Manager;
use serde_json::json;

use crate::provider::{self, Estate};
use crate::Fail;

/// The flags that shape the app spec.
#[derive(clap::Args, Clone, Default)]
pub struct AppFlags {
    /// The driver profile (default: the estate provider's kind, else keycloak):
    /// keycloak, zitadel, entra, idra, generic-oidc, saml.
    #[arg(long, value_name = "PROFILE")]
    pub profile: Option<String>,
    /// The realm (Keycloak), project (ZITADEL) or tenant (Entra ID) (default:
    /// idpr's `app.realm`, else the provider's realm, else ao).
    #[arg(long, value_name = "REALM")]
    pub realm: Option<String>,
    /// The GUIs' login client (default: idpr's `app.client`, else the
    /// provider's client id, else ao-fleet).
    #[arg(long, value_name = "CLIENT")]
    pub client: Option<String>,
    /// A redirect address of the login client (repeatable; none given: idpr's
    /// `app.redirects`).
    #[arg(long = "redirect", value_name = "REDIRECT")]
    pub redirects: Vec<String>,
    /// The command line's client — public, the device grant and a loopback
    /// redirect (default: idpr's `app.cli_client`; empty = none).
    #[arg(long, value_name = "CLI_CLIENT")]
    pub cli_client: Option<String>,
    /// A loopback redirect of the command line's client (repeatable; none
    /// given: idpr's `app.cli_redirects`, else http://127.0.0.1:8975/callback).
    #[arg(long = "cli-redirect", value_name = "CLI_REDIRECT")]
    pub cli_redirects: Vec<String>,
    /// The identity file's provider (default: idpr's configured provider,
    /// else the only one).
    #[arg(long, value_name = "PROVIDER")]
    pub provider: Option<String>,
}

/// The `--approval` of the call, taken before the router's gate takes it
/// off the arguments (main()).
pub static APPROVAL: OnceLock<Option<String>> = OnceLock::new();

/// The call's own words without `--approval` (for the canonical form).
pub static CALL: OnceLock<Vec<String>> = OnceLock::new();

/// Take `--approval <id>` / `--approval=<id>` off a copy of the arguments.
pub fn take_approval(args: &[String]) -> (Vec<String>, Option<String>) {
    let mut out = Vec::new();
    let mut id = None;
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--approval" {
            id = args.get(i + 1).cloned();
            i += 2;
            continue;
        }
        if let Some(v) = a.strip_prefix("--approval=") {
            id = Some(v.to_string());
        } else {
            out.push(a.clone());
        }
        i += 1;
    }
    (out, id.filter(|x| !x.is_empty()))
}

struct Resolved {
    estate: Option<Estate>,
    kind: IdpKind,
    manifest: Manifest,
}

fn resolve(f: &AppFlags) -> Result<Resolved, Fail> {
    let cfg = provider::config()?;
    // the estate's provider when the identity file names one (render needs none)
    let estate = match provider::estate(f.provider.as_deref()) {
        Ok(e) => Some(e),
        Err(err) if f.provider.is_some() => return Err(err),
        Err(_) => None,
    };
    let kind = match f.profile.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => profile::by_name(p).ok_or_else(|| Fail(1, format!("no profile '{p}' — `aoex idpr list profiles`")))?.kind,
        None => estate.as_ref().map(|e| e.profile.kind).unwrap_or(IdpKind::Keycloak),
    };
    let kc = estate.as_ref().and_then(|e| e.provider.keycloak.clone());
    let realm = f.realm.clone().filter(|r| !r.is_empty()).or(cfg.app.realm.clone()).or(kc.map(|(_, r)| r)).unwrap_or_else(|| "ao".into());
    let client = f.client.clone().filter(|c| !c.is_empty()).or(cfg.app.client.clone()).or(estate.as_ref().filter(|e| e.provider.kind == IdpKind::Keycloak).map(|e| e.provider.client_id.clone())).unwrap_or_else(|| "ao-fleet".into());
    let redirects = if f.redirects.is_empty() { cfg.app.redirects.clone() } else { f.redirects.clone() };
    let cli = f.cli_client.clone().or(cfg.app.cli_client.clone()).unwrap_or_default();
    let mut app = profile::ao_estate_app(&realm, &client, redirects, &cli);
    let cli_redirects = if f.cli_redirects.is_empty() { cfg.app.cli_redirects.clone() } else { f.cli_redirects.clone() };
    if !cli_redirects.is_empty() {
        for c in app.clients.iter_mut().filter(|c| c.kind == idpr_core::manifest::ClientKind::Cli) {
            c.redirect_uris = cli_redirects.clone();
        }
    }
    if kind == IdpKind::Saml {
        if let Ok(sp) = crate::login::saml_config(&cfg) {
            app.clients[0].client_id = sp.sp_entity_id.clone();
            app.clients[0].redirect_uris = vec![sp.acs_url.clone()];
        }
    }
    Ok(Resolved { estate, kind, manifest: profile::manifest_for(kind, &app) })
}

/// `render manifest`.
pub fn render(f: &AppFlags, format: &str, out: Option<&PathBuf>) -> Result<(), Fail> {
    let r = resolve(f)?;
    let text = match format {
        "yaml" => format!("# AO's footprint in {} realm {} — manifest {}\n{}", r.kind.as_str(), r.manifest.realm, r.manifest.hash()?, r.manifest.to_yaml()?),
        "terraform" => idpr_mgmt::terraform::render(&r.manifest)?,
        "metadata" => {
            if r.kind != IdpKind::Saml {
                return Err(Fail(1, "--format metadata is the SAML service provider's metadata: --profile saml".into()));
            }
            crate::login::saml_config(&provider::config()?)?.metadata()
        }
        other => return Err(Fail(1, format!("--format {other}: yaml, terraform or metadata"))),
    };
    match out.filter(|o| !o.as_os_str().is_empty()) {
        Some(f) => {
            std::fs::write(f, text).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?;
            println!("wrote {}", f.display());
        }
        None => print!("{text}"),
    }
    Ok(())
}

fn read_ref(file: &Option<PathBuf>, env: &Option<String>, what: &str) -> Result<Option<String>, Fail> {
    usrl_lib::identity::secret_given(file.as_deref(), env.as_deref(), None, what).map_err(|e| Fail(1, format!("manage: {e}")))
}

/// The management client of the estate's provider.
fn manager(e: &Estate, kind: IdpKind) -> Result<(Box<dyn Manager>, String), Fail> {
    let m = e.cfg.manage.clone().ok_or_else(|| Fail(1, format!("no management account configured (`manage:` in {}) — `render manifest` needs none", idpr_core::config::config_path().display())))?;
    let http = e.http()?;
    match kind {
        IdpKind::Keycloak => {
            let (base, realm) = e.provider.keycloak.clone().ok_or_else(|| Fail(1, format!("provider '{}' is no Keycloak provider", e.provider.name)))?;
            let base = m.url.clone().unwrap_or(base);
            let creds = match (m.client_id.clone(), read_ref(&m.client_secret_file, &m.client_secret_env, "client_secret")?, read_ref(&m.token_file, &m.token_env, "token")?) {
                (Some(id), Some(secret), _) => Credentials::Client { client_id: id, secret },
                (_, _, Some(t)) => Credentials::Token(t),
                _ => return Err(Fail(1, "manage: a Keycloak management account needs client_id with client_secret_file (or _env), or a token_file".into())),
            };
            Ok((Box::new(Keycloak::new(http, &base, &realm, creds)), format!("{base} realm {realm}")))
        }
        IdpKind::Zitadel => {
            let base = m.url.clone().unwrap_or_else(|| e.provider.issuer.clone());
            let token = read_ref(&m.token_file, &m.token_env, "token")?.ok_or_else(|| Fail(1, "manage: a ZITADEL management account needs a token_file (or token_env): a machine user's personal access token".into()))?;
            let secrets = fndn_prim::place::Roots::now().data_named().map(|d| PathBuf::from(d).join(idpr_core::FAMILY).join("secrets"));
            Ok((Box::new(Zitadel { http, base_url: base.clone(), token, org_id: m.org_id.clone(), secrets_dir: secrets }), base))
        }
        IdpKind::Idra => {
            // idra's API lives at its issuer (`https://sso.example/auth/v1`)
            let base = m.url.clone().unwrap_or_else(|| e.provider.issuer.clone()).trim_end_matches('/').to_string();
            let key = read_ref(&m.token_file, &m.token_env, "token")?.ok_or_else(|| Fail(1, "manage: an idra management account needs a token_file (or token_env): an API key of idra as `<name>$<secret>`, limited to the access groups Clients, Roles and Groups (read, create, update)".into()))?;
            if !key.contains('$') {
                return Err(Fail(1, "manage: the idra API key is `<name>$<secret>` (the key's name, a dollar sign, its secret) — the file holds something else".into()));
            }
            let secrets = fndn_prim::place::Roots::now().data_named().map(|d| PathBuf::from(d).join(idpr_core::FAMILY).join("secrets"));
            Ok((Box::new(Idra { http, base_url: base.clone(), api_key: key, secrets_dir: secrets }), base))
        }
        k => Err(Fail(2, format!("{}1001E diff and apply for {} are not built (Keycloak, ZITADEL and idra are; the {} manifest is rendered for the provider's team)", idpr_core::FAMILY.to_uppercase(), k.as_str(), k.as_str()))),
    }
}

fn caller() -> String {
    usrl_lib::current_session().and_then(|t| idpr_user::AoSessionResolver::from_env().auth.session(&t)).map(|i| i.user).unwrap_or_else(|| std::env::var("USER").map(|u| format!("{u} (no AO session)")).unwrap_or_else(|_| "(unknown)".into()))
}

fn audit(e: &Estate, action: &str, hash: &str, drift: &Drift, applied: &[String], approval: Option<&str>, note: &str) {
    let ao_data = fndn_prim::place::Roots::now().data().to_path_buf();
    let who = caller();
    let rec = idpr_mgmt::audit::Record { action, caller: &who, provider: &e.provider.name, manifest_hash: hash, drift: drift.items.iter().map(|i| i.path.clone()).collect(), applied: applied.to_vec(), approval, note };
    if let Err(err) = idpr_mgmt::audit::append(&idpr_mgmt::audit::path(&ao_data), &rec) {
        eprintln!("warning: the audit could not be written: {err}");
    }
}

fn drift_text(d: &Drift) -> String {
    let mut o = String::new();
    for i in &d.items {
        o.push_str(&format!("  {:<52} want {}  have {}\n", i.path, short(&i.want), i.have.as_deref().map(short).unwrap_or_else(|| "(missing)".into())));
    }
    o
}

fn short(s: &str) -> String {
    if s.chars().count() > 60 {
        format!("{}…", s.chars().take(59).collect::<String>())
    } else {
        s.to_string()
    }
}

/// `diff manifest`.
pub fn diff(f: &AppFlags, json_out: bool, fail_on_drift: bool) -> Result<(), Fail> {
    let r = resolve(f)?;
    let e = r.estate.as_ref().ok_or_else(|| Fail(1, "no provider in the identity file to compare with — `render manifest` needs none".into()))?;
    let (m, place) = manager(e, r.kind)?;
    let rt = crate::runtime()?;
    let (d, have) = rt.block_on(idpr_mgmt::diff(m.as_ref(), &r.manifest))?;
    let hash = r.manifest.hash()?;
    audit(e, "diff manifest", &hash, &d, &[], None, "");
    if json_out {
        crate::print_json(&json!({"provider": e.provider.name, "at": place, "manifest": hash, "drift": d.items, "info": have.info}));
    } else {
        println!("{} {} at {place} — manifest {}", r.kind.as_str(), r.manifest.realm, &hash[..12]);
        for i in &have.info {
            println!("  {i}");
        }
        if d.is_empty() {
            println!("no drift: the provider holds AO's footprint as the manifest names it");
        } else {
            println!("{} difference(s):", d.items.len());
            print!("{}", drift_text(&d));
        }
    }
    if fail_on_drift && !d.is_empty() {
        return Err(Fail(1, format!("{} difference(s) between the provider and the manifest", d.items.len())));
    }
    Ok(())
}

/// Is the estate a production one (op/usrm's requirements.yaml; default yes)?
fn production() -> Result<bool, Fail> {
    let auth = idpr_user::AoSessionResolver::from_env().auth;
    auth.requirements().map(|r| r.production).map_err(|e| Fail(1, format!("the estate's requirements: {e}")))
}

/// FOUR EYES: the canonical form of this call, and the approval it runs
/// with — consumed here unless the router's gate (mode enforce, the card's
/// `four-eyes: true`) consumed it already.
fn four_eyes() -> Result<(String, String), Fail> {
    let words = CALL.get().cloned().unwrap_or_else(|| std::env::args().skip(1).collect());
    four_eyes_of(&words, APPROVAL.get().cloned().flatten())
}

/// [`four_eyes`] for a call's words and the approval it names.
pub fn four_eyes_of(words: &[String], approval: Option<String>) -> Result<(String, String), Fail> {
    let (verbs, params) = usrl_lib::approvals::split_call(words);
    let canonical = usrl_lib::approvals::canonical_command(idpr_core::FAMILY, &verbs, &params);
    let Some(id) = approval else {
        return Err(Fail(1, format!(
            "four eyes: on a production estate `apply manifest` changes the provider only with a second person's approval of exactly this command —\n  aoex usrm request approval --for '{canonical}'\nthen, granted by another account (`aoex usrm grant approval --request <id>`), run it again with --approval <id> (requirements.yaml `production: false` marks a laboratory estate)"
        )));
    };
    let env = |k: &str| std::env::var(k).ok();
    let file = |p: &std::path::Path| std::fs::read_to_string(p).ok();
    if command_spec::access::mode(&env, &file) == command_spec::access::Mode::Enforce {
        // the router checked and used it (the card asks four eyes)
        return Ok((canonical, id));
    }
    let token = usrl_lib::current_session().ok_or_else(|| Fail(1, "four eyes: an approval is used by the AO account that asked for it — `aoex usrm login` first".into()))?;
    let auth = idpr_user::AoSessionResolver::from_env().auth;
    let who = auth.session(&token).ok_or_else(|| Fail(1, "four eyes: the AO session is not valid — `aoex usrm login`".into()))?;
    // THE FLEET'S FOUR EYES (usrl_lib::gate): the approval is another
    // account's, for exactly this command, used once (a dry run only looks
    // at it). Strict: asked here whatever the estate's access mode says —
    // a production estate's provider changes with two people only.
    let gate = usrl_lib::gate::Gate::strict(idpr_core::FAMILY);
    let caller = usrl_lib::gate::Caller::verified(who.user, who.roles, "session");
    gate.dual_control("apply manifest", &caller, Some(&id), &canonical, &|w| w.to_vec()).map_err(|e| Fail(1, e.reason()))?;
    Ok((canonical, id))
}

/// `apply manifest`.
pub fn apply(f: &AppFlags, dry_run: bool, json_out: bool) -> Result<(), Fail> {
    let r = resolve(f)?;
    let e = r.estate.as_ref().ok_or_else(|| Fail(1, "no provider in the identity file to apply to".into()))?;
    let (m, place) = manager(e, r.kind)?;
    let rt = crate::runtime()?;
    let hash = r.manifest.hash()?;
    if dry_run {
        let (d, have) = rt.block_on(idpr_mgmt::diff(m.as_ref(), &r.manifest))?;
        audit(e, "apply manifest (dry run)", &hash, &d, &[], None, "");
        let objs = idpr_mgmt::touched(&d);
        if json_out {
            crate::print_json(&json!({"dry_run": true, "provider": e.provider.name, "at": place, "manifest": hash, "would_change": objs.iter().map(|(k, n)| format!("{k} {n}").trim().to_string()).collect::<Vec<_>>(), "drift": d.items, "info": have.info}));
        } else if d.is_empty() {
            println!("DRY RUN: nothing changed — apply manifest: the provider holds the manifest already ({place})");
        } else {
            println!("DRY RUN: nothing changed — apply manifest at {place} would change {} object(s):", objs.len());
            for (k, n) in &objs {
                println!("  {k} {n}");
            }
            print!("{}", drift_text(&d));
            println!("(`--dry-run false` applies{})", if production()? { "; on this production estate with a second person's approval: four eyes" } else { "" });
        }
        return Ok(());
    }
    let approval = if production()? {
        match four_eyes() {
            Ok((_, id)) => Some(id),
            Err(err) => {
                audit(e, "apply manifest refused", &hash, &Drift::default(), &[], None, "four eyes: no valid approval");
                return Err(err);
            }
        }
    } else {
        None
    };
    let (report, left) = rt.block_on(idpr_mgmt::apply(m.as_ref(), &r.manifest))?;
    audit(e, "apply manifest", &hash, &left, &report.applied, approval.as_deref(), if left.is_empty() { "no drift left" } else { "drift left" });
    if json_out {
        crate::print_json(&json!({"dry_run": false, "provider": e.provider.name, "at": place, "manifest": hash, "applied": report.applied, "drift_left": left.items, "approval": approval}));
    } else {
        if report.applied.is_empty() {
            println!("nothing to change: the provider holds the manifest ({place})");
        } else {
            println!("applied at {place} — manifest {}:", &hash[..12]);
            for a in &report.applied {
                println!("  {a}");
            }
        }
        if !left.is_empty() {
            println!("drift left ({}):", left.items.len());
            print!("{}", drift_text(&left));
        }
    }
    if !left.is_empty() {
        return Err(Fail(1, format!("the provider did not take everything: {} difference(s) left", left.items.len())));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-factor estate with two accounts: anna asks, bob (approve) grants.
    #[test]
    fn four_eyes_uses_a_second_persons_approval_once() {
        let _g = crate::command_tests::lock();
        let d = tempfile::tempdir().unwrap();
        let users = d.path().join("users.toml");
        std::fs::write(&users, "[policy]\nfactors = 1\n").unwrap();
        std::env::set_var("AO_USERS_FILE", &users);
        std::env::set_var("AO_ROLES_FILE", d.path().join("roles.yaml"));
        std::env::set_var("AO_HOME", d.path().join("home"));
        std::env::set_var("AO_DATA", d.path().join("data"));
        std::env::remove_var("AO_ACCESS_CLI");
        let auth = usrl_lib::Auth::with_paths(users.clone(), d.path().join("roles.yaml"));
        auth.register("root", "root-local-pw-1", &["admin".into()], None).unwrap();
        let usrl_lib::LoginStep::Session(root, _) = auth.begin("root", "root-local-pw-1").unwrap() else { panic!() };
        auth.register("anna", "anna-local-pw-1", &["operator".into()], Some(&root)).unwrap();
        auth.register("bob", "bob-local-pw-12", &["approver".into()], Some(&root)).unwrap();
        let usrl_lib::LoginStep::Session(anna, _) = auth.begin("anna", "anna-local-pw-1").unwrap() else { panic!() };
        let usrl_lib::LoginStep::Session(bob, _) = auth.begin("bob", "bob-local-pw-12").unwrap() else { panic!() };
        let words: Vec<String> = ["apply", "manifest", "--dry-run", "false", "--profile", "keycloak"].iter().map(|s| s.to_string()).collect();
        // without an approval: refused, naming the canonical command
        let Err(Fail(1, m)) = four_eyes_of(&words, None) else { panic!("no approval must be refused") };
        assert!(m.contains("aoex idpr apply manifest --profile=\"keycloak\""), "{m}");
        let (verbs, params) = usrl_lib::approvals::split_call(&words);
        let canonical = usrl_lib::approvals::canonical_command("idpr", &verbs, &params);
        let a = auth.approval_request(&anna, &canonical, "manifest apply", None).unwrap();
        // anna's session runs it; bob has not granted yet
        std::env::set_var("AO_SESSION", &anna);
        assert!(four_eyes_of(&words, Some(a.id.clone())).is_err(), "pending");
        auth.approval_grant(&bob, &a.id, "ok").unwrap();
        // another command than the approved one: refused
        let other: Vec<String> = ["apply", "manifest", "--dry-run", "false", "--profile", "zitadel"].iter().map(|s| s.to_string()).collect();
        assert!(four_eyes_of(&other, Some(a.id.clone())).is_err(), "another command");
        assert_eq!(four_eyes_of(&words, Some(a.id.clone())).unwrap_or_else(|Fail(_, m)| panic!("{m}")).1, a.id);
        // used once
        assert!(four_eyes_of(&words, Some(a.id.clone())).is_err(), "used");
        // the approver cannot run what he approved
        let b = auth.approval_request(&bob, &canonical, "", None).unwrap();
        std::env::set_var("AO_SESSION", &bob);
        assert!(four_eyes_of(&words, Some(b.id)).is_err());
        std::env::remove_var("AO_SESSION");
    }

    #[test]
    fn the_approval_is_taken_off_the_call() {
        let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(take_approval(&a(&["apply", "manifest", "--approval", "A-1", "--dry-run", "false"])), (a(&["apply", "manifest", "--dry-run", "false"]), Some("A-1".into())));
        assert_eq!(take_approval(&a(&["apply", "manifest", "--approval=A-2"])).1, Some("A-2".into()));
        assert_eq!(take_approval(&a(&["apply", "manifest"])).1, None);
    }
}
