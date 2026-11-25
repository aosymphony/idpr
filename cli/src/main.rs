//! `aoex idnt` — IDENTITY: who the caller is to AO, how strongly they
//! proved it, what an action needs, and AO's footprint in the identity
//! provider.
//!
//! - `show principal` — the caller as AO services see them: from the AO
//!   session (`aoex user login`), or from a provider's token
//!   (`--token-file`, `--token-env`; never on the command line).
//! - `check token` — a provider's token against the token rules: the
//!   algorithm allowlist, a published key, the issuer and the audience
//!   exact, the time window with ±60 s.
//! - `show assurance` / `check assurance --action A` — the level (AAL1–3)
//!   and whether it meets an action's requirement, with the step-up answer.
//! - `list requirements` — the per-action requirements in force.
//! - `list profiles` / `show profile` — the driver profiles (Keycloak built).
//! - `render manifest` — AO's footprint in the provider, for its team.
//! - `diff manifest` — not built yet (phase 2), exit 2.
//! - `show config` — idnt's configuration in force.
//!
//! The accounts, logins and sessions stay op/user's (`aoex user`).
//! Exit codes: 0 done (allowed, valid); 1 refused (an invalid token, a
//! step-up needed, a wrong configuration); 2 not built yet.

mod about;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand};
use idnt_core::config::{config_path, IdntConfig};
use idnt_core::profile::{self, Profile};
use idnt_core::{AoPrincipal, Decision, IdntError, LinkOutcome, LinkStore, PrincipalResolver, FAMILY};
use idnt_oidc::{discover, http_client, HttpJwks, JwksCache, OidcAuthenticator, TokenValidator, ValidatorConfig};
use idnt_user::{estate_provider, users_file, AoSessionResolver, EstateProvider, UserLinkStore};
use serde_json::{json, Value};

/// Identity: the caller as AO services see them, their assurance level,
/// the per-action requirements, and AO's footprint in the identity provider.
///
/// The provider sits behind op/user's identity file
/// (`$AO_HOME/config/identity.yaml`); idnt's own configuration
/// (`$AO_HOME/config/idnt/idnt.yaml`) names which provider's tokens are
/// accepted and raises the per-action requirements.
#[derive(Parser)]
#[command(name = idnt_core::binary(), bin_name = format!("aoex {FAMILY}"), version, disable_help_subcommand = true)]
struct Cli {
    #[command(subcommand)]
    command: Top,
}

/// Where a provider's token comes from — never the command line itself.
#[derive(clap::Args, Clone, Default)]
struct TokenSource {
    /// Read the provider's token from this file (`-`: standard input;
    /// empty = no token file: the AO session, or --token-env).
    #[arg(long, value_name = "FILE")]
    token_file: Option<PathBuf>,
    /// Read the provider's token from this environment variable (empty =
    /// no variable: the AO session, or --token-file).
    #[arg(long, value_name = "VAR")]
    token_env: Option<String>,
    /// The identity file's provider whose token it is (default: idnt's
    /// configured provider, else the only Keycloak provider).
    #[arg(long, value_name = "PROVIDER")]
    provider: Option<String>,
}

#[derive(Subcommand)]
enum Top {
    /// Show: principal — the caller; assurance — their level; profile — a driver profile; config — idnt's configuration.
    Show {
        #[command(subcommand)]
        cmd: ShowCmd,
    },
    /// Check: token — a provider's token against the rules; assurance — an action's requirement.
    Check {
        #[command(subcommand)]
        cmd: CheckCmd,
    },
    /// List: requirements — per action; profiles — the driver profiles.
    List {
        #[command(subcommand)]
        cmd: ListCmd,
    },
    /// Render: manifest — AO's footprint in the identity provider.
    Render {
        #[command(subcommand)]
        cmd: RenderCmd,
    },
    /// Compare: manifest — the provider against the manifest (not built yet).
    Diff {
        #[command(subcommand)]
        cmd: DiffCmd,
    },
    /// What idnt is, and which of its commands are built.
    Info {
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// The documents of idnt, or one of them.
    Docs {
        /// One document by its name (commands, design …); empty = the list.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// Write the man pages (`aoex-idnt.1`, `aoex-idnt-<verb>.1`).
    #[command(hide = true)]
    GenMan {
        #[arg(long, default_value = "cli/man")]
        out: PathBuf,
    },
    /// Dump the full-fidelity CLI surface spec (`specs/run/cli/cli.yaml`).
    #[command(hide = true, name = "gen-specs-cli")]
    GenSpecsCli {
        #[arg(long, default_value = "specs/run/cli/cli.yaml")]
        out: PathBuf,
    },
}

#[derive(Subcommand)]
enum ShowCmd {
    /// Show the caller as AO services see them: account, subject, groups,
    /// provider roles, assurance, session.
    ///
    /// Without a token: the caller's AO session (`aoex user login`; the
    /// session file, `AO_SESSION`). With `--token-file` or `--token-env`: a
    /// provider's token, checked by the token rules, mapped by the
    /// provider's profile, linked to its AO account through op/user's
    /// subject links (`first login` when the subject is not linked yet).
    #[command(name = "principal")]
    Principal {
        #[command(flatten)]
        token: TokenSource,
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show the caller's assurance: the level (aal1–3), the methods, when
    /// they authenticated, and the provider's own words.
    ///
    /// An unknown or unverifiable strength is aal1 — never guessed upwards.
    #[command(name = "assurance")]
    Assurance {
        #[command(flatten)]
        token: TokenSource,
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show a driver profile: where the claims are, the assurance table,
    /// how the provider is asked for more.
    #[command(name = "profile")]
    Profile {
        /// The profile (`aoex idnt list profiles`): keycloak, iris, entra, zitadel, generic-oidc, saml.
        name: String,
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// Show idnt's configuration in force: the file, the provider, the
    /// issuer, the audience, the key cache's timing.
    #[command(name = "config")]
    Config {
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CheckCmd {
    /// Check a provider's token against the token rules: the algorithm on
    /// the allowlist (RS256, PS256, ES256, EdDSA), a key the provider
    /// published, the issuer and the audience exact, exp/nbf/iat within
    /// ±60 s.
    ///
    /// Exit 0: valid (the verified claims' summary is shown, never the
    /// token); exit 1: refused, with the rule it broke.
    #[command(name = "token")]
    Token {
        #[command(flatten)]
        token: TokenSource,
        /// The issuer (default: the provider's).
        #[arg(long, value_name = "URL")]
        issuer: Option<String>,
        /// The audience the token must carry (default: idnt's configured
        /// audience, else the provider's client id).
        #[arg(long, value_name = "AUDIENCE")]
        audience: Option<String>,
        /// A PEM bundle of the provider's private CA (default: the provider's `ca_file`).
        #[arg(long, value_name = "FILE")]
        ca_file: Option<PathBuf>,
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// Check whether the caller's assurance meets an action's requirement;
    /// otherwise show the step-up answer (RFC 9470).
    ///
    /// Exit 0: allowed; exit 1: a step-up is needed (the level is too low,
    /// the authentication too old, or its time unknown).
    #[command(name = "assurance")]
    Assurance {
        /// The AO action (`prot.backup.delete`).
        #[arg(long, value_name = "ACTION")]
        action: String,
        #[command(flatten)]
        token: TokenSource,
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ListCmd {
    /// List the per-action requirements in force: the least level and the
    /// longest authentication age of each action or pattern, and the default.
    ///
    /// The built-in table, raised by idnt's configuration (`actions:`) —
    /// an estate may raise a requirement, never lower it.
    #[command(name = "requirements")]
    Requirements {
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
    /// List the driver profiles and whether each is built.
    #[command(name = "profiles")]
    Profiles {
        /// As JSON.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RenderCmd {
    /// Render AO's footprint in the identity provider: its clients with
    /// redirect addresses and flows, its roles, the claim mappers, the
    /// step-up levels — for the provider's team (nothing is changed in the
    /// provider).
    #[command(name = "manifest")]
    Manifest {
        /// The driver profile.
        #[arg(long, default_value = "keycloak", value_name = "PROFILE")]
        profile: String,
        /// The realm.
        #[arg(long, default_value = "ao", value_name = "REALM")]
        realm: String,
        /// The GUIs' login client.
        #[arg(long, default_value = "ao-fleet", value_name = "CLIENT")]
        client: String,
        /// A redirect address of the login client (repeatable).
        #[arg(long = "redirect", value_name = "URI")]
        redirects: Vec<String>,
        /// The format: yaml (terraform: not built yet).
        #[arg(long, default_value = "yaml", value_parser = ["yaml", "terraform"])]
        format: String,
        /// Write it to this file (empty = standard output).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DiffCmd {
    /// Compare the identity provider with the manifest (assisted mode, read
    /// only) — not built yet (phase 2).
    #[command(name = "manifest")]
    Manifest {
        /// The driver profile.
        #[arg(long, default_value = "keycloak", value_name = "PROFILE")]
        profile: String,
    },
}

/// A failure: its exit code and message.
struct Fail(u8, String);

impl From<IdntError> for Fail {
    fn from(e: IdntError) -> Self {
        match e {
            IdntError::NotBuilt(m) => Fail(2, format!("not built yet: {m}")),
            e => Fail(1, e.to_string()),
        }
    }
}

fn not_built(what: &str) -> Fail {
    Fail(2, format!("{}1001E {what} is not built yet", FAMILY.to_uppercase()))
}

/// THE READS whose verb is no read (the dry-run registry's `class: read`
/// records of idnt, ao-ao specs/catalogs/dry-run.yaml): under the dry
/// run's latch they run — never reported as not run.
const READS: &[&str] = &["docs"];

fn main() -> ExitCode {
    // the release this binary was built from: `--version`, `info`, the GUI
    command_spec::release_main!();
    // the reads whose verb is no read run under the dry run's latch (READS)
    command_spec::dry_run::declare_reads(READS);
    let argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(String::as_str) == Some(command_spec::rest::SERVE_VERB) {
        return match command_spec::rest::server::serve_main(&rest_family(), &argv[1..], command_spec::rest::server::Options::default()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        };
    }
    let cli = command_spec::clap_bridge::parse_with_policy::<Cli>();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, m)) => {
            eprintln!("aoex {FAMILY}: {m}");
            ExitCode::from(code)
        }
    }
}

/// THE FAMILY'S REST API (`aoex idnt serve [--listen ADDR]`).
fn rest_family() -> command_spec::router::Family {
    command_spec::router::Family {
        name: FAMILY,
        env_prefix: Box::leak(FAMILY.to_uppercase().into_boxed_str()),
        share_dir: Box::leak(format!("ao-{FAMILY}").into_boxed_str()),
        spec_path: "specs/run/cli/cli.yaml",
        routable_verbs: &[],
        workflow_verbs: &[],
        mode_defaults: &[],
        compiled_verbs: &[],
        restart_verbs: &[],
        idempotent_verbs: &[],
        surface: &[],
        source_wf_dir: Some(concat!(env!("CARGO_MANIFEST_DIR"), "/../specs/run/wf")),
        inline_flag: None,
    }
}

fn runtime() -> Result<tokio::runtime::Runtime, Fail> {
    tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| Fail(1, e.to_string()))
}

fn run(cli: Cli) -> Result<(), Fail> {
    match cli.command {
        Top::GenMan { out } => gen_man(&out),
        Top::GenSpecsCli { out } => gen_specs_cli(&out),
        Top::Info { json } => {
            about::info(FAMILY, &Cli::command(), json);
            Ok(())
        }
        Top::Docs { name, json } => about::docs(FAMILY, name.as_deref(), json).map_err(|m| Fail(1, m)),
        Top::Show { cmd: ShowCmd::Principal { token, json } } => {
            let (p, link) = runtime()?.block_on(principal(&token))?;
            if json {
                print_json(&json!({"principal": p, "link": link}));
            } else {
                print!("{}", principal_text(&p, link));
            }
            Ok(())
        }
        Top::Show { cmd: ShowCmd::Assurance { token, json } } => {
            let (p, _) = runtime()?.block_on(principal(&token))?;
            if json {
                print_json(&serde_json::to_value(&p.assurance).unwrap_or_default());
            } else {
                print!("{}", assurance_text(&p));
            }
            Ok(())
        }
        Top::Show { cmd: ShowCmd::Profile { name, json } } => {
            let p = profile::by_name(&name).ok_or_else(|| Fail(1, format!("no profile '{name}' — `aoex {FAMILY} list profiles`")))?;
            if json {
                print_json(&serde_json::to_value(&p).unwrap_or_default());
            } else {
                print!("{}", profile_text(&p));
            }
            Ok(())
        }
        Top::Show { cmd: ShowCmd::Config { json } } => show_config(json),
        Top::Check { cmd: CheckCmd::Token { token, issuer, audience, ca_file, json } } => runtime()?.block_on(check_token(&token, issuer, audience, ca_file, json)),
        Top::Check { cmd: CheckCmd::Assurance { action, token, json } } => {
            let cfg = IdntConfig::load(&config_path())?;
            let policy = cfg.action_policy()?;
            let (p, _) = runtime()?.block_on(principal(&token))?;
            let (req, from) = policy.requirement_for(&action);
            let d = policy.check(&action, &p.assurance, time::OffsetDateTime::now_utc());
            if json {
                print_json(&json!({"action": action, "requirement": req, "from": from, "have": p.assurance.level, "decision": d}));
            }
            match d {
                Decision::Allow => {
                    if !json {
                        println!("allowed: {action} needs {}{} ({from}); {} has {}", req.min, age(&req), p.id, p.assurance.level);
                    }
                    Ok(())
                }
                Decision::StepUp(s) => {
                    let why = match s.short_by {
                        idnt_core::policy::ShortBy::Level => format!("the level is {}", s.have),
                        idnt_core::policy::ShortBy::Age => "the authentication is too old".to_string(),
                        idnt_core::policy::ShortBy::UnknownAuthTime => "the authentication time is not known".to_string(),
                    };
                    let steps: Vec<String> = profile::step_up_params(&profile::keycloak(), &req).into_iter().map(|(k, v)| format!("{k}={v}")).collect();
                    let msg = format!("step-up needed: {action} needs {}{} ({from}) — {why}\nWWW-Authenticate: {}\nlog in again with: {}", req.min, age(&req), s.www_authenticate(), steps.join(" "));
                    Err(Fail(1, if json { "step-up needed".into() } else { msg }))
                }
            }
        }
        Top::List { cmd: ListCmd::Requirements { json } } => {
            let cfg = IdntConfig::load(&config_path())?;
            let p = cfg.action_policy()?;
            if json {
                print_json(&serde_json::to_value(&p).unwrap_or_default());
            } else {
                println!("{:<28} {:<6} MAX AGE", "ACTION", "MIN");
                for (k, r) in &p.actions {
                    println!("{k:<28} {:<6} {}", r.min.as_str(), r.max_age.map(idnt_core::policy::format_duration).unwrap_or_else(|| "-".into()));
                }
                println!("{:<28} {:<6} {}", "default", p.default.min.as_str(), p.default.max_age.map(idnt_core::policy::format_duration).unwrap_or_else(|| "-".into()));
            }
            Ok(())
        }
        Top::List { cmd: ListCmd::Profiles { json } } => {
            let all = profile::all();
            if json {
                print_json(&Value::Array(all.iter().map(|p| json!({"profile": p.kind.as_str(), "built": p.built, "status": p.status, "step_up": p.step_up})).collect()));
            } else {
                println!("{:<14} {:<6} STATUS", "PROFILE", "BUILT");
                for p in all {
                    println!("{:<14} {:<6} {}", p.kind.as_str(), if p.built { "yes" } else { "no" }, p.status);
                }
            }
            Ok(())
        }
        Top::Render { cmd: RenderCmd::Manifest { profile: name, realm, client, redirects, format, out } } => {
            let p = profile::by_name(&name).ok_or_else(|| Fail(1, format!("no profile '{name}' — `aoex {FAMILY} list profiles`")))?;
            if !p.built {
                return Err(not_built(&format!("the {name} manifest ({})", p.status)));
            }
            if format == "terraform" {
                return Err(not_built("the terraform rendering (phase 2)"));
            }
            let m = profile::keycloak_manifest(&profile::ao_estate_app(&realm, &client, redirects));
            let text = format!("# AO's footprint in {} realm {} — manifest {}\n{}", p.kind.as_str(), realm, m.hash()?, m.to_yaml()?);
            match out {
                Some(f) => {
                    std::fs::write(&f, text).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?;
                    println!("wrote {}", f.display());
                }
                None => print!("{text}"),
            }
            Ok(())
        }
        Top::Diff { cmd: DiffCmd::Manifest { profile } } => Err(not_built(&format!("`diff manifest` for {profile} (phase 2: assisted mode reads the provider with a read-only account)"))),
    }
}

fn age(r: &idnt_core::Requirement) -> String {
    r.max_age.map(|d| format!(" within {}", idnt_core::policy::format_duration(d))).unwrap_or_default()
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// The token a source names (trimmed), or none.
fn read_token(t: &TokenSource) -> Result<Option<String>, Fail> {
    let raw = match (&t.token_file, &t.token_env) {
        (Some(_), Some(_)) => return Err(Fail(1, "name the token once: --token-file or --token-env".into())),
        (Some(f), None) if f.as_os_str() == "-" => {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| Fail(1, format!("standard input: {e}")))?;
            s
        }
        (Some(f), None) => std::fs::read_to_string(f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?,
        (None, Some(v)) => std::env::var(v).map_err(|_| Fail(1, format!("${v} is not set")))?,
        (None, None) => return Ok(None),
    };
    let s = raw.trim().strip_prefix("Bearer ").unwrap_or(raw.trim()).trim().to_string();
    if s.is_empty() {
        return Err(Fail(1, "the token is empty".into()));
    }
    Ok(Some(s))
}

/// The estate's provider idnt checks tokens of, and the configuration.
fn provider(t: &TokenSource) -> Result<(EstateProvider, IdntConfig, user_lib::IdentityFile), Fail> {
    let cfg = IdntConfig::load(&config_path())?;
    let path = user_lib::default_identity_path();
    let file = user_lib::IdentityFile::load(&path).map_err(|e| Fail(1, format!("the identity file {}: {e}", path.display())))?;
    let name = t.provider.as_deref().or(cfg.provider.as_deref());
    let p = estate_provider(&file, name)?;
    Ok((p, cfg, file))
}

async fn validator(issuer: &str, audience: &str, ca: Option<&std::path::Path>, cfg: &IdntConfig) -> Result<Arc<TokenValidator>, Fail> {
    let client = http_client(ca, Duration::from_secs(10))?;
    let disc = discover(&client, issuer).await?;
    let (min_refresh, default_ttl, max_ttl) = cfg.jwks.durations()?;
    let cache = JwksCache::new(Box::new(HttpJwks { client, uri: disc.jwks_uri }), min_refresh, default_ttl, max_ttl);
    Ok(Arc::new(TokenValidator::new(ValidatorConfig::new(issuer, &[audience])?, Arc::new(cache))))
}

/// The caller: a provider's token when one is given, else the AO session.
async fn principal(t: &TokenSource) -> Result<(AoPrincipal, &'static str), Fail> {
    match read_token(t)? {
        Some(token) => {
            let (p, cfg, file) = provider(t)?;
            let prof: Profile = cfg.profile.as_deref().and_then(profile::by_name).unwrap_or_else(|| profile::by_name(p.kind.as_str()).unwrap_or_else(profile::keycloak));
            if !prof.built {
                return Err(not_built(&format!("the {} profile ({})", prof.kind.as_str(), prof.status)));
            }
            let audience = cfg.audience.clone().unwrap_or(p.audience.clone());
            let v = validator(&p.issuer, &audience, p.ca_file.as_deref(), &cfg).await?;
            let links: Arc<dyn LinkStore> = Arc::new(UserLinkStore { users_file: users_file(), identity: file });
            let mut auth = OidcAuthenticator::from_profile(v, &prof, &p.client_id, links.clone(), Some(p.name.clone()));
            if let Some(m) = cfg.mapping.clone() {
                auth.mapping = m.for_client(&p.client_id);
            }
            if let Some(a) = cfg.assurance.clone() {
                auth.assurance = a;
            }
            let principal = auth.principal(&token).await?;
            let link = match links.resolve(&principal.tenant, &principal.subject, &principal.username).await? {
                LinkOutcome::Linked(_) => "linked",
                LinkOutcome::FirstLogin(_) => "first login",
            };
            Ok((principal, link))
        }
        None => {
            let token = user_lib::current_session().ok_or_else(|| Fail(1, "no AO session — `aoex user login`, or name a provider's token (--token-file, --token-env)".into()))?;
            let p = AoSessionResolver::from_env().resolve(&token).await?;
            Ok((p, "ao account"))
        }
    }
}

async fn check_token(t: &TokenSource, issuer: Option<String>, audience: Option<String>, ca: Option<PathBuf>, json: bool) -> Result<(), Fail> {
    let token = read_token(t)?.ok_or_else(|| Fail(1, "no token: --token-file FILE (or -) or --token-env VAR".into()))?;
    let (issuer, audience, ca, cfg) = match (issuer, audience) {
        (Some(i), Some(a)) => (i, a, ca, IdntConfig::load(&config_path())?),
        (i, a) => {
            let (p, cfg, _) = provider(t)?;
            let aud = a.or(cfg.audience.clone()).unwrap_or(p.audience.clone());
            (i.unwrap_or(p.issuer), aud, ca.or(p.ca_file), cfg)
        }
    };
    let v = validator(&issuer, &audience, ca.as_deref(), &cfg).await?;
    let raw = v.validate(&token).await?;
    let c = &raw.claims;
    let pick = |k: &str| c.get(k).cloned().unwrap_or(Value::Null);
    let summary = json!({
        "valid": true, "issuer": raw.issuer, "subject": raw.subject, "audience": pick("aud"),
        "expires": pick("exp"), "issued": pick("iat"), "auth_time": pick("auth_time"), "acr": pick("acr"), "amr": pick("amr"),
        "username": pick("preferred_username"), "client": pick("azp"),
    });
    if json {
        print_json(&summary);
    } else {
        println!("valid: issuer {} subject {} audience {} — {}", raw.issuer, raw.subject, audience, c.get("preferred_username").and_then(Value::as_str).unwrap_or("(no name)"));
        if let Some(e) = c.get("exp").and_then(Value::as_i64) {
            println!("expires {}", time::OffsetDateTime::from_unix_timestamp(e).map(rfc3339).unwrap_or_default());
        }
    }
    Ok(())
}

fn rfc3339(t: time::OffsetDateTime) -> String {
    t.format(&time::format_description::well_known::Rfc3339).unwrap_or_default()
}

fn principal_text(p: &AoPrincipal, link: &str) -> String {
    let mut o = String::new();
    let kind = serde_json::to_value(p.kind).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default();
    o.push_str(&format!("account   {} ({link}, {kind})\n", p.id));
    o.push_str(&format!("subject   {} @ {}\n", p.subject.sub, p.subject.issuer));
    if let Some(e) = &p.email {
        o.push_str(&format!("email     {e}\n"));
    }
    if let Some(d) = &p.display_name {
        o.push_str(&format!("name      {d}\n"));
    }
    o.push_str(&format!("groups    {}\n", if p.groups.is_empty() { "-".into() } else { p.groups.join(" ") }));
    o.push_str(&format!("roles     {}\n", if p.idp_roles.is_empty() { "-".into() } else { p.idp_roles.join(" ") }));
    o.push_str(&assurance_text(p));
    o.push_str(&format!(
        "session   {}{}{}\n",
        serde_json::to_value(p.session.source).ok().and_then(|v| v.as_str().map(str::to_string)).unwrap_or_default(),
        p.session.provider.as_ref().map(|x| format!(" via {x}")).unwrap_or_default(),
        p.session.expires.map(|e| format!(", ends {}", rfc3339(e))).unwrap_or_default()
    ));
    o
}

fn assurance_text(p: &AoPrincipal) -> String {
    let a = &p.assurance;
    let methods: Vec<String> = a.methods.iter().map(|m| m.to_string()).collect();
    format!(
        "assurance {} — methods {}; authenticated {}\n          {}\n",
        a.level,
        if methods.is_empty() { "unknown".into() } else { methods.join(" ") },
        a.auth_time.map(rfc3339).unwrap_or_else(|| "at an unknown time".into()),
        if a.raw.reasoning.is_empty() { "-".into() } else { a.raw.reasoning.clone() }
    )
}

fn profile_text(p: &Profile) -> String {
    let mut o = format!("profile   {} ({})\nstatus    {}\nstep-up   {:?}\n", p.kind.as_str(), if p.built { "built" } else { "not built" }, p.status, p.step_up);
    if p.built {
        let m = &p.mapping;
        o.push_str(&format!("username  {}\n", m.username_path));
        o.push_str(&format!("groups    {}{}\n", m.groups_path.as_deref().unwrap_or("-"), m.strip_prefix.as_ref().map(|s| format!(" (strip {s:?})")).unwrap_or_default()));
        o.push_str(&format!("roles     {}\n", m.roles_paths.join(" ")));
        o.push_str("acr       ");
        o.push_str(&p.assurance.acr.iter().map(|(k, v)| format!("{k}→{v}")).collect::<Vec<_>>().join("  "));
        o.push_str(&format!("\naal3      {}\n", if p.assurance.require_phishing_resistant_for_aal3 { "needs a phishing-resistant hardware method in amr" } else { "from acr alone" }));
    }
    o
}

fn show_config(json: bool) -> Result<(), Fail> {
    let path = config_path();
    let cfg = IdntConfig::load(&path)?;
    let identity = user_lib::default_identity_path();
    let prov = user_lib::IdentityFile::load(&identity).ok().map(|f| estate_provider(&f, cfg.provider.as_deref()));
    let (min_refresh, default_ttl, max_ttl) = cfg.jwks.durations()?;
    let (name, issuer, audience, err) = match &prov {
        Some(Ok(p)) => (Some(p.name.clone()), Some(p.issuer.clone()), Some(cfg.audience.clone().unwrap_or(p.audience.clone())), None),
        Some(Err(e)) => (None, None, cfg.audience.clone(), Some(e.to_string())),
        None => (None, None, cfg.audience.clone(), Some(format!("no identity file at {}", identity.display()))),
    };
    let v = json!({
        "config": path, "exists": path.exists(), "identity_file": identity, "provider": name, "issuer": issuer, "audience": audience,
        "provider_problem": err, "jwks": {"min_refresh_secs": min_refresh.as_secs(), "default_ttl_secs": default_ttl.as_secs(), "max_ttl_secs": max_ttl.as_secs()},
        "estate_requirements": cfg.actions.is_some(), "mapping_override": cfg.mapping.is_some(), "assurance_override": cfg.assurance.is_some(),
    });
    if json {
        print_json(&v);
    } else {
        println!("config        {}{}", path.display(), if path.exists() { "" } else { " (absent: the defaults)" });
        println!("identity file {}", identity.display());
        println!("provider      {}", name.unwrap_or_else(|| format!("- ({})", err.unwrap_or_default())));
        println!("issuer        {}", issuer.unwrap_or_else(|| "-".into()));
        println!("audience      {}", audience.unwrap_or_else(|| "-".into()));
        println!("keys          refresh at most every {}s; {}s without a cache header; {}s at most", min_refresh.as_secs(), default_ttl.as_secs(), max_ttl.as_secs());
    }
    Ok(())
}

// ── generated surfaces ─────────────────────────────────────────────

/// `gen-specs-cli` — the CLI surface spec from the live clap tree, the
/// policy verbs included as the man pages carry them.
fn gen_specs_cli(out: &std::path::Path) -> Result<(), Fail> {
    use clap::CommandFactory;
    let cmd = command_spec::clap_bridge::with_policy(Cli::command(), FAMILY);
    let spec = command_spec::clap_bridge::dump(&cmd, FAMILY, &idnt_core::binary(), false);
    let head = format!(
        "# `{FAMILY}` — CLI surface spec: the valid commands at every level (a
# level's children live under its `commands:` wrapper) and every
# parameter (help/type/default/env/possible values).
# Generated by the binary's gen-specs-cli verb from the live clap tree —
# the Rust source stays the single definition. Regenerate after any CLI
# surface change (like gen-man).
"
    );
    let yaml = spec.to_spec_yaml().map_err(|e| Fail(1, e.to_string()))?;
    let yaml = command_spec::stamp_kind_markers(&yaml, &[], &[]);
    if let Some(parent) = out.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).map_err(|e| Fail(1, e.to_string()))?;
    }
    std::fs::write(out, format!("{head}{yaml}")).map_err(|e| Fail(1, e.to_string()))?;
    println!("wrote {}", out.display());
    Ok(())
}

fn gen_man(out: &std::path::Path) -> Result<(), Fail> {
    use clap::CommandFactory;
    std::fs::create_dir_all(out).map_err(|e| Fail(1, e.to_string()))?;
    fn write(cmd: &clap::Command, name: &str, out: &std::path::Path) -> Result<(), Fail> {
        let mut buf = Vec::new();
        clap_mangen::Man::new(cmd.clone().name(name.to_string())).render(&mut buf).map_err(|e| Fail(1, e.to_string()))?;
        std::fs::write(out.join(format!("{name}.1")), buf).map_err(|e| Fail(1, e.to_string()))?;
        for sub in cmd.get_subcommands().filter(|s| !s.is_hide_set()) {
            write(sub, &format!("{name}-{}", sub.get_name()), out)?;
        }
        Ok(())
    }
    write(&command_spec::clap_bridge::with_policy(Cli::command(), FAMILY), &idnt_core::binary(), out)
}

#[cfg(test)]
#[path = "command_tests.rs"]
mod command_tests;
