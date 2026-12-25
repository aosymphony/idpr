//! `aoex idpr` — IDENTITY: who the caller is to AO, how strongly they
//! proved it, what an action needs, and AO's footprint in the identity
//! provider.
//!
//! - `show principal` — the caller as AO services see them: from the AO
//!   session (`aoex usrm login`), or from a provider's token
//!   (`--token-file`, `--token-env`; never on the command line).
//! - `check token` — a provider's token against the token rules: the
//!   algorithm allowlist, a published key, the issuer and the audience
//!   exact, the time window with ±60 s.
//! - `show assurance` / `check assurance --action A` — the level (AAL1–3)
//!   and whether it meets an action's requirement, with the step-up answer.
//! - `list requirements` — the per-action requirements in force.
//! - `list profiles` / `show profile` — the driver profiles (Keycloak,
//!   ZITADEL, Entra ID, idra, a generic OIDC provider, SAML).
//! - `login code` / `login device` / `login saml` / `logout` — the command
//!   line's logins at the provider (code + PKCE to a loopback redirect, the
//!   device grant, SP-initiated SAML), with step-up (`--min`, `--max-age`).
//! - `check assertion` — a SAML response, checked.
//! - `render manifest` — AO's footprint in the provider (YAML, Terraform,
//!   SAML SP metadata), for its team.
//! - `diff manifest` / `apply manifest` — the drift between the manifest and
//!   the provider; the apply (a dry run by default, four eyes on a
//!   production estate).
//! - `show config` — idpr's configuration in force.
//!
//! The accounts and AO's own sessions stay op/usrm's (`aoex usrm`).
//! Exit codes: 0 done (allowed, valid); 1 refused (an invalid token, a
//! step-up needed, a wrong configuration, a refused login); 2 not built.

mod about;
mod login;
mod manage;
mod provider;

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{CommandFactory, Parser, Subcommand};
use idpr_core::config::{config_path, IdprConfig};
use idpr_core::profile::{self, Profile};
use idpr_core::{AoPrincipal, Decision, IdprError, LinkOutcome, PrincipalResolver, FAMILY};
use idpr_oidc::{discover, http_client, HttpJwks, JwksCache, TokenValidator, ValidatorConfig};
use idpr_user::{estate_provider, AoSessionResolver};
use serde_json::{json, Value};

/// Identity: the caller as AO services see them, their assurance level,
/// the per-action requirements, and AO's footprint in the identity provider.
///
/// The provider sits behind op/usrm's identity file
/// (`$AO_HOME/config/identity.yaml`); idpr's own configuration
/// (`$AO_HOME/config/idpr/idpr.yaml`) names which provider's tokens are
/// accepted and raises the per-action requirements.
#[derive(Parser)]
#[command(name = idpr_core::binary(), bin_name = format!("aoex {FAMILY}"), version, disable_help_subcommand = true)]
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
    /// The identity file's provider whose token it is (default: idpr's
    /// configured provider, else the only Keycloak provider).
    #[arg(long, value_name = "PROVIDER")]
    provider: Option<String>,
    /// The provider's token `aoex idpr login` kept for the caller (absent =
    /// the AO session, or --token-file / --token-env).
    #[arg(long, value_name = "CACHED", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false)]
    cached: bool,
}

#[derive(Subcommand)]
enum Top {
    /// Show: principal — the caller; assurance — their level; profile — a driver profile; config — idpr's configuration.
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
    /// Compare: manifest — the provider against the manifest (the drift).
    Diff {
        #[command(subcommand)]
        cmd: DiffCmd,
    },
    /// Apply: manifest — AO's footprint made so in the provider (a dry run by default).
    Apply {
        #[command(subcommand)]
        cmd: ApplyCmd,
    },
    /// Log in at the estate's provider: code — a browser to a loopback address; device — a code on any device; saml — a SAML provider.
    Login {
        #[command(subcommand)]
        cmd: LoginCmd,
    },
    /// Revoke: session — a person's or a session's tokens refused on the token path (back-channel logout).
    Revoke {
        #[command(subcommand)]
        cmd: RevokeCmd,
    },
    /// Request: token — exchange a token at the provider for one of another audience (RFC 8693).
    Request {
        #[command(subcommand)]
        cmd: RequestCmd,
    },
    /// Revoke the provider's tokens `aoex idpr login` kept (RFC 7009) and drop them.
    Logout {
        /// The identity file's provider (default: idpr's configured provider, else the only one).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        /// Revoke the kept refresh and access token at the provider first (RFC 7009; false = only drop the file).
        #[arg(long, value_name = "REVOKE", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = true)]
        revoke: bool,
    },
    /// What idpr is, and which of its commands are built.
    Info {
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// The documents of idpr, or one of them.
    Docs {
        /// One document by its name (commands, design …); empty = the list.
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Write the man pages (`aoex-idpr.1`, `aoex-idpr-<verb>.1`).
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
    /// Without a token: the caller's AO session (`aoex usrm login`; the
    /// session file, `AO_SESSION`). With `--token-file` or `--token-env`: a
    /// provider's token, checked by the token rules, mapped by the
    /// provider's profile, linked to its AO account through op/usrm's
    /// subject links (`first login` when the subject is not linked yet).
    #[command(name = "principal")]
    Principal {
        #[command(flatten)]
        token: TokenSource,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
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
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Show a driver profile: where the claims are, the assurance table,
    /// how the provider is asked for more.
    #[command(name = "profile")]
    Profile {
        /// The profile (`aoex idpr list profiles`): keycloak, idra, entra, zitadel, generic-oidc, saml.
        #[arg(long = "profile", value_name = "PROFILE")]
        name: String,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Show idpr's configuration in force: the file, the provider, the
    /// issuer, the audience, the key cache's timing.
    #[command(name = "config")]
    Config {
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum CheckCmd {
    /// Check a provider's access token against the token rules: the
    /// algorithm on the allowlist (RS256, PS256, ES256, EdDSA), a key the
    /// provider published, the issuer and the audience exact, exp/nbf/iat
    /// within ±60 s, its kind (no ID token; `typ` `at+jwt` under
    /// `tokens.access_profile: rfc9068`) — an opaque token at the provider's
    /// introspection endpoint (RFC 7662, `tokens.introspection: true`).
    ///
    /// Exit 0: valid (the verified claims' summary is shown, never the
    /// token); exit 1: refused, with the rule it broke.
    #[command(name = "token")]
    Token {
        #[command(flatten)]
        token: TokenSource,
        /// The issuer (default: the provider's).
        #[arg(long, value_name = "ISSUER")]
        issuer: Option<String>,
        /// The audience the token must carry (default: idpr's configured
        /// audience, else the provider's client id).
        #[arg(long, value_name = "AUDIENCE")]
        audience: Option<String>,
        /// A PEM bundle of the provider's private CA (default: the provider's `ca_file`).
        #[arg(long, value_name = "FILE")]
        ca_file: Option<PathBuf>,
        /// A DPoP proof (RFC 9449) presented with the token: checked for --method and --url, the token's hash, and the token's binding (`cnf.jkt`) to its key (empty = none: a bound token is reported as bound).
        #[arg(long, value_name = "PROOF_FILE")]
        dpop_proof_file: Option<PathBuf>,
        /// The request's method the DPoP proof must name.
        #[arg(long, value_name = "HTTP_METHOD", default_value = "GET")]
        method: String,
        /// The request's address the DPoP proof must name (needed with --dpop-proof-file).
        #[arg(long, value_name = "URL")]
        url: Option<String>,
        /// The TLS client certificate (PEM) the token was presented with: a certificate-bound token (`cnf.x5t#S256`, RFC 8705) must be bound to it (empty = none: a bound token is reported as bound).
        #[arg(long, value_name = "CERT_FILE")]
        client_cert_file: Option<PathBuf>,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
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
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// Check a SAML response from the estate's SAML provider: the
    /// signature by the provider's configured certificate covering the
    /// assertion, the issuer, the destination, the audience, the time
    /// window, the bearer confirmation, a first use — then the principal.
    ///
    /// Exit 0: valid (the principal is shown); exit 1: refused, with the
    /// rule it broke.
    #[command(name = "assertion")]
    Assertion {
        /// The SAMLResponse (base64, as the HTTP-POST form carries it, or the XML; `-`: standard input).
        #[arg(long, value_name = "RESPONSE_FILE")]
        response_file: PathBuf,
        /// The id of the AuthnRequest it answers (empty = none: an IdP-initiated response, refused unless --unsolicited true).
        #[arg(long, value_name = "REQUEST_ID")]
        request_id: Option<String>,
        /// Accept a response that answers no request (IdP-initiated).
        #[arg(long, value_name = "UNSOLICITED", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false)]
        unsolicited: bool,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

/// What a login must reach, and how long it waits.
#[derive(clap::Args, Clone, Default)]
struct LoginFlags {
    /// The identity file's provider (default: idpr's configured provider, else the only one).
    #[arg(long, value_name = "PROVIDER")]
    provider: Option<String>,
    /// The least level the login must prove — a step-up asks the provider for it in its words (empty = none asked).
    #[arg(long, value_name = "MIN_LEVEL")]
    min: Option<String>,
    /// The longest time since the authentication (`15m`; empty = none asked).
    #[arg(long, value_name = "MAX_AGE")]
    max_age: Option<String>,
    /// How long to wait for the browser or the approval, in seconds.
    #[arg(long, value_name = "TIMEOUT", default_value_t = 300)]
    timeout: u64,
    /// Also write the address to open to this file (0600; empty = only on standard error).
    #[arg(long, value_name = "URL_FILE")]
    url_file: Option<PathBuf>,
    /// text | json
    #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
    json: bool,
}

#[derive(Subcommand)]
enum LoginCmd {
    /// Log in with a browser: the authorization code with PKCE to the
    /// loopback redirect (RFC 8252) — idpr listens, the provider sends the
    /// browser back; the principal is shown and the token kept for --cached true.
    #[command(name = "code")]
    Code {
        #[command(flatten)]
        flags: LoginFlags,
    },
    /// Log in on any device: the device authorization grant (RFC 8628) —
    /// idpr shows a code and an address and waits for the approval.
    #[command(name = "device")]
    Device {
        #[command(flatten)]
        flags: LoginFlags,
    },
    /// Log in at the estate's SAML provider: an AuthnRequest (HTTP-Redirect)
    /// — idpr listens on the loopback assertion consumer address for the
    /// browser's POST, checks the response and shows the principal.
    #[command(name = "saml")]
    Saml {
        #[command(flatten)]
        flags: LoginFlags,
        /// A fresh login even when the provider has a session (ForceAuthn).
        #[arg(long, value_name = "FORCE", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum RequestCmd {
    /// Exchange a token at the provider for one of another audience,
    /// resource or kind (OAuth 2.0 Token Exchange, RFC 8693): a service
    /// calling another for its caller (delegation, with --actor-token-file)
    /// or in its name (impersonation, the provider's policy permitting).
    ///
    /// The subject token is read like the other commands' (--token-file,
    /// --token-env, --cached true); the client is idpr's command line
    /// client with its own authentication. The issued token is written to
    /// --out (0600) and never printed; the output names its kind, type,
    /// life and scope. `--dry-run true` shows the request (no token) and
    /// sends nothing.
    #[command(name = "token")]
    Token {
        #[command(flatten)]
        token: TokenSource,
        /// The subject token's kind: access_token, refresh_token, id_token, jwt or a URI.
        #[arg(long, value_name = "SUBJECT_TOKEN_TYPE", default_value = "access_token")]
        subject_token_type: String,
        /// The acting party's token (delegation; `-`: standard input is not taken — a file; empty = none: impersonation).
        #[arg(long, value_name = "ACTOR_TOKEN_FILE")]
        actor_token_file: Option<PathBuf>,
        /// The actor token's kind: access_token, id_token, jwt or a URI.
        #[arg(long, value_name = "ACTOR_TOKEN_TYPE", default_value = "access_token")]
        actor_token_type: String,
        /// The audience the new token is for (a client id or a service's name; repeat for several).
        #[arg(long, value_name = "AUDIENCE")]
        audience: Vec<String>,
        /// The resource the new token is for (an absolute URI; repeat for several).
        #[arg(long, value_name = "RESOURCE")]
        resource: Vec<String>,
        /// A scope of the new token (repeat for several).
        #[arg(long, value_name = "SCOPE")]
        scope: Vec<String>,
        /// The kind asked: access_token, refresh_token, id_token, jwt or a URI (empty = the provider's choice).
        #[arg(long, value_name = "REQUESTED_TOKEN_TYPE")]
        requested_token_type: Option<String>,
        /// The file the issued token is written to (0600; replaced).
        #[arg(long, value_name = "OUT")]
        out: Option<PathBuf>,
        /// Show the request and send nothing.
        #[arg(long, value_name = "DRY_RUN", num_args = 0..=1, default_value = "false", default_missing_value = "true", action = clap::ArgAction::Set)]
        dry_run: String,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum RevokeCmd {
    /// Refuse the provider's tokens of a person or a session on the token
    /// path: every AO service refuses a token of that subject issued before
    /// now, or any token of that session, though its expiry has not come.
    ///
    /// From the provider's back-channel logout token (`--logout-token-file`:
    /// verified — the provider's key, the client as audience, the logout
    /// event, a subject or a session, no nonce) or by hand (`--sub`,
    /// `--sid`). Kept in `$AO_DATA/idpr/revoked.jsonl` for `--keep` (the
    /// longest life of the provider's tokens). `--dry-run true` shows the
    /// entry and records nothing.
    #[command(name = "session")]
    Session {
        /// The provider's logout token (OpenID Connect Back-Channel Logout; `-`: standard input; empty = none: --sub / --sid).
        #[arg(long, value_name = "LOGOUT_TOKEN_FILE")]
        logout_token_file: Option<PathBuf>,
        /// The provider's subject whose tokens issued before now are refused (empty = none).
        #[arg(long, value_name = "SUB")]
        sub: Option<String>,
        /// The provider's session id whose tokens are refused (empty = none).
        #[arg(long, value_name = "SID")]
        sid: Option<String>,
        /// The identity file's provider (default: idpr's configured provider, else the only one).
        #[arg(long, value_name = "PROVIDER")]
        provider: Option<String>,
        /// How long the revocation is kept: the longest life of the provider's tokens.
        #[arg(long, value_name = "KEEP", default_value = "24h")]
        keep: String,
        /// Why (kept with the entry; a logout token names its jti).
        #[arg(long, value_name = "REASON")]
        reason: Option<String>,
        /// Show the entry and record nothing.
        #[arg(long, value_name = "DRY_RUN", num_args = 0..=1, default_value = "false", default_missing_value = "true", action = clap::ArgAction::Set)]
        dry_run: String,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ApplyCmd {
    /// Make AO's footprint so in the provider: create what the manifest
    /// names and the provider lacks, change what differs — never delete,
    /// never touch anything outside AO's footprint (Keycloak, ZITADEL).
    ///
    /// A dry run by default (what would change); `--dry-run false` applies —
    /// on a production estate only with a second person's approval of
    /// exactly this command (four eyes: `aoex usrm request approval`,
    /// `--approval <id>`). Exit 1 when the provider is left with drift.
    #[command(name = "manifest")]
    Manifest {
        #[command(flatten)]
        app: manage::AppFlags,
        /// Show what would change and change nothing (`--dry-run false` applies).
        #[arg(long, value_name = "DRY_RUN", num_args = 0..=1, default_value = "true", default_missing_value = "true", action = clap::ArgAction::Set)]
        dry_run: String,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum ListCmd {
    /// List the per-action requirements in force: the least level and the
    /// longest authentication age of each action or pattern, and the default.
    ///
    /// The built-in table, raised by idpr's configuration (`actions:`) —
    /// an estate may raise a requirement, never lower it. Each line also
    /// names the age in force and the reauthentication limit of its level
    /// in NIST SP 800-63B-4: `within` — the requirement's own age is inside
    /// the limit; `held` — an AAL3 requirement without an age of at most 12
    /// hours, for which idpr holds the 12 hours the guideline makes binding;
    /// `longer` — no age inside a limit the guideline only advises (AAL1 30
    /// days, AAL2 24 hours): reported, not enforced.
    #[command(name = "requirements")]
    Requirements {
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// List the revocations in force on the token path: the subjects and
    /// sessions the provider ended (back-channel logout) or an operator
    /// revoked, when, until when, why.
    #[command(name = "revocations")]
    Revocations {
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
    /// List the driver profiles and whether each is built.
    #[command(name = "profiles")]
    Profiles {
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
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
        #[command(flatten)]
        app: manage::AppFlags,
        /// The format: yaml, terraform (Keycloak, ZITADEL, Entra ID), metadata (the SAML service provider's).
        #[arg(long, default_value = "yaml", value_parser = ["yaml", "terraform", "metadata"])]
        format: String,
        /// Write it to this file (empty = standard output).
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum DiffCmd {
    /// Compare the identity provider with the manifest (assisted mode, read
    /// only): AO's clients, roles, groups, claim mappers and realm settings
    /// as the provider holds them against the manifest (Keycloak, ZITADEL).
    ///
    /// Exit 0 with the drift listed (`--fail-on-drift true`: exit 1 when there is any).
    #[command(name = "manifest")]
    Manifest {
        #[command(flatten)]
        app: manage::AppFlags,
        /// Exit 1 when the provider differs from the manifest.
        #[arg(long, value_name = "FAIL_ON_DRIFT", num_args = 0..=1, default_missing_value = "true", action = clap::ArgAction::Set, default_value_t = false)]
        fail_on_drift: bool,
        /// text | json
        #[arg(id = "output", long = "output", value_name = "OUTPUT", default_value = "text", value_parser = output_json(), action = clap::ArgAction::Set)]
        json: bool,
    },
}

/// A failure: its exit code and message.
pub struct Fail(pub u8, pub String);

impl From<IdprError> for Fail {
    fn from(e: IdprError) -> Self {
        match e {
            IdprError::NotBuilt(m) => Fail(2, format!("not built yet: {m}")),
            e => Fail(1, e.to_string()),
        }
    }
}


/// THE READS whose verb is no read (the dry-run registry's `class: read`
/// records of idpr, ao-ao specs/catalogs/dry-run.yaml): under the dry
/// run's latch they run — never reported as not run.
const READS: &[&str] = &["docs"];

fn main() -> ExitCode {
    // the release this binary was built from: `--version`, `info`, the GUI
    command_spec::release_main!();
    // the reads whose verb is no read run under the dry run's latch (READS)
    command_spec::dry_run::declare_reads(READS);
    let argv: Vec<String> = std::env::args().skip(1).collect();
    // four eyes: the approval of the call, before the router's gate takes it off
    let (call, approval) = manage::take_approval(&argv);
    let _ = manage::APPROVAL.set(approval);
    let _ = manage::CALL.set(call);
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

/// THE FAMILY'S REST API (`aoex idpr serve [--listen ADDR]`).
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
        Top::Check { cmd: CheckCmd::Token { token, issuer, audience, ca_file, dpop_proof_file, method, url, client_cert_file, json } } => {
            let proof = Proof { file: dpop_proof_file, method, url, cert: client_cert_file };
            runtime()?.block_on(check_token(&token, issuer, audience, ca_file, &proof, json))
        }
        Top::Check { cmd: CheckCmd::Assurance { action, token, json } } => {
            let cfg = IdprConfig::load(&config_path())?;
            let policy = cfg.action_policy()?;
            let (p, _) = runtime()?.block_on(principal(&token))?;
            let (req, from) = policy.requirement_for(&action);
            // the age that holds: the guideline's binding limit included (AAL3: 12 hours)
            let req = idpr_core::Requirement { min: req.min, max_age: req.effective_max_age() };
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
                        idpr_core::policy::ShortBy::Level => format!("the level is {}", s.have),
                        idpr_core::policy::ShortBy::Age => "the authentication is too old".to_string(),
                        idpr_core::policy::ShortBy::UnknownAuthTime => "the authentication time is not known".to_string(),
                    };
                    let steps: Vec<String> = profile::step_up_params(&step_up_profile(), &req).into_iter().map(|(k, v)| format!("{k}={v}")).collect();
                    let msg = format!("step-up needed: {action} needs {}{} ({from}) — {why}\nWWW-Authenticate: {}\nlog in again with: {}", req.min, age(&req), s.www_authenticate(), steps.join(" "));
                    Err(Fail(1, if json { "step-up needed".into() } else { msg }))
                }
            }
        }
        Top::List { cmd: ListCmd::Requirements { json } } => {
            let cfg = IdprConfig::load(&config_path())?;
            let p = cfg.action_policy()?;
            let findings = p.guideline_findings();
            if json {
                // the policy as it is written, and beside it every entry against the guideline (SP 800-63B-4)
                let mut v = serde_json::to_value(&p).unwrap_or_default();
                if let Some(o) = v.as_object_mut() {
                    o.insert("guideline".into(), json!({"document": "NIST SP 800-63B-4", "limits": idpr_core::ReauthLimit::all(), "entries": findings}));
                }
                print_json(&v);
            } else {
                let fmt = idpr_core::policy::format_duration;
                println!("{:<28} {:<6} {:<8} {:<9} GUIDELINE", "ACTION", "MIN", "MAX AGE", "IN FORCE");
                for f in &findings {
                    let r = &f.requirement;
                    let limit = format!("{} {} ({}, SP 800-63B-4 §{})", if f.limit.overall_binding == idpr_core::Binding::Shall { "at most" } else { "advised" }, fmt(f.limit.overall), f.verdict.as_str(), f.limit.section);
                    println!("{:<28} {:<6} {:<8} {:<9} {limit}", f.entry, r.min.as_str(), r.max_age.map(fmt).unwrap_or_else(|| "-".into()), r.effective_max_age().map(fmt).unwrap_or_else(|| "-".into()));
                }
            }
            Ok(())
        }
        Top::List { cmd: ListCmd::Profiles { json } } => {
            let all = profile::all();
            if json {
                print_json(&Value::Array(all.iter().map(|p| json!({"profile": p.kind.as_str(), "built": p.built, "status": p.status, "footprint": p.footprint, "step_up": p.step_up})).collect()));
            } else {
                println!("{:<14} {:<6} {:<46} STATUS", "PROFILE", "BUILT", "FOOTPRINT");
                for p in all {
                    println!("{:<14} {:<6} {:<46} {}", p.kind.as_str(), if p.built { "yes" } else { "no" }, p.footprint, p.status);
                }
            }
            Ok(())
        }
        Top::Check { cmd: CheckCmd::Assertion { response_file, request_id, unsolicited, json } } => login::check_assertion(&response_file, request_id.as_deref(), unsolicited, json),
        Top::Render { cmd: RenderCmd::Manifest { app, format, out } } => manage::render(&app, &format, out.as_ref()),
        Top::Diff { cmd: DiffCmd::Manifest { app, fail_on_drift, json } } => manage::diff(&app, json, fail_on_drift),
        Top::Apply { cmd: ApplyCmd::Manifest { app, dry_run, json } } => {
            let dry = match dry_run.as_str() {
                "true" | "" => true,
                "false" => false,
                other => return Err(Fail(1, format!("--dry-run {other}: true or false"))),
            };
            manage::apply(&app, dry, json)
        }
        Top::Login { cmd } => {
            let (f, saml_force, which) = match cmd {
                LoginCmd::Code { flags } => (flags, false, "code"),
                LoginCmd::Device { flags } => (flags, false, "device"),
                LoginCmd::Saml { flags, force } => (flags, force, "saml"),
            };
            let o = login::LoginOpts { provider: f.provider.as_deref(), min: f.min.as_deref(), max_age: f.max_age.as_deref(), timeout: f.timeout, url_file: f.url_file.as_deref(), json: f.json };
            match which {
                "code" => login::code(&o),
                "device" => login::device(&o),
                _ => login::saml(&o, saml_force),
            }
        }
        Top::Revoke { cmd: RevokeCmd::Session { logout_token_file, sub, sid, provider, keep, reason, dry_run, json } } => {
            let dry = match dry_run.as_str() {
                "true" => true,
                "false" | "" => false,
                other => return Err(Fail(1, format!("--dry-run {other}: true or false"))),
            };
            runtime()?.block_on(revoke_session(logout_token_file, sub, sid, provider, &keep, reason, dry, json))
        }
        Top::List { cmd: ListCmd::Revocations { json } } => list_revocations(json),
        Top::Request { cmd: RequestCmd::Token { token, subject_token_type, actor_token_file, actor_token_type, audience, resource, scope, requested_token_type, out, dry_run, json } } => {
            let dry = match dry_run.as_str() {
                "true" => true,
                "false" | "" => false,
                other => return Err(Fail(1, format!("--dry-run {other}: true or false"))),
            };
            let x = ExchangeArgs { subject_token_type, actor_token_file, actor_token_type, audience, resource, scope, requested_token_type, out };
            runtime()?.block_on(request_token(&token, x, dry, json))
        }
        Top::Logout { provider, revoke } => login::logout(provider.as_deref(), revoke),
    }
}

fn age(r: &idpr_core::Requirement) -> String {
    r.max_age.map(|d| format!(" within {}", idpr_core::policy::format_duration(d))).unwrap_or_default()
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// The token a source names (trimmed), or none.
async fn read_token(t: &TokenSource) -> Result<Option<String>, Fail> {
    let raw = match (&t.token_file, &t.token_env, t.cached) {
        (Some(_), Some(_), _) | (Some(_), _, true) | (_, Some(_), true) => return Err(Fail(1, "name the token once: --token-file, --token-env or --cached true".into())),
        (Some(f), None, false) if f.as_os_str() == "-" => {
            let mut s = String::new();
            std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| Fail(1, format!("standard input: {e}")))?;
            s
        }
        (Some(f), None, false) => std::fs::read_to_string(f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?,
        (None, Some(v), false) => std::env::var(v).map_err(|_| Fail(1, format!("${v} is not set")))?,
        (None, None, true) => {
            let name = match &t.provider {
                Some(p) => p.clone(),
                None => provider::estate(None)?.provider.name,
            };
            login::cached_token(&name).await?
        }
        (None, None, false) => return Ok(None),
    };
    let s = raw.trim().strip_prefix("Bearer ").unwrap_or(raw.trim()).trim().to_string();
    if s.is_empty() {
        return Err(Fail(1, "the token is empty".into()));
    }
    Ok(Some(s))
}

async fn validator(issuer: &str, audience: &str, ca: Option<&std::path::Path>, cfg: &IdprConfig) -> Result<Arc<TokenValidator>, Fail> {
    let client = http_client(ca, Duration::from_secs(10))?;
    let disc = discover(&client, issuer).await?;
    let (min_refresh, default_ttl, max_ttl) = cfg.jwks.durations()?;
    let cache = JwksCache::new(Box::new(HttpJwks { client, uri: disc.jwks_uri }), min_refresh, default_ttl, max_ttl);
    let mut vc = ValidatorConfig::new(issuer, &[audience])?;
    vc.access_profile = if cfg.tokens.rfc9068()? { idpr_oidc::AccessProfile::Rfc9068 } else { idpr_oidc::AccessProfile::Lenient };
    Ok(Arc::new(TokenValidator::new(vc, Arc::new(cache))))
}

/// The caller: a provider's token when one is given, else the AO session.
async fn principal(t: &TokenSource) -> Result<(AoPrincipal, &'static str), Fail> {
    match read_token(t).await? {
        Some(token) => {
            let e = provider::estate(t.provider.as_deref())?;
            let disc = e.discovery().await?;
            let audience = e.audience();
            let v = e.validator(&disc, &[audience.as_str()]).await?;
            let mut auth = e.authenticator(v)?;
            auth.introspection = e.introspector(&disc)?;
            let principal = auth.principal(&token).await?;
            let link = match e.links().resolve(&principal.tenant, &principal.subject, &principal.username).await? {
                LinkOutcome::Linked(_) => "linked",
                LinkOutcome::FirstLogin(_) => "first login",
            };
            Ok((principal, link))
        }
        None => {
            let token = usrl_lib::current_session().ok_or_else(|| Fail(1, "no AO session — `aoex usrm login`, or name a provider's token (--token-file, --token-env, --cached true)".into()))?;
            let p = AoSessionResolver::from_env().resolve(&token).await?;
            Ok((p, "ao account"))
        }
    }
}

/// The profile whose words a step-up answer uses: the estate's provider's
/// (Keycloak when none is configured).
fn step_up_profile() -> Profile {
    provider::estate(None).map(|e| e.profile).unwrap_or_else(|_| profile::keycloak())
}

/// A DPoP proof `check token` is given (RFC 9449).
struct Proof {
    file: Option<PathBuf>,
    method: String,
    url: Option<String>,
    /// the TLS client certificate (RFC 8705)
    cert: Option<PathBuf>,
}

/// A certificate-bound token's binding (RFC 8705): to the certificate given, else said.
fn check_cert_binding(claims: &Value, p: &Proof) -> Result<Value, Fail> {
    let bound = claims.get("cnf").and_then(|c| c.get("x5t#S256")).and_then(Value::as_str).map(str::to_string);
    let Some(f) = p.cert.as_ref().filter(|f| !f.as_os_str().is_empty()) else {
        return Ok(json!({"x5t#S256": bound, "certificate": Value::Null}));
    };
    let text = std::fs::read_to_string(f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?;
    let b64: String = text.split("-----BEGIN CERTIFICATE-----").nth(1).and_then(|x| x.split("-----END CERTIFICATE-----").next()).unwrap_or("").chars().filter(|c| !c.is_whitespace()).collect();
    let der = {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.decode(b64.as_bytes()).map_err(|_| Fail(1, format!("{}: no PEM certificate", f.display())))?
    };
    let have = idpr_core::x5t_s256(&der);
    match &bound {
        Some(b) if *b == have => Ok(json!({"x5t#S256": bound, "certificate": "bound"})),
        Some(_) => Err(Fail(1, "cnf.x5t#S256: the token is bound to another client certificate (RFC 8705)".into())),
        None => Ok(json!({"x5t#S256": Value::Null, "certificate": "the token is not certificate-bound"})),
    }
}

/// The token's binding: checked against the proof when one is given, else said.
fn check_binding(claims: &Value, token: &str, p: &Proof) -> Result<Value, Fail> {
    let bound = idpr_oidc::dpop::bound_jkt(claims).map(str::to_string);
    let Some(f) = p.file.as_ref().filter(|f| !f.as_os_str().is_empty()) else {
        return Ok(json!({"dpop_jkt": bound, "proof": Value::Null}));
    };
    let url = p.url.as_deref().filter(|u| !u.is_empty()).ok_or_else(|| Fail(1, "--dpop-proof-file needs --url (the request's address the proof names)".into()))?;
    let proof = std::fs::read_to_string(f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?;
    let jkt = idpr_oidc::DpopVerifier::default().verify(proof.trim(), &idpr_oidc::ProofRequest { method: &p.method, url, access_token: Some(token), nonce: None })?;
    idpr_oidc::dpop::check_binding(claims, &jkt)?;
    Ok(json!({"dpop_jkt": bound, "proof": "valid"}))
}

async fn check_token(t: &TokenSource, issuer: Option<String>, audience: Option<String>, ca: Option<PathBuf>, proof: &Proof, json: bool) -> Result<(), Fail> {
    let token = read_token(t).await?.ok_or_else(|| Fail(1, "no token: --token-file FILE (or -) or --token-env VAR".into()))?;
    let opaque = token.matches('.').count() != 2;
    let (raw, audience, how) = match (issuer, audience, opaque) {
        (Some(i), Some(a), false) => {
            let cfg = IdprConfig::load(&config_path())?;
            let v = validator(&i, &a, ca.as_deref(), &cfg).await?;
            (v.validate_access(&token).await?, a, "the token rules")
        }
        (i, a, opaque) => {
            let e = provider::estate(t.provider.as_deref())?;
            let aud = a.unwrap_or_else(|| e.audience());
            if opaque {
                // an opaque token: the provider's introspection (RFC 7662), when the estate turned it on
                let disc = e.discovery().await?;
                let intro = e.introspector(&disc)?.ok_or_else(|| Fail(1, "the token is no JWT — an opaque token is checked at the provider's introspection endpoint: `tokens: { introspection: true }` in idpr's configuration".into()))?;
                (intro.introspect(&token).await?, aud, "introspection (RFC 7662)")
            } else {
                let iss = i.unwrap_or(e.provider.issuer.clone());
                let v = validator(&iss, &aud, ca.or(e.provider.ca_file.clone()).as_deref(), &e.cfg).await?;
                (v.validate_access(&token).await?, aud, "the token rules")
            }
        }
    };
    if let Some(r) = idpr_core::RevocationList::open(&idpr_core::revocation::default_path()).ended_claims(&raw.issuer, &raw.claims)? {
        return Err(Fail(1, format!("the session ended at the provider ({}) — the token is refused (`aoex idpr list revocations`)", r.reason)));
    }
    let c = &raw.claims;
    let mut binding = check_binding(c, &token, proof)?;
    binding["certificate"] = check_cert_binding(c, proof)?;
    let pick = |k: &str| c.get(k).cloned().unwrap_or(Value::Null);
    let summary = json!({
        "valid": true, "checked_by": how, "binding": binding, "issuer": raw.issuer, "subject": raw.subject, "audience": pick("aud"),
        "expires": pick("exp"), "issued": pick("iat"), "auth_time": pick("auth_time"), "acr": pick("acr"), "amr": pick("amr"),
        "username": pick("preferred_username"), "client": pick("azp"), "actor": pick("act"),
    });
    if json {
        print_json(&summary);
    } else {
        println!("valid: issuer {} subject {} audience {} — {} ({how})", raw.issuer, raw.subject, audience, c.get("preferred_username").or(c.get("username")).and_then(Value::as_str).unwrap_or("(no name)"));
        if let Some(e) = c.get("exp").and_then(Value::as_i64) {
            println!("expires {}", time::OffsetDateTime::from_unix_timestamp(e).map(rfc3339).unwrap_or_default());
        }
        if let Some(a) = c.get("act").and_then(|a| a.get("sub")).and_then(Value::as_str) {
            println!("acting  {a} for the subject (a token exchange's delegation, RFC 8693)");
        }
        if let Some(x) = binding["certificate"]["x5t#S256"].as_str() {
            match binding["certificate"]["certificate"].as_str() {
                Some("bound") => println!("bound   TLS client certificate {x} — the certificate given is it"),
                _ => println!("bound   TLS client certificate {x} — a service takes it only over a TLS connection of that certificate (--client-cert-file)"),
            }
        }
        if let Some(j) = binding["dpop_jkt"].as_str() {
            match binding["proof"].as_str() {
                Some(_) => println!("bound   DPoP key {j} — the proof is valid for {} {}", proof.method, proof.url.as_deref().unwrap_or("")),
                None => println!("bound   DPoP key {j} — a service takes it only with a proof of that key (--dpop-proof-file)"),
            }
        }
    }
    Ok(())
}

/// `revoke session`.
#[allow(clippy::too_many_arguments)]
async fn revoke_session(file: Option<PathBuf>, sub: Option<String>, sid: Option<String>, provider: Option<String>, keep: &str, reason: Option<String>, dry: bool, json: bool) -> Result<(), Fail> {
    let keep_secs = idpr_core::policy::parse_duration(keep)?.as_secs() as i64;
    let file = file.filter(|f| !f.as_os_str().is_empty());
    let (sub, sid) = (sub.filter(|s| !s.is_empty()), sid.filter(|s| !s.is_empty()));
    let e = provider::estate(provider.as_deref())?;
    let r = match (file, &sub, &sid) {
        (Some(f), None, None) => {
            let text = if f.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s).map_err(|e| Fail(1, format!("standard input: {e}")))?;
                s
            } else {
                std::fs::read_to_string(&f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?
            };
            // the provider posts `logout_token=<jwt>`; the bare token is read too
            let t = text.trim();
            let t = t.strip_prefix("logout_token=").unwrap_or(t).to_string();
            let disc = e.discovery().await?;
            let v = e.validator(&disc, &[e.provider.client_id.as_str()]).await?;
            let lt = idpr_oidc::verify_logout_token(&v, &t, &idpr_oidc::dpop::ReplayGuard::default()).await?;
            let mut r = lt.revocation(keep_secs);
            if let Some(why) = reason {
                r.reason = format!("{why} ({})", r.reason);
            }
            r
        }
        (None, s, d) if s.is_some() || d.is_some() => {
            let now = time::OffsetDateTime::now_utc().unix_timestamp();
            idpr_core::Revocation { iss: e.provider.issuer.clone(), sub: s.clone(), sid: d.clone(), at: now, until: now + keep_secs, reason: reason.unwrap_or_else(|| "revoked by an operator".into()) }
        }
        (Some(_), _, _) => return Err(Fail(1, "name the revocation once: --logout-token-file, or --sub / --sid".into())),
        _ => return Err(Fail(1, "nothing to revoke: --logout-token-file F, --sub S or --sid X".into())),
    };
    let list = idpr_core::RevocationList::open(&idpr_core::revocation::default_path());
    if !dry {
        list.record(r.clone())?;
    }
    if json {
        print_json(&json!({"revocation": r, "recorded": !dry, "list": list.path()}));
    } else {
        let who = [r.sub.as_ref().map(|s| format!("subject {s}")), r.sid.as_ref().map(|s| format!("session {s}"))].into_iter().flatten().collect::<Vec<_>>().join(", ");
        let until = time::OffsetDateTime::from_unix_timestamp(r.until).map(rfc3339).unwrap_or_default();
        println!("{} {who} of {} — tokens issued before {} refused until {until} ({})", if dry { "would revoke" } else { "revoked" }, r.iss, time::OffsetDateTime::from_unix_timestamp(r.at).map(rfc3339).unwrap_or_default(), r.reason);
    }
    Ok(())
}

struct ExchangeArgs {
    subject_token_type: String,
    actor_token_file: Option<PathBuf>,
    actor_token_type: String,
    audience: Vec<String>,
    resource: Vec<String>,
    scope: Vec<String>,
    requested_token_type: Option<String>,
    out: Option<PathBuf>,
}

/// `request token`.
async fn request_token(src: &TokenSource, a: ExchangeArgs, dry: bool, json: bool) -> Result<(), Fail> {
    let out = a.out.filter(|f| !f.as_os_str().is_empty());
    if out.is_none() && !dry {
        return Err(Fail(1, "--out FILE: the issued token is written to a file (0600), never printed".into()));
    }
    if a.audience.is_empty() && a.resource.is_empty() && a.scope.is_empty() && a.requested_token_type.is_none() {
        return Err(Fail(1, "nothing asked: --audience, --resource, --scope or --requested-token-type".into()));
    }
    let subject = read_token(src).await?.ok_or_else(|| Fail(1, "no subject token: --token-file, --token-env or --cached true".into()))?;
    let actor = match a.actor_token_file.filter(|f| !f.as_os_str().is_empty()) {
        Some(f) => Some(std::fs::read_to_string(&f).map_err(|e| Fail(1, format!("{}: {e}", f.display())))?.trim().to_string()),
        None => None,
    };
    let x = idpr_oidc::Exchange {
        subject_token: subject,
        subject_token_type: a.subject_token_type,
        actor_token_type: actor.as_ref().map(|_| a.actor_token_type.clone()),
        actor_token: actor,
        audience: a.audience,
        resource: a.resource,
        scopes: a.scope,
        requested_token_type: a.requested_token_type,
    };
    // the request without its tokens: what a dry run shows
    let form = x.form()?;
    let shown: Vec<Value> = form.iter().filter(|(k, _)| k != "subject_token" && k != "actor_token").map(|(k, v)| json!({k: v})).collect();
    let e = provider::estate(src.provider.as_deref())?;
    if dry {
        if json {
            print_json(&json!({"dry_run": true, "provider": e.provider.name, "request": shown, "out": out}));
        } else {
            println!("would exchange at {} (RFC 8693):", e.provider.name);
            for (k, v) in form.iter().filter(|(k, _)| k != "subject_token" && k != "actor_token") {
                println!("  {k:<22} {v}");
            }
            println!("  {:<22} (given, not shown)", "subject_token");
            if x.actor_token.is_some() {
                println!("  {:<22} (given, not shown)", "actor_token");
            }
        }
        return Ok(());
    }
    let out = out.unwrap_or_default();
    let disc = e.discovery().await?;
    let client = e.cli_client(disc)?;
    let t = client.exchange(&x).await?;
    login::write_private(&out, &format!("{}\n", t.access_token))?;
    let issued = t.issued_token_type.clone().unwrap_or_default();
    if json {
        print_json(&json!({"provider": e.provider.name, "issued_token_type": issued, "token_type": t.token_type, "expires_in": t.expires_in, "scope": t.scope, "refresh_token": t.refresh_token.is_some(), "out": out}));
    } else {
        println!("exchanged at {}: a {} ({}){} → {} (0600)", e.provider.name, issued.rsplit(':').next().unwrap_or(&issued), t.token_type.as_deref().unwrap_or("-"), t.expires_in.map(|s| format!(", {s} s")).unwrap_or_default(), out.display());
        if let Some(s) = &t.scope {
            println!("scope   {s}");
        }
    }
    Ok(())
}

/// `list revocations`.
fn list_revocations(json: bool) -> Result<(), Fail> {
    let list = idpr_core::RevocationList::open(&idpr_core::revocation::default_path());
    let all = list.entries()?;
    if json {
        print_json(&serde_json::to_value(&all).unwrap_or_default());
    } else if all.is_empty() {
        println!("no revocations in force ({})", list.path().display());
    } else {
        println!("{:<24} {:<20} {:<20} {:<20} REASON", "SUBJECT", "SESSION", "ENDED", "KEPT UNTIL");
        for r in all {
            let t = |x: i64| time::OffsetDateTime::from_unix_timestamp(x).map(rfc3339).unwrap_or_default();
            println!("{:<24} {:<20} {:<20} {:<20} {}", r.sub.as_deref().unwrap_or("-"), r.sid.as_deref().unwrap_or("-"), t(r.at), t(r.until), r.reason);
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
    let mut o = format!("profile   {} ({})\nstatus    {}\nfootprint {}\nstep-up   {:?}\n", p.kind.as_str(), if p.built { "built" } else { "not built" }, p.status, p.footprint, p.step_up);
    if p.built {
        let m = &p.mapping;
        o.push_str(&format!("username  {}\n", m.username_path));
        o.push_str(&format!("groups    {}{}\n", m.groups_path.as_deref().unwrap_or("- (none: the provider has no groups)"), m.strip_prefix.as_ref().map(|s| format!(" (strip {s:?})")).unwrap_or_default()));
        o.push_str(&format!("roles     {}\n", m.roles_paths.join(" ")));
        o.push_str("acr       ");
        o.push_str(&p.assurance.acr.iter().map(|(k, v)| format!("{k}→{v}")).collect::<Vec<_>>().join("  "));
        o.push_str(&format!("\naal3      {}\n", if p.assurance.require_phishing_resistant_for_aal3 { "needs a phishing-resistant hardware method in amr" } else { "from acr alone" }));
    }
    o
}

fn show_config(json: bool) -> Result<(), Fail> {
    let path = config_path();
    let cfg = IdprConfig::load(&path)?;
    let identity = usrl_lib::default_identity_path();
    let prov = usrl_lib::IdentityFile::load(&identity).ok().map(|f| estate_provider(&f, cfg.provider.as_deref()));
    let (min_refresh, default_ttl, max_ttl) = cfg.jwks.durations()?;
    let (name, kind, issuer, audience, err) = match &prov {
        Some(Ok(p)) => (Some(p.name.clone()), Some(cfg.profile.clone().unwrap_or_else(|| p.kind.as_str().to_string())), Some(p.issuer.clone()), Some(cfg.audience.clone().unwrap_or(p.audience.clone())), None),
        Some(Err(e)) => (None, cfg.profile.clone(), None, cfg.audience.clone(), Some(e.to_string())),
        None => (None, cfg.profile.clone(), None, cfg.audience.clone(), Some(format!("no identity file at {}", identity.display()))),
    };
    let cli_client = cfg.cli.client_id.clone().or(prov.as_ref().and_then(|p| p.as_ref().ok()).map(|p| p.client_id.clone()));
    let saml = cfg.saml.as_ref().map(|s| json!({"sp_entity_id": s.sp_entity_id, "acs_url": s.acs_url, "idp": s.idp_entity_id.clone().or(s.idp_metadata_file.as_ref().map(|m| format!("metadata {}", m.display())))}));
    let manage = cfg.manage.as_ref().map(|m| json!({"client_id": m.client_id, "secret": m.client_secret_file.as_ref().map(|f| f.display().to_string()).or(m.client_secret_env.as_ref().map(|e| format!("${e}"))), "token": m.token_file.as_ref().map(|f| f.display().to_string()).or(m.token_env.as_ref().map(|e| format!("${e}")))}));
    let v = json!({
        "config": path, "exists": path.exists(), "identity_file": identity, "provider": name, "profile": kind, "issuer": issuer, "audience": audience,
        "provider_problem": err, "jwks": {"min_refresh_secs": min_refresh.as_secs(), "default_ttl_secs": default_ttl.as_secs(), "max_ttl_secs": max_ttl.as_secs()},
        "estate_requirements": cfg.actions.is_some(), "mapping_override": cfg.mapping.is_some(), "assurance_override": cfg.assurance.is_some(),
        "cli": {"client_id": cli_client, "scopes": cfg.cli.scopes, "redirect_uri": cfg.cli.redirect_uri, "token_dir": login::token_dir()},
        "saml": saml, "manage": manage, "app": cfg.app,
    });
    if json {
        print_json(&v);
    } else {
        println!("config        {}{}", path.display(), if path.exists() { "" } else { " (absent: the defaults)" });
        println!("identity file {}", identity.display());
        println!("provider      {}", name.unwrap_or_else(|| format!("- ({})", err.unwrap_or_default())));
        println!("issuer        {}", issuer.unwrap_or_else(|| "-".into()));
        println!("profile       {}", kind.unwrap_or_else(|| "-".into()));
        println!("audience      {}", audience.unwrap_or_else(|| "-".into()));
        println!("keys          refresh at most every {}s; {}s without a cache header; {}s at most", min_refresh.as_secs(), default_ttl.as_secs(), max_ttl.as_secs());
        println!("cli client    {} (tokens kept in {})", cli_client.unwrap_or_else(|| "-".into()), login::token_dir().display());
        println!("saml          {}", cfg.saml.as_ref().map(|s| format!("SP {} at {}", s.sp_entity_id, s.acs_url)).unwrap_or_else(|| "- (no SAML provider)".into()));
        println!("manage        {}", cfg.manage.as_ref().map(|m| m.client_id.clone().map(|c| format!("client {c}")).unwrap_or_else(|| "a token".into())).unwrap_or_else(|| "- (render only: no management account)".into()));
    }
    Ok(())
}

// ── generated surfaces ─────────────────────────────────────────────

/// `gen-specs-cli` — the CLI surface spec from the live clap tree, the
/// policy verbs included as the man pages carry them.
fn gen_specs_cli(out: &std::path::Path) -> Result<(), Fail> {
    use clap::CommandFactory;
    let cmd = command_spec::clap_bridge::with_policy(Cli::command(), FAMILY);
    let spec = command_spec::clap_bridge::dump(&cmd, FAMILY, &idpr_core::binary(), false);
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
    write(&command_spec::clap_bridge::with_policy(Cli::command(), FAMILY), &idpr_core::binary(), out)
}

#[cfg(test)]
#[path = "command_tests.rs"]
mod command_tests;
#[cfg(test)]
mod prim_roots_diff;
#[cfg(test)]
mod prim_place_diff;

/// `--output text|json` read as "JSON wanted" (the commands that took `--json`).
fn output_json() -> impl clap::builder::TypedValueParser<Value = bool> {
    use clap::builder::TypedValueParser as _;
    clap::builder::PossibleValuesParser::new(["text", "json"]).map(|v| v == "json")
}
