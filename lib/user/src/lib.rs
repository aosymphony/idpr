//! # idnt-user — idnt over op/user's account plane
//!
//! op/user holds the accounts, the provider logins, the subject links and
//! AO's own sessions; idnt does not repeat them. This crate reads them:
//!
//! - [`AoSessionResolver`]: an AO session token (`aoex user login`, the
//!   GUI's session) → the AO principal. Its assurance is what op/user's
//!   session record keeps of the login: the methods (`amr`), the
//!   provider's class (`acr`), the moment and the level
//!   ([`session_assurance`]) — read, never judged again, never guessed
//!   upwards; a record that names no methods is AAL1.
//! - [`UserLinkStore`]: op/user's `external` table (account → provider +
//!   subject, `users.toml`) as idnt's link table — read only; the link is
//!   made by op/user at the first login or a directory sync.
//! - [`EstateProvider`]: the identity file's provider (`identity.yaml`) as
//!   idnt's issuer, client and audience.

use std::path::{Path, PathBuf};

use async_trait::async_trait;
use idnt_core::{
    AoPrincipal, AoUserId, Assurance, AssuranceLevel, AuthMethod, ExternalSubject, IdntError, IdpKind, LinkOutcome, LinkStore, PrincipalKind, PrincipalResolver, Result, SessionRef, SessionSource, TenantId,
};
use time::OffsetDateTime;
use user_lib::identity::ProviderKind;
use user_lib::{Auth, IdentityFile, UserStore};

/// The issuer of a local AO account's subject.
pub const AO_ISSUER: &str = "ao";

/// op/user's account store: `AO_USERS_FILE`, else `$AO_DATA/ao/users.toml`
/// (the rule of `user_lib::Auth::new`).
pub fn users_file() -> PathBuf {
    std::env::var("AO_USERS_FILE").ok().filter(|p| !p.is_empty()).map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var("AO_DATA").ok().filter(|p| !p.is_empty()).unwrap_or_else(|| "/dat/ao".into())).join("ao").join("users.toml")
    })
}

/// The account store, read (missing: empty).
pub fn read_store(path: &Path) -> Result<UserStore> {
    match std::fs::read_to_string(path) {
        Ok(t) => toml::from_str(&t).map_err(|e| IdntError::Config(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UserStore::default()),
        Err(e) => Err(IdntError::Config(format!("{}: {e}", path.display()))),
    }
}

/// The identity file's provider idnt checks tokens of.
#[derive(Debug, Clone)]
pub struct EstateProvider {
    pub name: String,
    pub kind: IdpKind,
    pub issuer: String,
    pub client_id: String,
    /// the audience a token must carry (the provider's `audience`, else the client id)
    pub audience: String,
    pub ca_file: Option<PathBuf>,
    pub enabled: bool,
    /// the generic OpenID Connect configuration it is (the login client's
    /// secret references, scopes, the command line's redirect, the claims a
    /// token must carry — Entra's `tid`)
    pub oidc: user_lib::identity::OidcConfig,
    /// Keycloak: the server and the realm (the Admin REST API's place)
    pub keycloak: Option<(String, String)>,
    /// Entra ID: the directory (tenant) id
    pub tenant: Option<String>,
}

impl EstateProvider {
    /// The login client's secret (read from its reference when used; none:
    /// a public client).
    pub fn client_secret(&self) -> Result<Option<String>> {
        let o = &self.oidc;
        user_lib::identity::read_secret_ref(o.client_secret_file.as_deref(), o.client_secret_env.as_deref(), o.client_secret_ref.as_deref(), "client_secret").map_err(IdntError::Config)
    }
}

/// The provider named, or — none named — the identity file's only
/// Keycloak provider, else its only OpenID Connect provider of any kind.
pub fn estate_provider(file: &IdentityFile, name: Option<&str>) -> Result<EstateProvider> {
    let oidc_kind = |k: &ProviderKind| !matches!(k, ProviderKind::Ldap(_));
    let pick: Vec<_> = match name {
        Some(n) => file.providers.iter().filter(|p| p.name == n).collect(),
        None => {
            let kc: Vec<_> = file.providers.iter().filter(|p| matches!(p.kind, ProviderKind::Keycloak(_))).collect();
            if kc.is_empty() { file.providers.iter().filter(|p| oidc_kind(&p.kind)).collect() } else { kc }
        }
    };
    let p = match pick.as_slice() {
        [p] => *p,
        [] => {
            return Err(IdntError::Config(match name {
                Some(n) => format!("no provider '{n}' in the identity file"),
                None => format!("the identity file has no OpenID Connect provider — name one (`provider:` in {}'s configuration, or --provider)", idnt_core::FAMILY),
            }))
        }
        _ => return Err(IdntError::Config("the identity file has several providers idnt could take — name one (`provider:` or --provider)".into())),
    };
    let make = |kind: IdpKind, oidc: user_lib::identity::OidcConfig, audience: Option<String>, keycloak: Option<(String, String)>, tenant: Option<String>| EstateProvider {
        name: p.name.clone(),
        kind,
        issuer: oidc.issuer.clone(),
        client_id: oidc.client_id.clone(),
        audience: audience.unwrap_or_else(|| oidc.client_id.clone()),
        ca_file: oidc.ca_file.clone(),
        enabled: p.enabled,
        oidc,
        keycloak,
        tenant,
    };
    match &p.kind {
        ProviderKind::Keycloak(k) => {
            let kc = k.resolve().map_err(|e| IdntError::Config(format!("provider '{}': {e}", p.name)))?;
            Ok(make(IdpKind::Keycloak, kc.oidc(), kc.audience.clone(), Some((kc.base_url.clone(), kc.realm.clone())), None))
        }
        ProviderKind::Oidc(o) => Ok(make(IdpKind::GenericOidc, o.clone(), None, None, None)),
        ProviderKind::Ldap(_) => Err(IdntError::Config(format!("provider '{}' is an LDAP directory — it issues no tokens (op/user's password login reads it)", p.name))),
        other => {
            let (preset, cfg) = other.preset().ok_or_else(|| IdntError::Config(format!("provider '{}' is of kind {}", p.name, kind_name(other))))?;
            let r = cfg.resolve(preset).map_err(|e| IdntError::Config(format!("provider '{}': {e}", p.name)))?;
            let kind = match preset {
                user_lib::presets::Preset::Entra => IdpKind::Entra,
                user_lib::presets::Preset::Zitadel => IdpKind::Zitadel,
                _ => IdpKind::GenericOidc,
            };
            let tenant = r.oidc.require_claims.get("tid").cloned();
            Ok(make(kind, r.oidc, None, None, tenant))
        }
    }
}

fn kind_name(k: &ProviderKind) -> String {
    serde_json::to_value(k).ok().and_then(|v| v.get("kind").and_then(|k| k.as_str()).map(str::to_string)).unwrap_or_else(|| "?".into())
}

/// The providers whose issuer is `issuer`.
fn providers_of(file: &IdentityFile, issuer: &str) -> Vec<String> {
    file.providers
        .iter()
        .filter(|p| {
            let same = |i: &str| i.trim_end_matches('/') == issuer.trim_end_matches('/');
            match &p.kind {
                ProviderKind::Keycloak(k) => k.resolve().is_ok_and(|kc| same(&kc.issuer())),
                ProviderKind::Oidc(o) => same(&o.issuer),
                ProviderKind::Ldap(_) => false,
                // the presets (Entra ID, ZITADEL, Okta …): their resolved issuer
                other => other.preset().is_some_and(|(pr, cfg)| cfg.resolve(pr).is_ok_and(|r| same(&r.oidc.issuer))),
            }
        })
        .map(|p| p.name.clone())
        .collect()
}

/// op/user's subject links as idnt's link table (read only).
pub struct UserLinkStore {
    pub users_file: PathBuf,
    pub identity: IdentityFile,
}

#[async_trait]
impl LinkStore for UserLinkStore {
    async fn resolve(&self, _tenant: &TenantId, subject: &ExternalSubject, username: &str) -> Result<LinkOutcome> {
        let names = providers_of(&self.identity, &subject.issuer);
        if names.is_empty() {
            return Err(IdntError::Link(format!("no provider of the identity file has the issuer {}", subject.issuer)));
        }
        let st = read_store(&self.users_file)?;
        if let Some((name, l)) = st.external.iter().find(|(_, l)| names.contains(&l.provider) && !l.subject.is_empty() && l.subject == subject.sub) {
            if l.disabled {
                return Err(IdntError::Link(format!("'{name}' is disabled here ({})", l.disabled_why)));
            }
            return Ok(LinkOutcome::Linked(AoUserId(name.clone())));
        }
        // the rules of op/user's login: no service account, no local name, one provider and one subject per account
        if st.services.iter().any(|s| s.name == username) {
            return Err(IdntError::Link(format!("'{username}' is a service account here — a provider's token cannot reach it")));
        }
        match st.external.get(username) {
            None if st.users.iter().any(|u| u.name == username) => Err(IdntError::Link(format!("a local account '{username}' exists — a provider's subject cannot act as it"))),
            Some(l) if !names.contains(&l.provider) => Err(IdntError::Link(format!("'{username}' is proven by '{}'", l.provider))),
            Some(l) if !l.subject.is_empty() => Err(IdntError::Link(format!("'{username}' is bound to another subject at '{}'", l.provider))),
            _ => Ok(LinkOutcome::FirstLogin(AoUserId(username.to_string()))),
        }
    }
}

/// AO's own sessions → the principal.
pub struct AoSessionResolver {
    pub auth: Auth,
    pub users_file: PathBuf,
    pub identity: Option<IdentityFile>,
}

impl AoSessionResolver {
    /// Over op/user's store at its usual places (`AO_USERS_FILE` /
    /// `$AO_DATA/ao/users.toml`, `AO_ROLES_FILE`, `AO_IDENTITY_FILE`).
    pub fn from_env() -> Self {
        let users = users_file();
        let identity_path = user_lib::default_identity_path();
        let auth = Auth::with_paths(users.clone(), user_lib::default_roles_path()).with_identity_file(identity_path.clone());
        let identity = IdentityFile::load(&identity_path).ok();
        AoSessionResolver { auth, users_file: users, identity }
    }

    fn principal(&self, token: &str) -> Result<AoPrincipal> {
        let info = self.auth.session_info(token).ok_or_else(|| IdntError::Time("the AO session is not valid (ended, idle too long, or logged out) — `aoex user login`".into()))?;
        let st = read_store(&self.users_file)?;
        let provider = self.auth.session_provider(token);
        let subject = match (&provider, st.external.get(&info.user)) {
            (Some(p), Some(l)) if !l.subject.is_empty() => {
                let issuer = self.identity.as_ref().and_then(|f| estate_provider(f, Some(p)).ok()).map(|e| e.issuer).unwrap_or_else(|| p.clone());
                ExternalSubject { issuer, sub: l.subject.clone() }
            }
            _ => ExternalSubject { issuer: AO_ISSUER.into(), sub: info.user.clone() },
        };
        let groups = st.users.iter().find(|u| u.name == info.user).map(|u| u.groups.clone()).unwrap_or_default();
        let kind = if self.auth.is_service(&info.user) { PrincipalKind::Service } else { PrincipalKind::Person };
        let assurance = session_assurance(&info);
        Ok(AoPrincipal {
            id: AoUserId(info.user.clone()),
            tenant: TenantId::default(),
            kind,
            subject,
            username: info.user,
            email: None,
            display_name: None,
            groups,
            idp_roles: Vec::new(),
            assurance,
            session: SessionRef {
                source: SessionSource::AoSession,
                id: self.auth.session_id(token).unwrap_or_default(),
                provider,
                expires: OffsetDateTime::from_unix_timestamp(info.expires as i64).ok(),
            },
        })
    }
}

/// WHAT AN AO SESSION PROVED, in idnt's shape: op/user keeps the login's
/// methods (`amr`), the provider's class (`acr`), the moment and the level
/// in the session's record; this reads them — it does not judge again.
/// A break-glass session is its own level in AO and has no place on idnt's
/// ladder: here it is the lowest level, said so in the reasoning (never
/// upwards). A session whose record names no methods is `aal1`.
pub fn session_assurance(info: &user_lib::SessionInfo) -> Assurance {
    use user_lib::assurance::Level;
    let a = &info.assurance;
    let level = match a.level {
        Level::Aal1 | Level::BreakGlass => AssuranceLevel::Aal1,
        Level::Aal2 => AssuranceLevel::Aal2,
        Level::Aal3 => AssuranceLevel::Aal3,
    };
    let mut methods: Vec<AuthMethod> = a
        .amr
        .iter()
        .filter_map(|m| match m.as_str() {
            // op/user's own words beside RFC 8176's
            "backup-code" => Some(AuthMethod::Otp),
            "x509" => Some(AuthMethod::Certificate),
            "key" => Some(AuthMethod::Unknown("service-key".into())),
            other => AuthMethod::from_amr(other),
        })
        .collect();
    methods.sort();
    methods.dedup();
    let at = if a.auth_time > 0 { a.auth_time } else { info.logged_in };
    let reasoning = match a.level {
        Level::BreakGlass => format!("a break-glass session — its own level in AO (amr {}); on this ladder the lowest", a.amr.join(" ")),
        _ if a.amr.is_empty() => "the AO session records no authentication methods → aal1".to_string(),
        _ if a.why.is_empty() => format!("the AO session's record: amr {} → {}", a.amr.join(" "), a.level),
        _ => format!("the AO session's record: {}", a.why),
    };
    Assurance {
        level,
        methods,
        auth_time: OffsetDateTime::from_unix_timestamp(at as i64).ok(),
        raw: idnt_core::RawAssurance { acr: Some(a.acr.clone()).filter(|x| !x.is_empty()), amr: a.amr.clone(), authn_context: None, reasoning },
    }
}

#[async_trait]
impl PrincipalResolver for AoSessionResolver {
    async fn resolve(&self, bearer: &str) -> Result<AoPrincipal> {
        // an AO session is `<payload>.<signature>`; a JWT (two dots) is not this resolver's
        if bearer.matches('.').count() != 1 {
            return Err(IdntError::NoCredential);
        }
        self.principal(bearer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity(dir: &Path) -> IdentityFile {
        let p = dir.join("identity.yaml");
        std::fs::write(
            &p,
            "providers:\n  - name: kc\n    kind: keycloak\n    base_url: https://kc.test\n    realm: ao\n    client_id: ao-fleet\n    client_secret_env: KC_SECRET_UNUSED\n",
        )
        .unwrap();
        IdentityFile::load(&p).unwrap()
    }

    #[test]
    fn the_estates_keycloak_provider() {
        let d = tempfile::tempdir().unwrap();
        let f = identity(d.path());
        let e = estate_provider(&f, None).unwrap();
        assert_eq!(e.issuer, "https://kc.test/realms/ao");
        assert_eq!(e.audience, "ao-fleet");
        assert_eq!(e.kind, IdpKind::Keycloak);
        assert_eq!(e.keycloak, Some(("https://kc.test".to_string(), "ao".to_string())));
        assert!(estate_provider(&f, Some("nope")).is_err());
    }

    #[test]
    fn presets_and_plain_providers_get_their_kind() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("identity.yaml");
        std::fs::write(
            &p,
            "providers:\n  - name: z\n    kind: zitadel\n    domain: ao.zitadel.test\n    client_id: '1234@ao'\n  - name: e\n    kind: entra\n    tenant: b9411234-09af-49c2-b0c3-653adc1f376e\n    client_id: 6cb04018-a3f5-46a7-b995-940c78f5aef3\n  - name: iris\n    kind: oidc\n    issuer: https://iris.test/auth/v1\n    client_id: ao-fleet\n",
        )
        .unwrap();
        let f = IdentityFile::load(&p).unwrap();
        let z = estate_provider(&f, Some("z")).unwrap();
        assert_eq!((z.kind, z.issuer.as_str()), (IdpKind::Zitadel, "https://ao.zitadel.test"));
        let e = estate_provider(&f, Some("e")).unwrap();
        assert_eq!(e.kind, IdpKind::Entra);
        assert_eq!(e.issuer, "https://login.microsoftonline.com/b9411234-09af-49c2-b0c3-653adc1f376e/v2.0");
        assert_eq!(e.tenant.as_deref(), Some("b9411234-09af-49c2-b0c3-653adc1f376e"));
        let i = estate_provider(&f, Some("iris")).unwrap();
        assert_eq!(i.kind, IdpKind::GenericOidc);
        assert_eq!(i.client_secret().unwrap(), None);
        // none named and no Keycloak: several OIDC providers are ambiguous
        assert!(estate_provider(&f, None).is_err());
        // a preset's issuer is known to the link table
        assert_eq!(providers_of(&f, "https://ao.zitadel.test"), vec!["z".to_string()]);
    }

    #[tokio::test]
    async fn links_are_read_from_the_account_store() {
        let d = tempfile::tempdir().unwrap();
        let users = d.path().join("users.toml");
        std::fs::write(
            &users,
            "[[users]]\nname = \"anna\"\npassword = \"\"\ntotp = \"\"\n[[users]]\nname = \"aobreakglass\"\npassword = \"x\"\ntotp = \"\"\n[external.anna]\nprovider = \"kc\"\nsubject = \"f81d\"\n",
        )
        .unwrap();
        let s = UserLinkStore { users_file: users, identity: identity(d.path()) };
        let t = TenantId::default();
        let sub = |s: &str| ExternalSubject { issuer: "https://kc.test/realms/ao".into(), sub: s.into() };
        assert_eq!(s.resolve(&t, &sub("f81d"), "renamed").await.unwrap(), LinkOutcome::Linked(AoUserId("anna".into())));
        assert_eq!(s.resolve(&t, &sub("new"), "bert").await.unwrap(), LinkOutcome::FirstLogin(AoUserId("bert".into())));
        // a local account's name is never taken over; a bound account is not taken by another subject
        assert!(s.resolve(&t, &sub("x"), "aobreakglass").await.is_err());
        assert!(s.resolve(&t, &sub("other"), "anna").await.is_err());
        // an issuer the identity file does not know
        let foreign = ExternalSubject { issuer: "https://evil.test/realms/ao".into(), sub: "f81d".into() };
        assert!(s.resolve(&t, &foreign, "anna").await.is_err());
    }

    #[tokio::test]
    async fn an_ao_session_is_the_principal() {
        let d = tempfile::tempdir().unwrap();
        let users = d.path().join("users.toml");
        let auth = Auth::with_paths(users.clone(), d.path().join("roles.yaml"));
        let (totp, _) = auth.register("root", "root-local-pw-1", &[], None).unwrap();
        let user_lib::LoginStep::Challenge(ch) = auth.begin("root", "root-local-pw-1").unwrap() else { panic!("a challenge") };
        let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 30;
        let code = user_lib::totp_at(&data_encoding::BASE32_NOPAD.decode(totp.as_bytes()).unwrap(), step);
        let token = auth.mfa(&ch, &code).unwrap().0;
        let r = AoSessionResolver { auth: Auth::with_paths(users.clone(), d.path().join("roles.yaml")), users_file: users, identity: None };
        let p = r.resolve(&token).await.unwrap();
        assert_eq!(p.id.0, "root");
        assert_eq!(p.kind, PrincipalKind::Person);
        assert_eq!(p.subject.issuer, AO_ISSUER);
        assert_eq!(p.session.source, SessionSource::AoSession);
        // password and authenticator code, as the session's record keeps them → aal2
        assert_eq!(p.assurance.level, idnt_core::AssuranceLevel::Aal2);
        assert_eq!(p.assurance.methods, vec![AuthMethod::Password, AuthMethod::Otp]);
        assert_eq!(p.assurance.raw.amr, vec!["pwd".to_string(), "otp".to_string()]);
        assert!(p.assurance.auth_time.is_some());
        assert!(!p.session.id.is_empty());
    }

    /// A one-factor estate: root logs in with the password alone.
    fn one_factor(d: &Path) -> (Auth, String, String) {
        let users = d.join("users.toml");
        std::fs::write(&users, "[policy]\nfactors = 1\n").unwrap();
        let auth = Auth::with_paths(users, d.join("roles.yaml"));
        let (totp, _) = auth.register("root", "root-local-pw-1", &[], None).unwrap();
        let user_lib::LoginStep::Session(token, _) = auth.begin("root", "root-local-pw-1").unwrap() else { panic!("one factor") };
        (auth, token, totp)
    }

    #[tokio::test]
    async fn a_one_factor_session_is_aal1_and_its_step_up_aal2() {
        let d = tempfile::tempdir().unwrap();
        let (auth, token, totp) = one_factor(d.path());
        let users = d.path().join("users.toml");
        let r = AoSessionResolver { auth: Auth::with_paths(users.clone(), d.path().join("roles.yaml")), users_file: users, identity: None };
        let p = r.resolve(&token).await.unwrap();
        assert_eq!((p.assurance.level, p.assurance.methods.clone()), (idnt_core::AssuranceLevel::Aal1, vec![AuthMethod::Password]));
        // a per-action requirement of aal2 falls short by the level
        let policy = idnt_core::ActionPolicy::default();
        assert!(matches!(policy.check("anything.else", &p.assurance, OffsetDateTime::now_utc()), idnt_core::Decision::StepUp(_)));
        // the step-up in op/user: the same session, aal2, authenticated now
        let step = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 30;
        auth.step_up(&token, &user_lib::totp_at(&data_encoding::BASE32_NOPAD.decode(totp.as_bytes()).unwrap(), step)).unwrap();
        let p = r.resolve(&token).await.unwrap();
        assert_eq!(p.assurance.level, idnt_core::AssuranceLevel::Aal2);
        assert_eq!(policy.check("anything.else", &p.assurance, OffsetDateTime::now_utc()), idnt_core::Decision::Allow);
    }

    #[test]
    fn a_break_glass_session_is_never_lifted_and_says_what_it_is() {
        let info = user_lib::SessionInfo {
            user: "glass".into(),
            roles: vec!["admin".into()],
            expires: 2_000_000_000,
            logged_in: 1_900_000_000,
            idle_left_secs: None,
            renew_until: None,
            id: "s1".into(),
            provider: String::new(),
            assurance: user_lib::assurance::Proof { level: user_lib::assurance::Level::BreakGlass, acr: String::new(), amr: vec!["otp".into(), "pwd".into()], auth_time: 1_900_000_001, why: String::new() },
        };
        let a = session_assurance(&info);
        assert_eq!(a.level, idnt_core::AssuranceLevel::Aal1, "outside the ladder: the lowest here, although two factors were proven");
        assert!(a.raw.reasoning.contains("break-glass session"), "{}", a.raw.reasoning);
        assert_eq!(a.auth_time.unwrap().unix_timestamp(), 1_900_000_001);
    }

    #[tokio::test]
    async fn a_jwt_is_not_an_ao_session() {
        let d = tempfile::tempdir().unwrap();
        let r = AoSessionResolver { auth: Auth::with_paths(d.path().join("users.toml"), d.path().join("roles.yaml")), users_file: d.path().join("users.toml"), identity: None };
        assert_eq!(r.resolve("a.b.c").await.unwrap_err(), IdntError::NoCredential);
        assert!(matches!(r.resolve("forged.sig").await, Err(IdntError::Time(_))));
    }
}
