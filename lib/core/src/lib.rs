//! # idpr-core — the AO principal and what idpr knows about it
//!
//! The model every AO service sees after authentication, whatever identity
//! provider the estate runs:
//!
//! - [`AoPrincipal`]: who the caller is (the AO account, the provider's
//!   subject, groups, the provider's roles), how strongly they proved it
//!   ([`Assurance`]: a level AAL1–3, the methods, when), and the session.
//! - The traits a provider driver implements: [`IdpDriver`] (tokens and
//!   logins), [`ClaimMapper`] (claims → names, groups, roles),
//!   [`AssuranceMapper`] (acr/amr → level), [`IdpManager`] (AO's footprint
//!   in the provider: manifest, drift, apply), and [`LinkStore`] (the
//!   provider's subject → the AO account).
//! - The per-action requirements ([`policy`]): a minimum level and a
//!   maximum authentication age per AO action, and the step-up answer
//!   (RFC 9470) when a session falls short.
//! - The driver profiles ([`profile`]): Keycloak first — its claim mapping
//!   and its assurance table.
//!
//! Rules kept here: an unknown or unverifiable strength is AAL1 — never
//! guessed upwards; an unknown authentication time fails every maximum age.
//!
//! The family's name lives in one place: [`FAMILY`].

pub mod assurance;
pub mod config;
pub mod error;
pub mod footprint;
pub mod link;
pub mod manifest;
pub mod mapping;
pub mod model;
pub mod policy;
pub mod profile;
pub mod revocation;
pub mod traits;
#[cfg(test)]
mod prim_place_diff;
#[cfg(test)]
mod prim_values_diff;

pub use assurance::{AssurancePolicy, TableAssuranceMapper};
pub use error::{IdprError, Result};
pub use link::{LinkOutcome, LinkStore, MemoryLinkStore};
pub use mapping::{ClaimPathMapper, MappingProfile};
pub use model::{AoPrincipal, AoUserId, Assurance, AssuranceLevel, AuthMethod, ExternalSubject, MappedIdentity, PrincipalKind, RawAssurance, RawIdentity, SessionRef, SessionSource, TenantId};
pub use policy::{ActionPolicy, Binding, Decision, GuidelineFinding, GuidelineVerdict, ReauthLimit, Requirement, StepUp};
pub use revocation::{Revocation, RevocationList};
pub use traits::{AssuranceMapper, ChainResolver, ClaimMapper, IdpDriver, IdpKind, IdpManager, Presented, PrincipalResolver};
pub use traits::x5t_s256;

/// THE FAMILY'S NAME — the one place it is written (the binary is
/// `aoex-<FAMILY>`, the configuration `$AO_HOME/config/<FAMILY>/`).
pub const FAMILY: &str = "idpr";

/// THE NAME THE FAMILY HAD until v1.1.47. Read for one release only: the
/// configuration (`$AO_HOME/config/<old>/<old>.yaml`), the person's kept
/// tokens (`$HOME/.ao/<old>/`) and the environment variables
/// (`AO_<OLD>_CONFIG`, `AO_<OLD>_TOKEN_DIR`) of an estate installed before
/// the rename are still found, and said; the installation moves them.
pub const FAMILY_OLD_NAME: &str = "idnt";

/// The environment variable `AO_<FAMILY>_<what>`, else — for one release —
/// the one under the family's old name (said on stderr).
pub fn env_renamed(what: &str) -> Option<String> {
    let get = |fam: &str| std::env::var(format!("AO_{}_{what}", fam.to_uppercase())).ok().filter(|v| !v.trim().is_empty());
    get(FAMILY).or_else(|| {
        let v = get(FAMILY_OLD_NAME)?;
        eprintln!("aoex {FAMILY}: AO_{}_{what} is the old name of AO_{}_{what} — read for this release only", FAMILY_OLD_NAME.to_uppercase(), FAMILY.to_uppercase());
        Some(v)
    })
}

/// `new`, else — when it does not exist and `old` does — `old` (said
/// on stderr): a file or directory still under the family's old name.
pub fn path_renamed(new: std::path::PathBuf, old: std::path::PathBuf) -> std::path::PathBuf {
    if !new.exists() && old.exists() {
        eprintln!("aoex {FAMILY}: {} is still under the family's old name ({}) — read for this release only; `aoex install --family {FAMILY}` moves it", new.display(), old.display());
        return old;
    }
    new
}

/// The binary's name.
pub fn binary() -> String {
    fndn_prim::place::Family::new(FAMILY).map(|f| f.command()).unwrap_or_default()
}
