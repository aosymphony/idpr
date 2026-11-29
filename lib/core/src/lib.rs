//! # idnt-core — the AO principal and what idnt knows about it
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
pub mod traits;
#[cfg(test)]
mod prim_place_diff;
#[cfg(test)]
mod prim_values_diff;

pub use assurance::{AssurancePolicy, TableAssuranceMapper};
pub use error::{IdntError, Result};
pub use link::{LinkOutcome, LinkStore, MemoryLinkStore};
pub use mapping::{ClaimPathMapper, MappingProfile};
pub use model::{AoPrincipal, AoUserId, Assurance, AssuranceLevel, AuthMethod, ExternalSubject, MappedIdentity, PrincipalKind, RawAssurance, RawIdentity, SessionRef, SessionSource, TenantId};
pub use policy::{ActionPolicy, Decision, Requirement, StepUp};
pub use traits::{AssuranceMapper, ChainResolver, ClaimMapper, IdpDriver, IdpKind, IdpManager, PrincipalResolver};

/// THE FAMILY'S NAME — the one place it is written (the binary is
/// `aoex-<FAMILY>`, the configuration `$AO_HOME/config/<FAMILY>/`).
pub const FAMILY: &str = "idnt";

/// The binary's name.
pub fn binary() -> String {
    fndn_prim::place::Family::new(FAMILY).map(|f| f.command()).unwrap_or_default()
}
