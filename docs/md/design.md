---
kind: design
topic: identity
---

# idpr — Design Document

*The design idpr was built from. What is built, and where it departs from this page, is in [architecture.md](architecture.md); what is not built is in [plans.md](plans.md). Where the two differ, architecture.md is right.*

**Status:** built, with the departures named there · **Owner:** aomation GmbH
**Audience:** AO maintainers
**Related:** `idra.md`, the AO-shipped identity provider and one of idpr's drivers.

---

## 1. Purpose

`idpr` is the **identity abstraction layer** of the AO platform. AO services never talk to an identity provider (IdP) directly. They talk to idpr, and each tenant configures which IdP sits behind it: idra, Keycloak, ZITADEL, Entra ID, a generic OIDC provider, or a SAML-only IdP.

idpr does three jobs:
1. **Authentication plane:** validate logins and tokens from whatever IdP the tenant uses, and turn them into one AO identity, the `AoPrincipal`.
2. **Assurance:** translate each IdP's way of reporting authentication strength (password, passkey, hardware key, smart card) into AO assurance levels, and trigger step-up when an action needs more.
3. **Management plane (optional):** produce, check, or apply the configuration AO needs inside the IdP (clients, redirect URLs, roles, group mappings).

```
AO services (prot, migr, disc, proj, aoex, guip GUIs …)
        │  AoPrincipal { id, tenant, subject, groups, roles, assurance, auth_time }
        ▼
idpr
   ├── authentication plane   (every request)
   ├── assurance + step-up    (per action)
   ├── management plane       (manifest | assisted | managed)
   └── drivers:  idra │ Keycloak │ ZITADEL │ Entra ID │ generic OIDC │ SAML SP
        │
        ▼
AO authorisation: RBAC / ABAC (always inside AO)
```

Position in the AO architecture: idpr is the **AM** (authentication management) part of AO IAM (IAM → AM + AC). Authorisation (**AC**: RBAC/ABAC) stays in AO. The design put tenant configuration, the identity link table and audit records into PostgreSQL; built are files: idpr's configuration, op/usrm's account store and a chained audit file.

### Goals
- Every AO service authenticates the same way, whatever IdP the tenant uses.
- Groups, roles and authentication strength look identical to AO services across all IdPs.
- Sensitive actions can demand phishing-resistant authentication (passkey, hardware key, smart card) and recent authentication.
- Banks can keep full control of their IdP: the default management mode changes nothing in it.
- Adding a new IdP means adding a driver and a mapping profile, with no change to AO services.

### Non-goals
- Being an IdP. idpr never holds passwords or passkeys; idra does that when a tenant has no IdP.
- Automatic failover between IdPs.
- Authorisation decisions. idpr supplies facts (groups, assurance); AO RBAC/ABAC decides.
- Managing users or groups inside the IdP. Only AO's own application configuration is in scope for the management plane.

---

## 2. Core model (`idpr-core`)

```rust
pub struct AoPrincipal {
    pub id: AoUserId,              // stable AO-internal ID (from the identity link table)
    pub tenant: TenantId,
    pub subject: ExternalSubject,  // (issuer, sub) as delivered by the IdP
    pub username: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub groups: Vec<String>,       // normalised names, filtered per tenant
    pub idp_roles: Vec<String>,    // roles as delivered by the IdP, normalised
    pub assurance: Assurance,
    pub session: SessionRef,       // for logout and audit
}

pub struct Assurance {
    pub level: AssuranceLevel,     // derived by idpr, see §5
    pub methods: Vec<AuthMethod>,  // normalised from amr / AuthnContext / IdP-specific claims
    pub auth_time: OffsetDateTime,
    pub raw: RawAssurance,         // original acr/amr/AuthnContext, kept for audit
}

pub enum AssuranceLevel { Aal1, Aal2, Aal3 }

pub enum AuthMethod {
    Password, Otp, Sms, Push,
    PasskeySynced, PasskeyDeviceBound, HardwareKey,   // FIDO2 / WebAuthn
    SmartCard, Kerberos, Certificate, Unknown(String),
}
```

### Traits
```rust
#[async_trait]
pub trait IdpDriver: Send + Sync {
    fn kind(&self) -> IdpKind;
    fn capabilities(&self) -> Capabilities;               // step-up method, mgmt support, group overage …
    async fn validate_token(&self, token: &str, aud: &Audience) -> Result<RawIdentity>;
    async fn complete_login(&self, cb: LoginCallback) -> Result<RawIdentity>;   // code exchange or SAML response
    fn login_request(&self, req: LoginRequirements) -> Result<Redirect>;       // incl. step-up parameters
    async fn resolve_groups(&self, id: &RawIdentity) -> Result<Vec<String>>;   // e.g. Entra group overage
}

pub trait ClaimMapper {           // one per driver, configured per tenant
    fn map(&self, raw: &RawIdentity, profile: &MappingProfile) -> Result<MappedIdentity>;
}

pub trait AssuranceMapper {
    fn assess(&self, raw: &RawIdentity, policy: &TenantAssurancePolicy) -> Assurance;
}

#[async_trait]
pub trait IdpManager: Send + Sync {          // management plane, optional per driver
    fn manifest(&self, app: &AoAppSpec) -> Result<Manifest>;
    async fn diff(&self, m: &Manifest) -> Result<Drift>;
    async fn apply(&self, m: &Manifest) -> Result<ApplyReport>;
}
```

---

## 3. Crates

| Crate | Responsibility |
|---|---|
| `idpr-core` | Model, traits, errors, tenant config types |
| `idpr-oidc` | Generic OIDC relying party: discovery, JWKS cache, token validation, authorization code + PKCE, device flow, client credentials, back-channel logout |
| `idpr-saml` | SAML service provider for SAML-only IdPs (ADFS, older Keycloak setups, Shibboleth); shares the SAML crate with idra |
| `idpr-drv-idra` | idra profile (AO URNs for `acr`, groups by name) and idra admin-API management |
| `idpr-drv-keycloak` | Keycloak profile (realm/client roles, LoA mapping) and Admin REST management |
| `idpr-drv-zitadel` | ZITADEL profile (project role claims) and Management API |
| `idpr-drv-entra` | Entra ID profile (`groups`/`roles`, group overage via Microsoft Graph, authentication context) and Graph management |
| `idpr-drv-generic` | Any standards-compliant OIDC provider, mapping fully from config; RFC 7591 dynamic registration if supported |
| `idpr-policy` | Assurance levels, per-action requirements, step-up decisions |
| `idpr-mgmt` | Manifest model, renderers (YAML, Terraform), drift reports, apply orchestration, audit |
| `idpr-axum` | Axum middleware and extractors (`AoPrincipal`, `RequireAssurance`), backend-for-frontend session handling |
| `aoex-idpr` | `aoex` integration: device-flow login (`aoex usrm login`), token cache in the OS keyring, step-up prompts |

Toolchain: Rust **1.100.0** (the fleet pin in every repo's `rust-toolchain.toml`, set by `op/ao/fleet/sync-toolchain.sh`).

---

## 4. Authentication plane

### 4.1 Flows
| Client | Flow | Notes |
|---|---|---|
| AO web GUIs | Authorization code + PKCE through a **backend-for-frontend**; the browser holds only an HttpOnly session cookie | tokens never reach browser JavaScript |
| AO APIs (service to service on behalf of a user) | Bearer access token, validated by idpr; audience per AO service | token exchange (RFC 8693) where the IdP supports it, otherwise idpr-issued internal tokens (not built) |
| `aoex` | Device authorization grant (RFC 8628) | approval in the browser with the tenant's IdP |
| Automation, agents, workflows (`wfen`, `wlen`) | Client credentials | no person's identity; separate service principals |
| SAML-only IdPs | SAML SP (`idpr-saml`) → idpr session | AO services still see an `AoPrincipal` |

### 4.2 Token validation rules
- Issuer must match the tenant's configured issuer exactly. Audience must contain the AO service's audience.
- Signature algorithms on an allowlist (RS256, PS256, ES256, EdDSA). `none` and HMAC are refused for external IdPs.
- JWKS cached with its HTTP cache headers. On an unknown `kid`, refresh once, with rate limiting.
- `exp`, `nbf` and `iat` checked with ±60 s skew. `nonce`, `state` and PKCE checked on every login.
- Back-channel logout (OIDC Back-Channel Logout) is supported where the IdP offers it. Otherwise sessions end at token expiry plus a short session timeout.

### 4.3 Identity link table
- AO identifies users by `AoUserId`, not by the IdP's `sub`. The link table maps `(tenant, issuer, sub)` → `AoUserId`.
- The first login creates the link (just-in-time).
- **Changing a tenant's IdP** is an explicit, audited migration: links are re-made by a stable attribute the admin chooses (employee ID, email), with admin approval. Audit history stays attached to the same `AoUserId`.

### 4.4 Claim normalisation (mapping profiles)
Each driver ships a default profile; tenants can override it.

| IdP | Groups from | Roles from | Notes |
|---|---|---|---|
| idra | `groups` (names) | `roles` | |
| Keycloak | `groups` (needs a group-membership mapper; full path or name) | `realm_access.roles`, `resource_access.<client>.roles` | the manifest (§6) includes the needed mappers |
| ZITADEL | — | `urn:zitadel:iam:org:project:<id>:roles` | roles keyed by role name |
| Entra ID | `groups` (object IDs) | `roles` (app roles) | group IDs → names via Graph or a tenant map; **group overage**: when the token carries only a pointer, fetch memberships via Graph |
| Generic OIDC | configurable JSON path | configurable JSON path | |
| SAML | configurable attribute | configurable attribute | |

```toml
[tenant.acme.mapping]
groups_path   = "groups"
roles_path    = ["realm_access.roles", "resource_access.ao-fleet.roles"]
group_filter  = "^ao-"            # only AO-relevant groups reach AO
strip_prefix  = "/"               # Keycloak full-path groups
email_path    = "email"
username_path = "preferred_username"
```

---

## 5. Assurance and passwordless

### 5.1 Levels

| Level | Meaning | Typical methods |
|---|---|---|
| **AAL1** | single factor | password; Kerberos ticket from a password login |
| **AAL2** | multi-factor, or passkey without hardware proof | password + TOTP/push; synced passkey; device-bound platform passkey without verified attestation |
| **AAL3** | phishing-resistant **and** hardware-bound | FIDO2 hardware key on the approved list (e.g. YubiKey 5); smart card / PIV; Kerberos ticket with FreeIPA `passkey` or `pkinit` indicator; Windows Hello for Business or a device-bound platform passkey with verified attestation |

SMS and email codes never count above AAL1 as a second factor in AO policy, because they can be intercepted and phished. Push approval counts as AAL2 only with number matching.

**Rule:** if a driver cannot establish the method reliably, the level is AAL1. idpr never guesses upwards.

### 5.2 Mapping per IdP

| IdP | How strength is reported | idpr mapping |
|---|---|---|
| idra | `amr` only (`pwd`, `otp`, `mfa`), the factors the account has; Rauthy issues no `acr` | `mfa` → AAL2; `pwd`, `otp` alone → AAL1 |
| Keycloak | `acr` = Level of Authentication from the authentication flow's "ACR to LoA" mapping | tenant table: LoA → AAL; the manifest defines which flow step (WebAuthn passwordless, X.509 client cert) gives which LoA |
| Entra ID | `amr` values (e.g. `pwd`, `mfa`, `rsa`, `fido`, `wia`), and `acrs` (authentication contexts) | `fido` / certificate-based → AAL3 only when an authentication context bound to a phishing-resistant authentication strength is present; `mfa` → AAL2; else AAL1 |
| ZITADEL | `amr` (e.g. `user`, `mfa`, `hwk`, `swk`) | `hwk` → AAL3 if the tenant trusts ZITADEL's key policy, else AAL2; `mfa`/`swk` → AAL2 |
| Generic OIDC | `acr`/`amr` | tenant table, default AAL1 |
| SAML | `AuthnContextClassRef` | tenant table; e.g. X.509 / Smartcard classes → AAL3, PasswordProtectedTransport → AAL1 |

*The table is the design's starting point, not the contract; the values as built and checked are in [providers.md](providers.md).*

### 5.3 Per-action requirements
AO permissions carry an assurance requirement and a maximum authentication age:

```toml
[policy.actions]
"prot.restore.execute"         = { min = "aal3", max_age = "15m" }
"prot.backup.delete"           = { min = "aal3", max_age = "15m" }
"prot.keys.rotate"             = { min = "aal3", max_age = "5m" }
"migr.cutover.execute"         = { min = "aal3", max_age = "30m" }
"proj.read"                    = { min = "aal1" }
"*.admin.*"                    = { min = "aal3", max_age = "1h" }
default                        = { min = "aal2" }
```

`idpr-axum` exposes this as an extractor:

```rust
async fn delete_backup(
    principal: RequireAssurance<"prot.backup.delete">,
    /* … */
) -> Result<…> { /* … */ }
```

### 5.4 Step-up
When the session does not meet the requirement, idpr answers with a step-up challenge (HTTP 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication"`, as in RFC 9470). The GUI or `aoex` then restarts login with stronger parameters:

| IdP | How idpr asks for more |
|---|---|
| idra | `acr_values` + `max_age`; Rauthy reads `max_age` only, so a login that falls short is refused |
| Keycloak | `acr_values` with the LoA mapped to the required level + `max_age` |
| Entra ID | `claims` request for the authentication context (`acrs`) that the tenant bound to a phishing-resistant authentication strength in Conditional Access |
| ZITADEL / generic | `acr_values` if supported, otherwise `prompt=login` + `max_age`, then re-check `amr` |
| SAML | new AuthnRequest with `RequestedAuthnContext` (comparison `minimum` or `exact`) |

If the returned token still does not meet the requirement, the action is refused and audited. idpr never loops more than once per action.

### 5.5 Supported passwordless techniques (via the tenant's IdP)

| Technique | Typical IdP | Notes for banks |
|---|---|---|
| FIDO2 hardware keys (YubiKey 5, Nitrokey 3, Token2, Feitian …) | idra, Keycloak (WebAuthn Passwordless), Entra ID, ZITADEL | the best AAL3 option; require an approved-model list (AAGUID) in the IdP |
| Smart cards / PIV (bank PKI cards, YubiKey PIV) | idra via FreeIPA PKINIT + SPNEGO; Keycloak X.509 authenticator; Entra certificate-based authentication; ADFS | often already deployed in banks; AAL3 |
| Windows Hello for Business | Entra ID, ADFS | device-bound, AAL3 when Entra reports it within a phishing-resistant authentication strength |
| Kerberos / integrated Windows auth | idra (FreeIPA), Keycloak, ADFS | strength depends on how the ticket was obtained; only FreeIPA indicators make this visible |
| Synced passkeys | most modern IdPs | phishing-resistant but not provably device-bound → AAL2 |
| Push with number matching (e.g. Microsoft Authenticator) | Entra ID | AAL2, not phishing-resistant |
| Magic links, SMS/email codes | — | not accepted above AAL1 |

---

## 6. Management plane (`idpr-mgmt`)

### 6.1 What it manages
Only AO's own footprint in the IdP:
- OIDC clients (or SAML SP entries) for each AO component, with redirect URLs, logout URLs and allowed flows;
- AO roles (client roles in Keycloak, app roles in Entra ID, project roles in ZITADEL);
- group-to-role assignments the tenant chooses;
- claim mappers needed for §4.4 (e.g. the Keycloak group-membership mapper);
- step-up configuration (Keycloak LoA flows, Entra authentication contexts).

It never creates, changes or deletes users, groups, credentials or authentication policies outside AO's footprint.

### 6.2 Modes (per tenant)

| Mode | What happens | Needs IdP credentials |
|---|---|---|
| **manifest** (default for banks) | idpr generates the required configuration as YAML and as Terraform (Keycloak and Entra ID have community/official Terraform providers) for the customer's identity team | no |
| **assisted** | as manifest, plus idpr reads the IdP and reports drift against the manifest | read-only |
| **managed** | idpr applies the manifest itself | write, scoped |

### 6.3 Least privilege per driver
| IdP | Scope for `managed` |
|---|---|
| idra | admin API token limited to AO clients and SAML SPs |
| Keycloak | a service-account client with fine-grained admin permissions limited to the AO clients (or a dedicated AO realm) |
| Entra ID | an app with permission to manage only applications it owns |
| ZITADEL | a machine user with the project-owner role on the AO project only |

All management credentials are stored per tenant in the AO secret store (safe, `safe.md`). Every diff and apply is written to the AO audit trail with the manifest hash.

---

## 7. Tenant configuration

```toml
[tenant.acme]
idp           = "keycloak"
issuer        = "https://sso.acme-bank.example/realms/staff"
mgmt_mode     = "manifest"
saml          = false

[tenant.acme.clients]
gui = { client_id = "ao-fleet", redirect = ["https://ao.acme-bank.example/api/v1/auth/sso/callback"] }
cli = { client_id = "aoex", device_flow = true }

[tenant.acme.assurance]
# Keycloak LoA → AO level
loa = { "1" = "aal1", "2" = "aal2", "3" = "aal3" }
require_phishing_resistant_for_aal3 = true

[tenant.aomation]
idp       = "idra"
issuer    = "https://idra.aomation.net"
mgmt_mode = "managed"
```

---

## 8. Rules

1. **Exactly one IdP per tenant.** No automatic failover between IdPs, because identities and audit trails would split.
2. **Authorisation stays in AO.** IdPs supply identity, groups and strength; AO RBAC/ABAC decides.
3. **Never guess assurance upwards.** Unknown or unverifiable → AAL1.
4. **The default management mode changes nothing** in a customer's IdP.
5. **Tokens never reach browser JavaScript** (backend-for-frontend pattern).
6. **People and machines are separate.** Automation uses client credentials, never a person's token.

---

## 9. Phases and acceptance criteria

*The phases as designed. Built: the crates and the six drivers, step-up at the command line, the manifest with drift and apply for Keycloak, ZITADEL and idra. Not built or not run: the change of an estate's provider, diff and apply for Entra ID, a run against an Entra ID tenant, ADFS and SimpleSAMLphp, the penetration test.*

### Phase 0: Core
- `idpr-core`, `idpr-oidc` and `idpr-axum` exist; one AO service authenticates through them.
- The identity link table is in PostgreSQL (built: op/usrm's account store instead).
- The idra driver works.

### Phase 1: Enterprise IdPs and assurance
- Keycloak and Entra ID drivers, including Entra group overage.
- Assurance mapping per §5.2, verified against current IdP versions, with golden tests.
- Per-action requirements and step-up (§5.3–5.4) work for idra, Keycloak and Entra ID.
- `aoex usrm login` with the device flow and step-up prompts.

### Phase 2: Management plane
- Manifest generation (YAML + Terraform) for idra, Keycloak and Entra ID.
- Assisted mode (drift reports) for Keycloak and Entra ID.
- Managed mode for idra.

### Phase 3: Breadth
- ZITADEL and generic OIDC drivers.
- SAML service provider (`idpr-saml`) tested against ADFS and SimpleSAMLphp.
- Managed mode for Keycloak.
- IdP migration procedure for a tenant (§4.3), tested.

### Release idpr
- External penetration test covering token validation, the backend-for-frontend, step-up and the management plane.
- Tests against at least one real bank-style setup: Keycloak with LDAP/AD backend, and Entra ID with Conditional Access authentication contexts.

---

## 10. Test plan

| Level | What |
|---|---|
| Unit | claim mapping per driver (golden files); assurance mapping tables; policy evaluation; manifest rendering |
| Integration | containers for Keycloak, ZITADEL, idra and a FreeIPA backend in CI; full login, token validation, step-up |
| Entra ID | a dedicated test tenant; recorded fixtures for CI; live runs nightly |
| Negative / security | wrong issuer, wrong audience, `alg=none`, HMAC with public key, expired token, unknown `kid` storm, replayed `state`, step-up that the IdP cannot meet, group overage without Graph permission |
| WebAuthn / smart card | virtual authenticators against idra and Keycloak; X.509 client certs against Keycloak; check resulting levels |
| Management | manifest → apply → diff shows no drift; least-privilege credentials cannot touch anything outside AO's footprint |

---

## 11. Open questions

1. **Internal tokens:** should AO services receive the IdP's access token, or should idpr mint short-lived internal tokens after validation? (Internal tokens make every service independent of IdP token formats; recommended.)
2. **Entra group names:** resolve object IDs via Graph at login, or require tenants to configure an ID → name map? (Graph needs a directory-read permission many banks restrict.)
3. **Approved authenticator list:** enforced in the IdP only, or also checked by idpr where the IdP passes the AAGUID?
4. **Per-tenant policy overrides:** decided: an estate may raise a requirement, never lower it.
