---
kind: architecture
---

# ao-idnt architecture

*How phase 0 of [the design](design.md) is built: the crates, the path of a request, where the state lives, and where the build departs from the design.*

## Place in AO

The login path on ao01–ao03 as deployed today — Pomerium and Keycloak in front of the GUI (the planned pieces dashed):

<!-- diag:view flow_platform_login -->
![The login path — browser to the GUI](../diagrams/likec4/flow_platform_login.svg)

- idnt is the authentication part of AO's identity and access management; the rights (roles, grants, four eyes) stay op/user's and ao-clap's.
- op/user holds the accounts, the provider logins (LDAP, OIDC, Keycloak and its presets), the subject links, AO's signed sessions and the service accounts.
- idnt reads op/user and adds what op/user does not have: assurance levels, per-action requirements with step-up, a cached token validator for services, the extractors of AO's services, the driver profiles and the provider manifest.
- The family's name is written once, `idnt_core::FAMILY`; the binary, the configuration path and the messages derive from it.

## The crates

| crate | depends on | holds |
|---|---|---|
| `idnt-core` | serde, regex, time, sha2 | `AoPrincipal`, `Assurance`, `AssuranceLevel`, `AuthMethod`; the traits `IdpDriver`, `ClaimMapper`, `AssuranceMapper`, `IdpManager`, `LinkStore`, `PrincipalResolver`; `MappingProfile` + `ClaimPathMapper`; `AssurancePolicy` + `TableAssuranceMapper`; `ActionPolicy` + `StepUp`; the profiles (`profile::keycloak`); the manifest model; the configuration |
| `idnt-oidc` | idnt-core, jsonwebtoken, reqwest (rustls), tokio | `discover`, `JwksCache` + `HttpJwks`, `TokenValidator`, `OidcAuthenticator`, `OidcDriver` |
| `idnt-axum` | idnt-core, axum | `Idnt` (the state), `Principal`, `RequireAssurance<A>`, `action!` |
| `idnt-user` | idnt-core, user-lib | `AoSessionResolver`, `UserLinkStore`, `estate_provider` |
| `aoex-idnt` | all of the above, command-spec | the command |

## A request through an AO service

1. The handler takes `Principal` or `RequireAssurance<A>`; the router's state is an `Idnt` (a resolver and the per-action requirements).
2. The extractor reads `Authorization: Bearer`; none → 401 `Bearer realm="ao"`.
3. A `ChainResolver` tries each resolver: an AO session (`<payload>.<signature>`) goes to `AoSessionResolver`, a JWT (three parts) to `OidcAuthenticator`; "not mine" passes to the next.
4. `TokenValidator` checks the token:
   - the header's `alg` on the allowlist by its exact name (RS256, PS256, ES256, EdDSA; HMAC cannot be configured), before any key is fetched;
   - `crit` refused; `jwk`, `jku`, `x5u` in the header ignored;
   - the key: the provider's published key by `kid` (no `kid`: only when exactly one key is published); its `alg` must be the token's;
   - signature, `iss` exact, `aud` among the token's, `exp` and `nbf` with ±60 s, `iat` not ahead by more than 60 s, `sub` not empty.
5. `JwksCache` holds the keys:
   - fresh for the provider's `Cache-Control: max-age` (default 5 min, at most 24 h);
   - an unknown `kid` refreshes once, and only when the last fetch is 30 s or older — a storm of made-up key ids costs nothing;
   - a fetch at a time (concurrent tokens wait for the one in flight);
   - when the provider is down, the stale keys keep serving.
6. `ClaimPathMapper` maps the claims by the profile (name, e-mail, groups with the prefix cut and the filter, the provider's roles).
7. `TableAssuranceMapper` assesses: `acr` through the estate's table; `amr` (RFC 8176) to methods and their own level; both → the lower; `acr` alone at AAL3 → AAL2 unless the estate drops the phishing-resistance rule; neither → AAL1.
8. `LinkStore` resolves (issuer, sub) → the AO account: linked, or the account a first login binds.
9. `RequireAssurance` checks the action's requirement; short → 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication", …, acr_values="urn:ao:acr:aalN", max_age=S` and a JSON body naming why (`level`, `age`, `unknown-auth-time`).

## Where the state lives

| state | where | written by |
|---|---|---|
| the identity link table | op/user's account store `$AO_DATA/ao/users.toml`, table `external` (account → provider + subject) | op/user, at the first login and at a directory sync; idnt reads it (`UserLinkStore`) |
| the provider (issuer, client, secrets) | op/user's identity file `$AO_HOME/config/identity.yaml` | the operator, `aoex user` |
| idnt's estate configuration | `$AO_HOME/config/idnt/idnt.yaml` (`AO_IDNT_CONFIG`) | the operator |
| the provider's keys | memory of the process (`JwksCache`) | idnt-oidc |
| AO sessions | op/user (`session.key`, session records) | op/user |

## Departures from the design

| design | built | why |
|---|---|---|
| the identity link table in PostgreSQL | op/user's `external` table in `users.toml`, read through `LinkStore` | AO's durable account state is op/user's file store; AO runs no PostgreSQL of its own; one account plane |
| `AoUserId` a separate id | the AO account name | op/user identifies accounts by name; a link binds the provider's subject to it |
| the first login creates the link in ao-gate | op/user creates it at its login; idnt reports `first login` and binds nothing | idnt does not write op/user's store (proposal P2 in [plans.md](plans.md)) |
| `[tenant.x]` sections, TOML | one estate = one tenant; YAML under `$AO_HOME/config/idnt/` | AO runs one estate per customer; AO's configuration is YAML |
| `auth_time: OffsetDateTime` | `Option<OffsetDateTime>`; unknown fails every maximum age | a token of Keycloak's password grant carries no `auth_time` |
| extractor `AoPrincipal` | `Principal(AoPrincipal)` | the extractor trait (axum) and the model (idnt-core) live in different crates |
| `RequireAssurance<"action">` | `RequireAssurance<A>` with `action!(Name = "action")` | string const generics are not stable Rust |
| crates `drv-keycloak`, `policy`, `mgmt` | the Keycloak profile, the policy and the manifest model in `idnt-core` | phase 0 holds only what is built; they split out when the drivers and the management plane are built |
| an AO session carries its methods | an AO session carries the methods, the class and the level op/user's session record keeps; a break-glass session, which is its own level in op/user, is the lowest level here | idnt's ladder has three levels; op/user decides what a break-glass session may do |
| toolchain 1.94.1 | the fleet's pin, 1.100.0 | fleet toolchain |

## Keycloak as checked (26.8.2, `scripts/test/keycloak-it.sh`)

- With the realm attribute `acr.loa.map` naming AO's URNs, the tokens' `acr` is the URN (`urn:ao:acr:aal1` for a password login).
- The AMR mapper reports `amr: []` until each authenticator execution names its reference value; idnt then assesses from `acr` alone.
- A browser login's token carries `auth_time` (the default scope `basic`); a token of the password grant does not.
- The access token's audience includes the client only with an audience mapper (Keycloak's default audience is `account`); the manifest adds it.
- The groups mapper with full paths gives `/ao-users`; the profile cuts the `/`.
