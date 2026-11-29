# ao-idnt — identity

**Every AO service authenticates the same way, whatever identity provider the estate runs.**

- An AO service never talks to the identity provider itself: idnt turns an AO session or a provider's token into one AO principal.
- Every provider kind AO meets has its driver: Keycloak, ZITADEL, Microsoft Entra ID, iris (AO's own provider), any OpenID Connect provider, and a SAML 2.0 provider (AO as the service provider).
- The provider's report of strength (`acr`, `amr`, Entra's authentication contexts, SAML's AuthnContextClassRef) becomes an AO assurance level, AAL1 to AAL3; an unknown strength is AAL1, never guessed upwards.
- Each AO action names the least level and the longest time since the login; a session that falls short gets the step-up answer of RFC 9470.
- A login asks the provider for the step-up in the provider's own words; one that comes back short is refused.
- The command line logs in at the provider with a browser (code + PKCE to a loopback address) or on any device (the device grant, RFC 8628).
- AO's footprint in the provider (clients, roles, groups, claim mappers, step-up levels) is a manifest: rendered as YAML or Terraform for the provider's team, compared with the provider (the drift), applied — a dry run by default, four eyes on a production estate.
- The accounts, the subject links and AO's own sessions stay op/user's; idnt reads them.

> **substrate · platform** · surfaces: **CLI** (`aoex-idnt`) + **libraries** (`idnt-core`, `idnt-oidc`, `idnt-axum`, `idnt-user`, `idnt-entra`, `idnt-saml`, `idnt-mgmt`)

## The crates

| crate | what it holds |
|---|---|
| `idnt-core` (lib/core) | the AO principal, assurance levels and methods, the driver/mapper/manager traits, the link table trait, mapping profiles, per-action requirements and step-up, the six driver profiles, the manifest model and AO's footprint per kind, the drift |
| `idnt-oidc` (lib/oidc) | the OpenID Connect relying party: discovery (issuer exact), the provider's keys cached by their cache headers with one rate-limited refresh on an unknown key id, the token rules (`rules`, without a transport: op/user's providers check through them too), the code login with PKCE, the device grant, a token → the principal |
| `idnt-entra` (lib/entra) | Microsoft Entra ID: group object ids named, the group overage through Microsoft Graph (an app's client-credentials token), the tenant checked |
| `idnt-saml` (lib/saml) | AO as a SAML service provider: the AuthnRequest, the response checked (XML signature by bergshamra against the provider's configured certificates, the consumed assertion covered, every protocol rule), the SP metadata, the replay guard |
| `idnt-mgmt` (lib/mgmt) | the management plane: Keycloak (Admin REST) and ZITADEL (Management API) read into the manifest's model, the apply, the Terraform rendering, the hash-chained audit |
| `idnt-axum` (lib/axum) | the extractors of AO's services: `Principal`, `RequireAssurance<Action>` |
| `idnt-user` (lib/user) | idnt over op/user: an AO session → the principal, op/user's subject links as the link table, the identity file's providers (Keycloak, the presets, plain OIDC) |
| `aoex-idnt` (cli) | the command |

## The command

```
aoex idnt show principal [--token-file F | --token-env V | --cached] [--provider P] [--json]   # the caller as AO services see them
aoex idnt show assurance [--token-file F | --token-env V | --cached] [--json]                  # the level, the methods, when
aoex idnt check token [--token-file F | --token-env V | --cached] [--issuer URL --audience A]   # the token rules; exit 1 when refused
aoex idnt check assurance --action A [--token-file F | --cached] [--json]                       # exit 1 with the step-up answer
aoex idnt check assertion --response-file F [--request-id ID] [--json]                          # a SAML response, checked
aoex idnt login code|device [--provider P] [--min aal2] [--max-age 15m] [--url-file F]          # the command line's logins
aoex idnt login saml [--min aal2] [--force]                                                     # SP-initiated SAML to a loopback consumer
aoex idnt logout [--provider P]                                                                 # drop the kept token
aoex idnt list requirements | profiles [--json]
aoex idnt show profile <kind> [--json]
aoex idnt render manifest [--profile P] [--realm R] [--client C] [--redirect URI]… [--cli-client C] [--format yaml|terraform|metadata] [--out F]
aoex idnt diff manifest [same] [--fail-on-drift] [--json]                                       # the drift (Keycloak, ZITADEL)
aoex idnt apply manifest [same] [--dry-run false] [--json]                                      # a dry run by default; four eyes in production
aoex idnt show config [--json]
```

- A token is read from a file, an environment variable or the kept login (`--cached`), never from the command line; a token is never printed.
- Exit codes: 0 done; 1 refused (an invalid token, a step-up needed, a refused login, drift with `--fail-on-drift`, four eyes); 2 a part listed under Later below.

## Examples

- `specs/example/wf/` holds 20 runnable examples: tokens and the principal per provider shape (Keycloak, Entra-style, generic OIDC), the token rules' refusals, assurance and step-up, the requirements, the profiles, the configuration, the manifest of every kind with Terraform, the device login and logout, the policies.
- Each runs in its own sandbox against a stand-in provider on `127.0.0.1` with a key and tokens made for the run: `scripts/aoex.sh idnt example all` (one: `scripts/aoex.sh idnt example check-token-negative-cases`).
- What each shows: [specs/example/README.md](specs/example/README.md).

## Status

The design is [docs/md/design.md](docs/md/design.md); what is built and where it departs from the design is [docs/md/architecture.md](docs/md/architecture.md); the proofs are [docs/md/tests.md](docs/md/tests.md).

**Built:** every driver of the design and every command above.

| part | proof |
|---|---|
| Keycloak driver (profile, logins, diff, apply, Terraform) | live: Keycloak 26.8.2 in a container — `live-keycloak-logins`, `live-keycloak-manifest`, `live-keycloak-terraform` (OpenTofu applies the rendering, idnt's diff agrees) |
| ZITADEL driver (profile, logins, diff, apply, Terraform) | live: ZITADEL v4.20.6 with PostgreSQL 17 in containers — `live-zitadel` |
| iris driver (profile, logins, manifest) | live: op/iris (Rauthy 0.37.2) built and run locally — `live-iris` |
| generic OIDC driver (discovery, PKCE, claims mapping, acr/amr → AAL) | stand-in tests (`lib/oidc/tests/login.rs`, `logins-stand-in`); the same code runs every live login above |
| Entra ID driver (v2 endpoints, groups claim, Graph overage, authentication contexts) | tested against a stand-in built from Microsoft's public documentation (`lib/entra/tests`) — no tenant was asked |
| SAML service provider (SP-initiated, signed assertions) | live: Keycloak 26.8.2 as SAML provider — `live-keycloak-saml`; golden tests on its real output incl. signature wrapping (`lib/saml/tests`); `saml-stand-in` |
| device authorization grant (RFC 8628, with PKCE) | live at Keycloak, ZITADEL and iris; stand-in tests |
| drift report and apply (dry run default, four eyes in production, audit) | live at Keycloak and ZITADEL |
| Terraform rendering (keycloak/keycloak, zitadel/zitadel) | unit tests; the Keycloak rendering applied live by OpenTofu |

**Later** (not part of this status; each with its reason — [docs/md/plans.md](docs/md/plans.md)):

- a live Entra ID tenant run — needs a Microsoft tenant and an app registration AO does not have;
- diff and apply for Entra ID and iris, the Terraform rendering for Entra ID (exit 2) — Entra's app registrations stay the tenant's (manifest mode); iris's management API waits for iris phase 1;
- an AO session from a provider login (`aoex idnt login` keeps the provider's token; turning it into op/user's session needs op/user proposal P6);
- an encrypted SAML assertion and a signed AuthnRequest — refused by name today; the providers tested sign and do not encrypt.
