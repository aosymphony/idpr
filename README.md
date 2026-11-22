# ao-idnt — identity

**Every AO service authenticates the same way, whatever identity provider the estate runs.**

- An AO service never talks to the identity provider itself: idnt turns an AO session or a provider's token into one AO principal.
- The provider's report of strength (`acr`, `amr`) becomes an AO assurance level, AAL1 to AAL3; an unknown strength is AAL1, never guessed upwards.
- Each AO action names the least level and the longest time since the login; a session that falls short gets the step-up answer of RFC 9470.
- AO's footprint in the provider (clients, roles, claim mappers, step-up levels) is rendered as a manifest for the provider's team.
- The accounts, the provider logins, the subject links and AO's own sessions stay op/user's; idnt reads them.

> **substrate · platform** · surfaces: **CLI** (`aoex-idnt`) + **libraries** (`idnt-core`, `idnt-oidc`, `idnt-axum`, `idnt-user`)

## The crates

| crate | what it holds |
|---|---|
| `idnt-core` (lib/core) | the AO principal, assurance levels and methods, the driver/mapper/manager traits, the link table trait, mapping profiles, per-action requirements and step-up, the Keycloak profile, the manifest model |
| `idnt-oidc` (lib/oidc) | the OpenID Connect relying party: discovery (issuer exact), the provider's keys cached by their cache headers with one rate-limited refresh on an unknown key id, the token rules, a token → the principal |
| `idnt-axum` (lib/axum) | the extractors of AO's services: `Principal`, `RequireAssurance<Action>` |
| `idnt-user` (lib/user) | idnt over op/user: an AO session → the principal, op/user's subject links as the link table, the identity file's provider as issuer and audience |
| `aoex-idnt` (cli) | the command |

## The command

```
aoex idnt show principal [--token-file F | --token-env V] [--provider P] [--json]   # the caller as AO services see them
aoex idnt show assurance [--token-file F | --token-env V] [--json]                  # the level, the methods, when
aoex idnt check token --token-file F [--issuer URL --audience A] [--json]           # the token rules; exit 1 when refused
aoex idnt check assurance --action A [--token-file F] [--json]                      # exit 1 with the step-up answer
aoex idnt list requirements [--json]                                                # per action, raised by the estate
aoex idnt list profiles [--json]                                                    # keycloak built, the others with their phase
aoex idnt show profile keycloak [--json]                                            # where the claims are, the assurance table
aoex idnt render manifest [--realm ao] [--client ao-fleet] [--redirect URI]… [--out F]
aoex idnt diff manifest                                                             # not built yet (exit 2)
aoex idnt show config [--json]
```

- A token is read from a file or an environment variable, never from the command line.
- Exit codes: 0 done; 1 refused (an invalid token, a step-up needed, a wrong configuration); 2 not built yet.

## Examples

- `specs/example/wf/` holds 18 runnable examples: tokens and the principal per provider shape (Keycloak, Entra-style, generic OIDC), the token rules' refusals, assurance and step-up, the requirements, the profiles, the configuration, the manifest, the policies.
- Each runs in its own sandbox against a stand-in provider on `127.0.0.1` with a key and tokens made for the run: `scripts/aoex.sh idnt example all` (one: `scripts/aoex.sh idnt example check-token-negative-cases`).
- What each shows: [specs/example/README.md](specs/example/README.md).

## Status

The design is [docs/md/design.md](docs/md/design.md); what is built and where it departs from the design is [docs/md/architecture.md](docs/md/architecture.md).

**Built (phase 0):**

- `idnt-core`, `idnt-oidc`, `idnt-axum`, `idnt-user`, `aoex-idnt`;
- the token rules with their negative tests (alg=none, HMAC keyed with the public key, wrong issuer and audience, expired, the skew, an unknown-kid storm, key rotation, a key the token brings along);
- the Keycloak profile and its assurance table, checked against Keycloak 26.8.2 in a container (`scripts/test/keycloak-it.sh`);
- the manifest of AO's footprint in Keycloak (YAML).

**Not built:** the iris, Entra ID, ZITADEL, generic and SAML drivers; the device flow; the drift report and apply; the Terraform rendering — [docs/md/plans.md](docs/md/plans.md).
