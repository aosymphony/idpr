---
kind: reference
topic: providers
---

# IDNT providers

*The identity providers the identity family idnt works with, by driver profile. idnt keeps no provider catalogue (no `specs/provision/providers.yaml`) and provisions nothing: the provider is the estate's, named in op/user's identity file.*

## The profiles

| profile | built | groups from | roles from | acr / amr | step-up |
|---|---|---|---|---|---|
| keycloak | yes | `groups` (full paths, `/` cut) | `realm_access.roles`, `resource_access.<client>.roles` | `acr` through the table (`0`, `1` → aal1; `urn:ao:acr:aalN` → aalN), `amr` RFC 8176 | `acr_values` + `max_age` |
| iris | phase 1 | — | — | — | `acr_values` |
| entra | phase 1 | — | — | — | a `claims` request |
| zitadel | phase 3 | — | — | — | `prompt=login` |
| generic-oidc | phase 3 | — | — | — | `prompt=login` |
| saml | phase 3 | — | — | — | RequestedAuthnContext |

## Keycloak

- The estate's Keycloak (realm `ao`, client `ao-fleet`) is made by op/ao's node installation.
- `aoex idnt render manifest` renders what idnt needs in the realm: `acr.loa.map` with AO's URNs, the client's default scopes (`acr`, `basic`, `roles`, `profile`, `email`), the mappers `groups`, `amr`, `audience`, the realm roles, the groups `ao-users` (the people AO admits) and `ao-platform-admin` (the platform's administrators: AO maps it to its role of that name, op/user `maintaining-roles.md` §12), the step-up levels.
- Checked against Keycloak 26.8.2 in a container on the loopback: `scripts/test/keycloak-it.sh` ([`architecture.md`](architecture.md#keycloak-as-checked-2682-scriptstestkeycloak-itsh)).
