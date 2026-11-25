---
kind: reference
topic: plans
---

# IDNT plans

*What the identity family idnt will run, and when — as the workflow engine plans it; and the work that is not built yet. idnt ships no plan: its commands run when they are asked for, and a scheduled one stands in the engine's plan with every other family's ([`../../../wfen/docs/md/plans.md`](../../../wfen/docs/md/plans.md)).*

## The plan

- `aoex wfen plan`, what a planned run shows and the Plans windows: [the plan](../../../ao/docs/md/plans.md#the-plan).

## Not built yet

| part | phase |
|---|---|
| the iris driver (against iris, or Rauthy upstream) | 1 |
| the Entra ID driver with group overage through Microsoft Graph | 1 |
| the device authorization grant for `aoex user login`, step-up prompts | 1 |
| a login's start with step-up parameters (`IdpDriver::login_request`) | 1 |
| golden tests of the assurance mapping against current provider versions | 1 |
| the Terraform rendering of the manifest | 2 |
| `diff manifest` (assisted mode, a read-only provider account) | 2 |
| apply (managed mode) for iris, then Keycloak | 2, 3 |
| the ZITADEL and generic OIDC drivers | 3 |
| the SAML service provider | 3 |
| the migration of an estate's provider (links re-made by a stable attribute, approved) | 3 |

## Proposals for op/user

- **P1** — taken by op/user: its session record keeps the login's `acr`, `amr`, authentication time and level; idnt reads them (`session_assurance`), so an AO session's assurance is what its login proved.
- **P2** — op/user offers the link of a provider's bearer subject at its first use (today only a login or a directory sync links), so idnt's `first login` becomes `linked`.
- **P3** — op/user's `verify_jwt` checks `nbf` and `iat` (taken); it still takes a wider asymmetric allowlist than idnt's (RS256, PS256, ES256, EdDSA) and fetches the keys without a cache like idnt's.
- **P4** — taken by op/user: its step-up redirect start passes `acr_values` and `max_age`, and refuses a login that comes back short of them (once, audited); the GUI's restart of a login is P5.
- **P5** — the fgui daemon answers RFC 9470 step-up challenges from a service by restarting the login with the challenge's parameters.
