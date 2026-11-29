---
kind: reference
topic: plans
---

# IDNT plans

*What the identity family idnt will run, and when — as the workflow engine plans it; and the work that is not built yet. idnt ships no plan: its commands run when they are asked for, and a scheduled one stands in the engine's plan with every other family's ([`../../../wfen/docs/md/plans.md`](../../../wfen/docs/md/plans.md)).*

## The plan

- `aoex wfen plan`, what a planned run shows and the Plans windows: [the plan](../../../ao/docs/md/plans.md#the-plan).

## Later

| part | why later |
|---|---|
| a live run against a Microsoft Entra ID tenant | needs a tenant and an app registration with GroupMember.Read.All; the driver is tested against a stand-in built from Microsoft's public documentation |
| diff and apply for Entra ID | AO's app registrations stay the tenant's team's (manifest mode); a Graph application-management permission is a bank's decision |
| diff and apply for iris | iris's management API (Rauthy's API keys over AO's footprint) is iris phase 1's |
| the Terraform rendering for Entra ID (azuread provider) | follows the Entra diff and apply; the YAML manifest serves the tenant's team meanwhile |
| an AO session from a provider login | `aoex idnt login` keeps the provider's token (`--cached`); op/user turning it into an AO session is proposal P6 |
| an encrypted SAML assertion, a signed AuthnRequest | refused by name; the providers proven sign the assertion and accept unsigned requests |
| the migration of an estate's provider (links re-made by a stable attribute, approved) | needs op/user's link writes (P2) |

## Proposals for op/user

- **P1** — taken by op/user: its session record keeps the login's `acr`, `amr`, authentication time and level; idnt reads them (`session_assurance`), so an AO session's assurance is what its login proved.
- **P2** — op/user offers the link of a provider's bearer subject at its first use (today only a login or a directory sync links), so idnt's `first login` becomes `linked`.
- **P3** — op/user checks its tokens through `idnt_oidc::rules` (one implementation); it still passes a wider asymmetric allowlist than idnt's default (RS256, PS256, ES256, EdDSA) and fetches the keys with its own blocking client and cache, not `JwksCache`.
- **P4** — taken by op/user: its step-up redirect start passes `acr_values` and `max_age`, and refuses a login that comes back short of them (once, audited); the GUI's restart of a login is P5.
- **P5** — the fgui daemon answers RFC 9470 step-up challenges from a service by restarting the login with the challenge's parameters.
- **P6** — op/user admits a verified provider login handed by idnt (the device grant's or the loopback code's ID token) as an AO session, so `aoex idnt login device` can stand for `aoex user login` where no browser runs.
