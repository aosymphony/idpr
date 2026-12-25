---
kind: reference
topic: plans
---

# IDPR plans

*What the identity family idpr will run, and when — as the workflow engine plans it; and the work that is not built yet. idpr ships no plan: its commands run when they are asked for, and a scheduled one stands in the engine's plan with every other family's ([`../../../wfen/docs/md/plans.md`](../../../wfen/docs/md/plans.md)).*

## The plan

- `aoex wfen plan`, what a planned run shows and the Plans windows: [the plan](../../../ao/docs/md/plans.md#the-plan).

## Later

| part | why later |
|---|---|
| the recorded run of the token-hardening parts at Keycloak (the refresh, the revocation at logout, PAR, a DPoP-bound login) | prepared for the gate's live tier (`specs/test/cli/wf/live-keycloak-tokens.yaml`), not yet recorded there |
| the recorded run of `private_key_jwt` and the token exchange at Keycloak | prepared for the gate's live tier (`specs/test/cli/wf/live-keycloak-clients.yaml`: the client and the service made in the realm by the fixture), not yet recorded there |
| the recorded run of encrypted assertions and signed AuthnRequests at Keycloak | prepared for the gate's live tier (`specs/test/cli/wf/live-keycloak-saml-encrypted.yaml`: Keycloak encrypts with AES-256-GCM and RSA-OAEP and refuses an unsigned request), not yet recorded there |
| the recorded run of the introspection of opaque tokens | Keycloak issues no opaque access tokens: the run belongs to a provider that does (ZITADEL); proven against the stand-in only |
| the recorded run of certificate-bound tokens (mutual TLS) | needs a provider container that speaks TLS and asks for the client certificate; the live Keycloak fixture runs on plain http; proven against the stand-in only |
| a live run against a Microsoft Entra ID tenant | needs a tenant and an app registration with GroupMember.Read.All; the driver is tested against a stand-in built from Microsoft's public documentation; the recorded run is ready (`specs/test/cli/wf/live-entra.yaml`, SKIP 77 until the `ENTRA_*` environment is given) |
| diff and apply for Entra ID | AO's app registrations stay the tenant's team's (manifest mode); a Graph application-management permission is a bank's decision |
| diff and apply for idra | idra's management API (Rauthy's API keys over AO's footprint) is idra phase 1's |
| the Terraform rendering for Entra ID (azuread provider) | follows the Entra diff and apply; the YAML manifest serves the tenant's team meanwhile |
| an AO session from a provider login | `aoex idpr login` keeps the provider's token (`--cached true`); op/usrm turning it into an AO session is proposal P6 |
| the migration of an estate's provider (links re-made by a stable attribute, approved) | needs op/usrm's link writes (P2) |

## Proposals for op/usrm

- **P1** — taken by op/usrm: its session record keeps the login's `acr`, `amr`, authentication time and level; idpr reads them (`session_assurance`), so an AO session's assurance is what its login proved.
- **P2** — op/usrm offers the link of a provider's bearer subject at its first use (today only a login or a directory sync links), so idpr's `first login` becomes `linked`.
- **P3** — op/usrm checks its tokens through `idpr_oidc::rules` (one implementation); it still passes a wider asymmetric allowlist than idpr's default (RS256, PS256, ES256, EdDSA) and fetches the keys with its own blocking client and cache, not `JwksCache`.
- **P4** — taken by op/usrm: its step-up redirect start passes `acr_values` and `max_age`, and refuses a login that comes back short of them (once, audited); the GUI's restart of a login is P5.
- **P5** — the fgui daemon answers RFC 9470 step-up challenges from a service by restarting the login with the challenge's parameters.
- **P7** — done: the estate's back-channel logout route (op/usrl's account plane) records what it verified in idpr's revocation list (`$AO_DATA/idpr/revoked.jsonl`, the same shape and lock; `logout-backchannel-recorded` in the login audit), so the provider's logout ends the person's tokens at every AO service and not only the AO sessions; `aoex idpr revoke session --logout-token-file` stays for a logout that reached no AO route.
- **P6** — op/usrm admits a verified provider login handed by idpr (the device grant's or the loopback code's ID token) as an AO session, so `aoex idpr login device` can stand for `aoex usrm login` where no browser runs.
