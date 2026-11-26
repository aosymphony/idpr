---
kind: reference
topic: providers
---

# IDNT providers

*The identity providers the identity family idnt works with, by driver profile. idnt keeps no provider catalogue (no `specs/provision/providers.yaml`) and provisions nothing: the provider is the estate's, named in op/user's identity file.*

## The profiles

| profile | groups from | roles from | acr / amr | step-up | footprint | proven |
|---|---|---|---|---|---|---|
| keycloak | `groups` (full paths, `/` cut) | `realm_access.roles`, `resource_access.<client>.roles` | `acr` through the table (`0`, `1` → aal1; `urn:ao:acr:aalN` → aalN), `amr` RFC 8176 | `acr_values` + `max_age` | YAML, Terraform, diff, apply | live, Keycloak 26.8.2 |
| zitadel | — (no groups in ZITADEL) | `urn:zitadel:iam:org:project:roles` (the keys) | amr `pwd`/`password`, `otp`, `user`, `mfa` | `prompt=login` + `max_age` | YAML, Terraform, diff, apply | live, ZITADEL v4.20.6 |
| iris | `groups` | `roles` | iris's `urn:ao:acr:aalN`; Rauthy's `pwd`, `otp`, `mfa` | `acr_values` + `max_age` | YAML | live, op/iris (Rauthy 0.37.2) |
| entra | `groups` (object ids → names; overage through Microsoft Graph) | `roles` (app roles) | `acrs` (contexts) through the estate's table, amr `pwd` `mfa` `rsa` `fido` | a claims request for the context | YAML | stand-in from Microsoft's public documentation |
| generic-oidc | `groups` | — | AO's URNs, amr RFC 8176 | `prompt=login` + `max_age` | YAML | stand-in |
| saml | attribute `groups` | attribute `roles` | `AuthnContextClassRef` through the table (Smartcard, X509 → aal3) | `RequestedAuthnContext` (minimum) | SP metadata, YAML | live, Keycloak 26.8.2 as SAML provider |

## Keycloak

- The estate's Keycloak (realm `ao`, client `ao-fleet`) is made by op/ao's node installation.
- `aoex idnt render manifest` renders what idnt needs in the realm: `acr.loa.map` with AO's URNs, the client's default scopes (`acr`, `basic`, `roles`, `profile`, `email`), the mappers `groups`, `amr`, `audience`, the realm roles, the groups `ao-users` (the people AO admits) and `ao-platform-admin` (the platform's administrators: AO maps it to its role of that name, op/user `maintaining-roles.md` §12), the step-up levels.
- Checked against Keycloak 26.8.2 in a container on the loopback: `scripts/test/keycloak-it.sh` ([`architecture.md`](architecture.md#keycloak-as-checked-2682-scriptstestkeycloak-itsh)).

## ZITADEL

- A preset of op/user's identity file (`kind: zitadel`, `domain` or `issuer`); the manifest's realm is AO's project, a client an OIDC app found by its name (ZITADEL generates the client id; `diff manifest` reports it).
- Access tokens are JWTs (the manifest's `access_token_type`), their audience the project id and the project's client ids: idnt's `audience:` names the project id.
- The management account is a machine user's personal access token (`manage.token_file`); a new confidential app's secret, given once, lands in `$AO_DATA/idnt/secrets/` (0600).
- ZITADEL answers no `acr_values` and reports no word that proves a hardware key: its logins reach aal2 at most.

## iris

- iris is op/iris, AO's fork of Rauthy, in the identity file as a plain `oidc` provider (its issuer ends in `/`) with idnt's `profile: iris`.
- Rauthy reports amr from the account's setup: `mfa` (a WebAuthn passkey) counts aal2, `otp` alone aal1, `pwd` aal1; iris phase 1 reports AO's URNs.
- Its access token carries no `preferred_username`: a login's principal is the ID token's.

## Microsoft Entra ID

- A preset of op/user's identity file (`kind: entra`, the tenant's GUID): the v2 issuer `https://login.microsoftonline.com/<tenant>/v2.0`, a token of another tenant refused (`tid`).
- Groups are object ids: `mapping.group_names` names them, or Graph (`entra.resolve_group_names`); a token past the group limit carries only the overage pointer and idnt asks Graph's `getMemberGroups` with the login client's own client-credentials token — Graph refusing fails the login.
- The tenant binds authentication contexts to strengths in Conditional Access; the estate's table names them (`assurance.acr: {c1: aal3, c2: aal2}`); AAL3 needs a context that confirms it.

## SAML

- AO is the service provider; idnt's `saml:` section names AO's entity id and consumer address and the provider's metadata.
- The response's XML signature is checked by bergshamra (a maintained pure-Rust XML-DSig library: only the configured certificates, never a key the message brings; references only to the signature's own element; no SHA-1); the assertion idnt reads must be the very element a valid signature covers.
