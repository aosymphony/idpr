---
kind: reference
topic: providers
---

# IDPR providers

*The identity providers the identity family idpr works with, by driver profile. idpr keeps no provider catalogue (no `specs/provision/providers.yaml`) and provisions nothing: the provider is the estate's, named in op/usrm's identity file.*

## The profiles

| profile | groups from | roles from | acr / amr | step-up | footprint | proven |
|---|---|---|---|---|---|---|
| keycloak | `groups` (full paths, `/` cut) | `realm_access.roles`, `resource_access.<client>.roles` | `acr` through the table (`0`, `1` → aal1; `urn:ao:acr:aalN` → aalN), `amr` RFC 8176 | `acr_values` + `max_age` | YAML, Terraform, diff, apply | live, Keycloak 26.8.2 |
| zitadel | — (no groups in ZITADEL) | `urn:zitadel:iam:org:project:roles` (the keys) | amr `pwd`/`password`, `otp`, `user`, `mfa` | `prompt=login` + `max_age` | YAML, Terraform, diff, apply | live, ZITADEL v4.20.6 |
| idra | `groups` | `roles` | no `acr`; amr `pwd`, `otp`, `mfa` | `acr_values` + `max_age`; Rauthy reads `max_age` only | YAML, diff, apply | the logins live, Rauthy 0.37.2; diff and apply against a stand-in |
| entra | `groups` (object ids → names; overage through Microsoft Graph) | `roles` (app roles) | `acrs` (contexts) through the estate's table, amr `pwd` `mfa` `rsa` `fido` | a claims request for the context | YAML, Terraform | stand-in from Microsoft's public documentation |
| generic-oidc | `groups` | — | AO's URNs, amr RFC 8176 | `prompt=login` + `max_age` | YAML | stand-in |
| saml | attribute `groups` | attribute `roles` | `AuthnContextClassRef` through the table (Smartcard, X509 → aal3) | `RequestedAuthnContext` (minimum) | SP metadata, YAML | live, Keycloak 26.8.2 as SAML provider |

## Keycloak

- The estate's Keycloak (realm `ao`, client `ao-fleet`) is made by op/ao's node installation.
- `aoex idpr render manifest` renders what idpr needs in the realm: `acr.loa.map` with AO's URNs, the client's default scopes (`acr`, `basic`, `roles`, `profile`, `email`), the mappers `groups`, `amr`, `audience`, the realm roles, the groups `ao-users` (the people AO admits) and `ao-platform-admin` (the platform's administrators: AO maps it to its role of that name, op/usrm `maintaining-roles.md` §12), the step-up levels.
- Checked against Keycloak 26.8.2 in a container on the loopback: `scripts/test/keycloak-it.sh` ([`architecture.md`](architecture.md#keycloak-as-checked-2682-scriptstestkeycloak-itsh)).

## ZITADEL

- A preset of op/usrm's identity file (`kind: zitadel`, `domain` or `issuer`); the manifest's realm is AO's project, a client an OIDC app found by its name (ZITADEL generates the client id; `diff manifest` reports it).
- Access tokens are JWTs (the manifest's `access_token_type`), their audience the project id and the project's client ids: idpr's `audience:` names the project id.
- The management account is a machine user's personal access token (`manage.token_file`); a new confidential app's secret, given once, lands in `$AO_DATA/idpr/secrets/` (0600).
- ZITADEL answers no `acr_values` and reports no word that proves a hardware key: its logins reach aal2 at most.

## idra

- idra is op/idra, the unmodified Rauthy release with AO's services beside it, in the identity file as a plain `oidc` provider (its issuer ends in `/`) with idpr's `profile: idra`.
- Rauthy reports amr from the account's setup: `mfa` (a WebAuthn passkey) counts aal2, `otp` alone aal1, `pwd` aal1; it issues no `acr`.
- Rauthy does not read `acr_values`: a login that asks for more (`--min`) is not stepped up by the provider, and idpr refuses it when it comes back short.
- Its access token carries no `preferred_username`: a login's principal is the ID token's.
- `diff manifest` and `apply manifest` work over idra's API (`<issuer>/clients`, `/roles`, `/groups`) with an API key of idra as `<name>$<secret>` (`manage.token_file`), limited to the access groups Clients, Roles and Groups (read, create, update).
- A client is found by its id, a role and a group by its name; idra's roles carry no description, so the manifest's is not compared.
- An apply creates what is missing and sets the fields the manifest names (the flows exactly, the S256 challenge, the redirects, the default scopes, the token algorithms, the back-channel logout address); a client's lifetimes, further scopes, claims and SCIM connection stay as idra holds them; nothing is deleted and no other client is touched.
- A new confidential client's secret is read once from idra when the key may read the access group Secrets and lands in `$AO_DATA/idpr/secrets/idra-<client>.secret` (0600); else it stays in idra and the report says so.
- idra has no Terraform rendering of its own.

## Entra ID as Terraform

- `render manifest --profile entra --format terraform` renders AO's app registrations for the `hashicorp/azuread` provider: an `azuread_application` per client (web redirects, or the public client with the device code), version 2 access tokens, the group claim, the optional claims `acrs` and `groups`, AO's roles as app roles of the first client with stable ids, an `azuread_service_principal` per application, an `azuread_group` per AO group.
- The tenant's team applies it with its own credentials; AO changes nothing in a tenant and the file holds no secret.
- The authentication contexts and their Conditional Access binding stay the tenant's and are named in a comment.

## Microsoft Entra ID

- A preset of op/usrm's identity file (`kind: entra`, the tenant's GUID): the v2 issuer `https://login.microsoftonline.com/<tenant>/v2.0`, a token of another tenant refused (`tid`).
- Groups are object ids: `mapping.group_names` names them, or Graph (`entra.resolve_group_names`); a token past the group limit carries only the overage pointer and idpr asks Graph's `getMemberGroups` with the login client's own client-credentials token — Graph refusing fails the login.
- The tenant binds authentication contexts to strengths in Conditional Access; the estate's table names them (`assurance.acr: {c1: aal3, c2: aal2}`); AAL3 needs a context that confirms it.

## SAML

- AO is the service provider; idpr's `saml:` section names AO's entity id and consumer address and the provider's metadata.
- The response's XML signature is checked by bergshamra (a maintained pure-Rust XML-DSig library: only the configured certificates, never a key the message brings; references only to the signature's own element; no SHA-1); the assertion idpr reads must be the very element a valid signature covers.
