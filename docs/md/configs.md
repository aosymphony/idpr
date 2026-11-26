---
kind: reference
topic: configs
---

# IDNT configs

*What configures the identity family idnt. The provider itself — issuer, client, secrets — is op/user's identity file; idnt's own file holds only what that file does not.*

## Its own files

| File | What it holds |
|---|---|
| `$AO_HOME/config/idnt/idnt.yaml` | the provider whose tokens are accepted, the audience, the key cache's timing, the estate's mapping, assurance table and raised requirements, the command line's client, Entra's Graph, a SAML provider, AO's footprint, the management account |
| `$HOME/.ao/idnt/<provider>.json` | the person's kept provider tokens (`aoex idnt login`; 0600) |
| `$AO_DATA/idnt/audit.jsonl` | the management plane's chained audit (0600) |
| `$AO_DATA/idnt/saml-seen` | the SAML assertions used once (the replay guard) |
| `$AO_DATA/idnt/secrets/zitadel-<app>.secret` | a ZITADEL app's secret, given once at its creation (0600) |
| `$AO_HOME/config/identity.yaml` | op/user's identity file: the providers (read by idnt) |
| `$AO_DATA/ao/users.toml` | op/user's account store: the subject links (read by idnt) |

## idnt.yaml

| key | default | meaning |
|---|---|---|
| `provider` | the identity file's only Keycloak provider, else its only OpenID Connect provider | whose tokens are accepted |
| `profile` | the provider's kind | the driver profile |
| `audience` | the provider's `audience`, else its client id | what a token must carry in `aud` |
| `jwks.min_refresh` | `30s` | the shortest time between two fetches of the keys |
| `jwks.default_ttl` | `5m` | how long keys hold without a cache header |
| `jwks.max_ttl` | `24h` | the longest a cache header is believed |
| `mapping` | the profile's | `groups_path`, `roles_paths` (`<client>` = the client id), `group_filter`, `strip_prefix`, `username_path`, `email_path`, `display_name_path` |
| `assurance` | the profile's | `acr` (value → aal1/2/3; Entra: context ids), `amr` (extra words → method), `require_phishing_resistant_for_aal3` (true), `mfa_marker_counts` (false), `acr_claims` (`[acr]`; Entra `[acrs, acr]`), `aal3_needs_acr` (false; Entra true) |
| `mapping.group_names` | none | a group id → its name (Entra ID's object ids) |
| `actions` | the built-in table | `actions` (action or pattern → `{min, max_age}`) and `default`; may only raise |
| `cli.client_id` | the provider's login client | the command line's client (public: the device grant, a loopback redirect) |
| `cli.redirect_uri` | the identity file's `cli_redirect_uri` (`http://127.0.0.1:8975/callback`) | where `login code` listens |
| `cli.scopes` | `[openid, profile, email]` | the scopes of a login |
| `entra.graph_url` | `https://graph.microsoft.com` | Microsoft Graph |
| `entra.authority` | `https://login.microsoftonline.com` | where the Graph token is asked |
| `entra.group_overage` | `true` | resolve a token's group overage through Graph (the login client's secret, an app permission) |
| `entra.resolve_group_names` | `false` | name the group ids through Graph |
| `saml.sp_entity_id`, `saml.acs_url` | none | AO as the service provider (the consumer address on the loopback for `login saml`) |
| `saml.idp_metadata_file` | none | the provider's metadata — or `idp_entity_id`, `idp_sso_url`, `idp_cert_files` |
| `saml.name_id_format` | persistent | the NameID format asked |
| `app.realm`, `app.client`, `app.redirects`, `app.cli_client`, `app.cli_redirects` | the provider's realm and client, else `ao`, `ao-fleet`; no command-line client | AO's footprint for render, diff and apply |
| `manage.client_id` + `client_secret_file` \| `client_secret_env` | none | Keycloak: a service-account client of the realm (realm-management's client, realm and group rights) |
| `manage.token_file` \| `token_env` | none | ZITADEL: a machine user's personal access token; Keycloak: an admin token |
| `manage.url`, `manage.org_id` | the provider's address; the token's organisation | where to manage |

- An unknown key, a bad duration, a filter that does not compile or a lowering requirement refuses the file.

## Environment

| variable | meaning |
|---|---|
| `AO_HOME` | the installation root (default `/appl/ao`) |
| `AO_IDNT_CONFIG` | another idnt.yaml |
| `AO_IDENTITY_FILE`, `AO_USERS_FILE`, `AO_ROLES_FILE`, `AO_DATA` | op/user's files, as op/user reads them |
| `AO_SESSION`, `AO_SESSION_FILE` | the caller's AO session |
| `AO_IDNT_TOKEN_DIR` | where the logins keep the provider's tokens |
