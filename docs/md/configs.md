---
kind: reference
topic: configs
---

# IDPR configs

*What configures the identity family idpr. The provider itself — issuer, client, secrets — is op/usrm's identity file; idpr's own file holds only what that file does not.*

## Its own files

| File | What it holds |
|---|---|
| `$AO_HOME/config/idpr/idpr.yaml` | the provider whose tokens are accepted, the audience, the key cache's timing, the estate's mapping, assurance table and raised requirements, the command line's client, Entra's Graph, a SAML provider, AO's footprint, the management account |
| `$HOME/.ao/idpr/<provider>.json` | the person's kept provider tokens (`aoex idpr login`; 0600) |
| `$AO_DATA/idpr/audit.jsonl` | the management plane's chained audit (0600) |
| `$AO_DATA/idpr/revoked.jsonl` | the revocations of the token path (back-channel logout, `revoke session`; 0600, one per line, kept for the longest token life) |
| `$AO_DATA/idpr/saml-seen` | the SAML assertions used once (the replay guard) |
| `$AO_DATA/idpr/secrets/zitadel-<app>.secret` | a ZITADEL app's secret, given once at its creation (0600) |
| `$AO_HOME/config/identity.yaml` | op/usrm's identity file: the providers (read by idpr) |
| `$AO_DATA/ao/users.toml` | op/usrm's account store: the subject links (read by idpr) |

## idpr.yaml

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
| `cli.token_auth` | the identity file's | `client_secret_basic`, `client_secret_post`, `private_key_jwt` (RFC 7523: an assertion signed with the client's key, no shared secret), or `tls_client_auth` (RFC 8705: the TLS client certificate) |
| `cli.private_key_file`, `cli.private_key_id`, `cli.private_key_alg` | none; none; by the key (RSA PS256, P-256 ES256, Ed25519 EdDSA) | `private_key_jwt`: the client's private key (PEM, 0600, as the estate's secret store hands it out), the `kid` the provider knows its public half by, the algorithm |
| `cli.tls_client_cert_file`, `cli.tls_client_key_file` | none | a TLS client certificate (PEM chain, key 0600) the command line presents to the provider (RFC 8705): the provider's `mtls_endpoint_aliases` are called and the tokens bound to it; with `cli.token_auth: tls_client_auth` it is the client's authentication |
| `cli.par` | `false` | the code login by a pushed authorization request (RFC 9126); also when the provider requires it |
| `cli.fapi2` | `false` | the FAPI 2.0 security profile: PAR, `private_key_jwt`, DPoP, the response's `iss` (RFC 9207), PS256/ES256/EdDSA only; a client that cannot meet it is refused with what is missing; no device grant |
| `cli.dpop` | `false` | DPoP (RFC 9449): the logins prove an ephemeral P-256 key, the provider binds the tokens to it; the key is kept with the tokens (0600) and proves the renewal |
| `entra.graph_url` | `https://graph.microsoft.com` | Microsoft Graph |
| `entra.authority` | `https://login.microsoftonline.com` | where the Graph token is asked |
| `entra.group_overage` | `true` | resolve a token's group overage through Graph (the login client's secret, an app permission) |
| `entra.resolve_group_names` | `false` | name the group ids through Graph |
| `saml.sp_entity_id`, `saml.acs_url` | none | AO as the service provider (the consumer address on the loopback for `login saml`) |
| `saml.idp_metadata_file` | none | the provider's metadata — or `idp_entity_id`, `idp_sso_url`, `idp_cert_files` |
| `saml.name_id_format` | persistent | the NameID format asked |
| `saml.sp_key_file` | none | AO's private key (PEM, 0600): decrypts an encrypted assertion, signs the AuthnRequest |
| `saml.sp_cert_file` | none | AO's certificate of that key, named in the SP metadata (`use="signing"`, `use="encryption"`) |
| `saml.sign_requests` | `false` | sign the AuthnRequest (the HTTP-Redirect query signature); the metadata says `AuthnRequestsSigned="true"` |
| `saml.allow_cbc_encryption` | `false` | accept AES-CBC content encryption besides AES-GCM (a provider's older default) |
| `app.realm`, `app.client`, `app.redirects`, `app.cli_client`, `app.cli_redirects` | the provider's realm and client, else `ao`, `ao-fleet`; no command-line client | AO's footprint for render, diff and apply |
| `manage.client_id` + `client_secret_file` \| `client_secret_env` | none | Keycloak: a service-account client of the realm (realm-management's client, realm and group rights) |
| `manage.token_file` \| `token_env` | none | ZITADEL: a machine user's personal access token; Keycloak: an admin token; idra: an API key as `<name>$<secret>` |
| `tokens.access_profile` | `lenient` | `lenient`: an RFC 9068 access token (`typ` `at+jwt`) or a plain JWT that is no ID token; `rfc9068`: only `typ` `at+jwt` |
| `tokens.introspection` | `false` | an opaque access token (no JWT) checked at the provider's introspection endpoint (RFC 7662) with the provider's login client and its secret |
| `tokens.introspection_ttl` | `60s` | how long an active answer is believed (never beyond the token's `exp`) |
| `tokens.introspection_requires_audience` | `true` | an answer without `aud` refused |
| `manage.url`, `manage.org_id` | the provider's address; the token's organisation | where to manage |

- An unknown key, a bad duration, a filter that does not compile or a lowering requirement refuses the file.

## Environment

| variable | meaning |
|---|---|
| `AO_HOME` | the installation root (default `/appl/ao`) |
| `AO_IDPR_CONFIG` | another idpr.yaml |
| `AO_IDENTITY_FILE`, `AO_USERS_FILE`, `AO_ROLES_FILE`, `AO_DATA` | op/usrm's files, as op/usrm reads them |
| `AO_SESSION`, `AO_SESSION_FILE` | the caller's AO session |
| `AO_IDPR_TOKEN_DIR` | where the logins keep the provider's tokens |

<!-- GENERATED by ao-ao/scripts/build/gen-firewall-docs.py — do not edit; source: specs/deploy/host/ports.yaml -->
## Firewall configuration

The ports the idpr family listens on, and what opens them.
The zone, the GUI and REST port blocks, the services `ao-gui` and `ao-api`, and opening or checking a port by hand are the same for every family: [the fleet's firewall](../../../ao/docs/md/firewall.md).

| port | proto | what | binds by default | opened by |
|---|---|---|---|---|
| 7879 | tcp | the GUI (its port P in `$AO_DATA/ao/fgui-ports.map`) | 127.0.0.1 (`AO_FGUI_HOST`) | service `ao-gui` |
| 7979 | tcp | the REST API, `aoex idpr serve` (P + 100) | 127.0.0.1 (`--listen`) | service `ao-api` |

- 7879 is the reference host's value of P.
<!-- END GENERATED firewall -->
