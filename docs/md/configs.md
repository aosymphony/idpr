---
kind: reference
topic: configs
---

# IDNT configs

*What configures the identity family idnt. The provider itself — issuer, client, secrets — is op/user's identity file; idnt's own file holds only what that file does not.*

## Its own files

| File | What it holds |
|---|---|
| `$AO_HOME/config/idnt/idnt.yaml` | the provider whose tokens are accepted, the audience, the key cache's timing, the estate's mapping, assurance table and raised requirements |
| `$AO_HOME/config/identity.yaml` | op/user's identity file: the providers (read by idnt) |
| `$AO_DATA/ao/users.toml` | op/user's account store: the subject links (read by idnt) |

## idnt.yaml

| key | default | meaning |
|---|---|---|
| `provider` | the identity file's only Keycloak provider | whose tokens are accepted |
| `profile` | the provider's kind | the driver profile |
| `audience` | the provider's `audience`, else its client id | what a token must carry in `aud` |
| `jwks.min_refresh` | `30s` | the shortest time between two fetches of the keys |
| `jwks.default_ttl` | `5m` | how long keys hold without a cache header |
| `jwks.max_ttl` | `24h` | the longest a cache header is believed |
| `mapping` | the profile's | `groups_path`, `roles_paths` (`<client>` = the client id), `group_filter`, `strip_prefix`, `username_path`, `email_path`, `display_name_path` |
| `assurance` | the profile's | `acr` (value → aal1/2/3), `amr` (extra words → method), `require_phishing_resistant_for_aal3` (true), `mfa_marker_counts` (false) |
| `actions` | the built-in table | `actions` (action or pattern → `{min, max_age}`) and `default`; may only raise |

- An unknown key, a bad duration, a filter that does not compile or a lowering requirement refuses the file.

## Environment

| variable | meaning |
|---|---|
| `AO_HOME` | the installation root (default `/appl/ao`) |
| `AO_IDNT_CONFIG` | another idnt.yaml |
| `AO_IDENTITY_FILE`, `AO_USERS_FILE`, `AO_ROLES_FILE`, `AO_DATA` | op/user's files, as op/user reads them |
| `AO_SESSION`, `AO_SESSION_FILE` | the caller's AO session |
