---
kind: reference
topic: results
---

# IDPR results

*What a run of the identity family idpr leaves behind for a person, in the three classes of results: outputs, statuses and events. idpr declares no results of its own: it has no `specs/run/results.yaml`, and its cards carry no `results:`; what its commands leave is listed here.*

## Outputs

| Command | Result | Where |
|---|---|---|
| `show principal`, `show assurance`, `show profile`, `show config` | the principal, the assurance, the profile, the configuration | standard output (text or `--output json`) |
| `check token`, `check assertion` | the verified claims' summary (never the token) | standard output |
| `check assurance` | the decision; a step-up's `WWW-Authenticate` value and the login parameters | standard output, standard error |
| `list requirements`, `list profiles`, `list revocations` | the table | standard output |
| `login code`, `login device`, `login saml` | the principal; the provider's tokens of a code or device login, kept for `--cached true` | standard output; `$HOME/.ao/idpr/<provider>.json` (0600), removed by `logout` |
| `request token` | the issued token; its kind, life and scope | the file of `--out` (0600); standard output (never the token) |
| `render manifest` | the manifest (YAML) with its SHA-256 | standard output, or `--out F` |
| `diff manifest` | the drift: what the provider holds against the manifest | standard output |
| `apply manifest` | what changed or, in a dry run, would change, and the drift left; a new confidential client's secret | standard output; `$AO_DATA/idpr/secrets/` (0600) |
| `revoke session` | the revocation every AO service checks | `$AO_DATA/idpr/revoked.jsonl` (0600) |

## Statuses

- The exit code: 0 done, 1 refused, 2 a part not built ([`commands.md`](commands.md#exit-codes)).

## Events

- Every diff, dry run, refusal and apply of the manifest is a line of idpr's own audit, `$AO_DATA/idpr/audit.jsonl` (0600, each line chained to the one before), with the manifest's hash and the caller.
- idpr sends no other events; op/usrm's login audit records the logins to AO.
