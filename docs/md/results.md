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
| `check token` | the verified claims' summary (never the token) | standard output |
| `check assurance` | the decision; a step-up's `WWW-Authenticate` value and the login parameters | standard output, standard error |
| `list requirements`, `list profiles` | the table | standard output |
| `render manifest` | the manifest (YAML) with its SHA-256 | standard output, or `--out F` |

## Statuses

- The exit code: 0 done, 1 refused, 2 not built yet ([`commands.md`](commands.md#exit-codes)).

## Events

- idpr writes no events and no audit records of its own; op/usrm's login audit records the logins.
