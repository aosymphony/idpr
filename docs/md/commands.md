---
kind: reference
topic: commands
---

# IDNT commands

*The commands of the identity family idnt: `aoex idnt` shows the caller as AO services see them, checks a provider's token and an action's requirement, lists the requirements and the driver profiles, and renders AO's footprint in the provider. The rules behind them are in [`architecture.md`](architecture.md).*

## The commands

| Command | What it does |
|---|---|
| `show principal [--token-file F \| --token-env V] [--provider P] [--json]` | the caller: the AO session, or a provider's token checked, mapped and linked |
| `show assurance [--token-file F \| --token-env V] [--json]` | the level (aal1–3), the methods, when, the provider's words |
| `show profile <name> [--json]` | a driver profile: claim paths, assurance table, step-up method |
| `show config [--json]` | idnt's configuration in force: the file, the provider, issuer, audience, key cache |
| `check token --token-file F [--issuer URL] [--audience A] [--ca-file F] [--json]` | the token rules; exit 0 valid, 1 refused with the rule |
| `check assurance --action A [--token-file F \| --token-env V] [--json]` | exit 0 allowed, 1 with the step-up answer |
| `list requirements [--json]` | the per-action requirements in force |
| `list profiles [--json]` | the driver profiles, built or with their phase |
| `render manifest [--profile keycloak] [--realm R] [--client C] [--redirect URI]… [--format yaml] [--out F]` | AO's footprint in the provider, with its SHA-256 |
| `diff manifest [--profile P]` | not built yet (phase 2), exit 2 |
| `info [--json]` | what idnt is, and which of its commands are built |
| `docs [--name N] [--json]` | idnt's documents (installed, else the checkout's), or one of them |
| `set policy`, `get policy` | the fleet's parameter policies |
| `serve [--listen ADDR]` | the family's REST API |

## Tokens on the command line

- A token is read from `--token-file F` (`-`: standard input) or `--token-env V`; a leading `Bearer ` is cut.
- The token itself is never printed; `check token` shows the verified claims' summary.
- Without a token, `show principal`, `show assurance` and `check assurance` use the caller's AO session (`aoex user login`, `AO_SESSION`, the session file).

## Exit codes

| code | meaning |
|---|---|
| 0 | done: allowed, valid |
| 1 | refused: an invalid token, a step-up needed, no session, a wrong configuration, the provider unreachable |
| 2 | not built yet (`diff manifest`, `render manifest --format terraform`, a profile not built) |
