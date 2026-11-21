---
kind: reference
topic: policies
---

# IDNT policies

*The stored, named parameters of the identity family idnt's commands, and the per-action requirements idnt holds. The parameter policies are the fleet policy (ao-clap `policy-lib`), the same model, store and precedence as in [every family](../../../ao/docs/md/policies.md#parameter-policies-in-every-family); idnt has no entry policies.*

## Parameter policies

- The commands a policy may be set for, by their path: `show principal`, `show assurance`, `show profile`, `show config`, `check token`, `check assurance`, `list requirements`, `list profiles`, `render manifest`, `diff manifest`.

## Per-action requirements

| action | least level | longest authentication age |
|---|---|---|
| `prot.restore.execute` | aal3 | 15m |
| `prot.backup.delete` | aal3 | 15m |
| `prot.keys.rotate` | aal3 | 5m |
| `migr.cutover.execute` | aal3 | 30m |
| `proj.read` | aal1 | — |
| `*.admin.*` | aal3 | 1h |
| default | aal2 | — |

- An action is matched exactly, then by the patterns (the fewest `*`, then the longest, wins), then the default.
- An estate raises a requirement in `idnt.yaml` (`actions:`); a lower one refuses the file ([`configs.md`](configs.md)).
- `aoex idnt list requirements` shows the table in force.
