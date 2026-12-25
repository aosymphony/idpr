---
kind: reference
topic: policies
---

# IDPR policies

*The stored, named parameters of the identity family idpr's commands, and the per-action requirements idpr holds. The parameter policies are the fleet policy (ao-clap `policy-lib`), the same model, store and precedence as in [every family](../../../ao/docs/md/policies.md#parameter-policies-in-every-family); idpr has no entry policies.*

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
- An estate raises a requirement in `idpr.yaml` (`actions:`); a lower one refuses the file ([`configs.md`](configs.md)).
- `aoex idpr list requirements` shows the table in force, the age in force and each entry against the guideline's limit.

### The guideline's reauthentication limits

| level | longest time since the authentication | longest time without activity | NIST SP 800-63B-4 | idpr |
|---|---|---|---|---|
| aal1 | 30 days, advised | none required | §2.1.3 | reported |
| aal2 | 24 hours, advised | 1 hour, advised | §2.2.3 | reported |
| aal3 | 12 hours, binding | 15 minutes, advised | §2.3.3 | held |

- The limits are those of the final text of NIST SP 800-63B-4; the guideline makes one of them binding: an AAL3 authentication is at most 12 hours old.
- An AAL3 requirement without an age, or with one beyond 12 hours, is in force with 12 hours: `check assurance`, the services' step-up answer and its `max_age` name 43200 seconds.
- A requirement's own shorter age always wins; every built-in AAL3 entry asks for 1 hour or less.
- The advised limits cut nothing: an AAL1 or AAL2 requirement without an age stays without one, and `list requirements` marks it `longer`.
- `list requirements` marks an entry `within` (its own age is inside the limit), `held` (idpr holds the binding limit) or `longer` (beyond an advised limit).
- The time without activity is the session's: AO sessions and the provider's own sessions end by their owners' rules (op/usrm, the provider), not by idpr.
