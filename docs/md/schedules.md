---
kind: reference
topic: schedules
---

# IDPR schedules

*When the identity family idpr's commands run. idpr ships no schedule and nothing in it runs on its own: it checks a caller when a service or a person asks. The workflow engine's schedules, calendars and triggers can still run an idpr card at a set time ([`../../../wfen/docs/md/schedules.md`](../../../wfen/docs/md/schedules.md)).*

## A scheduled check

- `render manifest` as a card on a schedule writes the manifest for the provider's team at a set time; its SHA-256 says whether it changed.
