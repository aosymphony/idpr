---
kind: reference
topic: commands
---

# IDNT commands

*The commands of the identity family idnt: `aoex idnt` shows the caller as AO services see them, checks a provider's token and an action's requirement, lists the requirements and the driver profiles, and renders AO's footprint in the provider. The rules behind them are in [`architecture.md`](architecture.md).*

## The commands

| Command | What it does |
|---|---|
| `show principal [--token-file F \| --token-env V \| --cached] [--provider P] [--json]` | the caller: the AO session, or a provider's token checked, mapped and linked |
| `show assurance [--token-file F \| --token-env V \| --cached] [--json]` | the level (aal1–3), the methods, when, the provider's words |
| `show profile <name> [--json]` | a driver profile: claim paths, assurance table, step-up method, footprint |
| `show config [--json]` | idnt's configuration in force: the file, the provider, issuer, audience, key cache, the command line's client, SAML, the management account |
| `check token [--token-file F \| --token-env V \| --cached] [--issuer URL] [--audience A] [--ca-file F] [--json]` | the token rules; exit 0 valid, 1 refused with the rule |
| `check assurance --action A [--token-file F \| --token-env V \| --cached] [--json]` | exit 0 allowed, 1 with the step-up answer in the provider's words |
| `check assertion --response-file F [--request-id ID] [--unsolicited] [--json]` | a SAML response: the signature by the provider's configured certificate over the assertion, every protocol rule, a first use — the principal |
| `login code [--provider P] [--min L] [--max-age A] [--timeout S] [--url-file F] [--json]` | the code with PKCE to the loopback redirect: idnt listens, prints the address, keeps the token |
| `login device [same]` | the device grant (RFC 8628, with PKCE): idnt prints the code and the address, polls, keeps the token |
| `login saml [--min L] [--max-age A] [--force] [--timeout S] [--url-file F] [--json]` | SP-initiated SAML: the AuthnRequest, the response posted to the loopback consumer address |
| `logout [--provider P]` | the kept token dropped |
| `list requirements [--json]` | the per-action requirements in force |
| `list profiles [--json]` | the driver profiles with their footprint |
| `render manifest [--profile P] [--realm R] [--client C] [--redirect URI]… [--cli-client C] [--cli-redirect URI]… [--format yaml\|terraform\|metadata] [--out F]` | AO's footprint in the provider, with its SHA-256; Terraform for Keycloak and ZITADEL; the SAML SP metadata |
| `diff manifest [the app flags] [--fail-on-drift] [--json]` | the drift between the provider and the manifest (Keycloak, ZITADEL), audited |
| `apply manifest [the app flags] [--dry-run false] [--json]` | a dry run by default; `--dry-run false` creates what is missing and changes what differs — four eyes on a production estate, audited |
| `info [--json]` | what idnt is, and which of its commands are built |
| `docs [--name N] [--json]` | idnt's documents (installed, else the checkout's), or one of them |
| `set policy`, `get policy` | the fleet's parameter policies |
| `serve [--listen ADDR]` | the family's REST API |

## Tokens on the command line

- A token is read from `--token-file F` (`-`: standard input), `--token-env V` or the kept login (`--cached`); a leading `Bearer ` is cut.
- The token itself is never printed; `check token` shows the verified claims' summary.
- Without a token, `show principal`, `show assurance` and `check assurance` use the caller's AO session (`aoex user login`, `AO_SESSION`, the session file).
- A login keeps the provider's tokens in `$HOME/.ao/idnt/<provider>.json` (0600 in a 0700 directory; `AO_IDNT_TOKEN_DIR` names another).

## The logins

- `--min` and `--max-age` ask the provider for a step-up in its own words (Keycloak, iris: `acr_values`; ZITADEL, a generic provider: `prompt=login` + `max_age`; Entra ID: a claims request for the authentication context; SAML: `RequestedAuthnContext`); a login that comes back short is refused, never retried.
- The code login and `login saml` listen on the loopback only (`http://127.0.0.1:<port>/…`); `--url-file` also writes the address to open.

## Four eyes

- On a production estate (op/user's `requirements.yaml` without `production: false`) `apply manifest --dry-run false` runs only with a second person's approval of exactly this command: `aoex user request approval --command '<the command>'`, granted by another account, then `--approval <id>`.
- The refusal names the command's canonical form; every refusal, dry run, diff and apply is a line of `$AO_DATA/idnt/audit.jsonl` (chained).

## Exit codes

| code | meaning |
|---|---|
| 0 | done: allowed, valid, applied |
| 1 | refused: an invalid token or assertion, a step-up needed, a login refused or short, no session, four eyes, drift with `--fail-on-drift` or left after an apply, a wrong configuration, the provider unreachable |
| 2 | a Later part: diff and apply for Entra ID and iris, Terraform for Entra ID, iris and generic providers, an encrypted SAML assertion |
