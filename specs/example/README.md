# IDPR examples

What ships under `specs/example`: one runnable workflow per example (`wf/`) and the stand-in provider they use (`fixtures/`). This page is what the GUI's examples documents window shows for the idpr family.

- Every example runs in its own sandbox: `AO_HOME`, `AO_DATA` and `HOME` are directories of the run, and there is no AO session and no account store.
- The identity provider is a stand-in on `127.0.0.1` that the example starts and stops itself; no real provider is asked.
- Every signing key and every token is made by the run and is gone with it; no key and no token is committed.
- People, names and ids are fictitious: alice, bob, carol, `example.com`, `example.net`, `example.org`, made-up GUIDs.

## Run them

```sh
aoex sdlc run example --family idpr --list-only true                      # the examples by name
aoex sdlc run example --family idpr                         # every example, as a smoke test
aoex sdlc run example --family idpr --name check-token-negative-cases
```

## Tokens and the principal, per provider profile — group `execute`

| Example | Command | What it shows |
|---|---|---|
| `check-token-keycloak` | `check token` | a Keycloak-shaped token against the token rules, by an explicit issuer and audience and by the identity file's provider, text and JSON |
| `check-token-entra-style` | `check token` | an Entra-shaped token (tenant issuer, GUID audience, `tid`, app roles, group object ids) passes the token rules; the Entra profile maps it: app roles, group object ids, aal2 from `mfa` |
| `check-token-negative-cases` | `check token` | eleven tokens refused, each exit 1 with its rule: `alg: none`, HMAC with the public key, a foreign key, an unknown key id, wrong issuer, wrong audience, expired, `nbf`, `iat` ahead, not a JWT, named twice; the ±60 s skew |
| `show-principal-keycloak` | `show principal` | a Keycloak token as the AO principal: account, subject, groups with the path cut, realm roles, assurance, session |
| `show-principal-generic-oidc` | `show principal` | a generic OIDC provider's token mapped by the estate's `idpr.yaml` (groups path, group filter); a step-up for an unknown authentication time |

## Assurance and step-up — group `execute`

| Example | Command | What it shows |
|---|---|---|
| `show-assurance` | `show assurance` | the level from `acr` and `amr`, the lower of the two: aal1, aal2, aal3, and an `acr` of aal3 that `amr` does not back |
| `check-assurance-step-up` | `check assurance` | an action's requirement against the caller: allowed, the level too low, an aal3 login too old — with the RFC 9470 step-up answer |
| `list-requirements` | `list requirements` | the per-action requirements: the built-in table, an estate raising two, a lowering one refused |

## Profiles, configuration and the manifest — group `execute`

| Example | Command | What it shows |
|---|---|---|
| `list-profiles` | `list profiles` | the driver profiles — keycloak, idra, entra, zitadel, generic-oidc, saml — each built, with its footprint |
| `show-profile` | `show profile` | the Keycloak profile in full; the Entra profile (object ids, acrs, a claims request); an unknown profile refused |
| `show-config` | `show config` | the configuration in force: the defaults, an estate `idpr.yaml`, two broken files refused |
| `render-manifest-keycloak` | `render manifest` | AO's footprint in a Keycloak realm, to a file and to standard output, with a SHA-256 stable for the same inputs |
| `render-manifest-every-kind` | `render manifest` | the manifest of every provider kind, Terraform for Keycloak, ZITADEL and Entra ID; idra's Terraform not rendered (exit 2, nothing written) |
| `diff-manifest` | `diff manifest` | refused without a provider and without the management account (what it needs named); the manifest it compares with — the live runs: scenarios live-keycloak-manifest, live-zitadel |
| `login-device` | `login device` | a device login at a stand-in provider: the code, the approval, the principal, the kept token, logout |
| `logout` | `logout` | the kept token removed; a second logout says there is none |
| `info` | `info` | what idpr is and which commands are built, text and JSON |
| `docs` | `docs` | the family's documents, one of them by name, an unknown name refused |

## Policies — group `govern`

| Example | Command | What it shows |
|---|---|---|
| `set-policy-render-manifest` | `set policy` | realm, client and redirect address of `render manifest` stored as a named policy: dry run, set, render with `--policy`, the call overriding |
| `get-policy` | `get policy` | the stored parameter policies: all, by name, by command, JSON; an unknown name refused |

## The fixture — `fixtures/oidc-stand-in.py`

| Command | What it does |
|---|---|
| `keygen DIR [--kid K]` | a throwaway RSA key of the run and its public JWKS |
| `serve DIR [--path P] [--ttl S]` | an OpenID Connect provider on `127.0.0.1` (an ephemeral port): the discovery document and the keys; writes `DIR/url` and `DIR/pid`, ends by itself after `--ttl` seconds |
| `mint DIR --claims JSON [--alg A] [--kid K] [--exp-in S] [--iat-in S] [--out F]` | a token signed with the run's key (also the deliberately broken ones of the negative cases) |

- The issuer path gives the provider its shape: `/realms/ao` (Keycloak), `/<tenant id>/v2.0` (Entra-style), `/oidc` (generic).

## Not covered

- The principal of an AO session (`show principal` without a token): it needs a login through op/usrm; `check-assurance-step-up` shows the refusal without a session.
- A provider behind a private CA (`check token --ca-file`): the stand-in speaks plain http on the loopback address.
- The logins, `diff | apply manifest` against a provider and SAML: they need a provider that answers — the family's CLI scenarios (stand-ins and live containers) show them.
- `aoex idpr serve` (the REST API): it has no card.
