---
kind: reference
title: IDPR — examples of every command
---

# IDPR: examples of every command

21 commands, 66 examples. Find the task in the list, copy the call, change the names.

Names, paths and addresses are examples (`example.com`, `192.0.2.x`, `/srv/demo`). A secret is always a reference (`safe://…`, `file:…`, `env:…`), never a value.

What stands behind an example:

- **tested in** a scenario: the test suite runs a call with these parameters; names and paths are replaced here. *Needs the real system* means the scenario runs only where that system is present.
- **checked against the command's parameters**: every name and value is accepted, but nobody ran this call in a test.

Every parameter of a command: `aoex idpr <command> --help`. The tests: [`tests.md`](tests.md).

## Find a task

**Look** (see, changing nothing)

| You want to | Command |
|---|---|
| Show the caller's assurance | [`show assurance`](#idpr-show-assurance) |
| Show idpr's configuration in force | [`show config`](#idpr-show-config) |
| Compare the identity provider with the manifest | [`diff manifest`](#idpr-diff-manifest) |
| Show the caller as AO services see them | [`show principal`](#idpr-show-principal) |
| List the driver profiles and whether each is built | [`list profiles`](#idpr-list-profiles) |
| Show a driver profile | [`show profile`](#idpr-show-profile) |
| List the per-action requirements in force | [`list requirements`](#idpr-list-requirements) |
| List the revocations in force on the token path | [`list revocations`](#idpr-list-revocations) |
| What idpr is, and which of its commands are built | [`info`](#idpr-info) |

**Check** (judge whether it is right)

| You want to | Command |
|---|---|
| Check a SAML response from the estate's SAML provider | [`check assertion`](#idpr-check-assertion) |
| Check whether the caller's assurance meets an action's requirement | [`check assurance`](#idpr-check-assurance) |
| Check a provider's access token against the token rules | [`check token`](#idpr-check-token) |

**Run** (start or steer work)

| You want to | Command |
|---|---|
| Log in with a browser | [`login code`](#idpr-login-code) |
| Log in on any device | [`login device`](#idpr-login-device) |
| Make AO's footprint so in the provider | [`apply manifest`](#idpr-apply-manifest) |
| Log in at the estate's SAML provider | [`login saml`](#idpr-login-saml) |
| Revoke the provider's tokens `aoex idpr login` kept | [`logout`](#idpr-logout) |

**Make & delete** (AO makes something new, or deletes it)

| You want to | Command |
|---|---|
| Render AO's footprint in the identity provider | [`render manifest`](#idpr-render-manifest) |

**Decide** (approve, sign, hand over)

| You want to | Command |
|---|---|
| Refuse the provider's tokens of a person or a session on the token path | [`revoke session`](#idpr-revoke-session) |
| Exchange a token at the provider for one of another audience, resource or kind | [`request token`](#idpr-request-token) |

**Settings & reference** (read or set the setup)

| You want to | Command |
|---|---|
| The documents of idpr, or one of them | [`docs`](#idpr-docs) |

## Look

### idpr show assurance

**Show the caller's assurance**

```sh
aoex idpr show assurance
```

Tested in [`ao-session-assurance`](../../specs/test/cli/wf/ao-session-assurance.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr show assurance --output json
```

Shows: `--output json`. Checked against the command's parameters.

**Read the provider's token from this file**

```sh
aoex idpr show assurance --token-file /etc/aoex/keys/demo.token
```

Shows: `--token-file`. Checked against the command's parameters.

**A call that is refused**

```sh
aoex idpr show assurance --token-file /srv/demo/some.jwt --output json
```

Shows: a call the command does not accept. Result: The text `the identity file has no OpenID Connect provider — name one`. Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

### idpr show config

**Show idpr's configuration in force**

```sh
aoex idpr show config
```

Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr show config --output json
```

Shows: `--output json`. Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

### idpr diff manifest

**Compare the identity provider with the manifest**

```sh
aoex idpr diff manifest
```

Result: The text `clients.ao-fleet`. Tested in [`live-idra-manifest`](../../specs/test/cli/wf/live-idra-manifest.yaml) (needs the real system).

**The answer as JSON, for a script; The realm (Keycloak), project (ZITADEL) or tenant (Entra ID) (default: idpr's `app.realm`**

```sh
aoex idpr diff manifest \
  --realm ao-tf \
  --cli-client ao-cli \
  --redirect http://192.0.2.10:8975/callback \
  --output json
```

Shows: `--realm`, `--cli-client`, `--redirect`, `--output json`. Tested in [`live-keycloak-terraform`](../../specs/test/cli/wf/live-keycloak-terraform.yaml) (needs the real system).

**Exit 1 when the provider differs from the manifest**

```sh
aoex idpr diff manifest --fail-on-drift true
```

Shows: `--fail-on-drift true`. Tested in [`live-idra-manifest`](../../specs/test/cli/wf/live-idra-manifest.yaml) (needs the real system).

### idpr show principal

**Show the caller as AO services see them**

```sh
aoex idpr show principal
```

Result: The text `the AO session's record: amr pwd otp → aal2`. Tested in [`ao-session-assurance`](../../specs/test/cli/wf/ao-session-assurance.yaml).

**The provider's token `aoex idpr login` kept for the caller; the answer as JSON, for a script**

```sh
aoex idpr show principal --cached true --output json
```

Shows: `--cached true`, `--output json`. Result: The text `"username": "anna"`. Tested in [`logins-stand-in`](../../specs/test/cli/wf/logins-stand-in.yaml).

**Read the provider's token from this file**

```sh
aoex idpr show principal --token-file /srv/demo/anna.opaque
```

Shows: `--token-file`. Tested in [`token-kinds-stand-in`](../../specs/test/cli/wf/token-kinds-stand-in.yaml).

### idpr list profiles

**List the driver profiles and whether each is built**

```sh
aoex idpr list profiles
```

Tested in [`profiles-requirements-manifest`](../../specs/test/cli/wf/profiles-requirements-manifest.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr list profiles --output json
```

Shows: `--output json`. Checked against the command's parameters.

### idpr show profile

**Show a driver profile**

```sh
aoex idpr show profile --profile zitadel
```

Result: The text `urn:zitadel:iam:org:project:roles` and `PromptLogin`. Tested in [`profiles-requirements-manifest`](../../specs/test/cli/wf/profiles-requirements-manifest.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr show profile --profile default --output json
```

Shows: `--output json`. Checked against the command's parameters.

### idpr list requirements

**List the per-action requirements in force**

```sh
aoex idpr list requirements
```

Tested in [`profiles-requirements-manifest`](../../specs/test/cli/wf/profiles-requirements-manifest.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr list requirements --output json
```

Shows: `--output json`. Result: The text `prot.backup.delete`. Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

### idpr list revocations

**List the revocations in force on the token path**

```sh
aoex idpr list revocations
```

Tested in [`session-revocation-stand-in`](../../specs/test/cli/wf/session-revocation-stand-in.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr list revocations --output json
```

Shows: `--output json`. Result: The text `"sid": "s-9"` and `"sub": "u-1"`. Tested in [`session-revocation-stand-in`](../../specs/test/cli/wf/session-revocation-stand-in.yaml).

### idpr info

**What idpr is, and which of its commands are built**

```sh
aoex idpr info
```

Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr info --output json
```

Shows: `--output json`. Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

## Check

### idpr check assertion

**Check a SAML response from the estate's SAML provider**

```sh
aoex idpr check assertion --response-file /srv/demo/c.b64 --request-id _req-check
```

Shows: `--response-file`, `--request-id`. Result: Exit 0: valid (the principal is shown); exit 1: refused, with the rule it broke. Tested in [`live-keycloak-saml-encrypted`](../../specs/test/cli/wf/live-keycloak-saml-encrypted.yaml) (needs the real system).

**The answer as JSON, for a script**

```sh
aoex idpr check assertion --response-file /srv/demo/r1.b64 --request-id _req-check --output json
```

Shows: `--output json`. Result: The text `"username": "anna"` and `"level": "aal1"`. Tested in [`saml-stand-in`](../../specs/test/cli/wf/saml-stand-in.yaml).

**A call that is refused**

```sh
aoex idpr check assertion --response-file /srv/demo/r4.b64
```

Shows: a call the command does not accept. Result: The text `InResponseTo`. Tested in [`saml-stand-in`](../../specs/test/cli/wf/saml-stand-in.yaml).

### idpr check assurance

**Check whether the caller's assurance meets an action's requirement**

```sh
aoex idpr check assurance --action proj.read
```

Result: Exit 0: allowed; exit 1: a step-up is needed (the level is too low, the authentication too old, or its time unknown). Tested in [`ao-session-assurance`](../../specs/test/cli/wf/ao-session-assurance.yaml).

**The provider's token `aoex idpr login` kept for the caller**

```sh
aoex idpr check assurance --action proj.read --cached true
```

Shows: `--cached true`. Tested in [`logins-stand-in`](../../specs/test/cli/wf/logins-stand-in.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr check assurance --action prot.backup.delete --output json
```

Shows: `--output json`. Checked against the command's parameters.

**A call that is refused**

```sh
aoex idpr check assurance --action wfen.queue.change
```

Shows: a call the command does not accept. Result: The text `step-up needed: wfen.queue.change needs aal2 (default) — the level is aal1` and `insufficient_user_authentication`. Tested in [`ao-session-assurance`](../../specs/test/cli/wf/ao-session-assurance.yaml).

### idpr check token

**Check a provider's access token against the token rules**

```sh
aoex idpr check token
```

Result: Exit 0: valid (the verified claims' summary is shown, never the token); exit 1: refused, with the rule it broke. Checked against the command's parameters.

**The answer as JSON, for a script; Read the provider's token from this file**

```sh
aoex idpr check token --token-file /srv/demo/delegated.jwt --audience orders --output json
```

Shows: `--token-file`, `--audience`, `--output json`. Result: The text `svc-gateway`. Tested in [`token-exchange-stand-in`](../../specs/test/cli/wf/token-exchange-stand-in.yaml).

**The provider's token `aoex idpr login` kept for the caller**

```sh
aoex idpr check token --cached true
```

Shows: `--cached true`. Tested in [`dpop-stand-in`](../../specs/test/cli/wf/dpop-stand-in.yaml).

**Trust the certificates of your own authority**

```sh
aoex idpr check token --ca-file /etc/pki/tls/certs/ca-bundle.crt
```

Shows: `--ca-file`. Checked against the command's parameters.

**Refused: an ID token is no access token**

```sh
aoex idpr check token --token-file /srv/demo/id.jwt
```

Shows: a call the command does not accept. Result: The text `an ID token is no access token`. Tested in [`token-kinds-stand-in`](../../specs/test/cli/wf/token-kinds-stand-in.yaml).

## Run

### idpr login code

**Log in with a browser**

```sh
aoex idpr login code --timeout 30 --url-file /srv/demo/code.url
```

Shows: `--timeout`, `--url-file`. Tested in [`logins-stand-in`](../../specs/test/cli/wf/logins-stand-in.yaml).

**The least level the login must prove; The longest time since the authentication**

```sh
aoex idpr login code --min aal3 --max-age 5m --timeout 30 --url-file /srv/demo/up.url
```

Shows: `--min`, `--max-age`. Result: The text `the login came back short: aal3 asked, aal2 proven`. Tested in [`logins-stand-in`](../../specs/test/cli/wf/logins-stand-in.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr login code --output json
```

Shows: `--output json`. Checked against the command's parameters.

### idpr login device

**Log in on any device**

```sh
aoex idpr login device --timeout 30
```

Shows: `--timeout`. Tested in [`kept-login-renewal`](../../specs/test/cli/wf/kept-login-renewal.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr login device --timeout 30 --output json
```

Shows: `--output json`. Result: The text `"dpop": "`. Tested in [`dpop-stand-in`](../../specs/test/cli/wf/dpop-stand-in.yaml).

**Also write the address to open to this file**

```sh
aoex idpr login device --timeout 30 --url-file /srv/demo/device.url
```

Shows: `--url-file`. Tested in [`logins-stand-in`](../../specs/test/cli/wf/logins-stand-in.yaml).

**A call that is refused**

```sh
aoex idpr login device --timeout 20 --url-file /srv/demo/w.url
```

Shows: a call the command does not accept. Result: The text `invalid_client`. Tested in [`live-keycloak-clients`](../../specs/test/cli/wf/live-keycloak-clients.yaml) (needs the real system).

### idpr apply manifest

**Make AO's footprint so in the provider**

```sh
aoex idpr apply manifest
```

Result: Exit 1 when the provider is left with drift. Tested in [`live-idra-manifest`](../../specs/test/cli/wf/live-idra-manifest.yaml) (needs the real system).

**Show what would change and change nothing**

```sh
aoex idpr apply manifest --dry-run false
```

Shows: `--dry-run`. Result: The text `client ao-fleet: created (confidential), its secret in `. Tested in [`live-idra-manifest`](../../specs/test/cli/wf/live-idra-manifest.yaml) (needs the real system).

**The answer as JSON, for a script**

```sh
aoex idpr apply manifest --output json
```

Shows: `--output json`. Checked against the command's parameters.

### idpr login saml

**Log in at the estate's SAML provider**

```sh
aoex idpr login saml --timeout 60 --url-file /srv/demo/authn.url
```

Shows: `--timeout`, `--url-file`. Tested in [`live-keycloak-saml-encrypted`](../../specs/test/cli/wf/live-keycloak-saml-encrypted.yaml) (needs the real system).

**The least level the login must prove**

```sh
aoex idpr login saml --min aal3 --timeout 30 --url-file /srv/demo/authn.url
```

Shows: `--min`. Tested in [`saml-stand-in`](../../specs/test/cli/wf/saml-stand-in.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr login saml --output json
```

Shows: `--output json`. Checked against the command's parameters.

### idpr logout

**Revoke the provider's tokens `aoex idpr login` kept**

```sh
aoex idpr logout
```

Result: The text `revoked at the provider: refresh token, access token`. Tested in [`kept-login-renewal`](../../specs/test/cli/wf/kept-login-renewal.yaml).

**Only drop the file**

```sh
aoex idpr logout --revoke false
```

Shows: `--revoke false`. Result: The text `not revoked (--revoke false)`. Tested in [`kept-login-renewal`](../../specs/test/cli/wf/kept-login-renewal.yaml).

## Make & delete

### idpr render manifest

**Render AO's footprint in the identity provider**

```sh
aoex idpr render manifest
```

Tested in [`profiles-requirements-manifest`](../../specs/test/cli/wf/profiles-requirements-manifest.yaml).

**The command line's client**

```sh
aoex idpr render manifest --cli-client ao-cli
```

Shows: `--cli-client`. Result: The text `resource "zitadel_application_oidc" "app_ao_cli"`. Tested in [`profiles-requirements-manifest`](../../specs/test/cli/wf/profiles-requirements-manifest.yaml).

**A redirect address of the login client; write the result to a file or directory**

```sh
aoex idpr render manifest --redirect 'https://ao.example.org/*' --out /srv/demo/manifest.yaml
```

Shows: `--redirect`, `--out`. Tested in [`profiles-requirements-manifest`](../../specs/test/cli/wf/profiles-requirements-manifest.yaml).

**The realm (Keycloak), project (ZITADEL) or tenant (Entra ID) (default: idpr's `app.realm`**

```sh
aoex idpr render manifest \
  --realm ao-tf \
  --cli-client ao-cli \
  --redirect http://192.0.2.10:8975/callback \
  --out /srv/demo/main.tf
```

Shows: `--realm`. Tested in [`live-keycloak-terraform`](../../specs/test/cli/wf/live-keycloak-terraform.yaml) (needs the real system).

## Decide

### idpr revoke session

**Refuse the provider's tokens of a person or a session on the token path**

```sh
aoex idpr revoke session
```

Checked against the command's parameters.

**The provider's logout token**

```sh
aoex idpr revoke session --logout-token-file /srv/demo/logout.form
```

Shows: `--logout-token-file`. Result: The text `back-channel logout lt-1`. Tested in [`session-revocation-stand-in`](../../specs/test/cli/wf/session-revocation-stand-in.yaml).

**Show the entry and record nothing**

```sh
aoex idpr revoke session --logout-token-file /srv/demo/logout.form --dry-run true
```

Shows: `--dry-run`. Result: What it would do; nothing is changed. Tested in [`session-revocation-stand-in`](../../specs/test/cli/wf/session-revocation-stand-in.yaml).

**The provider's session id whose tokens are refused; give the reason, for the record**

```sh
aoex idpr revoke session --sid s-9 --reason 'incident 7'
```

Shows: `--sid`, `--reason`. Tested in [`session-revocation-stand-in`](../../specs/test/cli/wf/session-revocation-stand-in.yaml).

**A call that is refused**

```sh
aoex idpr revoke session --logout-token-file /srv/demo/nonce.jwt
```

Shows: a call the command does not accept. Result: The text `nonce`. Tested in [`session-revocation-stand-in`](../../specs/test/cli/wf/session-revocation-stand-in.yaml).

### idpr request token

**Exchange a token at the provider for one of another audience, resource or kind**

```sh
aoex idpr request token
```

Checked against the command's parameters.

**Read the provider's token from this file; The audience the new token is for**

```sh
aoex idpr request token --token-file /srv/demo/anna.jwt --audience orders --out /srv/demo/orders.jwt
```

Shows: `--token-file`, `--audience`, `--out`. Result: The text `exchanged at op: a access_token (Bearer), 120 s`. Tested in [`token-exchange-stand-in`](../../specs/test/cli/wf/token-exchange-stand-in.yaml).

**The answer as JSON, for a script; The acting party's token**

```sh
aoex idpr request token \
  --token-file /srv/demo/anna.jwt \
  --actor-token-file /srv/demo/gateway.jwt \
  --audience orders \
  --out /srv/demo/delegated.jwt \
  --output json
```

Shows: `--actor-token-file`, `--output json`. Result: The text `"issued_token_type": "urn:ietf:params:oauth:token-type:access_token"`. Tested in [`token-exchange-stand-in`](../../specs/test/cli/wf/token-exchange-stand-in.yaml).

**Show the request and send nothing**

```sh
aoex idpr request token \
  --token-file /srv/demo/anna.jwt \
  --audience orders \
  --out /srv/demo/orders.jwt \
  --dry-run true
```

Shows: `--dry-run`. Result: The text `would exchange at op`. Tested in [`token-exchange-stand-in`](../../specs/test/cli/wf/token-exchange-stand-in.yaml).

**A call that is refused**

```sh
aoex idpr request token --token-file /srv/demo/anna.jwt --audience orders
```

Shows: a call the command does not accept. Result: The text `--out FILE`. Tested in [`token-exchange-stand-in`](../../specs/test/cli/wf/token-exchange-stand-in.yaml).

## Settings & reference

### idpr docs

**The documents of idpr, or one of them**

```sh
aoex idpr docs
```

Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

**The answer as JSON, for a script**

```sh
aoex idpr docs --output json
```

Shows: `--output json`. Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

**By its name**

```sh
aoex idpr docs --name commands
```

Shows: `--name`. Tested in [`info-docs-config-assurance`](../../specs/test/cli/wf/info-docs-config-assurance.yaml).

## Without an example

- `delete policy`, `get policy`, `set policy`: the same in every family
