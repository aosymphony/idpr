---
kind: architecture
---

# idpr architecture

*How [the design](design.md) is built: the crates, the path of a request, where the state lives, and where the build departs from the design.*

## Place in AO

The login path on ao01–ao03 as deployed today — Pomerium and Keycloak in front of the GUI (the planned pieces dashed):

<!-- diag:view flow_platform_login -->
![The login path — browser to the GUI](../diagrams/likec4/flow_platform_login.svg)

- idpr is the authentication part of AO's identity and access management; the rights (roles, grants, four eyes) stay op/usrm's and clap's.
- op/usrm holds the accounts, the provider logins (LDAP, OIDC, Keycloak and its presets), the subject links, AO's signed sessions and the service accounts.
- idpr reads op/usrm and adds what op/usrm does not have: assurance levels, per-action requirements with step-up, a cached token validator for services, the extractors of AO's services, the driver profiles and the provider manifest.
- The family's name is written once, `idpr_core::FAMILY`; the binary, the configuration path and the messages derive from it.

## The crates

| crate | depends on | holds |
|---|---|---|
| `idpr-core` | serde, regex, time, sha2 | `AoPrincipal`, `Assurance`, `AssuranceLevel`, `AuthMethod`; the traits `IdpDriver`, `ClaimMapper`, `AssuranceMapper`, `IdpManager`, `LinkStore`, `PrincipalResolver`; `MappingProfile` + `ClaimPathMapper`; `AssurancePolicy` + `TableAssuranceMapper`; `ActionPolicy` + `StepUp`; the six profiles (`profile`); the manifest model, AO's footprint per kind (`footprint`) and the drift; the configuration |
| `idpr-oidc` | idpr-core, jsonwebtoken; feature `http` (default): reqwest (rustls on fndn-tls), tokio | `rules` (no transport: `check_with_key`, `check_id_token`, `find_key`, `pkce_challenge` — what op/usrm's usrl-lib links, without `http`), `discover`, `JwksCache` + `HttpJwks`, `TokenValidator`, `OidcAuthenticator` (with a `GroupSource`), `OidcClient` (the code login with PKCE, the device grant with PKCE), `verify_id_token`, `OidcDriver` |
| `idpr-entra` | idpr-core, idpr-oidc, reqwest | `Graph` (the app's client-credentials token, `getMemberGroups`, `getByIds`) as the `GroupSource` of Entra tokens |
| `idpr-saml` | idpr-core, bergshamra (aws-lc, no legacy algorithms), uppsala, flate2 | `SpConfig` (AuthnRequest, `consume`, metadata), `read_idp_metadata`, `SamlIdentity`, `consume_once` |
| `idpr-mgmt` | idpr-core, reqwest, sha2 | `Manager` with `keycloak::Keycloak`, `zitadel::Zitadel` and `idra::Idra`, `diff`, `apply`, `terraform::render`, `audit` |
| `idpr-axum` | idpr-core, idpr-tower, axum | `Idpr` (the state), `Principal`, `RequireAssurance<A>`, `action!`, `ClientCertificate` |
| `idpr-tower` | idpr-core, http, tower-layer, tower-service | `IdprLayer` (any http service not on axum: hyper, tonic, tower-http stacks — the caller as `Authenticated` in the request's extensions, else 401 with `WWW-Authenticate`, 503 when the provider is out of reach; `optional()` lets the anonymous through, never the refused), `presented` (the one reading of a request's credential, used by idpr-axum too) |
| `idpr-user` | idpr-core, usrl-lib | `AoSessionResolver`, `UserLinkStore`, `estate_provider` (Keycloak, the presets, plain OIDC) |
| `aoex-idpr` | all of the above, command-spec | the command |

## The logins of the command line

1. `login code`: idpr binds the loopback redirect's port, prints the authorization address (state, nonce, S256 challenge, the step-up in the provider's words), takes the one callback whose state is its own, exchanges the code, checks the ID token (the client as audience, the nonce), builds the principal from the access token when it is a JWT for AO's audience and carries the name, else from the ID token.
2. `login device`: the device authorization with a PKCE challenge (Keycloak asks it), the code and the address printed, the poll at the provider's interval (+5 s on `slow_down`), the same principal.
3. A login asking a level it does not get is refused (never a second attempt); the tokens are kept for the person (0600) for `--cached true`, the refresh token and the client with them.
4. `--cached true` with an ended access token: the refresh grant with the kept refresh token at the same client; the provider's rotated refresh token replaces the old one; the renewal is said on standard error.
5. The client's authentication: a secret (basic or post), `tls_client_auth` (RFC 8705: the TLS client certificate of `cli.tls_client_cert_file`, the provider's `mtls_endpoint_aliases` called, the tokens bound to the certificate), or `private_key_jwt` (RFC 7523) — a fresh assertion per request, `iss` = `sub` = the client, `aud` the issuer, 60 s; `cli.par` pushes the authorization request (RFC 9126: the browser carries only `client_id` and `request_uri`); a response naming another issuer is refused, one naming none too when the provider says it sends it or under FAPI 2.0 (RFC 9207); `cli.fapi2` checks the client against the FAPI 2.0 security profile before the login.
6. With `cli.dpop: true` every token request carries a DPoP proof of an ephemeral P-256 key (a provider asking `use_dpop_nonce` is answered once with its nonce); a provider answering a bearer token is refused; the key is kept with the tokens and proves the renewal.
7. `logout`: the refresh token, then the access token, revoked at the provider's `revocation_endpoint` (RFC 7009, the client's own authentication); a provider without one, or out of reach, is said — the file is dropped either way.
8. `login saml`: the AuthnRequest (HTTP-Redirect, `RequestedAuthnContext` minimum with the level's classes; with `saml.sign_requests` the query signed, `SigAlg` RSA-SHA256 or ECDSA-SHA256), the POST on the loopback consumer, `consume` (below), the replay guard.
9. `request token` (RFC 8693): the subject token (a file, a variable, the kept login) and an actor's for delegation, exchanged at the token endpoint with the command line client's own authentication for the audience, resource, scope and kind asked; the answer must name `issued_token_type`; the issued token is written to `--out` (0600) only; `check token` shows a token's `act` acting for its subject.

## A SAML response

1. No DTD; at most 512 KB; a `samlp:Response` with success status and exactly one assertion, a child of the response — or exactly one `EncryptedAssertion` and nothing beside it, decrypted with AO's key (`saml.sp_key_file`, 0600): the key transport RSA-OAEP only, the content AES-GCM (AES-CBC only with `saml.allow_cbc_encryption`), no cipher reference, every decryption failure in the same words; the decrypted assertion must carry its own valid signature.
2. bergshamra verifies every signature with the configured certificates only (`trusted_keys_only`, `strict_verification`, every reference digest computed here).
3. The assertion idpr reads must be the element a valid signature references — itself, or the response that holds it — compared by node identity in the very document idpr reads (signature wrapping).
4. The issuer exact, the destination and the recipient this SP's consumer, `InResponseTo` this SP's request, the audience this SP, the time window ±60 s, a bearer confirmation, the provider's session not ended.

## The management plane

1. The app spec (realm, the GUI client, its redirects, the command line's client) renders the manifest of the provider's kind.
2. The provider's driver reads only what the manifest names into the same model; the drift is the difference (lists as sets; anything beyond AO's footprint never reported).
3. The apply touches only the objects that drifted — create what is missing, change what differs, never delete — then reads again and reports the drift left.
4. Every diff, dry run, refusal and apply is a chained line of the audit with the manifest's hash and the caller.

## A request through an AO service

1. The handler takes `Principal` or `RequireAssurance<A>`; the router's state is an `Idpr` (a resolver and the per-action requirements).
2. The extractor reads `Authorization: Bearer`, or `Authorization: DPoP` with exactly one `DPoP` header (RFC 9449), and the request a proof must name (the method; the service's public address `Idpr::with_public_url` with the path, else the `Host` header's with https); none → 401 `Bearer realm="ao"` and `DPoP algs="…"`.
3. A `ChainResolver` tries each resolver: an AO session (`<payload>.<signature>`) goes to `AoSessionResolver`, a JWT (three parts) to `OidcAuthenticator`; "not mine" passes to the next. With introspection on, `OidcAuthenticator` also takes an opaque token: it stands last in the chain, after the AO session.
4. `TokenValidator` checks the token:
   - the header's `alg` on the allowlist by its exact name (RS256, PS256, ES256, EdDSA; HMAC cannot be configured), before any key is fetched;
   - `crit` refused; `jwk`, `jku`, `x5u` in the header ignored;
   - the key: the provider's published key by `kid` (no `kid`: only when exactly one key is published); its `alg` must be the token's;
   - signature, `iss` exact, `aud` among the token's, `exp` and `nbf` with ±60 s, `iat` not ahead by more than 60 s, `sub` not empty;
   - the kind (`validate_access`, RFC 9068 §4, RFC 8725 §3.11): `typ` `at+jwt` passes; another explicit kind (`logout+jwt`, `dpop+jwt` …) is refused; a token reading as an ID token (Keycloak's `typ` claim `ID`, `nonce`, `at_hash`, `c_hash`, `s_hash`) is refused; `tokens.access_profile: rfc9068` passes only `at+jwt`. An ID token at a login is checked the other way round (`at+jwt` or Keycloak's `Bearer` is no ID token).
   - an opaque token (`tokens.introspection: true`): `Introspector` asks the provider's introspection endpoint (RFC 7662) with the provider's login client — `active`, the issuer exact when named, `aud` one of the service's (none named: refused unless `introspection_requires_audience: false`), `exp`, `nbf`, `sub`; an active answer is cached by the token's SHA-256 for `introspection_ttl`, never beyond `exp`; an inactive one is never cached.
5. `JwksCache` holds the keys:
   - fresh for the provider's `Cache-Control: max-age` (default 5 min, at most 24 h);
   - an unknown `kid` refreshes once, and only when the last fetch is 30 s or older — a storm of made-up key ids costs nothing;
   - a fetch at a time (concurrent tokens wait for the one in flight);
   - when the provider is down, the stale keys keep serving, no longer than the longest time (`jwks.max_ttl`) after its last answer; without any key it is asked again after 5 s, not by every token.
6. The binding (`OidcAuthenticator::resolve_presented`): a token with `cnf.jkt` passes only with the DPoP scheme and a proof that `DpopVerifier` takes — `typ` `dpop+jwt`, an asymmetric algorithm on the allowlist, the public key in the header (a private part refuses it) verifying the signature, `jti`, `htm` the method, `htu` the address (no query, no fragment, scheme and host without case), `iat` within 5 minutes back and 60 s ahead, `ath` the token's SHA-256, a first use of `jti` for that key (the replay guard) — and its key's thumbprint (RFC 7638) is `cnf.jkt`; a bound token as a bearer token is refused; a token that is not bound is refused with the DPoP scheme. A refused proof answers 401 `DPoP error="invalid_dpop_proof"`. A token with `cnf.x5t#S256` (RFC 8705) passes only when the request's TLS client certificate has that SHA-256 thumbprint — the certificate from the service's own TLS layer (`ClientCertificate` in the request's extensions) or, behind a TLS-terminating proxy that is the only way in, from its header (`Idpr::with_client_cert_header`: URL-escaped PEM, PEM or base64 DER).
7. The revocations (`RevocationList`, `$AO_DATA/idpr/revoked.jsonl`): a token of an ended session (`sid`), or of an ended subject issued at or before the end, is refused though its `exp` has not come; the list is read again when its file changes. It is written by op/usrm's back-channel logout handler and by `aoex idpr revoke session` — a logout token verified first (the provider's key, the client as audience, the back-channel-logout event, `sub` or `sid`, no `nonce`, `iat`, a `jti`).
8. `ClaimPathMapper` maps the claims by the profile (name, e-mail, groups with the prefix cut and the filter, the provider's roles).
9. `TableAssuranceMapper` assesses: `acr` through the estate's table; `amr` (RFC 8176) to methods and their own level; both → the lower; `acr` alone at AAL3 → AAL2 unless the estate drops the phishing-resistance rule; neither → AAL1.
10. `LinkStore` resolves (issuer, sub) → the AO account: linked, or the account a first login binds.
11. `RequireAssurance` checks the action's requirement; short → 401 with `WWW-Authenticate: Bearer error="insufficient_user_authentication", …, acr_values="urn:ao:acr:aalN", max_age=S` and a JSON body naming why (`level`, `age`, `unknown-auth-time`).

## Where the state lives

| state | where | written by |
|---|---|---|
| the identity link table | op/usrm's account store `$AO_DATA/ao/users.toml`, table `external` (account → provider + subject) | op/usrm, at the first login and at a directory sync; idpr reads it (`UserLinkStore`) |
| the provider (issuer, client, secrets) | op/usrm's identity file `$AO_HOME/config/identity.yaml` | the operator, `aoex usrm` |
| idpr's estate configuration | `$AO_HOME/config/idpr/idpr.yaml` (`AO_IDPR_CONFIG`) | the operator |
| a person's provider tokens (access, ID, refresh) and their DPoP key | `$HOME/.ao/idpr/<provider>.json` (0600) | `aoex idpr login`, the renewal of `--cached true` |
| the management audit | `$AO_DATA/idpr/audit.jsonl` (0600, chained) | `diff`, `apply manifest` |
| the revocations of the token path | `$AO_DATA/idpr/revoked.jsonl` (0600) | the estate's back-channel logout route (op/usrl), `aoex idpr revoke session` |
| the SAML replay guard | `$AO_DATA/idpr/saml-seen` | `login saml`, `check assertion` |
| the provider's keys | memory of the process (`JwksCache`) | idpr-oidc |
| AO sessions | op/usrm (`session.key`, session records) | op/usrm |

## Departures from the design

| design | built | why |
|---|---|---|
| the identity link table in PostgreSQL | op/usrm's `external` table in `users.toml`, read through `LinkStore` | AO's durable account state is op/usrm's file store; AO runs no PostgreSQL of its own; one account plane |
| `AoUserId` a separate id | the AO account name | op/usrm identifies accounts by name; a link binds the provider's subject to it |
| the first login creates the link in ao-gate | op/usrm creates it at its login; idpr reports `first login` and binds nothing | idpr does not write op/usrm's store (proposal P2 in [plans.md](plans.md)) |
| `[tenant.x]` sections, TOML | one estate = one tenant; YAML under `$AO_HOME/config/idpr/` | AO runs one estate per customer; AO's configuration is YAML |
| `auth_time: OffsetDateTime` | `Option<OffsetDateTime>`; unknown fails every maximum age | a token of Keycloak's password grant carries no `auth_time` |
| extractor `AoPrincipal` | `Principal(AoPrincipal)` | the extractor trait (axum) and the model (idpr-core) live in different crates |
| `RequireAssurance<"action">` | `RequireAssurance<A>` with `action!(Name = "action")` | string const generics are not stable Rust |
| crates `drv-keycloak`, `drv-zitadel`, `drv-idra`, `drv-generic`, `policy` | the profiles (data) and the policy in `idpr-core`; the OIDC drivers are one `OidcDriver` over a profile; Entra's Graph in `idpr-entra`; the management plane in `idpr-mgmt` | the OIDC providers differ in data (claim paths, tables, step-up words), not in code |
| the token cache in the OS keyring | a 0600 file in a 0700 directory of the person's home, like op/usrm's session | no keyring on the servers AO runs on |
| SAML shares idra's crate (saml-rs) | bergshamra + uppsala | saml-rs signs, it verifies nothing an SP needs; bergshamra is maintained, pure Rust, hardened for SAML |
| the step-up of SAML: a new AuthnRequest | built: `login saml --min` | — |
| an AO session carries its methods | an AO session carries the methods, the class and the level op/usrm's session record keeps; a break-glass session, which is its own level in op/usrm, is the lowest level here | idpr's ladder has three levels; op/usrm decides what a break-glass session may do |
| toolchain 1.94.1 | the fleet's pin, 1.100.0 | fleet toolchain |

## Keycloak as checked (26.8.2, `scripts/test/keycloak-it.sh`)

- With the realm attribute `acr.loa.map` naming AO's URNs, the tokens' `acr` is the URN (`urn:ao:acr:aal1` for a password login).
- The AMR mapper reports `amr: []` until each authenticator execution names its reference value; idpr then assesses from `acr` alone.
- A browser login's token carries `auth_time` (the default scope `basic`); a token of the password grant does not.
- The access token's audience includes the client only with an audience mapper (Keycloak's default audience is `account`); the manifest adds it.
- The groups mapper with full paths gives `/ao-users`; the profile cuts the `/`.
- The Admin REST API takes only tokens whose audience is the admin API (`<base>/admin/realms/<realm>`, the client scope `kc-admin-api`, a default scope of `admin-cli`): a service-account token without it is answered 401 — idpr's management client is given that scope.
- The device grant of a client with PKCE asks a `code_challenge` at the device authorization too (`Missing parameter: code_challenge_method` otherwise): idpr sends one on every device login.
- A SAML response of a client with signed documents and assertions carries two enveloped signatures (response, assertion), RSA-SHA256, exclusive C14N; xmlsec1 and bergshamra agree on it.

## Diagrams

- Every picture below is generated by `aoex diag` from a source AO holds — never drawn by hand; `aoex diag export --docs` on this page redraws them, and the fleet gate check-doc-diagrams fails on a stale one.
- The terms: a DAG (directed acyclic graph) has arrows one way and no path that comes back — a card, a build order, a chain; a DG (directed graph) may have one — the families' needs, a network, a state machine.

- As a UML component: what it uses, what uses it, the daemons it ships.

<!-- diag:view uml_component_idpr -->
![UML: idpr — components](../diagrams/types/uml_component_idpr.svg)

- The requirements of the standards its features serve (SysML requirement diagram).

<!-- diag:view sysml_requirement_idpr -->
![SysML: idpr — the requirements it serves](../diagrams/types/sysml_requirement_idpr.svg)
