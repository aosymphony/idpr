---
kind: analysis
topic: promises
area: common
---

# Identity — the promise ledger

Every value pair, proposition and maxim of [the idpr manifesto](manifesto.md) is a promise; this ledger says, for each, whether the code keeps it today and which work keeps it where it does not.

| no | promise | state | evidence | the work that keeps it |
|---|---|---|---|---|
| V1 | **One principal** over a principal per provider | kept | `lib/core/src/model.rs`: `AoPrincipal`; built from an AO session (`lib/user`) and from a token (`lib/oidc` `OidcAuthenticator`) | — |
| V2 | **Strength proven** over strength assumed | kept | `lib/core/src/assurance.rs`; tests `nothing_reported_is_aal1`, `aal3_acr_without_amr_is_capped`, `acr_and_amr_disagree_the_lower_wins` | — |
| V3 | **The requirement named by the action** over a strength demanded everywhere | kept | `lib/core/src/policy.rs` `ActionPolicy`; `lib/axum` `RequireAssurance<A>` | — |
| V4 | **The provider's team in control** over changes made behind its back | kept | `render manifest` changes nothing; `apply manifest` (Keycloak, ZITADEL, idra) is a dry run unless `--dry-run false`, needs a second person on a production estate, never deletes, touches only AO's footprint and is audited | — |
| 1 | Every AO service sees the same principal, whatever provider proved it. | partly kept | every driver is built: Keycloak, ZITADEL and idra run live, the generic OIDC and Entra ID drivers on stand-ins ([README](../../README.md)) | the recorded run against a live Entra ID tenant (prepared; it needs a tenant) |
| 1.1 | Account, subject, groups, the provider's roles, assurance and session have one shape. | kept | `AoPrincipal` | — |
| 1.2 | Adding a provider adds a driver and a profile; no AO service changes. | kept | services use `PrincipalResolver` and the extractors only | — |
| 2 | A strength that cannot be established is the lowest level. | kept | `TableAssuranceMapper`; an AO session carries the level op/usrm recorded at its login (`session_assurance`), `aal1` when its record names no methods; a break-glass session is the lowest level here | — |
| 2.1 | idpr never guesses a level upwards; an unknown authentication time fails every maximum age. | kept | `ShortBy::UnknownAuthTime`; test `an_unknown_auth_time_fails_a_max_age` | — |
| 2.2 | SMS and e-mail codes never lift a password above the lowest level. | kept | `level_of_methods`; test `sms_never_lifts_a_password` | — |
| 3 | Every token is checked by the same rules. | kept | `lib/oidc` `rules` (`check_with_key`, `check_id_token`, `find_key`): `TokenValidator` and op/usrm's OpenID Connect and Keycloak providers check through them; op/usrm passes its wider asymmetric allowlist (RS/PS 256–512, ES256/384, EdDSA) and its own key fetch | P3 (op/usrm's key cache) |
| 3.1 | An asymmetric algorithm on the allowlist, a key the provider published, the issuer and the audience exact, the time window with a fixed skew. | kept | `lib/oidc/tests/tokens.rs` | — |
| 3.2 | A key the token brings along is never used. | kept | test `a_key_the_token_brings_along_is_never_used` | — |
| 3.3 | An unknown key id costs at most one fetch of the keys per interval. | kept | `JwksCache::key`; tests `an_unknown_kid_storm_costs_one_fetch`, `a_concurrent_storm_costs_one_fetch` | — |
| 4 | An action names what it needs; a session that falls short is asked to step up once. | partly kept | the step-up answer (`StepUp::www_authenticate`); op/usrm's requirements, `aoex usrm login --step-up true` and its step-up login at a provider; the GUI does not restart a login from the answer yet | P5 |
| 4.1 | An estate may raise a requirement, never lower it. | kept | `ActionPolicy::raise_only`; test `an_estate_may_only_raise`; scenario `profiles-requirements-manifest` | — |
| 5 | The default management mode changes nothing in the provider. | kept | the default is the manifest: without a management account in idpr's configuration nothing is read or written at the provider; `apply manifest` is a dry run by default | — |
| 6 | Authorisation stays in AO: idpr supplies facts, AO's rights decide. | kept | idpr decides only assurance; rights stay op/usrm's | — |
| 7 | People and machines are separate principals. | kept | `PrincipalKind`; AO service accounts are `service` | — |
| 8 | idpr holds no password, no passkey and no secret of the provider. | partly kept | no password and no passkey; idpr stores no secret in its configuration, it names files or environment variables (the management account, a client's or the SAML key) and reads them when used; a new confidential client's secret, given once by the provider, is written to `$AO_DATA/idpr/secrets/` (0600) | open: a new client's secret goes to a file, not to the estate's secret store |
| M1 | Unknown is low. | kept | as 2 | — |
| M2 | Check the token, not its claims about itself. | kept | the header's `jwk`/`jku` are ignored; `alg` refused before any key | — |
| M3 | One account plane: idpr reads op/usrm, it does not repeat it. | kept | `lib/user`: sessions, links and providers read from op/usrm | — |
