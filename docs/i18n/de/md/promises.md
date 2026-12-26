---
kind: analysis
topic: promises
area: common
translated_from: {source: md/promises.md, sha256: 25abb27d09e5b83c45d00fcb1a57fe032480f7a1679e7c2639c9268ce00a620a, lang: de}
---

# Identität – das Register der Versprechen

Jedes Wertepaar, jede These und jede Maxime [des idpr-Manifests](manifesto.md) ist ein Versprechen; dieses Register sagt für jedes, ob der Code es heute hält und welche Arbeit es hält, wo er es nicht tut.

| Nr. | Versprechen | Stand | Beleg | die Arbeit, die es hält |
|---|---|---|---|---|
| V1 | **Ein Principal** mehr als ein Principal pro Provider | gehalten | `lib/core/src/model.rs`: `AoPrincipal`; gebaut aus einer AO-Sitzung (`lib/user`) und aus einem Token (`lib/oidc` `OidcAuthenticator`) | — |
| V2 | **Bewiesene Stärke** mehr als angenommene Stärke | gehalten | `lib/core/src/assurance.rs`; Tests `nothing_reported_is_aal1`, `aal3_acr_without_amr_is_capped`, `acr_and_amr_disagree_the_lower_wins` | — |
| V3 | **Die von der Aktion genannte Anforderung** mehr als eine überall verlangte Stärke | gehalten | `lib/core/src/policy.rs` `ActionPolicy`; `lib/axum` `RequireAssurance<A>` | — |
| V4 | **Das Team des Providers in Kontrolle** mehr als Änderungen hinter seinem Rücken | gehalten | `render manifest` ändert nichts; `apply manifest` (Keycloak, ZITADEL, idra) ist ein Probelauf, außer mit `--dry-run false`, braucht auf einem Produktionsbestand eine zweite Person, löscht nie, berührt nur den Fußabdruck von AO und wird auditiert | — |
| 1 | Jeder AO-Dienst sieht denselben Principal, egal welcher Provider ihn bewiesen hat. | teilweise gehalten | jeder Treiber ist gebaut: Keycloak, ZITADEL und idra laufen live, die Treiber für generisches OIDC und Entra ID an Stellvertretern ([README](../../README.md)) | der aufgezeichnete Lauf gegen einen Live-Entra-ID-Mandanten (vorbereitet; er braucht einen Mandanten) |
| 1.1 | Konto, Subjekt, Gruppen, die Rollen des Providers, Vertrauensstufe und Sitzung haben eine Form. | gehalten | `AoPrincipal` | — |
| 1.2 | Ein neuer Provider fügt einen Treiber und ein Profil hinzu; kein AO-Dienst ändert sich. | gehalten | Dienste nutzen nur `PrincipalResolver` und die Extraktoren | — |
| 2 | Eine Stärke, die sich nicht feststellen lässt, ist die niedrigste Stufe. | gehalten | `TableAssuranceMapper`; eine AO-Sitzung trägt die Stufe, die op/usrm bei ihrer Anmeldung erfasst hat (`session_assurance`), `aal1`, wenn ihr Datensatz keine Methoden nennt; eine Break-Glass-Sitzung ist hier die niedrigste Stufe | — |
| 2.1 | idpr rät nie eine Stufe nach oben; eine unbekannte Authentifizierungszeit verfehlt jedes Höchstalter. | gehalten | `ShortBy::UnknownAuthTime`; Test `an_unknown_auth_time_fails_a_max_age` | — |
| 2.2 | SMS- und E-Mail-Codes heben ein Passwort nie über die niedrigste Stufe. | gehalten | `level_of_methods`; Test `sms_never_lifts_a_password` | — |
| 3 | Jedes Token wird nach denselben Regeln geprüft. | gehalten | `lib/oidc` `rules` (`check_with_key`, `check_id_token`, `find_key`): `TokenValidator` und die OpenID-Connect- und Keycloak-Provider von op/usrm prüfen über sie; op/usrm übergibt seine breitere asymmetrische Allowlist (RS/PS 256–512, ES256/384, EdDSA) und seinen eigenen Schlüsselabruf | P3 (der Schlüssel-Cache von op/usrm) |
| 3.1 | Ein asymmetrischer Algorithmus aus der Allowlist, ein Schlüssel, den der Provider veröffentlicht hat, Aussteller und Zielgruppe exakt, das Zeitfenster mit fester Toleranz. | gehalten | `lib/oidc/tests/tokens.rs` | — |
| 3.2 | Ein Schlüssel, den das Token mitbringt, wird nie benutzt. | gehalten | Test `a_key_the_token_brings_along_is_never_used` | — |
| 3.3 | Eine unbekannte Schlüssel-ID kostet höchstens einen Abruf der Schlüssel pro Intervall. | gehalten | `JwksCache::key`; Tests `an_unknown_kid_storm_costs_one_fetch`, `a_concurrent_storm_costs_one_fetch` | — |
| 4 | Eine Aktion nennt, was sie braucht; eine Sitzung, die nicht reicht, wird einmal zum Step-up aufgefordert. | teilweise gehalten | die Step-up-Antwort (`StepUp::www_authenticate`); die Anforderungen von op/usrm, `aoex usrm login --step-up true` und seine Step-up-Anmeldung bei einem Provider; die GUI startet aus der Antwort noch keine Anmeldung neu | P5 |
| 4.1 | Ein Bestand darf eine Anforderung erhöhen, nie senken. | gehalten | `ActionPolicy::raise_only`; Test `an_estate_may_only_raise`; Szenario `profiles-requirements-manifest` | — |
| 5 | Der Standard-Verwaltungsmodus ändert nichts im Provider. | gehalten | der Standard ist das Manifest: Ohne ein Verwaltungskonto in der Konfiguration von idpr wird beim Provider nichts gelesen oder geschrieben; `apply manifest` ist standardmäßig ein Probelauf | — |
| 6 | Die Autorisierung bleibt in AO: idpr liefert Fakten, die Rechte von AO entscheiden. | gehalten | idpr entscheidet nur die Vertrauensstufe; Rechte bleiben bei op/usrm | — |
| 7 | Menschen und Maschinen sind getrennte Principals. | gehalten | `PrincipalKind`; AO-Dienstkonten sind `service` | — |
| 8 | idpr hält kein Passwort, keinen Passkey und kein Secret des Providers. | teilweise gehalten | kein Passwort und kein Passkey; idpr legt kein Secret in seiner Konfiguration ab, sie nennt Dateien oder Umgebungsvariablen (das Verwaltungskonto, der Schlüssel eines Clients oder von SAML), die es bei Gebrauch liest; das Secret eines neuen vertraulichen Clients, das der Provider einmal ausgibt, wird nach `$AO_DATA/idpr/secrets/` (0600) geschrieben | offen: das Secret eines neuen Clients geht in eine Datei, nicht in den Secret-Speicher des Bestands |
| M1 | Unbekannt ist niedrig. | gehalten | wie 2 | — |
| M2 | Prüfe das Token, nicht seine Aussagen über sich selbst. | gehalten | `jwk`/`jku` des Headers werden ignoriert; `alg` wird vor jedem Schlüssel abgelehnt | — |
| M3 | Eine Kontenebene: idpr liest op/usrm, es wiederholt es nicht. | gehalten | `lib/user`: Sitzungen, Verknüpfungen und Provider werden aus op/usrm gelesen | — |
